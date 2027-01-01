//! Sender authentication (spec B5.1, card T12b1): SPF at `MAIL`, then DKIM, ARC and DMARC while the message
//! passes through to the store. It chooses no reply and refuses no message.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use inkfold_authcheck::{
    Checker, Clock, EnvelopeCheck, Limits, MessageCheck, Resolver, Results, Used,
};

use tokio::time::Instant;

use crate::envelope::Envelope;
use crate::ports::{Message, Messages, Outcome};

// Starting values, all by the CTO's judgment (card T12, rulings 2 to 4 for T12b1). None refuses a message: a
// check that reaches one is `Stopped`.

/// For one message.
pub const LIMITS: Limits = Limits {
    // The most measured for one message (`plan/status/T10.md`).
    queries: 305,
    // What the library verifies at most: 16 DKIM signatures, and 50 ARC sets of two signatures each.
    signatures: 116,
    // As in the doctor (`crates/inkfoldmail/src/facts.rs`), and so is `answer_records`.
    query_time: Duration::from_secs(5),
    // RFC 7208, 4.6.4.
    total_time: Duration::from_secs(20),
    // It counts every TXT record of a name, so a smaller one costs real domains their SPF result
    // (`plan/status/T12b1.md`).
    answer_bytes: 8_192,
    answer_records: 100,
    // Measured: answers built for it take a session to 1.4 MB, of the 1.5 MB in B1.3 (`plan/status/T10c.md`).
    // Ordinary mail fits: an SPF record and ten includes of 450 bytes with the shortest terms, four RSA keys and two
    // policies weigh under 48,000 (card T10c, OP-29).
    all_answers: 65_536,
    // Measured: at most 1.3 MB for a session, of the 1.5 MB in B1.3. Small fields take some 20 times their bytes
    // (`plan/status/T12b1.md`).
    header_bytes: 65_536,
    // One line of B5.1.
    from_bytes: 4_096,
};
/// A session has this many times the DNS queries and the time of one message: B5.1 has "3 messages per session".
const SESSION: u32 = 3;
/// For `HickoryResolver::new`, as in the doctor.
pub const TRY_TIME: Duration = Duration::from_secs(2);
pub const RETRIES: usize = 1;

/// What the checks say of one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authentication {
    /// The sender or the `EHLO` name is not UTF-8, so nothing was checked. Never a pass.
    NotChecked,
    Checked(Box<Results>),
}

/// What stands behind the checks: [`Messages`], but the end of a message brings what they say.
pub trait Store: Send {
    /// Dropping it without [`Stored::end`] abandons the message, as for [`Messages::Message`].
    type Message: Stored;

    /// `peer` is the sender's address, that of the last `MAIL`.
    fn begin(
        &mut self,
        envelope: Envelope,
        peer: IpAddr,
    ) -> impl Future<Output = Self::Message> + Send;
}

/// As [`Message`].
pub trait Stored: Send {
    fn piece(&mut self, bytes: &[u8]) -> impl Future<Output = Option<Outcome>> + Send;

    /// `end_of_data` is the instant from which the times of SCR-107, R7 count: before the checks ended.
    fn end(
        self,
        authentication: Authentication,
        end_of_data: Instant,
    ) -> impl Future<Output = Outcome> + Send;
}

/// What the checks of a session may still use. `MAIL` and `RSET` can be repeated without end, so the limits for one
/// message do not bound a session.
struct Left {
    queries: AtomicUsize,
    /// In nanoseconds.
    time: AtomicU64,
}

impl Left {
    fn new(limits: Limits) -> Self {
        let time = limits.total_time.saturating_mul(SESSION);
        Self {
            queries: limits.queries.saturating_mul(SESSION as usize).into(),
            time: nanos(time).into(),
        }
    }

    /// The limits for the next message: no more than what is left.
    fn cap(&self, limits: Limits) -> Limits {
        let time = Duration::from_nanos(self.time.load(Ordering::Relaxed));
        Limits {
            queries: limits.queries.min(self.queries.load(Ordering::Relaxed)),
            total_time: limits.total_time.min(time),
            ..limits
        }
    }

    /// Takes off what a message has used since `before`.
    fn spend(&self, before: Used, after: Used) {
        // Only one check of a session runs at a time, so nothing changes in between.
        let queries = after.queries.saturating_sub(before.queries);
        let left = self.queries.load(Ordering::Relaxed);
        self.queries
            .store(left.saturating_sub(queries), Ordering::Relaxed);
        // The last query may end after the limit.
        let time = nanos(after.time.saturating_sub(before.time));
        let left = self.time.load(Ordering::Relaxed);
        self.time
            .store(left.saturating_sub(time), Ordering::Relaxed);
    }
}

fn nanos(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

/// The checks of one session, in front of its store.
pub struct Authenticating<'c, S, R, C> {
    store: S,
    /// One for the process, so `&'static` behind the listener.
    checker: &'c Checker<R, C>,
    /// The edge's own name.
    receiver: String,
    limits: Limits,
    /// Seconds since 1970.
    now: fn() -> u64,
    /// Of the session. The message that is open takes its own off.
    left: Arc<Left>,
    /// Of the last `MAIL`. `None` if it was not checked.
    envelope: Option<EnvelopeCheck>,
    /// Of the last `MAIL` too.
    peer: IpAddr,
}

impl<'c, S, R, C> Authenticating<'c, S, R, C> {
    /// `limits` are for one message. `now` gives the seconds since 1970, for signatures that have expired.
    pub fn new(
        store: S,
        checker: &'c Checker<R, C>,
        receiver: String,
        limits: Limits,
        now: fn() -> u64,
    ) -> Self {
        Self {
            store,
            checker,
            receiver,
            limits,
            now,
            left: Arc::new(Left::new(limits)),
            envelope: None,
            peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        }
    }
}

impl<'c, S: Store, R: Resolver, C: Clock> Messages for Authenticating<'c, S, R, C> {
    type Message = Authenticated<'c, S::Message, R, C>;

    async fn mail(&mut self, peer: IpAddr, hello: &[u8], sender: &[u8]) {
        self.envelope = None;
        self.peer = peer;
        let (Ok(name), Ok(sender)) = (str::from_utf8(hello), str::from_utf8(sender)) else {
            return;
        };
        let envelope = inkfold_authcheck::Envelope {
            client: peer,
            helo: name,
            sender,
            receiver: &self.receiver,
        };
        let limits = self.left.cap(self.limits);
        let checked = self.checker.check_envelope(envelope, limits).await;
        self.left.spend(Used::default(), checked.used());
        self.envelope = Some(checked);
    }

    async fn begin(&mut self, envelope: Envelope) -> Self::Message {
        let check = self.envelope.take().map(|envelope| Check {
            at_mail: envelope.used(),
            message: self.checker.start_message(envelope, (self.now)()),
            left: Arc::clone(&self.left),
        });
        Authenticated {
            stored: self.store.begin(envelope, self.peer).await,
            check,
        }
    }
}

/// A message on its way through the checks and into the store.
pub struct Authenticated<'c, M, R, C> {
    stored: M,
    check: Option<Check<'c, R, C>>,
}

struct Check<'c, R, C> {
    message: MessageCheck<'c, R, C>,
    /// What `MAIL` used. It is off the session's already.
    at_mail: Used,
    left: Arc<Left>,
}

impl<M: Stored, R: Resolver, C: Clock> Message for Authenticated<'_, M, R, C> {
    async fn piece(&mut self, bytes: &[u8]) -> Option<Outcome> {
        if let Some(check) = &mut self.check {
            check.message.write(bytes);
        }
        self.stored.piece(bytes).await
    }

    async fn end(self) -> Outcome {
        let end_of_data = Instant::now();
        let authentication = match self.check {
            None => Authentication::NotChecked,
            Some(check) => {
                let results = check.message.finish().await;
                // `used` counts from `MAIL` on.
                check.left.spend(check.at_mail, results.used);
                Authentication::Checked(Box::new(results))
            }
        };
        self.stored.end(authentication, end_of_data).await
    }
}

#[cfg(test)]
mod tests;
