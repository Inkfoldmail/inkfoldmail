//! Sender authentication (spec B5.1, card T12b1): SPF at `MAIL`, then DKIM, ARC and DMARC while the message
//! passes through to the store. It chooses no reply and refuses no message.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use inkfold_authcheck::{Checker, Clock, EnvelopeCheck, Limits, MessageCheck, Resolver, Results};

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
    // It counts every TXT record of a name, so a smaller one costs real domains their SPF result. Answers built for
    // it take a session to 2.7 MB, over the 1.5 MB in B1.3 (`plan/status/T12b1.md`).
    answer_bytes: 8_192,
    answer_records: 100,
    // Measured: at most 1.3 MB for a session, of the 1.5 MB in B1.3. Small fields take some 20 times their bytes
    // (`plan/status/T12b1.md`).
    header_bytes: 65_536,
    // One line of B5.1.
    from_bytes: 4_096,
};
/// The DNS queries of a session are this many times those of one message: B5.1 has "3 messages per session".
const SESSION_QUERIES: usize = 3;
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

    fn begin(&mut self, envelope: Envelope) -> impl Future<Output = Self::Message> + Send;
}

/// As [`Message`].
pub trait Stored: Send {
    fn piece(&mut self, bytes: &[u8]) -> impl Future<Output = ()> + Send;

    fn end(self, authentication: Authentication) -> impl Future<Output = Outcome> + Send;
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
    /// The queries that the session may still make. The message that is open takes its own off.
    queries: Arc<AtomicUsize>,
    /// Of the last `MAIL`. `None` if it was not checked.
    envelope: Option<EnvelopeCheck>,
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
            queries: Arc::new(limits.queries.saturating_mul(SESSION_QUERIES).into()),
            envelope: None,
        }
    }
}

impl<'c, S: Store, R: Resolver, C: Clock> Messages for Authenticating<'c, S, R, C> {
    type Message = Authenticated<'c, S::Message, R, C>;

    async fn mail(&mut self, peer: IpAddr, hello: &[u8], sender: &[u8]) {
        self.envelope = None;
        let (Ok(name), Ok(sender)) = (str::from_utf8(hello), str::from_utf8(sender)) else {
            return;
        };
        let envelope = inkfold_authcheck::Envelope {
            client: peer,
            helo: name,
            sender,
            receiver: &self.receiver,
        };
        let left = self.queries.load(Ordering::Relaxed);
        let limits = Limits {
            queries: self.limits.queries.min(left),
            ..self.limits
        };
        let checked = self.checker.check_envelope(envelope, limits).await;
        // Never more than `left`: it was the limit.
        self.queries
            .fetch_sub(checked.used().queries, Ordering::Relaxed);
        self.envelope = Some(checked);
    }

    async fn begin(&mut self, envelope: Envelope) -> Self::Message {
        let check = self.envelope.take().map(|envelope| Check {
            at_mail: envelope.used().queries,
            message: self.checker.start_message(envelope, (self.now)()),
            queries: Arc::clone(&self.queries),
        });
        Authenticated {
            stored: self.store.begin(envelope).await,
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
    /// The queries that `MAIL` made. They are off the session's already.
    at_mail: usize,
    /// Of the session.
    queries: Arc<AtomicUsize>,
}

impl<M: Stored, R: Resolver, C: Clock> Message for Authenticated<'_, M, R, C> {
    async fn piece(&mut self, bytes: &[u8]) {
        if let Some(check) = &mut self.check {
            check.message.write(bytes);
        }
        self.stored.piece(bytes).await;
    }

    async fn end(self) -> Outcome {
        let authentication = match self.check {
            None => Authentication::NotChecked,
            Some(check) => {
                let results = check.message.finish().await;
                // `used` counts from `MAIL` on.
                let more = results.used.queries.saturating_sub(check.at_mail);
                check.queries.fetch_sub(more, Ordering::Relaxed);
                Authentication::Checked(Box::new(results))
            }
        };
        self.stored.end(authentication).await
    }
}

#[cfg(test)]
mod tests;
