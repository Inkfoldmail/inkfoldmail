//! One attempt for the recipients of one domain: the policy state, the walk, the connects, the dialogue and one
//! outcome for each place (card T24f2a).
//!
//! The only caller of `transact` and of `connect::mail` (a guard in `xtask` holds it). Nothing here logs, and no
//! `Debug` text, error or tally has a domain, a host name or an address (INV-7).

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::Duration;

use inkfold_mta::hosts::{self, NoHost, Own, Resolver, Walk};
use inkfold_mta::queue::Outcome;
use inkfold_mta::sts_cache::{Cache, Counted, State};
use inkfold_mta::{TlsRequirement, TlsaRecords, tls_requirement};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use crate::client::{
    Cause, Extension, Limits, Sent, Step, Stream, Tls, Transaction, Unfit, check, transact,
};
use crate::connect::{self, MailStream, NoConnection};
use crate::outcome::{HostFailure, Unfitness, Verdict, after_hosts, unfit, verdict};
use crate::{fetch, tls};

#[cfg(test)]
mod tests;

/// SCR-109, section 6: "All lookups and the policy fetch of one attempt, before the first connect | 3 minutes".
pub const BEFORE_THE_FIRST_CONNECT: Duration = Duration::from_secs(180);
/// SCR-109, section 6: "Finding a host in one attempt … | 10 minutes, all hosts together".
pub const FINDING_A_HOST: Duration = Duration::from_secs(600);

const BLOCK: NonZeroUsize = match NonZeroUsize::new(65_536) {
    Some(bytes) => bytes,
    None => NonZeroUsize::MIN,
};

/// SCR-109, section 6, the rows "SMTP waits", "TLS handshake", "One block of the message" and "One reply".
pub const LIMITS: Limits = Limits {
    greeting: Duration::from_secs(300),
    ehlo: Duration::from_secs(300),
    starttls: Duration::from_secs(120),
    handshake: Duration::from_secs(60),
    mail: Duration::from_secs(300),
    rcpt: Duration::from_secs(300),
    data: Duration::from_secs(120),
    block: Duration::from_secs(180),
    quit: Duration::from_secs(30),
    block_bytes: BLOCK,
    reply_bytes: 65_536,
    reply_lines: 100,
};

/// What does not change between two attempts. No `Debug`.
pub struct Outside<'a, R> {
    pub resolver: &'a R,
    pub own: Own<'a>,
    /// The name of this install, for `EHLO`.
    pub name: &'a [u8],
    pub tls: &'a tls::Client,
    pub cache: &'a Mutex<Cache>,
    /// The time since the start of the process, on a clock that never goes back.
    pub now: &'a (dyn Fn() -> Duration + Sync),
}

/// One signed message and the recipients of one domain. No `Debug`: it holds addresses.
pub struct Mailing<'a> {
    /// The recipient domain as it goes on the wire: ASCII, and not a domain of this install.
    pub domain: &'a str,
    pub sender: &'a [u8],
    /// The place in the queue and the address, in the order of `of_one_domain`. The places are distinct.
    pub recipients: &'a [(u8, &'a [u8])],
    /// The two pieces of `Question::signed`.
    pub message: [&'a [u8]; 2],
    pub needs_smtputf8: bool,
}

/// The caller's two writes.
pub trait Journal {
    /// `Line::BeforeDot(places)`, appended and synced on a thread of its own, and awaited. `Go` only when it is there.
    fn before_dot(&mut self, places: &[u8]) -> impl Future<Output = Step>;
    /// `Fact::Attempted` at the present age with these results: appended, synced, and applied to the queue.
    fn attempted(&mut self, results: &[(u8, Outcome)])
    -> impl Future<Output = Result<(), Stopped>>;
}

/// The journal took a line not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stopped;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// Every place has one outcome, and the journal took each.
    Done,
    /// The journal took a line not, or said `Stop`. Nothing more was recorded, and no connection is open.
    Stopped,
    /// Our own name is unfit for `EHLO`. Nothing was recorded: tell the operator.
    Install,
    /// A call without a place, or with a domain that is not ASCII. Nothing was recorded.
    Caller,
}

/// What the caller counts. Plain numbers; no field names a domain, a host or an address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub policy: Counted,
    pub aliases: usize,
    pub without_public_address: usize,
    pub not_public: usize,
    pub connect_failed: usize,
    pub connect_timed_out: usize,
    pub lookups_out_of_time: bool,
    pub hosts_out_of_time: bool,
    pub second_calls: usize,
    /// Dialogues in which a recipient got no answer because of a fault: no reply, or none after the final dot.
    pub faults: usize,
}

impl Tally {
    fn count(&mut self, error: NoConnection) {
        let count = match error {
            NoConnection::NotPublic => &mut self.not_public,
            NoConnection::Failed => &mut self.connect_failed,
            NoConnection::TimedOut => &mut self.connect_timed_out,
        };
        *count += 1;
    }
}

/// One attempt. Every place gets exactly one outcome through `journal`, before the next connection is made.
pub async fn attempt<R: Resolver>(
    outside: &Outside<'_, R>,
    mailing: &Mailing<'_>,
    journal: &mut impl Journal,
    random: impl FnMut() -> u64,
) -> (Ended, Tally) {
    let settle = || {
        fetch::settle(
            outside.resolver,
            mailing.domain,
            outside.own.addresses,
            outside.tls,
            outside.cache,
            outside.now,
        )
    };
    let open = TcpStream::connect;
    attempt_by(outside, mailing, journal, random, open, settle).await
}

/// [`attempt`] with the opener of the socket and the settling of the policy state as arguments: no test can reach
/// the network.
async fn attempt_by<R: Resolver, S: Stream, F: Future<Output = io::Result<S>>>(
    outside: &Outside<'_, R>,
    mailing: &Mailing<'_>,
    journal: &mut impl Journal,
    random: impl FnMut() -> u64,
    open: impl Fn(SocketAddr) -> F,
    settle: impl AsyncFnOnce() -> (State, Counted),
) -> (Ended, Tally) {
    let mut run = Run {
        outside,
        mailing,
        journal,
        tally: Tally::default(),
        open: Vec::new(),
        finals: Vec::new(),
    };
    let ended = match run.go(random, open, settle).await {
        Ok(()) => Ended::Done,
        Err(ended) => ended,
    };
    (ended, run.tally)
}

/// A place without an outcome in this attempt.
struct Place<'a> {
    /// Where it stands in `Mailing::recipients`.
    at: usize,
    number: u8,
    address: &'a [u8],
    /// The MX preference and the failure of each host, in the order tried.
    tried: Vec<(u16, HostFailure)>,
}

/// What the walk and the connects of one attempt share.
struct Hosts<'a> {
    requirement: TlsRequirement,
    state: &'a State,
    /// The host of the open step, as the walk gave it.
    name: &'a str,
    preference: u16,
    best: Option<u16>,
    address: IpAddr,
    /// The end of the 10 minutes.
    end: Instant,
}

struct Run<'r, 'a, R, J> {
    outside: &'r Outside<'a, R>,
    mailing: &'r Mailing<'a>,
    journal: &'r mut J,
    tally: Tally,
    open: Vec<Place<'a>>,
    /// The outcomes that the journal has not yet got.
    finals: Vec<(u8, Outcome)>,
}

impl<'a, R: Resolver, J: Journal> Run<'_, 'a, R, J> {
    async fn go<S: Stream, F: Future<Output = io::Result<S>>>(
        &mut self,
        random: impl FnMut() -> u64,
        open: impl Fn(SocketAddr) -> F,
        settle: impl AsyncFnOnce() -> (State, Counted),
    ) -> Result<(), Ended> {
        let mailing = self.mailing;
        if mailing.recipients.is_empty() || !mailing.domain.is_ascii() {
            return Err(Ended::Caller);
        }
        self.open = mailing
            .recipients
            .iter()
            .enumerate()
            .map(|(at, &(number, address))| Place {
                at,
                number,
                address,
                tried: Vec::new(),
            })
            .collect();
        self.unfit()?;
        self.record().await?;
        if self.open.is_empty() {
            return Ok(());
        }

        let first = Instant::now() + BEFORE_THE_FIRST_CONNECT;
        let Ok((state, counted)) = timeout_at(first, settle()).await else {
            return self.out_of_lookup_time().await;
        };
        self.tally.policy = counted;
        let requirement = tls_requirement(state.enforce(), TlsaRecords::NotAsked);
        let (resolver, own) = (self.outside.resolver, self.outside.own);
        let walk = hosts::walk(resolver, mailing.domain, own, state.policy(), random);
        let mut walk = match timeout_at(first, walk).await {
            Ok(Ok(walk)) => walk,
            Ok(Err(reason)) => return self.end(reason, None).await,
            Err(_) => return self.out_of_lookup_time().await,
        };
        let walked = self
            .walk(&mut walk, &state, requirement, first, &open)
            .await;
        self.tally.aliases = walk.aliases();
        self.tally.without_public_address = walk.without_public_address();
        walked
    }

    /// Step 2: what cannot be sent at all is found before any lookup.
    fn unfit(&mut self) -> Result<(), Ended> {
        while !self.open.is_empty() {
            let addresses: Vec<&[u8]> = self.open.iter().map(|place| place.address).collect();
            let Err(error) = check(&self.transaction(&addresses, Tls::Required)) else {
                return Ok(());
            };
            match unfit(error) {
                // `check` gives a place of the slice that it was given.
                Unfitness::ForThis(place) if place < self.open.len() => {
                    let place = self.open.remove(place);
                    self.finals.push((place.number, Outcome::Failed(None)));
                }
                Unfitness::ForAll => {
                    let all = self.open.drain(..);
                    self.finals
                        .extend(all.map(|place| (place.number, Outcome::Failed(None))));
                }
                Unfitness::Install => return Err(Ended::Install),
                Unfitness::ForThis(_) | Unfitness::Caller => return Err(Ended::Caller),
            }
        }
        Ok(())
    }

    fn transaction<'t>(&self, recipients: &'t [&'t [u8]], tls: Tls) -> Transaction<'t>
    where
        'a: 't,
    {
        Transaction {
            name: self.outside.name,
            sender: self.mailing.sender,
            recipients,
            message: self.mailing.message,
            needs_smtputf8: self.mailing.needs_smtputf8,
            tls,
        }
    }

    /// Steps 7 to 13.
    async fn walk<S: Stream, F: Future<Output = io::Result<S>>>(
        &mut self,
        walk: &mut Walk<'_>,
        state: &State,
        requirement: TlsRequirement,
        first: Instant,
        open: &impl Fn(SocketAddr) -> F,
    ) -> Result<(), Ended> {
        // The end of the 10 minutes, from the first connect on.
        let mut end: Option<Instant> = None;
        let mut name = String::new();
        let mut preference = 0;
        loop {
            match walk.next_step() {
                hosts::Step::LookUp(host) => {
                    host.clone_into(&mut name);
                    preference = walk.preference().unwrap_or_default();
                    let lookup = hosts::look_up_host(self.outside.resolver, &name);
                    match timeout_at(end.unwrap_or(first), lookup).await {
                        Ok(answer) => walk.looked_up(&answer),
                        Err(_) if end.is_none() => return self.out_of_lookup_time().await,
                        Err(_) => {
                            self.tally.hosts_out_of_time = true;
                            walk.out_of_time();
                        }
                    }
                }
                hosts::Step::Connect(address) => {
                    if end.is_some_and(|end| Instant::now() >= end) {
                        self.tally.hosts_out_of_time = true;
                        walk.out_of_time();
                        continue;
                    }
                    walk.connecting();
                    let hosts = Hosts {
                        requirement,
                        state,
                        name: &name,
                        preference,
                        best: walk.best(),
                        address,
                        end: *end.get_or_insert_with(|| Instant::now() + FINDING_A_HOST),
                    };
                    self.host(&hosts, open).await?;
                    if self.open.is_empty() {
                        return Ok(());
                    }
                }
                hosts::Step::End(reason) => return self.end(reason, walk.best()).await,
            }
        }
    }

    /// One address: the connect, the dialogue, a second one at most, and the record (steps 9 to 12).
    async fn host<S: Stream, F: Future<Output = io::Result<S>>>(
        &mut self,
        hosts: &Hosts<'_>,
        open: &impl Fn(SocketAddr) -> F,
    ) -> Result<(), Ended> {
        let own = self.outside.own.addresses;
        let mut call = std::mem::take(&mut self.open);
        let mut second = false;
        loop {
            let stream = match connect::mail_by(hosts.address, own, hosts.state, open).await {
                Ok(stream) => stream,
                Err(error) => {
                    self.tally.count(error);
                    skip(&mut call, hosts.preference);
                    self.open.append(&mut call);
                    break;
                }
            };
            let (sent, named) = self.dialogue(stream, hosts, &call).await?;
            self.tally.faults += usize::from(is_fault(&sent));
            let mut judged = results_of(&sent, &named, second, hosts.preference, hosts.best, call);
            self.finals.append(&mut judged.finals);
            self.open.append(&mut judged.open);
            if judged.again.is_empty() {
                break;
            }
            call = judged.again;
            // No connect is started once the 10 minutes are over.
            if Instant::now() >= hosts.end {
                skip(&mut call, hosts.preference);
                self.open.append(&mut call);
                break;
            }
            second = true;
            self.tally.second_calls += 1;
        }
        self.open.sort_unstable_by_key(|place| place.at);
        self.record().await
    }

    /// The one call of `transact`: its stream is a connection on port 25 and nothing else. No wait and no `select`
    /// stands around it. Gives the results and the places of the call that the line before the dot names.
    async fn dialogue<S: Stream>(
        &mut self,
        stream: MailStream<S>,
        hosts: &Hosts<'_>,
        call: &[Place<'a>],
    ) -> Result<(Vec<Sent>, Vec<usize>), Ended> {
        let addresses: Vec<&[u8]> = call.iter().map(|place| place.address).collect();
        let transaction = self.transaction(&addresses, tls_of(hosts.requirement));
        let limits = cut(hosts.end.saturating_duration_since(Instant::now()));
        let client = self.outside.tls;
        let journal = &mut *self.journal;
        let mut named = Vec::new();
        let mut stopped = false;
        let sent = transact(
            &transaction,
            &limits,
            stream,
            async |stream| client.shake(hosts.requirement, hosts.name, stream).await,
            async |places: Vec<usize>| {
                let numbers: Vec<u8> = places
                    .iter()
                    .filter_map(|&place| call.get(place).map(|place| place.number))
                    .collect();
                let step = journal.before_dot(&numbers).await;
                match step {
                    Step::Go => named = places,
                    Step::Stop => stopped = true,
                }
                step
            },
        )
        .await;
        match sent {
            _ if stopped => Err(Ended::Stopped),
            Ok(sent) => Ok((sent, named)),
            // Step 2 asked the same check of all of these places.
            Err(
                Unfit::Name
                | Unfit::NoRecipient
                | Unfit::Sender
                | Unfit::Recipient(_)
                | Unfit::Message,
            ) => Err(Ended::Caller),
        }
    }

    /// The walk has ended, or never began: every open place gets the outcome of the reason.
    async fn end(&mut self, reason: NoHost, best: Option<u16>) -> Result<(), Ended> {
        let open = self.open.drain(..);
        self.finals
            .extend(open.map(|place| (place.number, at_the_end(reason, &place.tried, best))));
        self.record().await
    }

    /// The 3 minutes are over before the first connect.
    async fn out_of_lookup_time(&mut self) -> Result<(), Ended> {
        self.tally.lookups_out_of_time = true;
        let open = self.open.drain(..);
        self.finals
            .extend(open.map(|place| (place.number, Outcome::Deferred(None))));
        self.record().await
    }

    async fn record(&mut self) -> Result<(), Ended> {
        if self.finals.is_empty() {
            return Ok(());
        }
        let taken = self.journal.attempted(&self.finals).await;
        self.finals.clear();
        taken.map_err(|Stopped| Ended::Stopped)
    }
}

/// A host to which no connection was made is an entry of every place that it was for.
fn skip(places: &mut [Place<'_>], preference: u16) {
    for place in places {
        place.tried.push((preference, HostFailure::Temporary(None)));
    }
}

/// What one call of `transact` leaves.
struct Judged<'a> {
    finals: Vec<(u8, Outcome)>,
    open: Vec<Place<'a>>,
    /// To be asked again at the same address, over a new connection.
    again: Vec<Place<'a>>,
}

/// Step 11, without I/O. `sent` stands in the order of `call`. `named` are the places of the call that the line
/// before the dot names: none of them gets a further host.
fn results_of<'a>(
    sent: &[Sent],
    named: &[usize],
    second: bool,
    preference: u16,
    best: Option<u16>,
    call: Vec<Place<'a>>,
) -> Judged<'a> {
    let others_lack_it = sent
        .iter()
        .any(|sent| matches!(sent, Sent::Lacks(Extension::SmtpUtf8, Cause::ThisRecipient)));
    let mut judged = Judged {
        finals: Vec::new(),
        open: Vec::new(),
        again: Vec::new(),
    };
    for (index, (mut place, sent)) in call.into_iter().zip(sent).enumerate() {
        let dot_line = named.contains(&index);
        let mut last = |mut place: Place<'a>, failure| {
            place.tried.push((preference, failure));
            let outcome = over_hosts(&place.tried, best);
            judged.finals.push((place.number, outcome));
        };
        match verdict(sent, others_lack_it, dot_line) {
            Verdict::Record(outcome) => judged.finals.push((place.number, outcome)),
            Verdict::LastHost(failure) => last(place, failure),
            // Neither can occur for a named place; the line before the dot has to get its result all the same.
            Verdict::NextHost(failure) if dot_line => last(place, failure),
            Verdict::Again if dot_line => last(place, HostFailure::Temporary(None)),
            Verdict::NextHost(failure) => {
                place.tried.push((preference, failure));
                judged.open.push(place);
            }
            Verdict::Again if second => {
                skip(std::slice::from_mut(&mut place), preference);
                judged.open.push(place);
            }
            Verdict::Again => judged.again.push(place),
        }
    }
    judged
}

/// `after_hosts` with the best host of the walk as one that failed for now, behind all that was tried: the walk
/// passes some hosts over without a word, and a refusal of a worse one must not bounce then (SCR-127).
fn over_hosts(tried: &[(u16, HostFailure)], best: Option<u16>) -> Outcome {
    let best = best.map(|best| (best, HostFailure::Temporary(None)));
    let all: Vec<_> = tried.iter().copied().chain(best).collect();
    after_hosts(&all)
}

/// The table "The ends" of the card.
fn at_the_end(reason: NoHost, tried: &[(u16, HostFailure)], best: Option<u16>) -> Outcome {
    match reason {
        NoHost::AddressLiteral | NoHost::NoSuchDomain | NoHost::NullMx => Outcome::Failed(None),
        NoHost::OwnHost | NoHost::NoAddresses if tried.is_empty() => Outcome::Failed(None),
        NoHost::OwnHost | NoHost::NoAddresses | NoHost::MxLookupFailed | NoHost::NoneLeft => {
            over_hosts(tried, best)
        }
    }
}

/// `plan/status/T24b.md`, duty 2.
const fn tls_of(requirement: TlsRequirement) -> Tls {
    match requirement {
        TlsRequirement::Pkix
        | TlsRequirement::Dane
        | TlsRequirement::DaneAndPkix
        | TlsRequirement::Unauthenticated => Tls::Required,
        TlsRequirement::Opportunistic => Tls::IfOffered,
    }
}

/// [`LIMITS`] with the waits of the opening cut to what is left of the 10 minutes.
fn cut(left: Duration) -> Limits {
    Limits {
        greeting: LIMITS.greeting.min(left),
        ehlo: LIMITS.ehlo.min(left),
        starttls: LIMITS.starttls.min(left),
        handshake: LIMITS.handshake.min(left),
        ..LIMITS
    }
}

/// Whether a recipient got no answer because of a fault. `Later` without a code at `MAIL` beside a recipient that
/// lacks an extension is the client's own stop.
fn is_fault(sent: &[Sent]) -> bool {
    let lacks = sent.iter().any(|sent| matches!(sent, Sent::Lacks(..)));
    sent.iter().any(|sent| match sent {
        Sent::Unanswered => true,
        Sent::Later(_, None) => !lacks,
        Sent::Delivered(_)
        | Sent::Refused(..)
        | Sent::Later(_, Some(_))
        | Sent::NoTls(_)
        | Sent::Lacks(..) => false,
    })
}
