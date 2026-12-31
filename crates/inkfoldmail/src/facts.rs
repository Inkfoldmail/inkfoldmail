//! The facts, and the questions that give them. Every answer is hostile (INV-5).

use crate::options::{DomainName, Options, Web};
use inkfold_authcheck::{
    Answer, Checker, Clock, DmarcResult, Envelope, Limits, Policy, Question, Records, Resolver,
    SelfTestFailed, SpfResult, Stop,
};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

// The limits of card T44a, all in this place. The spec gives none.

/// An eleventh makes the fact [`Missing::Limit`].
const MX_HOSTS: usize = 10;
/// The names of one address. RFC 8601, section 3, gives this number as an example.
const NAMES: usize = 10;
/// One try of the resolver.
pub(crate) const TRY_TIME: Duration = Duration::from_secs(2);
/// The tries after the first.
pub(crate) const RETRIES: usize = 1;
/// One question, retries included.
const QUESTION_TIME: Duration = Duration::from_secs(5);
/// The whole run.
const RUN_TIME: Duration = Duration::from_secs(120);
/// For each SPF check, and the DMARC check that follows one.
const CHECK: Limits = Limits {
    queries: 200,
    signatures: 0,
    query_time: QUESTION_TIME,
    total_time: RUN_TIME,
    answer_bytes: 65_536,
    answer_records: 100,
    // The operator's own domain, so far above what mail needs (card T10c, OP-29).
    all_answers: 1_048_576,
    header_bytes: 512,
    from_bytes: 512,
};

/// Why a fact is missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Missing {
    /// It was asked and got no usable answer, or the time was over.
    NoAnswer,
    /// A limit on a number was reached: trying again changes nothing.
    Limit,
    /// The block list did not answer for its test addresses as it must.
    BadList,
    /// The operator gave nothing to ask about.
    NotGiven,
}

pub(crate) type Fact<T> = Result<T, Missing>;

/// What DNS says about the domain and the edge.
#[derive(Clone)]
pub(crate) struct Facts {
    /// The addresses of each MX host.
    pub(crate) mx: Fact<Vec<Vec<IpAddr>>>,
    /// The addresses of all names of the edge's IPv4 address: L of RFC 8601, section 3.
    pub(crate) reverse_ipv4: Fact<Vec<IpAddr>>,
    pub(crate) reverse_ipv6: Fact<Vec<IpAddr>>,
    /// SPF says `pass` for every address of the edge.
    pub(crate) spf: Fact<bool>,
    /// A DMARC policy record was found.
    pub(crate) dmarc: Fact<bool>,
    /// The edge is listed: Spamhaus ZEN, Barracuda, `SpamCop`.
    pub(crate) listed: [Fact<bool>; 3],
}

/// What DNS says about the web name.
pub(crate) struct WebFacts {
    /// All of its IPv4 and IPv6 addresses.
    pub(crate) addresses: Fact<Vec<IpAddr>>,
    /// The relevant CAA set of RFC 8659, section 3, and the name it was found at.
    pub(crate) caa: Fact<Option<(String, Vec<CaaRecord>)>>,
}

/// The issuer critical flag, the tag and the value, as they came.
pub(crate) type CaaRecord = (bool, String, Vec<u8>);

/// The resolver and the clock for one run. Once its time is over, nothing is asked.
struct Run<'a, R, C> {
    resolver: &'a R,
    clock: &'a C,
    end: Duration,
}

impl<R: Resolver, C: Clock> Resolver for &Run<'_, R, C> {
    async fn resolve(&self, question: Question<'_>, limit: Duration) -> Answer {
        let left = self.end.saturating_sub(self.clock.now());
        if left.is_zero() {
            return Answer::NoAnswer;
        }
        self.resolver.resolve(question, limit.min(left)).await
    }
}

impl<R: Resolver, C: Clock> Clock for &Run<'_, R, C> {
    fn now(&self) -> Duration {
        self.clock.now()
    }
}

/// Asks everything, one question after another.
///
/// # Errors
///
/// When the SPF and DMARC checks cannot run in this build. Nothing was asked then.
pub(crate) async fn gather<R: Resolver, C: Clock>(
    options: &Options,
    resolver: &R,
    clock: &C,
) -> Result<Facts, SelfTestFailed> {
    let run = &Run {
        resolver,
        clock,
        end: clock.now() + RUN_TIME,
    };
    let checker = Checker::new(run, run)?;
    let mx = run.mx(&options.domain).await;
    let reverse_ipv4 = run.reverse(options.edge_ipv4.into()).await;
    let reverse_ipv6 = match options.edge_ipv6 {
        Some(address) => run.reverse(address.into()).await,
        None => Err(Missing::NotGiven),
    };
    let (spf, dmarc) = spf_and_dmarc(&checker, options).await;
    let edge = options.edge();
    let listed = [
        run.listed(options.dnsbl_zen.as_ref(), &edge).await,
        run.listed(options.dnsbl_barracuda.as_ref(), &edge).await,
        run.listed(options.dnsbl_spamcop.as_ref(), &edge).await,
    ];
    Ok(Facts {
        mx,
        reverse_ipv4,
        reverse_ipv6,
        spf,
        dmarc,
        listed,
    })
}

/// Asks what the web checks need.
pub(crate) async fn gather_web<R: Resolver, C: Clock>(
    web: &Web,
    resolver: &R,
    clock: &C,
) -> WebFacts {
    let run = Run {
        resolver,
        clock,
        end: clock.now() + RUN_TIME,
    };
    let name = absolute(web.name.as_str());
    let (ipv4, ipv6) = (run.ipv4(&name).await, run.ipv6(&name).await);
    let addresses = ipv4.and_then(|ipv4| Ok([ipv4, ipv6?].concat()));
    WebFacts {
        addresses,
        caa: run.caa(&web.name).await,
    }
}

impl<R: Resolver, C: Clock> Run<'_, R, C> {
    /// The records `pick` takes out of the answer. A name or type that does not exist has none.
    async fn ask<T>(
        &self,
        question: Question<'_>,
        pick: impl FnOnce(Records) -> Option<Vec<T>>,
    ) -> Fact<Vec<T>> {
        match self.resolve(question, QUESTION_TIME).await {
            Answer::Records(records) => pick(records).ok_or(Missing::NoAnswer),
            Answer::NoSuchName | Answer::NoData => Ok(Vec::new()),
            Answer::Temporary | Answer::NoAnswer => Err(Missing::NoAnswer),
        }
    }

    async fn ipv4(&self, name: &str) -> Fact<Vec<IpAddr>> {
        self.ask(Question::A(name), |records| match records {
            Records::A(found) => Some(found.into_iter().map(IpAddr::V4).collect()),
            _ => None,
        })
        .await
    }

    async fn ipv6(&self, name: &str) -> Fact<Vec<IpAddr>> {
        self.ask(Question::Aaaa(name), |records| match records {
            Records::Aaaa(found) => Some(found.into_iter().map(IpAddr::V6).collect()),
            _ => None,
        })
        .await
    }

    /// Climbs from the name up to, and not to, the root; the first set found counts. A lookup that fails
    /// ends the climb: the set below it is not known to be empty.
    async fn caa(&self, name: &DomainName) -> Fact<Option<(String, Vec<CaaRecord>)>> {
        let mut name = name.as_str();
        loop {
            let found = self
                .ask(Question::Caa(&absolute(name)), |records| match records {
                    Records::Caa(found) => Some(found),
                    _ => None,
                })
                .await?;
            if !found.is_empty() {
                return Ok(Some((name.to_owned(), found)));
            }
            match name.split_once('.') {
                Some((_, parent)) => name = parent,
                None => return Ok(None),
            }
        }
    }

    async fn mx(&self, domain: &DomainName) -> Fact<Vec<Vec<IpAddr>>> {
        let hosts = self
            .ask(
                Question::Mx(&absolute(domain.as_str())),
                |records| match records {
                    Records::Mx(found) => Some(found),
                    _ => None,
                },
            )
            .await?;
        if hosts.len() > MX_HOSTS {
            return Err(Missing::Limit);
        }
        let mut addresses = Vec::new();
        for (_, host) in hosts {
            let host = absolute(&host);
            if host == "." {
                addresses.push(Vec::new());
                continue;
            }
            let (ipv4, ipv6) = (self.ipv4(&host).await, self.ipv6(&host).await);
            addresses.push([ipv4?, ipv6?].concat());
        }
        Ok(addresses)
    }

    async fn reverse(&self, address: IpAddr) -> Fact<Vec<IpAddr>> {
        let names = self
            .ask(Question::Ptr(address), |records| match records {
                Records::Ptr(found) => Some(found),
                _ => None,
            })
            .await?;
        if names.len() > NAMES {
            return Err(Missing::Limit);
        }
        let mut addresses = Vec::new();
        for name in names {
            let name = absolute(&name);
            addresses.extend(match address {
                IpAddr::V4(_) => self.ipv4(&name).await?,
                IpAddr::V6(_) => self.ipv6(&name).await?,
            });
        }
        Ok(addresses)
    }

    /// RFC 5782. The list must first show that it answers us: a mistyped zone has no entry for anything,
    /// and would look like a clean result.
    async fn listed(&self, zone: Option<&DomainName>, edge: &[IpAddr]) -> Fact<bool> {
        let zone = zone.ok_or(Missing::NotGiven)?;
        let must_be_listed = self
            .has_entry(zone, Ipv4Addr::new(127, 0, 0, 2).into())
            .await;
        let must_not_be = self.has_entry(zone, Ipv4Addr::LOCALHOST.into()).await;
        if (must_be_listed?, must_not_be?) != (true, false) {
            return Err(Missing::BadList);
        }
        let mut listed = false;
        for &address in edge {
            // Any A record means listed, whatever its value (RFC 5782, section 6).
            listed |= self.has_entry(zone, address).await?;
        }
        Ok(listed)
    }

    async fn has_entry(&self, zone: &DomainName, address: IpAddr) -> Fact<bool> {
        let found = self.ipv4(&entry_name(zone, address)).await?;
        Ok(!found.is_empty())
    }
}

/// The name as a [`Question`] wants it: lower-case, with a final dot.
fn absolute(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    if name.ends_with('.') {
        name
    } else {
        name + "."
    }
}

/// The octets or the hex digits of the address, the last one first, and the zone.
fn entry_name(zone: &DomainName, address: IpAddr) -> String {
    let parts: Vec<String> = match address {
        IpAddr::V4(address) => address.octets().iter().map(u8::to_string).collect(),
        IpAddr::V6(address) => format!("{:032x}", address.to_bits())
            .chars()
            .map(String::from)
            .collect(),
    };
    let reversed: Vec<String> = parts.into_iter().rev().collect();
    format!("{}.{}.", reversed.join("."), zone.as_str())
}

/// DMARC goes through the walk of the message check, with a message that has only a `From` field.
async fn spf_and_dmarc<R: Resolver, C: Clock>(
    checker: &Checker<R, C>,
    options: &Options,
) -> (Fact<bool>, Fact<bool>) {
    let domain = options.domain.as_str();
    let sender = format!("postmaster@{domain}");
    let check = |client: IpAddr| {
        let envelope = Envelope {
            client,
            helo: domain,
            sender: &sender,
            receiver: domain,
        };
        checker.check_envelope(envelope, CHECK)
    };
    let ipv4 = check(options.edge_ipv4.into()).await;
    let mut spf = spf_fact(ipv4.spf().result);
    if let Some(address) = options.edge_ipv6 {
        spf = both(spf, spf_fact(check(address.into()).await.spf().result));
    }
    // Nothing is signed, so the time of day does not matter.
    let mut message = checker.start_message(ipv4, 0);
    message.write(format!("From: {sender}\r\n\r\n").as_bytes());
    let dmarc = message.finish().await.dmarc;
    (spf, dmarc_fact(dmarc.result, dmarc.in_effect))
}

/// Both hold. No answer to one outweighs whatever the other says.
pub(crate) fn both(one: Fact<bool>, other: Fact<bool>) -> Fact<bool> {
    match (one, other) {
        (Ok(one), Ok(other)) => Ok(one && other),
        (Err(Missing::NoAnswer), _) | (_, Err(Missing::NoAnswer)) => Err(Missing::NoAnswer),
        (Err(missing), _) | (_, Err(missing)) => Err(missing),
    }
}

pub(crate) fn spf_fact(result: SpfResult) -> Fact<bool> {
    match result {
        SpfResult::Pass => Ok(true),
        SpfResult::TempError => Err(Missing::NoAnswer),
        SpfResult::Stopped(stop) => Err(stopped(stop)),
        SpfResult::None
        | SpfResult::Neutral
        | SpfResult::Fail
        | SpfResult::SoftFail
        | SpfResult::PermError => Ok(false),
    }
}

/// Reads the policy in effect and not the published one, which also stands when a lookup lower in the walk
/// failed and the record found may be the wrong one.
pub(crate) fn dmarc_fact(result: DmarcResult, in_effect: Option<Policy>) -> Fact<bool> {
    match result {
        _ if in_effect.is_some() => Ok(true),
        DmarcResult::TempError => Err(Missing::NoAnswer),
        DmarcResult::Stopped(stop) => Err(stopped(stop)),
        DmarcResult::None
        | DmarcResult::Pass
        | DmarcResult::Fail
        | DmarcResult::PermError
        | DmarcResult::RefusedFrom => Ok(false),
    }
}

fn stopped(stop: Stop) -> Missing {
    match stop {
        Stop::Queries
        | Stop::AnswerSize
        | Stop::Signatures
        | Stop::HeaderBytes
        | Stop::FromBytes => Missing::Limit,
        Stop::Time | Stop::NoAnswer | Stop::Internal => Missing::NoAnswer,
    }
}
