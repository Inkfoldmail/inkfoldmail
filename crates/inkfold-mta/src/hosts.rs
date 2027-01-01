//! The lookups of outgoing mail and the choice of host (card T23b3; SCR-109, sections 1, 5 and 6).
//!
//! [`walk`] asks for the MX records of the recipient domain and gives a [`Walk`], a pure value: it says what to look
//! up and where to connect, and is told what happened. It holds no clock and no socket, and writes no log line. No
//! `Debug` text of this module shows a domain, a host name or an address (INV-7).

use core::fmt;
use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::xfer::{DnsHandle, FirstAnswer, RetryDnsHandle};
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::{DnsRequestOptions, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::{NameServerPool, PoolContext, TlsConfig};

use crate::addresses::{Address, check};
use crate::sts::Policy;

// The limits of SCR-109, section 6, and of the card.
const MAX_ALIASES: usize = 8;
const MAX_MX: usize = 16;
const MAX_HOSTS_TRIED: usize = 5;
const MAX_HOST_ADDRESSES: usize = 4;
const MAX_CONNECTS: usize = 8;
const TXT_RECORDS: usize = 16;
const TXT_BYTES: usize = 4096;
/// One try of one DNS question, and how many tries it gets.
const TRY_TIME: Duration = Duration::from_secs(5);
const TRIES: u8 = 2;

/// One MX record.
#[derive(Clone, PartialEq, Eq)]
pub struct Mx {
    pub preference: u16,
    pub host: String,
}

impl fmt::Debug for Mx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mx({}, ..)", self.preference)
    }
}

/// One TXT record, as its strings.
pub type Txt = Vec<Vec<u8>>;

/// What one question gives.
#[derive(Clone, PartialEq, Eq)]
pub enum Answer<T> {
    Records(Vec<T>),
    /// The name exists and has no record of this type.
    NoRecords,
    NoSuchName,
    /// The name is a CNAME for this one.
    Alias(String),
    /// A timeout, an unreadable reply, SERVFAIL or another DNS error. Never the same as "nothing there".
    LookupError,
}

impl<T> fmt::Debug for Answer<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Records(records) => write!(f, "Records({})", records.len()),
            Self::NoRecords => f.write_str("NoRecords"),
            Self::NoSuchName => f.write_str("NoSuchName"),
            Self::Alias(_) => f.write_str("Alias(..)"),
            Self::LookupError => f.write_str("LookupError"),
        }
    }
}

impl<T> Answer<T> {
    fn records(&self) -> &[T] {
        match self {
            Self::Records(records) => records,
            _ => &[],
        }
    }
}

/// The four questions, each about one name. An implementation follows no alias: it says that there is one.
pub trait Resolver: Sync {
    fn mx(&self, name: &str) -> impl Future<Output = Answer<Mx>> + Send;
    fn a(&self, name: &str) -> impl Future<Output = Answer<Ipv4Addr>> + Send;
    fn aaaa(&self, name: &str) -> impl Future<Output = Answer<Ipv6Addr>> + Send;
    fn txt(&self, name: &str) -> impl Future<Output = Answer<Txt>> + Send;
}

/// Asks one DNS server, over UDP, and over TCP when an answer is cut short. It needs a Tokio runtime around it. It
/// reads no file of the host, keeps no answer, and reads no DNSSEC mark.
pub struct DnsResolver {
    client: RetryDnsHandle<NameServerPool<TokioRuntimeProvider>>,
    /// For one question, all its tries together.
    bound: Duration,
}

/// The resolver could not be set up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolverUnusable;

impl fmt::Display for ResolverUnusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the DNS resolver could not be set up")
    }
}

impl std::error::Error for ResolverUnusable {}

impl fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DnsResolver(..)")
    }
}

impl DnsResolver {
    /// `server` is the DNS server of the signed configuration.
    ///
    /// # Errors
    ///
    /// When the library refuses the settings.
    pub fn new(server: SocketAddr) -> Result<Self, ResolverUnusable> {
        Self::with_try_time(server, TRY_TIME)
    }

    fn with_try_time(server: SocketAddr, try_time: Duration) -> Result<Self, ResolverUnusable> {
        let connections =
            [ConnectionConfig::udp(), ConnectionConfig::tcp()].map(|mut connection| {
                connection.port = server.port();
                connection
            });
        let server = NameServerConfig::new(server.ip(), true, connections.into());
        let mut options = ResolverOpts::default();
        options.timeout = try_time;
        let tls = TlsConfig::new().map_err(|_| ResolverUnusable)?;
        let context = Arc::new(PoolContext::new(options, tls));
        let pool = NameServerPool::from_config([server], context, TokioRuntimeProvider::default());
        Ok(Self {
            client: RetryDnsHandle::new(pool, usize::from(TRIES - 1)),
            bound: try_time * u32::from(TRIES),
        })
    }

    async fn ask(&self, name: &str, kind: RecordType) -> Answer<RData> {
        let Ok(mut name) = Name::from_str_relaxed(name) else {
            return Answer::LookupError;
        };
        name.set_fqdn(true);
        let mut options = DnsRequestOptions::default();
        options.recursion_desired = true;
        let reply = self
            .client
            .lookup(Query::query(name.clone(), kind), options);
        match tokio::time::timeout(self.bound, reply.first_answer()).await {
            Ok(Ok(response)) if !response.truncation => {
                classify(&name, kind, response.response_code, &response.answers)
            }
            Ok(Err(NetError::Dns(DnsError::NoRecordsFound(nothing)))) => {
                match nothing.response_code {
                    ResponseCode::NoError => Answer::NoRecords,
                    ResponseCode::NXDomain => Answer::NoSuchName,
                    _ => Answer::LookupError,
                }
            }
            _ => Answer::LookupError,
        }
    }

    async fn typed<T>(
        &self,
        name: &str,
        kind: RecordType,
        pick: fn(RData) -> Option<T>,
    ) -> Answer<T> {
        match self.ask(name, kind).await {
            Answer::Records(records) => {
                Answer::Records(records.into_iter().filter_map(pick).collect())
            }
            Answer::NoRecords => Answer::NoRecords,
            Answer::NoSuchName => Answer::NoSuchName,
            Answer::Alias(target) => Answer::Alias(target),
            Answer::LookupError => Answer::LookupError,
        }
    }
}

/// What a reply says about `name`: an alias of it comes before everything, and only its own records count.
fn classify(
    name: &Name,
    kind: RecordType,
    code: ResponseCode,
    answers: &[Record],
) -> Answer<RData> {
    let own = || answers.iter().filter(|record| record.name == *name);
    let alias = own().find_map(|record| match &record.data {
        RData::CNAME(target) => Some(target.0.to_ascii()),
        _ => None,
    });
    if let Some(target) = alias {
        return Answer::Alias(target);
    }
    match code {
        ResponseCode::NoError => {
            let records: Vec<RData> = own()
                .filter(|record| record.record_type() == kind)
                .map(|record| record.data.clone())
                .collect();
            if records.is_empty() {
                Answer::NoRecords
            } else {
                Answer::Records(records)
            }
        }
        ResponseCode::NXDomain => Answer::NoSuchName,
        _ => Answer::LookupError,
    }
}

impl Resolver for DnsResolver {
    async fn mx(&self, name: &str) -> Answer<Mx> {
        self.typed(name, RecordType::MX, |data| match data {
            RData::MX(mx) => Some(Mx {
                preference: mx.preference,
                host: mx.exchange.to_ascii(),
            }),
            _ => None,
        })
        .await
    }

    async fn a(&self, name: &str) -> Answer<Ipv4Addr> {
        self.typed(name, RecordType::A, |data| match data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .await
    }

    async fn aaaa(&self, name: &str) -> Answer<Ipv6Addr> {
        self.typed(name, RecordType::AAAA, |data| match data {
            RData::AAAA(a) => Some(a.0),
            _ => None,
        })
        .await
    }

    async fn txt(&self, name: &str) -> Answer<Txt> {
        self.typed(name, RecordType::TXT, |data| match data {
            RData::TXT(txt) => Some(txt.txt_data.iter().map(|string| string.to_vec()).collect()),
            _ => None,
        })
        .await
    }
}

/// Follows an alias, [`MAX_ALIASES`] at most. A longer chain is a lookup error, so the result is never `Alias`.
async fn follow<T, F: Future<Output = Answer<T>>>(
    name: String,
    ask: impl Fn(String) -> F,
) -> Answer<T> {
    let mut name = name;
    for _ in 0..=MAX_ALIASES {
        match ask(name).await {
            Answer::Alias(target) => name = target,
            answer => return answer,
        }
    }
    Answer::LookupError
}

/// The names and addresses of this edge, from the signed configuration.
#[derive(Clone, Copy)]
pub struct Own<'a> {
    pub names: &'a [&'a str],
    pub addresses: &'a [IpAddr],
}

impl fmt::Debug for Own<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Own(..)")
    }
}

/// Why there is no host. The list is closed, and no reason carries a name or an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoHost {
    /// The domain is an address literal. Bounce at once.
    AddressLiteral,
    /// The MX lookup says that there is no such name. Bounce at once.
    NoSuchDomain,
    /// A null MX (RFC 7505). Bounce at once.
    NullMx,
    /// Only our own names or addresses are left, and nothing was tried. Bounce.
    OwnHost,
    /// Every host was passed over for having no address record or no public address. Bounce.
    NoAddresses,
    /// A lookup error on the MX question, too long a CNAME chain included. Delay.
    MxLookupFailed,
    /// Anything else. Delay: not sent, try again.
    NoneLeft,
}

fn bare(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

/// The hosts of the MX records, best first, and whether one of our names was taken out: steps 3 to 5 of the card.
fn order(
    mut records: Vec<Mx>,
    domain: &str,
    own_names: &[&str],
    mut random: impl FnMut() -> u64,
) -> Result<(Vec<Mx>, bool), NoHost> {
    if records.is_empty() {
        records.push(Mx {
            preference: 0,
            host: domain.to_owned(),
        });
    } else {
        // The root as a target says "no mail here"; beside other records it says nothing.
        records.retain(|mx| !bare(&mx.host).is_empty());
        if records.is_empty() {
            return Err(NoHost::NullMx);
        }
    }
    // RFC 5321, 5.1: equal preferences in random order.
    records.sort_by_cached_key(|mx| (mx.preference, random()));
    let ours = |mx: &&Mx| {
        own_names
            .iter()
            .any(|name| bare(name).eq_ignore_ascii_case(bare(&mx.host)))
    };
    let worst = records.iter().find(ours).map(|mx| mx.preference);
    if let Some(worst) = worst {
        records.retain(|mx| mx.preference < worst);
    }
    if records.is_empty() {
        return Err(NoHost::OwnHost);
    }
    records.truncate(MAX_MX);
    Ok((records, worst.is_some()))
}

/// Looks up the MX records of the recipient domain and gives the walk over its hosts.
///
/// The caller never passes a domain of this install (B5.4, E-11). `policy` is the policy of an `enforce` domain,
/// or none. `random` orders the hosts of equal preference.
///
/// # Errors
///
/// The reason why there is no host to walk over.
pub async fn walk<'a, R: Resolver>(
    resolver: &R,
    domain: &str,
    own: Own<'a>,
    policy: Option<&'a Policy>,
    random: impl FnMut() -> u64,
) -> Result<Walk<'a>, NoHost> {
    // RFC 5321, 4.1.3.
    if domain.starts_with('[') {
        return Err(NoHost::AddressLiteral);
    }
    let ask = |name: String| async move { resolver.mx(&name).await };
    let records = match follow(domain.to_owned(), ask).await {
        Answer::Records(records) => records,
        Answer::NoRecords => Vec::new(),
        Answer::NoSuchName => return Err(NoHost::NoSuchDomain),
        Answer::Alias(_) | Answer::LookupError => return Err(NoHost::MxLookupFailed),
    };
    let (hosts, own_removed) = order(records, domain, own.names, random)?;
    Ok(Walk {
        own: own.addresses,
        policy,
        hosts,
        own_removed,
        at: 0,
        asked: false,
        addresses: None,
        host_tried: false,
        tried: 0,
        connects: 0,
        aliases: 0,
        not_public: 0,
        delayed: None,
        end: None,
    })
}

/// The A and AAAA answers of one host.
#[derive(Clone, Debug)]
pub struct HostAnswer {
    a: Answer<Ipv4Addr>,
    aaaa: Answer<Ipv6Addr>,
}

/// Asks for both address records of a host. No alias is followed.
pub async fn look_up_host<R: Resolver>(resolver: &R, host: &str) -> HostAnswer {
    HostAnswer {
        a: resolver.a(host).await,
        aaaa: resolver.aaaa(host).await,
    }
}

/// The public addresses, taken in turn from the two families, A first; [`MAX_HOST_ADDRESSES`] at most.
fn usable(a: &[Ipv4Addr], aaaa: &[Ipv6Addr], own: &[IpAddr]) -> VecDeque<IpAddr> {
    let public = |address: &IpAddr| check(*address, own) == Address::Public;
    let mut a = a.iter().copied().map(IpAddr::V4).filter(public);
    let mut aaaa = aaaa.iter().copied().map(IpAddr::V6).filter(public);
    let mut addresses = VecDeque::new();
    loop {
        let (first, second) = (a.next(), aaaa.next());
        if first.is_none() && second.is_none() {
            break;
        }
        addresses.extend(first);
        addresses.extend(second);
    }
    addresses.truncate(MAX_HOST_ADDRESSES);
    addresses
}

/// What the caller does next.
#[derive(Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Step<'a> {
    /// Call [`look_up_host`] for this host and give the answer to [`Walk::looked_up`].
    LookUp(&'a str),
    /// Connect to this address, and to no name. Call [`Walk::connecting`] when the connect is started.
    Connect(IpAddr),
    End(NoHost),
}

impl fmt::Debug for Step<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LookUp(_) => f.write_str("LookUp(..)"),
            Self::Connect(_) => f.write_str("Connect(..)"),
            Self::End(reason) => write!(f, "End({reason:?})"),
        }
    }
}

/// The hosts of one attempt and how far it has come.
pub struct Walk<'a> {
    own: &'a [IpAddr],
    policy: Option<&'a Policy>,
    /// Best first.
    hosts: Vec<Mx>,
    /// One of our names was among the MX records.
    own_removed: bool,
    at: usize,
    /// A [`Step::LookUp`] was given and has no answer yet.
    asked: bool,
    /// Those of the host at `at` that are not connected to yet. None: it is not looked up.
    addresses: Option<VecDeque<IpAddr>>,
    host_tried: bool,
    tried: usize,
    connects: usize,
    aliases: usize,
    not_public: usize,
    /// The best preference at which a host was tried, was an alias, was in lookup error or was not allowed. With
    /// one, the end is no bounce, unless an own address removes that preference.
    delayed: Option<u16>,
    end: Option<NoHost>,
}

impl fmt::Debug for Walk<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Walk")
            .field("hosts", &self.hosts.len())
            .field("tried", &self.tried)
            .field("connects", &self.connects)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl Walk<'_> {
    /// The next step. It is the same until the caller tells what happened.
    pub fn next_step(&mut self) -> Step<'_> {
        loop {
            if let Some(reason) = self.end {
                return Step::End(reason);
            }
            if self.connects >= MAX_CONNECTS {
                self.end = Some(NoHost::NoneLeft);
            } else if let Some(addresses) = &self.addresses {
                if let Some(&address) = addresses.front() {
                    return Step::Connect(address);
                }
                self.pass();
            } else if self.tried >= MAX_HOSTS_TRIED {
                self.end = Some(NoHost::NoneLeft);
            } else if let Some(mx) = self.hosts.get(self.at) {
                // RFC 8461, 8.4: a host that the policy does not allow delays and never bounces.
                if self.policy.is_some_and(|policy| !policy.allows(&mx.host)) {
                    self.delay();
                    self.pass();
                } else {
                    break;
                }
            } else {
                self.end = Some(if self.delayed.is_some() {
                    NoHost::NoneLeft
                } else if self.own_removed {
                    NoHost::OwnHost
                } else {
                    NoHost::NoAddresses
                });
            }
        }
        let Some(mx) = self.hosts.get(self.at) else {
            return Step::End(NoHost::NoneLeft);
        };
        self.asked = true;
        Step::LookUp(&mx.host)
    }

    fn pass(&mut self) {
        self.at += 1;
        self.addresses = None;
    }

    /// The host at `at` gives a reason to try again later. The hosts come best first, so the first one stays.
    fn delay(&mut self) {
        let preference = self.hosts.get(self.at).map(|mx| mx.preference);
        self.delayed = self.delayed.or(preference);
    }

    /// The answer to the [`Step::LookUp`] that is open. Without one, nothing changes.
    pub fn looked_up(&mut self, answer: &HostAnswer) {
        let Some(preference) = self.hosts.get(self.at).map(|mx| mx.preference) else {
            return;
        };
        // Only an asked host has passed the policy.
        if !std::mem::take(&mut self.asked) || self.end.is_some() {
            return;
        }
        let (a, aaaa) = (answer.a.records(), answer.aaaa.records());
        let mut all = a
            .iter()
            .copied()
            .map(IpAddr::V4)
            .chain(aaaa.iter().copied().map(IpAddr::V6));
        // All answered addresses are looked at, also beside a lookup error and beyond the 4 that are kept.
        if all
            .clone()
            .any(|address| check(address, self.own) == Address::Own)
        {
            // RFC 5321, 5.1: this host and every host of the same or a worse preference go, so nothing is left to
            // walk. What was wrong with a better host still delays.
            let better = self.delayed.is_some_and(|delayed| delayed < preference);
            self.end = Some(if self.tried > 0 || better {
                NoHost::NoneLeft
            } else {
                NoHost::OwnHost
            });
        } else if matches!(answer.a, Answer::Alias(_)) || matches!(answer.aaaa, Answer::Alias(_)) {
            self.aliases += 1;
            self.delay();
            self.pass();
        } else if answer.a == Answer::LookupError || answer.aaaa == Answer::LookupError {
            self.delay();
            self.pass();
        } else {
            let addresses = usable(a, aaaa, self.own);
            if addresses.is_empty() {
                self.not_public += usize::from(all.next().is_some());
                self.pass();
            } else {
                self.addresses = Some(addresses);
                self.host_tried = false;
            }
        }
    }

    /// The connect to the address of the open [`Step::Connect`] was started: its host counts as tried.
    pub fn connecting(&mut self) {
        let addresses = self.addresses.as_mut().filter(|_| self.end.is_none());
        if addresses.and_then(VecDeque::pop_front).is_some() {
            self.connects += 1;
            self.tried += usize::from(!self.host_tried);
            self.host_tried = true;
            self.delay();
        }
    }

    /// The caller's time for this attempt is over.
    pub fn out_of_time(&mut self) {
        self.end.get_or_insert(NoHost::NoneLeft);
    }

    /// The MX preference of the host that the open step is about. `None` before the first step and after the end.
    #[must_use]
    pub fn preference(&self) -> Option<u16> {
        let open = self.end.is_none() && (self.asked || self.addresses.is_some());
        self.hosts
            .get(self.at)
            .filter(|_| open)
            .map(|mx| mx.preference)
    }

    /// The MX preference of the best host of the walk, the first of its list.
    #[must_use]
    pub fn best(&self) -> Option<u16> {
        self.hosts.first().map(|mx| mx.preference)
    }

    /// How many hosts were passed over as aliases.
    #[must_use]
    pub const fn aliases(&self) -> usize {
        self.aliases
    }

    /// How many hosts were passed over because every address of theirs was not public.
    #[must_use]
    pub const fn without_public_address(&self) -> usize {
        self.not_public
    }
}

/// The TXT records at `_mta-sts.<domain>`, for [`crate::sts::read_txt`].
#[derive(Clone, PartialEq, Eq)]
pub enum PolicyTxt {
    Records(Vec<Txt>),
    None,
    LookupError,
}

impl fmt::Debug for PolicyTxt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Records(records) => write!(f, "Records({})", records.len()),
            Self::None => f.write_str("None"),
            Self::LookupError => f.write_str("LookupError"),
        }
    }
}

/// What the TXT records of one answer may still take.
struct Budget {
    records: usize,
    bytes: usize,
}

impl Budget {
    fn charge(&mut self, record: &Txt) -> Option<()> {
        self.records = self.records.checked_sub(1)?;
        for string in record {
            self.bytes = self.bytes.checked_sub(string.len())?;
        }
        Some(())
    }
}

/// Asks for the MTA-STS record of a domain. A CNAME is followed, 8 at most. More than 16 records, or more than
/// 4,096 bytes of strings, is a lookup error.
pub async fn policy_txt<R: Resolver>(resolver: &R, domain: &str) -> PolicyTxt {
    let ask = |name: String| async move { resolver.txt(&name).await };
    match follow(format!("_mta-sts.{domain}"), ask).await {
        Answer::Records(records) => {
            let mut budget = Budget {
                records: TXT_RECORDS,
                bytes: TXT_BYTES,
            };
            if !records.iter().all(|record| budget.charge(record).is_some()) {
                PolicyTxt::LookupError
            } else if records.is_empty() {
                PolicyTxt::None
            } else {
                PolicyTxt::Records(records)
            }
        }
        Answer::NoRecords | Answer::NoSuchName => PolicyTxt::None,
        Answer::Alias(_) | Answer::LookupError => PolicyTxt::LookupError,
    }
}

/// The checked addresses of `mta-sts.<domain>`, in the order to try them. The certificate name and SNI stay
/// `mta-sts.<domain>`.
#[derive(Clone, PartialEq, Eq)]
pub struct PolicyHost(Vec<IpAddr>);

impl fmt::Debug for PolicyHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PolicyHost({})", self.0.len())
    }
}

impl PolicyHost {
    #[must_use]
    pub fn addresses(&self) -> &[IpAddr] {
        &self.0
    }
}

/// Looks up the policy host of a domain. A CNAME is followed, 8 at most; only public addresses are kept, not our
/// own, up to 4. `None` (a lookup error, or no address left) means "could not be fetched".
pub async fn policy_host<R: Resolver>(
    resolver: &R,
    domain: &str,
    own: &[IpAddr],
) -> Option<PolicyHost> {
    let name = format!("mta-sts.{domain}");
    let ask = |name: String| async move { resolver.a(&name).await };
    let a = follow(name.clone(), ask).await;
    let ask = |name: String| async move { resolver.aaaa(&name).await };
    let aaaa = follow(name, ask).await;
    if a == Answer::LookupError || aaaa == Answer::LookupError {
        return None;
    }
    let addresses: Vec<IpAddr> = usable(a.records(), aaaa.records(), own).into();
    (!addresses.is_empty()).then_some(PolicyHost(addresses))
}

#[cfg(test)]
mod tests;
