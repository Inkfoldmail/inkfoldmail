//! The DNS seam: the library asks this cache first, and a name it misses is resolved by us.
//!
//! The library has no resolver trait. Its own resolver is built with no name servers, so it can reach
//! nothing; `Checker::replay` runs a check again and again until this cache misses nothing more.

use crate::budget::{Limits, Stop, Used};
use crate::dns::{Answer, Question, Records};
use crate::{keys, spf};
use mail_auth::dmarc::DmarcRecord;
use mail_auth::dns::TxtRecordParser;
use mail_auth::hickory_resolver::proto::op::ResponseCode;
use mail_auth::{
    DnsCache, DnsError, DnssecStatus, Error, Mx, Negative, RecordSet, ResolverCache, TxtRecord,
};
use std::borrow::Borrow;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    Txt(String),
    Mx(String),
    A(String),
    Aaaa(String),
    Ptr(IpAddr),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// SERVFAIL or REFUSED.
    Temporary,
    /// No usable answer: whatever needed it did not finish.
    Stopped(Stop),
}

enum Stored {
    Records(Records),
    Missing(ResponseCode),
    Failed(Failure),
}

/// Everything DNS said about one message, and what it cost. Each name is asked once.
pub(crate) struct Dns {
    pub(crate) limits: Limits,
    pub(crate) used: Used,
    /// The clock when the running operation began, less the time used before it.
    began: Duration,
    answers: HashMap<Key, Stored>,
}

/// 255 bytes on the wire: 253 characters and the final dot.
const LONGEST_NAME: usize = 254;
static TOO_LONG: Stored = Stored::Missing(ResponseCode::NXDomain);

impl Dns {
    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            limits,
            used: Used::default(),
            began: Duration::ZERO,
            answers: HashMap::new(),
        }
    }

    pub(crate) fn begin(&mut self, now: Duration) {
        self.began = now.saturating_sub(self.used.time);
    }

    pub(crate) fn note_time(&mut self, now: Duration) {
        self.used.time = now.saturating_sub(self.began);
    }

    /// The question to send for this name, or `None` when it is settled without one.
    pub(crate) fn admit<'k>(&mut self, key: &'k Key, now: Duration) -> Option<Question<'k>> {
        self.note_time(now);
        let question = match key {
            Key::Txt(name) => Question::Txt(name),
            Key::Mx(name) => Question::Mx(name),
            Key::A(name) => Question::A(name),
            Key::Aaaa(name) => Question::Aaaa(name),
            Key::Ptr(address) => Question::Ptr(*address),
        };
        let settled = if self.used.time >= self.limits.total_time {
            Stored::Failed(Failure::Stopped(Stop::Time))
        } else if self.used.queries >= self.limits.queries {
            Stored::Failed(Failure::Stopped(Stop::Queries))
        } else {
            self.used.queries += 1;
            return Some(question);
        };
        self.answers.insert(key.clone(), settled);
        None
    }

    pub(crate) fn store(&mut self, key: Key, answer: Answer) {
        let stored = match answer {
            Answer::Records(records) => self.weigh(&key, records),
            Answer::NoSuchName => Stored::Missing(ResponseCode::NXDomain),
            Answer::NoData => Stored::Missing(ResponseCode::NoError),
            Answer::Temporary if !key.library_answers_itself() => {
                Stored::Failed(Failure::Temporary)
            }
            Answer::Temporary | Answer::NoAnswer => {
                Stored::Failed(Failure::Stopped(Stop::NoAnswer))
            }
        };
        self.answers.insert(key, stored);
    }

    fn weigh(&mut self, key: &Key, records: Records) -> Stored {
        let (count, bytes) = (records.count(), records.bytes());
        if count > self.limits.answer_records || bytes > self.limits.answer_bytes {
            return Stored::Failed(Failure::Stopped(Stop::AnswerSize));
        }
        let right_type = matches!(
            (&records, key),
            (Records::Txt(_), Key::Txt(_))
                | (Records::Mx(_), Key::Mx(_))
                | (Records::A(_), Key::A(_))
                | (Records::Aaaa(_), Key::Aaaa(_))
                | (Records::Ptr(_), Key::Ptr(_))
        );
        // What is not kept weighs nothing.
        let weight = if right_type { records.weight() } else { 0 };
        let all_answers = self.used.all_answers.saturating_add(weight);
        if all_answers > self.limits.all_answers {
            return Stored::Failed(Failure::Stopped(Stop::AnswerSize));
        }
        self.used.all_answers = all_answers;
        self.used.answer_records = self.used.answer_records.max(count);
        self.used.answer_bytes = self.used.answer_bytes.max(bytes);
        if !right_type {
            Stored::Failed(Failure::Stopped(Stop::NoAnswer))
        } else if count == 0 {
            Stored::Missing(ResponseCode::NoError)
        } else {
            Stored::Records(records)
        }
    }

    /// The bytes of the names that are kept.
    #[cfg(test)]
    pub(crate) fn name_bytes(&self) -> usize {
        let names = self.answers.keys().filter_map(Key::name);
        names.map(str::len).sum()
    }

    /// Why the TXT lookup of this name failed, if it did.
    pub(crate) fn txt_failure(&self, name: &str) -> Option<Failure> {
        match self.answers.get(&Key::Txt(name.to_owned())) {
            Some(Stored::Failed(failure)) => Some(*failure),
            _ => None,
        }
    }
}

impl Key {
    fn name(&self) -> Option<&str> {
        match self {
            Self::Txt(name) | Self::Mx(name) | Self::A(name) | Self::Aaaa(name) => Some(name),
            Self::Ptr(_) => None,
        }
    }

    /// A failed lookup, but for TXT, can only be shown to the library as a miss, and its resolver then
    /// answers these names out of its own head: `localhost` has an address and `invalid` does not exist.
    /// So a temporary failure there counts as no answer, which stops the check.
    fn library_answers_itself(&self) -> bool {
        match self {
            Self::Txt(_) => false,
            Self::Mx(name) | Self::A(name) | Self::Aaaa(name) => {
                let top = name
                    .trim_end_matches('.')
                    .rsplit('.')
                    .next()
                    .unwrap_or_default();
                ["localhost", "invalid", "onion", "arpa"].contains(&top)
            }
            Self::Ptr(address) => address.is_loopback(),
        }
    }
}

/// Which record a TXT answer has to be. The check that runs decides it; the names are the sender's.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expect {
    Spf,
    Key,
    Dmarc,
}

/// Turns the bytes that hashing a `str` writes back into the name.
pub(crate) type Recover = fn(&[u8]) -> Option<String>;

/// Std writes the bytes of the string and then 0xff. It does not promise that: see `Checker::new`.
pub(crate) fn recover(written: &[u8]) -> Option<String> {
    let name = written.strip_suffix(&[0xff])?;
    String::from_utf8(name.to_vec()).ok()
}

struct Capture(Vec<u8>);

impl Hasher for Capture {
    fn write(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn finish(&self) -> u64 {
        0
    }
}

pub(crate) type Parsed = HashMap<String, TxtRecord>;

/// The library's view of [`Dns`] during one pass of one check.
pub(crate) struct Seam<'a> {
    dns: &'a Dns,
    expect: Expect,
    client: IpAddr,
    recover: Recover,
    pub(crate) parsed: RefCell<Parsed>,
    pub(crate) missing: RefCell<Vec<Key>>,
    /// The failed lookups this pass ran into.
    pub(crate) failed: RefCell<Vec<(Key, Failure)>>,
    /// A name could not be recovered: nothing this pass says may be used.
    pub(crate) broken: Cell<bool>,
}

impl<'a> Seam<'a> {
    pub(crate) fn new(
        dns: &'a Dns,
        expect: Expect,
        client: IpAddr,
        recover: Recover,
        parsed: Parsed,
    ) -> Self {
        Self {
            dns,
            expect,
            client,
            recover,
            parsed: RefCell::new(parsed),
            missing: RefCell::default(),
            failed: RefCell::default(),
            broken: Cell::new(false),
        }
    }

    fn name<Q: Hash + ?Sized>(&self, name: &Q) -> Option<String> {
        let mut written = Capture(Vec::new());
        name.hash(&mut written);
        let name = (self.recover)(&written.0);
        if name.is_none() {
            self.broken.set(true);
        }
        name
    }

    fn look_up(&self, key: Key) -> Option<&'a Stored> {
        // No such name can exist, and it is not kept: nothing else bounds its length, and it would be held uncharged.
        if key.name().is_some_and(|name| name.len() > LONGEST_NAME) {
            return Some(&TOO_LONG);
        }
        let stored = self.dns.answers.get(&key);
        match stored {
            None if !self.missing.borrow().contains(&key) => self.missing.borrow_mut().push(key),
            Some(Stored::Failed(failure)) => self.failed.borrow_mut().push((key, *failure)),
            _ => {}
        }
        stored
    }

    fn records<T>(
        &self,
        key: Key,
        pick: impl Fn(&Records) -> Option<Arc<[T]>>,
    ) -> Option<Result<RecordSet<T>, Negative>> {
        match self.look_up(key)? {
            Stored::Failed(_) => None,
            Stored::Missing(code) => Some(Err(Negative { code: *code })),
            Stored::Records(records) => pick(records).map(|records| {
                Ok(RecordSet {
                    records,
                    dnssec_status: DnssecStatus::Indeterminate,
                })
            }),
        }
    }

    /// Whether a DMARC record was read, whatever its policy.
    pub(crate) fn read_dmarc(&self) -> bool {
        let is_dmarc = |record: &TxtRecord| matches!(record, TxtRecord::Dmarc(_));
        self.parsed.borrow().values().any(is_dmarc)
    }

    fn txt_record(&self, name: &str) -> TxtRecord {
        // The library also asks for report addresses and third-party signers. The spec wants neither
        // (OP-21), and "not found" can add no pass.
        if self.expect == Expect::Key
            && (name.starts_with("_report._domainkey.") || name.contains("._atps."))
        {
            return not_found(ResponseCode::NXDomain);
        }
        match self.look_up(Key::Txt(name.to_owned())) {
            Some(Stored::Missing(code)) => not_found(*code),
            Some(Stored::Records(Records::Txt(records))) => {
                let record = match self.expect {
                    Expect::Spf => {
                        spf::parse_spf(records).map_or_else(TxtRecord::Error, Into::into)
                    }
                    Expect::Key => keys::parse_key(records).into(),
                    Expect::Dmarc => DmarcRecord::parse_records(records).into(),
                };
                self.parsed
                    .borrow_mut()
                    .insert(name.to_owned(), record.clone());
                record
            }
            // The library reads this as a temporary failure. For a miss it does no harm: the pass is
            // thrown away.
            _ => TxtRecord::Error(Error::Dns(DnsError::Resolver(String::new()))),
        }
    }
}

fn not_found(code: ResponseCode) -> TxtRecord {
    TxtRecord::Error(Error::Dns(DnsError::RecordNotFound(code)))
}

/// Only `Dns` holds answers, so what the library hands in is dropped.
macro_rules! read_only {
    ($key:ty, $value:ty) => {
        fn remove<Q>(&self, _: &Q) -> Option<$value>
        where
            $key: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            None
        }

        fn insert(&self, _: $key, _: $value, _: Instant) {}
    };
}

impl ResolverCache<Box<str>, TxtRecord> for Seam<'_> {
    fn get<Q>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let name = self.name(name)?;
        let known = self.parsed.borrow().get(&name).cloned();
        Some(known.unwrap_or_else(|| self.txt_record(&name)))
    }

    read_only!(Box<str>, TxtRecord);
}

/// The cache for one type of record that is looked up by name.
macro_rules! by_name {
    ($key:expr, $record:ty, $pick:expr) => {
        impl ResolverCache<Box<str>, Result<RecordSet<$record>, Negative>> for Seam<'_> {
            fn get<Q>(&self, name: &Q) -> Option<Result<RecordSet<$record>, Negative>>
            where
                Box<str>: Borrow<Q>,
                Q: Hash + Eq + ?Sized,
            {
                self.records($key(self.name(name)?), $pick)
            }

            read_only!(Box<str>, Result<RecordSet<$record>, Negative>);
        }
    };
}

by_name!(Key::A, Ipv4Addr, |records| match records {
    Records::A(records) => Some(records.as_slice().into()),
    _ => None,
});
by_name!(Key::Aaaa, Ipv6Addr, |records| match records {
    Records::Aaaa(records) => Some(records.as_slice().into()),
    _ => None,
});
by_name!(Key::Mx, Mx, |records| match records {
    Records::Mx(records) => {
        let mut records: Vec<_> = records.iter().collect();
        records.sort_by_key(|(preference, _)| *preference);
        let hosts = records.into_iter().map(|(preference, host)| Mx {
            exchanges: Box::new([host.to_lowercase().into()]),
            preference: *preference,
        });
        Some(hosts.collect())
    }
    _ => None,
});

impl ResolverCache<IpAddr, Result<RecordSet<Box<str>>, Negative>> for Seam<'_> {
    /// The library only ever asks for the client, whose address we hold.
    fn get<Q>(&self, _: &Q) -> Option<Result<RecordSet<Box<str>>, Negative>>
    where
        IpAddr: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.records(Key::Ptr(self.client), |records| match records {
            Records::Ptr(names) => Some(
                names
                    .iter()
                    .map(|name| name.to_lowercase().into())
                    .collect(),
            ),
            _ => None,
        })
    }

    read_only!(IpAddr, Result<RecordSet<Box<str>>, Negative>);
}

impl DnsCache for Seam<'_> {
    type Txt = Self;
    type Mx = Self;
    type Ipv4 = Self;
    type Ipv6 = Self;
    type Ptr = Self;

    fn txt(&self) -> Option<&Self> {
        Some(self)
    }

    fn mx(&self) -> Option<&Self> {
        Some(self)
    }

    fn ipv4(&self) -> Option<&Self> {
        Some(self)
    }

    fn ipv6(&self) -> Option<&Self> {
        Some(self)
    }

    fn ptr(&self) -> Option<&Self> {
        Some(self)
    }
}

/// The self-test: names sent through the cache as the library does it must come out the same. One is
/// empty, one is not ASCII, and one is longer than a buffer a hasher might use.
pub(crate) fn recovers_names(recover: Recover) -> bool {
    let dns = Dns::new(Limits {
        queries: 0,
        signatures: 0,
        query_time: Duration::ZERO,
        total_time: Duration::ZERO,
        answer_bytes: 0,
        answer_records: 0,
        all_answers: 0,
        header_bytes: 0,
        from_bytes: 0,
    });
    let long = "label.".repeat(42);
    [
        "",
        "a.",
        "example.com.",
        "_dmarc.b\u{fc}cher.example.",
        &long,
    ]
    .into_iter()
    .all(|name| {
        let client = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let seam = Seam::new(&dns, Expect::Spf, client, recover, Parsed::new());
        let _: Option<TxtRecord> = seam.get::<str>(name);
        let _: Option<Result<RecordSet<Mx>, _>> = seam.get::<str>(name);
        let _: Option<Result<RecordSet<Ipv4Addr>, _>> = seam.get::<str>(name);
        let _: Option<Result<RecordSet<Ipv6Addr>, _>> = seam.get::<str>(name);
        let expected = [Key::Txt, Key::Mx, Key::A, Key::Aaaa].map(|key| key(name.to_owned()));
        !seam.broken.get() && *seam.missing.borrow() == expected
    })
}
