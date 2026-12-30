//! The questions this crate asks, and the five answers it can get.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// One DNS question. Names are lower-case and end in a dot; they come from the sender and are hostile.
///
/// None of these types has a `Debug` output: it would show the name (INV-7).
#[derive(Clone, Copy)]
pub enum Question<'a> {
    Txt(&'a str),
    Mx(&'a str),
    A(&'a str),
    Aaaa(&'a str),
    Ptr(IpAddr),
    Caa(&'a str),
}

/// The records of one answer, all of the type asked for.
pub enum Records {
    /// Each record with its pieces joined.
    Txt(Vec<Vec<u8>>),
    /// Preference and host.
    Mx(Vec<(u16, String)>),
    A(Vec<Ipv4Addr>),
    Aaaa(Vec<Ipv6Addr>),
    Ptr(Vec<String>),
    /// Each record as it came: the issuer critical flag, the tag and the value (RFC 8659, section 4.1).
    Caa(Vec<(bool, String, Vec<u8>)>),
}

/// What a resolver can say.
pub enum Answer {
    Records(Records),
    /// NXDOMAIN.
    NoSuchName,
    /// The name exists, the type does not.
    NoData,
    /// SERVFAIL or REFUSED, and nothing else.
    Temporary,
    /// Everything else: the time was over, the resolver could not be reached, another error code, a name
    /// that cannot be asked.
    NoAnswer,
}

/// Asks one question. The caller supplies whatever runtime the implementation needs.
pub trait Resolver: Send + Sync {
    /// `limit` is for the whole query, retries included.
    fn resolve(
        &self,
        question: Question<'_>,
        limit: Duration,
    ) -> impl Future<Output = Answer> + Send;
}

/// What one record or one parsed item takes, but for its data: a term of an SPF record is 64 bytes, and there is some room
/// for the allocation (card T10c, OP-28). A test compares it with the types of the library.
pub(crate) const PIECE: usize = 96;

impl Records {
    pub(crate) fn count(&self) -> usize {
        match self {
            Self::Txt(records) => records.len(),
            Self::Mx(records) => records.len(),
            Self::A(records) => records.len(),
            Self::Aaaa(records) => records.len(),
            Self::Ptr(records) => records.len(),
            Self::Caa(records) => records.len(),
        }
    }

    /// The bytes of the record data.
    pub(crate) fn bytes(&self) -> usize {
        match self {
            Self::Txt(records) => records.iter().map(Vec::len).sum(),
            Self::Mx(records) => records.iter().map(|(_, host)| 2 + host.len()).sum(),
            Self::A(records) => 4 * records.len(),
            Self::Aaaa(records) => 16 * records.len(),
            Self::Ptr(records) => records.iter().map(String::len).sum(),
            Self::Caa(records) => records
                .iter()
                .map(|(_, tag, value)| 2 + tag.len() + value.len())
                .sum(),
        }
    }

    /// About the memory the answer takes, as it came and as the library parsed it (card T10c). A key may take more, and
    /// so may a long name or address, whose text the parsed record has a second time.
    pub(crate) fn weight(&self) -> usize {
        // Where the parsers of the library make one more item: a term, a macro, a report address.
        let marks = match self {
            Self::Txt(records) => records
                .iter()
                .flatten()
                .filter(|byte| b" %,".contains(byte))
                .count(),
            _ => 0,
        };
        self.count()
            .saturating_add(marks)
            .saturating_mul(PIECE)
            .saturating_add(self.bytes())
    }
}
