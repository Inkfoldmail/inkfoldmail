//! What the checks found, as values. No type of the library is in here.

use crate::budget::{Stop, Used};
use std::fmt;

/// A domain or selector taken from the message or the envelope. `Debug` hides it (INV-7).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Name(pub(crate) String);

impl Name {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Name(..)")
    }
}

/// The seven results of RFC 7208, and `Stopped`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpfResult {
    None,
    Neutral,
    Pass,
    Fail,
    SoftFail,
    TempError,
    PermError,
    Stopped(Stop),
}

/// The SPF result and the domain it is about: that of the sender, or of `HELO` when the sender is empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spf {
    pub result: SpfResult,
    pub domain: Name,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkimResult {
    Pass,
    Fail,
    Neutral,
    TempError,
    PermError,
    Stopped(Stop),
}

/// The result of one `DKIM-Signature` field, in the order of the header block. All fields past the limit
/// share one last result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dkim {
    pub result: DkimResult,
    /// The `d=` of the field. Empty when the field could not be read.
    pub domain: Name,
    /// The `s=` of the field. Empty when the field could not be read.
    pub selector: Name,
}

/// The result of the whole ARC chain. It changes no other result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arc {
    /// The message has no ARC field.
    None,
    Pass,
    Fail,
    /// Written as `fail`.
    Stopped(Stop),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmarcResult {
    /// The `From` domain has no DMARC policy record.
    None,
    Pass,
    Fail,
    TempError,
    /// The policy record has an invalid `p` and names no report address, or the header is unreadable.
    PermError,
    /// Not exactly one `From` field with exactly one address. That is not "no policy".
    RefusedFrom,
    Stopped(Stop),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    None,
    Quarantine,
    Reject,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dmarc {
    pub result: DmarcResult,
    /// The domain of the `From` field. Empty when it was refused or not read.
    pub domain: Name,
    /// SPF passes and its domain aligns.
    pub spf_aligned: bool,
    /// A DKIM signature passes and its domain aligns.
    pub dkim_aligned: bool,
    /// The `p` tag of the record found.
    pub published: Option<Policy>,
    /// The policy after `sp`, `np` and `t=y`. `None` too when it could not be found out.
    pub in_effect: Option<Policy>,
}

/// How many fields of each name stand in the top-level header block.
///
/// It has no `Default`: a 0 says that the block was read and has no such field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderCounts {
    pub date: usize,
    pub from: usize,
    pub message_id: usize,
    pub subject: usize,
}

/// Everything known about one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Results {
    pub spf: Spf,
    pub dkim: Vec<Dkim>,
    pub arc: Arc,
    pub dmarc: Dmarc,
    /// `None` when the header block was not read whole and clean, which is not the same as no field.
    pub header_counts: Option<HeaderCounts>,
    pub used: Used,
}

/// RFC 8601 has no word for "stopped".
fn stopped(stop: Stop) -> &'static str {
    if stop.is_time() {
        "temperror"
    } else {
        "permerror"
    }
}

impl SpfResult {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Neutral => "neutral",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::SoftFail => "softfail",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
            Self::Stopped(stop) => stopped(stop),
        }
    }
}

impl DkimResult {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Neutral => "neutral",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
            Self::Stopped(stop) => stopped(stop),
        }
    }
}

impl Arc {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail | Self::Stopped(_) => "fail",
        }
    }
}

impl DmarcResult {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::TempError => "temperror",
            Self::PermError | Self::RefusedFrom => "permerror",
            Self::Stopped(stop) => stopped(stop),
        }
    }
}

impl Policy {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }
}
