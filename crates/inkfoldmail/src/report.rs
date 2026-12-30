//! The verdicts, the report and the exit code. Pure, but for the writer that the caller hands in.

use crate::facts::{Fact, Facts, Missing};
use crate::options::{DomainName, Options};
use std::io::{self, Write};
use std::net::IpAddr;

/// The checks of spec B5.12.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    Mx,
    ReverseIpv4,
    ReverseIpv6,
    Spf,
    Dkim,
    Dmarc,
    MtaSts,
    TlsRpt,
    Tlsa,
    Port25In,
    Port25Out,
    SpamhausZen,
    Barracuda,
    SpamCop,
    WireGuard,
    Evp,
    Clock,
    Certificates,
    TestMail,
}

/// Every check, in the order of the report.
pub(crate) const ALL: [Check; 19] = [
    Check::Mx,
    Check::ReverseIpv4,
    Check::ReverseIpv6,
    Check::Spf,
    Check::Dkim,
    Check::Dmarc,
    Check::MtaSts,
    Check::TlsRpt,
    Check::Tlsa,
    Check::Port25In,
    Check::Port25Out,
    Check::SpamhausZen,
    Check::Barracuda,
    Check::SpamCop,
    Check::WireGuard,
    Check::Evp,
    Check::Clock,
    Check::Certificates,
    Check::TestMail,
];

impl Check {
    fn name(self) -> &'static str {
        match self {
            Self::Mx => "MX",
            Self::ReverseIpv4 => "reverse DNS, IPv4",
            Self::ReverseIpv6 => "reverse DNS, IPv6",
            Self::Spf => "SPF",
            Self::Dkim => "DKIM",
            Self::Dmarc => "DMARC",
            Self::MtaSts => "MTA-STS",
            Self::TlsRpt => "TLS-RPT",
            Self::Tlsa => "TLSA",
            Self::Port25In => "port 25 in",
            Self::Port25Out => "port 25 out",
            Self::SpamhausZen => "Spamhaus ZEN",
            Self::Barracuda => "Barracuda",
            Self::SpamCop => "SpamCop",
            Self::WireGuard => "WireGuard",
            Self::Evp => "EVP",
            Self::Clock => "clock",
            Self::Certificates => "certificates",
            Self::TestMail => "test mail",
        }
    }
}

/// SCR-040.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Pass,
    Fail,
    /// The operator gave nothing to check. Only reverse DNS on IPv6, the block lists and the web name's lines
    /// (SCR-086) may say so.
    NotChecked,
    /// This version cannot make the check.
    NotCheckedYet,
}

impl Outcome {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::NotChecked => "NOT CHECKED",
            Self::NotCheckedYet => "NOT CHECKED YET",
        }
    }
}

/// One line of the report. The text is a constant: nothing that came from DNS can be in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Line {
    pub(crate) check: Check,
    pub(crate) outcome: Outcome,
    pub(crate) text: &'static str,
}

// The texts of card T44a, provisional until the CPO has read them.
pub(crate) const NO_ANSWER: &str = "no usable answer; check the resolver and try again";
pub(crate) const LIMIT: &str = "there is more to look up than this check allows";
const BAD_LIST: &str = "no usable answer from this list; check its zone and the resolver";
const NO_IPV6: &str = "no IPv6 address was given";
const NO_ZONE: &str = "no zone was given for this list";
const NOT_YET: &str = "this version cannot make this check";

/// One line for each check.
#[must_use]
pub(crate) fn judge(options: &Options, facts: &Facts) -> Vec<Line> {
    ALL.into_iter()
        .map(|check| {
            let (outcome, text) = verdict(check, options, facts);
            Line {
                check,
                outcome,
                text,
            }
        })
        .collect()
}

fn verdict(check: Check, options: &Options, facts: &Facts) -> (Outcome, &'static str) {
    let [zen, barracuda, spamcop] = facts.listed;
    match check {
        Check::Mx => {
            let edge = options.edge();
            let leads_to_edge =
                |host: &Vec<IpAddr>| !host.is_empty() && host.iter().all(|a| edge.contains(a));
            known(
                facts
                    .mx
                    .as_ref()
                    .map(|hosts| !hosts.is_empty() && hosts.iter().all(leads_to_edge)),
                "mail for this domain goes to the edge",
                "mail for this domain does not go only to the edge; point its MX record at the edge \
                 and remove the others",
            )
        }
        Check::ReverseIpv4 => reverse(Some(options.edge_ipv4.into()), &facts.reverse_ipv4),
        Check::ReverseIpv6 if facts.reverse_ipv6 == Err(Missing::NotGiven) => {
            (Outcome::NotChecked, NO_IPV6)
        }
        Check::ReverseIpv6 => reverse(options.edge_ipv6.map(IpAddr::V6), &facts.reverse_ipv6),
        Check::Spf => known(
            facts.spf.as_ref().copied(),
            "the edge may send mail for this domain",
            "the record is missing or wrong, needs more than 10 lookups, or does not allow every \
             address of the edge",
        ),
        Check::Dmarc => known(
            facts.dmarc.as_ref().copied(),
            "a policy record was found",
            "no usable policy record was found; add one at _dmarc under the domain",
        ),
        Check::SpamhausZen => block_list(zen),
        Check::Barracuda => block_list(barracuda),
        Check::SpamCop => block_list(spamcop),
        Check::Dkim
        | Check::MtaSts
        | Check::TlsRpt
        | Check::Tlsa
        | Check::Port25In
        | Check::Port25Out
        | Check::WireGuard
        | Check::Evp
        | Check::Clock
        | Check::Certificates
        | Check::TestMail => (Outcome::NotCheckedYet, NOT_YET),
    }
}

/// PASS or FAIL. A fact that cannot be missing for its reason counts as one without an answer.
fn known(
    holds: Result<bool, &Missing>,
    pass: &'static str,
    fail: &'static str,
) -> (Outcome, &'static str) {
    match holds {
        Ok(true) => (Outcome::Pass, pass),
        Ok(false) => (Outcome::Fail, fail),
        Err(Missing::Limit) => (Outcome::Fail, LIMIT),
        Err(Missing::NoAnswer | Missing::BadList | Missing::NotGiven) => (Outcome::Fail, NO_ANSWER),
    }
}

fn reverse(edge: Option<IpAddr>, found: &Fact<Vec<IpAddr>>) -> (Outcome, &'static str) {
    known(
        found
            .as_ref()
            .map(|found| edge.is_some_and(|address| found.contains(&address))),
        "each address has a name that leads back to it",
        "an address is missing or has no name that leads back to it; set reverse DNS at the provider \
         of the edge",
    )
}

fn block_list(listed: Fact<bool>) -> (Outcome, &'static str) {
    match listed {
        Err(Missing::NotGiven) => (Outcome::NotChecked, NO_ZONE),
        Err(Missing::BadList) => (Outcome::Fail, BAD_LIST),
        _ => known(
            listed.as_ref().map(|listed| !listed),
            "the edge is not listed",
            "the edge is listed; ask the list for removal, or use another address",
        ),
    }
}

/// Writes the report. The only value in it is the domain: no address, no zone and nothing from DNS.
///
/// # Errors
///
/// When the writer fails.
pub(crate) fn write_report(
    out: &mut impl Write,
    domain: &DomainName,
    lines: &[Line],
) -> io::Result<()> {
    for line in lines {
        write!(out, "{}  {}", line.outcome.word(), line.check.name())?;
        if line.check == Check::Mx {
            write!(out, " {}", domain.as_str())?;
        }
        writeln!(out, ": {}", line.text)?;
    }
    out.flush()
}

/// 0 only when there is a line for every check and each says PASS or NOT CHECKED, else 1.
#[must_use]
pub(crate) fn exit_code(lines: &[Line]) -> u8 {
    let complete = lines.iter().map(|line| line.check).eq(ALL);
    let good = lines
        .iter()
        .all(|line| matches!(line.outcome, Outcome::Pass | Outcome::NotChecked));
    u8::from(!(complete && good))
}
