//! The strict check of SPF records (RFC 7208, 4.5 and 4.6), before the library parses them.

use mail_auth::dns::TxtRecordParser;
use mail_auth::spf::SpfRecord;
use mail_auth::{DnsError, Error};
use std::ops::RangeInclusive;

const VERSION: &[u8] = b"v=spf1";

/// The one SPF record among the TXT records of a name.
///
/// `InvalidRecordType` is "no record here"; the library answers `Parse` with `permerror`, for the
/// domain's own record and for included and redirected ones.
pub(crate) fn parse_spf(records: &[Vec<u8>]) -> mail_auth::Result<SpfRecord> {
    let mut found = records.iter().filter_map(|record| after_version(record));
    let Some(terms) = found.next() else {
        return Err(Error::Dns(DnsError::InvalidRecordType));
    };
    if found.next().is_some() || !terms_are_valid(terms) {
        return Err(Error::Parse);
    }
    // The version is case-insensitive in the grammar, so hand the library the usual spelling.
    SpfRecord::parse(&[VERSION, terms].concat()).map_err(|_| Error::Parse)
}

/// What follows the version section, when it is exactly "v=spf1" and a space or the end follows.
fn after_version(record: &[u8]) -> Option<&[u8]> {
    let (version, terms) = record.split_at_checked(VERSION.len())?;
    (version.eq_ignore_ascii_case(VERSION) && matches!(terms.first(), None | Some(b' ')))
        .then_some(terms)
}

fn terms_are_valid(terms: &[u8]) -> bool {
    terms.iter().all(|byte| (0x20..=0x7e).contains(byte))
        && terms.split(|&byte| byte == b' ').all(term_is_valid)
}

/// Checks the prefix lengths of `ip4`, `ip6`, `a` and `mx`. The library judges everything else.
fn term_is_valid(term: &[u8]) -> bool {
    let term = match term {
        [b'+' | b'-' | b'?' | b'~', rest @ ..] => rest,
        _ => term,
    };
    let end = term
        .iter()
        .position(|byte| b":/=".contains(byte))
        .unwrap_or(term.len());
    let (name, rest) = term.split_at(end);
    if rest.first() == Some(&b'=') {
        return true; // A modifier.
    }
    match name.to_ascii_lowercase().as_slice() {
        b"ip4" => network_is_valid(rest, 32),
        b"ip6" => network_is_valid(rest, 128),
        b"a" | b"mx" => host_is_valid(rest),
        _ => true,
    }
}

fn network_is_valid(rest: &[u8], longest: u32) -> bool {
    let Some(network) = rest.strip_prefix(b":") else {
        return false;
    };
    match network.iter().position(|&byte| byte == b'/') {
        Some(slash) => {
            slash > 0
                && network
                    .get(slash + 1..)
                    .is_some_and(|n| is_length(n, 0..=longest))
        }
        None => !network.is_empty(),
    }
}

/// `[ ":" domain-spec ] [ dual-cidr-length ]`. A domain-spec may hold a "/" itself, so the prefix length
/// is the whole trailing run of `/digits` groups.
fn host_is_valid(rest: &[u8]) -> bool {
    let tail = rest
        .iter()
        .rposition(|byte| !byte.is_ascii_digit() && *byte != b'/')
        .map_or(0, |at| at + 1);
    let run = rest
        .iter()
        .skip(tail)
        .position(|&byte| byte == b'/')
        .map_or(rest.len(), |at| tail + at);
    let (host, run) = rest.split_at(run);
    (host.is_empty() || (host.len() > 1 && host.first() == Some(&b':'))) && is_dual_length(run)
}

/// `[ "/" ip4-length ] [ "//" ip6-length ]`
fn is_dual_length(run: &[u8]) -> bool {
    let double = run
        .windows(2)
        .position(|pair| pair == b"//")
        .unwrap_or(run.len());
    let (ip4, ip6) = run.split_at(double);
    let ip4 = ip4
        .strip_prefix(b"/")
        .is_none_or(|length| is_length(length, 0..=32));
    let ip6 = ip6
        .strip_prefix(b"//")
        .is_none_or(|length| is_length(length, 0..=128));
    ip4 && ip6
}

/// A decimal number in the range, without a leading zero.
fn is_length(digits: &[u8], range: RangeInclusive<u32>) -> bool {
    let plain =
        matches!(digits, [b'0'] | [b'1'..=b'9', ..]) && digits.iter().all(u8::is_ascii_digit);
    plain
        && std::str::from_utf8(digits)
            .ok()
            .and_then(|digits| digits.parse().ok())
            .is_some_and(|length| range.contains(&length))
}
