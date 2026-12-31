//! The reader of MTA-STS (RFC 8461, sections 3.1, 3.2 and 4.1): the bytes that a domain published become a policy id,
//! a policy, and the answer "may this MX host be used". No network, no clock, no cache (card T23b1).

use core::fmt;

/// The longest domain (RFC 5321, 4.5.3.1.2), and its longest label.
const DOMAIN: usize = 255;
const LABEL: usize = 63;
/// The largest `max_age` (RFC 8461, 3.2): a larger one is taken as this.
const MAX_AGE: u64 = 31_557_600;

/// The bytes that the readers may still take. The caller chooses the number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget(usize);

impl Budget {
    #[must_use]
    pub const fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    /// Takes all of `bytes`, or nothing.
    fn charge(&mut self, bytes: usize) -> Result<(), OverBudget> {
        self.0 = self.0.checked_sub(bytes).ok_or(OverBudget)?;
        Ok(())
    }
}

/// The input is longer than the budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverBudget;

/// The `id` of the TXT record: 1 to 32 ASCII letters and digits. Its `Debug` shows none of them (INV-7).
#[derive(Clone, PartialEq, Eq)]
pub struct PolicyId(Box<[u8]>);

impl fmt::Debug for PolicyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PolicyId(..)")
    }
}

/// What the domain asks a sender to do when a host fails the policy (RFC 8461, 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Enforce,
    Testing,
    None,
}

/// A policy file that was read. Its `Debug` shows no pattern (INV-7).
pub struct Policy {
    mode: Mode,
    max_age: u32,
    /// Each a domain, with or without `*.` in front, as it was written.
    patterns: Vec<String>,
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("mode", &self.mode)
            .field("max_age", &self.max_age)
            .field("patterns", &self.patterns.len())
            .finish()
    }
}

/// Why a policy file was refused. It carries nothing of the file (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    OverBudget,
    Line,
    Version,
    Mode,
    MaxAge,
    Mx,
    Missing,
}

impl Policy {
    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// Seconds, at most 31,557,600.
    #[must_use]
    pub const fn max_age(&self) -> u32 {
        self.max_age
    }

    /// Whether an `mx` pattern matches `host` (RFC 8461, 4.1). One final dot of `host` is dropped, letters compare
    /// without case, and `*.` stands for exactly one label. Whether the mode asks at all is the caller's.
    #[must_use]
    pub fn allows(&self, host: &str) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host);
        // Under `*.` too, only a name of the grammar is a host: the first label comes from DNS, which holds any byte.
        if !is_domain(host) {
            return false;
        }
        self.patterns
            .iter()
            .any(|pattern| match pattern.strip_prefix("*.") {
                Some(suffix) => host.split_once('.').is_some_and(|(first, rest)| {
                    !first.is_empty() && rest.eq_ignore_ascii_case(suffix)
                }),
                None => host.eq_ignore_ascii_case(pattern),
            })
    }
}

/// The policy id of the TXT records at `_mta-sts`, each record given as its strings. `None`: the domain has no policy
/// to be found by this answer.
///
/// # Errors
///
/// [`OverBudget`], when the strings together are longer than the budget. Nothing is read then.
pub fn read_txt(records: &[&[&[u8]]], budget: &mut Budget) -> Result<Option<PolicyId>, OverBudget> {
    let bytes = records
        .iter()
        .flat_map(|strings| strings.iter())
        .fold(0_usize, |sum, string| sum.saturating_add(string.len()));
    budget.charge(bytes)?;
    let mut joined: Vec<Vec<u8>> = records.iter().map(|strings| strings.concat()).collect();
    if joined.len() > 1 {
        joined.retain(|record| record.starts_with(b"v=STSv1;"));
    }
    Ok(match joined.as_slice() {
        [record] => read_record(record),
        _ => None,
    })
}

const fn is_wsp(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// The name of a field, of the record and of the policy alike.
fn is_name(name: &[u8]) -> bool {
    name.first().is_some_and(u8::is_ascii_alphanumeric)
        && name.len() <= 32
        && name
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// `sts-text-record` of RFC 8461, 3.1, where only the first `id` counts.
fn read_record(record: &[u8]) -> Option<PolicyId> {
    let mut parts = record.strip_prefix(b"v=STSv1")?.split(|&b| b == b';');
    // Only white space stands before the first `;`.
    if !parts.next()?.iter().all(|&b| is_wsp(b)) {
        return None;
    }
    let mut parts = parts.peekable();
    let mut id = None;
    while let Some(mut part) = parts.next() {
        while let [first, rest @ ..] = part
            && is_wsp(*first)
        {
            part = rest;
        }
        // White space at the end belongs to a delimiter, so only a part that a `;` follows may have it. After the
        // last field it stays, and fails the checks of the value.
        if parts.peek().is_some() {
            while let [rest @ .., last] = part
                && is_wsp(*last)
            {
                part = rest;
            }
        } else if part.is_empty() {
            break;
        }
        let at = part.iter().position(|&b| b == b'=')?;
        let (name, value) = (&part[..at], &part[at + 1..]);
        if !is_name(name)
            || value.is_empty()
            || !value.iter().all(|&b| b.is_ascii_graphic() && b != b'=')
        {
            return None;
        }
        if name == b"id" && id.is_none() {
            if value.len() > 32 || !value.iter().all(u8::is_ascii_alphanumeric) {
                return None;
            }
            id = Some(PolicyId(value.into()));
        }
    }
    id
}

/// The policy of the body of `mta-sts.txt`. The first bad line gives the error.
///
/// # Errors
///
/// [`PolicyError::OverBudget`] when the body is longer than the budget (nothing is read then), and otherwise what
/// makes the body no policy.
pub fn read_policy(body: &[u8], budget: &mut Budget) -> Result<Policy, PolicyError> {
    budget
        .charge(body.len())
        .map_err(|OverBudget| PolicyError::OverBudget)?;
    let body = core::str::from_utf8(body).map_err(|_| PolicyError::Line)?;
    let (mut version, mut mode, mut max_age) = (false, None, None);
    let mut patterns = Vec::new();
    for line in body.split_inclusive('\n') {
        // A CR belongs to the end of a line only before its LF. Any other stays, and fails the checks below.
        let line = line
            .strip_suffix('\n')
            .map_or(line, |line| line.strip_suffix('\r').unwrap_or(line));
        if line.bytes().all(is_wsp) {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(PolicyError::Line)?;
        let value = value.trim_matches([' ', '\t']);
        if !is_name(name.as_bytes())
            || value.is_empty()
            || value.bytes().any(|b| b.is_ascii_control())
        {
            return Err(PolicyError::Line);
        }
        match name {
            "version" if !version => {
                if value != "STSv1" {
                    return Err(PolicyError::Version);
                }
                version = true;
            }
            "mode" if mode.is_none() => {
                mode = Some(match value {
                    "enforce" => Mode::Enforce,
                    "testing" => Mode::Testing,
                    "none" => Mode::None,
                    _ => return Err(PolicyError::Mode),
                });
            }
            "max_age" if max_age.is_none() => {
                max_age = Some(read_max_age(value).ok_or(PolicyError::MaxAge)?);
            }
            "mx" => {
                if !is_domain(value.strip_prefix("*.").unwrap_or(value)) {
                    return Err(PolicyError::Mx);
                }
                patterns.push(value.to_owned());
            }
            // A later `version`, `mode` or `max_age`, and every unknown field.
            _ => {}
        }
    }
    let (true, Some(mode), Some(max_age)) = (version, mode, max_age) else {
        return Err(PolicyError::Missing);
    };
    if mode != Mode::None && patterns.is_empty() {
        return Err(PolicyError::Missing);
    }
    Ok(Policy {
        mode,
        max_age,
        patterns,
    })
}

/// 1 to 10 digits, capped at `MAX_AGE`.
fn read_max_age(value: &str) -> Option<u32> {
    if value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seconds: u64 = value.parse().ok()?;
    u32::try_from(seconds.min(MAX_AGE)).ok()
}

/// `Domain` of RFC 5321, 4.1.2: labels joined by single dots, no final dot.
fn is_domain(domain: &str) -> bool {
    domain.len() <= DOMAIN
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= LABEL
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

#[cfg(test)]
mod tests;
