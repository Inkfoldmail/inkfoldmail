//! The Directory (spec B5.1, SCR-088): which addresses exist, and to which account each belongs. Its writer, its reader,
//! the edge's decision whether to take one, the normal form of an address, and the lookup. It holds no key to seal to.
//!
//! Not reviewed by a cryptographer. For disposable test keys and test installs only (SCR-088, P3, P8 and P9).
//!
//! Whoever makes a row and the edge use the same normal form, [`row_key`] and [`Current::find`]. A difference between
//! the two would refuse good mail for good.
//!
//! No type here that holds a row, an account, a key or the container has `Debug`.

use core::fmt;
use core::ops::Range;
use core::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::ed25519::{self, SIGNATURE_LEN, SigningKey};
use crate::fields::{self, Budget, Value};
use crate::labels::{DIR_HMAC, DIRECTORY};

#[cfg(test)]
mod tests;

const MAX_DOMAINS: usize = 20;
const MAX_DOMAIN_LEN: usize = 253;
const MAX_ROWS: usize = 8_192;
/// `local@domain`, in the normal form.
const MAX_ADDRESS_LEN: usize = 254;
/// `hmac_addr`, then `account_uuid`.
const ROW: usize = 32 + 16;

/// What a caller gives [`read`] for one Directory. No longer one is read, whatever budget the reader gets. The fields
/// are the six and the 20 names.
pub const BUDGET: Budget = Budget {
    bytes: 398_640,
    fields: 6 + MAX_DOMAINS,
};

/// 16 days: `expires_at` is this much after `version`, and the edge takes nothing that is valid for longer. For test
/// installs only (SCR-088, P3).
pub const VALID_SECONDS: u64 = 1_382_400;

/// How far the clocks of the vault and the edge may be apart.
const CLOCK_SKEW: Duration = Duration::from_secs(300);

/// Stops the build if a hash state is not wiped: that needs the feature `zeroize` of `sha2`. A test would not notice,
/// because another crate of the workspace can turn it on.
const _: () = {
    const fn wiped_when_dropped<T: ZeroizeOnDrop>() {}
    wiped_when_dropped::<Sha256>();
};

/// Why a Directory was not written, not read or not taken. None carries data (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It is longer than any Directory, or the [`Budget`] does not cover it.
    OverBudget,
    /// It does not start with the label of a Directory.
    WrongLabel,
    /// There is no room for a signature behind the label.
    TooShort,
    /// The Directory key did not sign it.
    NotSigned,
    /// The fields break a rule of the format.
    Malformed,
    /// It is for another install.
    OtherInstall,
    /// Its version is more than 5 minutes ahead of the clock.
    FromTheFuture,
    /// Its version is lower than that of the one at hand.
    Older,
    /// It has the version of the one at hand and another content.
    Conflict,
    /// It has expired.
    Expired,
    /// It expires more than 16 days and 5 minutes ahead of the clock.
    TooFarAhead,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OverBudget => "the directory is larger than the budget allows",
            Self::WrongLabel => "the bytes do not start with the label of a directory",
            Self::TooShort => "the directory is too short for a signature",
            Self::NotSigned => "the directory key did not sign the directory",
            Self::Malformed => "the content breaks a rule of the directory",
            Self::OtherInstall => "the directory is for another install",
            Self::FromTheFuture => "the version of the directory is ahead of the clock",
            Self::Older => "the directory is older than the one at hand",
            Self::Conflict => "two directories have one version",
            Self::Expired => "the directory has expired",
            Self::TooFarAhead => "the directory is valid for too long",
        })
    }
}

impl core::error::Error for Refusal {}

/// An address and its account.
#[derive(Clone, Copy)]
pub struct Row {
    /// From [`row_key`].
    pub hmac_addr: [u8; 32],
    /// The account's UUID, in the order in which its text form shows the bytes.
    pub account: [u8; 16],
}

/// What [`write()`] puts into a Directory.
#[derive(Clone, Copy)]
pub struct Contents<'a> {
    /// The vault's clock at the issue, in seconds since the Unix epoch, and higher than the last one issued.
    pub version: u64,
    /// In seconds since the Unix epoch: [`VALID_SECONDS`] after the version.
    pub expires_at: u64,
    /// In any order.
    pub domains: &'a [&'a str],
    /// In any order.
    pub rows: &'a [Row],
    pub dir_key: &'a [u8; 32],
    pub install_id: &'a [u8; 16],
}

/// Writes a Directory and signs it: the signed part, then the signature.
///
/// The writer has no clock and no memory. **It does not check the version or the expiry.** The caller never issues a
/// version above its own clock, nor one that is not higher than the last.
///
/// # Errors
///
/// [`Refusal::Malformed`] for what [`read`] would refuse: no domain or row or too many of them, a domain that is not
/// allowed, a domain or an `hmac_addr` that is there twice. [`Refusal::NotSigned`] cannot happen, because the bytes made
/// here start with the label.
pub fn write(contents: &Contents<'_>, key: &SigningKey) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    let mut domains = contents.domains.to_vec();
    domains.sort_unstable();
    let domains: Vec<_> = domains.into_iter().map(Value::Text).collect();
    let mut rows = contents.rows.to_vec();
    rows.sort_unstable_by_key(|row| row.hmac_addr);
    let mut entries = Vec::with_capacity(rows.len() * ROW);
    for row in &rows {
        entries.extend_from_slice(&row.hmac_addr);
        entries.extend_from_slice(&row.account);
    }
    let fields = [
        Value::U64(contents.version),
        Value::U64(contents.expires_at),
        Value::List(&domains),
        Value::Bytes(&entries),
        Value::Bytes(contents.dir_key),
        Value::Id(contents.install_id),
    ];
    // All the room at once: a buffer that grows leaves `dir_key` in the old memory.
    let room = DIRECTORY.as_bytes().len() + fields::prefixed_len(&fields) + SIGNATURE_LEN;
    let mut out = Zeroizing::new(Vec::with_capacity(room));
    fields::write(DIRECTORY, &fields, &mut out);
    // The reader's own check, so that the two never disagree.
    parts(&out)?;
    let signature = ed25519::sign(DIRECTORY, key, &out).map_err(|_| Refusal::NotSigned)?;
    out.extend_from_slice(&signature);
    Ok(out)
}

/// The fields of a signed part.
struct Parts<'a> {
    version: u64,
    expires_at: u64,
    domains: Vec<&'a str>,
    /// The length of the field with the domains.
    domains_len: usize,
    entries: &'a [u8],
    install_id: [u8; 16],
}

/// Reads a signed part whose signature holds, or that is about to be signed. Every fault is [`Refusal::Malformed`].
fn parts(signed_part: &[u8]) -> Result<Parts<'_>, Refusal> {
    let mut budget = Budget {
        bytes: signed_part.len(),
        fields: BUDGET.fields,
    };
    let mut read = || -> Result<Parts<'_>, fields::Refusal> {
        let [version, expires_at, domains, entries, dir_key, install_id] =
            fields::read(DIRECTORY, signed_part, &mut budget)?;
        dir_key.array::<32>()?;
        // The budget has 20 fields left, so there are never more names.
        let names = domains.list(&mut budget)?;
        let names = names.into_iter().map(fields::Field::text);
        Ok(Parts {
            version: version.u64()?,
            expires_at: expires_at.u64()?,
            domains: names.collect::<Result<_, _>>()?,
            domains_len: domains.bytes().len(),
            entries: entries.bytes(),
            install_id: *install_id.array()?,
        })
    };
    let parts = read().map_err(|_| Refusal::Malformed)?;
    let (rows, rest) = parts.entries.as_chunks::<ROW>();
    let good = !parts.domains.is_empty()
        && parts.domains.iter().all(|name| is_domain(name))
        && parts.domains.is_sorted_by(|a, b| a < b)
        && rest.is_empty()
        && (1..=MAX_ROWS).contains(&rows.len())
        && rows.is_sorted_by(|a, b| a[..32] < b[..32]);
    good.then_some(parts).ok_or(Refusal::Malformed)
}

/// The rule for one name of `domains`. SCR-088 has no other: no shorter limit for a part, none for a hyphen.
fn is_domain(name: &str) -> bool {
    name.len() <= MAX_DOMAIN_LEN
        && name
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
        && name
            .split('.')
            .all(|part| !part.is_empty() && !part.starts_with("xn--"))
}

/// Whether a new domain may have this name (SCR-003, part a, decision 4). It is stricter than [`is_domain`], which
/// reads a Directory, and takes no name that the configuration refuses. A capital letter is refused and not lowered.
#[must_use]
pub fn is_new_domain(name: &str) -> bool {
    let allowed = |byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-');
    // The length first (INV-5).
    name.len() <= MAX_DOMAIN_LEN
        && name
            .rsplit_once('.')
            .is_some_and(|(_, last)| !last.bytes().all(|byte| byte.is_ascii_digit()))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.bytes().all(allowed)
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !label.starts_with("xn--")
        })
}

/// A Directory whose signature and form hold. Whether the edge takes it says [`decide`], and only what that gives can be
/// asked for an address.
pub struct Directory {
    /// As received, with `dir_key` inside.
    container: Zeroizing<Vec<u8>>,
    version: u64,
    expires_at: Duration,
    install_id: [u8; 16],
    domains: Vec<String>,
    /// Where the rows are in `container`.
    entries: Range<usize>,
    /// Where `dir_key` is in `container`.
    dir_key: Range<usize>,
}

/// Reads a Directory and checks its signature under `public`, `vault.directory_key` of the signed configuration.
///
/// The container is as received. Whoever fills it takes the room for all of it beforehand, because a buffer that grows
/// leaves `dir_key` in the old memory.
///
/// The budget is charged once, before anything is read: the whole input and 26 fields. It stays charged after a later
/// refusal, and [`Refusal::OverBudget`] takes nothing.
///
/// # Errors
///
/// The first that applies: [`Refusal::OverBudget`], [`Refusal::WrongLabel`], [`Refusal::TooShort`],
/// [`Refusal::NotSigned`], [`Refusal::Malformed`].
pub fn read(
    public: &[u8; 32],
    container: Zeroizing<Vec<u8>>,
    budget: &mut Budget,
) -> Result<Directory, Refusal> {
    if container.len() > BUDGET.bytes {
        return Err(Refusal::OverBudget);
    }
    let (Some(bytes), Some(fields)) = (
        budget.bytes.checked_sub(container.len()),
        budget.fields.checked_sub(BUDGET.fields),
    ) else {
        return Err(Refusal::OverBudget);
    };
    *budget = Budget { bytes, fields };
    let label = DIRECTORY.as_bytes();
    let behind = container.strip_prefix(label).ok_or(Refusal::WrongLabel)?;
    if behind.len() < SIGNATURE_LEN {
        return Err(Refusal::TooShort);
    }
    let (signed_part, signature) = container.split_last_chunk().ok_or(Refusal::TooShort)?;
    ed25519::verify(DIRECTORY, public, signed_part, signature).map_err(|_| Refusal::NotSigned)?;
    let parts = parts(signed_part)?;

    // Each field has 8 bytes of length before it, and the first two are 8 bytes wide.
    let entries = label.len() + 5 * 8 + parts.domains_len + 8;
    let entries = entries..entries + parts.entries.len();
    let dir_key = entries.end + 8..entries.end + 8 + 32;
    Ok(Directory {
        version: parts.version,
        expires_at: Duration::from_secs(parts.expires_at),
        install_id: parts.install_id,
        domains: parts.domains.into_iter().map(str::to_owned).collect(),
        entries,
        dir_key,
        container,
    })
}

impl Directory {
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The container as it was received, for the file. **`dir_key` is in it.**
    #[must_use]
    pub fn received(&self) -> &[u8] {
        &self.container
    }

    fn signed_part(&self) -> &[u8] {
        &self.container[..self.container.len() - SIGNATURE_LEN]
    }
}

/// What the edge does with a Directory that it does not refuse.
pub enum Decision {
    /// Use this one from now on.
    Take(Current),
    /// It says the same as the one at hand. Nothing to do: the old bytes stay.
    Same,
}

/// Decides whether the edge takes `new`. `install_id` is the edge's own, and `now` is the time since the Unix epoch.
///
/// `at_hand` is the Directory that the edge has: one whose signature and form hold, also if it has expired or lies ahead
/// of the clock. One of another install counts as none. `None` means that there is none, and not that a file could not
/// be read: that would let an older Directory back in.
///
/// A clock that could not be read is **not** `Duration::ZERO`: with that a Directory that is held would never expire. The
/// caller then does not call this function.
///
/// All checks run before [`Decision::Same`], so the one at hand is [`Refusal::Expired`] when it comes again after its
/// time.
///
/// # Errors
///
/// The first that applies: [`Refusal::OtherInstall`], [`Refusal::FromTheFuture`], [`Refusal::Older`],
/// [`Refusal::Conflict`], [`Refusal::Expired`], [`Refusal::TooFarAhead`]. A sum with `now` that overflows fails the check
/// that needs it.
pub fn decide(
    new: Directory,
    at_hand: Option<&Directory>,
    install_id: &[u8; 16],
    now: Duration,
) -> Result<Decision, Refusal> {
    if new.install_id != *install_id {
        return Err(Refusal::OtherInstall);
    }
    let latest = now.checked_add(CLOCK_SKEW).ok_or(Refusal::FromTheFuture)?;
    if Duration::from_secs(new.version) > latest {
        return Err(Refusal::FromTheFuture);
    }
    let at_hand = at_hand.filter(|old| old.install_id == *install_id);
    if at_hand.is_some_and(|old| new.version < old.version) {
        return Err(Refusal::Older);
    }
    let same_version = at_hand.filter(|old| old.version == new.version);
    // Each signed part holds `dir_key`, so they are compared in constant time. Their lengths are no secret.
    if same_version.is_some_and(|old| !bool::from(old.signed_part().ct_eq(new.signed_part()))) {
        return Err(Refusal::Conflict);
    }
    if new.expires_at <= now {
        return Err(Refusal::Expired);
    }
    let furthest = latest
        .checked_add(Duration::from_secs(VALID_SECONDS))
        .ok_or(Refusal::TooFarAhead)?;
    if new.expires_at > furthest {
        return Err(Refusal::TooFarAhead);
    }
    Ok(if same_version.is_some() {
        Decision::Same
    } else {
        Decision::Take(Current(new))
    })
}

/// A Directory that the edge took. Only [`decide`] makes one, so nobody looks an address up in a Directory of another
/// install.
pub struct Current(Directory);

/// What a Directory says about an address.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The UUID of the account that the address belongs to.
    Account([u8; 16]),
    /// No such address: refused for good.
    Unknown,
    /// The Directory has expired and says nothing about any address.
    Expired,
}

impl Current {
    /// For [`decide`], as the one at hand, and for the version and the bytes.
    #[must_use]
    pub fn directory(&self) -> &Directory {
        &self.0
    }

    /// Whether `domain`, in any case of letters, is one of the Directory's domains. The comparison of the lookup.
    #[must_use]
    pub fn has_domain(&self, domain: &[u8]) -> bool {
        let lowered = || domain.iter().map(u8::to_ascii_lowercase);
        self.0.domains.iter().any(|name| name.bytes().eq(lowered()))
    }

    /// Looks up a mailbox, given as the address parser gives its two halves: without quotes and comments, and with
    /// nothing cut off or lowered. `now` is as in [`decide`].
    ///
    /// The caller bounds the two halves (INV-5). On the edge the length of a command line does.
    #[must_use]
    pub fn find(&self, local: &[u8], domain: &[u8], now: Duration) -> Answer {
        let Directory {
            container,
            expires_at,
            domains,
            entries,
            dir_key,
            ..
        } = &self.0;
        if *expires_at <= now {
            return Answer::Expired;
        }
        let names = domains.iter().map(String::as_str);
        let Some(address) = normal_form(names, local, domain) else {
            return Answer::Unknown;
        };
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&container[dir_key.clone()]);
        let hmac_addr = hmac_addr(&key, &address);
        let (rows, _) = container[entries.clone()].as_chunks::<ROW>();
        // An `hmac_addr` is no secret (SCR-088, decision 1).
        match rows.binary_search_by(|row| row[..32].cmp(&hmac_addr)) {
            Ok(at) => Answer::Account(core::array::from_fn(|i| rows[at][32 + i])),
            Err(_) => Answer::Unknown,
        }
    }
}

/// The `hmac_addr` of an address, for whoever makes a [`Row`]. The halves are as in [`Current::find`], and `domains` are
/// all domains of the install, also those that are not active. `None` if the install can have no such address: what the lookup never finds, and a
/// local part with a `+`, because the lookup cuts that off.
///
/// The caller bounds the text of the address before this call (INV-5), and does not log it. It does not store it either,
/// but for a primary address, whose text is also the account's login (SCR-003, part a, decision 1).
#[must_use]
pub fn row_key(
    dir_key: &[u8; 32],
    domains: &[&str],
    local: &[u8],
    domain: &[u8],
) -> Option<[u8; 32]> {
    if local.contains(&b'+') {
        return None;
    }
    let address = normal_form(domains.iter().copied(), local, domain)?;
    Some(hmac_addr(dir_key, &address))
}

/// `local@domain` in the one form that is hashed (SCR-088, decision 2), or `None` for an address that is unknown.
fn normal_form<'a>(
    mut domains: impl Iterator<Item = &'a str>,
    local: &[u8],
    domain: &[u8],
) -> Option<Vec<u8>> {
    // The whole local part, also what is cut off next.
    if !local
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(byte))
    {
        return None;
    }
    let local = local.split(|byte| *byte == b'+').next()?;
    if local.is_empty() {
        return None;
    }
    let domain = domains.find(|name| name.bytes().eq(domain.iter().map(u8::to_ascii_lowercase)))?;
    if local.len() + 1 + domain.len() > MAX_ADDRESS_LEN {
        return None;
    }
    let mut address = local.to_ascii_lowercase();
    address.push(b'@');
    address.extend_from_slice(domain.as_bytes());
    Some(address)
}

/// HMAC-SHA256 under `dir_key` over the label and `LP(address)`.
fn hmac_addr(dir_key: &[u8; 32], address: &[u8]) -> [u8; 32] {
    // RFC 2104 fills a short key up with zeros to the block of the hash. A key of that width is taken by a function that
    // cannot fail, so there is no error that somebody could take for an unknown address.
    let mut block = Zeroizing::new([0; 64]);
    for (to, from) in block.iter_mut().zip(dir_key) {
        *to = *from;
    }
    let mut input = Vec::new();
    fields::write(DIR_HMAC, &[Value::Bytes(address)], &mut input);
    Hmac::<Sha256>::new((&*block).into())
        .chain_update(&input)
        .finalize()
        .into_bytes()
        .into()
}
