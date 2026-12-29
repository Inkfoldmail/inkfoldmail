//! Our own reading of tag lists (RFC 6376, 3.2), base64 and RSA key sizes.

use std::collections::HashSet;

/// `FWS`. Inside one field or record, a line break can only be part of a fold.
fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

pub(crate) fn trim(mut bytes: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = bytes
        && is_space(*first)
    {
        bytes = rest;
    }
    while let [rest @ .., last] = bytes
        && is_space(*last)
    {
        bytes = rest;
    }
    bytes
}

/// A tag list that keeps to the grammar. Each name appears once.
///
/// A name with an upper-case letter is refused, though the grammar has it: names are case-sensitive, but the
/// library reads `H=` as `h=`, and would act on a tag that we do not see.
pub(crate) struct Tags<'a>(Vec<(&'a [u8], &'a [u8])>);

impl<'a> Tags<'a> {
    pub(crate) fn parse(list: &'a [u8]) -> Option<Self> {
        let list = trim(list);
        // One final ";" may stand. "WSP is allowed anywhere around tags" (3.2), so also after it.
        let list = list.strip_suffix(b";").unwrap_or(list);
        let mut seen = HashSet::new();
        let mut tags = Vec::new();
        for spec in list.split(|&byte| byte == b';') {
            let equals = spec.iter().position(|&byte| byte == b'=')?;
            let (name, value) = spec.split_at(equals);
            let name = trim(name);
            let (first, rest) = name.split_first()?;
            let well_formed = first.is_ascii_lowercase()
                && rest
                    .iter()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'));
            if !well_formed || !seen.insert(name) {
                return None;
            }
            tags.push((name, trim(value.get(1..)?)));
        }
        Some(Self(tags))
    }

    pub(crate) fn get(&self, name: &str) -> Option<&'a [u8]> {
        self.0
            .iter()
            .find(|(known, _)| *known == name.as_bytes())
            .map(|(_, value)| *value)
    }

    /// Whether the colon-separated list in this tag has an entry that `matches`.
    pub(crate) fn lists(&self, name: &str, matches: impl Fn(&[u8]) -> bool) -> Option<bool> {
        let list = self.get(name)?;
        Some(
            list.split(|&byte| byte == b':')
                .any(|entry| matches(trim(entry))),
        )
    }
}

/// Base64 with folding spaces anywhere. Padding may be missing, but nothing may follow it.
pub(crate) fn base64(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut held, mut padding) = (0u32, 0u32, 0);
    for &byte in text.iter().filter(|&&byte| !is_space(byte)) {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' if padding < 2 => {
                padding += 1;
                continue;
            }
            _ => return None,
        };
        if padding > 0 {
            return None;
        }
        bits = bits << 6 | u32::from(value);
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push(u8::try_from(bits >> held & 0xff).ok()?);
        }
    }
    // Six bits left over are one character too many: no byte ends there.
    (held < 6).then_some(out)
}

/// Takes one DER element with this tag off the front. Gives its content and what follows it.
fn element(tag: u8, der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = der.split_first()?;
    let (&length, rest) = rest.split_first()?;
    let (length, rest) = match length {
        0..=0x7f => (usize::from(length), rest),
        0x81 => rest
            .split_first()
            .map(|(&length, rest)| (usize::from(length), rest))?,
        0x82 => {
            let (length, rest) = rest.split_first_chunk()?;
            (usize::from(u16::from_be_bytes(*length)), rest)
        }
        _ => return None,
    };
    (first == tag).then(|| rest.split_at_checked(length))?
}

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const SEQUENCE: u8 = 0x30;
/// `OBJECT rsaEncryption, NULL`.
const RSA_ENCRYPTION: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

/// The bits in the modulus of an RSA public key: the outer form with its algorithm, or the inner sequence
/// alone. `None` for anything else.
pub(crate) fn rsa_bits(der: &[u8]) -> Option<usize> {
    let (mut key, after) = element(SEQUENCE, der)?;
    if !after.is_empty() {
        return None;
    }
    if let Some((algorithm, bits)) = element(SEQUENCE, key) {
        let (bits, after) = element(BIT_STRING, bits)?;
        let (inner, after_inner) = element(SEQUENCE, bits.strip_prefix(&[0])?)?;
        if algorithm != RSA_ENCRYPTION || !after.is_empty() || !after_inner.is_empty() {
            return None;
        }
        key = inner;
    }
    let (modulus, exponent) = element(INTEGER, key)?;
    let (_, after) = element(INTEGER, exponent)?;
    let zeros = modulus.iter().take_while(|&&byte| byte == 0).count();
    let modulus = modulus.get(zeros..)?;
    let top = usize::try_from(modulus.first()?.leading_zeros()).ok()?;
    after.is_empty().then_some(modulus.len() * 8 - top)
}
