//! The texts of the two QR codes (SCR-070, decision 2; SCR-071, decision 2; SCR-101, points 3 and 7).
//!
//! Each ends in a secret of 16 bytes, from which a private key is made. Nothing in this crate is wiped, so no type
//! here holds it: it goes straight between the text and memory of the caller.

use core::num::NonZeroU16;
use core::str::Split;

use crate::text::TextForm;
use crate::{AccountId, Budget, Error, FixedBytes};

/// The most bytes that a text has.
const LONGEST: u16 = 512;

const INVITE: &str = "inkfoldmail://enrol?v=1&";
const LINK: &str = "inkfoldmail://link?v=1&";

/// The host of the vault, a name and no address: 1 to 253 of `a-z 0-9 . -`, no part of it empty, and the last part not
/// all digits. A name outside ASCII stands in its `xn--` form. Whether such a name can exist is not checked.
// SCR-101, point 3.
#[derive(Clone, PartialEq, Eq)]
pub struct Host(String);

/// [`Error::WrongShape`] for any other text.
impl TryFrom<String> for Host {
    type Error = Error;

    fn try_from(text: String) -> Result<Self, Error> {
        let taken = |letter| matches!(letter, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-');
        let digits = |part: &str| part.bytes().all(|letter| letter.is_ascii_digit());
        if text.len() > 253
            || !text.bytes().all(taken)
            || text.split('.').any(str::is_empty)
            || text.rsplit('.').next().is_none_or(digits)
        {
            return Err(Error::WrongShape);
        }
        Ok(Self(text))
    }
}

impl Host {
    #[must_use]
    pub fn get(&self) -> &str {
        &self.0
    }
}

/// What the text of an invite says beside its secret. The mode is always `tailnet`.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteText {
    /// `h`
    pub host: Host,
    pub port: NonZeroU16,
    /// The SHA-256 of the public key of the vault.
    pub spki: FixedBytes<32>,
    /// `iid`, the identity key of the install.
    pub identity_key: FixedBytes<32>,
    /// `inst`
    pub install_id: FixedBytes<16>,
    /// `acc`
    pub account_id: AccountId,
    /// `ck`, the fingerprint of the owner roster.
    pub roster_fingerprint: FixedBytes<32>,
}

/// What the text of a device link says beside its secret. The mode is always `tailnet`.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkText {
    /// `h`
    pub host: Host,
    pub port: NonZeroU16,
    /// The SHA-256 of the public key of the vault.
    pub spki: FixedBytes<32>,
    /// `inst`
    pub install_id: FixedBytes<16>,
    /// `acc`
    pub account_id: AccountId,
    /// `aik`, the public key of the account.
    pub aik: FixedBytes<32>,
    /// `c`, the commitment to the `r` of `/link/reveal`.
    pub commitment: FixedBytes<32>,
}

impl InviteText {
    /// Reads the text and puts its secret into `secret`, which is all zero after an error. It takes the length of
    /// the text out of `budget.bytes`, also when it then fails, unless the error is [`Error::BytesSpent`], which
    /// takes nothing.
    ///
    /// **The caller holds `text` and `secret` as `Zeroizing`:** nothing here wipes them.
    ///
    /// # Errors
    ///
    /// [`Error::BytesSpent`], or [`Error::WrongShape`] for any text that [`write`](Self::write) does not write.
    pub fn read(text: &str, secret: &mut [u8; 16], budget: &mut Budget) -> Result<Self, Error> {
        read(text, INVITE, secret, budget, |members| {
            Some(Self {
                host: host(members)?,
                port: port(members)?,
                spki: bytes(members, "spki=")?,
                identity_key: bytes(members, "iid=")?,
                install_id: bytes(members, "inst=")?,
                account_id: AccountId(bytes::<FixedBytes<16>>(members, "acc=")?.0),
                roster_fingerprint: bytes(members, "ck=")?,
            })
        })
    }

    /// Appends the text with this secret to `out`.
    ///
    /// **The caller holds `secret` and `out` as `Zeroizing`:** nothing here wipes them. The memory of `out` is made
    /// large enough before the secret goes in, so no copy of it is left behind.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`] if the host makes the text longer than 512 bytes. `out` is then as it was.
    pub fn write(&self, secret: &[u8; 16], out: &mut String) -> Result<(), Error> {
        let text = [
            INVITE,
            &address(&self.host, self.port),
            &self.spki.to_text(),
            "&iid=",
            &self.identity_key.to_text(),
            "&inst=",
            &self.install_id.to_text(),
            "&acc=",
            &FixedBytes(self.account_id.0).to_text(),
            "&ck=",
            &self.roster_fingerprint.to_text(),
        ];
        write(&text.concat(), secret, out)
    }
}

impl LinkText {
    /// As [`InviteText::read`]. **The caller holds `text` and `secret` as `Zeroizing`.**
    ///
    /// # Errors
    ///
    /// Those of [`InviteText::read`].
    pub fn read(text: &str, secret: &mut [u8; 16], budget: &mut Budget) -> Result<Self, Error> {
        read(text, LINK, secret, budget, |members| {
            Some(Self {
                host: host(members)?,
                port: port(members)?,
                spki: bytes(members, "spki=")?,
                install_id: bytes(members, "inst=")?,
                account_id: AccountId(bytes::<FixedBytes<16>>(members, "acc=")?.0),
                aik: bytes(members, "aik=")?,
                commitment: bytes(members, "c=")?,
            })
        })
    }

    /// As [`InviteText::write`]. **The caller holds `secret` and `out` as `Zeroizing`.**
    ///
    /// # Errors
    ///
    /// Those of [`InviteText::write`].
    pub fn write(&self, secret: &[u8; 16], out: &mut String) -> Result<(), Error> {
        let text = [
            LINK,
            &address(&self.host, self.port),
            &self.spki.to_text(),
            "&inst=",
            &self.install_id.to_text(),
            "&acc=",
            &FixedBytes(self.account_id.0).to_text(),
            "&aik=",
            &self.aik.to_text(),
            "&c=",
            &self.commitment.to_text(),
        ];
        write(&text.concat(), secret, out)
    }
}

type Members<'a> = Split<'a, char>;

fn read<T>(
    text: &str,
    start: &str,
    secret: &mut [u8; 16],
    budget: &mut Budget,
    fields: impl FnOnce(&mut Members<'_>) -> Option<T>,
) -> Result<T, Error> {
    secret.fill(0);
    let left = budget.bytes.checked_sub(text.len());
    budget.bytes = left.ok_or(Error::BytesSpent)?;
    if text.len() > LONGEST.into() {
        return Err(Error::WrongShape);
    }
    let parse = || {
        let mut members = text.strip_prefix(start)?.split('&');
        let value = fields(&mut members)?;
        let last = member(&mut members, "s=")?;
        // Nothing stands behind the secret.
        (members.next().is_none() && read_secret(last, secret)).then_some(value)
    };
    let value = parse();
    if value.is_none() {
        secret.fill(0);
    }
    value.ok_or(Error::WrongShape)
}

/// What stands behind `name` in the next member, if that is the next one.
fn member<'a>(members: &mut Members<'a>, name: &str) -> Option<&'a str> {
    members.next()?.strip_prefix(name)
}

fn host(members: &mut Members<'_>) -> Option<Host> {
    member(members, "h=")?.to_owned().try_into().ok()
}

/// The port, and the mode behind it, of which there is one.
fn port(members: &mut Members<'_>) -> Option<NonZeroU16> {
    let text = member(members, "port=")?;
    let port: NonZeroU16 = text.parse().ok()?;
    // The parser of `std` takes `+443` and `0443` too.
    (port.to_string() == text && member(members, "mode=")? == "tailnet").then_some(port)
}

fn bytes<T: TextForm>(members: &mut Members<'_>, name: &str) -> Option<T> {
    T::parse(member(members, name)?)
}

/// The members that both texts begin with, up to the value of `spki`.
fn address(host: &Host, port: NonZeroU16) -> String {
    format!("h={}&port={port}&mode=tailnet&spki=", host.0)
}

fn write(text: &str, secret: &[u8; 16], out: &mut String) -> Result<(), Error> {
    const LAST: &str = "&s=";
    // The secret is 22 letters.
    let length = text.len() + LAST.len() + 22;
    if length > LONGEST.into() {
        return Err(Error::Unwritable);
    }
    out.reserve(length);
    out.push_str(text);
    out.push_str(LAST);
    write_secret(secret, out);
    Ok(())
}

// Base64url of the secret alone. `bytes.rs` does the same through a `Vec` and a `String` that nobody wipes.

fn write_secret(secret: &[u8; 16], out: &mut String) {
    let (mut held, mut bits) = (0_u16, 0);
    for byte in secret {
        held = (held << 8) + u16::from(*byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(letter(held >> bits));
            held %= 1 << bits;
        }
    }
    // 2 bits are left of 128.
    out.push(letter(held << 4));
}

/// The letter of a number below 64.
fn letter(six: u16) -> char {
    let [_, six] = six.to_be_bytes();
    char::from(match six {
        0..=25 => b'A' + six,
        26..=51 => b'a' + (six - 26),
        52..=61 => b'0' + (six - 52),
        62 => b'-',
        _ => b'_',
    })
}

/// False for any text that [`write_secret`] does not write. `secret` may then hold a part of it.
fn read_secret(text: &str, secret: &mut [u8; 16]) -> bool {
    if text.len() != 22 {
        return false;
    }
    let mut places = secret.iter_mut();
    let (mut held, mut bits) = (0_u16, 0);
    for letter in text.bytes() {
        let six = match letter {
            b'A'..=b'Z' => letter - b'A',
            b'a'..=b'z' => letter - b'a' + 26,
            b'0'..=b'9' => letter - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return false,
        };
        held = (held << 6) + u16::from(six);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let [_, byte] = (held >> bits).to_be_bytes();
            if let Some(place) = places.next() {
                *place = byte;
            }
            held %= 1 << bits;
        }
    }
    // The 4 bits of the last letter that belong to no byte.
    held == 0
}
