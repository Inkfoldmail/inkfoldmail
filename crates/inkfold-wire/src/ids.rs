//! The ids and the state (SCR-053, decisions 2 and 3; SCR-061, 1.5 and sections 5, 8 and 9).

use crate::Error;
use crate::text::{TextForm, text_form};

/// An account: 32 lower-case hexadecimal digits in groups of 8, 4, 4, 4 and 12 with hyphens between, the bytes
/// in the order of the text. Any 16 bytes are an id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId(pub [u8; 16]);

/// A blob: 32 lower-case hexadecimal digits. Any 16 bytes are an id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobId(pub [u8; 16]);

/// A device: 32 lower-case hexadecimal digits, so its text could also be a [`BlobId`]. Any 16 bytes are an id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(pub [u8; 16]);

/// An email: `e` and a number from 1 to 2^63 − 1 in base 32, for example `e7Q` for 250.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmailId(i64);

/// A mailbox: `m` and a number from 1 to 2^63 − 1 in base 32, for example `m1`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MailboxId(i64);

/// The state of one type of an account (spec B5.5): `s` and a number from 0 to 2^63 − 1 in base 32, for
/// example `s4K2` for 4738. It does not say which type it belongs to.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct State(i64);

/// A submission: 32 lower-case hexadecimal digits, as a [`BlobId`]. The client chooses the 16 bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubmissionId(pub [u8; 16]);

/// The name that a client gives a new object inside one `/set`: an `Id` of RFC 8620, 1.2, which is 1 to 255
/// of `A-Z a-z 0-9 - _`. So `#k1` is none.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CreationId(String);

/// An id that a call asks for where the type has the id [`Singleton`] only: any `Id` of RFC 8620, 1.2, so that
/// another one is answered `notFound` and does not fail the whole call.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AnyId(String);

/// The id of an object that an account has once: `singleton`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Singleton;

text_form!(AccountId);
text_form!(BlobId);
text_form!(DeviceId);
text_form!(EmailId);
text_form!(MailboxId);
text_form!(State);
text_form!(SubmissionId);
text_form!(CreationId);
text_form!(AnyId);
text_form!(Singleton);

impl TextForm for AccountId {
    fn text(&self) -> String {
        let mut text = hex(&self.0);
        for place in HYPHENS {
            text.insert(place, '-');
        }
        text
    }

    fn parse(text: &str) -> Option<Self> {
        let mut digits = <[u8; 36]>::try_from(text.as_bytes()).ok()?.to_vec();
        for place in HYPHENS.into_iter().rev() {
            if digits.remove(place) != b'-' {
                return None;
            }
        }
        from_hex(&digits).map(Self)
    }
}

impl TextForm for BlobId {
    fn text(&self) -> String {
        hex(&self.0)
    }

    fn parse(text: &str) -> Option<Self> {
        from_hex(text.as_bytes()).map(Self)
    }
}

impl TextForm for DeviceId {
    fn text(&self) -> String {
        hex(&self.0)
    }

    fn parse(text: &str) -> Option<Self> {
        from_hex(text.as_bytes()).map(Self)
    }
}

impl TextForm for SubmissionId {
    fn text(&self) -> String {
        hex(&self.0)
    }

    fn parse(text: &str) -> Option<Self> {
        from_hex(text.as_bytes()).map(Self)
    }
}

impl TextForm for CreationId {
    fn text(&self) -> String {
        self.0.clone()
    }

    fn parse(text: &str) -> Option<Self> {
        rfc_id(text).map(Self)
    }
}

impl TextForm for AnyId {
    fn text(&self) -> String {
        self.0.clone()
    }

    fn parse(text: &str) -> Option<Self> {
        rfc_id(text).map(Self)
    }
}

impl TextForm for Singleton {
    fn text(&self) -> String {
        "singleton".to_owned()
    }

    fn parse(text: &str) -> Option<Self> {
        (text == "singleton").then_some(Self)
    }
}

/// An `Id` of RFC 8620, 1.2.
fn rfc_id(text: &str) -> Option<String> {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    let is_id = (1..=255).contains(&text.len()) && text.bytes().all(allowed);
    is_id.then(|| text.to_owned())
}

/// Where the hyphens of an account id stand.
const HYPHENS: [usize; 4] = [8, 13, 18, 23];

fn hex(bytes: &[u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(*bytes))
}

fn from_hex(text: &[u8]) -> Option<[u8; 16]> {
    let digits = <&[u8; 32]>::try_from(text).ok()?;
    let mut bytes = [0; 16];
    for (byte, pair) in bytes.iter_mut().zip(digits.chunks(2)) {
        for &digit in pair {
            // By hand: the readers of `std` take capitals, and a sign in front.
            let value = match digit {
                b'0'..=b'9' => digit - b'0',
                b'a'..=b'f' => digit - b'a' + 10,
                _ => return None,
            };
            *byte = (*byte << 4) + value;
        }
    }
    Some(bytes)
}

impl TextForm for EmailId {
    fn text(&self) -> String {
        numbered('e', self.0)
    }

    fn parse(text: &str) -> Option<Self> {
        number('e', text)?.try_into().ok()
    }
}

impl TextForm for MailboxId {
    fn text(&self) -> String {
        numbered('m', self.0)
    }

    fn parse(text: &str) -> Option<Self> {
        number('m', text)?.try_into().ok()
    }
}

impl TextForm for State {
    fn text(&self) -> String {
        numbered('s', self.0)
    }

    fn parse(text: &str) -> Option<Self> {
        number('s', text)?.try_into().ok()
    }
}

/// The letter and the number, which is not negative, in the digits of RFC 4648, table 4.
fn numbered(letter: char, mut number: i64) -> String {
    const DIGITS: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut text = String::from(letter);
    loop {
        let [.., low] = (number % 32).to_be_bytes();
        text.insert(1, char::from(DIGITS[usize::from(low)]));
        number /= 32;
        if number == 0 {
            return text;
        }
    }
}

/// The other way. None for any text that [`numbered`] does not write.
fn number(letter: char, text: &str) -> Option<i64> {
    // The letter and the 13 digits of 2^63 − 1.
    if text.len() > 14 {
        return None;
    }
    let digits = text.strip_prefix(letter)?.as_bytes();
    // No digit at all, or a zero in front of others.
    if matches!(digits, [] | [b'0', _, ..]) {
        return None;
    }
    digits.iter().try_fold(0_i64, |number, &digit| {
        let value = match digit {
            b'0'..=b'9' => digit - b'0',
            b'A'..=b'V' => digit - b'A' + 10,
            _ => return None,
        };
        // 13 digits can be above 2^64.
        number.checked_mul(32)?.checked_add(value.into())
    })
}

fn at_least(least: i64, number: i64) -> Result<i64, Error> {
    if number < least {
        return Err(Error::WrongShape);
    }
    Ok(number)
}

/// [`Error::WrongShape`] for a number below 1.
impl TryFrom<i64> for EmailId {
    type Error = Error;

    fn try_from(number: i64) -> Result<Self, Error> {
        at_least(1, number).map(Self)
    }
}

/// [`Error::WrongShape`] for a number below 1.
impl TryFrom<i64> for MailboxId {
    type Error = Error;

    fn try_from(number: i64) -> Result<Self, Error> {
        at_least(1, number).map(Self)
    }
}

/// [`Error::WrongShape`] for a number below 0.
impl TryFrom<i64> for State {
    type Error = Error;

    fn try_from(number: i64) -> Result<Self, Error> {
        at_least(0, number).map(Self)
    }
}

impl EmailId {
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl MailboxId {
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl State {
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}
