//! Bytes in JSON: base64url without padding (SCR-053, decision 4; RFC 4648, section 5).

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::text::{TextForm, text_form};

/// Bytes of any length. Not for a secret: nothing here is wiped. `==` is not constant time, so it compares no
/// secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

/// Exactly `N` bytes: `edgeSig` is a `FixedBytes<64>`. Not for a secret: nothing here is wiped. `==` is not
/// constant time, so it compares no secrets. The order is that of the bytes, not that of their texts.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FixedBytes<const N: usize>(pub [u8; N]);

/// From `MIN` to `MAX` bytes, both allowed. Made from [`Bytes`]. Not for a secret: nothing here is wiped. `==`
/// is not constant time, so it compares no secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Bytes")]
pub struct BytesBetween<const MIN: usize, const MAX: usize>(Bytes);

/// [`Error::WrongShape`] for too few or too many bytes.
impl<const MIN: usize, const MAX: usize> TryFrom<Bytes> for BytesBetween<MIN, MAX> {
    type Error = Error;

    fn try_from(bytes: Bytes) -> Result<Self, Error> {
        if !(MIN..=MAX).contains(&bytes.0.len()) {
            return Err(Error::WrongShape);
        }
        Ok(Self(bytes))
    }
}

impl<const MIN: usize, const MAX: usize> BytesBetween<MIN, MAX> {
    #[must_use]
    pub fn get(&self) -> &[u8] {
        &self.0.0
    }
}

text_form!(Bytes);
text_form!(FixedBytes<N>);

impl TextForm for Bytes {
    fn text(&self) -> String {
        base64url(&self.0)
    }

    fn parse(text: &str) -> Option<Self> {
        decode(text).map(Self)
    }
}

impl<const N: usize> TextForm for FixedBytes<N> {
    fn text(&self) -> String {
        base64url(&self.0)
    }

    fn parse(text: &str) -> Option<Self> {
        decode(text)?.try_into().ok().map(Self)
    }
}

fn base64url(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut three = [0; 3];
        three[..chunk.len()].copy_from_slice(chunk);
        let [a, b, c] = three;
        let bits = u32::from_be_bytes([0, a, b, c]);
        // One letter more than there are bytes.
        for shift in [18, 12, 6, 0].into_iter().take(chunk.len() + 1) {
            let [.., low] = (bits >> shift).to_be_bytes();
            text.push(char::from(LETTERS[usize::from(low % 64)]));
        }
    }
    text
}

/// The other way. None for any text that [`base64url`] does not write.
fn decode(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() * 3 / 4);
    // Bits that are read and not yet written, fewer than 8 of them after each letter.
    let (mut held, mut bits) = (0_u16, 0);
    for letter in text.bytes() {
        let six = match letter {
            b'A'..=b'Z' => letter - b'A',
            b'a'..=b'z' => letter - b'a' + 26,
            b'0'..=b'9' => letter - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        held = (held << 6) + u16::from(six);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let [_, byte] = (held >> bits).to_be_bytes();
            bytes.push(byte);
            held %= 1 << bits;
        }
    }
    // 6 bits left is a letter too many. Fewer belong to no byte and must be zero.
    (bits < 6 && held == 0).then_some(bytes)
}
