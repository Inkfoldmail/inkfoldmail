#![forbid(unsafe_code)]
//! The sealed envelope of spec B5.2, step 3, as a container: [`seal`] writes it and [`open`] reads it.
//!
//! The header and the order of the reader's checks are those of SCR-046. **Not reviewed by a
//! cryptographer.** The plaintext and the routing bytes are bytes to `seal` and `open`: [`Plaintext`] has the
//! fields of the plaintext, those of the routing record are in `inkfold-wire`. [`smallest_bucket`] says which
//! padding bucket a message gets (SCR-138); `inkfold-pgp` pads it (card T05c). The interface is provisional
//! until the contracts are frozen.

mod error;
mod plaintext;

use inkfold_crypto::hpke::{self, Secret, Suite};
use inkfold_crypto::labels;
pub use inkfold_wire::SizeBucket;

pub use error::Error;
pub use plaintext::{
    Address, Attachment, AuthResults, CheckResult, Cut, LARGEST_PLAINTEXT, Marks, Plaintext,
    PlaintextError, Policy, Signature, ip_net,
};

const MAGIC: [u8; 2] = *b"VE";
const VERSION: u8 = 0x01;

/// The sizes that padding brings a content up to, in bytes, in the order of spec B5.2 step 5. The
/// number of each is its index here (SCR-047).
pub const BUCKET_SIZES: [usize; 8] = [
    4 << 10,
    16 << 10,
    64 << 10,
    256 << 10,
    1 << 20,
    4 << 20,
    16 << 20,
    64 << 20,
];

/// The smallest bucket whose size is at least `smallest_body`, or `None` above the largest: nothing is
/// sealed then. `smallest_body` is what `inkfold_pgp::smallest_body` gives for the length of the message.
#[must_use]
pub fn smallest_bucket(smallest_body: u64) -> Option<SizeBucket> {
    let number = BUCKET_SIZES
        .iter()
        .position(|&size| size as u64 >= smallest_body)?;
    SizeBucket::try_from(u8::try_from(number).ok()?).ok()
}

/// The routing record as it is stored, byte for byte. An envelope opens only beside the routing bytes it
/// was sealed with. It has no `Debug`, because the bytes name an account.
#[derive(Clone, Copy)]
pub struct RoutingBytes<'a>(pub &'a [u8]);

/// What one or more calls of [`open`] may still read (INV-5). A call takes the container's length out of
/// it, also when it then fails, unless the error is [`Error::OverBudget`], which takes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Bytes of input that may still be read.
    pub bytes: usize,
}

/// Seals `plaintext` to an account's public key and gives the whole container. `suite` is the suite of
/// that key.
///
/// # Errors
///
/// [`Error::Hpke`], as [`hpke::seal_once`] gives it. [`Error::WrongLength`] if an encapsulation did not fit
/// the header, which no suite of today can cause.
pub fn seal(
    suite: Suite,
    mek_pub: &[u8],
    routing: RoutingBytes<'_>,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let info = labels::ENVELOPE.as_bytes();
    let sealed =
        hpke::seal_once(suite, mek_pub, info, routing.0, plaintext).map_err(Error::Hpke)?;
    Ok([
        &MAGIC[..],
        &[VERSION],
        &integer(suite as u16),
        &length(sealed.encapsulation.len())?,
        &sealed.encapsulation,
        &sealed.ciphertext,
    ]
    .concat())
}

/// Opens a container with the account's private key. `suite` is the suite of that key.
///
/// # Errors
///
/// The refusals of [`Error`], in its order, before the private key is looked at. Then [`Error::Hpke`], as
/// [`hpke::open`] gives it.
pub fn open(
    suite: Suite,
    private_key: &[u8],
    routing: RoutingBytes<'_>,
    container: &[u8],
    budget: &mut Budget,
) -> Result<Secret, Error> {
    let (enc, ct) = read(suite, container, budget)?;
    let info = labels::ENVELOPE.as_bytes();
    hpke::open(suite, private_key, enc, info, routing.0, ct).map_err(Error::Hpke)
}

/// The encapsulation and the ciphertext of a container for a key of `suite`. The checks and their order are
/// those of SCR-046, decision 4. Both parts borrow from the container: nothing is reserved.
fn read<'a>(
    suite: Suite,
    container: &'a [u8],
    budget: &mut Budget,
) -> Result<(&'a [u8], &'a [u8]), Error> {
    budget.bytes = budget
        .bytes
        .checked_sub(container.len())
        .ok_or(Error::OverBudget)?;
    let (&[v, e, version, s0, s1, n0, n1], rest) =
        container.split_first_chunk().ok_or(Error::CutShort)?;
    if [v, e] != MAGIC {
        return Err(Error::WrongMagic);
    }
    if version != VERSION {
        return Err(Error::UnknownVersion);
    }
    // No wildcard arm: a new suite must stop the build here until the list below has it too.
    match suite {
        Suite::X25519 | Suite::XWing => {}
    }
    let named = [Suite::X25519, Suite::XWing]
        .into_iter()
        .find(|listed| integer(*listed as u16) == [s0, s1])
        .ok_or(Error::UnknownSuite)?;
    if named != suite {
        return Err(Error::WrongSuite);
    }
    if [n0, n1] != length(suite.encapsulation_len())? {
        return Err(Error::WrongLength);
    }
    rest.split_at_checked(suite.encapsulation_len())
        .ok_or(Error::CutShort)
}

/// The one place with the byte order of the header (SCR-046, decision 1).
const fn integer(value: u16) -> [u8; 2] {
    value.to_be_bytes()
}

fn length(bytes: usize) -> Result<[u8; 2], Error> {
    u16::try_from(bytes)
        .map(integer)
        .map_err(|_| Error::WrongLength)
}
