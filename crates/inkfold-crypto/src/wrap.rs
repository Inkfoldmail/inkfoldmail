//! The account root key (ARK) under the recovery words, and the account's other keys under the ARK (spec B6.1 and B6.3;
//! SCR-007, Changes 3 to 8, 10 and 11).
//!
//! **Not reviewed by a cryptographer: for disposable test keys only** (spec B6.9). The bytes may still change.
//!
//! XChaCha20-Poly1305 under `HKDF-SHA256(ikm = secret, salt = account_uuid, info = label)`. Every seal draws its own
//! nonce, and nothing public takes one.
//!
//! **An old wrap still opens.** The version that comes back shows only that a blob was once genuine. A caller that knows
//! no better passes 1 as the lowest version, and then every old blob is accepted.
//!
//! The names of the fields lower the risk of mixing two inputs up. They do not detect it: a sealer that gets the ARK as
//! the entropy seals without an error.
//!
//! No vault binary may link this module (INV-3, `cargo xtask check-layers`).

use core::fmt;
use core::ops::RangeInclusive;

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::fields::{Budget, Field, Refusal, Value, exactly, prefixed_len, write, write_prefixed};
use crate::hpke::{Secret, Suite};
use crate::labels;

#[cfg(test)]
mod tests;

/// The largest `OpenPGP` key that is wrapped, in bytes.
pub const MAX_OPENPGP_LEN: usize = 65_536;

/// The first byte of both stored forms.
const LAYOUT: u8 = 0x01;

/// The length of an ARK, an entropy, a derived key and every key but the `OpenPGP` one.
const SECRET_LEN: usize = 32;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// What the recovery wrap holds: three fields of 32 bytes, each with its prefix.
const RECOVERY_PLAINTEXT_LEN: usize = 120;

// The build fails without the features that make these types wipe themselves. A test would not notice: in a build of the
// whole workspace another crate can turn them on.
const _: () = {
    const fn wiped_when_dropped<T: ZeroizeOnDrop>() {}
    wiped_when_dropped::<XChaCha20Poly1305>();
    wiped_when_dropped::<Sha256>();
};

/// Why nothing came back. None carries data (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input is not one that a reader opens or a sealer seals. No key was tried.
    Refused,
    /// The wrap did not open, or what it holds has another form. It does not say which, or why.
    Open,
    /// The system gave no randomness. Nothing was sealed.
    Randomness,
    /// The library failed. Nothing was sealed.
    Seal,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Refused => "the input was refused",
            Self::Open => "the wrap could not be opened",
            Self::Randomness => "the system gave no randomness",
            Self::Seal => "the wrap could not be sealed",
        })
    }
}

impl core::error::Error for Error {}

/// Draws 32 bytes from the system's random source: a new ARK, or the entropy of new recovery words.
///
/// # Errors
///
/// [`Error::Randomness`] if the system gives none.
pub fn random_secret() -> Result<Secret, Error> {
    random_secret_from(getrandom::fill)
}

fn random_secret_from(random: impl Random) -> Result<Secret, Error> {
    let mut bytes = Zeroizing::new(vec![0; SECRET_LEN]);
    random(&mut bytes).map_err(|_| Error::Randomness)?;
    Ok(Secret(bytes))
}

/// Fills a buffer from a random source. In the product that is always `getrandom::fill`.
trait Random: FnOnce(&mut [u8]) -> Result<(), getrandom::Error> {}

impl<F: FnOnce(&mut [u8]) -> Result<(), getrandom::Error>> Random for F {}

/// The two Ed25519 private keys (seeds, not scalars) that come from the recovery words.
#[derive(Debug)]
pub struct RecoverySeeds {
    /// Signs recovery calls and the call that activates the account.
    pub sig: Secret,
    /// The member recovery key.
    pub reset: Secret,
}

/// The two seeds of `entropy`, the 32 bytes behind the recovery words.
///
/// # Errors
///
/// [`Error::Refused`] if `entropy` is not 32 bytes long.
pub fn recovery_seeds(entropy: &[u8], account_uuid: &[u8; 16]) -> Result<RecoverySeeds, Error> {
    of_32_bytes(entropy)?;
    let seed = |label| derive(entropy, account_uuid, label, SECRET_LEN).ok_or(Error::Seal);
    Ok(RecoverySeeds {
        sig: seed(labels::RECOVERY_SIG)?,
        reset: seed(labels::RECOVERY_RESET)?,
    })
}

/// What wraps the ARK. There is no other factor at rest (SCR-007, Change 6, and Part 1b, which is not accepted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactorKind {
    /// The recovery words.
    Recovery,
}

impl FactorKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Recovery => "recovery",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Recovery => labels::RECOVERY_WRAP,
        }
    }
}

/// An ARK to seal under the recovery words.
pub struct ArkToSeal<'a> {
    /// The 32 bytes behind the recovery words.
    pub entropy: &'a [u8],
    pub account_uuid: &'a [u8; 16],
    /// 1 for an account's first ARK. Never 0.
    pub ark_version: u32,
    /// The 32 bytes of the ARK.
    pub ark: &'a [u8],
    /// The SHA-256 of the owner roster that this device has pinned, over its signed bytes without the signatures.
    pub roster_fingerprint: &'a [u8; 32],
    /// The Ed25519 identity key of the install that this device has pinned.
    pub identity_pub: &'a [u8; 32],
}

/// Seals an ARK and gives the bytes to store, a `WrappedArk`.
///
/// # Errors
///
/// [`Error::Refused`] for an entropy or an ARK that is not 32 bytes long and for version 0. Then
/// [`Error::Randomness`], or [`Error::Seal`].
pub fn seal_ark(input: &ArkToSeal<'_>) -> Result<Vec<u8>, Error> {
    seal_ark_from(input, getrandom::fill)
}

fn seal_ark_from(input: &ArkToSeal<'_>, random: impl Random) -> Result<Vec<u8>, Error> {
    of_32_bytes(input.entropy)?;
    of_32_bytes(input.ark)?;
    at_least(1, input.ark_version)?;
    let kind = FactorKind::Recovery;
    let inside = [
        Value::Bytes(input.ark),
        Value::Bytes(input.roster_fingerprint),
        Value::Bytes(input.identity_pub),
    ];
    // Room for all of it, so that it never grows and leaves a copy behind.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(prefixed_len(&inside)));
    write_prefixed(&inside, &mut plaintext);
    seal(
        &derive(input.entropy, input.account_uuid, kind.label(), SECRET_LEN).ok_or(Error::Seal)?,
        &ark_aad(input.account_uuid, kind, b"", input.ark_version),
        plaintext,
        [
            Value::Text(kind.name()),
            Value::Bytes(b""),
            Value::U32(input.ark_version),
        ],
        random,
    )
}

/// A stored `WrappedArk`, and what the caller expects of it.
pub struct ArkToOpen<'a> {
    /// The stored bytes.
    pub stored: &'a [u8],
    /// The 32 bytes behind the recovery words.
    pub entropy: &'a [u8],
    pub account_uuid: &'a [u8; 16],
    pub factor_kind: FactorKind,
    /// Empty for the recovery words. Any other is refused.
    pub factor_id: &'a [u8],
    /// The lowest version to accept, or 1 when the caller knows no better.
    pub lowest_ark_version: u32,
}

/// What a recovery wrap holds. A recovering app pins the last two, and never one that the vault names.
#[derive(Debug)]
pub struct OpenedArk {
    pub ark: Secret,
    /// The version in the stored bytes. An old wrap has an old one, and still opens.
    pub ark_version: u32,
    pub roster_fingerprint: [u8; 32],
    pub identity_pub: [u8; 32],
}

/// Opens a stored `WrappedArk`. `budget` pays for the stored bytes, 213 bytes and 5 fields, and for nothing else.
///
/// # Errors
///
/// [`Error::Refused`] before a key is tried, also if `budget` does not cover the input. Then [`Error::Open`]: wrong
/// recovery words, another account or changed bytes.
pub fn open_ark(input: &ArkToOpen<'_>, budget: &mut Budget) -> Result<OpenedArk, Error> {
    of_32_bytes(input.entropy)?;
    let lengths = RECOVERY_PLAINTEXT_LEN..=RECOVERY_PLAINTEXT_LEN;
    let name = input.factor_kind.name();
    let largest = largest(name.len() + size_of::<u32>(), &lengths);
    let [kind, id, version, nonce, ct] = stored_fields(input.stored, largest, budget)?;
    if kind.bytes() != name.as_bytes() || id.bytes() != input.factor_id || !id.bytes().is_empty() {
        return Err(Error::Refused);
    }
    let ark_version = at_least(input.lowest_ark_version, version.u32().map_err(refused)?)?;
    let sealed = Sealed::new(nonce, ct, &lengths)?;
    let key = derive(
        input.entropy,
        input.account_uuid,
        input.factor_kind.label(),
        SECRET_LEN,
    )
    .ok_or(Error::Open)?;
    let aad = ark_aad(
        input.account_uuid,
        input.factor_kind,
        input.factor_id,
        ark_version,
    );
    let plaintext = sealed.open(&key, &aad)?;
    // Not the caller's budget: a refusal in here is `Open`, which is also the answer to wrong recovery words.
    let mut inside = Budget {
        bytes: RECOVERY_PLAINTEXT_LEN,
        fields: 3,
    };
    let [ark, roster_fingerprint, identity_pub] =
        exactly(&plaintext, &mut inside).map_err(|_| Error::Open)?;
    let ark: &[u8; SECRET_LEN] = ark.array().map_err(|_| Error::Open)?;
    Ok(OpenedArk {
        ark: secret(ark),
        ark_version,
        roster_fingerprint: *roster_fingerprint.array().map_err(|_| Error::Open)?,
        identity_pub: *identity_pub.array().map_err(|_| Error::Open)?,
    })
}

/// The type of a key under the ARK. There is none for a device-list key or an index key (SCR-007, Change 11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    Openpgp,
    Mek,
    ThreadHmac,
    Aik,
}

impl KeyType {
    const fn name(self) -> &'static str {
        match self {
            Self::Openpgp => "openpgp",
            Self::Mek => "mek",
            Self::ThreadHmac => "thread-hmac",
            Self::Aik => "aik",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Openpgp => labels::ARK_KEY_OPENPGP,
            Self::Mek => labels::ARK_KEY_MEK,
            Self::ThreadHmac => labels::ARK_KEY_THREAD_HMAC,
            Self::Aik => labels::ARK_KEY_AIK,
        }
    }

    /// The lengths that a plaintext may have.
    const fn lengths(self) -> RangeInclusive<usize> {
        match self {
            Self::Openpgp => 1..=MAX_OPENPGP_LEN,
            // The number of the suite, then the private key.
            Self::Mek => 34..=34,
            Self::ThreadHmac | Self::Aik => SECRET_LEN..=SECRET_LEN,
        }
    }
}

/// A key under the ARK. `S` is `&[u8]` for a sealer and [`Secret`] from a reader.
pub enum Key<S> {
    /// One `OpenPGP` transferable secret key: binary, without a passphrase, with every subkey. It is not looked into.
    /// 1 to [`MAX_OPENPGP_LEN`] bytes.
    Openpgp(S),
    /// The private key of the mailbox encryption key, 32 bytes, and its suite.
    Mek { suite: Suite, private_key: S },
    /// 32 bytes.
    ThreadHmac(S),
    /// An Ed25519 private key (seed), 32 bytes.
    Aik(S),
}

impl<S> Key<S> {
    #[must_use]
    pub const fn key_type(&self) -> KeyType {
        match self {
            Self::Openpgp(_) => KeyType::Openpgp,
            Self::Mek { .. } => KeyType::Mek,
            Self::ThreadHmac(_) => KeyType::ThreadHmac,
            Self::Aik(_) => KeyType::Aik,
        }
    }
}

/// Shows the type only, whatever `S` is.
impl<S> fmt::Debug for Key<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({:?}, ..)", self.key_type())
    }
}

/// A key to seal under the ARK.
pub struct KeyToSeal<'a> {
    /// The 32 bytes of the ARK.
    pub ark: &'a [u8],
    /// The version of that ARK. Never 0.
    pub ark_version: u32,
    pub account_uuid: &'a [u8; 16],
    pub key: Key<&'a [u8]>,
    /// 1 for an account's first key of its type, and one more each time the key changes. Never 0.
    pub key_version: u32,
}

/// Seals a key under the ARK and gives the bytes to store, a `WrappedKey`.
///
/// # Errors
///
/// [`Error::Refused`] for an ARK or a key of another length and for a version 0. Then [`Error::Randomness`], or
/// [`Error::Seal`].
pub fn seal_key(input: &KeyToSeal<'_>) -> Result<Vec<u8>, Error> {
    seal_key_from(input, getrandom::fill)
}

fn seal_key_from(input: &KeyToSeal<'_>, random: impl Random) -> Result<Vec<u8>, Error> {
    of_32_bytes(input.ark)?;
    at_least(1, input.ark_version)?;
    at_least(1, input.key_version)?;
    let key_type = input.key.key_type();
    let number;
    let (prefix, key): (&[u8], _) = match input.key {
        Key::Mek { suite, private_key } => {
            number = (suite as u16).to_be_bytes();
            (&number, private_key)
        }
        Key::Openpgp(key) | Key::ThreadHmac(key) | Key::Aik(key) => (&[], key),
    };
    // Before the key is copied, so that a caller cannot make this allocate more than the largest key.
    if !key_type.lengths().contains(&(prefix.len() + key.len())) {
        return Err(Error::Refused);
    }
    // Allocates once, at the full length.
    let plaintext = Zeroizing::new([prefix, key].concat());
    seal(
        &derive(input.ark, input.account_uuid, key_type.label(), SECRET_LEN).ok_or(Error::Seal)?,
        &key_aad(
            input.account_uuid,
            key_type,
            input.key_version,
            input.ark_version,
        ),
        plaintext,
        [
            Value::Text(key_type.name()),
            Value::U32(input.key_version),
            Value::U32(input.ark_version),
        ],
        random,
    )
}

/// A stored `WrappedKey`, and what the caller expects of it.
pub struct KeyToOpen<'a> {
    /// The stored bytes.
    pub stored: &'a [u8],
    /// The 32 bytes of the ARK.
    pub ark: &'a [u8],
    /// The version of that ARK. A key wrapped under another one is refused.
    pub ark_version: u32,
    pub account_uuid: &'a [u8; 16],
    pub key_type: KeyType,
    /// The lowest version to accept, or 1 when the caller knows no better.
    pub lowest_key_version: u32,
}

/// A key that was under the ARK.
#[derive(Debug)]
pub struct OpenedKey {
    pub key: Key<Secret>,
    /// The version in the stored bytes. An old wrap has an old one, and still opens.
    pub key_version: u32,
}

/// Opens a stored `WrappedKey`. `budget` pays for the stored bytes and 5 fields.
///
/// # Errors
///
/// [`Error::Refused`] before a key is tried, also if `budget` does not cover the input. Then [`Error::Open`]: another
/// ARK, another account, changed bytes, or a MEK of a suite that spec B6.6 does not list.
pub fn open_key(input: &KeyToOpen<'_>, budget: &mut Budget) -> Result<OpenedKey, Error> {
    of_32_bytes(input.ark)?;
    let key_type = input.key_type;
    let (name, lengths) = (key_type.name(), key_type.lengths());
    let largest = largest(name.len() + 2 * size_of::<u32>(), &lengths);
    let [stored_type, key_version, ark_version, nonce, ct] =
        stored_fields(input.stored, largest, budget)?;
    if stored_type.bytes() != name.as_bytes() {
        return Err(Error::Refused);
    }
    let key_version = at_least(
        input.lowest_key_version,
        key_version.u32().map_err(refused)?,
    )?;
    // Its own check of 0, so that a caller with an ARK of version 0 gets no key either.
    if at_least(1, ark_version.u32().map_err(refused)?)? != input.ark_version {
        return Err(Error::Refused);
    }
    let sealed = Sealed::new(nonce, ct, &lengths)?;
    let key =
        derive(input.ark, input.account_uuid, key_type.label(), SECRET_LEN).ok_or(Error::Open)?;
    let aad = key_aad(input.account_uuid, key_type, key_version, input.ark_version);
    let plaintext = sealed.open(&key, &aad)?;
    let key = match key_type {
        KeyType::Openpgp => Key::Openpgp(plaintext),
        KeyType::ThreadHmac => Key::ThreadHmac(plaintext),
        KeyType::Aik => Key::Aik(plaintext),
        KeyType::Mek => {
            let (number, private_key) = plaintext.split_first_chunk().ok_or(Error::Open)?;
            let suite = [Suite::X25519, Suite::XWing]
                .into_iter()
                .find(|suite| (*suite as u16).to_be_bytes() == *number)
                .ok_or(Error::Open)?;
            Key::Mek {
                suite,
                private_key: secret(private_key),
            }
        }
    };
    Ok(OpenedKey { key, key_version })
}

fn ark_aad(
    account_uuid: &[u8; 16],
    factor_kind: FactorKind,
    factor_id: &[u8],
    ark_version: u32,
) -> Vec<u8> {
    let mut aad = Vec::new();
    let fields = [
        Value::Bytes(&[LAYOUT]),
        Value::Id(account_uuid),
        Value::Text(factor_kind.name()),
        Value::Bytes(factor_id),
        Value::U32(ark_version),
    ];
    write(labels::ARK_WRAP, &fields, &mut aad);
    aad
}

fn key_aad(
    account_uuid: &[u8; 16],
    key_type: KeyType,
    key_version: u32,
    ark_version: u32,
) -> Vec<u8> {
    let mut aad = Vec::new();
    let fields = [
        Value::Bytes(&[LAYOUT]),
        Value::Id(account_uuid),
        Value::Text(key_type.name()),
        Value::U32(key_version),
        Value::U32(ark_version),
    ];
    write(labels::ARK_KEY, &fields, &mut aad);
    aad
}

/// HKDF-SHA256, extract and then expand. `None` only for a length above 255 hashes, which nothing here asks for.
fn derive(ikm: &[u8], salt: &[u8], info: impl AsRef<[u8]>, len: usize) -> Option<Secret> {
    let mut okm = Zeroizing::new(vec![0; len]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info.as_ref(), &mut okm)
        .ok()?;
    Some(Secret(okm))
}

/// Draws a nonce, seals `plaintext` in place, and writes the stored form: the layout byte, `head`, the nonce and the
/// ciphertext with its tag.
fn seal(
    key: &Secret,
    aad: &[u8],
    mut plaintext: Zeroizing<Vec<u8>>,
    head: [Value<'_>; 3],
    random: impl Random,
) -> Result<Vec<u8>, Error> {
    let mut nonce = [0; NONCE_LEN];
    random(&mut nonce).map_err(|_| Error::Randomness)?;
    let tag = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Seal)?
        .encrypt_inout_detached(&nonce.into(), aad, plaintext.as_mut_slice().into())
        .map_err(|_| Error::Seal)?;
    // Ciphertext from here on, so it may grow.
    let mut ct = plaintext;
    ct.extend_from_slice(&tag);
    let [first, second, third] = head;
    let mut stored = vec![LAYOUT];
    write_prefixed(
        &[
            first,
            second,
            third,
            Value::Bytes(&nonce),
            Value::Bytes(&ct),
        ],
        &mut stored,
    );
    Ok(stored)
}

/// The largest length of a stored form: the layout byte, five prefixes, `head` bytes in the first three fields, the
/// nonce, the largest ciphertext and its tag.
const fn largest(head: usize, lengths: &RangeInclusive<usize>) -> usize {
    1 + 5 * size_of::<u64>() + head + NONCE_LEN + *lengths.end() + TAG_LEN
}

/// The five fields of a stored form: the largest length first, then the layout byte, then the budget, then the framing.
fn stored_fields<'a>(
    stored: &'a [u8],
    largest: usize,
    budget: &mut Budget,
) -> Result<[Field<'a>; 5], Error> {
    if stored.len() > largest {
        return Err(Error::Refused);
    }
    let Some((&LAYOUT, rest)) = stored.split_first() else {
        return Err(Error::Refused);
    };
    budget.bytes = budget
        .bytes
        .checked_sub(stored.len())
        .ok_or(Error::Refused)?;
    exactly(rest, budget).map_err(refused)
}

/// A nonce and a ciphertext of the right lengths.
struct Sealed<'a> {
    nonce: &'a [u8; NONCE_LEN],
    ciphertext: &'a [u8],
    tag: &'a [u8; TAG_LEN],
}

impl<'a> Sealed<'a> {
    fn new(
        nonce: Field<'a>,
        ct: Field<'a>,
        lengths: &RangeInclusive<usize>,
    ) -> Result<Self, Error> {
        let nonce = nonce.array().map_err(refused)?;
        let (ciphertext, tag) = ct.bytes().split_last_chunk().ok_or(Error::Refused)?;
        if !lengths.contains(&ciphertext.len()) {
            return Err(Error::Refused);
        }
        Ok(Self {
            nonce,
            ciphertext,
            tag,
        })
    }

    fn open(&self, key: &Secret, aad: &[u8]) -> Result<Secret, Error> {
        let mut text = secret(self.ciphertext);
        XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| Error::Open)?
            .decrypt_inout_detached(
                self.nonce.into(),
                aad,
                text.0.as_mut_slice().into(),
                self.tag.into(),
            )
            .map_err(|_| Error::Open)?;
        Ok(text)
    }
}

fn secret(bytes: &[u8]) -> Secret {
    Secret(Zeroizing::new(bytes.to_vec()))
}

fn of_32_bytes(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() == SECRET_LEN {
        Ok(())
    } else {
        Err(Error::Refused)
    }
}

/// The version, unless it is 0 or below the lowest one. A lowest version of 0 allows no 0 either.
fn at_least(lowest: u32, version: u32) -> Result<u32, Error> {
    if version == 0 || version < lowest {
        Err(Error::Refused)
    } else {
        Ok(version)
    }
}

fn refused(_: Refusal) -> Error {
    Error::Refused
}
