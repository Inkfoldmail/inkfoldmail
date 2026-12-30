//! The DKIM keys of each domain and the one thing they sign: a `DKIM-Signature` field that is written here, over
//! header fields that are checked here (SCR-057; RFC 6376, RFC 8463). Pure, the time is a value.
//!
//! Not reviewed by a cryptographer. No memory is locked yet (SCR-058).

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use inkfold_obs::Redacted;
use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::sign::Signer;

use crate::key::SignRefused;

/// The header fields that a request may hold, in this order, each at most once (SCR-057, decision 3).
const NAMES: [&str; 12] = [
    "from",
    "to",
    "cc",
    "subject",
    "date",
    "message-id",
    "reply-to",
    "in-reply-to",
    "references",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
];

/// Five days in seconds, from `t=` to `x=`.
const LIFE: u64 = 432_000;
/// The largest number that `x=` has room for: 12 digits.
const LAST_TIME: u64 = 999_999_999_999;

/// A `SubjectPublicKeyInfo` of an RSA key with a modulus of 2,048 bits and the exponent 65,537 is this, then 256 bytes,
/// then [`RSA_END`]. The `00` at the end says that the highest of the 2,048 bits is set.
const RSA_START: &[u8] = b"\x30\x82\x01\x22\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x03\x82\x01\x0f\x00\
                           \x30\x82\x01\x0a\x02\x82\x01\x01\x00";
const RSA_END: &[u8] = b"\x02\x03\x01\x00\x01";

/// Why the keys of a domain were not taken. It does not say what was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainRefused {
    /// Not a name of 1 to 253 bytes with a dot, in lower-case letters, digits and inner hyphens.
    Name,
    /// Not one label of such a name.
    Selector,
    /// Both keys have the same selector (RFC 8463, 6).
    SameSelector,
    /// Not an Ed25519 key in PKCS #8.
    Ed25519Key,
    /// Not an RSA key of 2,048 bits with the exponent 65,537 in PKCS #8.
    RsaKey,
    /// The domain is there already.
    Twice,
}

/// The current keys of one domain. It cannot be copied, nothing gives a key out, and it has no `Debug`.
pub struct Domain {
    name: String,
    ed25519: Key,
    rsa: Key,
}

struct Key {
    selector: String,
    signer: Box<dyn Signer>,
    /// The `SubjectPublicKeyInfo` of an Ed25519 key that was loaded; else empty. An RSA key cannot be the link's.
    public: Vec<u8>,
}

/// Every domain that this daemon signs for.
pub struct Domains(Vec<Domain>);

impl Domain {
    /// Each key comes with its selector. Takes the only copy of the keys' bytes. The library wipes them, also when
    /// anything here is refused.
    pub fn load(
        name: String,
        ed25519: (String, Vec<u8>),
        rsa: (String, Vec<u8>),
    ) -> Result<Self, DomainRefused> {
        // Both before the first refusal, so that no key is dropped unwiped.
        let ed25519_signer = signer(ed25519.1, SignatureScheme::ED25519);
        let rsa_signer = rsa_signer(rsa.1);
        let (signer, public) = ed25519_signer.ok_or(DomainRefused::Ed25519Key)?;
        let rsa = (rsa.0, rsa_signer.ok_or(DomainRefused::RsaKey)?);
        Self::checked(name, (ed25519.0, signer, public), rsa)
    }

    /// Signs through these signers, which the caller has checked. For tests only: a domain made here has no public
    /// half, so the start check would not see that its key is the link's.
    #[cfg(test)]
    pub fn with(
        name: String,
        ed25519: (String, Box<dyn Signer>),
        rsa: (String, Box<dyn Signer>),
    ) -> Result<Self, DomainRefused> {
        Self::checked(name, (ed25519.0, ed25519.1, Vec::new()), rsa)
    }

    fn checked(
        name: String,
        ed25519: (String, Box<dyn Signer>, Vec<u8>),
        rsa: (String, Box<dyn Signer>),
    ) -> Result<Self, DomainRefused> {
        if name.len() > 253 || !name.contains('.') || !name.split('.').all(is_label) {
            return Err(DomainRefused::Name);
        }
        if !is_label(&ed25519.0) || !is_label(&rsa.0) {
            return Err(DomainRefused::Selector);
        }
        if ed25519.0 == rsa.0 {
            return Err(DomainRefused::SameSelector);
        }
        let key = |selector, signer, public| Key {
            selector,
            signer,
            public,
        };
        Ok(Self {
            name,
            ed25519: key(ed25519.0, ed25519.1, ed25519.2),
            rsa: key(rsa.0, rsa.1, Vec::new()),
        })
    }

    /// The Ed25519 field and then the RSA field, each ready to stand in front of the message (SCR-057, decision 4).
    fn fields(
        &self,
        made: u64,
        ends: u64,
        body_hash: &[u8; 32],
        fields: &[u8],
    ) -> Result<Vec<u8>, SignRefused> {
        let names = NAMES.map(|name| format!("{name}:{name}")).join(":");
        let body_hash = base64(body_hash);
        let text = |algorithm, key: &Key| {
            format!(
                "v=1; a={algorithm}; c=relaxed/relaxed; d={}; s={}; t={made}; x={ends}; h={names}; bh={body_hash}; b=",
                self.name, key.selector
            )
        };
        let input = |text: &str| [fields, b"dkim-signature:", text.as_bytes()].concat();
        let field = |text: &str, signature: &[u8]| {
            let text = text.replace("; ", ";\r\n ");
            format!("DKIM-Signature: {text}{}\r\n", base64(signature))
        };
        let text_of_ed25519 = text("ed25519-sha256", &self.ed25519);
        let signature = sign_ed25519(&*self.ed25519.signer, &input(&text_of_ed25519))?;
        let first = field(&text_of_ed25519, &signature);
        let text_of_rsa = text("rsa-sha256", &self.rsa);
        // This signer hashes the input itself.
        let signature = sign(&*self.rsa.signer, &input(&text_of_rsa))?;
        Ok((first + &field(&text_of_rsa, &signature)).into_bytes())
    }
}

impl Domains {
    pub fn new(domains: Vec<Domain>) -> Result<Self, DomainRefused> {
        let mut names: Vec<_> = domains.iter().map(|domain| &domain.name).collect();
        names.sort_unstable();
        if names.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(DomainRefused::Twice);
        }
        Ok(Self(domains))
    }

    /// The public half of each Ed25519 key.
    pub fn public_halves(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().map(|domain| &*domain.ed25519.public)
    }

    /// Both signature fields for a message, or neither. No key is used before everything else is right.
    pub fn sign(
        &self,
        now: SystemTime,
        domain: &[u8],
        body_hash: &[u8; 32],
        fields: &[u8],
    ) -> Result<Redacted<Vec<u8>>, SignRefused> {
        let mut domains = self.0.iter();
        let domain = domains
            .find(|known| known.name.as_bytes() == domain)
            .ok_or(SignRefused::WrongValue)?;
        if !may_be_signed(fields) {
            return Err(SignRefused::WrongValue);
        }
        let since = now.duration_since(UNIX_EPOCH);
        let made = since.map_err(|_| SignRefused::Failed)?.as_secs();
        let ends = made.saturating_add(LIFE);
        if ends > LAST_TIME {
            return Err(SignRefused::Failed);
        }
        let signed = domain.fields(made, ends, body_hash, fields)?;
        Ok(Redacted::new(signed))
    }
}

/// Wipes `pkcs8`, whatever it is.
fn signer(pkcs8: Vec<u8>, scheme: SignatureScheme) -> Option<(Box<dyn Signer>, Vec<u8>)> {
    let key = default_provider()
        .key_provider
        .load_private_key(PrivatePkcs8KeyDer::from(pkcs8).into())
        .ok()?;
    Some((key.choose_scheme(&[scheme])?, key.public_key()?.to_vec()))
}

#[cfg(test)]
fn ed25519_signer(pkcs8: Vec<u8>) -> Option<Box<dyn Signer>> {
    Some(signer(pkcs8, SignatureScheme::ED25519)?.0)
}

fn rsa_signer(pkcs8: Vec<u8>) -> Option<Box<dyn Signer>> {
    let (signer, public) = signer(pkcs8, SignatureScheme::RSA_PKCS1_SHA256)?;
    is_rsa_2048(&public).then_some(signer)
}

/// Whether `public`, a `SubjectPublicKeyInfo`, is that of an RSA key of exactly 2,048 bits with the exponent 65,537.
fn is_rsa_2048(public: &[u8]) -> bool {
    public.len() == 294 && public.starts_with(RSA_START) && public.ends_with(RSA_END)
}

/// One label of a name in DNS, in lower case.
fn is_label(label: &str) -> bool {
    let allowed = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    (1..=63).contains(&label.len())
        && label.bytes().all(allowed)
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// The rules of SCR-057, decision 3. The pieces together are all of `fields`, so a byte behind the last CRLF is in a
/// piece too, and that piece is refused. The frame's budget has paid for the bytes, nothing is copied, and the
/// thirteenth line ends it.
fn may_be_signed(fields: &[u8]) -> bool {
    let mut names = NAMES.iter();
    let mut lines = fields.split_inclusive(|byte| *byte == b'\n');
    // With the order of the names, this also says that `from` is there.
    fields.starts_with(b"from:")
        && lines.all(|line| {
            let Some(line) = line.strip_suffix(b"\r\n") else {
                return false;
            };
            let mut parts = line.splitn(2, |byte| *byte == b':');
            let (Some(name), Some(value)) = (parts.next(), parts.next()) else {
                return false;
            };
            // It goes on behind the name of the line before.
            names.any(|known| known.as_bytes() == name) && is_relaxed(value)
        })
}

/// A value in the relaxed form (RFC 6376, 3.4.2). There is no LF in it, because the lines are split there.
fn is_relaxed(value: &[u8]) -> bool {
    !value.iter().any(|byte| b"\r\0\t".contains(byte))
        && !value.starts_with(b" ")
        && !value.ends_with(b" ")
        && !value.windows(2).any(|pair| pair == b"  ")
}

/// `PureEdDSA` over the SHA-256 of `input` (RFC 8463, 3).
fn sign_ed25519(signer: &dyn Signer, input: &[u8]) -> Result<Vec<u8>, SignRefused> {
    sign(signer, digest(&SHA256, input).as_ref())
}

fn sign(signer: &dyn Signer, message: &[u8]) -> Result<Vec<u8>, SignRefused> {
    signer.sign(message).map_err(|_| SignRefused::Failed)
}

/// With padding (RFC 4648, 4).
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let byte = |at| usize::from(chunk.get(at).copied().unwrap_or(0));
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for (at, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            text.push(if at <= chunk.len() {
                ALPHABET[bits >> shift & 63].into()
            } else {
                '='
            });
        }
    }
    text
}

#[cfg(test)]
pub mod tests;
