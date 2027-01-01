//! The making of keys (card T13d2a): the DKIM pair of a domain, and the link's key with its certificate. A made key
//! goes through the loader that reads it at a start, so a key that the daemon would refuse is an error here. Nothing
//! is written anywhere, and nothing calls this yet.
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use zeroize::Zeroizing;

use crate::dkim::{Domain, DomainRefused};
use crate::key::LinkKey;

/// The link's certificate up to the public key: version 3, serial number 1, `CN=inkfoldmail link` as issuer and
/// subject, from 2020-01-01 to 9999-12-31, both algorithms Ed25519, no extension (SCR-084, decision 4).
const BEFORE_THE_KEY: &[u8; 125] = b"\x30\x81\xe4\x30\x81\x97\xa0\x03\x02\x01\x02\x02\x01\x01\
    \x30\x05\x06\x03\x2b\x65\x70\
    \x30\x1b\x31\x19\x30\x17\x06\x03\x55\x04\x03\x0c\x10inkfoldmail link\
    \x30\x20\x17\x0d200101000000Z\x18\x0f99991231235959Z\
    \x30\x1b\x31\x19\x30\x17\x06\x03\x55\x04\x03\x0c\x10inkfoldmail link\
    \x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
/// The algorithm again, and the start of the signature.
const AFTER_THE_KEY: &[u8; 10] = b"\x30\x05\x06\x03\x2b\x65\x70\x03\x41\x00";

/// The last second of the year 9999.
const LAST_TIME: u64 = 253_402_300_799;

/// A private half in PKCS #8, wiped when it is dropped. No `Debug`, `Clone` or `Display`.
pub struct Private(Zeroizing<Vec<u8>>);

impl Private {
    /// A copy of its full size at once, for a loader, which wipes it.
    pub fn for_a_loader(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

/// One DKIM key: its selector, the private half in PKCS #8, and the public half as the DNS record needs it.
pub struct DkimKey<P> {
    pub selector: String,
    pub private: Private,
    pub public: P,
}

/// The pair of a domain. The public half of RSA is its `SubjectPublicKeyInfo`.
pub struct DkimPair {
    pub ed25519: DkimKey<[u8; 32]>,
    pub rsa: DkimKey<Vec<u8>>,
}

/// The link's key: the private half in PKCS #8, the public half, and the certificate that shows it.
pub struct LinkMade {
    pub private: Private,
    pub public: [u8; 32],
    pub certificate: [u8; 231],
}

/// Why no key was made. It holds no data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MakeRefused {
    /// After the year 9999.
    Time,
    /// The domain has a selector of that day already.
    SameDay,
    /// The library made no key, or the random source failed.
    Library,
    /// The loader of a DKIM domain refused what was made.
    Dkim(DomainRefused),
    /// The loader of the link's key refused what was made.
    Link,
}

/// The DKIM pair of `domain`, made at `now` in seconds since 1970. `taken` holds the selectors that the domain has.
///
/// # Errors
///
/// See [`MakeRefused`]. The time and the selectors are looked at before a key is made.
pub fn dkim_pair(domain: &str, now: u64, taken: &[&str]) -> Result<DkimPair, MakeRefused> {
    pair_from(domain, now, taken, ed25519, rsa)
}

/// The link's key and its certificate.
///
/// # Errors
///
/// [`MakeRefused::Library`] or [`MakeRefused::Link`].
pub fn link_key() -> Result<LinkMade, MakeRefused> {
    link_from(ed25519)
}

/// What the making of a key gives: the private half in PKCS #8, and the public half.
type Made<P> = Result<(Private, P), MakeRefused>;

/// [`dkim_pair`] with the making of the two keys handed in, so that a test can let it fail.
fn pair_from(
    domain: &str,
    now: u64,
    taken: &[&str],
    ed25519: impl FnOnce() -> Made<[u8; 32]>,
    rsa: impl FnOnce() -> Made<Vec<u8>>,
) -> Result<DkimPair, MakeRefused> {
    if now > LAST_TIME {
        return Err(MakeRefused::Time);
    }
    let day = day(now);
    let selectors = [format!("s{day}e"), format!("s{day}r")];
    if selectors.iter().any(|new| taken.contains(&new.as_str())) {
        return Err(MakeRefused::SameDay);
    }
    let [first, second] = selectors;
    let ed25519 = ed25519().map(|(private, public)| DkimKey {
        selector: first,
        private,
        public,
    })?;
    let rsa = rsa().map(|(private, public)| DkimKey {
        selector: second,
        private,
        public,
    })?;
    Domain::load(
        domain.into(),
        (ed25519.selector.clone(), ed25519.private.for_a_loader()),
        (rsa.selector.clone(), rsa.private.for_a_loader()),
    )
    .map_err(MakeRefused::Dkim)?;
    Ok(DkimPair { ed25519, rsa })
}

fn link_from(ed25519: impl FnOnce() -> Made<[u8; 32]>) -> Result<LinkMade, MakeRefused> {
    let (private, public) = ed25519()?;
    LinkKey::load(private.for_a_loader()).map_err(|_| MakeRefused::Link)?;
    Ok(LinkMade {
        private,
        public,
        certificate: certificate(&public),
    })
}

/// A new Ed25519 key. The library wipes its document when it is dropped.
fn ed25519() -> Made<[u8; 32]> {
    let pair = Ed25519KeyPair::generate().map_err(|_| MakeRefused::Library)?;
    let public = pair.public_key().as_ref().try_into();
    let public = public.map_err(|_| MakeRefused::Library)?;
    let private = pair.to_pkcs8v1().map_err(|_| MakeRefused::Library)?;
    Ok((Private(Zeroizing::new(private.as_ref().to_vec())), public))
}

/// A new RSA key of 2,048 bits; the library sets the exponent 65,537. The library wipes its document too.
fn rsa() -> Made<Vec<u8>> {
    let pair = KeyPair::generate(KeySize::Rsa2048).map_err(|_| MakeRefused::Library)?;
    let private: Pkcs8V1Der<'_> = pair.as_der().map_err(|_| MakeRefused::Library)?;
    let public: PublicKeyX509Der<'_> = pair
        .public_key()
        .as_der()
        .map_err(|_| MakeRefused::Library)?;
    let private = Private(Zeroizing::new(private.as_ref().to_vec()));
    Ok((private, public.as_ref().to_vec()))
}

/// The link's certificate for this public half. Its signature field is the filler, 64 bytes of zero, which no
/// verifier looks at (SCR-083): making it signs nothing.
fn certificate(public: &[u8; 32]) -> [u8; 231] {
    let mut certificate = [0; 231];
    certificate[..125].copy_from_slice(BEFORE_THE_KEY);
    certificate[125..157].copy_from_slice(public);
    certificate[157..167].copy_from_slice(AFTER_THE_KEY);
    certificate
}

/// The year, month and day in UTC, as `yyyymmdd`, of a time up to [`LAST_TIME`]. The calendar is counted from
/// 0000-03-01, so that a leap day is the last day of its year.
fn day(now: u64) -> String {
    let days = now / 86_400 + 719_468;
    let era = days / 146_097;
    let of_era = days - era * 146_097;
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Months from March, each five of them 153 days.
    let month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}")
}

#[cfg(test)]
mod tests;
