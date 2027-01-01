use std::fmt;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair};
use rustls::pki_types::CertificateDer;
use rustls::server::ParsedCertificate;

use super::*;
use crate::dkim::Domains;
use crate::dkim::tests::{ed25519_key, rsa_key};

/// The 231 bytes of the card for the published key of RFC 8032, 7.1, TEST 1, the one literal of both crates.
const CERTIFICATE: &[u8] = include_bytes!("../../../inkfold-evp/src/pinned/link-certificate.der");

/// The `SubjectPublicKeyInfo` of that key.
const TEST_1_SPKI: &[u8; 44] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00\
    \xd7\x5a\x98\x01\x82\xb1\x0a\xb7\xd5\x4b\xfe\xd3\xc9\x64\x07\x3a\
    \x0e\xe1\x72\xf3\xda\xa6\x23\x25\xaf\x02\x1a\x68\xf7\x07\x51\x1a";

#[test]
fn the_locked_rustls_reads_the_link_certificate() {
    let certificate = CertificateDer::from(CERTIFICATE);
    let parsed = ParsedCertificate::try_from(&certificate).unwrap();
    assert_eq!(parsed.subject_public_key_info().as_ref(), TEST_1_SPKI);
}

/// As the card gives it: `3b403af3...`.
const CERTIFICATE_SHA_256: &[u8; 32] =
    b"\x3b\x40\x3a\xf3\x35\xb9\xb4\x2d\x47\x92\xd5\x3f\xbc\x7b\xde\xff\
    \x22\xaa\x21\x79\xf1\xf6\xbe\x74\x51\x42\x80\x8b\x35\x21\x01\x7e";
const DOMAIN: &str = "example.org";
/// What stands before the 32 bytes of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410).
const ED25519_SPKI: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
/// 2026-12-31 23:59:59 UTC.
const LAST_OF_2026: u64 = 1_798_761_599;

fn secret(key: Vec<u8>) -> Private {
    Private(Zeroizing::new(key))
}

fn test_1() -> [u8; 32] {
    TEST_1_SPKI[12..].try_into().unwrap()
}

/// A pair from published keys, so that the tests of the time do not wait for RSA keys.
fn published(now: u64, taken: &[&str]) -> Result<DkimPair, MakeRefused> {
    pair_from(
        DOMAIN,
        now,
        taken,
        || Ok((secret(ed25519_key()), [0; 32])),
        || Ok((secret(rsa_key()), Vec::new())),
    )
}

/// For a refusal that has to come before a key is made.
fn refused_before_a_key(now: u64, taken: &[&str]) -> Option<MakeRefused> {
    pair_from(
        DOMAIN,
        now,
        taken,
        || panic!("an Ed25519 key was made"),
        || panic!("an RSA key was made"),
    )
    .err()
}

#[test]
fn the_certificate_is_the_one_of_the_card() {
    assert_eq!(certificate(&test_1()), CERTIFICATE);
    let hash = digest(&SHA256, &certificate(&test_1()));
    assert_eq!(hash.as_ref(), CERTIFICATE_SHA_256);
    let other = certificate(&[0xa5; 32]);
    assert_eq!(other[..125], CERTIFICATE[..125]);
    assert_eq!(other[125..157], [0xa5; 32]);
    assert_eq!(other[157..], CERTIFICATE[157..]);
}

#[test]
fn the_certificate_ends_in_the_filler() {
    let made = certificate(&[0xff; 32]);
    assert_eq!(made[made.len() - 64..], [0; 64]);
}

#[test]
fn each_made_key_is_taken_by_its_own_loader() {
    let pair = dkim_pair(DOMAIN, LAST_OF_2026, &[]).ok().unwrap();
    let domain = Domain::load(
        DOMAIN.into(),
        (
            pair.ed25519.selector.clone(),
            pair.ed25519.private.for_a_loader(),
        ),
        (pair.rsa.selector.clone(), pair.rsa.private.for_a_loader()),
    );
    let domains = Domains::new(vec![domain.ok().unwrap()]).unwrap();
    let loaded: Vec<_> = domains.public_halves().collect();
    assert_eq!(loaded, [[ED25519_SPKI, &pair.ed25519.public].concat()]);
    let rsa = KeyPair::from_pkcs8(&pair.rsa.private.0).unwrap();
    let public = rsa.public_key().as_der().unwrap();
    assert_eq!(pair.rsa.public, public.as_ref());
    assert_eq!(pair.rsa.public.len(), 294);

    let link = link_key().ok().unwrap();
    let ed25519 = Ed25519KeyPair::from_pkcs8(&link.private.0).unwrap();
    assert_eq!(ed25519.public_key().as_ref(), link.public);
    let loaded = LinkKey::load(link.private.for_a_loader()).unwrap();
    assert_eq!(loaded.public_half(), [ED25519_SPKI, &link.public].concat());
    // The certificate is of this key and of no other.
    let der = CertificateDer::from(&link.certificate[..]);
    let parsed = ParsedCertificate::try_from(&der).unwrap();
    assert_eq!(
        parsed.subject_public_key_info().as_ref(),
        loaded.public_half()
    );
}

#[test]
fn a_key_that_its_loader_refuses_is_an_error() {
    let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let p256 = EcdsaKeyPair::generate(algorithm)
        .unwrap()
        .to_pkcs8v1()
        .unwrap();
    let made = link_from(|| Ok((secret(p256.as_ref().to_vec()), [0; 32])));
    assert_eq!(made.err(), Some(MakeRefused::Link));
    let pair = |ed25519: Vec<u8>, rsa: Vec<u8>| {
        pair_from(
            DOMAIN,
            0,
            &[],
            || Ok((secret(ed25519), [0; 32])),
            || Ok((secret(rsa), Vec::new())),
        )
        .err()
    };
    assert_eq!(
        pair(rsa_key(), rsa_key()),
        Some(MakeRefused::Dkim(DomainRefused::Ed25519Key))
    );
    assert_eq!(
        pair(ed25519_key(), ed25519_key()),
        Some(MakeRefused::Dkim(DomainRefused::RsaKey))
    );
}

#[test]
fn a_library_that_makes_no_key_is_an_error_and_is_not_asked_again() {
    let library = MakeRefused::Library;
    let made = link_from(|| Err(library));
    assert_eq!(made.err(), Some(library));
    let made = pair_from(
        DOMAIN,
        0,
        &[],
        || Err(library),
        || panic!("another key was made"),
    );
    assert_eq!(made.err(), Some(library));
    let made = pair_from(
        DOMAIN,
        0,
        &[],
        || Ok((secret(ed25519_key()), [0; 32])),
        || Err(library),
    );
    assert_eq!(made.err(), Some(library));
}

#[test]
fn the_selectors_of_a_day() {
    for (now, day) in [
        (0, "s19700101"),
        // A leap day of a year that 400 divides, and the day that 2100 has no leap day before.
        (951_782_400, "s20000229"),
        (LAST_OF_2026, "s20261231"),
        (LAST_OF_2026 + 1, "s20270101"),
        // The ends and starts of months inside a year, and a 29 February with the day after it.
        (2_592_000, "s19700131"),
        (2_678_400, "s19700201"),
        (15_552_000, "s19700630"),
        (15_638_400, "s19700701"),
        (18_230_400, "s19700731"),
        (23_500_800, "s19700930"),
        (68_169_600, "s19720229"),
        (68_256_000, "s19720301"),
        (1_835_395_200, "s20280229"),
        (4_107_542_400, "s21000301"),
        (253_402_300_799, "s99991231"),
    ] {
        let pair = published(now, &[]).ok().unwrap();
        assert_eq!(pair.ed25519.selector, format!("{day}e"));
        assert_eq!(pair.rsa.selector, format!("{day}r"));
    }
    assert_eq!(
        refused_before_a_key(253_402_300_800, &[]),
        Some(MakeRefused::Time)
    );
    assert_eq!(refused_before_a_key(u64::MAX, &[]), Some(MakeRefused::Time));
}

/// Every day up to the last one, counted here by months and leap years, at its first and its last second.
#[test]
fn every_day_up_to_the_year_9999_has_its_date() {
    let (mut year, mut month, mut date) = (1970_u64, 1_usize, 1_u64);
    let mut first = 0;
    while year <= 9999 {
        let expected = format!("{year:04}{month:02}{date:02}");
        assert_eq!(day(first), expected);
        assert_eq!(day(first + 86_399), expected);
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let february = if leap { 29 } else { 28 };
        let length = [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
        date += 1;
        if date > length {
            (date, month) = (1, month + 1);
        }
        if month > 12 {
            (month, year) = (1, year + 1);
        }
        first += 86_400;
    }
    assert_eq!(first, LAST_TIME + 1);
    assert_eq!(first / 86_400, 2_932_897);
}

#[test]
fn a_domain_name_that_the_loader_refuses_is_an_error() {
    for name in [
        "",
        "example",
        "Example.org",
        "-example.org",
        "example..org",
        "example.org.",
    ] {
        let made = pair_from(
            name,
            0,
            &[],
            || Ok((secret(ed25519_key()), [0; 32])),
            || Ok((secret(rsa_key()), Vec::new())),
        );
        let refused = MakeRefused::Dkim(DomainRefused::Name);
        assert_eq!(made.err(), Some(refused), "{name:?}");
    }
}

/// An Ed25519 key in PKCS #8 version 1 (RFC 8410, 7): 48 bytes with the version 0, and no public half.
#[test]
fn a_made_ed25519_key_is_pkcs8_version_1() {
    let link = link_key().ok().unwrap();
    assert_eq!(link.private.0.len(), 48);
    assert_eq!(
        link.private.0[..16],
        *b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20"
    );
}

#[test]
fn a_second_making_on_the_same_day_is_refused_and_makes_no_key() {
    for taken in ["s20261231e", "s20261231r"] {
        let refused = refused_before_a_key(LAST_OF_2026, &["brisbane", taken]);
        assert_eq!(refused, Some(MakeRefused::SameDay));
    }
    let taken = ["s20261231e", "s20261231r"];
    assert!(published(LAST_OF_2026 + 1, &taken).is_ok());
    let made = dkim_pair(DOMAIN, LAST_OF_2026, &taken);
    assert_eq!(made.err(), Some(MakeRefused::SameDay));
}

/// Does not compile for a type that has the trait: then two of the impls fit.
macro_rules! has_no {
    ($trait:path: $($type:ty),+) => {{
        trait Ambiguous<A> {
            fn item() {}
        }
        impl<T: ?Sized> Ambiguous<()> for T {}
        impl<T: ?Sized + $trait> Ambiguous<u8> for T {}
        $(<$type as Ambiguous<_>>::item();)+
    }};
}

#[test]
fn inv_7_no_debug_text_and_no_error_holds_a_private_key() {
    has_no!(fmt::Debug: DkimPair, DkimKey<[u8; 32]>, DkimKey<Vec<u8>>, LinkMade, Private);
    has_no!(fmt::Display: DkimPair, DkimKey<[u8; 32]>, DkimKey<Vec<u8>>, LinkMade, Private);
    has_no!(Clone: DkimPair, DkimKey<[u8; 32]>, DkimKey<Vec<u8>>, LinkMade, Private);
    // No error has room for a byte of a key.
    for (error, text) in [
        (MakeRefused::Time, "Time"),
        (MakeRefused::SameDay, "SameDay"),
        (MakeRefused::Library, "Library"),
        (MakeRefused::Link, "Link"),
        (MakeRefused::Dkim(DomainRefused::RsaKey), "Dkim(RsaKey)"),
    ] {
        assert_eq!(format!("{error:?}"), text);
    }
}

/// It fails only for a random source that always gives the same: it is no evidence that the source is good.
#[test]
fn two_made_keys_are_never_the_same() {
    let [first, second] = [0, 1].map(|_| link_key().ok().unwrap());
    assert_ne!(*first.private.0, *second.private.0);
    assert_ne!(first.public, second.public);
    let [first, second] = [0, 1].map(|_| dkim_pair(DOMAIN, 0, &[]).ok().unwrap());
    assert_ne!(*first.ed25519.private.0, *second.ed25519.private.0);
    assert_ne!(first.ed25519.public, second.ed25519.public);
    assert_ne!(*first.rsa.private.0, *second.rsa.private.0);
    assert_ne!(first.rsa.public, second.rsa.public);
}
