//! The keys are constants, made here and used nowhere else.

use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{PrivatePkcs8KeyDer, alg_id};

use super::*;

/// A kind of key that the daemon loads.
#[derive(Clone, Copy, Debug)]
pub struct Kind {
    pub scheme: SignatureScheme,
    /// PKCS #8 up to the 32 bytes of the key.
    header: &'static [u8],
    /// How many bytes at the end of the `SubjectPublicKeyInfo` are the public key.
    public: usize,
}

pub const ED25519: Kind = Kind {
    scheme: SignatureScheme::ED25519,
    header: b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20",
    public: 32,
};
pub const P256: Kind = Kind {
    scheme: SignatureScheme::ECDSA_NISTP256_SHA256,
    header: b"\x30\x41\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\
              \x04\x27\x30\x25\x02\x01\x01\x04\x20",
    public: 65,
};
pub const KINDS: [Kind; 2] = [ED25519, P256];

/// Every scheme that `rustls` names, by its number in TLS.
pub const SCHEMES: [u16; 16] = [
    0x0201, 0x0203, 0x0401, 0x0403, 0x0501, 0x0503, 0x0601, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807,
    0x0808, 0x0904, 0x0905, 0x0906,
];

impl Kind {
    pub fn pkcs8(self, seed: u8) -> Vec<u8> {
        self.pkcs8_of(&[seed; 32])
    }

    pub fn pkcs8_of(self, key: &[u8]) -> Vec<u8> {
        [self.header, key].concat()
    }

    pub fn load(self, seed: u8) -> TlsKey {
        TlsKey::load(self.pkcs8(seed)).unwrap()
    }

    /// The `SubjectPublicKeyInfo`, from the library and not from the code under test.
    pub fn spki(self, seed: u8) -> Vec<u8> {
        self.spki_of(&[seed; 32])
    }

    pub fn spki_of(self, seed: &[u8]) -> Vec<u8> {
        let key = default_provider()
            .key_provider
            .load_private_key(PrivatePkcs8KeyDer::from(self.pkcs8_of(seed)).into())
            .unwrap();
        key.public_key().unwrap().to_vec()
    }

    /// Whether `signature` is one of the key made from `seed` over `message`.
    pub fn verifies(self, seed: u8, message: &[u8], signature: &[u8]) -> bool {
        self.verifies_of(&[seed; 32], message, signature)
    }

    pub fn verifies_of(self, seed: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let spki = self.spki_of(seed);
        let algorithms = default_provider().signature_verification_algorithms;
        let (_, algorithms) = algorithms
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == self.scheme)
            .unwrap();
        let curve = [alg_id::ECDSA_P256, alg_id::ED25519];
        let algorithm = algorithms
            .iter()
            .find(|algorithm| curve.contains(&algorithm.public_key_alg_id()))
            .unwrap();
        let public = &spki[spki.len() - self.public..];
        algorithm
            .verify_signature(public, message, signature)
            .is_ok()
    }
}

/// The signed bytes, written out a second time (RFC 8446, 4.4.3).
pub fn signed_bytes(hash: &[u8]) -> Vec<u8> {
    let mut bytes = b"                                                                ".to_vec();
    assert_eq!(bytes, [0x20; 64]);
    bytes.extend(b"TLS 1.3, server CertificateVerify");
    bytes.push(0);
    bytes.extend(hash);
    bytes
}

/// The client's bytes of the link, written out a second time (SCR-084, decision 4).
pub fn client_bytes(hash: &[u8]) -> Vec<u8> {
    let start = [&[0x20; 64][..], b"TLS 1.3, client CertificateVerify\0"].concat();
    [&start[..], hash].concat()
}

#[test]
fn a_link_signature_covers_the_clients_text_and_no_other() {
    let key = LinkKey::load(ED25519.pkcs8(7)).unwrap();
    for hash in [&[9; 32][..], &[9; 48]] {
        let signature = key.sign(hash).unwrap();
        let signature = signature.expose_redacted();
        assert!(ED25519.verifies(7, &client_bytes(hash), signature));
        assert!(!ED25519.verifies(7, &signed_bytes(hash), signature));
        assert!(!ED25519.verifies(7, hash, signature));
        let mut without_zero = client_bytes(hash);
        without_zero.remove(97);
        assert!(!ED25519.verifies(7, &without_zero, signature));
    }
}

#[test]
fn a_link_key_is_ed25519_and_takes_a_hash_of_32_or_48_bytes() {
    let mut cut = ED25519.pkcs8(7);
    cut.pop();
    for refused in [P256.pkcs8(7), cut, Vec::new()] {
        assert_eq!(LinkKey::load(refused).err(), Some(KeyRefused));
    }
    let key = LinkKey::load(ED25519.pkcs8(7)).unwrap();
    for length in [0, 31, 32, 33, 47, 48, 49] {
        let refused = key.sign(&vec![9; length]).err();
        let expected = (length != 32 && length != 48).then_some(SignRefused::WrongValue);
        assert_eq!(refused, expected, "{length}");
    }
}

#[test]
fn a_signature_covers_the_tls_13_bytes_and_no_other() {
    for kind in KINDS {
        for hash in [&[9; 32][..], &[9; 48]] {
            let signature = kind.load(7).sign_tls13(kind.scheme.into(), hash).unwrap();
            let signature = signature.expose_redacted();
            assert!(kind.verifies(7, &signed_bytes(hash), signature), "{kind:?}");
            let another = vec![8; hash.len()];
            assert!(!kind.verifies(7, &signed_bytes(&another), signature));
            assert!(!kind.verifies(7, hash, signature));
            assert!(!kind.verifies(8, &signed_bytes(hash), signature));
        }
    }
}

#[test]
fn a_hash_has_32_or_48_bytes() {
    for kind in KINDS {
        let key = kind.load(7);
        for length in [0, 31, 32, 33, 47, 48, 49] {
            let refused = key.sign_tls13(kind.scheme.into(), &vec![9; length]).err();
            let expected = (length != 32 && length != 48).then_some(SignRefused::WrongValue);
            assert_eq!(refused, expected, "{kind:?} {length}");
        }
    }
}

#[test]
fn a_key_signs_in_its_own_scheme_only() {
    for (kind, own) in [(ED25519, 0x0807), (P256, 0x0403)] {
        let key = kind.load(7);
        for scheme in SCHEMES.into_iter().chain([0, 0xffff]) {
            let refused = key.sign_tls13(scheme, &[9; 32]).err();
            let expected = (scheme != own).then_some(SignRefused::WrongValue);
            assert_eq!(refused, expected, "{kind:?} {scheme:#06x}");
        }
    }
}

#[test]
fn other_keys_and_broken_ones_are_refused() {
    // The library takes these two, so the refusal is ours: P-384, and ML-DSA-44 as a seed.
    let p384 = b"\x30\x4e\x02\x01\x00\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x22\
                 \x04\x37\x30\x35\x02\x01\x01\x04\x30";
    let ml_dsa =
        b"\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x04\x22\x80\x20";
    let others = [
        [&p384[..], &[7; 48]].concat(),
        [&ml_dsa[..], &[7; 32]].concat(),
    ];
    for key in others {
        let library = default_provider().key_provider;
        assert!(
            library
                .load_private_key(PrivatePkcs8KeyDer::from(key.clone()).into())
                .is_ok()
        );
        assert_eq!(TlsKey::load(key).unwrap_err(), KeyRefused);
    }
    let mut cut = P256.pkcs8(7);
    cut.pop();
    for broken in [Vec::new(), vec![7; 32], cut] {
        assert_eq!(TlsKey::load(broken).unwrap_err(), KeyRefused);
    }
}

#[test]
fn inv_7_no_debug_text_holds_a_key() {
    assert_eq!(
        format!("{:?}", ED25519.load(7)),
        "TlsKey { scheme: ED25519, .. }"
    );
    assert_eq!(
        format!("{:?}", P256.load(7)),
        "TlsKey { scheme: ECDSA_NISTP256_SHA256, .. }"
    );
    assert_eq!(format!("{KeyRefused:?}"), "KeyRefused");
    let errors = [SignRefused::WrongValue, SignRefused::Failed];
    assert_eq!(format!("{errors:?}"), "[WrongValue, Failed]");
}
