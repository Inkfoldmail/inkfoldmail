//! The sample of RFC 9980, Appendix A.1.

use std::io::Read;

use inkfold_pgp::{Certificate, SecretKey, split_pkesk};
use pgp::armor::Dearmor;
use pgp::composed::{Deserializable, SignedPublicKey, SignedSecretKey};
use pgp::types::KeyDetails;

use crate::support::{budget, open};

const PRIMARY: &str = "c789e17d9dbdca7b3c833a3c063feb0353f80ad911fe27868fb0645df803e947";
const SUBKEY: &str = "dafe0eebb2675ecfcdc20a23fe89ca5d12e83f527dfa354b6dcf662131a48b9d";

fn sample(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../vectors/third-party/pgp/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let armored = std::fs::read(path).unwrap();
    let mut bytes = Vec::new();
    Dearmor::new(&armored[..]).read_to_end(&mut bytes).unwrap();
    bytes
}

#[test]
fn the_keys_parse_with_the_fingerprints_of_the_document() {
    let (secret, public) = (sample("a1-1-secret-key.asc"), sample("a1-2-public-key.asc"));
    SecretKey::from_bytes(&secret, &mut budget()).unwrap();
    Certificate::from_bytes(&public, &mut budget()).unwrap();

    let secret = SignedSecretKey::from_bytes(&secret[..]).unwrap();
    assert_eq!(secret.fingerprint().to_string(), PRIMARY);
    assert_eq!(secret.secret_subkeys[0].fingerprint().to_string(), SUBKEY);
    let public = SignedPublicKey::from_bytes(&public[..]).unwrap();
    assert_eq!(public.fingerprint().to_string(), PRIMARY);
    assert_eq!(public.public_subkeys[0].fingerprint().to_string(), SUBKEY);
}

#[test]
fn the_message_opens_to_its_plaintext() {
    let key = SecretKey::from_bytes(&sample("a1-1-secret-key.asc"), &mut budget()).unwrap();
    let message = sample("a1-3-message.asc");
    let (pkesk, seipd) = split_pkesk(&message, &mut budget()).unwrap();
    assert_eq!(open(pkesk, seipd, &key).unwrap(), b"Testing\n");
}
