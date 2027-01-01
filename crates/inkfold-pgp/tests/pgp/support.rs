use std::sync::OnceLock;

use inkfold_pgp::{
    Budget, Certificate, Error, SecretKey, open_message, seal_message, smallest_body,
};
use pgp::composed::{
    EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::ser::Serialize;
use pgp::types::KeyVersion;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;

pub const TEXT: &[u8] = b"Subject: test\r\n\r\nhello\r\n";

/// A marker packet: the tag 10, the length and "PGP".
pub const MARKER: &[u8] = &[0xCA, 3, b'P', b'G', b'P'];

pub fn random() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

pub fn budget() -> Budget {
    Budget {
        bytes: 1 << 30,
        packets: 100,
        depth: 2,
    }
}

/// A disposable version 6 key with these encryption subkeys.
pub fn generate(subkeys: &[KeyType]) -> SignedSecretKey {
    let subkeys = subkeys
        .iter()
        .map(|kind| {
            SubkeyParamsBuilder::default()
                .version(KeyVersion::V6)
                .key_type(kind.clone())
                .can_encrypt(EncryptionCaps::All)
                .build()
                .unwrap()
        })
        .collect();
    SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(true)
        .subkeys(subkeys)
        .build()
        .unwrap()
        .generate(&mut random())
        .unwrap()
}

/// The account of most tests: both subkeys, the post-quantum one first.
pub fn account() -> &'static SignedSecretKey {
    static KEY: OnceLock<SignedSecretKey> = OnceLock::new();
    KEY.get_or_init(|| generate(&[KeyType::MlKem768X25519, KeyType::X25519]))
}

pub fn certificate(key: &SignedSecretKey) -> Certificate {
    let bytes = key.to_public_key().to_bytes().unwrap();
    Certificate::from_bytes(&bytes, &mut budget()).unwrap()
}

pub fn secret(key: &SignedSecretKey) -> SecretKey {
    SecretKey::from_bytes(&key.to_bytes().unwrap(), &mut budget()).unwrap()
}

/// The same key with only one of its subkeys.
pub fn only_subkey(key: &SignedSecretKey, index: usize) -> SecretKey {
    let mut key = key.clone();
    key.secret_subkeys = vec![key.secret_subkeys[index].clone()];
    secret(&key)
}

/// Seals `text` into a body of `body` bytes and gives `pkesk` and `seipd`.
pub fn seal_into(
    certificate: &Certificate,
    compat_x25519: bool,
    text: &[u8],
    body: u64,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let prepared = seal_message(certificate, compat_x25519, text.len() as u64, body)?;
    let pkesk = prepared.pkesk().to_vec();
    let mut seipd = Vec::new();
    prepared.write_body(text, &mut seipd)?;
    Ok((pkesk, seipd))
}

/// The smallest body for `text`: every byte of it is then one that a test can change.
pub fn smallest(text: &[u8]) -> u64 {
    smallest_body(text.len() as u64).unwrap()
}

pub fn seal(text: &[u8], compat_x25519: bool) -> (Vec<u8>, Vec<u8>) {
    let to = certificate(account());
    seal_into(&to, compat_x25519, text, smallest(text)).unwrap()
}

pub fn open(pkesk: &[u8], seipd: &[u8], key: &SecretKey) -> Result<Vec<u8>, Error> {
    let mut text = Vec::new();
    open_message(pkesk, seipd, key, &mut text, &mut budget())?;
    Ok(text)
}
