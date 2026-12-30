//! What the tests of the fields and of the files share. The owner of an install signs here, and nowhere in the product.

use ed25519_dalek::{Signer, SigningKey};

fn owner() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

pub(crate) fn owner_key() -> [u8; 32] {
    owner().verifying_key().to_bytes()
}

/// A good file. The signed bytes are written out here and not taken from the code.
pub(crate) fn signed(toml: &str) -> Vec<u8> {
    let length = (toml.len() as u64).to_be_bytes();
    let message = [b"inkfoldmail/v1/sig/config", &length[..], toml.as_bytes()].concat();
    [&owner().sign(&message).to_bytes()[..], toml.as_bytes()].concat()
}

/// The start of every file: its version and its install.
pub(crate) fn head(version: u64, install_id: [u8; 16]) -> String {
    let id = digits(&install_id);
    format!("version = {version}\ninstall_id = \"{id}\"\n")
}

pub(crate) fn digits(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::new(), |text, byte| text + &format!("{byte:02x}"))
}
