#![forbid(unsafe_code)]
//! Compile-only portability check. The caller supplies the seed; no system RNG is needed.
use hpke_rs::{hpke_types::*, Hpke, HpkeError, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_libcrux::{HpkeLibcrux, HpkeLibcruxPrng};

fn suite(seed: [u8; 32]) -> Result<Hpke<HpkeLibcrux>, HpkeError> {
    let rng = HpkeLibcruxPrng::try_from_seed(seed).map_err(|_| HpkeError::InsufficientRandomness)?;
    Ok(Hpke::new_with_rng(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
        rng,
    ))
}

pub fn seal(seed: [u8; 32], pk: &[u8], info: &[u8], aad: &[u8], pt: &[u8]) -> Result<(Vec<u8>, Vec<u8>), HpkeError> {
    suite(seed)?.seal(&HpkePublicKey::new(pk.to_vec()), info, aad, pt, None, None, None)
}

pub fn open(seed: [u8; 32], sk: &[u8], enc: &[u8], info: &[u8], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, HpkeError> {
    suite(seed)?.open(enc, &HpkePrivateKey::new(sk.to_vec()), info, aad, ct, None, None, None)
}

/// Uses the system random number source; only with the `sysrng` feature.
#[cfg(feature = "sysrng")]
pub fn sys_suite() -> Result<Hpke<HpkeLibcrux>, HpkeError> {
    Hpke::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    )
}
