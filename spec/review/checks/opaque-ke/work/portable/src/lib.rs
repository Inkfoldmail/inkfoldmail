//! Compile-only check: concrete use of the suite, so that code is generated for the target.
use opaque_ke::rand::{CryptoRng, RngCore};
use opaque_ke::*;

pub struct Suite;
impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2::Sha512>;
    type Ksf = argon2::Argon2<'static>;
}

pub fn client_login(
    rng: &mut (impl RngCore + CryptoRng),
    password: &[u8],
    ke2: &[u8],
    ksf: &argon2::Argon2<'static>,
) -> Result<Vec<u8>, errors::ProtocolError> {
    let start = ClientLogin::<Suite>::start(rng, password)?;
    let params = ClientLoginFinishParameters::new(Some(b"inkfoldmail/opaque/v1"), Identifiers::default(), Some(ksf));
    let done = start.state.finish(rng, password, CredentialResponse::deserialize(ke2)?, params)?;
    Ok(done.message.serialize().to_vec())
}

struct NoRng;
impl CryptoRng for NoRng {}
impl RngCore for NoRng {
    fn next_u32(&mut self) -> u32 { 1 }
    fn next_u64(&mut self) -> u64 { 1 }
    fn fill_bytes(&mut self, b: &mut [u8]) { b.fill(1) }
    fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), rand::Error> { b.fill(1); Ok(()) }
}
/// Non-generic entry point, so the generic code above is instantiated in this crate. Not a real RNG.
pub fn instantiate(ke2: &[u8]) -> bool {
    client_login(&mut NoRng, b"x", ke2, &argon2::Argon2::default()).is_ok()
}
