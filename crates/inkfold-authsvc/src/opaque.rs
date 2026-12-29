//! The server side of OPAQUE (RFC 9807), with the one suite of spec B5.7. The server never sees a
//! password. What the client door needs is here too: the context and the key-stretching settings.

use std::fmt;

use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::{
    CipherSuite, CredentialFinalization, CredentialRequest, Identifiers, RegistrationRequest,
    RegistrationUpload, Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration,
    TripleDh,
};
use rand_core::{OsRng, RngCore};
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
mod tests;

/// Both sides mix this into the key exchange.
pub const CONTEXT: &[u8] = b"inkfoldmail/opaque/v1";

/// Argon2id memory, in KiB: 64 MiB.
pub const ARGON2_MEMORY_KIB: u32 = 65_536;
pub const ARGON2_PASSES: u32 = 3;
pub const ARGON2_LANES: u32 = 1;

pub const SETUP_LEN: usize = 128;
pub const REGISTRATION_REQUEST_LEN: usize = 32;
pub const REGISTRATION_RESPONSE_LEN: usize = 64;
/// The client's upload, which is also the record to store.
pub const RECORD_LEN: usize = 192;
pub const KE1_LEN: usize = 96;
pub const KE2_LEN: usize = 320;
pub const KE3_LEN: usize = 64;
pub const SESSION_KEY_LEN: usize = 64;
/// The session key and the KE3 the server expects.
const LOGIN_STATE_LEN: usize = 128;

struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = Argon2<'static>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A message from the client has the wrong length or is malformed.
    InvalidMessage,
    /// The stored setup or record is damaged.
    InvalidStoredData,
    /// The wrong password or an unknown user: the two look the same.
    LoginFailed,
    /// The system gives no randomness, or the library failed on valid input.
    Internal,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidMessage => "invalid OPAQUE message",
            Self::InvalidStoredData => "invalid stored OPAQUE data",
            Self::LoginFailed => "login failed",
            Self::Internal => "internal OPAQUE error",
        })
    }
}

impl std::error::Error for Error {}

/// The key-stretching function. It runs on the client only, and the library silently uses weaker
/// settings when a client does not pass this at registration and at login.
///
/// # Errors
/// `Internal` if the constants were out of Argon2's range.
pub fn key_stretching() -> Result<Argon2<'static>, Error> {
    let params = Params::new(ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES, None)
        .map_err(|_| Error::Internal)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// The server's long-term secrets, in the library's stored form. No `Debug`, on purpose.
pub struct ServerSetup(Zeroizing<[u8; SETUP_LEN]>);

impl ServerSetup {
    /// Makes the setup of a new install. Replacing it makes every stored record useless.
    ///
    /// # Errors
    /// `Internal` if the system gives no randomness.
    pub fn generate() -> Result<Self, Error> {
        check_randomness()?;
        let setup = opaque_ke::ServerSetup::<Suite>::new(&mut OsRng);
        secret(&mut setup.serialize()).map(Self)
    }

    /// Restores a setup from the bytes of `as_bytes`.
    ///
    /// # Errors
    /// `InvalidStoredData` if the bytes are not a setup.
    pub fn from_bytes(bytes: &[u8; SETUP_LEN]) -> Result<Self, Error> {
        let setup = Self(Zeroizing::new(*bytes));
        setup.decode()?;
        Ok(setup)
    }

    /// The setup in the clear. The caller seals it before it is stored.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SETUP_LEN] {
        &self.0
    }

    /// The library's own type, which wipes itself on drop.
    fn decode(&self) -> Result<opaque_ke::ServerSetup<Suite>, Error> {
        opaque_ke::ServerSetup::deserialize(self.as_bytes()).map_err(|_| Error::InvalidStoredData)
    }

    /// Answers a registration request with the registration response.
    ///
    /// # Errors
    /// `InvalidMessage` if the request is malformed.
    pub fn registration_start(
        &self,
        user: &[u8],
        request: &[u8],
    ) -> Result<[u8; REGISTRATION_RESPONSE_LEN], Error> {
        let request = received::<REGISTRATION_REQUEST_LEN>(request)?;
        let request =
            RegistrationRequest::deserialize(request).map_err(|_| Error::InvalidMessage)?;
        let started = ServerRegistration::<Suite>::start(&self.decode()?, request, user)
            .map_err(|_| Error::Internal)?;
        array(&started.message.serialize())
    }

    /// Answers KE1 with KE2. Pass no record for an unknown user: the answer then looks like a real one,
    /// and the login fails like one with a wrong password.
    ///
    /// # Errors
    /// `InvalidMessage` if KE1 is malformed, `InvalidStoredData` if the record is damaged, `Internal`
    /// if the system gives no randomness.
    pub fn login_start(
        &self,
        user: &[u8],
        record: Option<&[u8; RECORD_LEN]>,
        ke1: &[u8],
    ) -> Result<(LoginState, [u8; KE2_LEN]), Error> {
        let ke1 = received::<KE1_LEN>(ke1)?;
        let ke1 = CredentialRequest::deserialize(ke1).map_err(|_| Error::InvalidMessage)?;

        let setup = self.decode()?;

        // Decoding a record takes time, so for an unknown user a stand-in is decoded and dropped. It
        // needs a valid public key; the server's own will do. Never answer from it: anyone could
        // unmask an answer made with its zero masking key, and so tell that the user is unknown.
        // No test can cover "the same work on both paths": without this decode, all of them pass.
        let mut stand_in = [0; RECORD_LEN];
        let public_key = setup.keypair().public().serialize();
        stand_in[..public_key.len()].copy_from_slice(&public_key);
        let decoded = ServerRegistration::<Suite>::deserialize(record.unwrap_or(&stand_in))
            .map_err(|_| Error::InvalidStoredData)?;

        check_randomness()?;
        let started = ServerLogin::start(
            &mut OsRng,
            &setup,
            record.map(|_| decoded),
            ke1,
            user,
            login_parameters(),
        )
        .map_err(|_| Error::Internal)?;
        Ok((
            LoginState(secret(&mut started.state.serialize())?),
            array(&started.message.serialize())?,
        ))
    }
}

/// Checks the client's upload and gives the record to store.
///
/// # Errors
/// `InvalidMessage` if the upload is malformed.
pub fn registration_finish(upload: &[u8]) -> Result<[u8; RECORD_LEN], Error> {
    let upload = received::<RECORD_LEN>(upload)?;
    let upload =
        RegistrationUpload::<Suite>::deserialize(upload).map_err(|_| Error::InvalidMessage)?;
    array(&ServerRegistration::finish(upload).serialize())
}

/// What the server keeps between KE2 and KE3, in the library's stored form. No `Debug`, on purpose.
pub struct LoginState(Zeroizing<[u8; LOGIN_STATE_LEN]>);

impl LoginState {
    /// Checks KE3 and gives the session key. The caller drops the state after one call. It is borrowed, because
    /// a move would leave a copy behind that nothing wipes.
    ///
    /// # Errors
    /// `InvalidMessage` if KE3 has the wrong length, `LoginFailed` if it is not the right one.
    pub fn finish(&self, ke3: &[u8]) -> Result<SessionKey, Error> {
        let ke3 = received::<KE3_LEN>(ke3)?;
        let ke3 = CredentialFinalization::deserialize(ke3).map_err(|_| Error::InvalidMessage)?;
        let state = ServerLogin::<Suite>::deserialize(&*self.0).map_err(|_| Error::Internal)?;
        let mut finished = state
            .finish(ke3, login_parameters())
            .map_err(|_| Error::LoginFailed)?;
        secret(&mut finished.session_key).map(SessionKey)
    }
}

/// The key both sides share after a login. No `Debug`, on purpose.
pub struct SessionKey(Zeroizing<[u8; SESSION_KEY_LEN]>);

impl SessionKey {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SESSION_KEY_LEN] {
        &self.0
    }
}

/// The library draws from `OsRng` in a way that panics when the system gives no randomness, so ask
/// first. The panic remains the backstop for a failure that starts in the middle of a call.
fn check_randomness() -> Result<(), Error> {
    OsRng
        .try_fill_bytes(&mut [0; 1])
        .map_err(|_| Error::Internal)
}

fn login_parameters() -> ServerLoginParameters<'static, 'static> {
    ServerLoginParameters {
        context: Some(CONTEXT),
        identifiers: Identifiers::default(),
    }
}

/// The library ignores bytes after the end of a message, so the exact length is checked here.
fn received<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::InvalidMessage)
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::Internal)
}

/// Moves a secret out of a plain buffer and wipes the buffer.
fn secret<const N: usize>(bytes: &mut [u8]) -> Result<Zeroizing<[u8; N]>, Error> {
    let mut kept = Zeroizing::new([0; N]);
    let fits = bytes.len() == N;
    if fits {
        kept.copy_from_slice(bytes);
    }
    bytes.zeroize();
    fits.then_some(kept).ok_or(Error::Internal)
}
