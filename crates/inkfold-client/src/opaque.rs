//! The client half of OPAQUE (RFC 9807), for a login and for a new password (card T51b; T21,
//! deliverable 4). The password does not leave this side. A login gives KE3 and nothing else: the
//! session key and the export key are wiped here (the CEO's directive of 2026-12-29: a password alone
//! opens no mail).
//!
//! Not reviewed by a cryptographer (spec B6.9).
//!
//! In WebAssembly, copies of a secret can stay in memory until the page goes.

use std::fmt;

use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::errors::ProtocolError;
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    Ristretto255, TripleDh,
};
use rand_core::{CryptoRng, OsRng, RngCore};
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests;

// The browser's random source for `OsRng`: only the feature is wanted.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use getrandom02 as _;

// The same values as in `inkfold-authsvc`, written twice by SCR-067: that crate brings SQLite in C. A
// test compares them.
const CONTEXT: &[u8] = b"inkfoldmail/opaque/v1";
const ARGON2_MEMORY_KIB: u32 = 65_536;
const ARGON2_PASSES: u32 = 3;
const ARGON2_LANES: u32 = 1;

const REGISTRATION_REQUEST_LEN: usize = 32;
const REGISTRATION_RESPONSE_LEN: usize = 64;
const UPLOAD_LEN: usize = 192;
const KE1_LEN: usize = 96;
const KE2_LEN: usize = 320;
const KE3_LEN: usize = 64;

struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = Argon2<'static>;
}

/// Why a step of a login or of a new password gave no message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpaqueError {
    /// Of a login: the password is wrong, the account has no usable record, or KE2 was changed on the
    /// way. Nothing is then sent.
    WrongPassword,
    /// A message from the server has the wrong length or is malformed.
    InvalidMessage,
    /// The system gives no randomness, or the library failed, for example for want of memory.
    Internal,
}

impl fmt::Display for OpaqueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongPassword => "wrong password",
            Self::InvalidMessage => "invalid OPAQUE message",
            Self::Internal => "internal OPAQUE error",
        })
    }
}

impl std::error::Error for OpaqueError {}

/// A login under way. No `Debug`, on purpose.
pub struct Login(ClientLogin<Suite>);

impl Login {
    /// Begins a login: the state to keep, and KE1 to send.
    ///
    /// # Errors
    /// `Internal` if the system gives no randomness.
    pub fn start(password: &Zeroizing<String>) -> Result<(Self, [u8; KE1_LEN]), OpaqueError> {
        Self::start_with(&mut OsRng, password)
    }

    fn start_with<R: RngCore + CryptoRng>(
        rng: &mut R,
        password: &Zeroizing<String>,
    ) -> Result<(Self, [u8; KE1_LEN]), OpaqueError> {
        check_randomness(rng)?;
        let started = ClientLogin::start(rng, password.as_bytes()).map_err(refused)?;
        Ok((Self(started.state), array(&started.message.serialize())?))
    }

    /// Reads KE2 and gives KE3 to send. It runs Argon2id over 64 MiB. `password` is the one that
    /// `start` got.
    ///
    /// # Errors
    /// `WrongPassword`: send nothing. `InvalidMessage` if KE2 is not one. `Internal` if the system
    /// gives no randomness or the library fails.
    pub fn finish(
        self,
        password: &Zeroizing<String>,
        ke2: &[u8],
    ) -> Result<[u8; KE3_LEN], OpaqueError> {
        self.finish_with(&mut OsRng, password, ke2)
    }

    fn finish_with<R: RngCore + CryptoRng>(
        self,
        rng: &mut R,
        password: &Zeroizing<String>,
        ke2: &[u8],
    ) -> Result<[u8; KE3_LEN], OpaqueError> {
        let ke2 = received::<KE2_LEN>(ke2)?;
        let ke2 = CredentialResponse::deserialize(ke2).map_err(|_| OpaqueError::InvalidMessage)?;
        let stretching = key_stretching()?;
        let parameters = ClientLoginFinishParameters::new(
            Some(CONTEXT),
            Identifiers::default(),
            Some(&stretching),
        );
        check_randomness(rng)?;
        let mut finished = self
            .0
            .finish(rng, password.as_bytes(), ke2, parameters)
            .map_err(refused)?;
        finished.session_key.as_mut_slice().zeroize();
        finished.export_key.as_mut_slice().zeroize();
        array(&finished.message.serialize())
    }
}

/// A new password under way. No `Debug`, on purpose.
pub struct NewPassword(ClientRegistration<Suite>);

impl NewPassword {
    /// Begins a new password: the state to keep, and the registration request to send.
    ///
    /// # Errors
    /// `Internal` if the system gives no randomness.
    pub fn start(
        password: &Zeroizing<String>,
    ) -> Result<(Self, [u8; REGISTRATION_REQUEST_LEN]), OpaqueError> {
        Self::start_with(&mut OsRng, password)
    }

    fn start_with<R: RngCore + CryptoRng>(
        rng: &mut R,
        password: &Zeroizing<String>,
    ) -> Result<(Self, [u8; REGISTRATION_REQUEST_LEN]), OpaqueError> {
        check_randomness(rng)?;
        let started = ClientRegistration::start(rng, password.as_bytes()).map_err(refused)?;
        Ok((Self(started.state), array(&started.message.serialize())?))
    }

    /// Reads the registration response and gives the upload to send. It runs Argon2id over 64 MiB.
    /// `password` is the one that `start` got.
    ///
    /// # Errors
    /// `InvalidMessage` if the response is not one. `Internal` if the system gives no randomness or
    /// the library fails.
    pub fn finish(
        self,
        password: &Zeroizing<String>,
        response: &[u8],
    ) -> Result<[u8; UPLOAD_LEN], OpaqueError> {
        self.finish_with(&mut OsRng, password, response)
    }

    fn finish_with<R: RngCore + CryptoRng>(
        self,
        rng: &mut R,
        password: &Zeroizing<String>,
        response: &[u8],
    ) -> Result<[u8; UPLOAD_LEN], OpaqueError> {
        let response = received::<REGISTRATION_RESPONSE_LEN>(response)?;
        let response =
            RegistrationResponse::deserialize(response).map_err(|_| OpaqueError::InvalidMessage)?;
        let stretching = key_stretching()?;
        let parameters =
            ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&stretching));
        check_randomness(rng)?;
        let mut finished = self
            .0
            .finish(rng, password.as_bytes(), response, parameters)
            .map_err(refused)?;
        finished.export_key.as_mut_slice().zeroize();
        array(&finished.message.serialize())
    }
}

/// Argon2id with the settings of spec B5.7. **It must be passed to both `finish` calls:** without it the
/// library uses weaker settings and says nothing.
fn key_stretching() -> Result<Argon2<'static>, OpaqueError> {
    let params = Params::new(ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES, None)
        .map_err(|_| OpaqueError::Internal)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// The library panics when the system gives no randomness, so ask first. The panic remains the backstop
/// for a failure that starts in the middle of a call.
fn check_randomness(rng: &mut impl RngCore) -> Result<(), OpaqueError> {
    rng.try_fill_bytes(&mut [0; 1])
        .map_err(|_| OpaqueError::Internal)
}

fn refused(error: ProtocolError) -> OpaqueError {
    match error {
        ProtocolError::InvalidLoginError => OpaqueError::WrongPassword,
        ProtocolError::LibraryError(_) => OpaqueError::Internal,
        _ => OpaqueError::InvalidMessage,
    }
}

/// The library ignores bytes after the end of a message, so the exact length is checked here.
fn received<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], OpaqueError> {
    bytes.try_into().map_err(|_| OpaqueError::InvalidMessage)
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], OpaqueError> {
    bytes.try_into().map_err(|_| OpaqueError::Internal)
}
