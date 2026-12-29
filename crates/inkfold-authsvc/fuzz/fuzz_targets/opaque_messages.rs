#![forbid(unsafe_code)]
#![no_main]
//! What the server reads of OPAQUE (B5.7), by the first byte of the input. The rest is:
//!
//! - `q`: a registration request;
//! - `u`: the upload that ends a registration;
//! - `k`, `n`: KE1, for a user with a record and for an unknown one;
//! - `r`: the stored record at a login;
//! - `f`: KE3. No client made it, so it is never accepted;
//! - `p`: a stored setup.
//!
//! The fixed messages are the seeds, which are vector C.1.1 of RFC 9807 behind that first byte. Its keys
//! are published and protect nothing. The lengths in the asserts are written out, not taken from the module.

use std::sync::LazyLock;

use inkfold_authsvc::opaque::{
    Error, KE1_LEN, LoginState, RECORD_LEN, SETUP_LEN, ServerSetup, registration_finish,
};
use libfuzzer_sys::fuzz_target;

const USER: &[u8] = b"1234";
const RECORD: &[u8; RECORD_LEN] = include_bytes!("../seeds/opaque_messages/login-record")
    .last_chunk()
    .unwrap();
const KE1: &[u8; KE1_LEN] = include_bytes!("../seeds/opaque_messages/login-known")
    .last_chunk()
    .unwrap();
/// Fixed, not generated, so that an input that fails does so again.
static SETUP: LazyLock<ServerSetup> = LazyLock::new(|| {
    let bytes: &[u8; SETUP_LEN] = include_bytes!("../seeds/opaque_messages/setup")
        .last_chunk()
        .unwrap();
    ServerSetup::from_bytes(bytes).unwrap()
});

/// A message is answered or is `InvalidMessage`, and always the second at a wrong length.
fn check_message<T>(message: &[u8], length: usize, result: &Result<T, Error>) {
    match result {
        Ok(_) => assert_eq!(message.len(), length),
        Err(error) => assert_eq!(*error, Error::InvalidMessage),
    }
}

/// The answer to KE1. KE2 has the one length with and without a record.
fn login(record: Option<&[u8; RECORD_LEN]>, ke1: &[u8]) -> Result<LoginState, Error> {
    let (state, ke2) = SETUP.login_start(USER, record, ke1)?;
    assert_eq!(ke2.len(), 320);
    Ok(state)
}

fuzz_target!(|input: &[u8]| {
    let Some((&kind, rest)) = input.split_first() else {
        return;
    };
    match kind {
        b'q' => {
            let response = SETUP.registration_start(USER, rest);
            check_message(rest, 32, &response);
            assert!(response.is_err() || response.is_ok_and(|bytes| bytes.len() == 64));
        }
        b'u' => {
            let record = registration_finish(rest);
            check_message(rest, 192, &record);
            // The record is the upload, so a login can read what a registration stored.
            if let Ok(record) = record {
                assert_eq!(record, rest);
                assert!(login(Some(&record), KE1).is_ok());
            }
        }
        b'k' => check_message(rest, 96, &login(Some(RECORD), rest)),
        b'n' => check_message(rest, 96, &login(None, rest)),
        b'r' => {
            let Ok(record) = rest.try_into() else {
                return;
            };
            let error = login(Some(record), KE1).err();
            assert!(matches!(error, None | Some(Error::InvalidStoredData)));
        }
        b'f' => {
            let refusal = if rest.len() == 64 {
                Error::LoginFailed
            } else {
                Error::InvalidMessage
            };
            for record in [Some(RECORD), None] {
                let state = login(record, KE1).unwrap();
                assert_eq!(state.finish(rest).err(), Some(refusal));
            }
        }
        b'p' => {
            let Ok(bytes) = rest.try_into() else {
                return;
            };
            match ServerSetup::from_bytes(bytes) {
                Ok(setup) => assert_eq!(setup.as_bytes(), bytes),
                Err(error) => assert_eq!(error, Error::InvalidStoredData),
            }
        }
        _ => {}
    }
});
