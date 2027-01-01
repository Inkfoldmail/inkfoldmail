//! OPAQUE, the client half (task card T51b), against the server half of `inkfold-authsvc`.

use std::collections::{HashMap, VecDeque};
use std::fmt::Debug;
use std::marker::PhantomData;

use inkfold_authsvc::opaque as server;
use opaque_ke::argon2::Argon2;
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
};

use super::*;

const USER: &[u8] = b"user-1";

fn password(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

fn new_password(setup: &server::ServerSetup, text: &str) -> [u8; server::RECORD_LEN] {
    let (state, request) = NewPassword::start(&password(text)).unwrap();
    let response = setup.registration_start(USER, &request).unwrap();
    let upload = state.finish(&password(text), &response).unwrap();
    server::registration_finish(&upload).unwrap()
}

/// A whole login. When the client gives a KE3, the server has to accept it.
fn login(
    setup: &server::ServerSetup,
    record: Option<&[u8; server::RECORD_LEN]>,
    text: &str,
) -> Result<(), OpaqueError> {
    let (state, ke1) = Login::start(&password(text)).unwrap();
    let (server_state, ke2) = setup.login_start(USER, record, &ke1).unwrap();
    let ke3 = state.finish(&password(text), &ke2)?;
    server_state.finish(&ke3).unwrap();
    Ok(())
}

#[test]
fn the_settings_and_lengths_are_those_of_the_server() {
    assert_eq!(CONTEXT, server::CONTEXT);
    assert_eq!(
        (ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES),
        (
            server::ARGON2_MEMORY_KIB,
            server::ARGON2_PASSES,
            server::ARGON2_LANES
        )
    );
    assert_eq!(
        [
            REGISTRATION_REQUEST_LEN,
            REGISTRATION_RESPONSE_LEN,
            UPLOAD_LEN,
            KE1_LEN,
            KE2_LEN,
            KE3_LEN
        ],
        [
            server::REGISTRATION_REQUEST_LEN,
            server::REGISTRATION_RESPONSE_LEN,
            server::RECORD_LEN,
            server::KE1_LEN,
            server::KE2_LEN,
            server::KE3_LEN
        ]
    );
}

#[test]
fn a_new_password_logs_in_and_the_old_one_then_does_not() {
    let setup = server::ServerSetup::generate().unwrap();
    let old = new_password(&setup, "throwaway-1");
    assert_eq!(login(&setup, Some(&old), "throwaway-1"), Ok(()));
    let new = new_password(&setup, "throwaway-2");
    assert_eq!(login(&setup, Some(&new), "throwaway-2"), Ok(()));
    assert_eq!(
        login(&setup, Some(&new), "throwaway-1"),
        Err(OpaqueError::WrongPassword)
    );
}

#[test]
fn a_wrong_password_and_an_account_without_a_record_look_the_same() {
    let setup = server::ServerSetup::generate().unwrap();
    let record = new_password(&setup, "throwaway-1");
    let wrong = Err(OpaqueError::WrongPassword);
    assert_eq!(login(&setup, Some(&record), "throwaway-2"), wrong);
    assert_eq!(login(&setup, None, "throwaway-1"), wrong);
}

/// The same suite written out again, with the server module's own stretching.
struct Other;

impl CipherSuite for Other {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = Argon2<'static>;
}

/// A client that leaves the stretching out both times logs in to its own record with no error, so this
/// crosses the client with another one that does pass it.
#[test]
fn a_record_of_this_client_and_of_another_with_the_settings_are_the_same_kind() {
    let setup = server::ServerSetup::generate().unwrap();
    let stretching = server::key_stretching().unwrap();
    // Trimming, a change of case or a Unicode normalisation (NFC or NFD) would change this one.
    let typed = " Throwaway-\u{e9}e\u{301} ";
    let text = typed.as_bytes();

    // Made here, used by the other.
    let record = new_password(&setup, typed);
    let other = ClientLogin::<Other>::start(&mut OsRng, text).unwrap();
    let (state, ke2) = setup
        .login_start(USER, Some(&record), &other.message.serialize())
        .unwrap();
    let ke2 = CredentialResponse::deserialize(&ke2).unwrap();
    let parameters = ClientLoginFinishParameters::new(
        Some(server::CONTEXT),
        Identifiers::default(),
        Some(&stretching),
    );
    let done = other
        .state
        .finish(&mut OsRng, text, ke2, parameters)
        .unwrap();
    state.finish(&done.message.serialize()).unwrap();

    // Made by the other, used here.
    let other = ClientRegistration::<Other>::start(&mut OsRng, text).unwrap();
    let response = setup
        .registration_start(USER, &other.message.serialize())
        .unwrap();
    let parameters =
        ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&stretching));
    let response = RegistrationResponse::deserialize(&response).unwrap();
    let done = other
        .state
        .finish(&mut OsRng, text, response, parameters)
        .unwrap();
    let record = server::registration_finish(&done.message.serialize()).unwrap();
    assert_eq!(login(&setup, Some(&record), typed), Ok(()));
}

#[test]
fn ke2_short_long_or_with_a_changed_bit_gives_no_ke3() {
    let setup = server::ServerSetup::generate().unwrap();
    let record = new_password(&setup, "throwaway-1");
    let answer = |change: &dyn Fn(&mut Vec<u8>)| {
        let (state, ke1) = Login::start(&password("throwaway-1")).unwrap();
        let (_, ke2) = setup.login_start(USER, Some(&record), &ke1).unwrap();
        let mut ke2 = ke2.to_vec();
        change(&mut ke2);
        state.finish(&password("throwaway-1"), &ke2).err()
    };
    let invalid = Some(OpaqueError::InvalidMessage);
    assert_eq!(answer(&|ke2| ke2.truncate(319)), invalid);
    assert_eq!(answer(&|ke2| ke2.push(0)), invalid);
    assert_eq!(answer(&|ke2| ke2[..32].fill(0xff)), invalid);
    // A change in the evaluated point that leaves no point of the group (RFC 9496: its lowest bit).
    assert_eq!(answer(&|ke2| ke2[0] ^= 1), invalid);
    // The masked response and the server's MAC: it reads as a wrong password, with the right one.
    let wrong = Some(OpaqueError::WrongPassword);
    for at in [100, 319] {
        assert_eq!(answer(&|ke2| ke2[at] ^= 1), wrong, "byte {at}");
    }
}

#[test]
fn a_registration_response_of_the_wrong_length_or_no_point_is_refused() {
    let setup = server::ServerSetup::generate().unwrap();
    let text = password("throwaway-1");
    let answer = |change: &dyn Fn(&mut Vec<u8>)| {
        let (state, request) = NewPassword::start(&text).unwrap();
        let mut response = setup.registration_start(USER, &request).unwrap().to_vec();
        change(&mut response);
        state.finish(&text, &response).err()
    };
    let invalid = Some(OpaqueError::InvalidMessage);
    assert_eq!(answer(&|response| response.truncate(63)), invalid);
    assert_eq!(answer(&|response| response.push(0)), invalid);
    assert_eq!(answer(&|response| response[..32].fill(0xff)), invalid);
}

/// Hands out the given values, one for each draw. The one byte that is asked for first takes none.
struct Script(VecDeque<Vec<u8>>);

impl CryptoRng for Script {}

impl RngCore for Script {
    fn next_u32(&mut self) -> u32 {
        unreachable!()
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!()
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.0.pop_front().unwrap());
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        if out.len() != 1 {
            self.fill_bytes(out);
        }
        Ok(())
    }
}

/// The `name: hex` pairs of one section of RFC 9807, Appendix C, with wrapped values joined.
fn vector(section: &str) -> HashMap<String, Vec<u8>> {
    let rfc = include_str!("../../../../vectors/third-party/opaque/rfc9807.txt");
    let (_, text) = rfc.split_once(&format!("\n{section}.  ")).unwrap();
    let mut pairs: Vec<(&str, String)> = Vec::new();
    for line in text.lines().skip(1) {
        if line.starts_with("C.") && !line.starts_with(section) {
            break;
        }
        let line = line.trim();
        if let Some((name, value)) = line.split_once(": ") {
            pairs.push((name, value.into()));
        } else if !line.is_empty() && line.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            pairs.last_mut().unwrap().1.push_str(line);
        }
    }
    let hex = |text: &str| -> Option<Vec<u8>> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
            .collect()
    };
    pairs
        .into_iter()
        .filter_map(|(name, value)| Some((name.into(), hex(&value)?)))
        .collect()
}

/// The two first messages do not depend on the settings, so the vectors' own values come out of this
/// module. The later messages of the vectors need other settings, which the module does not take.
#[test]
fn rfc_9807_registration_request_and_ke1_of_the_real_vectors() {
    for section in ["C.1.1", "C.1.2"] {
        let vector = vector(section);
        let get = |name: &str| vector[name].clone();
        let text = password(std::str::from_utf8(&get("password")).unwrap());
        // The source has to give as many bytes as are asked for, so a blind is filled up with zeros.
        let blind = |name: &str| [get(name), vec![0; 32]].concat();

        let mut rng = Script([blind("blind_registration")].into());
        let (_, request) = NewPassword::start_with(&mut rng, &text).unwrap();
        assert_eq!(request[..], *get("registration_request"));
        assert!(rng.0.is_empty());

        let draws = [
            blind("blind_login"),
            get("client_keyshare_seed"),
            get("client_nonce"),
        ];
        let mut rng = Script(draws.into());
        let (_, ke1) = Login::start_with(&mut rng, &text).unwrap();
        assert_eq!(ke1[..], *get("KE1"));
        assert!(rng.0.is_empty());
    }
}

/// A system without randomness. The library would panic on it.
struct NoRandomness;

impl CryptoRng for NoRandomness {}

impl RngCore for NoRandomness {
    fn next_u32(&mut self) -> u32 {
        panic!()
    }
    fn next_u64(&mut self) -> u64 {
        panic!()
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!()
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
        Err(rand_core::Error::from(std::num::NonZeroU32::MIN))
    }
}

#[test]
fn without_randomness_every_step_is_an_error_and_no_panic() {
    let text = password("throwaway-1");
    let internal = Some(OpaqueError::Internal);
    assert_eq!(Login::start_with(&mut NoRandomness, &text).err(), internal);
    assert_eq!(
        NewPassword::start_with(&mut NoRandomness, &text).err(),
        internal
    );
    // Messages that can be read, so that the step gets as far as the randomness.
    let setup = server::ServerSetup::generate().unwrap();
    let (login, ke1) = Login::start(&text).unwrap();
    let (_, ke2) = setup.login_start(USER, None, &ke1).unwrap();
    assert_eq!(
        login.finish_with(&mut NoRandomness, &text, &ke2).err(),
        internal
    );
    let (new, request) = NewPassword::start(&text).unwrap();
    let response = setup.registration_start(USER, &request).unwrap();
    assert_eq!(
        new.finish_with(&mut NoRandomness, &text, &response).err(),
        internal
    );
}

/// Picks `true` for a type with `Debug`, and falls back to the trait's `false` for one without.
struct Probe<T>(PhantomData<T>);

impl<T: Debug> Probe<T> {
    const HAS_DEBUG: bool = true;
}

/// The same for `Clone`, on a type of its own: one `impl` for each bound.
struct CloneProbe<T>(PhantomData<T>);

impl<T: Clone> CloneProbe<T> {
    const HAS_CLONE: bool = true;
}

trait Without {
    const HAS_DEBUG: bool = false;
    const HAS_CLONE: bool = false;
}

impl<T> Without for Probe<T> {}

impl<T> Without for CloneProbe<T> {}

#[test]
fn a_state_cannot_be_printed_and_an_error_says_no_more_than_what_failed() {
    let printable = [
        Probe::<Login>::HAS_DEBUG,
        Probe::<NewPassword>::HAS_DEBUG,
        Probe::<OpaqueError>::HAS_DEBUG,
    ];
    assert_eq!(printable, [false, false, true]);
    // A state is used once, so one `start` gives one try.
    let copyable = [
        CloneProbe::<Login>::HAS_CLONE,
        CloneProbe::<NewPassword>::HAS_CLONE,
        CloneProbe::<OpaqueError>::HAS_CLONE,
    ];
    assert_eq!(copyable, [false, false, true]);
    let text = [
        OpaqueError::WrongPassword,
        OpaqueError::InvalidMessage,
        OpaqueError::Internal,
    ]
    .map(|error| error.to_string());
    assert_eq!(
        text,
        [
            "wrong password",
            "invalid OPAQUE message",
            "internal OPAQUE error"
        ]
    );
}
