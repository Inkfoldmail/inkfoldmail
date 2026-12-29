//! OPAQUE (spec B5.7, task card T21): the published vectors, then the module against a real client.

use std::collections::{HashMap, VecDeque};
use std::fmt::Debug;
use std::marker::PhantomData;

use super::{
    Error, LoginState, RECORD_LEN, ServerSetup, SessionKey, key_stretching, registration_finish,
    secret,
};
use opaque_ke::argon2::{Algorithm, Argon2, Version};
use opaque_ke::errors::ProtocolError;
use opaque_ke::ksf::{Identity, Ksf};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialRequest, CredentialResponse, Identifiers,
    RegistrationResponse, Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration,
    TripleDh,
};
use rand_core::{CryptoRng, OsRng, RngCore};
use sha2::{Digest, Sha512};

/// The client's side of the suite, written out again so that a change to the module's own is caught.
struct Client<K>(PhantomData<K>);

impl<K: Ksf + 'static> CipherSuite for Client<K> {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = K;
}

type Stretching = Argon2<'static>;

const CONTEXT: &[u8] = b"inkfoldmail/opaque/v1";
const PASSWORD: &[u8] = b"throwaway-1";
const USER: &[u8] = b"user-1";

// --- The published vectors ---

type Vector = HashMap<String, Vec<u8>>;

fn hex(text: &str) -> Option<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// The `name: hex` pairs of one section of RFC 9807, Appendix C, with wrapped values joined.
fn vector(section: &str) -> Vector {
    let rfc = include_str!("../../../../vectors/third-party/opaque/rfc9807.txt");
    // Headings start at column 0; the table of contents is indented.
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
    pairs
        .into_iter()
        .filter_map(|(name, value)| Some((name.into(), hex(&value)?)))
        .collect()
}

/// The vector's identities. C.1.1 has none, and the library then uses the public keys.
fn identities(vector: &Vector) -> Identifiers<'_> {
    Identifiers {
        client: vector.get("client_identity").map(Vec::as_slice),
        server: vector.get("server_identity").map(Vec::as_slice),
    }
}

/// Hands out the vector's values, one for each draw. A draw of another length panics.
struct Script(VecDeque<Vec<u8>>);

impl Script {
    fn new(draws: &[&[u8]]) -> Self {
        Self(draws.iter().map(|draw| draw.to_vec()).collect())
    }
}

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
        self.fill_bytes(out);
        Ok(())
    }
}

/// The library draws a blind as 64 bytes and reduces it.
fn blind(value: &[u8]) -> Vec<u8> {
    [value, &[0; 32]].concat()
}

/// The vectors use no key stretching and their own context and identities, so this runs the library
/// with the vectors' settings, not the module with the product's. What the module does without
/// randomness has no such setting, so the same vectors check it at the end.
fn real_vector(section: &str) {
    type Suite = Client<Identity>;
    let vector = vector(section);
    let get = |name: &str| vector[name].as_slice();
    let password = get("password");
    let user = get("credential_identifier");
    let setup_bytes = [
        get("oprf_seed"),
        get("server_private_key"),
        // The dummy record's key: any valid one, because this user has a record.
        get("server_public_key"),
    ]
    .concat();
    let setup = opaque_ke::ServerSetup::<Suite>::deserialize(&setup_bytes).unwrap();

    let mut rng = Script::new(&[&blind(get("blind_registration")), get("envelope_nonce")]);
    let client = ClientRegistration::<Suite>::start(&mut rng, password).unwrap();
    assert_eq!(client.message.serialize()[..], *get("registration_request"));
    let server = ServerRegistration::start(&setup, client.message, user).unwrap();
    assert_eq!(
        server.message.serialize()[..],
        *get("registration_response")
    );
    let settings = ClientRegistrationFinishParameters::new(identities(&vector), None);
    let client = client
        .state
        .finish(&mut rng, password, server.message, settings)
        .unwrap();
    assert_eq!(client.export_key[..], *get("export_key"));
    assert!(rng.0.is_empty());
    let record = ServerRegistration::finish(client.message);
    assert_eq!(record.serialize()[..], *get("registration_upload"));

    let mut rng = Script::new(&[
        &blind(get("blind_login")),
        get("client_keyshare_seed"),
        get("client_nonce"),
    ]);
    let client = ClientLogin::<Suite>::start(&mut rng, password).unwrap();
    assert!(rng.0.is_empty());
    assert_eq!(client.message.serialize()[..], *get("KE1"));
    let mut rng = Script::new(&[
        // The dummy record's masking key, drawn even when there is a record.
        &[0; 64],
        get("masking_nonce"),
        get("server_keyshare_seed"),
        get("server_nonce"),
    ]);
    let settings = ServerLoginParameters {
        context: Some(get("Context")),
        identifiers: identities(&vector),
    };
    let server = ServerLogin::start(
        &mut rng,
        &setup,
        Some(record),
        client.message,
        user,
        settings.clone(),
    )
    .unwrap();
    assert!(rng.0.is_empty());
    assert_eq!(server.message.serialize()[..], *get("KE2"));
    let client_settings =
        ClientLoginFinishParameters::new(Some(get("Context")), identities(&vector), None);
    let client = client
        .state
        .finish(&mut OsRng, password, server.message, client_settings)
        .unwrap();
    assert_eq!(client.message.serialize()[..], *get("KE3"));
    assert_eq!(client.export_key[..], *get("export_key"));
    assert_eq!(client.session_key[..], *get("session_key"));
    let server = server.state.finish(client.message, settings).unwrap();
    assert_eq!(server.session_key[..], *get("session_key"));

    let setup = ServerSetup::from_bytes(&setup_bytes.try_into().unwrap()).unwrap();
    let response = setup.registration_start(user, get("registration_request"));
    assert_eq!(response.unwrap()[..], *get("registration_response"));
    let record = registration_finish(get("registration_upload"));
    assert_eq!(record.unwrap()[..], *get("registration_upload"));
}

#[test]
fn rfc_9807_c_1_1_real_vector() {
    real_vector("C.1.1");
}

#[test]
fn rfc_9807_c_1_2_real_vector() {
    real_vector("C.1.2");
}

/// The library with the vector's own settings, as in `real_vector`. A fake vector's only output is KE2.
/// C.2.2 is not here: its key exchange runs on curve25519, which the suite does not use (scr/016).
#[test]
fn rfc_9807_c_2_1_fake_vector() {
    let vector = vector("C.2.1");
    let get = |name: &str| vector[name].as_slice();
    let setup_bytes = [
        get("oprf_seed"),
        get("server_private_key"),
        get("client_public_key"),
    ]
    .concat();
    let setup = opaque_ke::ServerSetup::<Client<Identity>>::deserialize(&setup_bytes).unwrap();
    let mut rng = Script::new(&[
        get("masking_key"),
        get("masking_nonce"),
        get("server_keyshare_seed"),
        get("server_nonce"),
    ]);
    let server = ServerLogin::start(
        &mut rng,
        &setup,
        None,
        CredentialRequest::deserialize(get("KE1")).unwrap(),
        get("credential_identifier"),
        ServerLoginParameters {
            context: Some(get("Context")),
            identifiers: identities(&vector),
        },
    )
    .unwrap();
    assert!(rng.0.is_empty());
    assert_eq!(server.message.serialize()[..], *get("KE2"));
}

// --- The module against a client ---

/// The messages in protocol order.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Message {
    RegistrationRequest,
    RegistrationResponse,
    RegistrationUpload,
    Ke1,
    Ke2,
    Ke3,
}

/// Who refused, and how.
#[derive(Debug, PartialEq)]
enum Refusal {
    Server(Error),
    Client(ProtocolError),
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Server(error)
    }
}

impl From<ProtocolError> for Refusal {
    fn from(error: ProtocolError) -> Self {
        Self::Client(error)
    }
}

/// Changes a message on the wire.
type Tamper<'a> = &'a dyn Fn(Message, &mut Vec<u8>);

fn sent(tamper: Tamper, message: Message, bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    tamper(message, &mut bytes);
    bytes
}

fn untouched(_: Message, _: &mut Vec<u8>) {}

fn register<K: Ksf + 'static>(
    setup: &ServerSetup,
    stretching: Option<&K>,
    tamper: Tamper,
) -> Result<[u8; RECORD_LEN], Refusal> {
    let client = ClientRegistration::<Client<K>>::start(&mut OsRng, PASSWORD)?;
    let request = client.message.serialize();
    let request = sent(tamper, Message::RegistrationRequest, &request);
    let response = setup.registration_start(USER, &request)?;
    let response = sent(tamper, Message::RegistrationResponse, &response);
    let client = client.state.finish(
        &mut OsRng,
        PASSWORD,
        RegistrationResponse::deserialize(&response)?,
        ClientRegistrationFinishParameters::new(Identifiers::default(), stretching),
    )?;
    let upload = client.message.serialize();
    let upload = sent(tamper, Message::RegistrationUpload, &upload);
    Ok(registration_finish(&upload)?)
}

struct Login<'a, K> {
    setup: &'a ServerSetup,
    record: Option<&'a [u8; RECORD_LEN]>,
    password: &'a [u8],
    context: &'a [u8],
    stretching: Option<&'a K>,
    tamper: Tamper<'a>,
}

impl<K: Ksf + 'static> Login<'_, K> {
    /// Logs in. When it works, both sides have the same session key.
    fn run(self) -> Result<(), Refusal> {
        let client = ClientLogin::<Client<K>>::start(&mut OsRng, self.password)?;
        let ke1 = sent(self.tamper, Message::Ke1, &client.message.serialize());
        let (state, ke2) = self.setup.login_start(USER, self.record, &ke1)?;
        let ke2 = sent(self.tamper, Message::Ke2, &ke2);
        let client = client.state.finish(
            &mut OsRng,
            self.password,
            CredentialResponse::deserialize(&ke2)?,
            ClientLoginFinishParameters::new(
                Some(self.context),
                Identifiers::default(),
                self.stretching,
            ),
        )?;
        let ke3 = sent(self.tamper, Message::Ke3, &client.message.serialize());
        let session_key = state.finish(&ke3)?;
        assert_eq!(session_key.as_bytes()[..], client.session_key[..]);
        Ok(())
    }
}

const WRONG_LOGIN: Result<(), Refusal> = Err(Refusal::Client(ProtocolError::InvalidLoginError));

#[test]
fn a_user_logs_in_with_the_products_settings_and_nobody_else_does() {
    let stretching = key_stretching().unwrap();
    let setup = ServerSetup::generate().unwrap();
    let record = register(&setup, Some(&stretching), &untouched).unwrap();
    let login = |record, password, context| {
        Login {
            setup: &setup,
            record,
            password,
            context,
            stretching: Some(&stretching),
            tamper: &untouched,
        }
        .run()
    };
    assert_eq!(login(Some(&record), PASSWORD, CONTEXT), Ok(()));
    assert_eq!(login(Some(&record), b"wrong", CONTEXT), WRONG_LOGIN);
    assert_eq!(login(None, PASSWORD, CONTEXT), WRONG_LOGIN);
    let other_context = b"inkfoldmail/opaque/v2";
    assert_eq!(login(Some(&record), PASSWORD, other_context), WRONG_LOGIN);
}

#[test]
fn key_stretching_is_argon2id_with_64_mib_3_passes_and_1_lane() {
    let stretching = key_stretching().unwrap();
    let params = stretching.params();
    assert_eq!(
        (params.m_cost(), params.t_cost(), params.p_cost()),
        (65_536, 3, 1)
    );
    // `Argon2` does not show its algorithm, so compare its output with Argon2id's.
    let expected = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
    let hash = |argon2: &Stretching| {
        let mut out = [0; 32];
        argon2
            .hash_password_into(PASSWORD, &[0; 16], &mut out)
            .unwrap();
        out
    };
    assert_eq!(hash(&stretching), hash(&expected));
}

/// Key stretching runs on the client, so the server cannot see which settings it used. The last
/// assertion records a trap, not a wish: a client that leaves the settings out both times gets the
/// library's weaker default (19 MiB, 2 passes) and no error. The client door (a later card) must build
/// its settings from this module's constants.
#[test]
fn a_client_without_the_settings_fails_on_a_proper_record_but_not_on_its_own() {
    let stretching = key_stretching().unwrap();
    let setup = ServerSetup::generate().unwrap();
    let login_without = |record| {
        Login::<Stretching> {
            setup: &setup,
            record: Some(record),
            password: PASSWORD,
            context: CONTEXT,
            stretching: None,
            tamper: &untouched,
        }
        .run()
    };
    let proper = register(&setup, Some(&stretching), &untouched).unwrap();
    assert_eq!(login_without(&proper), WRONG_LOGIN);
    let weak = register::<Stretching>(&setup, None, &untouched).unwrap();
    assert_eq!(login_without(&weak), Ok(()));
}

// The server never learns how the client stretched, so the tests below leave stretching out to be fast.

fn fast_exchange(tamper: Tamper) -> Result<(), Refusal> {
    let setup = ServerSetup::generate().unwrap();
    let record = register::<Identity>(&setup, None, tamper)?;
    Login::<Identity> {
        setup: &setup,
        record: Some(&record),
        password: PASSWORD,
        context: CONTEXT,
        stretching: None,
        tamper,
    }
    .run()
}

const MESSAGES: [(Message, usize); 6] = [
    (Message::RegistrationRequest, 32),
    (Message::RegistrationResponse, 64),
    (Message::RegistrationUpload, 192),
    (Message::Ke1, 96),
    (Message::Ke2, 320),
    (Message::Ke3, 64),
];

/// The server cannot see every change itself: a nonce or a masking key is random bytes to it, and some
/// changed points are still points. The login that follows must fail then, whoever refuses.
#[test]
fn a_changed_byte_in_any_message_gives_no_session_key() {
    assert_eq!(fast_exchange(&untouched), Ok(()));
    for (target, length) in MESSAGES {
        // Every field is at least 32 bytes long, so this changes each one at least twice.
        for at in (0..length).step_by(16) {
            let result = fast_exchange(&|message, bytes| {
                if message == target {
                    bytes[at] ^= 1;
                }
            });
            assert!(result.is_err(), "{target:?}, byte {at}");
        }
    }
}

/// These changes the server does see. An odd first byte is never a valid ristretto255 point.
#[test]
fn the_server_refuses_a_malformed_point_and_a_changed_ke3() {
    for (target, error) in [
        (Message::RegistrationRequest, Error::InvalidMessage),
        (Message::RegistrationUpload, Error::InvalidMessage),
        (Message::Ke1, Error::InvalidMessage),
        (Message::Ke3, Error::LoginFailed),
    ] {
        let result = fast_exchange(&|message, bytes| {
            if message == target {
                bytes[0] ^= 1;
            }
        });
        assert_eq!(result, Err(Refusal::Server(error)), "{target:?}");
    }
}

#[test]
fn the_server_refuses_a_message_of_the_wrong_length() {
    for target in [
        Message::RegistrationRequest,
        Message::RegistrationUpload,
        Message::Ke1,
        Message::Ke3,
    ] {
        for change in [1, -1] {
            let result = fast_exchange(&|message, bytes| {
                if message == target {
                    bytes.resize(bytes.len().strict_add_signed(change), 0);
                }
            });
            let refused = Err(Refusal::Server(Error::InvalidMessage));
            assert_eq!(result, refused, "{target:?}");
        }
    }
}

#[test]
fn an_unknown_user_is_answered_like_a_known_one() {
    let setup = ServerSetup::generate().unwrap();
    let record = register::<Identity>(&setup, None, &untouched).unwrap();
    let ke1 = ClientLogin::<Client<Identity>>::start(&mut OsRng, PASSWORD)
        .unwrap()
        .message
        .serialize();
    let (known, known_ke2) = setup.login_start(USER, Some(&record), &ke1).unwrap();
    let (unknown, unknown_ke2) = setup.login_start(USER, None, &ke1).unwrap();
    assert_eq!((known_ke2.len(), unknown_ke2.len()), (320, 320));
    // The OPRF answer depends on the identifier alone, so registering does not change it.
    assert_eq!(known_ke2[..32], unknown_ke2[..32]);
    assert_ne!(known_ke2[32..], unknown_ke2[32..]);
    // An honest client stops at KE2 in both cases. A client that guesses KE3 learns nothing either.
    assert_eq!(known.finish(&[0; 64]).err(), Some(Error::LoginFailed));
    assert_eq!(unknown.finish(&[0; 64]).err(), Some(Error::LoginFailed));
}

/// The server key inside KE2, unmasked with a masking key of zeros (RFC 9807, section 6.3.2.2: the
/// first block of HKDF-Expand, which is one HMAC-SHA512).
fn unmasked_with_zeros(ke2: &[u8]) -> Vec<u8> {
    let inner = Sha512::new()
        .chain_update([0x36; 128])
        .chain_update(&ke2[32..64])
        .chain_update(b"CredentialResponsePad\x01")
        .finalize();
    let pad = Sha512::new()
        .chain_update([0x5c; 128])
        .chain_update(inner)
        .finalize();
    ke2[64..96].iter().zip(pad).map(|(a, b)| a ^ b).collect()
}

#[test]
fn an_unknown_users_answer_is_not_masked_with_a_known_key() {
    let vector = vector("C.1.1");
    let setup = ServerSetup::generate().unwrap();
    let server_key = &setup
        .registration_start(USER, &vector["registration_request"])
        .unwrap()[32..];
    let answer = |record| setup.login_start(USER, record, &vector["KE1"]).unwrap().1;

    // First that the helper works: a record whose masking key is zeros gives the server key away.
    let mut zeros = [0; RECORD_LEN];
    zeros[..32].copy_from_slice(server_key);
    assert_eq!(unmasked_with_zeros(&answer(Some(&zeros))), server_key);
    assert_ne!(unmasked_with_zeros(&answer(None)), server_key);
}

#[test]
fn a_setup_survives_storage() {
    let setup = ServerSetup::generate().unwrap();
    let record = register::<Identity>(&setup, None, &untouched).unwrap();
    let restored = ServerSetup::from_bytes(setup.as_bytes()).unwrap();
    let login = Login::<Identity> {
        setup: &restored,
        record: Some(&record),
        password: PASSWORD,
        context: CONTEXT,
        stretching: None,
        tamper: &untouched,
    };
    assert_eq!(login.run(), Ok(()));
}

#[test]
fn damaged_storage_is_refused() {
    let zeros = ServerSetup::from_bytes(&[0; 128]);
    assert_eq!(zeros.err(), Some(Error::InvalidStoredData));
    let ke1 = vector("C.1.1").remove("KE1").unwrap();
    let login = ServerSetup::generate()
        .unwrap()
        .login_start(USER, Some(&[0; RECORD_LEN]), &ke1);
    assert_eq!(login.err(), Some(Error::InvalidStoredData));
}

/// A `finish` that takes the state by value leaves its bytes in the caller's box, not wiped. Seeing them would
/// need `unsafe`, so this holds the signature: by value it does not compile.
#[test]
fn a_login_state_is_borrowed_by_finish() {
    let _: fn(&LoginState, &[u8]) -> Result<SessionKey, Error> = LoginState::finish;
}

#[test]
fn the_buffer_a_secret_came_from_is_wiped() {
    let mut buffer = [7; 4];
    assert_eq!(*secret::<4>(&mut buffer).unwrap(), [7; 4]);
    assert_eq!(buffer, [0; 4]);

    let mut too_short = [7; 3];
    assert_eq!(secret::<4>(&mut too_short).err(), Some(Error::Internal));
    assert_eq!(too_short, [0; 3]);
}

/// Picks `true` for a type with `Debug`, and falls back to the trait's `false` for one without.
struct Probe<T>(PhantomData<T>);

impl<T: Debug> Probe<T> {
    const HAS_DEBUG: bool = true;
}

trait WithoutDebug {
    const HAS_DEBUG: bool = false;
}

impl<T> WithoutDebug for Probe<T> {}

#[test]
fn nothing_that_holds_a_secret_can_be_printed() {
    let printable = [
        Probe::<ServerSetup>::HAS_DEBUG,
        Probe::<LoginState>::HAS_DEBUG,
        Probe::<SessionKey>::HAS_DEBUG,
        Probe::<Error>::HAS_DEBUG,
    ];
    assert_eq!(printable, [false, false, false, true]);
}

#[test]
fn an_error_says_what_failed_and_nothing_more() {
    let text = [
        Error::InvalidMessage,
        Error::InvalidStoredData,
        Error::LoginFailed,
        Error::Internal,
    ]
    .map(|error| error.to_string());
    assert_eq!(
        text,
        [
            "invalid OPAQUE message",
            "invalid stored OPAQUE data",
            "login failed",
            "internal OPAQUE error",
        ]
    );
}
