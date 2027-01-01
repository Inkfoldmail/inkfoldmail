//! A listener on loopback, port 0, and a `tokio_rustls` client that knows the server's certificate by its bytes.

use std::env;
use std::fs::{self, File};
use std::future::ready;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hyper::body::Bytes;
use inkfold_authsvc::gate::joining::Head;
use inkfold_authsvc::gate::{Purpose, Signed};
use inkfold_config::{Access, Link};
use inkfold_jmap::BaseAddress;
use inkfold_wire::{LoginStart, RefreshRequest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::aws_lc_rs::sign::any_eddsa_type;
use rustls::crypto::verify_tls13_signature;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, ClientConfig, DigitallySignedStruct, Error, HandshakeKind, NamedGroup,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use super::{Refused, Tls, config, mode_allows};
use crate::http::answer::{Answer, Nonce, Refusal};
use crate::http::path::EnrolCall;
use crate::http::path::Route;
use crate::http::serve::{
    Begun, Caller, Checks, Ended, Finish, FirstStep, Joins, Limits, Listener, Looked, Run,
    Settings, Strangers, Told, Work, listen,
};
use crate::ports::{self, AccountId, BlobId, Opened, Store, Stored};
use crate::unlock::{Locked, client_certificate, unlock_both};

/// Test key, never used elsewhere: the published ECDSA P-256 key of `start/tests.rs`, in PKCS #8 with its public point.
/// The private number is bytes 36 to 68.
pub(crate) const CLIENT_KEY: &[u8; 138] =
    b"\x30\x81\x87\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\
    \xce\x3d\x03\x01\x07\x04\x6d\x30\x6b\x02\x01\x01\x04\x20\x7c\x43\x6e\x39\xe2\x27\xbe\x9e\
    \xd9\x9c\xbb\x9d\xab\x4b\x15\xb0\xca\x18\x84\x56\xd9\xd9\xb5\x15\x51\x00\x42\xe9\x90\x38\
    \xdf\x7b\xa1\x44\x03\x42\x00\x04\x37\xe7\x66\xda\x2f\x6a\xe1\x55\x95\x81\x4a\xdf\xe1\x3a\
    \x67\x3d\x39\x45\xfd\x37\x93\xc9\x64\x62\x49\x25\x26\xac\xbd\x0a\x57\x78\xcd\x70\x4a\x7f\
    \x55\xf1\x5c\x86\x27\xca\x38\x0e\x21\x5f\xee\x15\x87\x22\x53\x3c\xc2\xb0\x2d\xeb\x40\xa0\
    \xa9\xe9\x93\x1f\x33\xc8";

/// Test key, never used elsewhere: the RSA-2048 key of RFC 7515, A.2.1, turned into PKCS #8 once.
const RSA_KEY: &[u8; 1217] =
    b"\x30\x82\x04\xbd\x02\x01\x00\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\
    \x04\x82\x04\xa7\x30\x82\x04\xa3\x02\x01\x00\x02\x82\x01\x01\x00\xa1\xf8\x16\x0a\xe2\xe3\
    \xc9\xb4\x65\xce\x8d\x2d\x65\x62\x63\x36\x2b\x92\x7d\xbe\x29\xe1\xf0\x24\x77\xfc\x16\x25\
    \xcc\x90\xa1\x36\xe3\x8b\xd9\x34\x97\xc5\xb6\xea\x63\xdd\x77\x11\xe6\x7c\x74\x29\xf9\x56\
    \xb0\xfb\x8a\x8f\x08\x9a\xdc\x4b\x69\x89\x3c\xc1\x33\x3f\x53\xed\xd0\x19\xb8\x77\x84\x25\
    \x2f\xec\x91\x4f\xe4\x85\x77\x69\x59\x4b\xea\x42\x80\xd3\x2c\x0f\x55\xbf\x62\x94\x4f\x13\
    \x03\x96\xbc\x6e\x9b\xdf\x6e\xbd\xd2\xbd\xa3\x67\x8e\xec\xa0\xc6\x68\xf7\x01\xb3\x8d\xbf\
    \xfb\x38\xc8\x34\x2c\xe2\xfe\x6d\x27\xfa\xde\x4a\x5a\x48\x74\x97\x9d\xd4\xb9\xcf\x9a\xde\
    \xc4\xc7\x5b\x05\x85\x2c\x2c\x0f\x5e\xf8\xa5\xc1\x75\x03\x92\xf9\x44\xe8\xed\x64\xc1\x10\
    \xc6\xb6\x47\x60\x9a\xa4\x78\x3a\xeb\x9c\x6c\x9a\xd7\x55\x31\x30\x50\x63\x8b\x83\x66\x5c\
    \x6f\x6f\x7a\x82\xa3\x96\x70\x2a\x1f\x64\x1b\x82\xd3\xeb\xf2\x39\x22\x19\x49\x1f\xb6\x86\
    \x87\x2c\x57\x16\xf5\x0a\xf8\x35\x8d\x9a\x8b\x9d\x17\xc3\x40\x72\x8f\x7f\x87\xd8\x9a\x18\
    \xd8\xfc\xab\x67\xad\x84\x59\x0c\x2e\xcf\x75\x93\x39\x36\x3c\x07\x03\x4d\x6f\x60\x6f\x9e\
    \x21\xe0\x54\x56\xca\xe5\xe9\xa1\x02\x03\x01\x00\x01\x02\x82\x01\x00\x12\xae\x71\xa4\x69\
    \xcd\x0a\x2b\xc3\x7e\x52\x6c\x45\x00\x57\x1f\x1d\x61\x75\x1d\x64\xe9\x49\x70\x7b\x62\x59\
    \x0f\x9d\x0b\xa5\x7c\x96\x3c\x40\x1e\x3f\xcf\x2f\x2c\xd3\xbd\xec\x88\xe5\x03\xbf\xc6\x43\
    \x9b\x0b\x28\xc8\x2f\x7d\x37\x97\x67\x1f\x52\x13\xee\xd8\xc1\x5a\x25\xd8\xd5\xce\xa0\x02\
    \x5e\xe3\xab\x2e\x8b\x7f\x79\x21\x6f\xc6\x3b\xea\x56\x27\x53\xb4\x06\x44\xc6\xa1\x51\x27\
    \xd9\xb2\x95\x45\x40\xa0\xbb\xe1\xa3\x05\x56\x98\x2d\x4e\x9f\xde\x5f\x64\x25\xf1\x4d\x4b\
    \x71\x34\x41\xb5\x5d\xc7\x3b\x9b\x4a\xed\xcc\x92\xac\xe3\x92\x7e\x37\xf5\x7d\x0c\xfd\x5e\
    \x75\x81\xfa\x51\x2c\x8f\x49\x61\xa9\xeb\x0b\x80\xf8\xa8\x07\x46\x72\x8a\x55\xff\x46\x47\
    \x1f\x34\x25\x06\x3b\x9d\x53\x64\x2f\x5e\xde\x1e\x84\xd6\x13\x08\x1a\xfa\x5c\x22\xd0\x51\
    \x28\x5b\xd6\x3b\x94\x3b\x56\x5d\x89\x8a\x05\x68\x54\x13\xe5\x3c\x3c\x6c\x65\x25\xff\x1f\
    \xe3\x4e\x3d\xdc\x70\xf0\xd5\x64\x50\xfd\xa4\x8b\xa1\x2e\x10\x4e\x9d\xeb\x9f\xb8\x18\x81\
    \xe1\xc4\xbd\xf2\x5d\x92\x47\xf4\x50\xc8\x65\x92\x79\x68\xe7\x73\x34\xf4\x41\x4f\x75\xa7\
    \x50\xe1\x39\x54\x6e\x3a\x8a\x73\x9d\x02\x81\x81\x00\xe0\x1c\xc4\x10\xeb\x48\xa6\x65\x5d\
    \x54\x46\x4d\x0a\xa4\xbb\x6d\xa0\xb8\x72\xb7\x74\xa6\xa9\xd1\x1f\xfe\x48\x07\x78\xf0\xdd\
    \xb7\x31\x1a\x7e\x90\x2e\xf9\xc4\xb5\xf7\x54\x76\x26\x2b\xa8\x17\x6c\xb3\x59\x79\xf0\x14\
    \x37\x2a\x1a\x28\x29\xe4\x13\x6b\xd0\x01\xd0\x7c\x3f\x3f\x2e\x4f\x25\xd4\xc9\x34\xf6\x3c\
    \x71\x09\xfb\xa2\xe6\x76\x28\xa0\xdc\x9a\x73\xc6\x05\x8e\x6d\xef\x22\xdc\xd5\x09\x50\xe7\
    \x11\xdd\xc1\x6d\x55\x86\xf2\xa7\xfa\x75\xea\x84\x94\xc1\x80\x83\xe0\xb6\x57\x42\xf8\xa0\
    \xd5\xe7\x3f\xb2\xd9\x70\xf0\x19\x47\x02\x81\x81\x00\xb9\x03\xc4\x7e\x09\x95\xb6\x32\xf4\
    \x53\x2c\xb1\xf3\xc1\x99\x14\x5d\x5f\x3a\xe9\xc7\xdf\xee\xdc\x7a\x92\xa6\xb4\x7e\x29\xc6\
    \x1b\x42\xa0\x7a\xa9\x5a\x64\xfc\x60\x09\x99\xc5\xa7\xb0\x1e\x01\xc0\x8c\xb6\x2c\xa7\x56\
    \x52\x7b\xbc\xc5\x60\x78\xfb\x0b\xab\xa5\xed\x38\xde\x2d\x07\x99\x0f\xf6\x30\x0f\xae\xad\
    \xeb\x6c\x03\x9a\x97\xbf\x1e\x50\x7e\x4e\x70\x40\xfa\x78\xdb\x82\x57\xc8\xb1\x12\xed\x5e\
    \x59\xc3\xcd\x09\x2f\xe5\xd4\xe5\xb5\x12\x75\xd4\x12\x81\x07\x2a\x5e\x78\x5e\xba\xf3\xda\
    \xe3\x70\x92\x03\x13\x3f\x51\x59\xd7\x02\x81\x80\x07\x02\x9f\x57\x70\x24\xab\x9f\xcc\x15\
    \x90\xc5\x64\x29\xd6\xfb\x0c\xe5\xf8\x20\xa8\xf3\x75\xa8\x66\xf9\xcb\x43\x00\x93\x78\x3b\
    \xfc\xbb\x39\x6e\x45\x29\xe6\xef\x52\x37\x40\x22\xdd\x86\xba\x84\xd9\xef\x58\x93\x1b\xee\
    \xc5\xd0\x5f\xa5\x3f\xcf\x23\xb6\x33\xf8\x53\x8a\x9e\xed\x51\xe8\x7b\x09\x78\x30\xa3\x9f\
    \x5d\x92\x93\x7b\xe6\x02\x4b\x55\xdb\x36\xf7\xe0\xc0\x9d\xcb\xb7\x29\x75\x38\x7f\x61\x5a\
    \xfb\xb6\xcb\x36\xbb\xab\xe7\x79\x3c\x2b\x03\xce\xab\x66\xdb\xb9\x31\xba\xf5\x0b\x55\xec\
    \x9a\xf9\x31\x1d\x00\x1d\x62\x8d\x02\x81\x81\x00\x87\xff\x7a\xfa\x62\xb5\x47\xfe\xe0\x96\
    \x1b\x2e\x9b\xcd\x5d\x67\x18\xd3\x9d\x8c\xa7\x3d\xb6\x69\x1f\x38\x99\x8d\xe7\x87\x71\x76\
    \x2c\x5d\xa6\x8c\xc2\x43\xa5\x38\x3b\x16\x6b\xb2\x3d\xc5\x70\xe8\x47\x06\xca\x80\x1e\xf5\
    \xf6\xba\xe6\x23\x6a\x0a\xaf\xa3\x77\x0e\x8f\x54\xd1\xa8\xda\x1c\x5f\x8d\x28\x99\xf0\x82\
    \x33\x1d\xdb\x0f\x5c\x8f\x3d\xff\xfa\x4c\x8d\x97\x10\x2b\xda\xfe\x08\x2a\x11\x8d\xa6\x63\
    \x39\x88\x88\x0e\x4b\x55\x59\x9c\xe6\x7a\xf2\x6e\xbf\xa5\xb2\xc1\x4a\x9d\xe7\xb2\xc4\xdd\
    \x96\xab\xdd\xd2\xd2\x22\x4c\x75\x02\x81\x80\x21\x87\x7b\x0c\x73\xa1\xad\x6b\xf1\x93\x03\
    \xd0\xb1\x13\x36\xb4\xe8\x2b\x8d\xb7\x2b\x7e\xfb\x50\x26\x2a\x5d\xf8\x39\x5c\xc7\x25\x6e\
    \xb8\xcf\x6c\x40\xb7\x60\x8d\x59\x36\xa3\x2d\xba\x17\x41\x26\xa5\x27\x06\x2e\xad\x8c\xa3\
    \x05\xfb\x7e\x17\x7f\x40\x94\x37\xc9\xdc\xb9\x71\x8e\xd8\x20\x18\xbc\xef\x0f\x77\x20\xa2\
    \xc4\x75\xf9\xdb\x26\xda\x0e\x3c\xb5\x16\xd0\x84\xeb\x25\x17\x8e\x82\x8d\x5c\xab\xd4\x9b\
    \xb3\x16\x1a\xc0\x18\x1f\xa7\xf8\x21\xe8\x0e\x7a\xd3\x79\x36\xf9\x94\x30\x54\xad\x09\x29\
    \x21\xee\x2c\x59\x2e\x43\x75";

/// Test key, never used elsewhere: the link's, Ed25519, whose 32 bytes are a text to search for.
const LINK_SEED: &[u8; 32] = b"T20c5-planted-marker-link-key!!!";
const ED25519: &[u8] = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
/// PKCS #8 of a key on P-256, and on P-384, up to the private number.
const P256: &[u8] =
    b"\x30\x41\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\
    \x03\x01\x07\x04\x27\x30\x25\x02\x01\x01\x04\x20";
const P384: &[u8] =
    b"\x30\x4e\x02\x01\x00\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x22\
    \x04\x37\x30\x35\x02\x01\x01\x04\x30";

/// The dates of the harness, and one that is long past.
pub(crate) const VALID: [&str; 2] = ["200101000000Z", "20990101000000Z"];
const PAST: [&str; 2] = ["010101000000Z", "020101000000Z"];

const BODY: &str = r#"{"type":"urn:ietf:params:jmap:error:notFound","status":404}"#;

fn ed25519_key() -> Vec<u8> {
    [ED25519, LINK_SEED].concat()
}

/// Test keys, never used elsewhere: another on P-256, and one on P-384.
fn other_p256() -> Vec<u8> {
    [P256, &[9; 32]].concat()
}

fn p384() -> Vec<u8> {
    [P384, &[9; 48]].concat()
}

fn private(pkcs8: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from(PrivatePkcs8KeyDer::from(pkcs8.to_vec()))
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let [.., high, low] = content.len().to_be_bytes();
    let head = match (high, low) {
        (0, 0..=0x7f) => vec![tag, low],
        (0, _) => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [&head, content].concat()
}

/// The certificate of a test install for the key: version 3, no extension, 64 zeros as its signature (SCR-084,
/// decision 4), as `inkfold-testkit` writes it.
pub(crate) fn certificate(pkcs8: &[u8], validity: [&str; 2]) -> Vec<u8> {
    let key = default_provider()
        .key_provider
        .load_private_key(private(pkcs8))
        .unwrap();
    let spki = key.public_key().unwrap();
    let algorithm: &[u8] = &[0x30, 5, 6, 3, 0x2b, 0x65, 0x70];
    let name = der(
        0x30,
        &der(
            0x31,
            &der(
                0x30,
                &[&[0x06, 3, 0x55, 4, 3][..], &der(0x0c, b"test")].concat(),
            ),
        ),
    );
    let validity =
        validity.map(|time| der(if time.len() == 13 { 0x17 } else { 0x18 }, time.as_bytes()));
    let to_sign = [
        &[0xa0, 3, 2, 1, 2, 2, 1, 1][..],
        algorithm,
        &name,
        &der(0x30, &validity.concat()),
        &name,
        &spki,
    ];
    let filler = der(0x03, &[0; 65]);
    der(
        0x30,
        &[&der(0x30, &to_sign.concat()), algorithm, &filler].concat(),
    )
}

/// The certificate of [`CLIENT_KEY`] as every test install has it, written out; `inkfold-testkit` holds the same
/// bytes. Test key, never used elsewhere.
const CLIENT_CERTIFICATE: &str = concat!(
    "3081fb3081aea003020102020101300506032b6570300f310d300b06035504030c04746573743020170d323030",
    "3130313030303030305a180f32303939303130313030303030305a300f310d300b06035504030c047465737430",
    "59301306072a8648ce3d020106082a8648ce3d0301070342000437e766da2f6ae15595814adfe13a673d3945fd",
    "3793c96462492526acbd0a5778cd704a7f55f15c8627ca380e215fee158722533cc2b02deb40a0a9e9931f33c8",
    "300506032b65700341000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000",
);

/// SHA-256 of the whole item [`CLIENT_KEY`]; `inkfold-testkit` holds the same one, so both have the same key.
const CLIENT_KEY_SHA256: &str = concat!(
    "bf545ed672805934d95a661341696fd3",
    "8076bcdcb3b8ada3dd4a4a810e488e9f"
);

#[test]
fn the_certificate_of_these_tests_is_that_of_a_test_install() {
    let digest = Sha256::digest(CLIENT_KEY);
    let digest = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>();
    assert_eq!(digest.concat(), CLIENT_KEY_SHA256);
    let made = certificate(CLIENT_KEY, VALID);
    let hex = made
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>();
    assert_eq!(hex.concat(), CLIENT_CERTIFICATE);
}

// ---- The server: the accept loop of T20c1 over `Tls`, with nothing behind it that a `404` does not reach.

struct Nothing;

impl Strangers for Nothing {
    fn login_start(&self, _: LoginStart, _: Signed<'_>) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }
    fn login_finish(&self, _: Finish, _: Signed<'_>) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }
    fn refresh(&self, _: RefreshRequest, _: Signed<'_>) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }
}

// No test of this file calls an enrolment.
impl Joins for Nothing {
    type Joining = ();

    fn before_body(
        &self,
        _: EnrolCall,
        _: Head<'_>,
    ) -> impl Future<Output = Result<Begun<()>, Told>> + Send {
        ready(Err((Answer::Refused(Refusal::Fault), None)))
    }

    fn after_body(
        &self,
        (): (),
        _: Zeroizing<Vec<u8>>,
        _: [u8; 32],
    ) -> impl Future<Output = (Result<Run, Answer>, Option<Nonce>)> + Send {
        ready((Err(Answer::Refused(Refusal::Fault)), None))
    }

    fn descriptor(&self) -> Option<Bytes> {
        None
    }
}

impl Checks for Nothing {
    type Token = ();
    type Step = ();
    type Accepted = ();

    fn serving(&self) -> impl Future<Output = bool> + Send {
        ready(true)
    }
    fn token(&self, _: &str) -> impl Future<Output = Result<Option<()>, Ended>> + Send {
        ready(Ok(None))
    }
    fn first_step(
        &self,
        (): (),
        _: &str,
        _: &str,
        _: &str,
        _: Purpose,
    ) -> impl Future<Output = FirstStep<()>> + Send {
        ready(FirstStep::Refused(Ended::NotValid, None))
    }
    fn second_step(&self, _: Caller<()>, _: [u8; 32]) -> impl Future<Output = Looked<()>> + Send {
        ready((Err(Ended::Fault), None))
    }
    fn still_allowed(&self, (): ()) -> impl Future<Output = Looked<()>> + Send {
        ready((Err(Ended::Fault), None))
    }
    fn log_out(&self, (): ()) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }
    fn password_start(&self, (): (), _: Vec<u8>) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }
    fn password_finish(&self, (): (), _: Zeroizing<Vec<u8>>) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }
}

impl Work for Nothing {
    type Accepted = ();
    type Request = ();

    fn read(&self, _: &Route, _: Vec<u8>) -> Result<(), Refusal> {
        Err(Refusal::Fault)
    }
    fn run(&self, _: Route, (): (), (): ()) -> Option<Answer> {
        None
    }
}

impl Store for Nothing {
    fn put(&self, _: AccountId, _: &mut dyn Read, _: u64) -> Result<Stored, ports::Refusal> {
        Err(ports::Refusal::StoreFailed)
    }
    fn open(&self, _: AccountId, _: BlobId) -> Result<Opened, ports::Refusal> {
        Err(ports::Refusal::StoreFailed)
    }
}

/// On the current-thread runtime. A test that hangs fails.
fn on_loopback<T>(work: impl Future<Output = T>) -> T {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().build().unwrap();
    runtime.block_on(async {
        let done = timeout(Duration::from_secs(30), work).await;
        done.expect("the test took too long")
    })
}

struct Vault {
    address: SocketAddr,
    failed: Arc<AtomicUsize>,
    certificate: Vec<u8>,
}

impl Vault {
    async fn start(validity: [&str; 2], limits: Limits) -> Self {
        let certificate = certificate(CLIENT_KEY, validity);
        let config = config(private(CLIENT_KEY), certificate.clone().into()).unwrap();
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = bound.local_addr().unwrap();
        let tls = Tls::new(bound, config);
        let failed = tls.failed();
        let base = BaseAddress::new("https://vault.example.org").unwrap();
        let settings = Settings::new(base, limits).unwrap();
        tokio::spawn(listen(tls, settings, Nothing, Nothing, Nothing));
        Self {
            address,
            failed,
            certificate,
        }
    }

    async fn tcp(&self) -> TcpStream {
        TcpStream::connect(self.address).await.unwrap()
    }

    /// A connection with TLS, from a client with these settings.
    async fn connect(&self, client: &Arc<ClientConfig>) -> std::io::Result<TlsStream<TcpStream>> {
        let name = ServerName::try_from("elsewhere.example.net").unwrap();
        let connector = TlsConnector::from(Arc::clone(client));
        connector.connect(name, self.tcp().await).await
    }

    fn client(&self, alpn: &[&[u8]]) -> Arc<ClientConfig> {
        let known = Known(self.certificate.clone());
        let mut client = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(known))
            .with_no_client_auth();
        client.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
        Arc::new(client)
    }

    /// Whether a new client gets its answer.
    async fn answers(&self) -> TlsStream<TcpStream> {
        let mut stream = self.connect(&self.client(&[b"http/1.1"])).await.unwrap();
        ask(&mut stream).await;
        stream
    }

    /// Waits until so many handshakes are counted as failed.
    async fn failures(&self, count: usize) {
        while self.failed.load(Ordering::Relaxed) < count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(self.failed.load(Ordering::Relaxed), count);
    }
}

/// Takes the one certificate that it was given, byte for byte, and checks the handshake's signature with its key.
#[derive(Debug)]
pub(crate) struct Known(pub(crate) Vec<u8>);

impl ServerCertVerifier for Known {
    fn verify_server_cert(
        &self,
        shown: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        assert_eq!((shown.as_ref(), rest.len()), (&self.0[..], 0));
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        assert_eq!(signed.scheme, SignatureScheme::ECDSA_NISTP256_SHA256);
        let algorithms = default_provider().signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signed, &algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The next answer: its lines in order without the value of `date`, and its body.
async fn reply(stream: &mut TlsStream<TcpStream>) -> (Vec<String>, String) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    let mut lines: Vec<String> = head
        .trim_end()
        .split("\r\n")
        .map(|line| match line.split_once(": ") {
            Some(("date", _)) => "date".into(),
            _ => line.to_owned(),
        })
        .collect();
    lines.sort();
    let mut body = vec![0; BODY.len()];
    stream.read_exact(&mut body).await.unwrap();
    (lines, String::from_utf8(body).unwrap())
}

/// The answer to a path that nothing has, as T20c1 has it.
fn not_found() -> (Vec<String>, String) {
    let lines = [
        "HTTP/1.1 404 Not Found",
        "cache-control: no-store",
        "content-length: 59",
        "content-type: application/problem+json",
        "date",
        "x-content-type-options: nosniff",
    ];
    (lines.map(str::to_owned).to_vec(), BODY.into())
}

const GET: &[u8] = b"GET /nothing HTTP/1.1\r\nHost: vault.example.org\r\n\r\n";

async fn ask(stream: &mut TlsStream<TcpStream>) {
    stream.write_all(GET).await.unwrap();
    stream.flush().await.unwrap();
    assert_eq!(reply(stream).await, not_found());
}

/// What the server sends until it ends the connection, in any way.
async fn to_the_end(stream: &mut (impl AsyncReadExt + Unpin)) -> Vec<u8> {
    let mut said = Vec::new();
    stream.read_to_end(&mut said).await.ok();
    said
}

#[test]
fn a_request_over_tls_gets_the_answer_of_the_server() {
    on_loopback(async {
        let vault = Vault::start(VALID, Limits::START).await;
        let mut stream = vault.connect(&vault.client(&[b"http/1.1"])).await.unwrap();
        // Two at once, the first with a long field: more than one read of the server, and none lost or doubled.
        let long = format!(
            "GET /nothing HTTP/1.1\r\nHost: vault.example.org\r\nX-Long: {}\r\n\r\n",
            "a".repeat(7_000)
        );
        stream
            .write_all(&[long.as_bytes(), GET].concat())
            .await
            .unwrap();
        stream.flush().await.unwrap();
        assert_eq!(reply(&mut stream).await, not_found());
        assert_eq!(reply(&mut stream).await, not_found());
        let mut more = [0];
        let more = timeout(Duration::from_millis(200), stream.read(&mut more)).await;
        assert!(more.is_err(), "more than the two answers");
        assert_eq!(vault.failed.load(Ordering::Relaxed), 0);
    });
}

/// A `ClientHello` of TLS 1.2 by hand (RFC 5246, 7.4.1.2), which offers all that our listener could take, ALPN too, and
/// no `supported_versions`, so nothing but its version is wrong.
fn old_hello() -> Vec<u8> {
    let extensions = [
        // supported_groups (RFC 8422, 5.1.1): x25519 and secp256r1.
        &[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17][..],
        // signature_algorithms (RFC 5246, 7.4.1.4.1): ecdsa_secp256r1_sha256.
        &[0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03],
        // application_layer_protocol_negotiation (RFC 7301, 3.1): a list of one name of 8 bytes.
        &[0x00, 0x10, 0x00, 0x0b, 0x00, 0x09, 0x08],
        b"http/1.1",
    ]
    .concat();
    let body = [
        // client_version: TLS 1.2.
        &[0x03, 0x03][..],
        // random: 32 bytes.
        &[0x42; 32],
        // session_id: none.
        &[0x00],
        // cipher_suites, 2 bytes of length: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.
        &[0x00, 0x02, 0xc0, 0x2b],
        // compression_methods, 1 byte of length: none.
        &[0x01, 0x00],
        // extensions, 2 bytes of length.
        &[0x00, u8::try_from(extensions.len()).unwrap()],
        &extensions,
    ]
    .concat();
    let length = u8::try_from(body.len()).unwrap();
    // Handshake type 1, client_hello, and 3 bytes of length.
    let hello = [&[0x01, 0x00, 0x00, length][..], &body].concat();
    // Record: handshake, TLS 1.0 as its version (RFC 5246, appendix E.1), 2 bytes of length.
    [&[0x16, 0x03, 0x01, 0x00, length + 4][..], &hello].concat()
}

#[test]
fn only_tls_13() {
    on_loopback(async {
        let vault = Vault::start(VALID, Limits::START).await;
        let mut old = vault.tcp().await;
        old.write_all(&old_hello()).await.unwrap();
        // An alert, `protocol_version`, and nothing else.
        assert_eq!(
            to_the_end(&mut old).await,
            [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]
        );

        let mut plain = vault.tcp().await;
        plain.write_all(GET).await.unwrap();
        let said = to_the_end(&mut plain).await;
        assert!(!said.windows(4).any(|four| four == b"HTTP"), "{said:?}");
        vault.failures(2).await;
    });
}

#[test]
fn the_group_is_the_hybrid_one() {
    on_loopback(async {
        let vault = Vault::start(VALID, Limits::START).await;
        let stream = vault.answers().await;
        let group = stream.get_ref().1.negotiated_key_exchange_group().unwrap();
        assert_eq!(group.name(), NamedGroup::X25519MLKEM768);
    });
}

#[test]
fn a_silent_peer_holds_up_nobody() {
    // Long enough that the third client is answered and the fourth turned away inside it on a loaded machine.
    const READ: Duration = Duration::from_secs(4);
    on_loopback(async {
        let limits = Limits {
            read: READ,
            connections: 3,
            ..Limits::START
        };
        let vault = Vault::start(VALID, limits).await;
        let since = Instant::now();
        let mut silent = vault.tcp().await;
        let mut half = vault.tcp().await;
        half.write_all(&old_hello()[..20]).await.unwrap();

        let third = vault.answers().await;
        // The house is full: a fourth is turned away before any handshake, and is not a failed one.
        assert_eq!(to_the_end(&mut vault.tcp().await).await, Vec::<u8>::new());
        for peer in [&silent, &half] {
            let kept = peer.try_read(&mut [0]).map_err(|error| error.kind());
            assert_eq!(kept, Err(std::io::ErrorKind::WouldBlock));
        }
        assert_eq!(vault.failed.load(Ordering::Relaxed), 0);
        drop(third);

        for peer in [&mut silent, &mut half] {
            assert_eq!(to_the_end(peer).await, Vec::<u8>::new());
        }
        let took = since.elapsed();
        assert!(
            took + Duration::from_millis(100) >= READ && took < 3 * READ,
            "{took:?}"
        );
        vault.failures(2).await;
        // Their places are free: three at once.
        let all = (
            vault.answers().await,
            vault.answers().await,
            vault.answers().await,
        );
        drop(all);
    });
}

#[test]
fn no_second_handshake_is_shorter() {
    let set = config(private(CLIENT_KEY), certificate(CLIENT_KEY, VALID).into()).unwrap();
    // Each of the two settings alone stops resumption, so each is held by itself.
    assert_eq!(set.send_tls13_tickets, 0);
    assert!(!set.session_storage.can_cache());
    assert_eq!(set.max_early_data_size, 0);
    assert_eq!(format!("{:?}", set.key_log), "NoKeyLog");
    assert_eq!(set.alpn_protocols, [b"http/1.1".to_vec()]);

    on_loopback(async {
        let vault = Vault::start(VALID, Limits::START).await;
        let client = vault.client(&[b"http/1.1"]);
        for _ in 0..2 {
            let mut stream = vault.connect(&client).await.unwrap();
            // An answer is read, so a ticket that was sent has come in.
            ask(&mut stream).await;
            let session = stream.get_ref().1;
            assert_eq!(session.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(session.tls13_tickets_received(), 0);
            assert_eq!(session.alpn_protocol(), Some(&b"http/1.1"[..]));
        }
    });
}

#[test]
fn a_key_that_is_not_for_this_place_is_refused() {
    let good = certificate(CLIENT_KEY, VALID);
    let refused = |key: &[u8], certificate: Vec<u8>| {
        assert!(matches!(
            config(private(key), certificate.into()),
            Err(Refused)
        ));
    };
    assert!(config(private(CLIENT_KEY), good.clone().into()).is_ok());
    // Each with a certificate of its own, so only its kind is wrong.
    for key in [ed25519_key(), p384(), RSA_KEY.to_vec()] {
        refused(&key, certificate(&key, VALID));
    }
    refused(&other_p256(), good.clone());
    refused(CLIENT_KEY, certificate(&other_p256(), VALID));
    refused(CLIENT_KEY, vec![0x30, 3, 1, 2, 3]);
    refused(CLIENT_KEY, Vec::new());
    refused(&CLIENT_KEY[..100], good);
}

#[test]
fn public_mode_gives_no_listener() {
    assert!(mode_allows(Access::Tailnet));
    assert!(!mode_allows(Access::Public));
}

#[test]
fn a_client_without_an_alpn_list_is_closed() {
    on_loopback(async {
        let vault = Vault::start(VALID, Limits::START).await;
        // The handshake ends.
        let mut stream = vault.connect(&vault.client(&[])).await.unwrap();
        assert_eq!(stream.get_ref().1.alpn_protocol(), None);
        stream.write_all(GET).await.ok();
        stream.flush().await.ok();
        assert_eq!(to_the_end(&mut stream).await, Vec::<u8>::new());
        vault.failures(1).await;
    });
}

#[test]
fn a_list_without_http_1_1_fails_the_handshake() {
    on_loopback(async {
        let vault = Vault::start(VALID, Limits::START).await;
        let other = vault.client(&[b"h2", b"http/1.0"]);
        let error = vault.connect(&other).await.unwrap_err();
        assert_eq!(
            error.into_inner().unwrap().downcast_ref::<Error>(),
            Some(&Error::AlertReceived(
                AlertDescription::NoApplicationProtocol
            ))
        );
        vault.failures(1).await;

        let among = vault.client(&[b"h2", b"http/1.1"]);
        let mut stream = vault.connect(&among).await.unwrap();
        ask(&mut stream).await;
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    });
}

#[test]
fn an_expired_certificate_still_starts() {
    let expired = certificate(CLIENT_KEY, PAST);
    assert!(read(&[&ed25519_key(), CLIENT_KEY, DIRECTORY_SEED], &expired).is_ok());
    on_loopback(async {
        let vault = Vault::start(PAST, Limits::START).await;
        drop(vault.answers().await);
    });
}

#[test]
fn a_connection_that_the_server_ends_has_a_clean_end() {
    on_loopback(async {
        let vault = Vault::start(VALID, Limits::START).await;
        let mut stream = vault.connect(&vault.client(&[b"http/1.1"])).await.unwrap();
        let last = b"GET /nothing HTTP/1.1\r\nHost: vault.example.org\r\nConnection: close\r\n\r\n";
        stream.write_all(last).await.unwrap();
        stream.flush().await.unwrap();
        let mut said = Vec::new();
        // An error here would be an end without `close_notify`, which a cut answer has too.
        stream.read_to_end(&mut said).await.unwrap();
        assert!(said.ends_with(BODY.as_bytes()));
    });
}

#[test]
fn a_write_before_any_read_runs_the_handshake() {
    on_loopback(async {
        let certificate = certificate(CLIENT_KEY, VALID);
        let config = config(private(CLIENT_KEY), certificate.clone().into()).unwrap();
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = bound.local_addr().unwrap();
        let mut tls = Tls::new(bound, config);
        let vault = Vault {
            address,
            failed: tls.failed(),
            certificate,
        };
        let server = tokio::spawn(async move {
            let mut stream = tls.accept().await.unwrap().0;
            stream.write_all(b"first").await.unwrap();
            stream.flush().await.unwrap();
            stream
        });
        let client = vault.client(&[b"http/1.1"]);
        let mut stream = vault.connect(&client).await.unwrap();
        let mut got = [0; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"first");
        drop(server.await.unwrap());
    });
}

/// Written until the sockets and `rustls` hold all they take, while nobody reads: only a flush sends the rest.
#[test]
fn what_is_written_reaches_a_client_that_reads_late() {
    on_loopback(async {
        let certificate = certificate(CLIENT_KEY, VALID);
        let config = config(private(CLIENT_KEY), certificate.clone().into()).unwrap();
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = bound.local_addr().unwrap();
        let mut tls = Tls::new(bound, config);
        let vault = Vault {
            address,
            failed: tls.failed(),
            certificate,
        };
        let (full, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut stream = tls.accept().await.unwrap().0;
            // The handshake runs here.
            stream.read_u8().await.unwrap();
            let chunk = vec![7; 32 * 1024];
            let mut written = 0;
            while let Ok(taken) = timeout(Duration::from_millis(200), stream.write(&chunk)).await {
                written += taken.unwrap();
            }
            full.send(written).unwrap();
            stream.flush().await.unwrap();
            // Kept open, so that nothing else pushes the rest out.
            stream.read_u8().await.ok();
        });
        let client = vault.client(&[b"http/1.1"]);
        let mut stream = vault.connect(&client).await.unwrap();
        stream.write_all(b"x").await.unwrap();
        stream.flush().await.unwrap();
        let mut got = vec![0; wait.await.unwrap()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut got))
            .await
            .expect("the end of it did not come")
            .unwrap();
        assert!(got.iter().all(|byte| *byte == 7));
        drop(stream);
        server.await.unwrap();
    });
}

// ---- Step 6 with three items, and step 2.

use crate::start::fixtures::DIRECTORY_SEED;
use inkfold_signed::ed25519::SigningKey;

fn link() -> Link {
    Link {
        vault: "127.0.0.1:7443".parse().unwrap(),
        vault_certificate: certificate(&ed25519_key(), VALID),
        edge_certificates: Vec::new(),
    }
}

fn input(items: &[&[u8]]) -> Vec<u8> {
    let mut input = Vec::new();
    for item in items {
        input.extend(u32::try_from(item.len()).unwrap().to_be_bytes());
        input.extend(*item);
    }
    input
}

/// What `unlock_both` gives.
type Unlocked = Result<Zeroizing<Vec<u8>>, Locked>;

/// `unlock_both` on a file with these bytes, which is gone when it returns.
fn read_bytes(bytes: &[u8], certificate: &[u8]) -> Unlocked {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = env::temp_dir().join(format!("t20c5-{}-{next}", std::process::id()));
    File::create_new(&path).unwrap().write_all(bytes).unwrap();
    let file = File::open(&path).unwrap();
    fs::remove_file(path).unwrap();
    unlock_both(file, &link(), certificate, &directory_public()).map(|keys| keys.client)
}

fn directory_public() -> [u8; 32] {
    SigningKey::from_seed(DIRECTORY_SEED).public_half()
}

fn read(items: &[&[u8]], certificate: &[u8]) -> Unlocked {
    read_bytes(&input(items), certificate)
}

/// Gives these bytes and then an error: a socket whose other end is open, and which does not wait.
fn fails_after(bytes: &[u8]) -> (File, UnixStream) {
    let (mut other, ours) = UnixStream::pair().unwrap();
    other.write_all(bytes).unwrap();
    ours.set_nonblocking(true).unwrap();
    (File::from(OwnedFd::from(ours)), other)
}

#[test]
fn an_input_that_cannot_be_read_to_its_end_gives_no_key() {
    let cert = certificate(CLIENT_KEY, VALID);
    // All that is needed has come when the read fails.
    let (file, _open) = fails_after(&input(&[&ed25519_key(), CLIENT_KEY, DIRECTORY_SEED]));
    assert_eq!(
        unlock_both(file, &link(), &cert, &directory_public()).err(),
        Some(Locked::Cut)
    );
    let (file, _open) = fails_after(&input(&[&ed25519_key()]));
    assert_eq!(
        unlock_both(file, &link(), &cert, &directory_public()).err(),
        Some(Locked::Cut)
    );
}

/// Each row of SCR-112, decision 3, that is found at step 6.
fn refusals() -> Vec<(Unlocked, Locked, &'static str)> {
    const OVER: &str = "too many keys on standard input, or one that is too long";
    const CUT: &str = "the keys on standard input are cut off";
    const COUNT: &str = "not as many keys on standard input as the configuration needs";
    const KIND: &str = "a key on standard input is not of the kind for its place";
    const LINK: &str = "the key of the link is not that of the configured certificate";
    const CLIENT: &str = "the key for clients is not that of the configured certificate";
    let cert = certificate(CLIENT_KEY, VALID);
    let link_key = ed25519_key();
    let other_link = [ED25519, &[9; 32]].concat();
    let long = vec![0; 4097];
    let whole = input(&[&link_key, CLIENT_KEY, DIRECTORY_SEED]);
    let both = |first: &[u8], second: &[u8]| read(&[first, second, DIRECTORY_SEED], &cert);
    let mut rows = vec![
        (read(&[&link_key, &long], &cert), Locked::OverBudget, OVER),
        (read(&[&[][..]; 17], &cert), Locked::OverBudget, OVER),
        (
            read_bytes(&whole[..whole.len() - 1], &cert),
            Locked::Cut,
            CUT,
        ),
        (read(&[], &cert), Locked::WrongCount, COUNT),
        (read(&[&link_key], &cert), Locked::WrongCount, COUNT),
        (
            read(
                &[&link_key, CLIENT_KEY, DIRECTORY_SEED, DIRECTORY_SEED],
                &cert,
            ),
            Locked::WrongCount,
            COUNT,
        ),
        // The two swapped.
        (both(CLIENT_KEY, &link_key), Locked::KeyRefused, KIND),
        (both(CLIENT_KEY, CLIENT_KEY), Locked::KeyRefused, KIND),
    ];
    for wrong in [&link_key[..], &p384(), RSA_KEY, &CLIENT_KEY[..100], b""] {
        rows.push((both(&link_key, wrong), Locked::KeyRefused, KIND));
        // Kinds before matches: the link's key is another one here too.
        rows.push((both(&other_link, wrong), Locked::KeyRefused, KIND));
    }
    rows.extend([
        (both(&other_link, CLIENT_KEY), Locked::OtherLinkKey, LINK),
        (both(&other_link, &other_p256()), Locked::OtherLinkKey, LINK),
        (
            both(&link_key, &other_p256()),
            Locked::OtherClientKey,
            CLIENT,
        ),
        (
            read(
                &[&link_key, CLIENT_KEY, DIRECTORY_SEED],
                &certificate(&other_p256(), VALID),
            ),
            Locked::OtherClientKey,
            CLIENT,
        ),
        (
            read(&[&link_key, CLIENT_KEY, DIRECTORY_SEED], &[1, 2, 3]),
            Locked::OtherClientKey,
            CLIENT,
        ),
    ]);
    rows
}

#[test]
fn two_items_give_the_key_for_clients() {
    let cert = certificate(CLIENT_KEY, VALID);
    let key = read(&[&ed25519_key(), CLIENT_KEY, DIRECTORY_SEED], &cert).unwrap();
    assert_eq!(&key[..], CLIENT_KEY);
    assert!(config(private(&key), cert.into()).is_ok());
}

#[test]
fn each_row_of_step_6_is_refused_with_its_own_reason() {
    for (row, (got, expected, _)) in refusals().into_iter().enumerate() {
        assert_eq!(got.unwrap_err(), expected, "row {row}");
    }
}

/// A signed configuration of a test install, as `inkfold_config` takes it.
fn verified(client: &str) -> inkfold_config::Verified {
    let owner = any_eddsa_type(&PrivatePkcs8KeyDer::from(ed25519_key())).unwrap();
    let id = [0; 16];
    let toml = format!("version = 7\ninstall_id = \"{}\"\n{client}", "0".repeat(32));
    let length = (toml.len() as u64).to_be_bytes();
    let message = [b"inkfoldmail/v1/sig/config", &length[..], toml.as_bytes()].concat();
    let signer = owner.choose_scheme(&[SignatureScheme::ED25519]).unwrap();
    let file = [&signer.sign(&message).unwrap()[..], toml.as_bytes()].concat();
    let mark = [&7u64.to_be_bytes()[..], &Sha256::digest(&file)].concat();
    let public = owner.public_key().unwrap();
    inkfold_config::load(&file, &public[public.len() - 32..], &id, &mark).unwrap()
}

#[test]
fn without_the_table_or_the_certificate_step_2_refuses() {
    let table = "[client]\nlisten = \"127.0.0.1:8444\"\napi_name = \"mail-api.example.org\"\n";
    for client in ["", table] {
        let refused = client_certificate(&verified(client)).unwrap_err();
        assert_eq!(refused, inkfold_config::Error::Value, "{client}");
    }
    let with = format!("{table}certificate = \"0a0b\"\n");
    assert_eq!(client_certificate(&verified(&with)).unwrap(), [10, 11]);
}

// ---- INV-7, in a process of its own, where the log is this test's alone.

const CHILD: &str = "T20C5_LOG";

#[test]
fn inv_7_no_address_and_no_byte_of_a_key_is_in_a_line() {
    if env::var_os(CHILD).is_some() {
        inkfold_obs::log_to("vault-core", std::io::stderr()).unwrap();
        on_loopback(async {
            let vault = Vault::start(VALID, Limits::START).await;
            let mut junk = vault.tcp().await;
            junk.write_all(b"zqmarkerqz zqmarkerqz\r\n\r\n")
                .await
                .unwrap();
            to_the_end(&mut junk).await;
            vault
                .connect(&vault.client(&[b"zqmarkerqz"]))
                .await
                .unwrap_err();
            let mut listless = vault.connect(&vault.client(&[])).await.unwrap();
            to_the_end(&mut listless).await;
            vault.failures(3).await;
        });
        for (got, _, _) in refusals() {
            got.unwrap_err().log();
        }
        // No line for the one, one line for the other.
        assert!(mode_allows(Access::Tailnet));
        assert!(!mode_allows(Access::Public));
        return;
    }
    let child = Command::new(env::current_exe().unwrap())
        .args([
            "http::tls::tests::inv_7_no_address_and_no_byte_of_a_key_is_in_a_line",
            "--exact",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stdout)
    );
    let log = String::from_utf8(child.stderr).unwrap();
    // One line for each refusal, one for the mode, and none for the three handshakes.
    let lines: Vec<&str> = log.lines().collect();
    let rows = refusals();
    assert_eq!(lines.len(), rows.len() + 1, "{log}");
    for (line, (_, _, text)) in lines.iter().zip(&rows) {
        assert!(
            line.contains(&format!("\"refusing to start: {text}\"")),
            "{line}"
        );
    }
    let public = "the listener for clients is not opened: public mode needs a check of device certificates that \
        this version does not have";
    assert!(
        lines[rows.len()].contains(&format!("\"{public}\"")),
        "{}",
        lines[rows.len()]
    );
    let all = [log.as_bytes(), &child.stdout].concat();
    let number = &CLIENT_KEY[36..68];
    let hex = number
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat();
    let decimal = format!("{:?}", &number[..4]);
    for planted in [
        number,
        hex.as_bytes(),
        &decimal.as_bytes()[1..decimal.len() - 1],
        LINK_SEED,
        b"zqmarkerqz",
        b"127.0.0.1",
    ] {
        assert!(!all.windows(planted.len()).any(|part| part == planted));
    }
}

/// Each listener gives the address of its peer, which is what the count of wrong tries reads.
#[test]
fn each_listener_gives_the_address_of_its_peer() {
    on_loopback(async {
        let certificate = certificate(CLIENT_KEY, VALID);
        let config = config(private(CLIENT_KEY), certificate.into()).unwrap();
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = bound.local_addr().unwrap();
        let mut tls = Tls::new(bound, config);
        let client = TcpStream::connect(address).await.unwrap();
        let peer = tls.accept().await.unwrap().1;
        assert_eq!(peer, client.local_addr().unwrap());

        let mut plain = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client = TcpStream::connect(plain.local_addr().unwrap())
            .await
            .unwrap();
        let peer = Listener::accept(&mut plain).await.unwrap().1;
        assert_eq!(peer, client.local_addr().unwrap());
    });
}
