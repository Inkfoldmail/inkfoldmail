#![forbid(unsafe_code)]
#![no_main]
//! Any bytes into every entry point that parses. The first byte of the input chooses which.
//!
//! The key is the public sample of RFC 9980, A.1.1. Random bytes never decrypt, so one mode encrypts
//! the input first: that is the only way to the packets inside a message.

use std::io::Read;
use std::sync::OnceLock;

use inkfold_pgp::{Budget, Certificate, SecretKey, open_message, split_pkesk};
use libfuzzer_sys::fuzz_target;
use pgp::armor::Dearmor;
use pgp::composed::{Deserializable, SignedSecretKey};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{PacketTrait, PublicKeyEncryptedSessionKey, SymEncryptedProtectedData};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;

const SAMPLE: &[u8] = include_bytes!("../../../../vectors/third-party/pgp/a1-1-secret-key.asc");
const SESSION_KEY: [u8; 32] = [7; 32];

struct Fixture {
    key: SecretKey,
    pkesk: Vec<u8>,
}

fn budget() -> Budget {
    Budget {
        bytes: 1 << 20,
        packets: 64,
        depth: 2,
    }
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut bytes = Vec::new();
        Dearmor::new(SAMPLE).read_to_end(&mut bytes).unwrap();
        let public = SignedSecretKey::from_bytes(&bytes[..])
            .unwrap()
            .to_public_key();
        let mut pkesk = Vec::new();
        PublicKeyEncryptedSessionKey::from_session_key_v6(
            &mut UnwrapErr(SysRng),
            &SESSION_KEY[..].into(),
            &public.public_subkeys[0],
            false,
        )
        .unwrap()
        .to_writer_with_header(&mut pkesk)
        .unwrap();
        Fixture {
            key: SecretKey::from_bytes(&bytes, &mut budget()).unwrap(),
            pkesk,
        }
    })
}

fuzz_target!(|input: &[u8]| {
    let Some((mode, bytes)) = input.split_first() else {
        return;
    };
    let Fixture { key, pkesk } = fixture();
    let mut left = budget();
    let mut text = Vec::new();
    match mode % 5 {
        0 => {
            if let Ok((pkesk, seipd)) = split_pkesk(bytes, &mut left) {
                assert_eq!([pkesk, seipd].concat(), bytes);
                assert_eq!(left.bytes, budget().bytes - bytes.len() as u64);
                let _ignored = open_message(pkesk, seipd, key, &mut text, &mut budget());
            }
        }
        1 => {
            let _ignored = Certificate::from_bytes(bytes, &mut left);
        }
        2 => {
            let _ignored = SecretKey::from_bytes(bytes, &mut left);
        }
        // Without the session key, nothing the fuzzer writes may open.
        3 => assert!(open_message(pkesk, bytes, key, &mut text, &mut left).is_err()),
        _ => {
            let mut seipd = Vec::new();
            SymEncryptedProtectedData::encrypt_seipdv2(
                &mut UnwrapErr(SysRng),
                SymmetricKeyAlgorithm::AES256,
                AeadAlgorithm::Ocb,
                ChunkSize::C64B,
                &SESSION_KEY,
                bytes,
            )
            .unwrap()
            .to_writer_with_header(&mut seipd)
            .unwrap();
            if open_message(pkesk, &seipd[..], key, &mut text, &mut left).is_ok() {
                assert!(text.len() <= bytes.len());
            }
        }
    }
});
