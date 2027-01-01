//! Published and made-up test keys only. The tests that need the feature are in `test_install.rs`; the others hold in
//! both kinds of build.

#[cfg(not(feature = "test-install"))]
use std::io::Read;
use std::io::{Write, pipe};
use std::os::fd::{AsFd, OwnedFd};
use std::process::{Command, Output, Stdio};
use std::time::Duration;
use std::{env, io, thread};

use inkfold_config::{Verified, load};
use inkfold_signed::ed25519::{self, SigningKey};
use inkfold_signed::fields::{self, Value};
use inkfold_signed::labels;

use super::*;
use crate::dkim::tests::rsa_key;
use crate::key::tests::{ED25519, P256};

#[cfg(feature = "test-install")]
mod test_install;

/// Set for the program that a test starts: how many domains its configuration has.
const DOMAINS: &str = "T13D1_DOMAINS";
/// The seed of the link's key. It is text, so that it is found if any output has it.
pub const LINK_SEED: &[u8; 32] = b"T13d1-planted-marker-of-link-key";
/// The seed of the second certificate's key, which the edge does not have yet.
const NEXT_LINK_SEED: [u8; 32] = [0x4e; 32];
const PORT_25_SEED: u8 = 7;

/// A certificate as the link has it (SCR-084, decision 4), up to the public key, from the tests of `inkfold-evp`.
const CERTIFICATE_START: &[u8] = b"\x30\x81\xc9\x30\x7d\xa0\x03\x02\x01\x02\x02\x01\x01\
    \x30\x05\x06\x03\x2b\x65\x70\
    \x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04test\
    \x30\x1e\x17\x0d200101000000Z\x17\x0d210101000000Z\
    \x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04test\
    \x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
const CERTIFICATE_END: &[u8] = b"\x30\x05\x06\x03\x2b\x65\x70\x03\x41\x00";

pub fn certificate(seed: &[u8; 32]) -> Vec<u8> {
    let public = SigningKey::from_seed(seed).public_half();
    [CERTIFICATE_START, &public, CERTIFICATE_END, &[0; 64]].concat()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::new(), |text, byte| text + &format!("{byte:02x}"))
}

/// Whose signature a configuration has.
pub fn owner() -> SigningKey {
    SigningKey::from_seed(&[3; 32])
}

/// The file of a configuration.
pub fn signed(toml: &str) -> Vec<u8> {
    let mut message = Vec::new();
    let fields = [Value::Bytes(toml.as_bytes())];
    fields::write(labels::CONFIG, &fields, &mut message);
    let signature = ed25519::sign(labels::CONFIG, &owner(), &message).unwrap();
    [&signature, toml.as_bytes()].concat()
}

/// What a signed configuration gives. Nothing else can make a [`Dkim`]. `more` has the tables beside `link` and `dkim`.
fn verified(domains: usize, more: &str) -> Verified {
    // As a start has it: each kind of build accepts the ids of its own kind only (SCR-074, rule 5).
    let install_id = [if TEST_MARKER.is_some() { 0 } else { 9 }; 16];
    let dkim = |number| {
        format!(
            "[[dkim]]\ndomain = \"d{number}.example\"\ned25519_selector = \"e{number}\"\nrsa_selector = \"r{number}\"\n"
        )
    };
    let dkim: Vec<_> = (0..domains).map(dkim).collect();
    let toml = format!(
        "version = 2\ninstall_id = \"{}\"\n[link]\nvault = \"127.0.0.1:7443\"\nvault_certificate = \"00\"\n\
         edge_certificates = [\"{}\", \"{}\"]\n{more}{}",
        hex(&install_id),
        hex(&certificate(LINK_SEED)),
        hex(&certificate(&NEXT_LINK_SEED)),
        dkim.concat(),
    );
    // The mark of version 1, so version 2 is newer.
    let mark = [&1_u64.to_be_bytes()[..], &[0; 32]].concat();
    load(&signed(&toml), &owner().public_half(), &install_id, &mark)
        .ok()
        .unwrap()
}

/// The entries of `dkim`. A configuration without one has no list to give.
fn entries(verified: &Verified) -> Vec<Dkim> {
    verified.dkim().map_or_default(<[_]>::to_vec)
}

/// The `edge.seal_keys` of an install that has none.
fn no_seal_key() -> SealKeys {
    SealKeys::new(&[]).ok().unwrap()
}

/// The keys of an install with so many domains, each in its place.
pub fn keys(domains: u8) -> Vec<Vec<u8>> {
    let start = [P256.pkcs8(PORT_25_SEED), ED25519.pkcs8_of(LINK_SEED)];
    let pairs = (0..domains).flat_map(|number| [ED25519.pkcs8(100 + number), rsa_key()]);
    start.into_iter().chain(pairs).collect()
}

pub fn input(items: &[Vec<u8>]) -> Vec<u8> {
    let item =
        |item: &Vec<u8>| [&u32::try_from(item.len()).unwrap().to_be_bytes(), &**item].concat();
    items.iter().flat_map(item).collect()
}

/// A pipe that has `bytes` and then its end.
fn piped(bytes: Vec<u8>) -> File {
    let (reader, mut writer) = pipe().unwrap();
    // In a thread, because a pipe holds only so much. If nobody reads to the end, the pipe breaks, and that is fine.
    thread::spawn(move || writer.write_all(&bytes).ok());
    File::from(OwnedFd::from(reader))
}

/// The program's side of the tests below: what `main` does at steps 5 and 6. Without the variable it is no test.
#[test]
fn program() {
    let Ok(domains) = env::var(DOMAINS) else {
        return;
    };
    let verified = verified(domains.parse().unwrap(), "");
    inkfold_obs::log_to_stderr("edge-keyd").unwrap();
    log_marker();
    let stdin = io::stdin().as_fd().try_clone_to_owned().unwrap();
    let unlocked = unlock(
        File::from(stdin),
        &entries(&verified),
        verified.link().ok().unwrap(),
        &no_seal_key(),
    );
    let code = match unlocked {
        Ok(_) => 0,
        Err(refused) => {
            refused.log();
            1
        }
    };
    assert!(inkfold_obs::log_written_within(Duration::from_secs(60)));
    std::process::exit(code);
}

/// Starts the program with `bytes` on its standard input.
fn start(domains: usize, bytes: &[u8]) -> Output {
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "unlock::tests::program", "--nocapture"])
        .env(DOMAINS, domains.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A program that refuses may be gone before it has read everything.
    child.stdin.take().unwrap().write_all(bytes).ok();
    child.wait_with_output().unwrap()
}

/// The messages of the log, in their order.
fn messages(output: &Output) -> Vec<String> {
    let log = String::from_utf8(output.stderr.clone()).unwrap();
    let message = |line: &str| {
        let (_, rest) = line.split_once("message=\"")?;
        Some(rest.split_once('"')?.0.to_owned())
    };
    log.lines().filter_map(message).collect()
}

/// SCR-074, part 2, rules 1 and 5: what a release does.
#[cfg(not(feature = "test-install"))]
#[test]
fn inv_2_without_the_feature_valid_keys_are_not_read() {
    let bytes = input(&keys(2));
    let verified = verified(2, "");
    let (dkim, link) = (entries(&verified), verified.link().ok().unwrap());
    let stdin = piped(bytes.clone());
    let mut kept = stdin.try_clone().unwrap();
    let refused = unlock(stdin, &dkim, link, &no_seal_key()).err();
    assert_eq!(refused, Some(Locked::NoWay));
    let mut left = Vec::new();
    kept.read_to_end(&mut left).unwrap();
    assert!(left == bytes, "the input was read");

    let output = start(2, &bytes);
    assert_eq!(output.status.code(), Some(1));
    // No marker either.
    let refused = "refusing to start: this version has no way to unlock its keys";
    assert_eq!(messages(&output), [refused]);
}
