//! Tests at the public operations. No test opens a socket: DNS is the table in `FakeDns`.

mod all_answers;
mod caps;
mod counts;
mod dkim;
mod dmarc;
mod failures;
mod fake;
mod fixtures;
mod header;
mod measure;
mod properties;
mod seam;
mod spf;
mod suites;

use crate::*;
pub(crate) use fake::*;
use mail_auth::crypto::{Ed25519Key, RsaKey, Sha256};
use mail_auth::dkim::DkimSigner;
use mail_auth::headers::HeaderWriter;
use mail_auth::hickory_resolver::net::{DnsError, NetError};
use mail_auth::hickory_resolver::proto::op::ResponseCode;
use std::collections::HashSet;
use std::pin::pin;
use std::sync::atomic::Ordering;
use std::task::{Context, Waker};
use std::time::Duration;

/// What the product's resolver makes of this code.
pub(crate) fn refusal(code: ResponseCode) -> Answer {
    crate::hickory::failure(&NetError::Dns(DnsError::ResponseCode(code)))
}

pub(crate) const RFC_8463: &str =
    include_str!("../../../../vectors/third-party/authcheck/rfc8463.txt");

/// The lines of the RFC between two marks, without the page breaks.
fn rfc_lines<'a>(from: &str, to: &str) -> Vec<&'a str> {
    RFC_8463
        .lines()
        .skip_while(|line| !line.trim_start().starts_with(from) || line.contains(" . ."))
        .skip(1)
        .take_while(|line| !line.contains(to))
        .collect()
}

pub(crate) fn decode(text: &str) -> Vec<u8> {
    crate::tags::base64(text.as_bytes()).unwrap()
}

/// The RSA key printed in RFC 8463, A.1. It is public and protects nothing.
fn rsa_key() -> RsaKey<Sha256> {
    let der = decode(&rfc_lines("-----BEGIN RSA PRIVATE KEY", "END RSA PRIVATE KEY").concat());
    RsaKey::from_key_der(der.as_slice().try_into().unwrap()).unwrap()
}

fn ed25519_key() -> Ed25519Key {
    let seed = decode("nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=");
    let public = decode("11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=");
    assert!(RFC_8463.contains("nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="));
    Ed25519Key::from_seed_and_public_key(&seed, &public).unwrap()
}

pub(crate) fn rsa_record() -> String {
    format!("v=DKIM1; k=rsa; p={}", base64_text(&rsa_key().public_key()))
}

fn base64_text(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let bits = (0..3).fold(0, |bits, i| {
            bits << 8 | u32::from(*group.get(i).unwrap_or(&0))
        });
        for place in 0..4 {
            let digit = (bits >> (18 - 6 * place)) as usize & 63;
            text.push(if place > group.len() {
                '='
            } else {
                char::from(ALPHABET[digit])
            });
        }
    }
    text
}

/// A `DKIM-Signature` field of this domain, selector `s`, over `From` and `Subject`, with Ed25519.
pub(crate) fn sign(domain: &str, message: &str) -> String {
    let signer = DkimSigner::from_key(ed25519_key())
        .domain(domain)
        .selector("s");
    signer
        .headers(["From", "Subject"])
        .sign(message.as_bytes())
        .unwrap()
        .to_header()
}

pub(crate) fn sign_rsa(domain: &str, message: &str) -> String {
    let signer = DkimSigner::from_key(rsa_key()).domain(domain).selector("s");
    signer
        .headers(["From", "Subject"])
        .sign(message.as_bytes())
        .unwrap()
        .to_header()
}

/// `PLAIN`, signed by its own domain.
pub(crate) fn signed() -> String {
    sign("bank.example", PLAIN) + PLAIN
}

/// The distinct domains a walk can start from: the `From` domain, that of SPF, and each `d=`.
pub(crate) fn walked_domains(results: &Results) -> usize {
    let mut domains: HashSet<&str> = results
        .dkim
        .iter()
        .map(|dkim| dkim.domain.as_str())
        .collect();
    domains.insert(results.spf.domain.as_str());
    domains.insert(results.dmarc.domain.as_str());
    domains.len()
}
