#![forbid(unsafe_code)]
//! The bytes of the frames (SCR-036), seen through the public interface only. Expected bytes are written out
//! by hand from the text of the request, never made by the crate or by postcard.

mod bytes;
mod out;
mod properties;
mod refused;

use inkfold_evp::{Budget, EdgeToVault, FrameError, Uuid, VaultToEdge};

/// The test values of SCR-036: `00` to `0f`, `a0` to `af`, `00` to `1f`.
const D: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const A: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
const H: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const ACCOUNT: Uuid = Uuid(A);

const HELLO: u8 = 0x01;
const DELIVER: u8 = 0x02;
const OUT_STATUS: u8 = 0x03;
const SUBMISSION_KEY: u8 = 0x04;
const AUDIT_HEAD: u8 = 0x05;
const PING: u8 = 0x06;
const DELIVER_PIECE: u8 = 0x07;
const DELIVER_STOP: u8 = 0x08;
const OUT_STORE: u8 = 0x09;
const WELCOME: u8 = 0x81;
const ACK: u8 = 0x82;
const NACK: u8 = 0x83;
const DIRECTORY: u8 = 0x84;
const KEY_BUNDLE: u8 = 0x85;
const SUBMIT: u8 = 0x87;
const PONG: u8 = 0x88;
const SUBMIT_PIECE: u8 = 0x89;
const SUBMIT_STOP: u8 = 0x8a;
const OUT_DONE: u8 = 0x8b;
const DEVICE_LIST: u8 = 0x8c;

/// The four bytes of `len` and the type byte.
fn header(len: usize, kind: u8) -> Vec<u8> {
    let [.., a, b, c, d] = len.to_be_bytes();
    vec![a, b, c, d, kind]
}

/// A frame whose `len` is right for its body.
fn framed(kind: u8, body: &[&[u8]]) -> Vec<u8> {
    let body = body.concat();
    let mut frame = header(body.len() + 1, kind);
    frame.extend(body);
    frame
}

/// More than any frame needs.
fn plenty() -> Budget {
    Budget::new(1 << 21)
}

type Answer<T> = Result<Option<(T, usize)>, FrameError>;

fn from_edge(input: &[u8]) -> Answer<EdgeToVault<'_>> {
    EdgeToVault::read(input, &mut plenty())
}

fn from_vault(input: &[u8]) -> Answer<VaultToEdge<'_>> {
    VaultToEdge::read(input, &mut plenty())
}
