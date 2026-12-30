#![forbid(unsafe_code)]
//! The bytes of the frames between `edge-smtpd` and `edge-keyd` (SCR-051, Parts 1 and 2), and of those between
//! `edge-out` and `edge-keyd` (SCR-057) and `edge-spool` and `edge-keyd` (SCR-084), seen through the public interface only. Expected bytes are written out by hand from the text of the request.

mod bytes;
mod dkim;
mod link;
mod properties;
mod refused;

use inkfold_evp::{Budget, FrameError, KeydToSession, SessionToKeyd};

/// The test value of SCR-051: `00` to `1f`.
const H: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];

const SIGN_TLS: u8 = 0x11;
const SIGN_SEAL: u8 = 0x12;
const TLS_SIGNATURE: u8 = 0x91;
const SEAL_SIGNATURE: u8 = 0x92;
const REFUSED: u8 = 0x9f;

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

type Answer<T> = Result<Option<(T, usize)>, FrameError>;

/// With the budgets that SCR-051, section 3, names: 57 bytes for a request, 519 for an answer.
fn from_session(input: &[u8]) -> Answer<SessionToKeyd<'_>> {
    SessionToKeyd::read(input, &mut Budget::new(57))
}

fn from_keyd(input: &[u8]) -> Answer<KeydToSession<'_>> {
    KeydToSession::read(input, &mut Budget::new(519))
}
