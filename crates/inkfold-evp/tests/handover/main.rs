#![forbid(unsafe_code)]
//! The frames between `edge-smtpd` and `edge-spool` and their order (SCR-051, Part 3), seen through the public
//! interface only. Expected bytes and numbers are written out by hand from the text of the request.

mod bytes;
mod order;
mod properties;
mod refused;

use inkfold_evp::{Budget, FrameError, SessionToSpool, SpoolToSession};

/// The test values of SCR-051: `00` to `0f` and `a0` to `af`.
const D: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const A: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

const RECORD: u8 = 0x21;
const PIECE: u8 = 0x22;
const EDGE_SIG: u8 = 0x23;
const COMMIT: u8 = 0x24;
const STORED: u8 = 0xa1;
const REFUSED: u8 = 0xaf;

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

/// 65,544 bytes are the largest frame of a session, and 6 the largest answer.
fn from_session(input: &[u8]) -> Answer<SessionToSpool<'_>> {
    SessionToSpool::read(input, &mut Budget::new(65_544))
}

fn from_spool(input: &[u8]) -> Answer<SpoolToSession> {
    SpoolToSession::read(input, &mut Budget::new(6))
}
