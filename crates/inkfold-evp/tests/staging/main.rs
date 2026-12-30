#![forbid(unsafe_code)]
//! The frames of staging and their order (SCR-107, R2; card T15l1), seen through the public interface only.
//! Expected bytes and numbers are written out by hand from the text of the request.

mod bytes;
mod order;
mod properties;

use inkfold_evp::{Budget, FrameError, SpoolToStaging, StagingToSpool};

const STAGE: u8 = 0x25;
const READ_BACK: u8 = 0x26;
const STAGED: u8 = 0xa2;
const REFUSED: u8 = 0xaf;

/// The four bytes of `len` and the type byte.
fn header(len: usize, kind: u8) -> Vec<u8> {
    let [.., a, b, c, d] = len.to_be_bytes();
    vec![a, b, c, d, kind]
}

/// A frame whose `len` is right for its body.
fn framed(kind: u8, body: &[u8]) -> Vec<u8> {
    [header(body.len() + 1, kind), body.to_vec()].concat()
}

type Answer<T> = Result<Option<(T, usize)>, FrameError>;

/// 65,544 bytes are the largest frame, in both directions.
fn from_session(input: &[u8]) -> Answer<StagingToSpool<'_>> {
    StagingToSpool::read(input, &mut Budget::new(65_544))
}

fn from_spool(input: &[u8]) -> Answer<SpoolToStaging<'_>> {
    SpoolToStaging::read(input, &mut Budget::new(65_544))
}
