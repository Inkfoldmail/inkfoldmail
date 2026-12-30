#![forbid(unsafe_code)]
//! The bytes of the frames between `vault-core` and `vault-auth` (SCR-064, decision 3, and SCR-070, decision
//! 11), seen through the public interface only. Expected bytes, limits and answers are written out by hand from the text of the request.

mod bytes;
mod fits;
mod properties;
mod refused;

use inkfold_evp::{AuthToCore, Budget, CoreToAuth, FrameError};

/// The device of the examples: `00` to `0f`.
const DEVICE: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
/// The account of the examples: `a0` to `af`.
const ACCOUNT: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
/// The SHA-256 of `example-refresh-token-1`.
const TOKEN: [u8; 32] = [
    0xed, 0xdd, 0x48, 0x25, 0x7b, 0xe8, 0x96, 0xf7, 0xac, 0x2e, 0xf5, 0xcc, 0xee, 0x8e, 0x30, 0xc6,
    0x59, 0x77, 0x24, 0xfa, 0x78, 0x4c, 0xbd, 0x69, 0x49, 0x0a, 0x34, 0x83, 0x5c, 0xde, 0xdc, 0xa0,
];
/// The texts of the 32 bytes `00` to `1f` and `20` to `3f`.
const TEXT_1: &[u8; 43] = b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const TEXT_2: &[u8; 43] = b"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
const NOW: u64 = 1_798_502_400;
/// The five bytes of [`NOW`], and the ten of the largest number.
const NOW_BYTES: &[u8] = &[0x80, 0xf0, 0xcb, 0xd9, 0x06];
const LAST_BYTES: &[u8] = &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];

/// Each type with the smallest and the largest `len` of the tables in SCR-064 and SCR-070.
const QUESTIONS: [(u8, usize, usize); 15] = [
    (0x31, 34, 43),
    (0x32, 17, 17),
    (0x33, 50, 59),
    (0x34, 34, 43),
    (0x35, 50, 59),
    (0x36, 34, 43),
    (0x37, 113, 113),
    (0x38, 82, 91),
    (0x39, 66, 75),
    (0x3a, 226, 235),
    (0x3b, 50, 50),
    (0x3c, 289, 289),
    (0x3d, 65, 65),
    (0x3e, 33, 33),
    (0x3f, 289, 289),
];
const ANSWERS: [(u8, usize, usize); 9] = [
    (0xb1, 80, 89),
    (0xb2, 49, 49),
    (0xb3, 1, 1),
    (0xb4, 90, 91),
    (0xb5, 321, 321),
    (0xb6, 65, 65),
    (0xb7, 65, 65),
    (0xbe, 2, 3),
    (0xbf, 2, 2),
];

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

/// With the budgets of the requests: 293 bytes for a question (SCR-070), 325 for an answer (SCR-064).
fn from_core(input: &[u8]) -> Answer<CoreToAuth> {
    CoreToAuth::read(input, &mut Budget::new(293))
}

fn from_auth(input: &[u8]) -> Answer<AuthToCore<'_>> {
    AuthToCore::read(input, &mut Budget::new(325))
}

/// The frames have no `==`, since most hold a secret. Two of them are the same if they give the same bytes.
fn question_again(input: &[u8]) -> Answer<Vec<u8>> {
    Ok(from_core(input)?.map(|(frame, taken)| {
        let mut bytes = Vec::new();
        assert_eq!(frame.write(&mut bytes), Ok(()));
        (bytes, taken)
    }))
}

fn answer_again(input: &[u8]) -> Answer<Vec<u8>> {
    Ok(from_auth(input)?.map(|(frame, taken)| {
        let mut bytes = Vec::new();
        assert_eq!(frame.write(&mut bytes), Ok(()));
        (bytes, taken)
    }))
}
