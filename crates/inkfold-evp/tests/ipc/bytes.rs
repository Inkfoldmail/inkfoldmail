//! What each frame looks like: the example of SCR-051, Part 2, and the frames at their limits, both ways.

use inkfold_evp::{
    FrameError, KeydToSession, Refusal, SealSignature, SessionToKeyd, SignSeal, SignTls,
    TlsSignature,
};

use crate::{H, from_keyd, from_session};

fn request(frame: &SessionToKeyd, header: [u8; 5], body: &[&[u8]]) {
    let bytes = [&header, &*body.concat()].concat();
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert_eq!(written, bytes);
    assert!(from_session(&bytes) == Ok(Some((*frame, bytes.len()))));
}

fn answer(frame: &KeydToSession, header: [u8; 5], body: &[&[u8]]) {
    let bytes = [&header, &*body.concat()].concat();
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert_eq!(written, bytes);
    assert!(from_keyd(&bytes) == Ok(Some((*frame, bytes.len()))));
}

fn sign_tls(scheme: u16, transcript_hash: &[u8]) -> SessionToKeyd<'_> {
    SessionToKeyd::SignTls(SignTls {
        scheme,
        transcript_hash,
    })
}

#[test]
fn sign_tls_is_a_scheme_and_a_hash() {
    request(
        &sign_tls(0x0403, &H),
        [0, 0, 0, 0x24, 0x11],
        &[&[0x83, 0x08, 0x20], &H],
    );
    // The smallest and the largest.
    request(&sign_tls(0, &H), [0, 0, 0, 35, 0x11], &[&[0, 0x20], &H]);
    request(
        &sign_tls(u16::MAX, &[0xcc; 48]),
        [0, 0, 0, 53, 0x11],
        &[&[0xff, 0xff, 3, 0x30], &[0xcc; 48]],
    );
}

/// They fit the frame, and `edge-keyd` answers them with code 3.
#[test]
fn a_hash_of_a_wrong_size_that_fits_the_frame_is_read() {
    request(
        &sign_tls(0x0403, &H[..31]),
        [0, 0, 0, 35, 0x11],
        &[&[0x83, 0x08, 0x1f], &H[..31]],
    );
    request(
        &sign_tls(0x0403, &[0xcc; 47]),
        [0, 0, 0, 51, 0x11],
        &[&[0x83, 0x08, 0x2f], &[0xcc; 47]],
    );
}

#[test]
fn sign_seal_is_an_epoch_and_a_digest() {
    let seal = |seal_epoch| {
        SessionToKeyd::SignSeal(SignSeal {
            seal_epoch,
            digest: H,
        })
    };
    request(
        &seal(16_909_060),
        [0, 0, 0, 0x25, 0x12],
        &[&[0x84, 0x86, 0x88, 0x08], &H],
    );
    request(&seal(0), [0, 0, 0, 34, 0x12], &[&[0], &H]);
    request(
        &seal(u32::MAX),
        [0, 0, 0, 38, 0x12],
        &[&[0xff, 0xff, 0xff, 0xff, 0x0f], &H],
    );
}

#[test]
fn a_tls_signature_is_a_length_and_the_bytes() {
    let signed = |signature| KeydToSession::TlsSignature(TlsSignature { signature });
    answer(&signed(&[0xaa]), [0, 0, 0, 3, 0x91], &[&[1, 0xaa]]);
    answer(
        &signed(&[0x55; 512]),
        [0, 0, 2, 3, 0x91],
        &[&[0x80, 4], &[0x55; 512]],
    );
}

/// The two halves differ, so that their order shows.
#[test]
fn a_seal_signature_is_64_bytes_without_a_length() {
    let seal = |edge_sig| KeydToSession::SealSignature(SealSignature { edge_sig });
    answer(
        &seal([[0x55; 32]; 2]),
        [0, 0, 0, 0x41, 0x92],
        &[&[0x55; 64]],
    );
    answer(
        &seal([H, [0xcc; 32]]),
        [0, 0, 0, 0x41, 0x92],
        &[&H, &[0xcc; 32]],
    );
}

#[test]
fn a_refusal_is_its_code() {
    for code in (0..=255).filter(|code| !(1..=4).contains(code)) {
        assert!(Refusal::try_from(code).is_err(), "{code}");
    }
    for (code, byte) in [
        (Refusal::NotAllowed, 1),
        (Refusal::OverLimit, 2),
        (Refusal::WrongValue, 3),
        (Refusal::Failed, 4),
    ] {
        answer(
            &KeydToSession::Refused(code),
            [0, 0, 0, 2, 0x9f],
            &[&[byte]],
        );
    }
}

/// The other three frames have no value outside their limits.
#[test]
fn inv_5_a_frame_outside_its_limits_is_not_written() {
    let mut written = vec![1, 2, 3];
    // `len` 34 and 54; and a count of 49 and of 50 that `len`, 52 and 53, allows.
    for (scheme, count) in [(0, 31), (u16::MAX, 49), (0, 49), (0, 50)] {
        let refused = sign_tls(scheme, &[0xcc; 50][..count]).write(&mut written);
        assert_eq!(refused, Err(FrameError::Length), "{scheme} {count}");
    }
    // `len` 2 and 516.
    for signature in [&[][..], &[0x55; 513]] {
        let refused = KeydToSession::TlsSignature(TlsSignature { signature }).write(&mut written);
        assert_eq!(refused, Err(FrameError::Length), "{}", signature.len());
    }
    assert_eq!(written, [1, 2, 3]);
}

#[test]
fn a_frame_is_written_behind_what_the_buffer_holds() {
    let refused = KeydToSession::Refused(Refusal::OverLimit);
    let mut written = vec![0xee];
    refused.write(&mut written).unwrap();
    refused.write(&mut written).unwrap();
    assert_eq!(written, [0xee, 0, 0, 0, 2, 0x9f, 2, 0, 0, 0, 2, 0x9f, 2]);
    // The reader takes one frame and says where the next one starts.
    assert!(from_keyd(&written[1..]) == Ok(Some((refused, 6))));
}
