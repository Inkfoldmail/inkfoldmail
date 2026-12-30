//! What each frame looks like: the rows of SCR-036, "Test vectors the text needs", both ways.

use inkfold_evp::{
    Ack, AuditHead, EdgeToVault, FrameError, KeyBundle, Nack, SubmissionKey, VaultToEdge,
};

use crate::{A, ACCOUNT, D, H, from_edge, from_vault};

pub fn edge_frame(frame: &EdgeToVault, header: [u8; 5], body: &[&[u8]]) {
    let bytes = [&header, &*body.concat()].concat();
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert_eq!(written, bytes);
    assert!(from_edge(&bytes) == Ok(Some((*frame, bytes.len()))));
}

pub fn vault_frame(frame: &VaultToEdge, header: [u8; 5], body: &[&[u8]]) {
    let bytes = [&header, &*body.concat()].concat();
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert_eq!(written, bytes);
    assert!(from_vault(&bytes) == Ok(Some((*frame, bytes.len()))));
}

#[test]
fn ping_and_pong_are_a_header_alone() {
    edge_frame(&EdgeToVault::Ping, [0, 0, 0, 1, 0x06], &[]);
    vault_frame(&VaultToEdge::Pong, [0, 0, 0, 1, 0x88], &[]);
}

#[test]
fn an_ack_is_its_two_ids() {
    let ack = Ack {
        delivery_id: D,
        account: ACCOUNT,
    };
    vault_frame(&VaultToEdge::Ack(ack), [0, 0, 0, 33, 0x82], &[&D, &A]);
}

/// The only test that finds a writer that puts a length in front of the account.
#[test]
fn a_nack_is_its_two_ids_and_two_numbers() {
    let nack = |retry_after_s, code| {
        VaultToEdge::Nack(Nack {
            delivery_id: D,
            account: ACCOUNT,
            retry_after_s,
            code,
        })
    };
    vault_frame(&nack(0, 0), [0, 0, 0, 35, 0x83], &[&D, &A, &[0, 0]]);
    vault_frame(
        &nack(127, 127),
        [0, 0, 0, 35, 0x83],
        &[&D, &A, &[0x7f, 0x7f]],
    );
    vault_frame(
        &nack(128, 128),
        [0, 0, 0, 37, 0x83],
        &[&D, &A, &[0x80, 1, 0x80, 1]],
    );
    vault_frame(
        &nack(u32::MAX, u16::MAX),
        [0, 0, 0, 41, 0x83],
        &[&D, &A, &[0xff, 0xff, 0xff, 0xff, 0x0f, 0xff, 0xff, 3]],
    );
}

#[test]
fn an_audit_head_is_a_number_and_a_hash() {
    let head = |seq| EdgeToVault::AuditHead(AuditHead { seq, hash: H });
    edge_frame(&head(0), [0, 0, 0, 34, 0x05], &[&[0], &H]);
    edge_frame(&head(127), [0, 0, 0, 34, 0x05], &[&[0x7f], &H]);
    edge_frame(&head(128), [0, 0, 0, 35, 0x05], &[&[0x80, 1], &H]);
    edge_frame(
        &head(u64::MAX),
        [0, 0, 0, 43, 0x05],
        &[
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1],
            &H,
        ],
    );
}

fn signed_frames(signed: &[u8], len: [u8; 4], count: &[u8]) {
    let [a, b, c, d] = len;
    let key = EdgeToVault::SubmissionKey(SubmissionKey { signed });
    edge_frame(&key, [a, b, c, d, 0x04], &[count, signed]);
    let bundle = VaultToEdge::KeyBundle(KeyBundle { signed });
    vault_frame(&bundle, [a, b, c, d, 0x85], &[count, signed]);
}

#[test]
fn a_signed_frame_is_a_length_and_the_bytes() {
    signed_frames(&[], [0, 0, 0, 2], &[0]);
    signed_frames(&[0xcc], [0, 0, 0, 3], &[1]);
    signed_frames(&[0xcc; 127], [0, 0, 0, 129], &[0x7f]);
    signed_frames(&[0xcc; 128], [0, 0, 0, 131], &[0x80, 1]);
}

/// The fuzz gate never makes an input of this size.
#[test]
fn inv_5_a_signed_frame_of_exactly_1_mib_passes_and_one_byte_more_is_not_written() {
    let signed = vec![0xcc; 1_048_573];
    signed_frames(&signed[1..], [0, 0x10, 0, 0], &[0xfc, 0xff, 0x3f]);

    let mut written = vec![1, 2, 3];
    let key = EdgeToVault::SubmissionKey(SubmissionKey { signed: &signed });
    assert_eq!(key.write(&mut written), Err(FrameError::Length));
    let bundle = VaultToEdge::KeyBundle(KeyBundle { signed: &signed });
    assert_eq!(bundle.write(&mut written), Err(FrameError::Length));
    assert_eq!(written, [1, 2, 3]);
}

#[test]
fn a_frame_is_written_behind_what_the_buffer_holds() {
    let mut written = vec![0xee];
    EdgeToVault::Ping.write(&mut written).unwrap();
    EdgeToVault::Ping.write(&mut written).unwrap();
    assert_eq!(written, [0xee, 0, 0, 0, 1, 6, 0, 0, 0, 1, 6]);
    // The reader takes one frame and says where the next one starts.
    assert!(from_edge(&written[1..]) == Ok(Some((EdgeToVault::Ping, 5))));
}
