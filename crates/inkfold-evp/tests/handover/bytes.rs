//! What each frame looks like: the example of SCR-051, Part 3, and the frames at their limits, both ways.

use inkfold_evp::{
    EdgeSig, FrameError, Piece, Record, SessionToSpool, SpoolRefusal, SpoolToSession, Uuid,
};

use crate::{A, D, from_session, from_spool};

fn sent(frame: &SessionToSpool, header: [u8; 5], body: &[&[u8]]) -> usize {
    let bytes = [&header, &*body.concat()].concat();
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert!(written == bytes);
    assert!(from_session(&bytes) == Ok(Some((*frame, bytes.len()))));
    bytes.len()
}

fn answer(frame: SpoolToSession, bytes: &[u8]) {
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert_eq!(written, bytes);
    assert!(from_spool(bytes) == Ok(Some((frame, bytes.len()))));
}

/// The `Record` of the example, whose lengths are 3, 4, 5 and 0.
const EXAMPLE: Record = Record {
    delivery_id: D,
    account: Uuid(A),
    routing: &[0xc1, 0xc2, 0xc3, 0xc4, 0xc5],
    seal_epoch: 16_909_060,
    pkesk_len: 3,
    envelope_len: 4,
    seipd_len: 5,
    previews_len: 0,
};

#[test]
fn the_example_is_143_bytes() {
    let record = sent(
        &SessionToSpool::Record(EXAMPLE),
        [0, 0, 0, 0x2f, 0x21],
        &[
            &D,
            &A,
            &[5, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5],
            &[0x84, 0x86, 0x88, 0x08],
            &[3, 4, 5, 0],
        ],
    );
    let bytes = &[
        0x11, 0x12, 0x13, 0x31, 0x32, 0x33, 0x34, 0x21, 0x22, 0x23, 0x24, 0x25,
    ];
    let piece = sent(
        &SessionToSpool::Piece(Piece { bytes }),
        [0, 0, 0, 0x0e, 0x22],
        &[&[0x0c], bytes],
    );
    let edge_sig = sent(
        &SessionToSpool::EdgeSig(EdgeSig {
            edge_sig: [[0x55; 32]; 2],
        }),
        [0, 0, 0, 0x41, 0x23],
        &[&[0x55; 64]],
    );
    let commit = sent(&SessionToSpool::Commit, [0, 0, 0, 1, 0x24], &[]);
    assert_eq!(record + piece + edge_sig + commit, 143);
    answer(SpoolToSession::Stored, &[0, 0, 0, 1, 0xa1]);
    answer(
        SpoolToSession::Refused(SpoolRefusal::NoRoom),
        &[0, 0, 0, 2, 0xaf, 1],
    );
}

/// Read and written by the same code, two exchanged fields would not show in a round trip.
#[test]
fn each_of_four_different_lengths_has_its_own_name() {
    let bytes = [
        &[0, 0, 0, 0x2f, 0x21][..],
        &D,
        &A,
        &[5, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0x84, 0x86, 0x88, 0x08],
        &[0x03, 0x04, 0x05, 0x02],
    ]
    .concat();
    let Ok(Some((SessionToSpool::Record(read), 51))) = from_session(&bytes) else {
        panic!("no record");
    };
    assert_eq!(read.pkesk_len, 3);
    assert_eq!(read.envelope_len, 4);
    assert_eq!(read.seipd_len, 5);
    assert_eq!(read.previews_len, 2);
    let mut written = Vec::new();
    let record = Record {
        previews_len: 2,
        ..EXAMPLE
    };
    assert_eq!(SessionToSpool::Record(record).write(&mut written), Ok(()));
    assert_eq!(written, bytes);
}

#[test]
fn the_smallest_and_the_largest_record() {
    let smallest = Record {
        routing: &[],
        seal_epoch: 0,
        pkesk_len: 0,
        envelope_len: 0,
        seipd_len: 0,
        ..EXAMPLE
    };
    sent(
        &SessionToSpool::Record(smallest),
        [0, 0, 0, 39, 0x21],
        &[&D, &A, &[0, 0, 0, 0, 0, 0]],
    );
    // 65,479 is ff c7, and 65,418 is 8a ff 03. The codec does not judge the lengths.
    let routing = &*vec![0xcc; 65_418];
    let largest = Record {
        routing,
        seal_epoch: u32::MAX,
        pkesk_len: u32::MAX,
        envelope_len: u32::MAX,
        seipd_len: u32::MAX,
        previews_len: u32::MAX,
        ..EXAMPLE
    };
    let taken = sent(
        &SessionToSpool::Record(largest),
        [0, 0, 0xff, 0xc7, 0x21],
        &[
            &D,
            &A,
            &[0x8a, 0xff, 3],
            routing,
            &[0xff, 0xff, 0xff, 0xff, 0x0f].repeat(5),
        ],
    );
    assert_eq!(taken, 65_483);
}

#[test]
fn a_piece_has_1_to_65536_bytes() {
    let piece = |bytes| SessionToSpool::Piece(Piece { bytes });
    sent(&piece(&[0xaa]), [0, 0, 0, 3, 0x22], &[&[1, 0xaa]]);
    let bytes = &*vec![0x55; 65_536];
    let taken = sent(
        &piece(bytes),
        [0, 1, 0, 4, 0x22],
        &[&[0x80, 0x80, 4], bytes],
    );
    assert_eq!(taken, 65_544);
}

/// The two halves differ, so that their order shows.
#[test]
fn an_edge_sig_is_64_bytes_without_a_length() {
    sent(
        &SessionToSpool::EdgeSig(EdgeSig {
            edge_sig: [[0x55; 32], [0xcc; 32]],
        }),
        [0, 0, 0, 65, 0x23],
        &[&[0x55; 32], &[0xcc; 32]],
    );
}

#[test]
fn a_refusal_is_its_code() {
    for code in (0..=255).filter(|code| !(1..=4).contains(code)) {
        assert!(SpoolRefusal::try_from(code).is_err(), "{code}");
    }
    for (code, byte) in [
        (SpoolRefusal::NoRoom, 1),
        (SpoolRefusal::NameInUse, 2),
        (SpoolRefusal::Failed, 3),
        (SpoolRefusal::BadRecord, 4),
    ] {
        answer(SpoolToSession::Refused(code), &[0, 0, 0, 2, 0xaf, byte]);
    }
}

/// The other four frames have no value outside their limits.
#[test]
fn inv_5_a_frame_outside_its_limits_is_not_written() {
    let mut written = vec![1, 2, 3];
    // `routing` one byte above its limit with the longest numbers behind it, then two sizes that `len` allows.
    for (count, number) in [(65_419, u32::MAX), (65_419, 0), (65_438, 0)] {
        let record = Record {
            routing: &vec![0xcc; count],
            seal_epoch: number,
            pkesk_len: number,
            envelope_len: number,
            seipd_len: number,
            previews_len: number,
            ..EXAMPLE
        };
        let refused = SessionToSpool::Record(record).write(&mut written);
        assert_eq!(refused, Err(FrameError::Length), "{count} {number}");
    }
    for bytes in [&[][..], &*vec![0x55; 65_537]] {
        let refused = SessionToSpool::Piece(Piece { bytes }).write(&mut written);
        assert_eq!(refused, Err(FrameError::Length), "{}", bytes.len());
    }
    assert_eq!(written, [1, 2, 3]);
}

#[test]
fn a_frame_is_written_behind_what_the_buffer_holds() {
    let mut written = vec![0xee];
    SpoolToSession::Stored.write(&mut written).unwrap();
    SpoolToSession::Stored.write(&mut written).unwrap();
    assert_eq!(written, [0xee, 0, 0, 0, 1, 0xa1, 0, 0, 0, 1, 0xa1]);
    // The reader takes one frame and says where the next one starts.
    assert!(from_spool(&written[1..]) == Ok(Some((SpoolToSession::Stored, 5))));
}
