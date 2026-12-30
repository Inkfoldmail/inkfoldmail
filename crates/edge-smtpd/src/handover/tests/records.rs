//! The bytes of a message, and what never goes out.

use super::*;

/// Hands the records over to a stand-in that reads until the session closes, or until `Commit`, and then stores.
/// Gives all bytes too.
fn taken(accounts: usize, records: Vec<Fake>) -> (HandedOver, Vec<u8>) {
    paused(async {
        let place = Place::new();
        let stand_in = async {
            let mut stream = place.accepted().await;
            let mut seen = Vec::new();
            while !frames_end(&seen) {
                if stream.read_buf(&mut seen).await.unwrap() == 0 {
                    return seen;
                }
            }
            stream.write_all(&STORED).await.unwrap();
            seen
        };
        join!(place.hand_over(accounts, records), stand_in)
    })
}

/// No part here holds the byte of `Commit`.
fn frames_end(seen: &[u8]) -> bool {
    seen.ends_with(&COMMIT)
}

/// A record that announces other lengths than it has.
fn lying(announced: [u32; 4], real: [u32; 4]) -> Fake {
    Fake {
        lens: announced,
        ..record(real)
    }
}

#[test]
fn the_bytes_of_a_small_message() {
    let (result, seen) = taken(1, vec![record([3, 4, 5, 2])]);
    assert_eq!(result, HandedOver::Stored);
    let expected = [
        &[0, 0, 0, 0x33, 0x21][..],
        b"delivery-id-mark",
        b"account-id-marks",
        &[12],
        b"routing-mark",
        &[7],
        &[3, 4, 5, 2],
        &[0, 0, 0, 0x10, 0x22, 14],
        &[1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 3, 4, 4],
        &[0, 0, 0, 0x41, 0x23],
        &[0x55; 64],
        &[0, 0, 0, 1, 0x24],
    ];
    assert_eq!(seen, expected.concat());
}

#[test]
fn each_part_arrives_in_its_place_in_full_pieces() {
    for (lens, pieces) in [
        ([0, 0, 0, 0], "RSC"),
        ([1, 2, 65_530, 3], "RPSC"),
        ([1, 2, 65_530, 4], "RPPSC"),
        ([0, 0, 65_536, 0], "RPSC"),
        ([0, 0, 0, 65_537], "RPPSC"),
        // Every part crosses into the next piece.
        ([70_000, 60_000, 200_000, 1_234], "RPPPPPPSC"),
    ] {
        let (result, seen) = taken(1, vec![record(lens)]);
        assert_eq!(result, HandedOver::Stored);
        let (letters, records) = frames(&seen);
        assert_eq!(letters, pieces, "{lens:?}");
        let mut expected = Vec::new();
        for (byte, len) in (1..).zip(lens) {
            expected.resize(expected.len() + len as usize, byte);
        }
        assert!(records == [expected], "{lens:?}");
    }
}

#[test]
fn a_part_of_another_length_ends_it_at_the_end_of_that_part() {
    // The pieces that are full at the end of each part.
    let small = ([3, 4, 5, 2], [0, 0, 0, 0]);
    let large = ([70_000, 60_000, 200_000, 1_234], [1, 1, 5, 5]);
    for (real, full) in [small, large] {
        for part in 0..4 {
            let mut announced = real;
            announced[part] += 1;
            refuses(announced, real, full[part]);
            announced[part] -= 2;
            refuses(announced, real, full[part]);
            for (other, &pieces) in full.iter().enumerate().take(part) {
                let mut exchanged = real;
                exchanged.swap(part, other);
                refuses(exchanged, real, pieces);
            }
        }
    }
    refuses([0, 0, 0, 0], [0, 0, 0, 1], 0);
    refuses([0, 0, 0, 1], [0, 0, 0, 0], 0);
}

/// Nothing goes out behind the full pieces of the first part that differs, and so no signature.
fn refuses(announced: [u32; 4], real: [u32; 4], pieces: usize) {
    let (result, seen) = taken(1, vec![lying(announced, real)]);
    assert_eq!(result, HandedOver::NotStored, "{announced:?} {real:?}");
    let expected = "R".to_owned() + &"P".repeat(pieces);
    assert_eq!(frames(&seen).0, expected, "{announced:?} {real:?}");
}

#[test]
fn a_part_that_never_ends_is_cut_off_at_the_announced_sum() {
    for (lens, letters) in [([3, 4, 5, 2], "R"), ([0, 0, 200_000, 0], "RPPP")] {
        let mut endless = record(lens);
        endless.parts[2] = Box::new(repeat(3));
        let (result, seen) = taken(1, vec![endless]);
        assert_eq!(
            (result, &*frames(&seen).0),
            (HandedOver::NotStored, letters)
        );
    }
}

#[test]
fn a_part_that_fails_or_a_missing_signature_ends_it() {
    struct Fails;
    impl AsyncRead for Fails {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(ErrorKind::Other.into()))
        }
    }
    // It has given all its bytes, and then fails in the place of its end.
    let mut fails = record([3, 4, 5, 2]);
    fails.parts[3] = Box::new(repeat(4).take(2).chain(Fails));
    let (result, seen) = taken(1, vec![fails]);
    assert_eq!((result, &*frames(&seen).0), (HandedOver::NotStored, "R"));

    let mut unsigned = record([3, 4, 5, 2]);
    unsigned.sig = None;
    let (result, seen) = taken(1, vec![unsigned]);
    assert_eq!((result, &*frames(&seen).0), (HandedOver::NotStored, "RP"));
}

#[test]
fn a_record_above_a_limit_does_not_go_out() {
    let head = u32::try_from(LARGEST_PKESK_AND_ENVELOPE).unwrap();
    let largest = u32::try_from(LARGEST_RECORD).unwrap();
    for lens in [
        [head, 1, 0, 0],
        [1, head, 0, 0],
        [0, head + 1, 0, 0],
        [u32::MAX, u32::MAX, 0, 0],
        [0, 0, largest, 1],
        [1, 1, 1, largest],
    ] {
        let empty = [0; 4];
        let (result, seen) = taken(1, vec![lying(lens, empty)]);
        assert_eq!((result, seen.len()), (HandedOver::NotStored, 0), "{lens:?}");
        let second = vec![record([3, 4, 5, 2]), lying(lens, empty)];
        let (result, seen) = taken(2, second);
        assert_eq!((result, &*frames(&seen).0), (HandedOver::NotStored, "RPS"));
    }
    // Just at the limit it goes out.
    let (_, seen) = taken(1, vec![lying([head - 1, 1, largest - head, 0], [0; 4])]);
    assert_eq!(frames(&seen).0, "R");
}

#[test]
fn a_message_above_the_largest_size_has_no_room() {
    paused(async {
        let (mut ours, _theirs) = UnixStream::pair().unwrap();
        let mut out = Out {
            stream: ours.split().1,
            room: ROOM,
            order: Order::new(),
            frame: Vec::new(),
        };
        let largest = u32::try_from(LARGEST_RECORD).unwrap();
        let bytes = vec![0; LARGEST_PIECE];
        let piece = SessionToSpool::Piece(Piece { bytes: &bytes });
        // Counted and not sent.
        for _ in 0..LARGEST_MESSAGE / LARGEST_RECORD {
            let full = record([0, 0, largest, 0]);
            assert!(out.order.next(&SessionToSpool::Record(full.record())) == Verdict::GoOn);
            for _ in 0..LARGEST_RECORD.div_ceil(LARGEST_PIECE as u64) {
                assert!(out.order.next(&piece) == Verdict::GoOn);
            }
            assert!(out.order.next(&SessionToSpool::EdgeSig(sig())) == Verdict::GoOn);
        }
        let rest = u32::try_from(LARGEST_MESSAGE % LARGEST_RECORD).unwrap();
        let over = record([0, 0, rest + 1, 0]);
        let refused = out.frame(&SessionToSpool::Record(over.record())).await;
        assert!(matches!(refused, Err(Failed::Ours(HandedOver::NoRoom))));
    });
}

#[test]
fn as_many_records_as_accounts() {
    let records = |count| (0..count).map(|_| record([1, 0, 0, 0])).collect();
    // One is missing, or one is too many: no `Commit`, and the one too many does not go out.
    for (accounts, count, letters) in [
        (1, 0, ""),
        (3, 2, "RPSRPS"),
        (2, 3, "RPSRPS"),
        (100, 101, &*"RPS".repeat(100)),
    ] {
        let (result, seen) = taken(accounts, records(count));
        assert_eq!(result, HandedOver::NotStored);
        assert_eq!(frames(&seen).0, letters);
    }
    let (result, seen) = taken(100, records(100));
    assert_eq!(result, HandedOver::Stored);
    assert_eq!(frames(&seen).0, "RPS".repeat(100) + "C");
    // Then the spool is not even asked.
    for accounts in [0, 101] {
        let place = Place::new();
        let result = paused(place.hand_over(accounts, records(accounts)));
        assert_eq!(result, HandedOver::NotStored);
        assert!(place.is_left_alone());
    }
}

#[test]
fn inv_7_nothing_of_a_record_in_a_log_line_or_a_debug() {
    log::install();
    let (stored, _) = taken(1, vec![record([3, 4, 5, 2])]);
    let (refused, _) = taken(1, vec![lying([4, 3, 5, 2], [3, 4, 5, 2])]);
    let place = Place::new();
    let absent = paused(place.hand_over(0, vec![record([3, 4, 5, 2])]));
    assert_eq!(
        format!("{stored:?} {refused:?} {absent:?}"),
        "Stored NotStored NotStored"
    );
    let output = log::output();
    let hex = "726f7574696e672d6d61726b";
    for mark in ["delivery-id", "account-id", "routing-mark", hex, "t12c4a"] {
        assert!(!output.contains(mark), "{mark}");
    }
}
