#![forbid(unsafe_code)]
//! A record on the link and the counter over its frames (card T15d3, SCR-054), through the public interface only.
//! Expected bytes are copied by hand from the request, never made by the crate or by postcard.

use std::fmt::Debug;

use inkfold_evp::{
    AuditHead, Budget, Counted, Deliver, DeliverPiece, EdgeToVault, FrameError, Hello,
    LARGEST_FRAME, Records, Uuid,
};
use proptest::array::{uniform4, uniform16, uniform32};
use proptest::collection::vec;
use proptest::prelude::*;

const D: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const A: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
const ROUTING: [u8; 6] = [5, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5];
const EPOCH: [u8; 4] = [0x84, 0x86, 0x88, 0x08];
const SIG: [u8; 64] = [0x55; 64];
const PING: [u8; 5] = [0, 0, 0, 1, 0x06];
const STOP: [u8; 5] = [0, 0, 0, 1, 0x08];

/// The frames of E1.
fn e1() -> Vec<Vec<u8>> {
    let deliver = [
        &[0, 0, 0, 0x6f, 0x02][..],
        &D,
        &A,
        &ROUTING,
        &EPOCH,
        &[3, 4, 5, 0],
        &SIG,
    ];
    let piece = [
        0, 0, 0, 0x0e, 0x07, 0x0c, 0x11, 0x12, 0x13, 0x31, 0x32, 0x33, 0x34, 0x21, 0x22, 0x23,
        0x24, 0x25,
    ];
    vec![deliver.concat(), piece.to_vec()]
}

fn e2() -> Vec<Vec<u8>> {
    let deliver = [
        &[0, 0, 0, 0x6a, 0x02][..],
        &D,
        &A,
        &[0],
        &EPOCH,
        &[0; 4],
        &SIG,
    ];
    vec![deliver.concat()]
}

fn e2b() -> Vec<Vec<u8>> {
    let deliver = [
        &[0, 0, 0, 0x67, 0x02][..],
        &D,
        &A,
        &[0],
        &[0],
        &[0; 4],
        &SIG,
    ];
    vec![deliver.concat()]
}

fn e3() -> Vec<Vec<u8>> {
    let lens = [3, 4, 0xfe, 0xff, 7, 0];
    let deliver = [
        &[0, 0, 0, 0x6e, 0x02][..],
        &D,
        &A,
        &ROUTING,
        &[1],
        &lens,
        &SIG,
    ];
    let full = [0, 1, 0, 4, 0x07, 0x80, 0x80, 4];
    let first = [
        &full[..],
        &[0x11; 3],
        &[0x31; 4],
        &vec![0x21; 65_529], // 65,536 without the 7 in front
    ];
    let second = [&full[..], &vec![0x21; 65_536]];
    let third = [0, 0, 0, 7, 0x07, 5, 0x21, 0x21, 0x21, 0x21, 0x21];
    vec![
        deliver.concat(),
        first.concat(),
        second.concat(),
        third.to_vec(),
    ]
}

fn e4() -> Vec<Vec<u8>> {
    let mut frames = e3();
    frames.truncate(2);
    frames.push(STOP.to_vec());
    frames
}

fn e5() -> Vec<Vec<u8>> {
    let mut deliver = e1().swap_remove(0);
    // `previews_len`, in front of `edge_sig`.
    let at = deliver.len() - 65;
    deliver[at] = 2;
    let piece = [
        0, 0, 0, 0x10, 0x07, 0x0e, 0x11, 0x12, 0x13, 0x31, 0x32, 0x33, 0x34, 0x21, 0x22, 0x23,
        0x24, 0x25, 0x41, 0x42,
    ];
    vec![deliver, piece.to_vec()]
}

/// The `Deliver` of E1 with other lengths.
fn deliver(lens: [u32; 4]) -> Deliver<'static> {
    Deliver {
        delivery_id: D,
        account: Uuid(A),
        routing: &[0xc1, 0xc2, 0xc3, 0xc4, 0xc5],
        seal_epoch: 16_909_060,
        lens,
        edge_sig: [[0x55; 32]; 2],
    }
}

fn written(frame: EdgeToVault) -> Vec<u8> {
    let mut out = Vec::new();
    assert_eq!(frame.write(&mut out), Ok(()));
    out
}

/// The four bytes of `len` and the type byte.
fn header(len: usize, kind: u8) -> [u8; 5] {
    let [.., a, b, c, d] = len.to_be_bytes();
    [a, b, c, d, kind]
}

/// Every frame of a stream that is in order, in the end at a frame's end.
fn read_all<'a>(records: &mut Records, mut stream: &'a [u8]) -> Vec<Counted<'a>> {
    let mut all = Vec::new();
    while !stream.is_empty() {
        let mut budget = Budget::new(LARGEST_FRAME);
        let answer = records.read(stream, &mut budget);
        assert!(matches!(answer, Ok(Some(_))), "{} left", stream.len());
        let Ok(Some(counted)) = answer else { break };
        assert_eq!(budget.remaining(), LARGEST_FRAME - counted.taken);
        stream = &stream[counted.taken..];
        all.push(counted);
    }
    all
}

/// A counter that has read these frames.
fn after(frames: &[Vec<u8>]) -> Records {
    let mut records = Records::new();
    read_all(&mut records, &frames.concat());
    records
}

/// The answer to `input`, which is a header alone in most tests: whether a frame came, or the error, and the cost.
fn ask(records: &mut Records, input: &[u8], budget: usize) -> (Result<bool, FrameError>, usize) {
    let mut left = Budget::new(budget);
    let answer = records.read(input, &mut left).map(|frame| frame.is_some());
    (answer, budget - left.remaining())
}

fn refused(before: &[Vec<u8>], input: &[u8]) -> Option<FrameError> {
    ask(&mut after(before), input, LARGEST_FRAME).0.err()
}

#[test]
fn a_record_is_its_deliver_and_its_pieces() {
    let plain = deliver([3, 4, 5, 0]);
    let empty = Deliver {
        routing: &[],
        ..deliver([0; 4])
    };
    let smallest = Deliver {
        seal_epoch: 0,
        ..empty
    };
    let long = Deliver {
        seal_epoch: 1,
        ..deliver([3, 4, 131_070, 0])
    };
    let long_parts = [&[0x11; 3][..], &[0x31; 4], &vec![0x21; 131_070]].concat();
    let parts: &[u8] = b"\x11\x12\x13\x31\x32\x33\x34\x21\x22\x23\x24\x25\x41\x42";
    let examples = [
        (e1(), plain, &parts[..12], vec![115, 18]),
        (e2(), empty, &[], vec![110]),
        (e2b(), smallest, &[], vec![107]),
        (e3(), long, &long_parts, vec![114, 65_544, 65_544, 11]),
        (e5(), deliver([3, 4, 5, 2]), parts, vec![115, 20]),
    ];
    for (bytes, deliver, parts, sizes) in examples {
        let mut frames = vec![EdgeToVault::Deliver(deliver)];
        let pieces = parts.chunks(65_536);
        frames.extend(pieces.map(|bytes| EdgeToVault::DeliverPiece(DeliverPiece { bytes })));
        assert_eq!(bytes.iter().map(Vec::len).collect::<Vec<_>>(), sizes);
        assert_eq!(frames.len(), bytes.len());
        for (frame, bytes) in frames.iter().zip(&bytes) {
            assert!(written(*frame) == *bytes);
        }
        let stream = bytes.concat();
        let read = read_all(&mut Records::new(), &stream);
        assert_eq!(read.len(), frames.len());
        for (place, counted) in read.iter().enumerate() {
            let expected = Counted {
                frame: frames[place],
                taken: sizes[place],
                over_limits: false,
                whole: place == frames.len() - 1,
            };
            assert!(*counted == expected, "{place}");
        }
    }
}

#[test]
fn a_stopped_record_makes_room_for_the_next() {
    let stream = [e4(), e1()].concat().concat();
    let read = read_all(&mut Records::new(), &stream);
    let whole: Vec<_> = read.iter().map(|counted| counted.whole).collect();
    assert_eq!(whole, [false, false, false, false, true]);
    assert!(read[2].frame == EdgeToVault::DeliverStop);
}

#[test]
fn another_frame_may_stand_between_two_pieces() {
    let hello = [0, 0, 0, 2, 0x01, 1];
    // To close on a second `Hello` is for the vault's loop.
    for (other, frame) in [
        (&PING[..], EdgeToVault::Ping),
        (&hello, EdgeToVault::Hello(Hello { proto: 1 })),
    ] {
        let stream = [other, &e3().join(other), other].concat();
        let read = read_all(&mut Records::new(), &stream);
        assert_eq!(read.len(), 9);
        for (place, counted) in read.iter().enumerate() {
            assert_eq!(counted.frame == frame, place % 2 == 0, "{place}");
            assert_eq!(counted.whole, place == 7, "{place}");
        }
    }
}

#[test]
fn inv_5_the_largest_frames_pass_and_one_byte_more_does_not() {
    let routing = vec![7; 65_419];
    let largest = Deliver {
        routing: &routing[1..],
        seal_epoch: u32::MAX,
        ..deliver([u32::MAX; 4])
    };
    let bytes = written(EdgeToVault::Deliver(largest));
    assert_eq!(bytes[..5], [0, 1, 0, 7, 0x02]);
    assert_eq!(bytes.len(), 65_547);
    let mut records = Records::new();
    let read = read_all(&mut records, &bytes);
    assert!(read[0].frame == EdgeToVault::Deliver(largest));
    assert!(read[0].over_limits);
    let piece = EdgeToVault::DeliverPiece(DeliverPiece {
        bytes: &vec![7; 65_536],
    });
    let bytes = written(piece);
    assert_eq!(bytes[..8], [0, 1, 0, 4, 0x07, 0x80, 0x80, 4]);
    assert!(read_all(&mut records, &bytes)[0].frame == piece);

    let small = Deliver {
        seal_epoch: 0,
        lens: [0; 4],
        ..largest
    };
    let bytes = written(EdgeToVault::Deliver(small));
    assert!(read_all(&mut Records::new(), &bytes)[0].frame == EdgeToVault::Deliver(small));
    // 65,419 is `8b ff 03`. `len`, 65,524, is within the limits of the type.
    let body = [&D[..], &A, &[0x8b, 0xff, 3], &routing, &[0; 5], &SIG].concat();
    let bytes = [&header(65_524, 0x02)[..], &body].concat();
    assert_eq!(bytes.len(), 65_528);
    assert_eq!(refused(&[], &bytes), Some(FrameError::Body));
    let read = EdgeToVault::read(&bytes, &mut Budget::new(LARGEST_FRAME));
    assert!(read == Err(FrameError::Body));

    let too_long = Deliver {
        routing: &routing,
        ..small
    };
    let piece = |bytes| EdgeToVault::DeliverPiece(DeliverPiece { bytes });
    for frame in [
        EdgeToVault::Deliver(too_long),
        piece(&[]),
        piece(&vec![7; 65_537]),
    ] {
        let mut out = vec![1, 2, 3];
        assert_eq!(frame.write(&mut out), Err(FrameError::Length));
        assert_eq!(out, [1, 2, 3]);
    }
}

/// The spool's reader accepts up to 65,482 bytes, so the writer can meet them. The caller gets an error and keeps
/// the file.
#[test]
fn inv_5_a_routing_that_no_frame_can_hold_is_refused_whole_by_the_writer() {
    let routing = vec![7; 65_482];
    let write = |bytes: usize| {
        let mut out = vec![1, 2, 3];
        let record = Deliver {
            routing: &routing[..bytes],
            ..deliver([3, 4, 5, 0])
        };
        let answer = EdgeToVault::Deliver(record).write(&mut out);
        (answer, out.len())
    };
    // 65,530 is the frame: 4 + 1 + 32 + 3 + 65,418 + 4 + 4 + 64.
    assert_eq!(write(65_418), (Ok(()), 3 + 65_530));
    assert_eq!(write(65_419), (Err(FrameError::Length), 3));
    assert_eq!(write(65_482), (Err(FrameError::Length), 3));
}

/// Only the five bytes of the header are given: a refusal cannot have waited for the body.
#[test]
fn inv_5_an_order_that_is_wrong_is_refused_at_five_bytes() {
    let piece = [0, 0, 0, 0x0e, 0x07];
    let deliver = [0, 0, 0, 0x6f, 0x02];
    let mut cases = Vec::new();
    for closed in [vec![], e1(), e2(), e4()] {
        cases.extend([(closed.clone(), piece), (closed, STOP)]);
    }
    cases.push((e1()[..1].to_vec(), deliver));
    cases.push((e3()[..2].to_vec(), deliver));
    for (before, header) in cases {
        let answer = refused(&before, &header);
        assert_eq!(
            answer,
            Some(FrameError::Order),
            "{} {header:?}",
            before.len()
        );
        assert_eq!(refused(&before, &header[..4]), None);
    }
}

#[test]
fn inv_5_a_piece_of_another_length_is_refused_at_five_bytes() {
    let check = |before: &[Vec<u8>], right: usize| {
        for len in [right - 1, right + 1] {
            let answer = refused(before, &header(len, 0x07));
            assert_eq!(answer, Some(FrameError::Length), "{len}");
        }
        let answer = ask(&mut after(before), &header(right, 0x07), LARGEST_FRAME);
        assert_eq!(answer, (Ok(false), 0), "{right}");
    };
    check(&e1()[..1], 14);
    check(&e3()[..1], 65_540);
    check(&e3()[..2], 65_540);
    check(&e3()[..3], 7);
    // The steps of the number in front of the bytes.
    for (bytes, len) in [
        (127, 129),
        (128, 131),
        (16_383, 16_386),
        (16_384, 16_388),
        (65_535, 65_539),
        (65_536, 65_540),
        (65_537, 65_540),
    ] {
        let before = written(EdgeToVault::Deliver(deliver([0, 0, bytes, 0])));
        check(&[before], len);
    }
}

#[test]
fn the_checks_of_a_record_come_in_their_order() {
    let open = &e1()[..1];
    for (before, input, budget, error) in [
        // The limits of the type, and then the order.
        (&[][..], header(2, 0x07), LARGEST_FRAME, FrameError::Length),
        (&[], header(13, 0x07), LARGEST_FRAME, FrameError::Order),
        (open, header(102, 0x02), LARGEST_FRAME, FrameError::Length),
        // The order and the length of a piece, and then the budget.
        (&[], header(14, 0x07), 5, FrameError::Order),
        (open, header(15, 0x07), 5, FrameError::Length),
        (open, header(14, 0x07), 5, FrameError::OverBudget),
    ] {
        let (answer, cost) = ask(&mut after(before), &input, budget);
        assert_eq!(answer, Err(error), "{input:?} {budget}");
        assert_eq!(cost, 5, "{input:?} {budget}");
    }
}

#[test]
fn a_body_with_another_form_is_refused() {
    let open = &e1()[..1];
    let body = |lens: &[u8], sig: &[u8]| {
        let body = [&D[..], &A, &ROUTING, &EPOCH, lens, sig].concat();
        [&header(body.len() + 1, 0x02)[..], &body].concat()
    };
    assert!(body(&[3, 4, 5, 0], &SIG) == e1()[0]);
    for (bytes, len) in [
        (body(&[0x83, 0, 4, 5, 0], &SIG), 112),
        (body(&[3, 4, 5, 0], &[0x55; 65]), 112),
        (body(&[3, 4, 5, 0], &[0x55; 63]), 110),
    ] {
        assert_eq!(bytes[..5], header(len, 0x02));
        assert_eq!(refused(&[], &bytes), Some(FrameError::Body), "{len}");
    }
    let piece = [&[0, 0, 0, 0x0e, 0x07, 0x8c, 0][..], &[0x11; 11]].concat();
    assert_eq!(refused(open, &piece), Some(FrameError::Body));
    // An empty piece, and a stop with a body.
    let length = Some(FrameError::Length);
    assert_eq!(refused(open, &[0, 0, 0, 2, 0x07, 0]), length);
    assert_eq!(refused(open, &[0, 0, 0, 2, 0x08, 0]), length);
}

#[test]
fn inv_5_a_record_over_the_limits_is_marked_and_counted() {
    for (lens, over) in [
        ([1_048_576, 0, 0, 0], false),
        ([1_048_575, 1, 0, 0], false),
        ([0, 0, 75_497_472, 0], false),
        ([1, 1, 75_497_469, 1], false),
        ([1_048_576, 1, 0, 0], true),
        ([0, 1_048_577, 0, 0], true),
        ([0, 0, 75_497_472, 1], true),
        // 0 in 32 bits.
        ([u32::MAX, 1, 0, 0], true),
        ([0, 0, u32::MAX, 1], true),
        ([u32::MAX; 4], true),
    ] {
        let sent = EdgeToVault::Deliver(deliver(lens));
        let bytes = written(sent);
        let read = read_all(&mut Records::new(), &bytes);
        assert!(read[0].frame == sent);
        assert_eq!((read[0].over_limits, read[0].whole), (over, false));
    }

    let full = [&[0, 1, 0, 4, 0x07, 0x80, 0x80, 4][..], &vec![7; 65_536]].concat();
    let mut stream = written(EdgeToVault::Deliver(deliver([1_048_576, 1, 0, 0])));
    stream.extend(full.repeat(16));
    stream.extend([0, 0, 0, 3, 0x07, 1, 7]);
    let read = read_all(&mut Records::new(), &stream);
    assert_eq!(read.len(), 18);
    for (place, counted) in read.iter().enumerate() {
        assert_eq!(counted.whole, place == 17, "{place}");
        assert_eq!(counted.over_limits, place == 0, "{place}");
    }

    let endless = written(EdgeToVault::Deliver(deliver([u32::MAX; 4])));
    let mut records = after(&[endless, full, STOP.to_vec()]);
    let e1 = e1().concat();
    let read = read_all(&mut records, &e1);
    assert!(read[1].whole);
}

/// Compiles only for a type without a `Debug`: with one, both implementations fit and `_` has no one answer.
trait NoDebug<Marker> {
    fn has_none() {}
}
struct WithDebug;
impl<T> NoDebug<()> for T {}
impl<T: Debug> NoDebug<WithDebug> for T {}

/// INV-7: an error can end up in a log, and a frame cannot.
#[test]
fn inv_7_a_wrong_order_shows_nothing_of_the_frame() {
    <Deliver as NoDebug<_>>::has_none();
    <DeliverPiece as NoDebug<_>>::has_none();
    <EdgeToVault as NoDebug<_>>::has_none();
    <Counted as NoDebug<_>>::has_none();

    let error = refused(&e1(), &e1()[1]).unwrap();
    assert_eq!(format!("{error:?}"), "Order");
}

/// The ends of the reads of a stream: anywhere, and at its end.
fn ends(cuts: &[usize], stream: &[u8]) -> Vec<usize> {
    let mut ends: Vec<_> = cuts.iter().map(|cut| cut % (stream.len() + 1)).collect();
    ends.push(stream.len());
    ends.sort_unstable();
    ends
}

/// The frames of a stream that arrives in reads with these ends, and the error, if one came.
fn in_reads<'a>(stream: &'a [u8], ends: &[usize]) -> (Vec<Counted<'a>>, Option<FrameError>) {
    let (mut records, mut all, mut start) = (Records::new(), Vec::new(), 0);
    for end in ends {
        loop {
            let mut budget = Budget::new(LARGEST_FRAME);
            match records.read(&stream[start..*end], &mut budget) {
                Ok(Some(counted)) => {
                    start += counted.taken;
                    all.push(counted);
                }
                Ok(None) => {
                    assert_eq!(budget.remaining(), LARGEST_FRAME);
                    break;
                }
                Err(error) => return (all, Some(error)),
            }
        }
    }
    (all, None)
}

/// A record to send: its ids, `routing`, epoch, lengths, signature, the byte that its parts are made of, and the
/// piece in whose place a stop comes, if there is one.
#[derive(Clone, Debug)]
struct Sent {
    ids: [[u8; 16]; 2],
    routing: Vec<u8>,
    epoch: u32,
    lens: [u32; 4],
    edge_sig: [[u8; 32]; 2],
    parts: Vec<u8>,
    stop: usize,
    /// What stands in front of each frame: nothing, a `Ping` or an `AuditHead`.
    between: Vec<u8>,
}

fn sent() -> impl Strategy<Value = Sent> {
    let len = prop_oneof![Just(0), 0..300_u32, 65_530..65_545_u32, 0..140_000_u32];
    let ids = (uniform16(any::<u8>()), uniform16(any::<u8>()));
    let halves = (uniform32(any::<u8>()), uniform32(any::<u8>()));
    (
        (ids, halves),
        (vec(any::<u8>(), 0..200), any::<u32>()),
        (uniform4(len), any::<u8>()),
        (0..12_usize, vec(0..3_u8, 12)),
    )
        .prop_map(
            |((ids, halves), (routing, epoch), (lens, first), (stop, between))| {
                let size: u32 = lens.iter().sum();
                let step = |at: u32| first.wrapping_add(at.to_le_bytes()[0]);
                Sent {
                    ids: [ids.0, ids.1],
                    routing,
                    epoch,
                    lens,
                    edge_sig: [halves.0, halves.1],
                    parts: (0..size).map(step).collect(),
                    stop,
                    between,
                }
            },
        )
}

impl Sent {
    /// Each frame, and whether it brings the last byte.
    fn frames(&self) -> Vec<(EdgeToVault<'_>, bool)> {
        let [delivery_id, account] = self.ids;
        let mut frames = vec![EdgeToVault::Deliver(Deliver {
            delivery_id,
            account: Uuid(account),
            routing: &self.routing,
            seal_epoch: self.epoch,
            lens: self.lens,
            edge_sig: self.edge_sig,
        })];
        let pieces = self.parts.chunks(65_536);
        let stopped = self.stop < pieces.len();
        let pieces = pieces.take(self.stop);
        frames.extend(pieces.map(|bytes| EdgeToVault::DeliverPiece(DeliverPiece { bytes })));
        if stopped {
            frames.push(EdgeToVault::DeliverStop);
        }
        let last = frames.len() - 1;
        let mut all = Vec::new();
        for (place, frame) in frames.into_iter().enumerate() {
            match self.between[place] {
                0 => {}
                1 => all.push((EdgeToVault::Ping, false)),
                _ => {
                    let head = AuditHead {
                        seq: u64::from(self.epoch),
                        hash: self.edge_sig[0],
                    };
                    all.push((EdgeToVault::AuditHead(head), false));
                }
            }
            all.push((frame, place == last && !stopped));
        }
        all
    }
}

/// Frames that often follow each other, and bytes that are none.
fn chunk() -> impl Strategy<Value = Vec<u8>> {
    let piece = |size: usize| {
        let bytes = &vec![7; size];
        written(EdgeToVault::DeliverPiece(DeliverPiece { bytes }))
    };
    prop_oneof![
        4 => uniform4(0..3_u32).prop_map(|lens| written(EdgeToVault::Deliver(deliver(lens)))),
        6 => (1..8_usize).prop_map(piece),
        1 => Just(STOP.to_vec()),
        1 => Just(PING.to_vec()),
        1 => (0..120_usize, 0..10_u8).prop_map(|(len, kind)| header(len, kind).to_vec()),
        1 => vec(any::<u8>(), 0..20),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn records_that_are_cut_anywhere_are_the_same_records(
        records in vec(sent(), 0..4),
        cuts in vec(any::<usize>(), 0..12),
    ) {
        let expected: Vec<_> = records.iter().flat_map(Sent::frames).collect();
        let stream: Vec<_> = expected.iter().flat_map(|(frame, _)| written(*frame)).collect();
        let (read, error) = in_reads(&stream, &ends(&cuts, &stream));
        prop_assert_eq!(error, None);
        let taken: usize = read.iter().map(|counted| counted.taken).sum();
        prop_assert_eq!(taken, stream.len());
        prop_assert!(read.iter().all(|counted| !counted.over_limits));
        let read: Vec<_> = read.iter().map(|counted| (counted.frame, counted.whole)).collect();
        prop_assert!(read == expected);
    }
}

proptest! {
    #[test]
    fn inv_5_any_bytes_give_one_answer_from_the_counter_however_they_are_cut(
        chunks in vec(chunk(), 0..8),
        cuts in vec(any::<usize>(), 0..8),
    ) {
        let stream = chunks.concat();
        let (read, error) = in_reads(&stream, &[stream.len()]);
        prop_assert!(in_reads(&stream, &ends(&cuts, &stream)) == (read.clone(), error));
        let mut rest = &stream[..];
        for counted in read {
            let alone = EdgeToVault::read(rest, &mut Budget::new(LARGEST_FRAME));
            prop_assert!(alone == Ok(Some((counted.frame, counted.taken))));
            let (taken, behind) = rest.split_at(counted.taken);
            prop_assert_eq!(written(counted.frame), taken);
            rest = behind;
        }
    }
}
