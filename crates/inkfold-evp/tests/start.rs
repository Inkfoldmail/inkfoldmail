#![forbid(unsafe_code)]
//! The first frame of each direction, the version and the times (card T15d4, SCR-055), through the public
//! interface only. Expected bytes are copied by hand from the request, never made by the crate or by postcard.

use std::time::Duration;

use inkfold_evp::{
    Budget, EdgeToVault, FRAME, First, FrameError, HANDSHAKE, Hello, PING_EVERY, PROTO, SILENT,
    VaultToEdge, Welcome, welcome_for,
};
use proptest::collection::vec;
use proptest::prelude::*;

const MIB: usize = 1 << 20;

/// The table of SCR-055, decision 2: `proto`, `Hello`, `Welcome`.
const ROWS: [(u16, &[u8], &[u8]); 8] = [
    (0, &[0, 0, 0, 2, 0x01, 0], &[0, 0, 0, 2, 0x81, 0]),
    (1, &[0, 0, 0, 2, 0x01, 1], &[0, 0, 0, 2, 0x81, 1]),
    (2, &[0, 0, 0, 2, 0x01, 2], &[0, 0, 0, 2, 0x81, 2]),
    (127, &[0, 0, 0, 2, 0x01, 0x7f], &[0, 0, 0, 2, 0x81, 0x7f]),
    (
        128,
        &[0, 0, 0, 3, 0x01, 0x80, 1],
        &[0, 0, 0, 3, 0x81, 0x80, 1],
    ),
    (
        16_383,
        &[0, 0, 0, 3, 0x01, 0xff, 0x7f],
        &[0, 0, 0, 3, 0x81, 0xff, 0x7f],
    ),
    (
        16_384,
        &[0, 0, 0, 4, 0x01, 0x80, 0x80, 1],
        &[0, 0, 0, 4, 0x81, 0x80, 0x80, 1],
    ),
    (
        65_535,
        &[0, 0, 0, 4, 0x01, 0xff, 0xff, 3],
        &[0, 0, 0, 4, 0x81, 0xff, 0xff, 3],
    ),
];

/// Bodies that are not the one form of a `u16`.
const BAD_BODIES: [&[u8]; 7] = [
    // Longer than needed.
    &[0x80, 0],
    &[0x81, 0],
    &[0x81, 0x80, 0],
    // 65,536.
    &[0x80, 0x80, 4],
    // A byte left over.
    &[1, 0],
    // Cut.
    &[0x80],
    &[0xff, 0xff, 0xff],
];

/// What one side answers: the `proto`, or how many bytes more it wants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    More(usize),
    Proto(u16),
}

type Read = fn(&[u8], &mut Budget) -> Result<Answer, FrameError>;

fn at_vault(input: &[u8], budget: &mut Budget) -> Result<Answer, FrameError> {
    Hello::read_first(input, budget).map(|first| match first {
        First::More(bytes) => Answer::More(bytes),
        First::Frame(hello) => Answer::Proto(hello.proto),
    })
}

fn at_edge(input: &[u8], budget: &mut Budget) -> Result<Answer, FrameError> {
    Welcome::read_first(input, budget).map(|first| match first {
        First::More(bytes) => Answer::More(bytes),
        First::Frame(welcome) => Answer::Proto(welcome.proto),
    })
}

/// Reads as `More` says. Gives the answer and how many bytes were taken from `stream`. If the stream is too
/// short, the answer is what is still missing behind its end.
fn as_asked(stream: &[u8], budget: &mut Budget, read: Read) -> (Result<Answer, FrameError>, usize) {
    let mut taken = 0;
    loop {
        match read(&stream[..taken], budget) {
            Ok(Answer::More(more)) => {
                assert!((1..=4).contains(&more), "{more}");
                if taken + more > stream.len() {
                    let missing = taken + more - stream.len();
                    return (Ok(Answer::More(missing)), stream.len());
                }
                taken += more;
            }
            answer => return (answer, taken),
        }
    }
}

#[test]
fn a_hello_and_a_welcome_are_a_version() {
    for (proto, hello, welcome) in ROWS {
        let mut written = Vec::new();
        let frame = EdgeToVault::Hello(Hello { proto });
        assert_eq!(frame.write(&mut written), Ok(()));
        assert_eq!(written, hello);
        let read = EdgeToVault::read(hello, &mut Budget::new(8));
        assert!(read == Ok(Some((frame, hello.len()))), "{proto}");
        let first = at_vault(hello, &mut Budget::new(8));
        assert_eq!(first, Ok(Answer::Proto(proto)));

        let mut written = Vec::new();
        let frame = VaultToEdge::Welcome(Welcome { proto });
        assert_eq!(frame.write(&mut written), Ok(()));
        assert_eq!(written, welcome);
        let read = VaultToEdge::read(welcome, &mut Budget::new(8));
        assert!(read == Ok(Some((frame, welcome.len()))), "{proto}");
        let first = at_edge(welcome, &mut Budget::new(8));
        assert_eq!(first, Ok(Answer::Proto(proto)));
    }
}

#[test]
fn every_shorter_beginning_of_a_first_frame_asks_for_the_rest() {
    for (_, hello, welcome) in ROWS {
        for (frame, read) in [(hello, at_vault as Read), (welcome, at_edge)] {
            for end in 0..frame.len() {
                let more = match end {
                    0..4 => 4 - end,
                    4 => 1,
                    _ => frame.len() - end,
                };
                let mut budget = Budget::new(8);
                let answer = read(&frame[..end], &mut budget);
                assert_eq!(answer, Ok(Answer::More(more)), "{frame:02x?} {end}");
                assert_eq!(budget.remaining(), 8);
            }
        }
    }
}

#[test]
fn inv_5_a_first_frame_is_refused_in_order() {
    use FrameError::{Body, Length, UnknownType, WrongDirection, WrongFirst};
    let check = |read: Read, input: &[u8], error| {
        let answer = read(input, &mut Budget::new(8));
        assert_eq!(answer, Err(error), "{input:02x?}");
    };
    let vault: [(&[u8], FrameError); 9] = [
        (&[0, 0, 0, 0], Length),
        // Little-endian, refused at four bytes already.
        (&[2, 0, 0, 0, 1], Length),
        (&[2, 0, 0, 0], Length),
        (&[0, 0, 0, 1, 0x01], Length),
        (&[0, 0, 0, 5, 0x01], Length),
        (&[0, 0, 0, 2, 0x0a], UnknownType),
        (&[0, 0, 0, 2, 0x00], UnknownType),
        (&[0, 0, 0, 2, 0x81, 1], WrongDirection),
        (&[0, 0, 0, 1, 0x06], WrongFirst),
    ];
    for (input, error) in vault {
        check(at_vault, input, error);
    }
    let edge: [(&[u8], FrameError); 2] = [
        (&[0, 0, 0, 1, 0x88], WrongFirst),
        (&[0, 0, 0, 2, 0x01, 1], WrongDirection),
    ];
    for (input, error) in edge {
        check(at_edge, input, error);
    }
    // 1 MiB claimed, and then a `len` that is also wrong for the type.
    check(at_vault, &[0, 0x10, 0, 0, 0x04], WrongFirst);
    check(at_edge, &[0, 0x10, 0, 0, 0x85], WrongFirst);
    check(at_vault, &[0, 0, 0, 1, 0x04], WrongFirst);
    check(at_edge, &[0, 0, 0, 0x21, 0x83], WrongFirst);
    for body in BAD_BODIES {
        let len = u8::try_from(body.len() + 1).unwrap();
        check(at_vault, &[&[0, 0, 0, len, 0x01], body].concat(), Body);
        check(at_edge, &[&[0, 0, 0, len, 0x81], body].concat(), Body);
    }
}

#[test]
fn inv_5_a_first_frame_that_claims_1_mib_is_refused_at_five_bytes() {
    for (kind, read) in [(0x04, at_vault as Read), (0x85, at_edge)] {
        let stream = [&[0, 0x10, 0, 0, kind][..], &vec![0; MIB]].concat();
        for bytes in [8, 2 * MIB] {
            let mut budget = Budget::new(bytes);
            let answer = as_asked(&stream, &mut budget, read);
            assert_eq!(answer, (Err(FrameError::WrongFirst), 5));
            assert_eq!(budget.remaining(), bytes - 5);
        }
    }
}

#[test]
fn inv_5_a_first_frame_costs_its_bytes() {
    let frame = [0, 0, 0, 4, 0x01, 0xff, 0xff, 3];
    let read = |bytes| {
        let mut budget = Budget::new(bytes);
        let (answer, taken) = as_asked(&frame, &mut budget, at_vault);
        (answer, taken, budget.remaining())
    };
    assert_eq!(read(8), (Ok(Answer::Proto(65_535)), 8, 0));
    let (answer, taken, _) = read(7);
    assert_eq!((answer, taken), (Err(FrameError::OverBudget), 5));
    let (answer, taken, _) = read(4);
    assert_eq!((answer, taken), (Err(FrameError::OverBudget), 4));
    let first_byte = at_vault(&frame[..1], &mut Budget::new(3));
    assert_eq!(first_byte, Err(FrameError::OverBudget));
}

#[test]
fn the_vault_speaks_its_version_and_the_one_before() {
    for (newest, offered, answer) in [
        (1, 1, 1),
        (1, 0, 1),
        (1, 2, 1),
        (1, 65_535, 1),
        (2, 1, 1),
        (2, 2, 2),
        (2, 0, 2),
        (2, 3, 2),
        (2, 65_535, 2),
        (65_535, 65_534, 65_534),
        (65_535, 65_535, 65_535),
        (65_535, 0, 65_535),
        (65_535, 1, 65_535),
        (65_535, 65_533, 65_535),
        // No caller has this one.
        (0, 0, 0),
        (0, 1, 0),
        (0, 65_535, 0),
    ] {
        let welcome = welcome_for(newest, offered);
        assert_eq!(welcome.proto, answer, "{newest} {offered}");
    }
}

#[test]
fn the_first_version_is_1_and_the_times_are_those_of_the_request() {
    assert_eq!(PROTO, 1);
    assert_eq!(HANDSHAKE, Duration::from_secs(30));
    assert_eq!(PING_EVERY, Duration::from_secs(30));
    assert_eq!(SILENT, Duration::from_secs(120));
    assert_eq!(FRAME, Duration::from_secs(60));
    // The rule of B7 (SCR-055, Change 4).
    assert!(SILENT >= PING_EVERY * 2);
}

/// INV-7: an error can end up in a log.
#[test]
fn inv_7_a_wrong_first_frame_shows_nothing_of_itself() {
    let error = at_vault(&[0, 0, 0, 1, 0x06], &mut Budget::new(8)).unwrap_err();
    assert_eq!(format!("{error:?}"), "WrongFirst");
}

/// Any bytes, and headers that are often right or nearly so.
fn input() -> impl Strategy<Value = Vec<u8>> {
    let kinds = prop_oneof![
        prop::sample::select(vec![0x01, 0x81]),
        prop::sample::select(vec![0x04, 0x06, 0x82, 0x85, 0x88]),
        any::<u8>(),
    ];
    let body = vec(prop_oneof![0..4_u8, 0x7e..0x82_u8, any::<u8>()], 0..6);
    let with_header = (0..7_u8, kinds, body)
        .prop_map(|(len, kind, body)| [&[0, 0, 0, len, kind][..], &body].concat());
    prop_oneof![1 => vec(any::<u8>(), 0..12), 4 => with_header]
}

proptest! {
    /// Asked as `More` says or with all at once, and against the reader of any frame.
    #[test]
    fn any_bytes_give_one_first_frame_and_only_one_that_read_gives(
        input in input(),
        bytes in prop_oneof![Just(8_usize), 4..12_usize],
    ) {
        let hello = match EdgeToVault::read(&input, &mut Budget::new(bytes)) {
            Ok(Some((EdgeToVault::Hello(hello), taken))) => Some((hello.proto, taken)),
            _ => None,
        };
        let welcome = match VaultToEdge::read(&input, &mut Budget::new(bytes)) {
            Ok(Some((VaultToEdge::Welcome(welcome), taken))) => Some((welcome.proto, taken)),
            _ => None,
        };
        for (read, by_read, kind) in [(at_vault as Read, hello, 0x01), (at_edge, welcome, 0x81)] {
            let mut budget = Budget::new(bytes);
            let at_once = read(&input, &mut budget);
            let mut budget_asked = Budget::new(bytes);
            let (asked, taken) = as_asked(&input, &mut budget_asked, read);
            prop_assert_eq!(asked, at_once);
            prop_assert_eq!(budget_asked.remaining(), budget.remaining());
            let passed = match at_once {
                Ok(Answer::Proto(proto)) => Some((proto, taken)),
                _ => None,
            };
            prop_assert_eq!(passed, by_read);
            if let Some((proto, taken)) = passed {
                prop_assert_eq!(bytes - budget.remaining(), taken);
                let mut again = Vec::new();
                let written = if kind == 0x01 {
                    EdgeToVault::Hello(Hello { proto }).write(&mut again)
                } else {
                    VaultToEdge::Welcome(Welcome { proto }).write(&mut again)
                };
                prop_assert_eq!(written, Ok(()));
                prop_assert_eq!(&again, &input[..taken]);
            }
        }
    }
}
