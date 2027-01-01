//! What a reader refuses, and how early: the lists of SCR-036, "Test vectors the text needs".

use inkfold_evp::{Budget, EdgeToVault, FrameError, Hello, Nack, Uuid, VaultToEdge, Welcome};

use crate::{
    A, ACK, AUDIT_HEAD, D, DELIVER, DELIVER_PIECE, DELIVER_STOP, DEVICE_LIST, DIRECTORY, H, HELLO,
    KEY_BUNDLE, NACK, OUT_DONE, OUT_STATUS, OUT_STORE, PING, PONG, SUBMISSION_KEY, SUBMIT,
    SUBMIT_PIECE, SUBMIT_STOP, WELCOME, framed, from_edge, from_vault, header, plenty,
};

/// Each type with the smallest and the largest `len` of SCR-036, decision 8, of SCR-054, decision 2, of SCR-055,
/// decision 2, of SCR-005, section 3, and of SCR-088, decision 6.
const EDGE: [(u8, usize, usize); 9] = [
    (HELLO, 2, 4),
    (DELIVER, 103, 65_543),
    (OUT_STATUS, 35, 44),
    (SUBMISSION_KEY, 2, 1_048_576),
    (AUDIT_HEAD, 34, 43),
    (PING, 1, 1),
    (DELIVER_PIECE, 3, 65_540),
    (DELIVER_STOP, 1, 1),
    (OUT_STORE, 18, 27),
];
const VAULT: [(u8, usize, usize); 11] = [
    (WELCOME, 2, 4),
    (ACK, 33, 33),
    (NACK, 35, 41),
    (DIRECTORY, 2, 398_644),
    (KEY_BUNDLE, 2, 1_048_576),
    (SUBMIT, 67, 79),
    (PONG, 1, 1),
    (SUBMIT_PIECE, 3, 65_540),
    (SUBMIT_STOP, 1, 1),
    (OUT_DONE, 33, 33),
    (DEVICE_LIST, 250, 7_849),
];

fn edge_error(input: &[u8]) -> Option<FrameError> {
    from_edge(input).err()
}

fn vault_error(input: &[u8]) -> Option<FrameError> {
    from_vault(input).err()
}

#[test]
fn inv_5_a_length_that_no_type_has_is_refused_at_four_bytes() {
    // The last one is the 33 of an `Ack`, written little-endian.
    for len in [[0, 0, 0, 0], [0, 0x10, 0, 1], [0xff; 4], [0x21, 0, 0, 0]] {
        assert_eq!(edge_error(&len), Some(FrameError::Length), "{len:?}");
        assert_eq!(vault_error(&len), Some(FrameError::Length), "{len:?}");
        assert_eq!(edge_error(&len[..3]), None);
        assert_eq!(vault_error(&len[..3]), None);
    }
}

/// Only the five bytes of the header are given: a refusal cannot have waited for the body.
#[test]
fn inv_5_a_length_outside_the_limits_of_its_type_is_refused_at_five_bytes() {
    let check = |error: fn(&[u8]) -> Option<FrameError>, kind, smallest, largest| {
        for len in [0, smallest - 1, largest + 1, 0xffff_ffff] {
            let refused = error(&header(len, kind));
            assert_eq!(refused, Some(FrameError::Length), "{kind:#x} {len}");
        }
        for len in [smallest, largest] {
            assert_eq!(error(&header(len, kind)), None, "{kind:#x} {len}");
        }
    };
    for (kind, smallest, largest) in EDGE {
        check(edge_error, kind, smallest, largest);
    }
    for (kind, smallest, largest) in VAULT {
        check(vault_error, kind, smallest, largest);
    }
}

/// Reserved numbers, `0x00` and `0x80` are among the unknown ones.
#[test]
fn each_of_the_256_types_is_known_in_one_direction_at_most() {
    for kind in 0..=u8::MAX {
        let own = |(known, _, _): &(u8, usize, usize)| *known == kind;
        let (edge, vault) = (EDGE.iter().find(|t| own(t)), VAULT.iter().find(|t| own(t)));
        let len = edge.or(vault).map_or(1, |(_, smallest, _)| *smallest);
        let expected = match (edge, vault) {
            (Some(_), _) => (None, Some(FrameError::WrongDirection)),
            (_, Some(_)) => (Some(FrameError::WrongDirection), None),
            _ => (Some(FrameError::UnknownType), Some(FrameError::UnknownType)),
        };
        let input = header(len, kind);
        let found = (edge_error(&input), vault_error(&input));
        assert_eq!(found, expected, "{kind:#04x}");
    }
}

/// SCR-055, decision 4, with the header alone: only the type that a side waits for may come first.
#[test]
fn each_other_type_is_refused_as_a_first_frame() {
    for kind in 0..=u8::MAX {
        let least = |table: &[(u8, usize, usize)]| {
            let row = table.iter().find(|(known, _, _)| *known == kind);
            row.map(|(_, smallest, _)| *smallest)
        };
        let (edge, vault) = (least(&EDGE), least(&VAULT));
        let (at_vault, at_edge) = match (edge, vault) {
            _ if kind == HELLO => (None, Some(FrameError::WrongDirection)),
            _ if kind == WELCOME => (Some(FrameError::WrongDirection), None),
            (Some(_), _) => (
                Some(FrameError::WrongFirst),
                Some(FrameError::WrongDirection),
            ),
            (_, Some(_)) => (
                Some(FrameError::WrongDirection),
                Some(FrameError::WrongFirst),
            ),
            _ => (Some(FrameError::UnknownType), Some(FrameError::UnknownType)),
        };
        let input = header(edge.or(vault).unwrap_or(1), kind);
        let hello = Hello::read_first(&input, &mut plenty()).err();
        let welcome = Welcome::read_first(&input, &mut plenty()).err();
        assert_eq!((hello, welcome), (at_vault, at_edge), "{kind:#04x}");
    }
}

/// Decision 2: the type is refused before the limits of its length are looked at.
#[test]
fn a_type_is_refused_before_its_length() {
    assert_eq!(
        edge_error(&header(2, ACK)),
        Some(FrameError::WrongDirection)
    );
    assert_eq!(
        vault_error(&header(2, PING)),
        Some(FrameError::WrongDirection)
    );
    assert_eq!(
        edge_error(&header(1_048_576, 0x0a)),
        Some(FrameError::UnknownType)
    );
}

fn bad_edge_body(kind: u8, body: &[&[u8]]) {
    let input = framed(kind, body);
    assert_eq!(edge_error(&input), Some(FrameError::Body), "{input:02x?}");
}

fn bad_vault_body(kind: u8, body: &[&[u8]]) {
    let input = framed(kind, body);
    assert_eq!(vault_error(&input), Some(FrameError::Body), "{input:02x?}");
}

#[test]
fn a_byte_left_over_in_a_body_is_refused() {
    bad_vault_body(NACK, &[&D, &A, &[0, 0], &[0]]);
    bad_edge_body(AUDIT_HEAD, &[&[0], &H, &[0]]);
    bad_edge_body(SUBMISSION_KEY, &[&[1, 0xcc], &[0]]);
    bad_vault_body(KEY_BUNDLE, &[&[1, 0xcc], &[0]]);
}

#[test]
fn a_broken_directory_body_is_refused() {
    // A byte left over, a count longer than needed, and a count above the body.
    bad_vault_body(DIRECTORY, &[&[0, 0xaa]]);
    bad_vault_body(DIRECTORY, &[&[0x81, 0, 0xaa]]);
    bad_vault_body(DIRECTORY, &[&[2, 0xaa]]);
}

#[test]
fn a_body_that_is_cut_is_refused() {
    bad_vault_body(NACK, &[&D, &A, &[0xff, 0xff, 0xff, 0xff, 0x0f, 0xff, 0xff]]);
    let seq = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1];
    bad_edge_body(AUDIT_HEAD, &[&seq, &H[..31]]);
}

#[test]
fn inv_5_a_byte_string_that_claims_more_than_the_body_has_is_refused() {
    for claimed in [
        &[2, 0xcc][..],
        &[1],
        &[0xff, 0xff, 0xff, 0xff, 0x0f],
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1],
    ] {
        bad_edge_body(SUBMISSION_KEY, &[claimed]);
        bad_vault_body(KEY_BUNDLE, &[claimed]);
    }
}

#[test]
fn a_number_longer_than_needed_is_refused() {
    bad_edge_body(AUDIT_HEAD, &[&[0x80, 0], &H]);
    bad_vault_body(NACK, &[&D, &A, &[0x80, 0], &[0]]);
    bad_vault_body(NACK, &[&D, &A, &[0], &[0x80, 0]]);
    bad_vault_body(NACK, &[&D, &A, &[0], &[0x80, 0x80, 0]]);
    for kind_body in [&[0x81, 0, 0xaa][..], &[0x80, 0]] {
        bad_edge_body(SUBMISSION_KEY, &[kind_body]);
        bad_vault_body(KEY_BUNDLE, &[kind_body]);
    }
}

#[test]
fn an_account_of_17_bytes_is_refused_where_it_can_be_seen() {
    // An `Ack` has one length only.
    let ack = framed(ACK, &[&D, &[0x10], &A]);
    assert_eq!(ack[3], 34);
    assert_eq!(vault_error(&ack), Some(FrameError::Length));
    // `af 00` is a longer form of 47.
    bad_vault_body(NACK, &[&D, &[0x10], &A, &[0, 0]]);
}

/// Accepted, and wrong: the known limit of SCR-036, decision 7. No reader can see it, so the writer is held
/// to the bytes in `bytes.rs`.
#[test]
fn a_nack_with_an_account_of_17_bytes_can_be_read_as_another_nack() {
    let input = framed(NACK, &[&D, &[0x10], &A, &[0x7f, 0x7f]]);
    let shifted = [
        0x10, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
        0xae,
    ];
    let nack = Nack {
        delivery_id: D,
        account: Uuid(shifted),
        retry_after_s: 16_303,
        code: 127,
    };
    assert!(from_vault(&input) == Ok(Some((VaultToEdge::Nack(nack), 40))));
}

/// The errors of a run with this budget, and what is left of it.
fn with_budget(bytes: usize, input: &[u8]) -> (Result<bool, FrameError>, usize) {
    let mut budget = Budget::new(bytes);
    let read = EdgeToVault::read(input, &mut budget).map(|frame| frame.is_some());
    (read, budget.remaining())
}

#[test]
fn inv_5_a_frame_costs_its_bytes_and_an_unfinished_one_nothing() {
    let frame = framed(SUBMISSION_KEY, &[&[2, 0xcc, 0xcc]]);
    assert_eq!(frame.len(), 8);
    assert_eq!(with_budget(8, &frame), (Ok(true), 0));
    assert_eq!(
        with_budget(100, &[&frame[..], &frame].concat()),
        (Ok(true), 92)
    );
    for end in 0..frame.len() {
        assert_eq!(with_budget(8, &frame[..end]), (Ok(false), 8), "{end}");
    }
}

#[test]
fn inv_5_a_frame_above_the_budget_is_refused_before_its_body_is_there() {
    let frame = header(1_048_576, SUBMISSION_KEY);
    assert_eq!(with_budget(1_048_580, &frame).0, Ok(false));
    assert_eq!(
        with_budget(1_048_579, &frame).0,
        Err(FrameError::OverBudget)
    );
    // Not even the header may be read.
    assert_eq!(with_budget(4, &frame).0, Err(FrameError::OverBudget));
    assert_eq!(with_budget(3, &[0; 4]).0, Err(FrameError::OverBudget));
    // Each charge comes before the read: the first byte shows a budget under 4, the fourth one of exactly 4.
    assert_eq!(with_budget(3, &[0]).0, Err(FrameError::OverBudget));
    assert_eq!(with_budget(4, &[0, 0, 0, 1]).0, Err(FrameError::OverBudget));
    // Nothing has arrived, so nothing is refused.
    assert_eq!(with_budget(0, &[]), (Ok(false), 0));
}

#[test]
fn inv_5_a_refused_frame_costs_what_was_read_of_it() {
    assert_eq!(with_budget(100, &[0; 9]), (Err(FrameError::Length), 96));
    let unknown = framed(0x0a, &[&[0; 9]]);
    assert_eq!(
        with_budget(100, &unknown),
        (Err(FrameError::UnknownType), 95)
    );
    let bad = framed(SUBMISSION_KEY, &[&[0, 0]]);
    assert_eq!(with_budget(100, &bad), (Err(FrameError::Body), 93));
}

/// INV-7: an error can end up in a log.
#[test]
fn inv_7_an_error_shows_nothing_of_the_frame() {
    let bad = framed(NACK, &[&D, &A, &[0, 0, 0]]);
    let error = vault_error(&bad).unwrap();
    assert_eq!(format!("{error:?}"), "Body");
}
