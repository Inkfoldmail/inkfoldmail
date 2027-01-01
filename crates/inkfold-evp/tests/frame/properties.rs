//! What holds for any frame and for any bytes.

use inkfold_evp::{
    Ack, AuditHead, Deliver, DeliverPiece, Directory, EdgeToVault, FrameError, Hello, KeyBundle,
    Nack, OutCode, OutDone, OutStatus, OutStore, SubmissionKey, Submit, SubmitPiece, Uuid,
    VaultToEdge, Welcome,
};
use proptest::array::{uniform5, uniform16, uniform32};
use proptest::collection::vec;
use proptest::prelude::*;

use crate::{Answer, DELIVER, OUT_STATUS, framed, from_edge, from_vault, header};

/// The answer to a stream that arrives in pieces, which end at `cuts`: the first that is not "more bytes are
/// needed". The caller asks again with all that has arrived.
fn in_pieces<'a, T>(
    input: &'a [u8],
    cuts: &[usize],
    read: impl Fn(&'a [u8]) -> Answer<T>,
) -> Answer<T> {
    let mut ends: Vec<_> = cuts.iter().map(|cut| cut % (input.len() + 1)).collect();
    ends.sort_unstable();
    for end in ends {
        let answer = read(&input[..end]);
        if !matches!(answer, Ok(None)) {
            return answer;
        }
    }
    read(input)
}

/// Written and read again it is the same frame, and every shorter beginning is not yet one.
fn edge_round_trip(frame: EdgeToVault) {
    let mut bytes = Vec::new();
    assert_eq!(frame.write(&mut bytes), Ok(()));
    for end in 0..bytes.len() {
        assert!(from_edge(&bytes[..end]) == Ok(None), "{end}");
    }
    assert!(from_edge(&bytes) == Ok(Some((frame, bytes.len()))));
}

fn vault_round_trip(frame: VaultToEdge) {
    let mut bytes = Vec::new();
    assert_eq!(frame.write(&mut bytes), Ok(()));
    for end in 0..bytes.len() {
        assert!(from_vault(&bytes[..end]) == Ok(None), "{end}");
    }
    assert!(from_vault(&bytes) == Ok(Some((frame, bytes.len()))));
}

/// Any bytes, any bytes behind a header that often fits them, a `Deliver` with small numbers, and an
/// `OutStatus` with any code.
fn input() -> impl Strategy<Value = Vec<u8>> {
    let kinds = prop_oneof![
        prop::sample::select(vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x81, 0x82, 0x83, 0x84, 0x85,
            0x87, 0x88, 0x89, 0x8a, 0x8b,
        ]),
        any::<u8>(),
    ];
    let with_header = (0..120_usize, kinds, vec(any::<u8>(), 0..120))
        .prop_map(|(len, kind, body)| [header(len, kind), body].concat());
    let delivers = (
        vec(any::<u8>(), 32),
        vec(any::<u8>(), 0..8),
        vec(0..0x90_u8, 5),
        63..66_usize,
    )
        .prop_map(|(ids, routing, numbers, sig)| {
            let [count, ..] = routing.len().to_le_bytes();
            framed(
                DELIVER,
                &[&ids, &[count], &routing, &numbers, &vec![0x55; sig]],
            )
        });
    let statuses = (vec(any::<u8>(), 32), 0..40_u8, vec(0..0x90_u8, 1..3))
        .prop_map(|(ids, code, value)| framed(OUT_STATUS, &[&ids, &[code], &value]));
    prop_oneof![vec(any::<u8>(), 0..120), with_header, delivers, statuses]
}

proptest! {
    #[test]
    fn a_frame_that_is_written_is_read_again(
        (seq, retry_after_s, code) in any::<(u64, u32, u16)>(),
        (shift, delivery_id, account) in (0..64_u32, uniform16(any::<u8>()), uniform16(any::<u8>())),
        hash in uniform32(any::<u8>()),
        signed in vec(any::<u8>(), 0..300),
        (numbers, halves) in (uniform5(any::<u32>()), (uniform32(any::<u8>()), uniform32(any::<u8>()))),
    ) {
        // So that short numbers come up as often as long ones.
        let (seq, retry_after_s, code) = (seq >> shift, retry_after_s >> (shift / 2), code >> (shift / 4));
        let (signed, account) = (&signed[..], Uuid(account));
        edge_round_trip(EdgeToVault::Hello(Hello { proto: code }));
        vault_round_trip(VaultToEdge::Welcome(Welcome { proto: code }));
        let [seal_epoch, lens @ ..] = numbers.map(|number| number >> (shift / 2));
        edge_round_trip(EdgeToVault::Deliver(Deliver {
            delivery_id,
            account,
            routing: signed,
            seal_epoch,
            lens,
            edge_sig: [halves.0, halves.1],
        }));
        if !signed.is_empty() {
            edge_round_trip(EdgeToVault::DeliverPiece(DeliverPiece { bytes: signed }));
        }
        edge_round_trip(EdgeToVault::DeliverStop);
        edge_round_trip(EdgeToVault::SubmissionKey(SubmissionKey { signed }));
        edge_round_trip(EdgeToVault::AuditHead(AuditHead { seq, hash }));
        vault_round_trip(VaultToEdge::Ack(Ack { delivery_id, account }));
        vault_round_trip(VaultToEdge::Nack(Nack { delivery_id, account, retry_after_s, code }));
        vault_round_trip(VaultToEdge::Directory(Directory { signed }));
        vault_round_trip(VaultToEdge::KeyBundle(KeyBundle { signed }));
        let submission_id = delivery_id;
        edge_round_trip(EdgeToVault::OutStore(OutStore { store: delivery_id, accepted: seq }));
        let ask = seq.max(1);
        for code in [OutCode::Send(ask), OutCode::Later(seq), OutCode::NotYet(seq), OutCode::Accepted(seq)] {
            edge_round_trip(EdgeToVault::OutStatus(OutStatus { submission_id, account, code }));
        }
        let size = 1 + retry_after_s % 75_497_472;
        vault_round_trip(VaultToEdge::Submit(Submit { submission_id, account, key_id: hash, size, ask }));
        if !signed.is_empty() {
            vault_round_trip(VaultToEdge::SubmitPiece(SubmitPiece { bytes: signed }));
        }
        vault_round_trip(VaultToEdge::SubmitStop);
        vault_round_trip(VaultToEdge::OutDone(OutDone { submission_id, account }));
    }

    /// And what is accepted has one form: written again it gives the bytes that were taken.
    #[test]
    fn any_bytes_give_one_answer_however_they_are_cut(
        input in input(),
        cuts in vec(any::<usize>(), 0..6),
    ) {
        let edge = from_edge(&input);
        prop_assert!(in_pieces(&input, &cuts, from_edge) == edge);
        if let Ok(Some((frame, taken))) = edge {
            let mut again = Vec::new();
            prop_assert_eq!(frame.write(&mut again), Ok(()));
            prop_assert_eq!(&again, &input[..taken]);
        }
        let vault = from_vault(&input);
        prop_assert!(in_pieces(&input, &cuts, from_vault) == vault);
        if let Ok(Some((frame, taken))) = vault {
            let mut again = Vec::new();
            prop_assert_eq!(frame.write(&mut again), Ok(()));
            prop_assert_eq!(&again, &input[..taken]);
        }
    }

    /// A short budget gives one answer too, however the bytes are cut.
    #[test]
    fn inv_5_a_budget_gives_one_answer_however_the_bytes_are_cut(
        input in input(),
        cuts in vec(any::<usize>(), 0..6),
        bytes in 0..70_usize,
    ) {
        let read = |input| VaultToEdge::read(input, &mut inkfold_evp::Budget::new(bytes));
        let whole = read(&input);
        prop_assert!(in_pieces(&input, &cuts, read) == whole);
        if let Ok(Some((_, taken))) = whole {
            prop_assert!(taken <= bytes);
        } else if bytes < 4 && !input.is_empty() {
            prop_assert!(whole == Err(FrameError::OverBudget));
        }
    }
}
