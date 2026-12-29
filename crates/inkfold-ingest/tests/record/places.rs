use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const LENS: [u32; 4] = [1, 1, 2, 0];
const BODY: [u8; 4] = [1, 2, 3, 3];

/// A record that has arrived whole, and its call, which hangs.
fn whole(
    work: &Arc<Work>,
    take: &Arc<impl Take>,
    calls: &mpsc::Receiver<Hanging>,
    id: u8,
) -> (Ending, Hanging) {
    let (mut parts, ending) = first(begin_as(work, take, [id; 16], A, LENS));
    wait(parts.piece(&BODY));
    let call = next(calls);
    assert_eq!(call.delivery_id, [id; 16]);
    (ending, call)
}

#[test]
fn a_fifth_record_is_refused_and_a_copy_waits_for_its_first() {
    let work = Arc::new(Work::default());
    let (take, calls) = hangs();
    let mut four: Vec<_> = (0..4).map(|id| whole(&work, &take, &calls, id)).collect();
    let fifth = begin_as(&work, &take, [4; 16], A, LENS);
    assert_eq!(fifth.err(), Some(Why::TryAgain));

    let results = [
        (Outcome::Stored, Outcome::Stored),
        (Outcome::Refused(Why::MailboxFull), TRY_AGAIN),
        (Outcome::Refused(Why::Failure), TRY_AGAIN),
        (Outcome::NotMigrated, TRY_AGAIN),
    ];
    for (id, (outcome, for_the_copy)) in (0..4).zip(results) {
        let mut copy = copy(begin_as(&work, &take, [id; 16], A, LENS));
        assert_eq!(now(copy.outcome()), None);
        let (mut ending, call) = four.remove(0);
        assert_eq!(now(ending.outcome()), None);
        call.answer.send(outcome).unwrap();
        assert_eq!(wait(copy.outcome()), for_the_copy);
        assert_eq!(wait(ending.outcome()), outcome);
        // The same answer again, for a loop that dropped the first question.
        assert_eq!(now(ending.outcome()), Some(outcome));
        // One place is free, and the ids of the ended record are not known any more.
        drop(first(begin_as(&work, &take, [id; 16], A, LENS)));
    }
}

#[test]
fn inv_5_a_flapping_link_never_makes_a_fifth_call() {
    let running = Arc::new(AtomicUsize::new(0));
    let (began, begins) = mpsc::channel();
    let (open, gate) = mpsc::channel::<()>();
    let (count, gate) = (Arc::clone(&running), Mutex::new(gate));
    let take = Arc::new(Does(
        move |_: &Checked, _: &[u8], _: &[u8], _: &mut dyn Read| {
            count.fetch_add(1, Ordering::SeqCst);
            began.send(()).unwrap();
            // Hangs until the test drops `open`, whatever happens to the link.
            assert!(gate.lock().unwrap().recv().is_err());
            TRY_AGAIN
        },
    ));
    let work = Arc::new(Work::default());
    let mut endings = Vec::new();
    for id in 0..4 {
        let (mut parts, ending) = first(begin_as(&work, &take, [id; 16], A, LENS));
        // `pkesk`, `envelope` and one byte: the record is not whole.
        wait(parts.piece(&BODY[..3]));
        next(&begins);
        endings.push(ending);
        // Here its link ends.
    }
    for link in 0..1_000_u32 {
        let mut id = [0xff; 16];
        id[..4].copy_from_slice(&link.to_be_bytes());
        let new = begin_as(&work, &take, id, A, LENS);
        assert_eq!(new.err(), Some(Why::TryAgain));
        let old = link.to_be_bytes()[3] % 4;
        let mut copy = copy(begin_as(&work, &take, [old; 16], A, LENS));
        assert_eq!(now(copy.outcome()), None);
        assert_eq!(running.load(Ordering::SeqCst), 4);
    }
    drop(open);
    for mut ending in endings {
        assert_eq!(wait(ending.outcome()), TRY_AGAIN);
    }
    assert_eq!(running.load(Ordering::SeqCst), 4);
}

#[test]
fn a_panic_is_a_failure_and_gives_the_place_back() {
    let work = Arc::new(Work::default());
    let (began, begins) = mpsc::channel();
    let (open, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let take = Arc::new(Does(
        move |_: &Checked, _: &[u8], _: &[u8], _: &mut dyn Read| {
            began.send(()).unwrap();
            gate.lock().unwrap().recv().ok();
            panic!("on command");
        },
    ));
    let (mut parts, mut ending) = first(begin_as(&work, &take, D, A, LENS));
    wait(parts.piece(&BODY));
    next(&begins);
    let mut copy = copy(begin_as(&work, &take, D, A, LENS));
    open.send(()).unwrap();
    assert_eq!(wait(ending.outcome()), Outcome::Refused(Why::Failure));
    assert_eq!(wait(copy.outcome()), TRY_AGAIN);
    drop(first(begin_as(&work, &take, D, A, LENS)));
}

#[test]
fn inv_11_one_delivery_id_for_two_accounts_is_two_records() {
    let work = Arc::new(Work::default());
    let (take, calls) = hangs();
    let (mut parts, mut for_a) = first(begin_as(&work, &take, D, A, LENS));
    wait(parts.piece(&BODY));
    let call_a = next(&calls);
    let (mut parts, mut for_b) = first(begin_as(&work, &take, D, [0xb0; 16], LENS));
    wait(parts.piece(&BODY));
    let call_b = next(&calls);
    let full = Outcome::Refused(Why::MailboxFull);
    call_b.answer.send(full).unwrap();
    assert_eq!(wait(for_b.outcome()), full);
    assert_eq!(now(for_a.outcome()), None);
    call_a.answer.send(Outcome::Stored).unwrap();
    assert_eq!(wait(for_a.outcome()), Outcome::Stored);
}

#[test]
fn a_copy_of_a_record_that_never_arrived_whole_is_told_to_try_again() {
    let work = Arc::new(Work::default());
    let (take, calls) = hangs();
    let (mut parts, ending) = first(begin_as(&work, &take, D, A, LENS));
    wait(parts.piece(&BODY[..3]));
    let call = next(&calls);
    // The link ends.
    drop((parts, ending));
    let mut copy = copy(begin_as(&work, &take, D, A, LENS));
    assert_eq!(now(copy.outcome()), None);
    // The disk is back. This `take` reads to the error and says "stored" all the same.
    call.answer.send(Outcome::Stored).unwrap();
    assert_eq!(wait(copy.outcome()), TRY_AGAIN);
    let (mut parts, mut ending) = first(begin_as(&work, &take, D, A, LENS));
    wait(parts.piece(&BODY));
    next(&calls).answer.send(Outcome::Stored).unwrap();
    assert_eq!(wait(ending.outcome()), Outcome::Stored);
}

/// The CTO's ruling of 2026-12-29 (M1): `Stored` without reading is believed, because it is for an id that is known.
#[test]
fn stored_without_reading_is_believed_also_for_a_first_that_was_cut() {
    let work = Arc::new(Work::default());
    let (began, begins) = mpsc::channel();
    let (open, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let take = Arc::new(Does(
        move |_: &Checked, _: &[u8], _: &[u8], _: &mut dyn Read| {
            began.send(()).unwrap();
            gate.lock().unwrap().recv().ok();
            Outcome::Stored
        },
    ));
    let (mut parts, mut ending) = first(begin_as(&work, &take, D, A, LENS));
    // `pkesk` and `envelope`, and then its link ends.
    wait(parts.piece(&BODY[..2]));
    next(&begins);
    drop(parts);
    let mut copy = copy(begin_as(&work, &take, D, A, LENS));
    assert_eq!(now(copy.outcome()), None);
    open.send(()).unwrap();
    assert_eq!(wait(ending.outcome()), Outcome::Stored);
    assert_eq!(wait(copy.outcome()), Outcome::Stored);
}

#[test]
fn a_lost_link_does_not_touch_the_call_of_a_whole_record() {
    let work = Arc::new(Work::default());
    let (take, calls) = hangs();
    let (ending, call) = whole(&work, &take, &calls, 1);
    drop(ending);
    let mut copy = copy(begin_as(&work, &take, [1; 16], A, LENS));
    call.answer.send(Outcome::Stored).unwrap();
    assert_eq!(wait(copy.outcome()), Outcome::Stored);
}

#[test]
fn a_record_whose_call_has_not_begun_gives_its_place_back_at_once() {
    let work = Arc::new(Work::default());
    let (take, calls) = hangs();
    for cut in 0..2 {
        let four: Vec<_> = (0..4)
            .map(|id| {
                let (mut parts, ending) = first(begin_as(&work, &take, [id; 16], A, LENS));
                wait(parts.piece(&BODY[..cut]));
                (parts, ending)
            })
            .collect();
        let fifth = begin_as(&work, &take, [4; 16], A, LENS);
        assert_eq!(fifth.err(), Some(Why::TryAgain));
        // A refusal at the check comes before the places, and takes none.
        let bad = work.begin(&take, &deliver(LENS), true);
        assert_eq!(bad.err(), Some(Why::BadRecord));
        let mut waiting = copy(begin_as(&work, &take, [3; 16], A, LENS));
        for (parts, mut ending) in four {
            drop(parts);
            assert_eq!(now(ending.outcome()), Some(TRY_AGAIN));
        }
        assert_eq!(now(waiting.outcome()), Some(TRY_AGAIN));
    }
    drop(take);
    assert!(calls.recv().is_err(), "the store was called");
}

#[test]
fn bytes_behind_a_call_that_has_returned_are_dropped() {
    let work = Arc::new(Work::default());
    // Full mailbox: it answers without reading.
    let full = Outcome::Refused(Why::MailboxFull);
    let take = Arc::new(Does(
        move |_: &Checked, _: &[u8], _: &[u8], _: &mut dyn Read| full,
    ));
    let (mut parts, mut ending) = first(begin_as(&work, &take, D, A, [0, 0, 9, 0]));
    assert_eq!(wait(ending.outcome()), full);
    for _ in 0..9 {
        assert_eq!(now(parts.piece(&[1])), Some(()));
    }
}
