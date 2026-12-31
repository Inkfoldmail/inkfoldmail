//! Card T25c2. Each test names the row of the card's table that it is for.

use std::collections::HashSet;

use super::*;

const A: AccountId = AccountId([0xa0; 16]);
const B: AccountId = AccountId([0xb0; 16]);
const X: SubmissionId = SubmissionId([1; 16]);
const Y: SubmissionId = SubmissionId([2; 16]);
const NOW: u64 = 1_000;

const IN_TIME: Status = Status::Send { in_time: true };
const LATE: Status = Status::Send { in_time: false };

/// A link with its `OutStore`.
fn linked() -> Talk {
    let mut talk = Talk::new();
    talk.store_heard();
    talk
}

/// A `Send`, as the loop hears it: asked first, judged with `Pieces` only if in time.
fn hear_send(talk: &mut Talk, account: AccountId, id: SubmissionId, ask: u64, now: u64) -> bool {
    let in_time = talk.in_time(account, id, ask, now);
    let status = if in_time { IN_TIME } else { LATE };
    let reply = in_time.then_some(Reply::Pieces);
    talk.judged(account, id, status, reply, None, now);
    in_time
}

fn heard(talk: &mut Talk, account: AccountId, id: SubmissionId, status: Status, now: u64) {
    talk.judged(account, id, status, None, None, now);
}

fn piece(talk: &mut Talk, now: u64) -> Option<u32> {
    match talk.next_do(now) {
        Some(Do::Piece { len }) => Some(len),
        _ => None,
    }
}

/// Writes every piece at `now`.
fn write_all(talk: &mut Talk, now: u64) -> Vec<u32> {
    let mut lens = Vec::new();
    while let Some(len) = piece(talk, now) {
        talk.wrote(now);
        lens.push(len);
        assert!(lens.len() <= 1_152, "a body without an end");
    }
    lens
}

fn is_quiet(talk: &mut Talk, now: u64) -> bool {
    talk.next_do(now).is_none()
}

/// SCR-005 test 17: `Submit` X, 120 s, `Submit` Y, then the late `Send` for X.
#[test]
fn a_late_send_after_another_submit_gives_no_piece_and_no_stop() {
    let mut talk = linked();
    let x = talk.submitted(A, X, 10, NOW);
    assert!(!talk.may_go(A, Y, NOW + 119));
    assert!(talk.may_go(A, Y, NOW + 120));
    let y = talk.submitted(A, Y, 20, NOW + 120);
    assert!(!hear_send(&mut talk, A, X, x, NOW + 121));
    assert!(is_quiet(&mut talk, NOW + 121));
    assert!(talk.is_open(NOW + 121));
    assert!(hear_send(&mut talk, A, Y, y, NOW + 122));
    assert_eq!(write_all(&mut talk, NOW + 122), [20]);
}

/// SCR-096 test 5: X became `unknown`, so the row answers a late `Send` with nothing, whatever `in_time` says; and a
/// `SubmitStop` that the row asks for the other submission is not taken.
#[test]
fn a_late_send_of_an_unknown_row_does_not_stop_the_other_body() {
    let mut talk = linked();
    let x = talk.submitted(A, X, 10, NOW);
    let y = talk.submitted(A, Y, 20, NOW + 120);
    assert!(!talk.in_time(A, X, x, NOW + 121));
    talk.judged(A, X, IN_TIME, Some(Reply::SubmitStop), None, NOW + 121);
    assert!(is_quiet(&mut talk, NOW + 121));
    assert!(hear_send(&mut talk, A, Y, y, NOW + 122));
    assert_eq!(write_all(&mut talk, NOW + 122), [20]);
}

/// SCR-005 test 5: the same id under two accounts.
#[test]
fn a_send_for_the_same_id_of_another_account_gives_no_piece() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(!hear_send(&mut talk, B, X, ask, NOW));
    // And a row that judged it so all the same does not move the conversation.
    talk.judged(B, X, IN_TIME, Some(Reply::Pieces), None, NOW);
    assert!(is_quiet(&mut talk, NOW));
    assert!(talk.in_time(A, X, ask, NOW));
    assert!(!talk.in_time(A, Y, ask, NOW));
    assert!(!talk.in_time(A, X, ask + 1, NOW));
}

#[test]
fn two_sends_for_one_submitted_give_one_body() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(hear_send(&mut talk, A, X, ask, NOW));
    assert!(!hear_send(&mut talk, A, X, ask, NOW));
    assert_eq!(write_all(&mut talk, NOW), [10]);
    assert!(!hear_send(&mut talk, A, X, ask, NOW));
    assert!(is_quiet(&mut talk, NOW));
    // Even a row that judged the second one in time: no second body.
    talk.judged(A, X, IN_TIME, Some(Reply::Pieces), None, NOW);
    assert!(is_quiet(&mut talk, NOW));
}

#[test]
fn submit_5_then_6_and_the_send_of_5_gives_no_piece() {
    let mut talk = linked();
    for n in 0..4 {
        talk.submitted(A, Y, 1, n * 200);
    }
    let five = talk.submitted(A, X, 10, 1_000);
    assert_eq!(five, 5);
    let six = talk.submitted(A, X, 10, 1_200);
    assert_eq!(six, 6);
    assert!(!hear_send(&mut talk, A, X, five, 1_201));
    assert!(is_quiet(&mut talk, 1_201));
    assert!(hear_send(&mut talk, A, X, six, 1_202));
    assert_eq!(write_all(&mut talk, 1_202), [10]);
}

/// The three steps of `plan/status/T25b1.md`.
#[test]
fn the_three_steps_of_the_false_refused_send_one_body() {
    let mut talk = linked();
    let first = talk.submitted(A, X, 10, NOW);
    // The backoff of 5 s is over.
    assert!(talk.may_go(A, X, NOW + 125));
    let second = talk.submitted(A, X, 10, NOW + 125);
    let mut bodies = 0;
    // 1. The `Send` of the first comes.
    bodies += usize::from(hear_send(&mut talk, A, X, first, NOW + 126));
    // 2. The vault asks a third time, and the `Send` of the second comes.
    assert!(talk.may_go(A, X, NOW + 300));
    let third = talk.submitted(A, X, 10, NOW + 300);
    bodies += usize::from(hear_send(&mut talk, A, X, second, NOW + 301));
    assert!(is_quiet(&mut talk, NOW + 301));
    bodies += usize::from(hear_send(&mut talk, A, X, third, NOW + 302));
    assert_eq!(write_all(&mut talk, NOW + 302), [10]);
    assert_eq!(bodies, 1);
}

#[test]
fn a_new_start_of_edge_out_between_two_repeats_gives_one_body() {
    let mut talk = linked();
    let first = talk.submitted(A, X, 10, NOW);
    talk.store_heard();
    assert!(!talk.is_open(NOW));
    assert!(talk.may_go(A, X, NOW));
    let second = talk.submitted(A, X, 10, NOW);
    assert!(!hear_send(&mut talk, A, X, first, NOW));
    assert!(hear_send(&mut talk, A, X, second, NOW));
    assert_eq!(write_all(&mut talk, NOW), [10]);
}

#[test]
fn the_ask_goes_on_rising_over_links_and_stores_and_is_never_0() {
    let mut talk = linked();
    assert_eq!(talk.submitted(A, X, 1, 0), 1);
    talk.link_lost();
    talk.store_heard();
    assert_eq!(talk.submitted(A, X, 1, 0), 2);
    talk.store_heard();
    assert_eq!(talk.submitted(B, X, 1, 0), 3);
}

#[test]
fn a_submit_of_an_ended_link_is_never_the_last() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    talk.link_lost();
    talk.store_heard();
    assert!(!hear_send(&mut talk, A, X, ask, NOW + 1));
    assert!(is_quiet(&mut talk, NOW + 1));
    assert!(!talk.in_time(A, X, ask, NOW + 500));
    // The account for `row::next` is kept.
    assert!(matches!(talk.last(), Some(A)));
}

#[test]
fn at_the_largest_ask_nothing_more_goes() {
    let mut talk = linked();
    assert!(talk.last().is_none());
    talk.asked = u64::MAX - 1;
    assert!(talk.may_go(A, X, NOW));
    assert_eq!(talk.submitted(A, X, 1, NOW), u64::MAX);
    assert!(!talk.may_go(A, Y, NOW + 500));
    talk.link_lost();
    talk.store_heard();
    assert!(!talk.may_go(A, Y, NOW + 500));
    // A caller that does not ask gets no wrap and nothing open.
    assert_eq!(talk.submitted(B, X, 1, NOW + 500), u64::MAX);
    assert!(!talk.is_open(NOW + 500));
    assert!(matches!(talk.last(), Some(A)));
}

/// What was open is closed: the edge would take its pieces for those of the `Submit` that the caller wrote.
#[test]
fn a_submit_past_the_largest_ask_closes_what_was_open() {
    let mut talk = linked();
    talk.asked = u64::MAX - 1;
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(hear_send(&mut talk, A, X, ask, NOW));
    assert!(piece(&mut talk, NOW).is_some());
    assert_eq!(talk.submitted(B, X, 10, NOW), u64::MAX);
    assert!(!talk.is_open(NOW));
    assert!(talk.handed.is_none());
    assert!(is_quiet(&mut talk, NOW));
}

#[test]
fn pieces_of_65536_and_the_rest_and_the_same_do_until_it_is_written() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 70_000, NOW);
    assert!(is_quiet(&mut talk, NOW));
    assert!(hear_send(&mut talk, A, X, ask, NOW));
    assert_eq!(piece(&mut talk, NOW), Some(65_536));
    assert_eq!(piece(&mut talk, NOW), Some(65_536));
    talk.wrote(NOW);
    // Without a `next_do` there is nothing that was written.
    talk.wrote(NOW);
    assert_eq!(piece(&mut talk, NOW), Some(4_464));
    talk.wrote(NOW);
    assert!(is_quiet(&mut talk, NOW));
    assert!(talk.is_open(NOW));
}

/// R-8: two clocks, and not one.
#[test]
fn a_body_of_1152_pieces_over_604_s_and_an_answer_119_s_after_the_last() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 1_152 * 65_536, 0);
    assert!(hear_send(&mut talk, A, X, ask, 0));
    for n in 1..=1_152_u64 {
        let now = n * 604 / 1_152;
        assert_eq!(piece(&mut talk, now), Some(65_536), "piece {n}");
        talk.wrote(now);
    }
    assert!(is_quiet(&mut talk, 604 + 119));
    assert!(talk.is_open(604 + 119));
    heard(&mut talk, A, X, Status::Accepted(1), 604 + 119);
    assert!(!talk.is_open(604 + 119));
    assert!(is_quiet(&mut talk, 604 + 119));
    // Answered, so no backoff.
    assert!(talk.may_go(A, X, 604 + 119));
}

#[test]
fn a_body_that_stalls_is_stopped_120_s_after_its_last_piece() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10 * 65_536, 0);
    assert!(hear_send(&mut talk, A, X, ask, 0));
    for now in [10, 20, 30] {
        assert!(piece(&mut talk, now).is_some());
        talk.wrote(now);
    }
    assert!(talk.is_open(149));
    assert!(piece(&mut talk, 149).is_some());
    assert_eq!(talk.wake_at(149), Some(150));
    assert!(matches!(talk.next_do(150), Some(Do::Stop)));
    // Open until the `Stop` is written, or it lands behind the next `Submit`.
    assert!(talk.is_open(150));
    assert!(!talk.may_go(A, Y, 1_000));
    assert_eq!(talk.wake_at(150), Some(155));
    talk.wrote(151);
    assert!(!talk.is_open(151));
    assert!(is_quiet(&mut talk, 151));
    assert!(!talk.may_go(A, X, 154));
    assert!(talk.may_go(A, X, 155));
}

/// The first piece has the same clock: the `Send` was in time, and then nothing was written.
#[test]
fn a_body_whose_first_piece_never_goes_is_stopped_120_s_after_the_send() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, 0);
    assert!(hear_send(&mut talk, A, X, ask, 119));
    assert!(piece(&mut talk, 238).is_some());
    assert!(matches!(talk.next_do(239), Some(Do::Stop)));
}

/// A `Send` that was in time when it was asked and is judged at the 120th second.
#[test]
fn a_send_judged_after_its_120_s_starts_no_body() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, 0);
    assert!(talk.in_time(A, X, ask, 119));
    talk.judged(A, X, IN_TIME, Some(Reply::Pieces), None, 120);
    assert!(is_quiet(&mut talk, 120));
    assert!(!talk.in_time(A, X, ask, 120));
}

#[test]
fn a_piece_written_after_its_120_s_does_not_start_the_clock_again() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 2 * 65_536, 0);
    assert!(hear_send(&mut talk, A, X, ask, 0));
    assert!(piece(&mut talk, 0).is_some());
    talk.wrote(120);
    assert!(matches!(talk.next_do(120), Some(Do::Stop)));
}

#[test]
fn a_stop_after_each_thing_that_ends_a_body() {
    // `SubmitStop` of the row.
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(talk.in_time(A, X, ask, NOW));
    talk.judged(A, X, IN_TIME, Some(Reply::SubmitStop), None, NOW);
    assert!(!talk.in_time(A, X, ask, NOW));
    assert!(matches!(talk.next_do(NOW), Some(Do::Stop)));
    assert!(matches!(talk.next_do(NOW + 500), Some(Do::Stop)));
    talk.wrote(NOW + 500);
    assert!(!talk.is_open(NOW + 500));
    assert!(talk.may_go(A, X, NOW + 500), "no backoff");

    // Another status while pieces remain.
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(hear_send(&mut talk, A, X, ask, NOW));
    heard(&mut talk, A, X, Status::Refused, NOW);
    assert!(matches!(talk.next_do(NOW), Some(Do::Stop)));
    heard(&mut talk, A, X, Status::Refused, NOW);
    assert!(matches!(talk.next_do(NOW), Some(Do::Stop)), "still owed");

    // A piece that could not be read.
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(hear_send(&mut talk, A, X, ask, NOW));
    talk.read_failed(NOW);
    assert!(matches!(talk.next_do(NOW), Some(Do::Stop)));
    talk.wrote(NOW);
    assert!(!talk.may_go(A, X, NOW + 4));
    assert!(talk.may_go(A, X, NOW + 5));
}

/// Only a `Send` in time, and only while the vault waits for one, starts a body.
#[test]
fn pieces_go_only_for_a_send_in_time_while_one_is_awaited() {
    let mut talk = linked();
    talk.submitted(A, X, 10, NOW);
    talk.judged(A, X, LATE, Some(Reply::Pieces), None, NOW);
    assert!(is_quiet(&mut talk, NOW));
    let ask = talk.asked;
    assert!(talk.in_time(A, X, ask, NOW));
    talk.judged(A, X, IN_TIME, Some(Reply::SubmitStop), None, NOW);
    talk.judged(A, X, IN_TIME, Some(Reply::Pieces), None, NOW);
    assert!(matches!(talk.next_do(NOW), Some(Do::Stop)), "still owed");
}

/// Ruling 1: the `ask` is guarded here, not by the order of the caller's calls. The answer to `ask` n, judged after the
/// vault asked again, starts nothing.
#[test]
fn a_send_judged_after_the_next_submit_starts_no_body() {
    let mut talk = linked();
    let first = talk.submitted(A, X, 10, 0);
    assert!(talk.in_time(A, X, first, 119));
    assert!(talk.may_go(A, X, 125));
    talk.submitted(A, X, 10, 125);
    talk.judged(A, X, IN_TIME, Some(Reply::Pieces), None, 125);
    assert!(is_quiet(&mut talk, 125));
    talk.judged(A, X, IN_TIME, Some(Reply::SubmitStop), None, 125);
    assert!(is_quiet(&mut talk, 125), "and no `Stop`");
}

/// The mark is not enough: the caller says `in_time: false` for an account that is not active, and nothing goes.
#[test]
fn a_marked_send_judged_not_in_time_starts_nothing() {
    for reply in [Reply::Pieces, Reply::SubmitStop] {
        let mut talk = linked();
        let ask = talk.submitted(A, X, 10, NOW);
        assert!(talk.in_time(A, X, ask, NOW));
        talk.judged(A, X, LATE, Some(reply), None, NOW);
        assert!(is_quiet(&mut talk, NOW));
    }
}

/// Ruling 1: no piece before `store_heard`, whatever `judged` is told.
#[test]
fn a_send_judged_before_any_store_starts_no_body() {
    let mut talk = Talk::new();
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(!talk.in_time(A, X, ask, NOW));
    talk.judged(A, X, IN_TIME, Some(Reply::Pieces), None, NOW);
    assert!(is_quiet(&mut talk, NOW));
}

/// Ruling 2: of two `Later` for one account the later end stands.
#[test]
fn a_shorter_later_cuts_no_longer_one() {
    for (first, second) in [(40_000, 601), (601, 40_000)] {
        let mut talk = linked();
        hears_wait(&mut talk, X, Status::Later(1), Wait::Account(first), 0);
        hears_wait(&mut talk, Y, Status::Later(1), Wait::Account(second), 1);
        assert_eq!(talk.account_from(A), 40_000);
        // The same submission hears both.
        hears_wait(&mut talk, X, Status::Later(1), Wait::Account(first), 2);
        hears_wait(&mut talk, X, Status::Later(1), Wait::Account(second), 3);
        assert!(!talk.may_go(A, X, 39_999));
        assert!(talk.may_go(A, X, 40_000));
    }
}

/// A `sending` row goes whatever the account's end is, so each waits for what it heard itself.
#[test]
fn a_hearer_waits_for_its_own_end_and_not_for_the_accounts() {
    const Z: SubmissionId = SubmissionId([3; 16]);
    let mut talk = linked();
    hears_wait(
        &mut talk,
        X,
        Status::Later(40_000),
        Wait::Account(40_000),
        0,
    );
    hears_wait(&mut talk, Y, Status::Later(600), Wait::Account(601), 1);
    assert_eq!(talk.account_from(A), 40_000);
    assert!(!talk.may_go(A, Y, 600));
    assert!(talk.may_go(A, Y, 601));
    assert!(!talk.may_go(A, X, 39_999));
    assert!(talk.may_go(A, Z, 1), "it heard nothing");
}

#[test]
fn a_shorter_wait_cuts_no_longer_one_of_the_same_submission() {
    for wait in [Wait::Account, Wait::Submission] {
        let mut talk = linked();
        hears_wait(&mut talk, X, Status::Later(1), wait(40_000), 0);
        hears_wait(&mut talk, X, Status::Later(1), wait(601), 1);
        assert!(!talk.may_go(A, X, 39_999));
        assert!(talk.may_go(A, X, 40_000));
    }
}

/// **The cost of a broken rule, and not a wanted behaviour.** `next_do` is asked while the last piece is being written:
/// the `Stop` takes the piece's place, `wrote` is taken for the `Stop`, and a whole body is asked about again.
#[test]
fn next_do_asked_during_a_write_costs_a_backoff() {
    let mut talk = last_piece_out();
    assert!(matches!(talk.next_do(120), Some(Do::Stop)));
    // The link says that the piece is written.
    talk.wrote(121);
    assert!(!talk.is_open(121));
    assert!(is_quiet(&mut talk, 121));
    assert!(!talk.may_go(A, X, 124));
    assert!(talk.may_go(A, X, 125));
}

/// A body of one piece, handed out at 0.
fn last_piece_out() -> Talk {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, 0);
    assert!(hear_send(&mut talk, A, X, ask, 0));
    assert_eq!(piece(&mut talk, 0), Some(10));
    talk
}

/// Ruling 3: no `Stop` follows the last piece, also when something looked between.
#[test]
fn a_late_last_piece_is_a_whole_body() {
    for (written, looked) in [(119, false), (120, false), (121, false), (121, true)] {
        let mut talk = last_piece_out();
        if looked {
            assert!(talk.is_open(120));
            assert!(talk.wake_at(120).is_none());
        }
        talk.wrote(written);
        assert!(is_quiet(&mut talk, written), "written at {written}");
        assert!(talk.is_open(written + 119));
        // Then the answer's clock, and the first backoff: the late piece counted none.
        assert!(!talk.is_open(written + 120));
        assert_eq!(talk.wake_at(written + 120), Some(written + 125));
    }
}

/// The last piece was handed out and never written: a read that hangs.
#[test]
fn a_last_piece_that_is_never_written_is_stopped() {
    let mut talk = last_piece_out();
    assert!(matches!(talk.next_do(120), Some(Do::Stop)));
    talk.wrote(121);
    assert!(!talk.is_open(121));
    assert!(!talk.may_go(A, X, 124));
    assert!(talk.may_go(A, X, 125));
}

/// An answer in the meantime ends the body as it does with pieces left: a `Stop` is owed, late piece or not.
#[test]
fn a_status_after_a_stalled_last_piece_keeps_the_stop_and_counts_no_backoff() {
    let mut talk = last_piece_out();
    assert!(talk.is_open(120));
    heard(&mut talk, A, X, Status::Refused, 120);
    talk.wrote(121);
    assert!(matches!(talk.next_do(121), Some(Do::Stop)));
    talk.wrote(121);
    assert!(talk.may_go(A, X, 121));
}

#[test]
fn a_piece_with_more_behind_it_written_at_its_120th_second_is_a_stall() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 65_537, 0);
    assert!(hear_send(&mut talk, A, X, ask, 0));
    assert_eq!(piece(&mut talk, 0), Some(65_536));
    talk.wrote(120);
    assert!(matches!(talk.next_do(120), Some(Do::Stop)));
}

/// What was handed out is of the `Submit` before: `wrote` counts it against no later one.
#[test]
fn a_new_submit_forgets_what_was_handed_out() {
    let mut talk = last_piece_out();
    let ask = talk.submitted(A, Y, 10, 0);
    assert!(hear_send(&mut talk, A, Y, ask, 0));
    talk.wrote(0);
    assert_eq!(piece(&mut talk, 0), Some(10));
}

/// An owed `Stop` has no deadline, and `wake_at` names none for it.
#[test]
fn wake_at_names_no_time_for_an_owed_stop() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(talk.in_time(A, X, ask, NOW));
    talk.judged(A, X, IN_TIME, Some(Reply::SubmitStop), None, NOW);
    assert!(talk.wake_at(NOW).is_none());
}

/// A status can be heard between `next_do` and `wrote`.
#[test]
fn a_stop_that_becomes_due_while_a_piece_is_written_is_not_lost() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(hear_send(&mut talk, A, X, ask, NOW));
    assert_eq!(piece(&mut talk, NOW), Some(10));
    heard(&mut talk, A, X, Status::Refused, NOW);
    talk.wrote(NOW);
    assert!(matches!(talk.next_do(NOW), Some(Do::Stop)));
}

/// A `read_failed` with nothing to read changes nothing.
#[test]
fn read_failed_without_a_body_changes_nothing() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    talk.read_failed(NOW);
    assert!(talk.in_time(A, X, ask, NOW));
    assert!(hear_send(&mut talk, A, X, ask, NOW));
    write_all(&mut talk, NOW);
    talk.read_failed(NOW);
    assert!(is_quiet(&mut talk, NOW));
    assert!(talk.is_open(NOW));
}

#[test]
fn a_status_before_the_send_ends_it_without_a_stop() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    heard(&mut talk, A, X, Status::Accepted(1), NOW);
    assert!(!talk.is_open(NOW));
    assert!(is_quiet(&mut talk, NOW));
    assert!(!talk.in_time(A, X, ask, NOW));
}

#[test]
fn a_status_of_another_submission_leaves_the_open_one() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    heard(&mut talk, A, Y, Status::Delivered, NOW);
    heard(&mut talk, B, X, Status::Delivered, NOW);
    assert!(talk.in_time(A, X, ask, NOW));
}

#[test]
fn nothing_before_the_store_and_nothing_after_the_link() {
    let mut talk = Talk::default();
    assert!(!talk.may_go(A, X, NOW));
    assert!(is_quiet(&mut talk, NOW));
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(!talk.in_time(A, X, ask, NOW));

    let mut talk = linked();
    assert!(talk.may_go(A, X, NOW));
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(hear_send(&mut talk, A, X, ask, NOW));
    assert!(piece(&mut talk, NOW).is_some());
    talk.link_lost();
    assert!(is_quiet(&mut talk, NOW));
    assert!(!talk.may_go(A, X, NOW));
    assert!(!talk.is_open(NOW));

    // A pending `Stop` is forgotten too.
    let mut talk = linked();
    let ask = talk.submitted(A, X, 10, NOW);
    assert!(hear_send(&mut talk, A, X, ask, NOW));
    talk.read_failed(NOW);
    talk.link_lost();
    assert!(is_quiet(&mut talk, NOW));
}

#[test]
fn a_new_store_over_a_half_written_body_gives_no_piece_and_no_stop() {
    let mut talk = linked();
    let ask = talk.submitted(A, X, 70_000, NOW);
    assert!(hear_send(&mut talk, A, X, ask, NOW));
    assert!(piece(&mut talk, NOW).is_some());
    talk.wrote(NOW);
    talk.store_heard();
    assert!(is_quiet(&mut talk, NOW));
    assert!(talk.may_go(A, X, NOW));

    // A piece of the dropped body, written late, is not counted against the next one.
    let ask = talk.submitted(A, X, 70_000, NOW);
    assert!(hear_send(&mut talk, A, X, ask, NOW));
    assert!(piece(&mut talk, NOW).is_some());
    talk.store_heard();
    let ask = talk.submitted(A, Y, 70_000, NOW);
    assert!(hear_send(&mut talk, A, Y, ask, NOW));
    talk.wrote(NOW);
    assert_eq!(write_all(&mut talk, NOW), [65_536, 4_464]);
}

fn hears_wait(talk: &mut Talk, id: SubmissionId, status: Status, wait: Wait, now: u64) {
    talk.judged(A, id, status, None, Some(wait), now);
}

#[test]
fn later_holds_the_account_and_not_yet_holds_one() {
    let mut talk = linked();
    talk.submitted(A, X, 10, NOW);
    hears_wait(
        &mut talk,
        X,
        Status::Later(600),
        Wait::Account(NOW + 600),
        NOW,
    );
    assert!(!talk.is_open(NOW));
    assert_eq!(talk.account_from(A), NOW + 600);
    assert_eq!(talk.account_from(B), 0);
    // The one that heard it is `sending`, and `Row::begin` checks no wait for it.
    assert!(!talk.may_go(A, X, NOW + 599));
    assert!(talk.may_go(A, X, NOW + 600));
    // The others of A are held by `account_from`, in `Row::begin`.
    assert!(talk.may_go(A, Y, NOW));
    assert!(talk.may_go(B, X, NOW));

    let mut talk = linked();
    hears_wait(
        &mut talk,
        X,
        Status::NotYet(600),
        Wait::Submission(NOW + 600),
        NOW,
    );
    assert_eq!(talk.account_from(A), 0);
    assert!(!talk.may_go(A, X, NOW + 599));
    assert!(talk.may_go(A, Y, NOW));
}

#[test]
fn the_waits_outlive_the_link_and_the_store() {
    let mut talk = linked();
    hears_wait(
        &mut talk,
        X,
        Status::Later(600),
        Wait::Account(NOW + 600),
        NOW,
    );
    hears_wait(
        &mut talk,
        Y,
        Status::NotYet(900),
        Wait::Submission(NOW + 900),
        NOW,
    );
    talk.link_lost();
    talk.store_heard();
    assert_eq!(talk.account_from(A), NOW + 600);
    assert!(!talk.may_go(A, X, NOW + 599));
    assert!(!talk.may_go(A, Y, NOW + 899));
}

#[test]
fn wake_at_is_the_next_time_at_which_something_changes() {
    let mut talk = linked();
    assert!(talk.wake_at(NOW).is_none());
    hears_wait(
        &mut talk,
        X,
        Status::Later(600),
        Wait::Account(NOW + 600),
        NOW,
    );
    hears_wait(
        &mut talk,
        Y,
        Status::NotYet(300),
        Wait::Submission(NOW + 300),
        NOW,
    );
    talk.accounts.insert(B, NOW + 200);
    assert_eq!(talk.wake_at(NOW), Some(NOW + 200));
    assert_eq!(talk.wake_at(NOW + 200), Some(NOW + 300));
    talk.submitted(B, X, 1, NOW + 200);
    assert_eq!(talk.wake_at(NOW + 250), Some(NOW + 300));
    assert_eq!(talk.wake_at(NOW + 300), Some(NOW + 320));
    // The 120 s have passed, and what is left are the backoff and the account.
    assert_eq!(talk.wake_at(NOW + 320), Some(NOW + 325));
    assert!(talk.wake_at(NOW + 600).is_none());
}

/// One `Submit` of X, without an answer. Gives the seconds that hold it from the deadline on.
fn silence(talk: &mut Talk, now: &mut u64, send: bool) -> u64 {
    assert!(talk.may_go(A, X, *now));
    let ask = talk.submitted(A, X, 10, *now);
    if send {
        assert!(hear_send(talk, A, X, ask, *now));
        write_all(talk, *now);
    }
    let deadline = *now + 120;
    assert!(talk.is_open(deadline - 1));
    assert!(!talk.is_open(deadline));
    let wait = talk.wake_at(deadline).unwrap() - deadline;
    assert!(!talk.may_go(A, X, deadline + wait - 1));
    *now = deadline + wait;
    wait
}

#[test]
fn the_backoff_doubles_from_5_s_to_600_s_and_starts_again() {
    let mut talk = linked();
    let mut now = 0;
    let waits: Vec<u64> = (0..9)
        .map(|_| silence(&mut talk, &mut now, false))
        .collect();
    assert_eq!(waits, [5, 10, 20, 40, 80, 160, 320, 600, 600]);
    heard(&mut talk, A, X, Status::Accepted(1), now);
    assert_eq!(silence(&mut talk, &mut now, false), 5);
}

#[test]
fn a_send_does_not_start_the_backoff_again() {
    let mut talk = linked();
    let mut now = 0;
    assert_eq!(silence(&mut talk, &mut now, true), 5);
    assert_eq!(silence(&mut talk, &mut now, true), 10);
    assert_eq!(silence(&mut talk, &mut now, true), 20);
}

/// The wait counts from the deadline, and not from the call that noticed it.
#[test]
fn a_late_look_does_not_lengthen_the_wait() {
    let mut talk = linked();
    talk.submitted(A, X, 10, 0);
    assert!(talk.may_go(A, X, 125));
}

#[test]
fn an_out_store_ends_a_backoff_and_keeps_its_step() {
    let mut talk = linked();
    let mut now = 0;
    silence(&mut talk, &mut now, false);
    talk.submitted(A, X, 10, now);
    assert!(!talk.may_go(A, X, now + 120));
    talk.store_heard();
    assert!(talk.may_go(A, X, now + 120));
    now += 120;
    assert_eq!(silence(&mut talk, &mut now, false), 20);
}

/// An answer ends a running backoff, and an older wait of the edge.
#[test]
fn an_answer_ends_what_held_that_submission() {
    let mut talk = linked();
    talk.submitted(A, X, 10, 0);
    assert!(!talk.may_go(A, X, 120));
    heard(&mut talk, A, X, Status::Accepted(1), 121);
    assert!(talk.may_go(A, X, 121));
    hears_wait(
        &mut talk,
        X,
        Status::NotYet(600),
        Wait::Submission(721),
        121,
    );
    heard(&mut talk, A, X, Status::Accepted(1), 122);
    assert!(talk.may_go(A, X, 122));
    // A `Send` is not such an answer.
    hears_wait(
        &mut talk,
        X,
        Status::NotYet(600),
        Wait::Submission(722),
        122,
    );
    heard(&mut talk, A, X, LATE, 123);
    assert!(!talk.may_go(A, X, 123));
}

#[test]
fn keep_only_drops_the_others_of_that_account() {
    let mut talk = linked();
    for (account, id) in [(A, X), (A, Y), (B, X), (B, Y)] {
        talk.judged(
            account,
            id,
            Status::NotYet(9),
            None,
            Some(Wait::Submission(NOW + 9)),
            NOW,
        );
    }
    talk.keep_only(A, &[Y]);
    assert_eq!(talk.held.len(), 3);
    assert!(talk.may_go(A, X, NOW));
    assert!(!talk.may_go(A, Y, NOW));
    assert!(!talk.may_go(B, X, NOW));
    assert!(!talk.may_go(B, Y, NOW));
    // The wait of an account is one for each account at most, and stays.
    hears_wait(&mut talk, X, Status::Later(9), Wait::Account(NOW + 9), NOW);
    talk.keep_only(A, &[]);
    assert_eq!(talk.account_from(A), NOW + 9);
}

/// What the walk remembers beside the value under test.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Seen {
    talk: Talk,
    now: u64,
    store: bool,
    /// The last `submitted`: its account, its `ask`, and the bytes that went for it.
    last: Option<(AccountId, u64, u32)>,
    /// What `next_do` gave and was not yet written.
    handed: Option<Do>,
}

const SIZE: u32 = 70_000;
const STEPS: usize = 16;

fn step(seen: &Seen, which: usize) -> Seen {
    let mut next = seen.clone();
    let now = next.now;
    let asked = next.last.map_or(0, |last| last.1);
    match which {
        0 => {
            next.talk.link_lost();
            next.store = false;
            next.handed = None;
        }
        1 => {
            next.talk.store_heard();
            next.store = true;
            next.handed = None;
        }
        2 | 3 => {
            let account = if which == 2 { A } else { B };
            if next.talk.may_go(account, X, now) {
                let ask = next.talk.submitted(account, X, SIZE, now);
                assert!(ask > asked, "an ask used twice");
                next.last = Some((account, ask, 0));
                next.handed = None;
            }
        }
        // A `Send` with the newest `ask`, or with the one before it.
        4..=7 => {
            let account = if which.is_multiple_of(2) { A } else { B };
            let ask = asked - u64::from(which >= 6 && asked > 0);
            if hear_send(&mut next.talk, account, X, ask, now) {
                assert!(next.store && ask == asked, "a body for an old `ask`");
            }
        }
        8 => heard(&mut next.talk, A, X, Status::Accepted(1), now),
        9 => heard(&mut next.talk, B, X, Status::Refused, now),
        10 => {
            let handed = next.talk.next_do(now);
            if let Some(Do::Piece { .. }) = handed {
                assert!(next.store, "a piece before `store_heard`");
                let open = next.talk.open.as_ref().unwrap();
                let (account, ask, _) = next.last.unwrap();
                assert!(
                    open.account == account && open.ask == ask,
                    "not the last `submitted`"
                );
            }
            next.handed = handed;
        }
        11 => {
            next.talk.wrote(now);
            if let (Some(Do::Piece { len }), Some((_, _, sent))) =
                (next.handed.take(), &mut next.last)
            {
                *sent += len;
                assert!(*sent <= SIZE, "more than the body");
            }
        }
        12 => next.now += 5,
        13 => next.now += 120,
        14 => next.talk.read_failed(now),
        _ => {
            let account = next.last.map_or(A, |last| last.0);
            next.talk.in_time(account, X, asked, now);
            next.talk
                .judged(account, X, IN_TIME, Some(Reply::SubmitStop), None, now);
        }
    }
    if next.talk.is_open(next.now) {
        let now = next.now;
        assert!(
            !next.talk.may_go(A, X, now) && !next.talk.may_go(B, X, now),
            "two open"
        );
    }
    next
}

/// Every order of up to 10 steps, for one id under two accounts.
#[test]
fn walk_of_status_time_link_and_store_for_one_id_under_two_accounts() {
    let start = Seen {
        talk: Talk::new(),
        now: 0,
        store: false,
        last: None,
        handed: None,
    };
    let mut seen = HashSet::from([start.clone()]);
    let mut front = vec![start];
    for _ in 0..10 {
        let mut new = Vec::new();
        for here in &front {
            for which in 0..STEPS {
                let next = step(here, which);
                if seen.insert(next.clone()) {
                    new.push(next);
                }
            }
        }
        front = new;
    }
    // Far fewer mean that the walk does not get everywhere any more: a whole body went.
    assert!(
        seen.iter()
            .any(|seen| seen.last.is_some_and(|last| last.2 == SIZE))
    );
    assert!(seen.len() > 1_000, "{}", seen.len());
}

/// Of the two constants the one in the `impl` for the type wins, where its bound holds.
#[test]
fn inv_7_the_conversation_has_no_debug_text() {
    use core::fmt::Debug;
    use core::marker::PhantomData;

    struct Shown<T>(PhantomData<T>);
    impl<T: Debug> Shown<T> {
        const DEBUG: bool = true;
    }
    trait Otherwise {
        const DEBUG: bool = false;
    }
    impl<T> Otherwise for Shown<T> {}
    assert_eq!(
        [
            Shown::<Talk>::DEBUG,
            Shown::<Do>::DEBUG,
            Shown::<Open>::DEBUG,
            Shown::<Held>::DEBUG
        ],
        [false; 4]
    );
    // The search itself works.
    assert_eq!([Shown::<u8>::DEBUG], [true]);
}
