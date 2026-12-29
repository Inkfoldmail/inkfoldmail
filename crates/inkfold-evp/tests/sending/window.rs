//! Each row of the card's table, and each sentence on `Nack` and on time.

use core::time::Duration;

use inkfold_evp::{Answer, IN_FLIGHT, Offer, Window};

use crate::{SEED, key, ms, s};

/// A window with the link up that holds the records `0..records`, and has room for as many again.
pub fn holding(records: u8) -> Window {
    let mut window = Window::new(2 * usize::from(records), SEED);
    for n in 0..records {
        assert_eq!(window.offer(key(n)), Offer::Held);
    }
    window.link_up();
    window
}

/// Everything that may go at `now`, by number.
pub fn send_all(window: &mut Window, now: Duration) -> Vec<u8> {
    let mut sent = Vec::new();
    while let Some(record) = window.send(now) {
        sent.extend((0..=u8::MAX).find(|n| key(*n) == record));
    }
    sent
}

#[test]
fn a_full_window_takes_nothing_more_until_a_record_is_delivered() {
    let mut window = Window::new(2, SEED);
    assert!(window.is_empty());
    assert_eq!(window.offer(key(0)), Offer::Held);
    assert_eq!(window.offer(key(1)), Offer::Held);
    assert!(!window.is_empty());
    assert_eq!(window.offer(key(2)), Offer::Full);
    assert_eq!(window.len(), 2);
    window.link_up();
    assert_eq!(send_all(&mut window, s(0)), [0, 1]);
    assert_eq!(
        window.offer(key(2)),
        Offer::Full,
        "a record in flight keeps its room"
    );
    assert_eq!(window.ack(key(0)), Answer::Delivered);
    assert_eq!(window.offer(key(2)), Offer::Held);
}

#[test]
fn a_window_without_room_holds_nothing() {
    assert_eq!(Window::new(0, SEED).offer(key(0)), Offer::Full);
}

#[test]
fn the_largest_capacity_reserves_nothing_up_front() {
    assert_eq!(Window::new(usize::MAX, SEED).offer(key(0)), Offer::Held);
}

#[test]
fn a_record_that_is_there_already_is_not_held_twice() {
    let mut window = Window::new(1, SEED);
    assert_eq!(window.offer(key(0)), Offer::Held);
    assert_eq!(
        window.offer(key(0)),
        Offer::AlreadyHeld,
        "waiting, in a full window"
    );
    window.link_up();
    assert_eq!(send_all(&mut window, s(0)), [0]);
    assert_eq!(window.offer(key(0)), Offer::AlreadyHeld, "in flight");
    assert_eq!(window.len(), 1);
    assert!(window.send(s(0)).is_none());
}

#[test]
fn the_4th_record_goes_and_the_5th_waits_for_an_answer() {
    let mut window = holding(6);
    assert_eq!(IN_FLIGHT, 4);
    assert_eq!(
        send_all(&mut window, s(0)),
        [0, 1, 2, 3],
        "the oldest offer first"
    );
    assert!(
        window.send(s(1_000_000)).is_none(),
        "no timer ends the wait for an Ack"
    );
    assert_eq!(window.ack(key(2)), Answer::Delivered);
    assert_eq!(send_all(&mut window, s(1_000_000)), [4]);
    assert_eq!(window.nack(key(0), 60, s(1_000_000)), Answer::WaitsAgain);
    assert_eq!(send_all(&mut window, s(1_000_000)), [5]);
}

#[test]
fn nothing_goes_while_the_link_is_down() {
    let mut window = Window::new(1, SEED);
    assert_eq!(window.offer(key(0)), Offer::Held);
    assert!(window.send(s(0)).is_none(), "a new window has no link yet");
    window.link_up();
    window.link_down(s(0));
    assert!(window.send(s(0)).is_none());
    window.link_up();
    assert_eq!(send_all(&mut window, s(0)), [0]);
}

#[test]
fn an_answer_for_a_record_that_is_not_in_flight_changes_nothing() {
    let mut window = holding(1);
    let refused = |window: &mut Window, n| {
        assert_eq!(window.ack(key(n)), Answer::NotInFlight);
        assert_eq!(window.nack(key(n), 600, s(0)), Answer::NotInFlight);
        assert_eq!(window.len(), 1);
    };
    refused(&mut window, 1); // unknown
    refused(&mut window, 0); // never sent
    assert_eq!(send_all(&mut window, s(0)), [0]);
    refused(&mut window, 1); // unknown, with another one in flight
    window.link_down(s(0));
    refused(&mut window, 0); // waiting again
    window.link_up();
    assert!(window.send(ms(2_499)).is_none());
    assert_eq!(send_all(&mut window, s(5)), [0]);
    assert_eq!(window.ack(key(0)), Answer::Delivered);
    assert_eq!(window.ack(key(0)), Answer::NotInFlight, "a repeat");
    assert!(window.is_empty());
}

#[test]
fn a_lost_link_frees_the_places_and_only_the_first_one_sent_waits() {
    let mut window = holding(5);
    assert_eq!(send_all(&mut window, s(7)), [0, 1, 2, 3]);
    window.link_down(s(7));
    assert_eq!(window.len(), 5);
    window.link_up();
    let again = send_all(&mut window, s(7));
    assert_eq!(again, [1, 2, 3, 4], "all but the first one sent");
    assert_eq!(window.ack(key(1)), Answer::Delivered);
    assert!(window.send(ms(9_499)).is_none(), "half of 5 s is the least");
    assert_eq!(send_all(&mut window, s(12)), [0], "5 s is the most");
}

#[test]
fn a_link_that_is_reported_up_twice_counts_the_old_one_as_lost() {
    let mut window = holding(5);
    assert_eq!(send_all(&mut window, s(9)), [0, 1, 2, 3]);
    window.link_up();
    assert_eq!(window.len(), 5, "in the window, but the old link is lost");
    assert_eq!(send_all(&mut window, s(9)), [1, 2, 3, 4]);
    assert_eq!(window.ack(key(1)), Answer::Delivered);
    assert!(
        window.send(ms(11_499)).is_none(),
        "counted from the last time"
    );
    assert_eq!(send_all(&mut window, s(14)), [0]);
}

#[test]
fn a_nack_waits_as_long_as_the_vault_asks() {
    let mut window = holding(1);
    assert_eq!(send_all(&mut window, s(100)), [0]);
    assert_eq!(window.nack(key(0), 90, s(110)), Answer::WaitsAgain);
    assert_eq!(window.next_send(s(0)), Some(s(200)));
    assert!(window.send(Duration::new(199, 999_999_999)).is_none());
    assert_eq!(send_all(&mut window, s(200)), [0]);
}

#[test]
fn a_nack_waits_no_less_than_the_records_own_backoff() {
    let mut window = holding(1);
    let mut now = s(0);
    for wait in [5, 10, 20, 40, 80, 160, 320, 600, 600] {
        assert_eq!(send_all(&mut window, now), [0]);
        assert_eq!(window.nack(key(0), 0, now), Answer::WaitsAgain);
        now += s(wait);
        assert_eq!(window.next_send(s(0)), Some(now));
    }
}

#[test]
fn a_nack_with_a_long_wait_is_one_step_of_the_backoff_too() {
    let mut window = holding(1);
    assert_eq!(send_all(&mut window, s(0)), [0]);
    assert_eq!(window.nack(key(0), 1_000, s(0)), Answer::WaitsAgain);
    assert_eq!(send_all(&mut window, s(1_000)), [0]);
    assert_eq!(window.nack(key(0), 0, s(1_000)), Answer::WaitsAgain);
    assert_eq!(window.next_send(s(0)), Some(s(1_010)));
}

#[test]
fn a_record_that_waits_after_a_nack_holds_back_no_other() {
    let mut window = holding(2);
    assert_eq!(send_all(&mut window, s(0)), [0, 1]);
    assert_eq!(window.nack(key(0), 0, s(0)), Answer::WaitsAgain);
    assert_eq!(window.nack(key(1), 0, s(1)), Answer::WaitsAgain);
    assert_eq!(window.offer(key(2)), Offer::Held);
    assert_eq!(send_all(&mut window, s(4)), [2]);
    assert_eq!(
        window.next_send(s(0)),
        Some(s(5)),
        "the earliest of the two"
    );
    assert_eq!(
        send_all(&mut window, s(5)),
        [0],
        "the backoff belongs to the record"
    );
    assert_eq!(send_all(&mut window, s(6)), [1]);
}

#[test]
fn a_lost_link_keeps_the_steps_and_the_wait_of_a_refused_record() {
    let mut window = holding(3);
    assert_eq!(send_all(&mut window, s(0)), [0, 1, 2]);
    assert_eq!(window.nack(key(1), 0, s(0)), Answer::WaitsAgain);
    window.link_down(s(0));
    window.link_up();
    let again = send_all(&mut window, s(0));
    assert_eq!(again, [2], "0 waits for the loss and 1 for its Nack");
    assert!(window.send(ms(2_499)).is_none());
    assert_eq!(send_all(&mut window, s(5)), [1, 0]);
    assert_eq!(window.ack(key(2)), Answer::Delivered);

    window.link_down(s(5));
    window.link_up();
    assert_eq!(send_all(&mut window, s(5)), [0]);
    assert_eq!(window.ack(key(0)), Answer::Delivered);
    assert!(
        window.send(ms(9_999)).is_none(),
        "the loss is the second step"
    );
    assert_eq!(send_all(&mut window, s(15)), [1]);
    assert_eq!(window.nack(key(1), 0, s(15)), Answer::WaitsAgain);
    assert_eq!(window.next_send(s(15)), Some(s(35)), "the third step");
}

#[test]
fn next_send_is_none_when_only_an_event_can_let_a_record_go() {
    let mut window = Window::new(5, SEED);
    window.link_up();
    assert_eq!(window.next_send(s(0)), None, "empty");
    for n in 0..5 {
        assert_eq!(window.offer(key(n)), Offer::Held);
    }
    window.link_down(s(0));
    assert_eq!(window.next_send(s(0)), None, "the link is down");
    window.link_up();
    assert_eq!(send_all(&mut window, s(9)), [0, 1, 2, 3]);
    assert_eq!(window.next_send(s(0)), None, "four in flight");
    assert_eq!(window.ack(key(0)), Answer::Delivered);
    assert_eq!(
        window.next_send(s(0)),
        Some(s(9)),
        "at once, and the time does not go back"
    );
    assert_eq!(
        window.next_send(s(12)),
        Some(s(12)),
        "a time that has passed is now"
    );
    assert_eq!(send_all(&mut window, s(12)), [4]);
    assert_eq!(window.ack(key(1)), Answer::Delivered);
    assert_eq!(window.next_send(s(0)), None, "none is waiting");
}

#[test]
fn the_longest_wait_a_nack_can_ask_for_is_taken_as_sent() {
    let mut window = holding(1);
    assert_eq!(send_all(&mut window, s(1)), [0]);
    assert_eq!(window.nack(key(0), u32::MAX, s(1)), Answer::WaitsAgain);
    assert_eq!(window.next_send(s(0)), Some(s(4_294_967_296)));
}

#[test]
fn an_earlier_time_counts_as_the_last_one() {
    let mut window = holding(1);
    assert_eq!(send_all(&mut window, s(100)), [0]);
    assert_eq!(window.nack(key(0), 0, s(40)), Answer::WaitsAgain);
    assert_eq!(window.next_send(s(0)), Some(s(105)));
    assert!(window.send(s(104)).is_none());
    assert!(window.send(s(0)).is_none());
    assert_eq!(send_all(&mut window, s(105)), [0]);
    assert_eq!(
        window.nack(key(0), 0, s(200)),
        Answer::WaitsAgain,
        "a Nack moves the time on too"
    );
    assert!(window.send(s(209)).is_none());
    assert_eq!(send_all(&mut window, s(210)), [0]);
}

#[test]
fn the_time_after_a_nack_does_not_overflow() {
    let mut window = holding(1);
    assert_eq!(send_all(&mut window, Duration::MAX), [0]);
    assert_eq!(
        window.nack(key(0), u32::MAX, Duration::MAX),
        Answer::WaitsAgain
    );
    assert_eq!(window.next_send(Duration::MAX), Some(Duration::MAX));
}

/// SCR-043, the edge's duty 5. A step comes from a `Nack` or from a lost link.
#[test]
fn a_record_may_be_bad_from_its_eighth_step_until_it_is_delivered() {
    for lost in [false, true] {
        let mut window = holding(2);
        let mut now = s(0);
        assert!(window.send(now) == Some(key(0)));
        assert!(window.send(now) == Some(key(1)));
        assert_eq!(window.ack(key(1)), Answer::Delivered);
        for step in 1..=10 {
            if lost {
                window.link_down(now);
                window.link_up();
            } else {
                assert_eq!(window.nack(key(0), 0, now), Answer::WaitsAgain);
            }
            assert_eq!(window.may_be_bad(), usize::from(step >= 8), "{step}");
            now += s(600);
            assert!(window.send(now) == Some(key(0)));
            assert_eq!(window.may_be_bad(), usize::from(step >= 8), "{step}");
        }
        assert_eq!(window.ack(key(0)), Answer::Delivered);
        assert_eq!(window.may_be_bad(), 0);
    }
}

/// A long `retry_after_s` is the vault's wish, and no step of the record.
#[test]
fn a_record_that_the_vault_wants_later_is_not_a_bad_one() {
    let mut window = holding(3);
    assert_eq!(send_all(&mut window, s(0)), [0, 1, 2]);
    assert_eq!(window.nack(key(0), 86_400, s(0)), Answer::WaitsAgain);
    assert_eq!(window.may_be_bad(), 0);
}
