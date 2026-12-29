//! What a lost link costs the record that was sent first (SCR-043, sentences 3, 4 and 6).

use core::time::Duration;

use inkfold_evp::{Answer, Offer, Window};

use crate::window::{holding, send_all};
use crate::{SEED, key, ms, s};

fn lose(window: &mut Window, now: Duration) {
    window.link_down(now);
    window.link_up();
}

/// Records 0 and 1 are marked and wait no longer, record 2 is new, and nothing is in flight, at
/// second 10.
fn two_marked() -> Window {
    let mut window = holding(2);
    assert_eq!(send_all(&mut window, s(0)), [0, 1]);
    lose(&mut window, s(0));
    assert_eq!(send_all(&mut window, s(0)), [1]);
    lose(&mut window, s(0));
    assert_eq!(window.offer(key(2)), Offer::Held);
    window
}

#[test]
fn the_record_that_was_sent_first_goes_behind_all_others() {
    let mut window = holding(6);
    assert_eq!(send_all(&mut window, s(0)), [0, 1, 2, 3]);
    lose(&mut window, s(0));
    assert_eq!(send_all(&mut window, s(5)), [1, 2, 3, 4]);
    for n in 1..5 {
        assert_eq!(window.ack(key(n)), Answer::Delivered);
    }
    assert_eq!(send_all(&mut window, s(5)), [5, 0]);
}

#[test]
fn a_record_with_an_answer_does_not_take_the_step() {
    let mut window = holding(4);
    assert_eq!(send_all(&mut window, s(0)), [0, 1, 2, 3]);
    assert_eq!(window.ack(key(0)), Answer::Delivered);
    lose(&mut window, s(0));
    assert_eq!(send_all(&mut window, s(0)), [2, 3]);
    assert_eq!(send_all(&mut window, s(5)), [1]);
}

#[test]
fn a_record_offered_after_the_loss_goes_behind_the_one_that_took_the_step() {
    let mut window = Window::new(3, SEED);
    assert_eq!(window.offer(key(0)), Offer::Held);
    window.link_up();
    assert_eq!(send_all(&mut window, s(0)), [0]);
    lose(&mut window, s(0));
    assert_eq!(window.offer(key(1)), Offer::Held);
    assert_eq!(window.offer(key(2)), Offer::Held);
    assert_eq!(
        window.send(s(0)).map(|k| k == key(1)),
        Some(true),
        "0 waits"
    );
    assert_eq!(send_all(&mut window, s(5)), [0, 2], "0 waits no longer");
}

#[test]
fn a_record_that_was_sent_again_counts_by_its_last_send() {
    let mut window = holding(2);
    assert_eq!(send_all(&mut window, s(0)), [0, 1]);
    assert_eq!(window.nack(key(0), 0, s(0)), Answer::WaitsAgain);
    assert_eq!(send_all(&mut window, s(5)), [0]);
    lose(&mut window, s(5));
    assert_eq!(send_all(&mut window, s(5)), [0], "1 was sent before it");
}

#[test]
fn a_loss_with_nothing_in_flight_costs_nothing() {
    let mut window = holding(1);
    lose(&mut window, s(0));
    assert_eq!(send_all(&mut window, s(0)), [0]);
}

/// The window cannot tell who ended a link: the edge that closes one itself makes the same call.
#[test]
fn a_link_that_the_edge_closes_itself_is_a_lost_one() {
    let mut window = holding(2);
    assert_eq!(send_all(&mut window, s(0)), [0, 1]);
    window.link_down(s(100)); // no byte for 100 s: the edge gave up
    window.link_down(s(101)); // and then the connection reports its end
    window.link_up();
    assert_eq!(send_all(&mut window, s(101)), [1]);
    assert_eq!(
        send_all(&mut window, s(105)),
        [0],
        "one loss, from second 100"
    );
}

#[test]
fn a_marked_record_waits_for_the_other_marked_one_and_an_unmarked_one_does_not() {
    let mut window = two_marked();
    assert_eq!(send_all(&mut window, s(10)), [0, 2]);
    assert_eq!(window.next_send(s(100_000)), None, "the body of 0 is going");
    assert!(window.send(s(100_000)).is_none());

    window.body_sent(key(0), s(100_020));
    assert_eq!(window.next_send(s(100_020)), Some(s(100_620)));
    assert!(window.send(ms(100_619_999)).is_none());
    assert_eq!(send_all(&mut window, s(100_620)), [1]);
}

#[test]
fn a_marked_record_waits_for_every_other_marked_one() {
    let mut window = holding(3);
    assert_eq!(send_all(&mut window, s(0)), [0, 1, 2]);
    lose(&mut window, s(0));
    assert_eq!(send_all(&mut window, s(0)), [1, 2]);
    lose(&mut window, s(0));
    assert_eq!(send_all(&mut window, s(0)), [2]);
    lose(&mut window, s(0));

    assert_eq!(send_all(&mut window, s(10)), [0]);
    window.body_sent(key(0), s(10));
    assert_eq!(send_all(&mut window, s(610)), [1]);
    assert_eq!(window.next_send(s(610)), None, "the body of 1 is going");
    window.body_sent(key(1), s(620));
    assert_eq!(window.next_send(s(620)), Some(s(1_220)), "the later one");
    assert_eq!(send_all(&mut window, s(1_220)), [2]);
}

#[test]
fn the_last_byte_counts_once_and_only_for_a_record_in_flight() {
    let mut window = two_marked();
    window.body_sent(key(0), s(10)); // waiting
    window.body_sent(key(9), s(10)); // unknown
    assert_eq!(send_all(&mut window, s(10)), [0, 2]);
    window.body_sent(key(1), s(10)); // waiting
    window.body_sent(key(2), s(10)); // in flight, but not marked
    assert_eq!(
        window.next_send(s(10)),
        None,
        "the body of 0 is still going"
    );
    window.body_sent(key(0), s(20));
    window.body_sent(key(0), s(30));
    assert_eq!(window.next_send(s(30)), Some(s(620)));
}

#[test]
fn the_last_byte_moves_the_time_on_and_an_earlier_time_counts_as_the_last_one() {
    let mut window = two_marked();
    assert_eq!(send_all(&mut window, s(10)), [0, 2]);
    window.body_sent(key(0), s(3));
    assert_eq!(window.next_send(s(0)), Some(s(610)));
    window.body_sent(key(2), s(50));
    assert_eq!(window.nack(key(2), 0, s(0)), Answer::WaitsAgain);
    assert_eq!(window.next_send(s(0)), Some(s(55)));
}

#[test]
fn an_ack_lets_the_next_marked_record_go_at_once() {
    let mut window = two_marked();
    assert_eq!(send_all(&mut window, s(10)), [0, 2]);
    assert_eq!(window.ack(key(0)), Answer::Delivered);
    assert_eq!(window.next_send(s(10)), Some(s(10)));
    assert_eq!(send_all(&mut window, s(10)), [1]);
}

#[test]
fn a_nack_leaves_the_mark() {
    let mut window = two_marked();
    assert_eq!(send_all(&mut window, s(10)), [0, 2]);
    assert_eq!(window.nack(key(0), 0, s(10)), Answer::WaitsAgain);
    assert_eq!(send_all(&mut window, s(10)), [1], "0 is not in flight now");
    let now = s(1_000);
    assert_eq!(
        window.next_send(now),
        None,
        "0 is still marked, and so is 1"
    );
    assert!(window.send(now).is_none());
}

#[test]
fn a_delivered_record_that_is_offered_again_has_no_mark_and_no_steps() {
    let mut window = two_marked();
    assert_eq!(send_all(&mut window, s(10)), [0, 2]);
    assert_eq!(window.ack(key(0)), Answer::Delivered);
    assert_eq!(send_all(&mut window, s(10)), [1]);
    assert_eq!(window.offer(key(0)), Offer::Held);
    assert_eq!(
        send_all(&mut window, s(10)),
        [0],
        "beside 1, which is marked"
    );
    assert_eq!(window.nack(key(0), 0, s(10)), Answer::WaitsAgain);
    assert_eq!(window.next_send(s(10)), Some(s(15)), "the first step");
}

/// The waits of one record after each of `losses` lost links, in milliseconds.
fn waits(seed: u64, losses: usize) -> Vec<u128> {
    let mut window = Window::new(1, seed);
    assert_eq!(window.offer(key(0)), Offer::Held);
    let mut now = Duration::ZERO;
    let mut waits = Vec::new();
    for _ in 0..losses {
        window.link_up();
        assert_eq!(send_all(&mut window, now), [0]);
        window.link_down(now);
        window.link_up();
        let Some(next) = window.next_send(now) else {
            unreachable!("it waits")
        };
        waits.push(next.saturating_sub(now).as_millis());
        now = next;
    }
    waits
}

#[test]
fn after_a_loss_a_record_waits_from_half_of_its_step_to_the_whole() {
    let steps = [5, 10, 20, 40, 80, 160, 320, 600, 600].map(|step| step * 1_000);
    for seed in 0..200 {
        for (wait, step) in waits(seed, 9).into_iter().zip(steps) {
            assert!((step / 2..=step).contains(&wait), "{wait} for {step}");
        }
    }
}

/// The published first outputs of `SplitMix64` for the seed 0 start with e220a8397b1dcdaf; the waits were
/// worked out from them outside this crate.
#[test]
fn the_random_waits_are_those_of_splitmix64() {
    assert_eq!(
        waits(0, 8),
        [
            3_384, 8_159, 11_151, 33_270, 57_320, 86_789, 308_630, 433_544
        ]
    );
}

#[test]
fn the_random_waits_are_spread_evenly_and_drawn_anew() {
    assert_eq!(waits(SEED, 50), waits(SEED, 50), "one seed, the same waits");
    assert_ne!(waits(1, 50), waits(2, 50));
    // From the 8th loss on, the step is 600 s and the wait 300 to 600 s.
    let late = &waits(SEED, 4_007)[7..];
    assert!(late.windows(2).all(|two| two[0] != two[1]));
    for quarter in 0..4 {
        let from = 300_000 + 75_000 * quarter;
        let count = late
            .iter()
            .filter(|w| (from..from + 75_000).contains(*w))
            .count();
        assert!(
            (850..1_150).contains(&count),
            "{count} of 4,000 in quarter {quarter}"
        );
    }
}

#[test]
fn a_nack_after_a_loss_waits_its_step_in_full() {
    let mut window = holding(1);
    assert_eq!(send_all(&mut window, s(0)), [0]);
    lose(&mut window, s(0));
    assert_eq!(send_all(&mut window, s(5)), [0]);
    assert_eq!(window.nack(key(0), 0, s(5)), Answer::WaitsAgain);
    assert_eq!(window.next_send(s(5)), Some(s(15)));
}

#[test]
fn the_time_after_a_loss_does_not_overflow() {
    let mut window = holding(3);
    assert_eq!(send_all(&mut window, Duration::MAX), [0, 1, 2]);
    window.body_sent(key(0), Duration::MAX);
    lose(&mut window, Duration::MAX);
    assert_eq!(window.len(), 3);
}

#[test]
fn the_ten_minutes_after_the_last_byte_do_not_overflow() {
    let mut window = two_marked();
    assert_eq!(send_all(&mut window, s(10)), [0, 2]);
    let late = s(u64::MAX - 1);
    window.body_sent(key(0), late);
    assert_eq!(window.next_send(late), None, "1 is held back for ever");
    assert!(window.send(late).is_none());
}

#[test]
fn a_loss_moves_the_time_on_and_an_earlier_time_counts_as_the_last_one() {
    let mut window = holding(2);
    assert_eq!(send_all(&mut window, s(1_000)), [0, 1]);
    lose(&mut window, s(3));
    assert_eq!(send_all(&mut window, s(1_000)), [1]);
    assert!(
        window.send(ms(1_002_499)).is_none(),
        "0 waits from 1,000 s on"
    );
    assert_eq!(send_all(&mut window, s(1_005)), [0]);

    lose(&mut window, s(2_000)); // 1 was sent first, so 0 may go at once
    assert_eq!(window.next_send(s(0)), Some(s(2_000)));
}
