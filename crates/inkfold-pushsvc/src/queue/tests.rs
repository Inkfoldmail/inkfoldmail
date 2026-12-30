use super::*;

mod model;

/// The caller's clock has been running for a while.
const START: Duration = Duration::from_hours(5);
const JUST: Duration = Duration::from_nanos(1);
const GAP: Duration = Duration::from_secs(10);
const DAY: Duration = Duration::from_hours(24);

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn just_before(time: Duration) -> Duration {
    time.checked_sub(JUST).unwrap()
}

fn device(n: u16) -> Device {
    let mut id = [0; 16];
    id[..2].copy_from_slice(&n.to_be_bytes());
    ([1; 16], id)
}

fn handle(n: u8) -> Handle {
    Handle::new(&[n; 32])
}

fn queue() -> Queue {
    Queue::new(Settings::default()).unwrap()
}

/// A queue where the device 1 has news with handle 1 since `START`.
fn with_news() -> Queue {
    let mut queue = queue();
    queue.news(device(1), handle(1), START).unwrap();
    queue
}

/// Everything that is due.
fn due(queue: &mut Queue, now: Duration) -> Vec<Push> {
    queue.due(now, usize::MAX).pushes
}

/// The only push that is due.
fn one(queue: &mut Queue, now: Duration) -> Push {
    let mut pushes = due(queue, now);
    assert_eq!(pushes.len(), 1);
    pushes.pop().unwrap()
}

/// The answer to a push, without a spread and with nothing to do for the caller.
fn answered(queue: &mut Queue, push: Push, answer: Answer, now: Duration) {
    assert_eq!(queue.answered(push, answer, 0, now), Next::Nothing);
}

fn nothing_due(queue: &mut Queue, now: Duration) {
    assert_eq!(due(queue, now).len(), 0);
}

/// Nothing is due before `at`, the queue says so, and then one push is.
fn one_at(queue: &mut Queue, now: Duration, at: Duration) -> Push {
    let early = queue.due(now, usize::MAX);
    assert_eq!(early.pushes.len(), 0);
    assert_eq!(early.again, Some(at.checked_sub(now).unwrap()));
    nothing_due(queue, just_before(at));
    one(queue, at)
}

#[test]
fn ten_messages_in_a_second_are_one_push() {
    let mut queue = with_news();
    for n in 1..10 {
        let now = START + Duration::from_millis(n * 100);
        queue.news(device(1), handle(1), now).unwrap();
    }
    let push = one(&mut queue, START + secs(1));
    assert!(push.device == device(1) && push.handle == handle(1));
    assert_eq!(push.ttl, 86_399);
    let after = queue.due(START + secs(2), usize::MAX);
    assert!(after.pushes.is_empty() && after.again.is_none());
}

#[test]
fn news_during_a_push_makes_one_more_after_the_gap() {
    let mut queue = with_news();
    let push = one(&mut queue, START);
    queue.news(device(1), handle(1), START + secs(1)).unwrap();
    queue.news(device(1), handle(1), START + secs(2)).unwrap();
    // Not while the first one is under way, however long that takes.
    nothing_due(&mut queue, START + secs(20));
    let now = START + secs(21);
    let next = queue.answered(push, Answer::Accepted, 0, now);
    assert_eq!(next, Next::Nothing);
    let push = one_at(&mut queue, now, now + GAP);
    assert_eq!(push.ttl, 86_400 - 30);
}

#[test]
fn the_gap_also_holds_for_news_after_the_push() {
    let mut queue = with_news();
    let push = one(&mut queue, START);
    answered(&mut queue, push, Answer::Accepted, START + secs(1));
    queue.news(device(1), handle(1), START + secs(4)).unwrap();
    one_at(&mut queue, START + secs(4), START + secs(11));
}

#[test]
fn the_gap_counts_from_the_start_of_a_push_that_failed() {
    let mut queue = with_news();
    let push = one(&mut queue, START);
    answered(&mut queue, push, Answer::Fault, START + secs(1));
    // The backoff ends at 6 s.
    one_at(&mut queue, START + secs(1), START + GAP);
}

#[test]
fn bind_sends_ttl_0_and_then_nothing_more() {
    let mut queue = queue();
    queue.bind(device(1), handle(1), START).unwrap();
    let push = one(&mut queue, START);
    assert_eq!(push.ttl, 0);
    answered(&mut queue, push, Answer::Accepted, START);
    nothing_due(&mut queue, START + GAP);
}

#[test]
fn bind_and_news_are_one_push_with_a_ttl_in_either_order() {
    for bind_first in [true, false] {
        let mut queue = queue();
        if bind_first {
            queue.bind(device(1), handle(1), START).unwrap();
        }
        queue.news(device(1), handle(1), START).unwrap();
        if !bind_first {
            queue.bind(device(1), handle(1), START).unwrap();
        }
        let push = one(&mut queue, START);
        assert_eq!(push.ttl, 86_400);
        answered(&mut queue, push, Answer::Accepted, START);
        nothing_due(&mut queue, START + GAP);
    }
}

#[test]
fn an_accepted_push_has_bound_the_handle_of_a_bind_that_came_meanwhile() {
    let mut queue = with_news();
    let push = one(&mut queue, START);
    queue.bind(device(1), handle(1), START).unwrap();
    answered(&mut queue, push, Answer::Accepted, START);
    nothing_due(&mut queue, START + GAP);
}

#[test]
fn a_failed_bind_goes_out_again_with_ttl_0() {
    let mut queue = queue();
    queue.bind(device(1), handle(1), START).unwrap();
    let push = one(&mut queue, START);
    answered(&mut queue, push, Answer::NoConnection, START);
    assert_eq!(one(&mut queue, START + GAP).ttl, 0);
}

#[test]
fn news_ends_when_no_whole_second_of_24_hours_is_left() {
    let last = START + secs(86_399);
    assert_eq!(one(&mut with_news(), last).ttl, 1);
    nothing_due(&mut with_news(), last + JUST);
    // The first event counts, not the last.
    let mut queue = with_news();
    queue.news(device(1), handle(1), START + secs(60)).unwrap();
    nothing_due(&mut queue, last + JUST);
}

#[test]
fn a_bind_ends_after_24_hours() {
    let bound = || {
        let mut queue = queue();
        queue.bind(device(1), handle(1), START).unwrap();
        queue
    };
    assert_eq!(one(&mut bound(), just_before(START + DAY)).ttl, 0);
    nothing_due(&mut bound(), START + DAY);
}

#[test]
fn a_bind_outlives_the_older_news_beside_it() {
    let mut queue = with_news();
    queue.bind(device(1), handle(1), START + secs(60)).unwrap();
    assert_eq!(one(&mut queue, START + DAY).ttl, 0);
}

#[test]
fn a_bind_for_a_new_handle_has_an_age_of_its_own() {
    for under_way in [false, true] {
        let mut queue = queue();
        queue.bind(device(1), handle(1), START).unwrap();
        if under_way {
            one(&mut queue, START);
        }
        queue.bind(device(1), handle(2), START + secs(60)).unwrap();
        let push = one(&mut queue, START + DAY);
        assert!(push.handle == handle(2) && push.ttl == 0);
    }
}

#[test]
fn news_never_replaces_a_handle_whose_bind_was_not_accepted() {
    for under_way in [false, true] {
        let mut queue = queue();
        queue.bind(device(1), handle(2), START).unwrap();
        let push = under_way.then(|| one(&mut queue, START));
        // A delivery that read the store before the `set`.
        queue.news(device(1), handle(1), START + secs(1)).unwrap();
        if let Some(push) = push {
            answered(&mut queue, push, Answer::NoAnswer, START + secs(1));
        }
        let push = one(&mut queue, START + GAP);
        assert!(push.handle == handle(2) && push.ttl == 86_391);
        answered(&mut queue, push, Answer::Accepted, START + GAP);
        // The handle is bound now, so another one in the store is a newer one.
        queue.news(device(1), handle(3), START + GAP).unwrap();
        assert!(one(&mut queue, START + GAP * 2).handle == handle(3));
    }
}

#[test]
fn a_bind_keeps_its_handle_for_24_hours_and_no_longer() {
    for (at, expected) in [(just_before(START + DAY), 2), (START + DAY, 1)] {
        let mut queue = queue();
        queue.bind(device(1), handle(2), START).unwrap();
        queue.news(device(1), handle(1), at).unwrap();
        assert!(one(&mut queue, at).handle == handle(expected));
    }
}

#[test]
fn retry_after_is_kept_when_the_life_is_shorter() {
    let settings = Settings {
        life: secs(60),
        ..Settings::default()
    };
    let after = Some(secs(3_600));
    for answer in [Answer::Later(after), Answer::HandleLimit(after)] {
        let mut queue = Queue::new(settings).unwrap();
        queue.news(device(1), handle(1), START).unwrap();
        let push = one(&mut queue, START);
        answered(&mut queue, push, answer, START);
        let late = START + secs(3_590);
        queue.news(device(1), handle(1), late).unwrap();
        one_at(&mut queue, late, START + secs(3_600));
    }
}

#[test]
fn news_after_an_entry_that_is_too_old_starts_a_new_one() {
    let mut queue = with_news();
    queue.news(device(1), handle(1), START + DAY).unwrap();
    assert_eq!(one(&mut queue, START + DAY).ttl, 86_400);

    // The same when the old one is under way and fails.
    let mut queue = with_news();
    let push = one(&mut queue, START);
    queue.news(device(1), handle(1), START + secs(60)).unwrap();
    answered(&mut queue, push, Answer::NoAnswer, START + DAY);
    assert_eq!(one(&mut queue, START + DAY + secs(5)).ttl, 86_400 - 86_345);
}

/// The waits after one failure and the next, until `count`.
fn waits(count: usize, answer: Answer, spread: u16) -> Vec<Duration> {
    let mut queue = queue();
    let mut now = START;
    (0..count)
        .map(|n| {
            // One device more each time, so that there is always one that is not in its gap.
            let device = device(u16::try_from(n).unwrap());
            queue.news(device, handle(1), now).unwrap();
            let push = queue.due(now, 1).pushes.pop().unwrap();
            let next = queue.answered(push, answer, spread, now);
            assert_eq!(next, Next::Nothing);
            queue.news(self::device(999), handle(1), now).unwrap();
            let wait = queue.due(now, 0).again.unwrap();
            nothing_due(&mut queue, just_before(now + wait));
            now += wait;
            wait
        })
        .collect()
}

#[test]
fn each_failure_doubles_the_wait_up_to_15_minutes() {
    let steps = [5, 10, 20, 40, 80, 160, 320, 640, 900, 900].map(secs);
    for answer in [
        Answer::Fault,
        Answer::Clock,
        Answer::NoAnswer,
        Answer::NoConnection,
        Answer::Later(None),
        Answer::InstallLimit(None),
    ] {
        assert_eq!(waits(10, answer, 0), steps, "{answer:?}");
    }
    let moved = steps.map(|step| step + step / 4);
    assert_eq!(waits(10, Answer::Fault, u16::MAX), moved);
}

#[test]
fn retry_after_is_kept_and_only_ever_made_longer() {
    let after = |n| Answer::Later(Some(secs(n)));
    assert_eq!(waits(1, after(3_600), 0), [secs(3_600)]);
    assert_eq!(
        waits(1, after(3_600), u16::MAX),
        [secs(3_600) + Duration::from_millis(1_250)]
    );
    // Shorter than the backoff.
    assert_eq!(waits(2, after(6), 0), [secs(6), secs(10)]);
    // A wrong one does not stop the queue for ever.
    assert_eq!(
        waits(1, Answer::InstallLimit(Some(Duration::MAX)), 0),
        [DAY]
    );
}

#[test]
fn an_accepted_push_ends_the_backoff() {
    let mut queue = with_news();
    let push = one(&mut queue, START);
    answered(&mut queue, push, Answer::Fault, START);
    let push = one(&mut queue, START + GAP);
    answered(&mut queue, push, Answer::Accepted, START + GAP);
    queue.news(device(2), handle(2), START + GAP).unwrap();
    let push = one(&mut queue, START + GAP);
    answered(&mut queue, push, Answer::Fault, START + GAP);
    queue.news(device(3), handle(3), START + GAP).unwrap();
    assert_eq!(queue.due(START + GAP, 0).again, Some(secs(5)));
}

#[test]
fn pushes_that_fail_together_are_one_failure() {
    let mut queue = queue();
    for n in 0..4 {
        queue.news(device(n), handle(1), START).unwrap();
    }
    let mut pushes = due(&mut queue, START);
    let late = pushes.pop().unwrap();
    for push in pushes {
        answered(&mut queue, push, Answer::NoAnswer, START + GAP);
    }
    // One from before the failure says nothing about the time after it.
    answered(&mut queue, late, Answer::Accepted, START + GAP);
    let pushes = due(&mut queue, START + secs(15));
    assert_eq!(pushes.len(), 3);
    for push in pushes {
        answered(&mut queue, push, Answer::NoAnswer, START + secs(30));
    }
    assert_eq!(due(&mut queue, just_before(START + secs(40))).len(), 0);
    assert_eq!(due(&mut queue, START + secs(40)).len(), 3);
}

#[test]
fn a_failure_holds_every_device_and_a_handle_limit_holds_one() {
    for (answer, other_waits) in [
        (Answer::Later(Some(secs(60))), true),
        (Answer::HandleLimit(Some(secs(60))), false),
    ] {
        let mut queue = with_news();
        let push = one(&mut queue, START);
        assert_eq!(queue.answered(push, answer, 0, START), Next::Nothing);
        queue.news(device(2), handle(2), START).unwrap();
        assert_eq!(due(&mut queue, START).is_empty(), other_waits);
        let expected = if other_waits { 2 } else { 1 };
        assert_eq!(due(&mut queue, just_before(START + secs(60))).len(), 0);
        assert_eq!(due(&mut queue, START + secs(60)).len(), expected);
    }
}

#[test]
fn a_handle_limit_without_a_time_is_the_gap_and_never_over_24_hours() {
    let mut queue = with_news();
    let push = one(&mut queue, START);
    answered(&mut queue, push, Answer::HandleLimit(None), START + secs(1));
    let push = one_at(&mut queue, START + secs(1), START + secs(11));
    let now = START + secs(11);
    answered(
        &mut queue,
        push,
        Answer::HandleLimit(Some(Duration::MAX)),
        now,
    );
    assert_eq!(queue.due(now, 0).again, Some(DAY));
}

#[test]
fn a_push_that_cannot_succeed_is_dropped_with_one_alert() {
    for answer in [Answer::BadRequest, Answer::BadSignature] {
        let mut queue = with_news();
        let push = one(&mut queue, START);
        assert_eq!(queue.answered(push, answer, 0, START), Next::Alert);
        nothing_due(&mut queue, START + GAP);
        // It holds nobody up, and new mail tries again.
        queue.news(device(1), handle(1), START + GAP).unwrap();
        one(&mut queue, START + GAP);
    }
}

#[test]
fn an_unknown_install_stops_everything_until_it_is_registered() {
    let mut queue = with_news();
    queue.news(device(2), handle(2), START).unwrap();
    let mut pushes = due(&mut queue, START);
    let (late, push) = (pushes.pop().unwrap(), pushes.pop().unwrap());
    let next = queue.answered(push, Answer::UnknownInstall, 0, START);
    assert_eq!(next, Next::Register);
    queue.news(device(3), handle(3), START).unwrap();
    let held = queue.due(START + secs(3_600), usize::MAX);
    assert!(held.pushes.is_empty() && held.again.is_none());

    queue.registered();
    // It was sent before the registration, so it asks for no second one.
    let now = START + secs(3_600);
    let next = queue.answered(late, Answer::UnknownInstall, 0, now);
    assert_eq!(next, Next::Nothing);
    let mut pushes = due(&mut queue, now);
    assert_eq!(pushes.len(), 3);

    // The new registration is lost too: that is said once.
    let mut next = || {
        let push = pushes.pop().unwrap();
        queue.answered(push, Answer::UnknownInstall, 0, now)
    };
    assert_eq!((next(), next()), (Next::Register, Next::Nothing));
}

#[test]
fn a_gone_handle_makes_nothing_until_another_comes_or_the_same_is_set() {
    let gone = || {
        let mut queue = with_news();
        let push = one(&mut queue, START);
        queue.news(device(1), handle(1), START).unwrap();
        assert!(!queue.is_gone(&device(1)));
        let next = queue.answered(push, Answer::Gone, 0, START);
        assert_eq!(next, Next::Nothing);
        assert!(queue.is_gone(&device(1)) && !queue.is_gone(&device(2)));
        // Each delivery brings the handle again.
        let now = START + GAP;
        assert_eq!(queue.news(device(1), handle(1), now), Ok(()));
        nothing_due(&mut queue, now);
        assert!(queue.is_gone(&device(1)));
        queue
    };

    let mut queue = gone();
    queue.news(device(1), handle(2), START + GAP).unwrap();
    assert!(!queue.is_gone(&device(1)));
    let push = one(&mut queue, START + GAP);
    assert!(push.handle == handle(2) && push.ttl == 86_400);

    let mut queue = gone();
    queue.bind(device(1), handle(1), START + GAP).unwrap();
    assert!(!queue.is_gone(&device(1)));
    assert_eq!(one(&mut queue, START + GAP).ttl, 0);
}

#[test]
fn gone_for_a_replaced_handle_is_dropped_and_its_news_goes_to_the_new_one() {
    let mut queue = with_news();
    let push = one(&mut queue, START);
    queue.bind(device(1), handle(2), START + secs(3)).unwrap();
    answered(&mut queue, push, Answer::Gone, START + secs(4));
    assert!(!queue.is_gone(&device(1)));
    let push = one_at(&mut queue, START + secs(4), START + GAP);
    assert!(push.handle == handle(2) && push.ttl == 86_390);
}

#[test]
fn a_new_handle_keeps_the_gap_and_not_the_longer_wait_of_the_old_one() {
    let mut queue = with_news();
    let push = one(&mut queue, START);
    answered(
        &mut queue,
        push,
        Answer::HandleLimit(Some(secs(3_600))),
        START,
    );
    queue.bind(device(1), handle(2), START + secs(60)).unwrap();
    one_at(&mut queue, START + secs(60), START + secs(70));
}

#[test]
fn what_a_late_answer_says_about_the_relay_still_counts() {
    let mut queue = with_news();
    let push = one(&mut queue, START);
    queue.forget(&device(1));
    answered(
        &mut queue,
        push,
        Answer::InstallLimit(Some(secs(600))),
        START,
    );
    queue.news(device(2), handle(2), START).unwrap();
    one_at(&mut queue, START, START + secs(600));
}

#[test]
fn a_forgotten_device_has_no_entry_and_no_mark() {
    let mut queue = with_news();
    queue.forget(&device(1));
    nothing_due(&mut queue, START);

    let mut queue = with_news();
    let push = one(&mut queue, START);
    answered(&mut queue, push, Answer::Gone, START);
    queue.forget(&device(1));
    assert!(!queue.is_gone(&device(1)));

    // An answer from before is not taken for the answer to a later push with the same handle.
    let mut queue = with_news();
    let old = one(&mut queue, START);
    queue.forget(&device(1));
    queue.news(device(1), handle(1), START).unwrap();
    let new = one(&mut queue, START);
    answered(&mut queue, old, Answer::Gone, START);
    assert!(!queue.is_gone(&device(1)));
    answered(&mut queue, new, Answer::Gone, START);
    assert!(queue.is_gone(&device(1)));
}

#[test]
fn due_gives_the_oldest_first_and_no_more_than_asked() {
    let mut queue = queue();
    for (n, at) in [(3, 0), (1, 1), (2, 2)] {
        queue.news(device(n), handle(1), START + secs(at)).unwrap();
    }
    let first = queue.due(START + secs(2), 2).pushes;
    let ids: Vec<_> = first.iter().map(|push| push.device).collect();
    assert_eq!(ids, [device(3), device(1)]);
    assert_eq!(one(&mut queue, START + secs(2)).device, device(2));
}

#[test]
fn a_clock_that_jumps_makes_no_wait_longer() {
    let mut queue = with_news();
    let push = one(&mut queue, START);
    answered(&mut queue, push, Answer::Later(Some(secs(60))), START);
    // Back to zero: what is left of the wait stays.
    nothing_due(&mut queue, START + secs(20));
    let back = queue.due(Duration::ZERO, usize::MAX);
    assert!(back.pushes.is_empty());
    assert_eq!(back.again, Some(secs(40)));
    nothing_due(&mut queue, just_before(secs(40)));
    one(&mut queue, secs(40));
    // As far forward as it can go.
    queue.news(device(2), handle(2), secs(40)).unwrap();
    nothing_due(&mut queue, Duration::MAX);
    queue.news(device(2), handle(2), Duration::MAX).unwrap();
    one(&mut queue, Duration::MAX);
}

#[test]
fn the_4001st_device_takes_the_place_of_the_oldest_mark_or_is_refused() {
    assert_eq!(PLACES, 4_000);
    let mut queue = queue();
    for n in 0..4_000 {
        queue.news(device(n), handle(1), START).unwrap();
    }
    assert_eq!(queue.news(device(4_000), handle(1), START), Err(Full));
    assert_eq!(queue.bind(device(4_000), handle(1), START), Err(Full));
    // A device that has a place needs no other.
    assert_eq!(queue.news(device(0), handle(1), START), Ok(()));

    let mut pushes = queue.due(START, 2).pushes;
    for at in 1..=2 {
        let push = pushes.pop().unwrap();
        answered(&mut queue, push, Answer::Gone, START + secs(at));
    }
    assert!(queue.is_gone(&device(0)) && queue.is_gone(&device(1)));
    // The mark of the device 1 is the older one.
    let now = START + secs(3);
    assert_eq!(queue.news(device(4_000), handle(1), now), Ok(()));
    assert!(queue.is_gone(&device(0)) && !queue.is_gone(&device(1)));
    assert_eq!(queue.bind(device(4_001), handle(1), now), Ok(()));
    assert!(!queue.is_gone(&device(0)));
    assert_eq!(queue.news(device(4_002), handle(1), now), Err(Full));
    assert_eq!(queue.places.len(), 4_000);
}

#[test]
fn a_place_is_free_again_after_the_gap_and_after_24_hours() {
    let mut full = Queue::with_places(Settings::default(), 1).unwrap();
    full.news(device(1), handle(1), START).unwrap();
    let push = one(&mut full, START);
    assert_eq!(full.news(device(2), handle(2), START + GAP), Err(Full));
    answered(&mut full, push, Answer::Accepted, START + GAP);
    let free = START + GAP * 2;
    assert_eq!(
        full.news(device(2), handle(2), just_before(free)),
        Err(Full)
    );
    assert_eq!(full.news(device(2), handle(2), free), Ok(()));
    let old = free + secs(86_399);
    assert_eq!(full.news(device(3), handle(3), old), Err(Full));
    assert_eq!(full.news(device(3), handle(3), old + JUST), Ok(()));
}

#[test]
fn times_that_cannot_work_are_refused() {
    let good = Settings::default();
    let zero = Duration::ZERO;
    let refused = |settings| Queue::new(settings).err() == Some(BadSettings);
    assert!(!refused(good));
    assert!(refused(Settings { gap: zero, ..good }));
    assert!(refused(Settings {
        first_wait: zero,
        ..good
    }));
    assert!(refused(Settings {
        longest_wait: zero,
        ..good
    }));
    assert!(refused(Settings { life: zero, ..good }));
    // Both waits zero: only the check of the first one sees it.
    assert!(refused(Settings {
        first_wait: zero,
        longest_wait: zero,
        ..good
    }));
    assert!(refused(Settings {
        longest_wait: secs(4),
        ..good
    }));
    assert!(!refused(Settings {
        longest_wait: secs(5),
        ..good
    }));
    assert!(refused(Settings {
        life: just_before(secs(1)),
        ..good
    }));
    assert!(!refused(Settings {
        life: secs(1),
        ..good
    }));
    assert!(refused(Settings {
        life: DAY + JUST,
        ..good
    }));
}
