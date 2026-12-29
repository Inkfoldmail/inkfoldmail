//! The four deadlines, just before and just behind.

use super::failures::settle;
use super::*;

/// Moves the clock to just before `deadline`, where `client` is still served, and then just behind it.
async fn closes_at(client: &mut Client, deadline: Duration) {
    advance(deadline - MS).await;
    settle().await;
    assert!(!client.is_closed());
    advance(2 * MS).await;
    assert_eq!(client.answer().await, NOTHING);
    client.closed().await;
}

/// Behind each frame but the last, the first `Record` included, and inside each.
#[tokio::test(start_paused = true)]
async fn a_session_that_stalls_leaves_nothing() {
    let dir = Dir::new();
    let running = Running::new(&Faulty::new(&dir));
    let frames = two_records(1);
    for whole in 0..frames.len() {
        let before = frames[..whole].concat();
        for inside in [0, 2, 4] {
            let mut client = running.connect();
            client.send_and_wait(&before).await;
            // Time that a frame took does not count for the next one.
            if whole < 3 {
                advance(FRAME - MS).await;
            }
            client.send(&frames[whole][..inside]).await;
            if whole < 3 {
                // Bytes do not begin the time again: only a whole frame does.
                advance(2 * MS).await;
                assert_eq!(client.answer().await, NOTHING);
                client.closed().await;
            } else {
                client.waited_for().await;
                closes_at(&mut client, FRAME).await;
            }
            assert_eq!(dir.count(), (0, 0));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_session_just_inside_the_first_deadline_meets_the_second() {
    let dir = Dir::new();
    let running = Running::new(&Faulty::new(&dir));
    let mut client = running.connect();
    client.waited_for().await;
    // The time without a `Record` belongs to the first deadline only.
    let mut frames = (0..).flat_map(|number| record(number, [0; 4]));
    let mut next = || frames.next().unwrap();
    advance(FRAME - MS).await;
    client.send_and_wait(&next()).await;
    let mut passed = Duration::ZERO;
    while passed + FRAME < MESSAGE {
        advance(FRAME - MS).await;
        passed += FRAME - MS;
        client.send_and_wait(&next()).await;
    }
    closes_at(&mut client, MESSAGE - passed).await;
    assert_eq!(dir.count(), (0, 0));
}

/// The first deadline counts only while the listener waits for bytes.
#[tokio::test(start_paused = true)]
async fn a_slow_store_does_not_use_up_the_time_of_a_frame() {
    let dir = Dir::new();
    let store = Faulty::new(&dir);
    let running = Running::new(&store);
    let frames = two_records(1);
    // Both frames have arrived.
    let (act, mut hand) = hold(Act::HoldBefore);
    store.plan(1, act);
    let mut client = running.connect();
    client.send(&frames.concat()).await;
    hand.arrived().await;
    advance(2 * FRAME).await;
    drop(hand);
    assert_eq!(client.answer().await, STORED);

    // The second frame comes just before the end of a time that began when the store was done.
    let frames = two_records(3);
    let (act, mut hand) = hold(Act::HoldBefore);
    store.plan(0, act);
    let mut client = running.connect();
    client.send(&frames[0]).await;
    hand.arrived().await;
    advance(FRAME / 2).await;
    drop(hand);
    client.waited_for().await;
    advance(FRAME - MS).await;
    settle().await;
    client.send(&frames[1..].concat()).await;
    assert_eq!(client.answer().await, STORED);
}

/// Every byte is there from the start, so the read never waits and a timer around it never ends.
#[tokio::test(start_paused = true)]
async fn a_slow_store_does_use_up_the_time_of_the_message() {
    for (time, stored) in [(MESSAGE - MS, true), (MESSAGE, false)] {
        let dir = Dir::new();
        let store = Faulty::new(&dir);
        let running = Running::new(&store);
        let (act, mut hand) = hold(Act::HoldBefore);
        store.plan(5, act);
        let mut client = running.connect();
        client.send(&two_records(1).concat()).await;
        hand.arrived().await;
        advance(time).await;
        drop(hand);
        if stored {
            assert_eq!(client.answer().await, STORED);
        } else {
            assert_eq!(client.answer().await, NOTHING);
            assert_eq!(dir.count(), (0, 0));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_session_that_stays_after_its_answer_is_closed() {
    let dir = Dir::new();
    let running = Running::new(&Faulty::new(&dir));
    let mut client = running.connect();
    client.send(&two_records(1).concat()).await;
    assert_eq!(client.answer().await, STORED);
    client.waited_for().await;
    closes_at(&mut client, CLOSE).await;

    // Bytes do not begin the time again.
    let mut client = running.connect();
    client.send(&begin(3, [1_048_577, 0, 0, 0])).await;
    assert_eq!(client.answer().await, refused(4));
    client.waited_for().await;
    advance(CLOSE / 2).await;
    client.send_and_wait(&commit()).await;
    closes_at(&mut client, CLOSE / 2).await;
}
