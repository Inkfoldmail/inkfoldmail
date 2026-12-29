//! A spool that has stopped, a planned stop, and the end of the process.

use std::sync::mpsc::RecvTimeoutError;

use super::failures::{settle, shared, stuck};
use super::*;

/// On the real spool: a removal that fails while a message is dropped, and nobody calls the spool again.
#[test]
fn inv_7_a_stop_in_silence_is_reported_once() {
    let lines = logged(
        module_path!(),
        "inv_7_a_stop_in_silence_is_reported_once",
        async {
            let dir = Dir::new();
            let running = Running::new(&Faulty::new(&dir));
            let mut client = running.connect();
            let frames = record(1, [0, 0, 65_536, 1]);
            client.send_and_wait(&frames[..2].concat()).await;
            dir.delete_unfinished();
            drop(client);
            assert_eq!(running.ended().await, Ended::Stopped);
        },
    );
    assert_eq!(reports(&lines), 1);
}

#[tokio::test(start_paused = true)]
async fn a_commit_that_can_neither_rename_nor_remove_is_code_3() {
    let dir = Dir::new();
    let running = Running::new(&Faulty::new(&dir));
    let mut client = running.connect();
    client
        .send_and_wait(&record(1, [1, 1, 1, 1]).concat())
        .await;
    dir.delete_unfinished();
    client.send(&commit()).await;
    assert_eq!(client.answer().await, refused(3));
    assert_eq!(running.ended().await, Ended::Stopped);
}

#[test]
fn inv_7_each_session_at_a_stop() {
    let lines = logged(module_path!(), "inv_7_each_session_at_a_stop", async {
        let dir = Dir::new();
        let store = Faulty::new(&dir);
        let running = Running::new(&store);
        let mut idle = running.connect();
        idle.waited_for().await;
        let mut between = running.connect();
        between.send_and_wait(&two_records(1)[..4].concat()).await;
        let mut inside = running.connect();
        inside.send_and_wait(&two_records(3).concat()[..60]).await;
        let mut answered = running.connect();
        answered.send(&two_records(5).concat()).await;
        assert_eq!(answered.answer().await, STORED);
        answered.waited_for().await;
        let (act, mut hand) = hold(Act::HoldBefore);
        store.plan(6, act);
        let mut commits = running.connect();
        commits.send(&two_records(7).concat()).await;
        hand.arrived().await;
        // Its own deadline for the answer has begun before the stop.
        let mut deaf = stuck(&running, 9).await;
        advance(ANSWER / 2).await;

        let stop = running.stop.clone();
        thread::spawn(move || {
            stop.raise();
            stop.raise();
        });
        assert_eq!(idle.answer().await, NOTHING);
        for client in [&mut between, &mut inside] {
            assert_eq!(client.answer().await, refused(3));
            assert_eq!(client.answer().await, NOTHING);
        }
        assert_eq!(answered.answer().await, NOTHING);
        // No other connection is taken.
        until(|| running.peers.is_closed()).await;
        assert!(!commits.hears().await);
        drop(hand);
        assert_eq!(commits.answer().await, STORED);
        assert!(!running.listening.is_finished());
        advance(ANSWER / 2 + MS).await;
        assert_eq!(running.ended().await, Ended::Stopped);
        let mut heard = Vec::new();
        busy(deaf.stream.read_to_end(&mut heard)).await.unwrap();
        assert_eq!(heard, STORED[..4]);
    });
    assert_eq!(reports(&lines), 1);
}

#[tokio::test(start_paused = true)]
async fn a_call_that_hangs_holds_the_end_for_one_deadline() {
    for call in 0..CALLS {
        let dir = Dir::new();
        let store = Faulty::new(&dir);
        let running = Running::new(&store);
        let (act, mut hand) = hold(Act::HoldBefore);
        store.plan(call, act);
        let mut client = running.connect();
        client.send(&two_records(1).concat()).await;
        hand.arrived().await;
        running.stop.raise();
        until(|| running.peers.is_closed()).await;
        settle().await;
        advance(before(ANSWER)).await;
        settle().await;
        assert!(!running.listening.is_finished(), "{call}");
        assert!(!client.hears().await, "{call}");
        advance(2 * MS).await;
        assert_eq!(running.ended().await, Ended::Stopped, "{call}");
        assert_eq!(client.answer().await, NOTHING, "{call}");
    }
}

/// While the spool runs, the close waits for the undo. After a stop it does not, but the listener still does, within
/// its deadline.
#[tokio::test(start_paused = true)]
async fn an_undo_that_hangs() {
    let dir = Dir::new();
    let store = Faulty::new(&dir);
    let running = Running::new(&store);
    let (held, mut hand) = hold(|held| held);
    *store.hold_question.lock().unwrap() = Some(held);
    let mut gone = running.connect();
    gone.send_and_wait(&two_records(1)[..4].concat()).await;
    gone.stream.shutdown().await.unwrap();
    hand.arrived().await;
    settle().await;
    assert!(!gone.is_closed());
    running.stop.raise();
    assert_eq!(gone.answer().await, NOTHING);
    gone.closed().await;
    settle().await;
    assert!(!running.listening.is_finished());
    drop(hand);
    assert_eq!(running.ended().await, Ended::Stopped);
}

/// The answer of a refusal, too, waits for no undo once the spool has stopped, and keeps its code.
#[tokio::test(start_paused = true)]
async fn a_refusal_whose_undo_hangs_at_a_stop() {
    let dir = Dir::new();
    let store = Faulty::new(&dir);
    let running = Running::new(&store);
    let (held, mut hand) = hold(|held| held);
    *store.hold_question.lock().unwrap() = Some(held);
    let mut client = running.connect();
    client.send(&record(1, [1, 1, 1, 1]).concat()).await;
    client.send(&begin(2, [1_048_577, 0, 0, 0])).await;
    hand.arrived().await;
    assert!(!client.hears().await);
    running.stop.raise();
    assert_eq!(client.answer().await, refused(4));
    client.closed().await;
}

#[tokio::test(start_paused = true)]
async fn a_commit_that_succeeded_is_stored_whatever_stops_behind_it() {
    let dir = Dir::new();
    let store = Faulty::new(&dir);
    let running = Running::new(&store);
    let (act, mut hand) = hold(Act::HoldAfter);
    store.plan(6, act);
    let mut client = running.connect();
    client.send(&two_records(1).concat()).await;
    hand.arrived().await;
    store.claims_stop.store(true, SeqCst);
    running.stop.raise();
    drop(hand);
    assert_eq!(client.answer().await, STORED);
    assert_eq!(running.ended().await, Ended::Stopped);
}

/// `Order` gives its codes on the frames alone, also if the undo stops the spool.
#[test]
fn inv_7_the_codes_of_the_order_stay_when_the_undo_stops_the_spool() {
    let lines = logged(
        module_path!(),
        "inv_7_the_codes_of_the_order_stay_when_the_undo_stops_the_spool",
        async {
            for code in [4, 1] {
                let dir = Dir::new();
                let (shared, place) = shared(&dir, on_a_thread);
                let (mut client, mut stream) = Client::new(1 << 20);
                let mut reader = Reader::new();
                let mut too_much = begin(2, [1_048_577, 0, 0, 0]);
                if code == 1 {
                    // Two records alone cannot pass 512 MiB, so the count begins with seven of the largest size.
                    seven_largest(&mut reader.order);
                    too_much = begin(2, [0, 0, 75_497_472, 0]);
                }
                client.send(&record(1, [1, 1, 1, 1]).concat()).await;
                let quitting = watch::Sender::new(false);
                let taken = receive(&shared, &mut stream, reader, quitting.subscribe(), &place);
                let session = async {
                    client.waited_for().await;
                    dir.delete_unfinished();
                    client.send(&too_much).await;
                };
                let (answer, ()) = busy(async { tokio::join!(taken, session) }).await;
                let mut bytes = Vec::new();
                answer.unwrap().write(&mut bytes).unwrap();
                assert_eq!(bytes, refused(code));
                busy(shared.stop.raised()).await;
            }
        },
    );
    assert_eq!(reports(&lines), 2);
}

/// Counts seven records of 75,497,472 bytes without sending them.
fn seven_largest(order: &mut Order) {
    let piece = vec![0; LARGEST_PIECE];
    let edge_sig = [[0; 32]; 2];
    let mut goes_on = |frame| assert!(order.next(&frame) == Verdict::GoOn);
    for _ in 0..7 {
        goes_on(SessionToSpool::Record(Record {
            delivery_id: [0; 16],
            account: Uuid([0; 16]),
            routing: &[],
            seal_epoch: 0,
            pkesk_len: 0,
            envelope_len: 0,
            seipd_len: 75_497_472,
            previews_len: 0,
        }));
        for _ in 0..1152 {
            goes_on(SessionToSpool::Piece(Piece { bytes: &piece }));
        }
        goes_on(SessionToSpool::EdgeSig(EdgeSig { edge_sig }));
    }
}

/// Codes 1, 2 and 4 say that nothing is stored, so the undo comes first.
#[tokio::test(start_paused = true)]
async fn a_refusal_comes_behind_the_undo() {
    let dir = Dir::new();
    let running = Running::new(&Faulty::new(&dir));
    let mut client = running.connect();
    client
        .send_and_wait(&record(1, [1, 1, 1, 1]).concat())
        .await;
    assert_eq!(dir.count(), (1, 0));
    client.send(&begin(2, [1_048_577, 0, 0, 0])).await;
    assert_eq!(client.answer().await, refused(4));
    assert_eq!(dir.count(), (0, 0));
    client.end().await;
    assert_eq!(running.quit().await, Ended::Quit);
}

#[tokio::test(start_paused = true)]
async fn a_planned_stop_waits_for_a_commit_and_undoes_the_rest() {
    let dir = Dir::new();
    let store = Faulty::new(&dir);
    let mut running = Running::new(&store);
    let mut idle = running.connect();
    idle.waited_for().await;
    let mut open = running.connect();
    open.send_and_wait(&two_records(1)[..4].concat()).await;
    let (act, mut hand) = hold(Act::HoldBefore);
    store.plan(6, act);
    let mut commits = running.connect();
    commits.send(&two_records(3).concat()).await;
    hand.arrived().await;
    let (quit, _) = oneshot::channel();
    std::mem::replace(&mut running.quit, quit).send(()).unwrap();
    assert_eq!(idle.answer().await, NOTHING);
    assert_eq!(open.answer().await, NOTHING);
    until(|| running.peers.is_closed()).await;
    // Longer than every deadline: the disk has none.
    advance(2 * MESSAGE).await;
    settle().await;
    assert!(!running.listening.is_finished());
    assert_eq!(dir.count(), (2, 0));
    drop(hand);
    assert_eq!(commits.answer().await, STORED);
    commits.end().await;
    assert_eq!(running.ended().await, Ended::Quit);
    assert_eq!(dir.count(), (0, 2));
}

#[tokio::test(start_paused = true)]
async fn a_stop_during_a_planned_stop_goes_first() {
    // Met by the last message itself, and raised from outside while a commit hangs.
    for met in [true, false] {
        let dir = Dir::new();
        let store = Faulty::new(&dir);
        let mut running = Running::new(&store);
        let (act, mut hand) = hold(Act::HoldBefore);
        store.plan(5, act);
        if met {
            store.plan(6, Act::FailAndStop(|| Error::NoRoom));
        }
        let mut client = running.connect();
        client.send(&two_records(1).concat()).await;
        hand.arrived().await;
        let (quit, _) = oneshot::channel();
        std::mem::replace(&mut running.quit, quit).send(()).unwrap();
        until(|| running.peers.is_closed()).await;
        if met {
            // The undo of the message meets the stop: its open call returns, and then its file is gone.
            for file in dir.files("tmp") {
                fs::remove_file(file).unwrap();
            }
            drop(hand);
        } else {
            running.stop.raise();
            settle().await;
            advance(ANSWER + MS).await;
        }
        assert_eq!(running.ended().await, Ended::Stopped, "{met}");
    }
}

/// In real time: one message hangs in its commit, and another stops the spool by a removal that fails.
#[test]
fn the_process_ends_within_the_deadline() {
    if is_alone() {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let runtime = runtime.enable_all().build().unwrap();
        runtime.block_on(async {
            let dir = Dir::new();
            let store = Faulty::new(&dir);
            let mut short = settings();
            short.answer = Duration::from_millis(200);
            let running = Running::with(&store, short);
            let (act, mut hand) = hold(Act::HoldBefore);
            store.plan(6, act);
            let mut hangs = running.connect();
            hangs.send(&two_records(1).concat()).await;
            hand.arrived().await;
            let mut stops = running.connect();
            stops.send_and_wait(&begin(3, [1, 1, 1, 1])).await;
            for file in dir.files("tmp") {
                fs::remove_file(file).unwrap();
            }
            drop(stops);
            assert_eq!(running.ended().await, Ended::Stopped);
            drop(dir);
            crate::stop::end_process();
        });
    }
    let mut child = again(module_path!(), "the_process_ends_within_the_deadline");
    let mut child = child
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // The pipe of the child ends with it. A thread waits, so that this test can give up.
    let id = child.id();
    let (ended, wait) = mpsc::channel();
    let waiting = thread::spawn(move || ended.send(child.wait().unwrap()).unwrap());
    match wait.recv_timeout(Duration::from_secs(30)) {
        // A test that failed in the child would end it with 101.
        Ok(status) => assert_eq!(status.code(), Some(1)),
        Err(RecvTimeoutError::Timeout) => panic!("process {id} does not end"),
        Err(RecvTimeoutError::Disconnected) => unreachable!(),
    }
    waiting.join().unwrap();
}
