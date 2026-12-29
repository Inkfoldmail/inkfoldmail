//! What can break at each step of a message.

use super::*;

/// A cut behind every byte. The one behind `Commit` comes last, and leaves both records.
#[tokio::test(start_paused = true)]
async fn a_session_that_dies_before_commit_leaves_nothing() {
    let dir = Dir::new();
    let store = Faulty::new(&dir);
    let running = Running::new(&store);
    let message = two_records(1).concat();
    for cut in 0..message.len() {
        let mut client = running.connect();
        client.send_and_wait(&message[..cut]).await;
        client.stream.shutdown().await.unwrap();
        assert_eq!(client.answer().await, NOTHING, "{cut}");
        // The undo comes before the close.
        assert_eq!(dir.count(), (0, 0), "{cut}");
        assert_eq!(store.files.0.used_bytes().unwrap(), 0, "{cut}");
    }
    let mut client = running.connect();
    client.send(&message).await;
    let seen = Arc::clone(&client.seen);
    drop(client);
    until(|| seen.closed.load(SeqCst)).await;
    assert_eq!(running.quit().await, Ended::Quit);
    assert_eq!(dir.count(), (0, 2));
}

#[tokio::test(start_paused = true)]
async fn a_commit_runs_to_its_end_without_its_session_and_without_its_task() {
    for the_task_too in [false, true] {
        let dir = Dir::new();
        let store = Faulty::new(&dir);
        let running = Running::new(&store);
        let (act, mut hand) = hold(Act::HoldBefore);
        store.plan(6, act);
        let mut client = running.connect();
        client.send(&two_records(1).concat()).await;
        hand.arrived().await;
        drop(client);
        if the_task_too {
            running.listening.abort();
            assert!(busy(running.listening).await.is_err());
        }
        assert_eq!(dir.count(), (2, 0));
        drop(hand);
        until(|| dir.count() == (0, 2)).await;
    }
}

/// Everybody was gone before the thread came to the `Commit`.
#[test]
fn a_commit_that_was_handed_over_is_made() {
    let dir = Dir::new();
    let (jobs, work) = mpsc::channel();
    let begin = VspHeader {
        delivery_id: delivery(1),
        account: ACCOUNT,
        routing: Vec::new(),
        seal_epoch: 7,
        lens: [0; 4],
    };
    for step in [Step::Create(begin), Step::Finish([0x55; 64]), Step::Commit] {
        let (done, _) = oneshot::channel();
        let frame = Vec::new();
        assert!(jobs.send(Job { step, frame, done }).is_ok());
    }
    drop(jobs);
    assert!(!keep(&*Faulty::new(&dir), &work));
    assert_eq!(dir.count(), (0, 1));
}

/// The channel to the thread closes with the task, and the thread undoes the message.
#[tokio::test(start_paused = true)]
async fn a_listener_that_is_dropped_leaves_nothing_of_an_open_message() {
    let dir = Dir::new();
    let running = Running::new(&Faulty::new(&dir));
    let mut client = running.connect();
    client.send_and_wait(&two_records(1)[..4].concat()).await;
    assert_eq!(dir.count(), (2, 0));
    running.listening.abort();
    until(|| dir.count() == (0, 0)).await;
}

/// The process is gone while a call is held: what a new start finds.
#[tokio::test(start_paused = true)]
async fn a_crash_around_each_call_leaves_all_or_nothing_and_no_answer() {
    for call in 0..CALLS {
        for act in [Act::HoldBefore as fn(Held) -> Act, Act::HoldAfter] {
            let after = matches!(hold(act).0, Act::HoldAfter(_));
            let dir = Dir::new();
            let store = Faulty::new(&dir);
            let running = Running::new(&store);
            let (act, mut hand) = hold(act);
            store.plan(call, act);
            let mut client = running.connect();
            client.send(&two_records(1).concat()).await;
            hand.arrived().await;
            let kept = if after && call == 6 { 2 } else { 0 };
            assert_eq!(dir.after_a_crash(), (0, kept), "{call}");
            assert!(!client.hears().await, "{call}");
            drop(hand);
            assert_eq!(client.answer().await, STORED);
            assert_eq!(dir.count(), (0, 2));
        }
    }
}

#[test]
fn inv_7_a_failed_call_gets_its_code_and_the_next_message_is_stored() {
    let lines = logged(
        module_path!(),
        "inv_7_a_failed_call_gets_its_code_and_the_next_message_is_stored",
        async {
            let dir = Dir::new();
            let store = Faulty::new(&dir);
            let running = Running::new(&store);
            let mut number = 0;
            for call in 0..CALLS {
                for (error, code) in ERRORS {
                    store.plan(call, Act::Fail(error));
                    let answer = running.hand_over(&two_records(number)).await;
                    assert_eq!(answer, refused(code), "{call} {:?}", error());
                    assert_eq!(dir.count(), (0, usize::from(number)));
                    // The same ids: nothing of them is left.
                    let answer = running.hand_over(&two_records(number)).await;
                    assert_eq!(answer, STORED);
                    number += 2;
                    assert_eq!(dir.count(), (0, usize::from(number)));
                }
            }
            assert_eq!(running.quit().await, Ended::Quit);
        },
    );
    assert!(lines.is_empty(), "{lines:?}");
}

/// With the errors of the spool itself, and no act of the test.
#[tokio::test(start_paused = true)]
async fn ids_in_use_and_a_full_spool() {
    let dir = Dir::new();
    let running = Running::new(&Faulty::new(&dir));
    assert_eq!(running.hand_over(&two_records(1)).await, STORED);
    assert_eq!(running.hand_over(&two_records(1)).await, refused(2));
    let mut twice = record(5, [1, 1, 1, 1]);
    twice.extend(record(5, [1, 1, 1, 1]));
    assert_eq!(running.hand_over(&twice).await, refused(2));
    assert_eq!(dir.count(), (0, 2));

    let dir = Dir::new();
    let (spool, _) = Spool::open(&dir.0, 200).unwrap();
    let mut store = Arc::into_inner(Faulty::new(&Dir::new())).unwrap();
    store.files = Files(Box::leak(Box::new(spool)));
    let running = Running::new(&Arc::new(store));
    assert_eq!(running.hand_over(&two_records(1)).await, refused(1));
    assert_eq!(dir.count(), (0, 0));
}

#[test]
fn inv_7_a_failure_that_stops_the_spool_is_code_3_and_one_report() {
    let lines = logged(
        module_path!(),
        "inv_7_a_failure_that_stops_the_spool_is_code_3_and_one_report",
        async {
            let errors: [fn() -> Error; 4] = [
                || Error::NoRoom,
                || Error::NameTaken,
                || Error::Io(ErrorKind::Other.into()),
                || Error::Stopped,
            ];
            // `Fail` with `Stopped`: a broken lock says so, and `has_stopped` does not see it.
            let acts = errors.map(Act::FailAndStop).into_iter();
            for (at, act) in acts.chain([Act::Fail(|| Error::Stopped)]).enumerate() {
                let act = |_: usize| match &act {
                    Act::FailAndStop(error) => Act::FailAndStop(*error),
                    Act::Fail(error) => Act::Fail(*error),
                    _ => unreachable!(),
                };
                for call in 0..CALLS {
                    let dir = Dir::new();
                    let store = Faulty::new(&dir);
                    let running = Running::new(&store);
                    store.plan(call, act(call));
                    let mut client = running.connect();
                    client.send(&two_records(1).concat()).await;
                    assert_eq!(client.answer().await, refused(3), "{at} {call}");
                    assert_eq!(client.answer().await, NOTHING);
                    assert_eq!(running.ended().await, Ended::Stopped);
                }
            }
        },
    );
    assert_eq!(reports(&lines), 5 * CALLS);
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_is_not_read_ends_the_connection_at_its_deadline() {
    let dir = Dir::new();
    let store = Faulty::new(&dir);
    let running = Running::new(&store);
    // One byte less than the answer has.
    let client = stuck(&running, 1).await;
    advance(before(ANSWER)).await;
    settle().await;
    assert!(!client.is_closed());
    advance(2 * MS).await;
    client.closed().await;
    let mut client = client;
    let mut heard = Vec::new();
    busy(client.stream.read_to_end(&mut heard)).await.unwrap();
    assert_eq!(heard, STORED[..4]);
    assert_eq!(dir.count(), (0, 2));
}

/// Lets every task do what it can without a thread and without time.
pub async fn settle() {
    for _ in 0..50 {
        yield_now().await;
    }
}

/// A session whose message is stored, and which leaves no room for the whole answer.
pub async fn stuck(running: &Running, number: u16) -> Client {
    let mut client = running.connect_with(4, Some(UID));
    client.send(&two_records(number).concat()).await;
    until(|| client.seen.stuck.load(SeqCst)).await;
    client
}

#[tokio::test(start_paused = true)]
async fn a_thread_that_panics_is_code_3_and_a_stop() {
    for call in 0..CALLS {
        let dir = Dir::new();
        let store = Faulty::new(&dir);
        let running = Running::new(&store);
        store.plan(call, Act::Panic);
        let mut client = running.connect();
        client.send(&two_records(1).concat()).await;
        assert_eq!(client.answer().await, refused(3), "{call}");
        assert_eq!(running.ended().await, Ended::Stopped, "{call}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_thread_that_cannot_start_is_code_3_and_no_stop() {
    let dir = Dir::new();
    let (shared, place) = shared(&dir, |_| Err(ErrorKind::WouldBlock.into()));
    let (mut client, mut stream) = Client::new(1 << 20);
    client.send(&two_records(1).concat()).await;
    let quitting = watch::Sender::new(false);
    let taken = receive(
        &shared,
        &mut stream,
        Reader::new(),
        quitting.subscribe(),
        &place,
    );
    let failed = SpoolToSession::Refused(SpoolRefusal::Failed);
    assert!(busy(taken).await == Some(failed));
    assert!(!shared.stop.is_raised());
    assert_eq!(dir.count(), (0, 0));
}

/// What [`receive`] needs, without a listener.
pub fn shared(
    dir: &Dir,
    spawn: fn(Work) -> io::Result<()>,
) -> (Shared<Faulty>, Arc<OwnedSemaphorePermit>) {
    let shared = Shared {
        store: Faulty::new(dir),
        settings: settings(),
        stop: Stop::new(),
        spawn,
    };
    let place = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    (shared, Arc::new(place))
}
