use inkfold_evp::{FrameError, SubmissionKey};

use super::*;

const LENS: [u32; 4] = [3, 4, 200_000, 2];

/// Ends the migration: one close, and not a word before it.
async fn closes_once<T: Take>(vault: &Vault<T>, mut edge: Edge, link: JoinHandle<End>) {
    edge.only_pong().await;
    vault.idle().await;
    edge.only_pong().await;
    vault.migration.send_replace(false);
    assert_eq!(patiently(edge.hear_or_end()).await, None);
    assert_eq!(end(link).await, End::MigrationOver);
    assert_eq!(vault.notices(), []);
}

/// Afterwards the record is taken as any other.
async fn is_taken_again(vault: &Vault<Hangs>, calls: &mpsc::Receiver<Hanging>) {
    let (mut edge, link) = vault.link();
    edge.say(&record(1, LENS).concat()).await;
    call(calls, 1).await.reads_and_says(Outcome::Stored);
    assert_eq!(edge.hear().await, Said::Ack(1));
    assert!(!link.is_finished());
}

#[test]
fn a_migration_that_begins_in_any_state_of_a_record_withholds_its_answer() {
    let frames = record(1, LENS);
    for before in 1..=frames.len() {
        for outcome in [
            Outcome::Stored,
            Outcome::NotMigrated,
            Outcome::Refused(Why::VaultFull),
        ] {
            // The rest of the record, a stop, or nothing at all.
            for then in [&frames[before..], &[STOP.to_vec()], &[]] {
                paused(async {
                    let (vault, calls) = hangs();
                    let (mut edge, link) = vault.link();
                    edge.say(&frames[..before].concat()).await;
                    let begun = if before > 1 {
                        Some(call(&calls, 1).await)
                    } else {
                        edge.only_pong().await;
                        None
                    };
                    vault.migration.send_replace(true);
                    if before < frames.len() {
                        edge.say(&then.concat()).await;
                    }
                    // Also while the call hangs, whose pieces nobody took.
                    edge.only_pong().await;
                    if let Some(begun) = begun {
                        assert_eq!(vault.work.taken(), 1);
                        begun.reads_and_says(outcome);
                    }
                    closes_once(&vault, edge, link).await;
                    assert!(calls.try_recv().is_err(), "a call has begun");
                    is_taken_again(&vault, &calls).await;
                });
            }
        }
    }
}

#[test]
fn during_a_migration_no_record_is_kept_or_answered() {
    let good = record(1, LENS);
    let mut over_the_limits = record(1, [1_048_577, 0, 0, 0]);
    let mut bad_routing = good.clone();
    bad_routing[0] = deliver(ids(1), &[], LENS);
    let stopped = vec![good[0].clone(), good[1].clone(), STOP.to_vec()];
    over_the_limits.push(PING.to_vec());
    for frames in [good, over_the_limits, bad_routing, stopped] {
        paused(async {
            let (vault, calls) = hangs();
            vault.migration.send_replace(true);
            let (mut edge, link) = vault.link();
            for frame in &frames {
                edge.say(frame).await;
                if *frame == PING {
                    assert_eq!(edge.hear().await, Said::Pong);
                }
                edge.only_pong().await;
                assert_eq!(vault.work.taken(), 0);
            }
            closes_once(&vault, edge, link).await;
            assert!(calls.try_recv().is_err(), "a call has begun");
            is_taken_again(&vault, &calls).await;
        });
    }
}

#[test]
fn a_migration_that_begins_between_two_frames_of_one_read_lets_no_call_begin() {
    let key = SubmissionKey { signed: &[1] };
    let key = bytes(&EdgeToVault::SubmissionKey(key));
    let (small, empty) = (record(1, [3, 4, 5, 2]), record(1, [0; 4]));
    // In front of the frame with which the call would begin, and once in front of the one before.
    for (frames, at) in [(&small, 0), (&small, 1), (&empty, 0)] {
        paused(async {
            let (vault, calls) = hangs();
            *vault.port.begins.lock().unwrap() = Some(vault.migration.clone());
            let (mut edge, link) = vault.link();
            let mut frames = frames.clone();
            frames.insert(at, key.clone());
            edge.say(&frames.concat()).await;
            edge.only_pong().await;
            assert_eq!(vault.work.taken(), 0);
            closes_once(&vault, edge, link).await;
            assert!(calls.try_recv().is_err(), "a call has begun");
        });
    }
}

/// They have no answer, so they count.
#[test]
fn a_fifth_deliver_ends_the_link_during_a_migration_too() {
    paused(async {
        let vault = Vault::new(Arc::new(Shelf::default()));
        vault.migration.send_replace(true);
        let (mut edge, link) = vault.link();
        for id in 1..=4 {
            edge.say(&record(id, [0; 4]).concat()).await;
        }
        edge.only_pong().await;
        edge.say(&record(5, [0; 4])[0][..5]).await;
        assert_eq!(patiently(edge.hear_or_end()).await, None);
        assert_eq!(end(link).await, End::Refused(FrameError::Order));
    });
}

/// Fills a pipe of 15 bytes with three `Pong`s.
async fn fill(edge: &mut Edge) {
    for _ in 0..3 {
        edge.say(&PING).await;
        sleep(Duration::from_millis(1)).await;
    }
}

/// The pipe is full of `Pong`s, so the connection has taken no byte of the answer when the migration begins.
#[test]
fn an_answer_that_waits_to_be_written_is_withdrawn() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, link) = vault.link_over(15, REAL);
        fill(&mut edge).await;
        edge.say(&record(1, [3, 4, 5, 2]).concat()).await;
        call(&calls, 1).await.reads_and_says(Outcome::Stored);
        vault.idle().await;
        sleep(seconds(1)).await;
        vault.migration.send_replace(true);
        sleep(seconds(1)).await;
        for _ in 0..3 {
            assert_eq!(edge.hear().await, Said::Pong);
        }
        closes_once(&vault, edge, link).await;
    });
}

/// The pipe is full, one `Ack` is offered to it and one waits behind.
#[test]
fn answers_that_wait_behind_another_are_withdrawn_too() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, link) = vault.link_over(15, REAL);
        fill(&mut edge).await;
        for id in 1..=2 {
            edge.say(&record(id, [3, 4, 5, 2]).concat()).await;
            call(&calls, id).await.reads_and_says(Outcome::Stored);
        }
        vault.idle().await;
        sleep(seconds(1)).await;
        vault.migration.send_replace(true);
        sleep(seconds(1)).await;
        for _ in 0..3 {
            assert_eq!(edge.hear().await, Said::Pong);
        }
        closes_once(&vault, edge, link).await;
    });
}

/// Cut there, the edge would read the next frame as the rest of this one.
#[test]
fn an_answer_that_is_half_taken_when_a_migration_begins_is_finished() {
    paused(async {
        let (vault, calls) = hangs();
        // An `Ack` has 37 bytes.
        let (mut edge, link) = vault.link_over(10, REAL);
        edge.say(&record(1, [3, 4, 5, 2]).concat()).await;
        call(&calls, 1).await.reads_and_says(Outcome::Stored);
        vault.idle().await;
        sleep(seconds(1)).await;
        vault.migration.send_replace(true);
        sleep(seconds(1)).await;
        assert_eq!(edge.hear().await, Said::Ack(1));
        closes_once(&vault, edge, link).await;
    });
}

#[test]
fn a_withdrawn_answer_counts_as_missing() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, link) = vault.link_over(15, REAL);
        fill(&mut edge).await;
        edge.say(&record(1, [3, 4, 5, 2]).concat()).await;
        call(&calls, 1).await.reads_and_says(Outcome::Stored);
        vault.idle().await;
        sleep(seconds(1)).await;
        vault.migration.send_replace(true);
        sleep(seconds(1)).await;
        for _ in 0..3 {
            assert_eq!(edge.hear().await, Said::Pong);
        }
        for id in 2..=4 {
            edge.say(&record(id, [0; 4]).concat()).await;
        }
        edge.only_pong().await;
        edge.say(&record(5, [0; 4])[0][..5]).await;
        assert_eq!(patiently(edge.hear_or_end()).await, None);
        assert_eq!(end(link).await, End::Refused(FrameError::Order));
    });
}

#[test]
fn a_pong_that_waits_to_be_written_when_a_migration_begins_goes_out() {
    paused(async {
        let vault = Vault::new(Arc::new(Shelf::default()));
        // Room for one `Pong`. The second is offered, and no byte of it is taken.
        let (mut edge, link) = vault.link_over(5, REAL);
        for _ in 0..2 {
            edge.say(&PING).await;
            sleep(Duration::from_millis(1)).await;
        }
        vault.migration.send_replace(true);
        sleep(seconds(1)).await;
        for _ in 0..2 {
            assert_eq!(edge.hear().await, Said::Pong);
        }
        closes_once(&vault, edge, link).await;
    });
}

#[test]
fn a_migration_whose_sender_is_gone_keeps_its_last_value() {
    paused(async {
        let mut vault = Vault::new(Arc::new(Shelf::default()));
        let (mut edge, _link) = vault.link();
        vault.migration = watch::Sender::new(true);
        edge.say(&record(1, LENS).concat()).await;
        assert_eq!(edge.hear().await, Said::Ack(1));
    });
}
