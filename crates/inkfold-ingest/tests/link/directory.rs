//! A `Directory` as a frame of the vault's own (card T17d1). The numbers of the tests are those of the card.

use std::pin::Pin;

use inkfold_evp::{Ack, Directory, LARGEST_DIRECTORY};
use tokio::time::{Instant, timeout};

use super::*;

const LENS: [u32; 4] = [3, 4, 5, 2];
/// The `signed` of the tests.
const SIGNED: [u8; 20] = [7; 20];
/// How long the edge waits to see that nothing comes.
const NOTHING: Duration = Duration::from_secs(1);
/// The frame of the largest `Directory`: 4 bytes of length, the type, 3 of the count, and `signed`.
const LARGEST: usize = 398_648;
/// What the slow connection takes in a second (card T17d1, test 3).
const SLOW: usize = 16_384;

/// The frame as the codec writes it.
fn frame(signed: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    VaultToEdge::Directory(Directory { signed })
        .write(&mut frame)
        .unwrap();
    frame
}

fn quiet() -> Vault<Shelf> {
    Vault::new(Arc::new(Shelf::default()))
}

async fn next(edge: &mut Edge, length: usize) -> Vec<u8> {
    let mut read = vec![0; length];
    patiently(edge.stream.read_exact(&mut read)).await.unwrap();
    read
}

/// What is in the pipe, or comes within [`NOTHING`]; none of it is half a frame.
async fn silent(edge: &mut Edge) {
    assert!(timeout(NOTHING, edge.hear_or_end()).await.is_err());
}

/// The edge takes nothing more and only says `Ping`, or the link would end as silent. How it ends.
async fn taking_nothing(edge: &mut Edge, link: JoinHandle<End>) -> End {
    for _ in 0..5 {
        sleep(seconds(50)).await;
        if link.is_finished() {
            return end(link).await;
        }
        edge.say(&PING).await;
    }
    panic!("the link never ends");
}

/// Lets the link run, on a paused clock, until the question has been asked.
async fn asked<T, L: Future<Output = End>>(vault: &Vault<T>, link: &mut Pin<Box<L>>) {
    for _ in 0..10_000 {
        if vault.own.asked() > 0 {
            return;
        }
        assert!(timeout(Duration::from_millis(1), &mut *link).await.is_err());
    }
    panic!("it was not asked");
}

#[test]
fn t1_a_directory_goes_out_as_0x84_and_is_written_once_after_its_flush() {
    paused(async {
        let expected = [&[0, 0, 0, 22, 0x84, 20][..], &SIGNED].concat();
        assert_eq!(frame(&SIGNED), expected);
        let vault = quiet();
        // Room for all but the last byte.
        let (mut edge, _link) = vault.link_over(expected.len() - 1, REAL);
        vault.own.has_directory(&SIGNED);
        sleep(NOTHING).await;
        assert_eq!(vault.own.written(), 0);
        assert_eq!(next(&mut edge, expected.len()).await, expected);
        until(|| vault.own.written() == 1).await;
        silent(&mut edge).await;
        assert_eq!((vault.own.asked(), vault.own.written()), (1, 1));
    });
}

#[test]
fn inv_5_the_largest_directory_is_sent_and_one_byte_more_is_not() {
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link();
        let signed = vec![7; LARGEST_DIRECTORY];
        vault.own.has_directory(&signed);
        assert_eq!(frame(&signed).len(), LARGEST);
        assert_eq!(next(&mut edge, LARGEST).await, frame(&signed));
        until(|| vault.own.written() == 1).await;
        vault.own.set(|state| state.for_ever = true);
        vault.own.has_directory(&vec![7; LARGEST_DIRECTORY + 1]);
        until(|| vault.notices().len() > 2).await;
        for _ in 0..3 {
            edge.only_pong().await;
        }
        assert!(vault.notices().iter().all(|n| *n == Notice::OwnUnsendable));
        assert_eq!(vault.own.written(), 1);
        assert!(!link.is_finished());
    });
}

/// Takes the frame as the slow connection does, `SLOW` bytes a second, up to `until` bytes.
async fn take_slowly(edge: &mut Edge, until: usize) -> Vec<u8> {
    let mut read = Vec::new();
    while read.len() < until {
        sleep(seconds(1)).await;
        read.extend(next(edge, SLOW.min(until - read.len())).await);
    }
    read
}

#[test]
fn t3_the_largest_directory_on_a_slow_connection_is_written_whole() {
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link_over(SLOW, REAL);
        let signed = vec![7; LARGEST_DIRECTORY];
        vault.own.has_directory(&signed);
        let begin = Instant::now();
        assert_eq!(take_slowly(&mut edge, LARGEST).await, frame(&signed));
        assert_eq!(begin.elapsed(), seconds(25));
        until(|| vault.own.written() == 1).await;
        assert!(!link.is_finished());
    });
}

/// No limit in all: only the time without progress counts.
#[test]
fn a_directory_that_takes_longer_than_the_silent_time_is_written_whole() {
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link_over(2_048, REAL);
        let signed = vec![7; LARGEST_DIRECTORY];
        vault.own.has_directory(&signed);
        let begin = Instant::now();
        let mut read = Vec::new();
        let mut turns = 0;
        while read.len() < LARGEST {
            sleep(seconds(1)).await;
            read.extend(next(&mut edge, 2_048.min(LARGEST - read.len())).await);
            turns += 1;
            // Or the link ends as silent.
            if turns % 30 == 0 {
                edge.say(&PING).await;
            }
        }
        assert_eq!(read, frame(&signed));
        assert!(begin.elapsed() > SILENT);
        until(|| vault.own.written() == 1).await;
        assert!(!link.is_finished());
    });
}

#[test]
fn t4_a_directory_that_the_connection_stops_taking_ends_the_link_as_stuck() {
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link_over(SLOW, REAL);
        vault.own.has_directory(&vec![7; LARGEST_DIRECTORY]);
        take_slowly(&mut edge, 3 * SLOW).await;
        let stopped = Instant::now();
        assert_eq!(taking_nothing(&mut edge, link).await, End::Stuck);
        assert!(stopped.elapsed() <= seconds(150));
        assert_eq!(vault.own.written(), 0);
    });
    // To the second.
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link_over(8, REAL);
        vault.own.has_directory(&SIGNED);
        let begin = Instant::now();
        sleep(seconds(60)).await;
        edge.say(&PING).await;
        assert_eq!(link.await.unwrap(), End::Stuck);
        assert_eq!(begin.elapsed().as_secs(), SILENT.as_secs());
    });
}

/// T17e1's test 2, with a `Directory`.
#[test]
fn t5_answers_and_a_pong_that_are_owed_go_before_a_directory() {
    paused(async {
        let (vault, calls) = hangs();
        // The pipe is full of `Pong`s, so an `Ack` and a `Pong` are owed when the frame is there.
        let (mut edge, _link) = vault.link_over(15, REAL);
        for _ in 0..3 {
            edge.say(&PING).await;
            sleep(Duration::from_millis(1)).await;
        }
        edge.say(&PING).await;
        sleep(Duration::from_millis(1)).await;
        edge.say(&record(1, LENS).concat()).await;
        call(&calls, 1).await.reads_and_says(Outcome::Stored);
        vault.idle().await;
        edge.say(&PING).await;
        vault.own.has_directory(&SIGNED);
        sleep(NOTHING).await;
        assert_eq!(vault.own.asked(), 0);
        for _ in 0..4 {
            assert_eq!(edge.hear().await, Said::Pong);
        }
        assert_eq!(edge.hear().await, Said::Ack(1));
        assert_eq!(edge.hear().await, Said::Pong);
        assert_eq!(edge.hear().await, Said::Directory(7));
    });
}

/// T17e1's test 6, with a `Directory`.
#[test]
fn t5_a_link_that_breaks_in_a_directory_never_counts_it_as_written() {
    for taken in 0..frame(&SIGNED).len() - 1 {
        paused(async {
            let vault = quiet();
            let (mut edge, link) = vault.link_over(1, REAL);
            vault.own.has_directory(&SIGNED);
            for _ in 0..taken {
                patiently(edge.stream.read_u8()).await.unwrap();
            }
            drop(edge);
            assert_eq!(end(link).await, End::Closed);
            assert_eq!(vault.own.written(), 0, "after {taken}");
        });
    }
}

/// T17e1's test 8, with a `Directory`.
#[test]
fn t5_a_migration_withdraws_an_unbegun_directory_and_finishes_a_begun_one() {
    // While the question runs: it is dropped.
    paused(async {
        let vault = quiet();
        let (mut edge, _link) = vault.link();
        vault.own.set(|state| state.takes = seconds(2));
        vault.own.has_directory(&SIGNED);
        sleep(seconds(1)).await;
        vault.migration.send_replace(true);
        sleep(seconds(10)).await;
        silent(&mut edge).await;
        assert_eq!((vault.own.asked(), vault.own.written()), (1, 0));
    });
    // A frame of which no byte is taken: the pipe is full of `Pong`s.
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link_over(15, REAL);
        for _ in 0..3 {
            edge.say(&PING).await;
            sleep(Duration::from_millis(1)).await;
        }
        vault.own.has_directory(&SIGNED);
        sleep(seconds(1)).await;
        assert_eq!(vault.own.asked(), 1);
        vault.migration.send_replace(true);
        sleep(seconds(10)).await;
        for _ in 0..3 {
            assert_eq!(edge.hear().await, Said::Pong);
        }
        silent(&mut edge).await;
        assert_eq!(vault.own.written(), 0);
        assert!(!link.is_finished());
    });
    // A frame that is half taken is finished, also after more than 5 s.
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link_over(8, REAL);
        vault.own.has_directory(&SIGNED);
        sleep(seconds(1)).await;
        vault.migration.send_replace(true);
        sleep(seconds(10)).await;
        assert_eq!(next(&mut edge, frame(&SIGNED).len()).await, frame(&SIGNED));
        until(|| vault.own.written() == 1).await;
        assert!(!link.is_finished());
    });
    // And stuck holds for it.
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link_over(8, REAL);
        vault.own.has_directory(&SIGNED);
        sleep(seconds(1)).await;
        vault.migration.send_replace(true);
        assert_eq!(taking_nothing(&mut edge, link).await, End::Stuck);
    });
}

#[test]
fn inv_7_no_debug_and_no_notice_shows_the_bytes_of_a_directory() {
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link_over(8, REAL);
        vault.own.has_directory(&[0xcd; 30]);
        let ended = taking_nothing(&mut edge, link).await;
        vault.own.has_directory(&vec![0xcd; LARGEST_DIRECTORY + 1]);
        let (_edge, _link) = vault.link();
        until(|| !vault.notices().is_empty()).await;
        let shown = format!("{ended:?} {:?}", vault.notices()[0]);
        assert_eq!(shown, "Stuck OwnUnsendable");
    });
}

/// T17e1's test 13 turned round: no yes grows old.
#[test]
fn t8_a_directory_that_the_held_loop_takes_late_goes_out_once() {
    paused(async {
        let vault = quiet();
        let (edge, stream) = duplex(PIPE);
        let mut edge = Edge::new(edge);
        let mut link = Box::pin(vault.serve(stream, REAL));
        vault
            .own
            .set(|state| state.takes = Duration::from_millis(10));
        vault.own.has_directory(&SIGNED);
        asked(&vault, &mut link).await;
        sleep(seconds(70)).await;
        let link = tokio::spawn(link);
        assert_eq!(edge.hear().await, Said::Directory(7));
        until(|| vault.own.written() == 1).await;
        silent(&mut edge).await;
        assert_eq!((vault.own.asked(), vault.own.written()), (1, 1));
        assert!(!link.is_finished());
    });
    // The same hold with half of the frame in the connection.
    paused(async {
        let vault = quiet();
        let (edge, stream) = duplex(8);
        let mut edge = Edge::new(edge);
        let mut link = Box::pin(vault.serve(stream, REAL));
        vault.own.has_directory(&SIGNED);
        asked(&vault, &mut link).await;
        assert!(timeout(NOTHING, &mut link).await.is_err());
        sleep(seconds(10)).await;
        let _link = tokio::spawn(link);
        assert_eq!(next(&mut edge, frame(&SIGNED).len()).await, frame(&SIGNED));
        until(|| vault.own.written() == 1).await;
    });
}

/// A `Directory` counts as no answer: a migration that withdraws it gives no record back to the count, also when the
/// frame before it was an `Ack`.
#[test]
fn a_directory_that_a_migration_withdraws_after_an_ack_leaves_the_count_alone() {
    paused(async {
        let vault = quiet();
        let mut ack = Vec::new();
        let (delivery_id, account) = ids(1);
        VaultToEdge::Ack(Ack {
            delivery_id,
            account: Uuid(account),
        })
        .write(&mut ack)
        .unwrap();
        // Room for the `Ack` and no byte more.
        let (mut edge, link) = vault.link_over(ack.len(), REAL);
        edge.say(&record(1, LENS).concat()).await;
        until(|| !vault.take.stored().is_empty()).await;
        vault.idle().await;
        sleep(NOTHING).await;
        vault.own.has_directory(&SIGNED);
        sleep(seconds(1)).await;
        assert_eq!(vault.own.asked(), 1);
        vault.migration.send_replace(true);
        sleep(seconds(1)).await;
        assert_eq!(edge.hear().await, Said::Ack(1));
        // Four records may be without an answer.
        for id in 2..=5 {
            edge.say(&deliver(ids(id), &[], [0; 4])).await;
        }
        edge.only_pong().await;
        assert!(!link.is_finished());
    });
}
