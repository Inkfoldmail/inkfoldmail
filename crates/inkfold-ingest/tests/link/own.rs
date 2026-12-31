//! The vault's own frames beside answers (card T17e1). The numbers of the tests are those of the card.

use std::pin::Pin;

use inkfold_evp::{Ack, FrameError, Hello, KeyBundle};
use tokio::time::{Instant, advance, timeout};

use super::*;

const LENS: [u32; 4] = [3, 4, 5, 2];
const LONG: [u32; 4] = [3, 4, 200_000, 2];
/// The bundle of the tests, and the length of its frame.
const BUNDLE: [u8; 20] = [7; 20];
/// How long the edge waits to see that nothing comes.
const NOTHING: Duration = Duration::from_secs(1);

/// The frame as the codec writes it.
fn frame() -> Vec<u8> {
    let mut frame = Vec::new();
    let signed = &BUNDLE;
    VaultToEdge::KeyBundle(KeyBundle { signed })
        .write(&mut frame)
        .unwrap();
    frame
}

/// What is in the pipe, or comes within [`NOTHING`]; none of it is half a frame.
async fn silent(edge: &mut Edge) {
    assert!(timeout(NOTHING, edge.hear_or_end()).await.is_err());
}

/// Everything up to the close.
async fn rest(edge: &mut Edge) -> Vec<u8> {
    let mut rest = std::mem::take(&mut edge.unread);
    edge.stream.read_to_end(&mut rest).await.unwrap();
    rest
}

async fn next_frame(edge: &mut Edge) -> Vec<u8> {
    let mut read = vec![0; frame().len()];
    patiently(edge.stream.read_exact(&mut read)).await.unwrap();
    read
}

/// Lets the link run, on a paused clock, until the question has been asked this often.
async fn asked<T, L: Future<Output = End>>(vault: &Vault<T>, link: &mut Pin<Box<L>>, times: usize) {
    for _ in 0..10_000 {
        if vault.own.asked() >= times {
            return;
        }
        assert!(timeout(Duration::from_millis(1), &mut *link).await.is_err());
    }
    panic!("it was not asked");
}

fn quiet() -> Vault<Shelf> {
    Vault::new(Arc::new(Shelf::default()))
}

#[test]
fn t1_one_frame_on_a_quiet_link_and_written_after_its_flush() {
    paused(async {
        let vault = quiet();
        // Room for all but the last byte.
        let (mut edge, _link) = vault.link_over(frame().len() - 1, REAL);
        vault.own.has(&BUNDLE);
        sleep(NOTHING).await;
        assert_eq!(vault.own.written(), 0);
        assert_eq!(next_frame(&mut edge).await, frame());
        until(|| vault.own.written() == 1).await;
        silent(&mut edge).await;
        assert_eq!(vault.own.asked(), 1);
    });
}

#[test]
fn t2_answers_and_a_pong_that_are_owed_go_first() {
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
        vault.own.has(&BUNDLE);
        sleep(NOTHING).await;
        assert_eq!(vault.own.asked(), 0);
        for _ in 0..4 {
            assert_eq!(edge.hear().await, Said::Pong);
        }
        assert_eq!(edge.hear().await, Said::Ack(1));
        assert_eq!(edge.hear().await, Said::Pong);
        assert_eq!(edge.hear().await, Said::Own(7));
    });
}

#[test]
fn t3_an_ack_that_falls_due_while_the_vault_waits_goes_at_once_and_the_frame_after_it() {
    // While `ready` waits, and while `ask` does.
    for in_ask in [false, true] {
        paused(async {
            let (vault, calls) = hangs();
            let (mut edge, _link) = vault.link();
            vault.own.set(|state| state.takes = seconds(2));
            edge.say(&record(1, LENS).concat()).await;
            let first = call(&calls, 1).await;
            if in_ask {
                vault.own.has(&BUNDLE);
            }
            sleep(NOTHING).await;
            let due = Instant::now();
            first.reads_and_says(Outcome::Stored);
            assert_eq!(edge.hear().await, Said::Ack(1));
            assert_eq!(due.elapsed(), Duration::ZERO);
            if !in_ask {
                vault.own.has(&BUNDLE);
            }
            assert_eq!(edge.hear_or_end().await, Some(Said::Own(7)));
            // What was begun before the `Ack` was dropped.
            assert_eq!(vault.own.asked(), if in_ask { 2 } else { 1 });
        });
    }
}

#[test]
fn t4_an_edge_that_sends_without_end_cannot_keep_the_question_from_ending() {
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link();
        vault
            .own
            .set(|state| state.takes = Duration::from_millis(10));
        vault.own.has(&BUNDLE);
        let frames = record(1, [3, 4, 200_000, 0]);
        edge.say(&frames[0]).await;
        // A byte of its first piece in less than a tick of the timer, so there is always something to read.
        let begin = Instant::now();
        for byte in &frames[1] {
            if vault.own.written() > 0 {
                break;
            }
            assert!(begin.elapsed() < seconds(1), "it never goes out");
            edge.say(&[*byte]).await;
            advance(Duration::from_micros(700)).await;
        }
        assert_eq!(edge.hear().await, Said::Own(7));
        assert_eq!(vault.own.asked(), 1);
        assert!(!link.is_finished());
    });
}

/// The edge takes the last byte this long after the question.
async fn last_byte_after(taken_after: Duration) -> (Option<End>, usize, Vec<u8>) {
    let vault = quiet();
    let (mut edge, link) = vault.link_over(frame().len() - 1, REAL);
    vault.own.has(&BUNDLE);
    until(|| vault.own.asked() == 1).await;
    sleep(taken_after).await;
    let mut read = vec![0; 64];
    let count = patiently(edge.stream.read(&mut read)).await.unwrap();
    read.truncate(count);
    sleep(NOTHING).await;
    if link.is_finished() {
        read.extend(rest(&mut edge).await);
        (Some(end(link).await), vault.own.written(), read)
    } else {
        let mut last = [0];
        patiently(edge.stream.read_exact(&mut last)).await.unwrap();
        read.extend(last);
        (None, vault.own.written(), read)
    }
}

#[test]
fn t5_the_frame_has_5_s_from_the_question_however_the_bytes_move() {
    paused(async {
        let cut = frame()[..frame().len() - 1].to_vec();
        let in_time = last_byte_after(Duration::from_millis(4900)).await;
        assert_eq!(in_time, (None, 1, frame()));
        let late = last_byte_after(Duration::from_millis(5100)).await;
        assert_eq!(late, (Some(End::OwnLate), 0, cut));
    });
    // A connection that takes nothing.
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link_over(8, REAL);
        vault.own.has(&BUNDLE);
        until(|| vault.own.asked() == 1).await;
        let asked = Instant::now();
        assert_eq!(link.await.unwrap(), End::OwnLate);
        assert_eq!(asked.elapsed().as_secs(), 5);
        assert_eq!(rest(&mut edge).await, frame()[..8]);
        assert_eq!(vault.own.written(), 0);
    });
    // One that takes a byte a second.
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link_over(1, REAL);
        vault.own.has(&BUNDLE);
        until(|| vault.own.asked() == 1).await;
        let asked = Instant::now();
        let mut read = Vec::new();
        while !link.is_finished() {
            sleep(seconds(1)).await;
            // The end of the stream, once the vault has closed and the pipe is empty.
            read.extend(patiently(edge.stream.read_u8()).await.ok());
        }
        assert_eq!(end(link).await, End::OwnLate);
        assert!(asked.elapsed() <= seconds(6));
        read.extend(rest(&mut edge).await);
        assert!(read.len() <= 7, "{}", read.len());
        assert_eq!(read, frame()[..read.len()]);
    });
}

#[test]
fn t5_an_ack_in_the_same_positions_keeps_the_120_s_of_stuck() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, link) = vault.link_over(8, REAL);
        edge.say(&record(1, LENS).concat()).await;
        call(&calls, 1).await.reads_and_says(Outcome::Stored);
        vault.idle().await;
        sleep(seconds(100)).await;
        assert!(!link.is_finished());
        assert_eq!(edge.hear().await, Said::Ack(1));
    });
}

#[test]
fn a_question_that_gets_no_answer_in_5_s_is_dropped_and_asked_again() {
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link();
        vault.own.set(|state| state.takes = seconds(3600));
        vault.own.has(&BUNDLE);
        until(|| vault.own.asked() == 1).await;
        vault.own.set(|state| state.takes = Duration::ZERO);
        sleep(Duration::from_millis(4900)).await;
        assert_eq!(vault.own.asked(), 1);
        sleep(Duration::from_millis(200)).await;
        assert_eq!(vault.own.asked(), 2);
        assert_eq!(edge.hear().await, Said::Own(7));
        assert!(!link.is_finished());
    });
}

/// Test 13 with a record whose commit hangs: throwing a yes away loses no `Ack`.
#[test]
fn a_yes_that_is_thrown_away_takes_no_record_with_it() {
    paused(async {
        let (vault, calls) = hangs();
        let (edge, stream) = duplex(PIPE);
        let mut edge = Edge::new(edge);
        let mut link = Box::pin(vault.serve(stream, REAL));
        edge.say(&record(1, LENS).concat()).await;
        assert!(timeout(NOTHING, &mut link).await.is_err());
        let first = call(&calls, 1).await;
        vault
            .own
            .set(|state| state.takes = Duration::from_millis(10));
        vault.own.has(&BUNDLE);
        asked(&vault, &mut link, 1).await;
        sleep(Duration::from_millis(5100)).await;
        let _link = tokio::spawn(link);
        // The second question takes its time too.
        sleep(NOTHING).await;
        assert_eq!(edge.hear().await, Said::Own(7));
        assert_eq!(vault.own.asked(), 2);
        first.reads_and_says(Outcome::Stored);
        assert_eq!(edge.hear().await, Said::Ack(1));
    });
}

#[test]
fn an_outcome_and_a_yes_in_the_same_turn_give_the_ack_first() {
    paused(async {
        let (vault, calls) = hangs();
        let (edge, stream) = duplex(PIPE);
        let mut edge = Edge::new(edge);
        let mut link = Box::pin(vault.serve(stream, REAL));
        edge.say(&record(1, LENS).concat()).await;
        assert!(timeout(NOTHING, &mut link).await.is_err());
        let first = call(&calls, 1).await;
        vault.own.set(|state| state.takes = seconds(1));
        vault.own.has(&BUNDLE);
        asked(&vault, &mut link, 1).await;
        // Both are ready before the link has its next turn.
        first.reads_and_says(Outcome::Stored);
        vault.idle().await;
        sleep(seconds(2)).await;
        let _link = tokio::spawn(link);
        assert_eq!(edge.hear().await, Said::Ack(1));
        // The `Ack` dropped the question, which is asked again.
        sleep(seconds(2)).await;
        assert_eq!(edge.hear().await, Said::Own(7));
    });
}

/// The frame counts as no answer: a migration that withdraws it gives no record back to the count, also when the
/// frame before it was an `Ack`.
#[test]
fn a_frame_that_a_migration_withdraws_after_an_ack_leaves_the_count_alone() {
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
        vault.own.has(&BUNDLE);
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

#[test]
fn no_question_is_asked_while_the_link_closes() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, link) = vault.link();
        edge.say(&record(1, LENS).concat()).await;
        let first = call(&calls, 1).await;
        let mut hello = Vec::new();
        EdgeToVault::Hello(Hello { proto: 1 })
            .write(&mut hello)
            .unwrap();
        edge.say(&hello).await;
        sleep(NOTHING).await;
        vault.own.has(&BUNDLE);
        sleep(NOTHING).await;
        assert_eq!(vault.own.asked(), 0);
        first.reads_and_says(Outcome::Stored);
        assert_eq!(edge.hear().await, Said::Ack(1));
        assert_eq!(patiently(edge.hear_or_end()).await, None);
        assert_eq!(end(link).await, End::SecondHello);
    });
}

#[test]
fn t6_a_link_that_breaks_in_the_frame_never_counts_it_as_written() {
    // After every byte that the edge takes. The pipe holds one more, so the last byte of all is not tried.
    for taken in 0..frame().len() - 1 {
        paused(async {
            let vault = quiet();
            let (mut edge, link) = vault.link_over(1, REAL);
            vault.own.has(&BUNDLE);
            for _ in 0..taken {
                patiently(edge.stream.read_u8()).await.unwrap();
            }
            drop(edge);
            assert_eq!(end(link).await, End::Closed);
            assert_eq!(vault.own.written(), 0, "after {taken}");
        });
    }
}

#[test]
fn t8_a_migration_asks_nothing_drops_a_question_and_withdraws_or_finishes_a_frame() {
    // Before there is anything.
    paused(async {
        let vault = quiet();
        vault.migration.send_replace(true);
        let (mut edge, _link) = vault.link();
        edge.only_pong().await;
        vault.own.has(&BUNDLE);
        sleep(seconds(10)).await;
        assert_eq!(vault.own.asked(), 0);
        silent(&mut edge).await;
    });
    // While the question runs: it is dropped, so its yes is not used.
    paused(async {
        let vault = quiet();
        let (mut edge, _link) = vault.link();
        vault.own.set(|state| state.takes = seconds(2));
        vault.own.has(&BUNDLE);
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
        vault.own.has(&BUNDLE);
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
    // A frame that is half taken is finished.
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link_over(8, REAL);
        vault.own.has(&BUNDLE);
        sleep(seconds(1)).await;
        vault.migration.send_replace(true);
        sleep(seconds(1)).await;
        assert_eq!(next_frame(&mut edge).await, frame());
        until(|| vault.own.written() == 1).await;
        assert!(!link.is_finished());
    });
    // And the 5 s hold for it.
    paused(async {
        let vault = quiet();
        let (_edge, link) = vault.link_over(8, REAL);
        vault.own.has(&BUNDLE);
        sleep(seconds(1)).await;
        vault.migration.send_replace(true);
        assert_eq!(link.await.unwrap(), End::OwnLate);
    });
}

#[test]
fn t9_four_records_in_every_order_with_a_frame_between_two_answers() {
    let mut orders = Vec::new();
    for a in 1..=4_u8 {
        for b in 1..=4 {
            for c in 1..=4 {
                let d = 10_u8.wrapping_sub(a + b + c);
                if a != b && a != c && b != c && (1..=4).contains(&d) {
                    orders.push([a, b, c, d]);
                }
            }
        }
    }
    assert_eq!(orders.len(), 24);
    for order in orders {
        for stored in 1..=4 {
            paused(async {
                let (vault, calls) = hangs();
                let (mut edge, _link) = vault.link();
                let mut hanging = Vec::new();
                for id in 1..=4 {
                    edge.say(&record(id, LENS).concat()).await;
                    hanging.push(Some(call(&calls, id).await));
                }
                for id in order {
                    let call = hanging[usize::from(id - 1)].take().unwrap();
                    let said = if id == stored {
                        call.reads_and_says(Outcome::Stored);
                        Said::Ack(id)
                    } else {
                        call.reads_and_says(Outcome::Refused(Why::VaultFull));
                        Said::Nack(id, 1)
                    };
                    assert_eq!(edge.hear().await, said);
                    vault.own.has(&BUNDLE);
                    assert_eq!(edge.hear().await, Said::Own(7));
                }
            });
        }
    }
}

#[test]
fn t10_ten_thousand_records_with_frames_in_between_keep_the_count_of_the_places() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, link) = vault.link();
        vault.own.set(|state| state.for_ever = true);
        let mut three = Vec::new();
        for id in 1..=3 {
            edge.say(&record(id, LENS).concat()).await;
            three.push(call(&calls, id).await);
        }
        vault.own.has(&BUNDLE);
        // The fourth is answered at once, each time. Own frames come before and after its answer.
        let fourth = deliver(ids(4), &[], [0; 4]);
        for _ in 0..10_000 {
            edge.say(&fourth).await;
            while edge.hear().await == Said::Own(7) {}
        }
        assert!(!link.is_finished());
        // A frame counts as no answer: after four records without one, the fifth still ends the link.
        edge.say(&record(4, LENS).concat()).await;
        three.push(call(&calls, 4).await);
        for _ in 0..10 {
            assert_eq!(edge.hear().await, Said::Own(7));
        }
        vault.own.set(|state| {
            state.for_ever = false;
            state.bytes = None;
        });
        edge.say(&record(5, LENS)[0][..5]).await;
        // Until the link has read it, which must be before an answer goes out.
        sleep(NOTHING).await;
        three.clear();
        while patiently(edge.hear_or_end()).await.is_some() {}
        assert_eq!(end(link).await, End::Refused(FrameError::Order));
    });
}

#[test]
fn t11_bytes_that_make_no_frame_write_nothing_and_leave_the_link_alive() {
    paused(async {
        let vault = quiet();
        let (mut edge, link) = vault.link();
        vault.own.set(|state| state.for_ever = true);
        // Longer than a frame may be (SCR-036). It is given again and again.
        vault.own.has(&vec![0; LARGEST_FRAME]);
        until(|| vault.notices().len() > 2).await;
        for _ in 0..3 {
            edge.only_pong().await;
        }
        assert!(!link.is_finished());
        assert!(vault.notices().iter().all(|n| *n == Notice::OwnUnsendable));
        assert_eq!(vault.own.written(), 0);
    });
}

#[test]
fn inv_7_no_debug_and_no_notice_shows_the_bytes_of_a_frame() {
    paused(async {
        let vault = quiet();
        let (_edge, link) = vault.link_over(8, REAL);
        vault.own.has(&[0xcd; 30]);
        let ended = link.await.unwrap();
        vault.own.has(&vec![0xcd; LARGEST_FRAME]);
        let (_edge, _link) = vault.link();
        until(|| !vault.notices().is_empty()).await;
        let shown = format!("{ended:?} {:?}", vault.notices()[0]);
        assert_eq!(shown, "OwnLate OwnUnsendable");
    });
}

/// The loop is held from the question on, and polled again after `held`.
async fn held(held: Duration, then_no: bool, pipe: usize) {
    let vault = quiet();
    let (edge, stream) = duplex(pipe);
    let mut edge = Edge::new(edge);
    let mut link = Box::pin(vault.serve(stream, REAL));
    vault
        .own
        .set(|state| state.takes = Duration::from_millis(10));
    vault.own.has(&BUNDLE);
    asked(&vault, &mut link, 1).await;
    vault.own.set(|state| state.no = then_no);
    sleep(held).await;
    let link = tokio::spawn(link);
    if then_no {
        silent(&mut edge).await;
        assert_eq!((vault.own.asked(), vault.own.written()), (2, 0));
    } else {
        // The second question takes its time too.
        sleep(NOTHING).await;
        assert_eq!(next_frame(&mut edge).await, frame());
        until(|| vault.own.written() == 1).await;
        assert_eq!(vault.own.asked(), 2);
    }
    assert!(!link.is_finished());
}

#[test]
fn t13_a_yes_that_the_held_loop_takes_late_is_thrown_away() {
    for after in [Duration::from_millis(5100), seconds(70)] {
        for then_no in [true, false] {
            paused(held(after, then_no, PIPE));
        }
    }
}

/// The same hold, with half of the frame in the connection: no byte follows.
#[test]
fn t13_a_half_written_frame_of_a_held_loop_gets_no_byte_more() {
    paused(async {
        let vault = quiet();
        let (edge, stream) = duplex(8);
        let mut edge = Edge::new(edge);
        let mut link = Box::pin(vault.serve(stream, REAL));
        vault.own.has(&BUNDLE);
        asked(&vault, &mut link, 1).await;
        assert!(timeout(NOTHING, &mut link).await.is_err());
        sleep(seconds(10)).await;
        // There is room now, and the loop gets its turn.
        let mut read = vec![0; 8];
        patiently(edge.stream.read_exact(&mut read)).await.unwrap();
        assert_eq!(link.await, End::OwnLate);
        read.extend(rest(&mut edge).await);
        assert_eq!(read, frame()[..8]);
        assert_eq!(vault.own.written(), 0);
    });
}

#[test]
fn t14_the_question_is_answered_while_a_piece_waits_for_the_disk() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, _link) = vault.link();
        let frames = record(1, LONG);
        edge.say(&frames[..2].concat()).await;
        let first = call(&calls, 1).await;
        vault.own.set(|state| state.takes = seconds(2));
        edge.say(&frames[2..].concat()).await;
        sleep(seconds(70)).await;
        vault.own.has(&BUNDLE);
        let asked = Instant::now();
        assert_eq!(edge.hear_or_end().await, Some(Said::Own(7)));
        assert!(asked.elapsed() < seconds(5));
        assert_eq!((vault.own.asked(), vault.own.written()), (1, 1));
        first.reads_and_says(Outcome::Stored);
        assert_eq!(edge.hear().await, Said::Ack(1));
    });
}
