use std::pin::pin;

use tokio::time::{Instant, advance, timeout};

use super::*;

const LENS: [u32; 4] = [3, 4, 5, 2];
/// Less than a tick of the timer.
const FLOOD: Duration = Duration::from_micros(700);
/// No link ends for its times.
const ENDLESS: Times = Times {
    silent: Duration::MAX,
    frame: Duration::MAX,
};

/// Waits for the end, and says how. It must come after this many seconds since `since`.
async fn ends_after(link: JoinHandle<End>, since: Instant, expected: u64) -> End {
    let end = link.await.unwrap();
    assert_at(since, expected);
    end
}

/// A timer is late by 1 ms at most.
fn assert_at(since: Instant, expected: u64) {
    let took = since.elapsed();
    let expected = seconds(expected);
    let tick = Duration::from_millis(2);
    assert!((expected..expected + tick).contains(&took), "{took:?}");
}

#[test]
fn a_silent_link_ends_after_120_s_and_any_byte_counts() {
    paused(async {
        let vault = Vault::new(Arc::new(Shelf::default()));
        let begin = Instant::now();
        let (_edge, link) = vault.link();
        assert_eq!(ends_after(link, begin, 120).await, End::Silent);

        let (mut edge, link) = vault.link();
        for _ in 0..100 {
            sleep(seconds(119)).await;
            edge.say(&PING).await;
        }
        // One byte of a frame.
        sleep(seconds(119)).await;
        edge.say(&PING[..1]).await;
        let last = Instant::now();
        assert_eq!(ends_after(link, last, 60).await, End::Stalled);
    });
}

/// Nobody polls the link while its time runs out, so the timer and the bytes are both there when it gets its turn.
#[test]
fn what_lies_unread_when_the_time_is_over_keeps_the_link() {
    let [begins, piece] = &record(1, LENS)[..] else {
        panic!("two frames");
    };
    // A `Ping` when 120 s are over, and a piece when its 60 s are.
    for (before, then) in [(&[][..], &PING[..]), (begins, piece)] {
        paused(async {
            let vault = Vault::new(Arc::new(Shelf::default()));
            let (edge, stream) = duplex(PIPE);
            let mut edge = Edge::new(edge);
            let mut link = pin!(vault.serve(stream, REAL));
            edge.say(before).await;
            assert!(timeout(seconds(50), &mut link).await.is_err());
            edge.say(then).await;
            sleep(seconds(80)).await;
            let read = Instant::now();
            // The stand-in has a thread, but nothing here waits for it.
            assert_eq!(link.await, End::Silent);
            assert_at(read, 120);
        });
    }
}

#[test]
fn a_peer_that_takes_nothing_ends_the_link_120_s_after_its_last_byte() {
    // The second one sends faster than the timer ticks, so there is always something to read.
    for every in [seconds(1), FLOOD] {
        paused(async {
            let vault = Vault::new(Arc::new(Shelf::default()));
            let (mut edge, link) = vault.link_over(16, REAL);
            let mut stuck = Instant::now();
            for sent in 1.. {
                // After the end nobody takes it.
                if edge.stream.write_all(&PING).await.is_err() {
                    break;
                }
                // The pipe takes three and the first byte of the fourth.
                if sent == 4 {
                    stuck = Instant::now();
                }
                assert!(stuck.elapsed() < seconds(200), "it never ends");
                advance(every).await;
            }
            assert_eq!(end(link).await, End::Stuck);
            let took = stuck.elapsed();
            assert!(
                (seconds(120)..seconds(120) + 2 * every + FLOOD * 3).contains(&took),
                "{took:?}"
            );
        });
    }
}

/// The same, but the bytes are taken in the last moment.
#[test]
fn a_write_that_moves_in_time_keeps_the_link() {
    paused(async {
        let vault = Vault::new(Arc::new(Shelf::default()));
        let (mut edge, link) = vault.link_over(16, REAL);
        for _ in 0..5 {
            edge.say(&PING).await;
        }
        for _ in 0..3 {
            sleep(seconds(119)).await;
            edge.say(&PING).await;
            assert_eq!(edge.hear().await, Said::Pong);
        }
        assert!(!link.is_finished());
    });
}

/// One `Ack` takes 370 s, but never 120 s without a byte.
#[test]
fn a_peer_that_takes_an_answer_byte_by_byte_keeps_the_link() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, link) = vault.link_over(1, REAL);
        edge.say(&record(1, LENS).concat()).await;
        call(&calls, 1).await.reads_and_says(Outcome::Stored);
        vault.idle().await;
        for taken in 0..37 {
            sleep(seconds(10)).await;
            let byte = patiently(edge.stream.read_u8()).await;
            edge.unread.push(byte.expect("the link ended"));
            if taken % 6 == 0 {
                // So that it is not silent.
                edge.say(&PING).await;
            }
        }
        assert_eq!(edge.hear().await, Said::Ack(1));
        assert!(!link.is_finished());
    });
}

#[test]
fn a_link_that_its_disk_holds_up_reads_on_when_the_disk_is_back() {
    // After 130 s the silent time is over too.
    for held in [70, 130] {
        paused(async {
            let (vault, calls) = hangs();
            let (mut edge, link) = vault.link();
            let frames = record(1, [3, 4, 400_000, 0]);
            edge.say(&frames[..2].concat()).await;
            let call = call(&calls, 1).await;
            edge.say(&frames[2..].concat()).await;
            sleep(seconds(held)).await;
            call.reads_and_says(Outcome::Stored);
            assert_eq!(edge.hear().await, Said::Ack(1));
            edge.only_pong().await;
            assert!(!link.is_finished());
        });
    }
}

/// Reads one piece each time that it is told to, and the rest once nobody is there to tell.
struct Slow(Mutex<mpsc::Receiver<()>>);

#[cfg(test)]
impl Take for Slow {
    fn take(&self, _: &Checked, _: &[u8], _: &[u8], body: &mut dyn Read) -> Outcome {
        let mut piece = vec![0; PIECE];
        while self.0.lock().unwrap().recv().is_ok() {
            body.read_exact(&mut piece).unwrap();
        }
        body.read_to_end(&mut Vec::new()).unwrap();
        Outcome::Stored
    }
}

/// Each piece is late when its turn comes, and each lay there already.
#[test]
fn a_disk_that_holds_up_every_piece_keeps_the_link() {
    paused(async {
        let (go, wait) = mpsc::channel();
        let vault = Vault::new(Arc::new(Slow(Mutex::new(wait))));
        let (mut edge, _link) = vault.link();
        edge.say(&record(1, [3, 4, 600_000, 0]).concat()).await;
        for _ in 0..8 {
            sleep(seconds(70)).await;
            go.send(()).unwrap();
            // Until the thread has taken it and the link has read on.
            for _ in 0..200 {
                std::thread::sleep(Duration::from_micros(100));
                yield_now().await;
            }
        }
        drop(go);
        assert_eq!(edge.hear().await, Said::Ack(1));
    });
}

#[test]
fn a_ping_does_not_put_off_the_end_of_a_record_whose_next_piece_is_owed() {
    for frames in [1, 2] {
        paused(async {
            let vault = Vault::new(Arc::new(Shelf::default()));
            let (mut edge, link) = vault.link();
            edge.say(&record(1, [3, 4, 200_000, 0])[..frames].concat())
                .await;
            let begin = Instant::now();
            sleep(seconds(30)).await;
            edge.only_pong().await;
            assert_eq!(ends_after(link, begin, 60).await, End::Stalled);
            vault.idle().await;
            assert_eq!(vault.take.stored(), [0; 0]);
        });
    }
}

/// What has arrived is read before the end, and this edge always has something there.
#[test]
fn pings_without_end_do_not_hold_a_record_open() {
    paused(async {
        let vault = Vault::new(Arc::new(Shelf::default()));
        let (mut edge, link) = vault.link();
        edge.say(&record(1, LENS)[0]).await;
        let begin = Instant::now();
        while edge.stream.write_all(&PING).await.is_ok() {
            assert!(begin.elapsed() < seconds(200), "it never ends");
            // The next `Ping` is there before the link gets its turn.
            advance(FLOOD).await;
            // Its answers must not fill the pipe.
            edge.stream.read_buf(&mut edge.unread).await.ok();
            edge.unread.clear();
        }
        assert_eq!(end(link).await, End::Stalled);
        let took = begin.elapsed();
        assert!((seconds(60)..seconds(121)).contains(&took), "{took:?}");
    });
}

#[test]
fn a_missing_answer_ends_nothing() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, _link) = vault.link();
        edge.say(&record(1, LENS).concat()).await;
        let call = call(&calls, 1).await;
        for _ in 0..3 * 2880 {
            sleep(seconds(30)).await;
            edge.only_pong().await;
        }
        call.reads_and_says(Outcome::Stored);
        assert_eq!(edge.hear().await, Said::Ack(1));
    });
}

#[test]
fn four_places_taken_for_an_hour_are_told_once() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, _link) = vault.link_over(PIPE, ENDLESS);
        let mut four = Vec::new();
        for id in 1..=4 {
            edge.say(&record(id, LENS).concat()).await;
            four.push(call(&calls, id).await);
        }
        edge.only_pong().await;
        sleep(seconds(3599)).await;
        assert_eq!(vault.notices(), []);
        sleep(seconds(2)).await;
        assert_eq!(vault.notices(), [Notice::NoPlace]);
        sleep(seconds(10_000)).await;
        assert_eq!(vault.notices(), [Notice::NoPlace]);

        // A place was free, so the hour begins again.
        four.remove(0).reads_and_says(Outcome::Stored);
        assert_eq!(edge.hear().await, Said::Ack(1));
        edge.say(&record(5, LENS).concat()).await;
        let _fifth = call(&calls, 5).await;
        edge.only_pong().await;
        sleep(seconds(3599)).await;
        assert_eq!(vault.notices(), [Notice::NoPlace]);
        sleep(seconds(2)).await;
        assert_eq!(vault.notices(), [Notice::NoPlace; 2]);
    });
}

/// The records of an ended link end without a word to the new one.
#[test]
fn a_place_that_an_ended_link_gave_back_starts_the_hour_again() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut old, _) = vault.link_over(PIPE, ENDLESS);
        let mut four = Vec::new();
        for id in 1..=4 {
            old.say(&record(id, LENS).concat()).await;
            four.push(call(&calls, id).await);
        }
        drop(old);
        let (mut edge, _link) = vault.link_over(PIPE, ENDLESS);
        edge.only_pong().await;
        sleep(seconds(3000)).await;
        four.remove(0).reads_and_says(Outcome::Stored);
        until(|| vault.work.taken() == 3).await;
        // The hour of the first four is over, but three are taken.
        sleep(seconds(1000)).await;
        assert_eq!(vault.notices(), []);
        edge.say(&record(5, LENS).concat()).await;
        let _fifth = call(&calls, 5).await;
        edge.only_pong().await;
        sleep(seconds(3500)).await;
        assert_eq!(vault.notices(), []);
        sleep(seconds(101)).await;
        assert_eq!(vault.notices(), [Notice::NoPlace]);
    });
}
