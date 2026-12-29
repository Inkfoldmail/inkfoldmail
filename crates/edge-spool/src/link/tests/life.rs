//! The `Ping`, and the ends of a link that seems up and is dead (SCR-055, decision 5).

use std::mem;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, duplex, join};
use tokio::time::{Instant, advance, sleep};

use super::fakes::{
    Body, FakePort, REAL, SMALL, TICK, Vault, ack, paused, pong, seconds, soon, start_real,
};
use crate::link::{End, Link};

const PIPE: usize = 8192;
/// Smaller than the long bodies here.
const NARROW: usize = 64;
const LONG: Body = Body {
    size: 1000,
    ..SMALL
};
const DAY: u64 = 86_400;

fn assert_at(since: Instant, expected: u64) {
    let took = since.elapsed();
    let expected = seconds(expected);
    assert!((expected..expected + TICK).contains(&took), "{took:?}");
}

/// From now on the vault sends a `Pong` at each interval, whatever it reads.
fn keeps_talking(vault: &mut Vault, every: Duration) {
    let (nobody, _) = duplex(1);
    let mut to_edge = mem::replace(&mut vault.to_edge, nobody);
    tokio::spawn(async move {
        while to_edge.write_all(&pong()).await.is_ok() {
            sleep(every).await;
        }
    });
}

#[test]
fn a_link_on_which_nothing_arrives_ends_after_120_s() {
    // Whether or not the vault takes the `Ping`s: the connection taking them is no sign of life.
    for reads in [false, true] {
        paused(async {
            let begin = Instant::now();
            let mut vault = start_real([], PIPE);
            if reads {
                for _ in 0..3 {
                    vault.ping().await;
                }
            }
            assert_eq!(vault.ended().await.1.why, End::Silent);
            assert_at(begin, 120);
        });
    }
}

#[test]
fn a_byte_every_119_s_keeps_the_link_and_120_s_after_the_last_it_ends() {
    paused(async {
        // The pipe holds the `Ping`s of the whole day.
        let mut vault = start_real([], 1 << 16);
        let mut last = Instant::now();
        for _ in 0..=DAY / 119 {
            sleep(seconds(119)).await;
            vault.say(&pong()).await;
            last = Instant::now();
        }
        assert_eq!(vault.ended().await.1.why, End::Silent);
        assert_at(last, 120);
    });
}

/// The clock passes the time while the bytes lie in the pipe.
#[test]
fn a_pong_that_came_in_time_and_is_read_late_keeps_the_link() {
    paused(async {
        let mut vault = start_real([], PIPE);
        sleep(seconds(119)).await;
        vault.say(&pong()).await;
        advance(seconds(5)).await;
        let read = Instant::now();
        assert_eq!(vault.ended().await.1.why, End::Silent);
        assert_at(read, 120);
    });
}

/// 10 bytes a second, and not one byte from the vault.
#[test]
fn a_body_that_is_taken_for_604_s_keeps_the_link() {
    paused(async {
        let port = Arc::new(FakePort::default());
        // The last byte goes into the pipe in second 604.
        let size = 6040 + NARROW;
        port.body(1, Body { size, ..SMALL });
        port.add([1]);
        let begin = Instant::now();
        let mut vault = Vault::connect(Link::new(64, 7, REAL), &port, NARROW);
        for _ in 0..604 {
            sleep(seconds(1)).await;
            vault.from_edge.read_exact(&mut [0; 10]).await.unwrap();
        }
        let mut rest = [0; NARROW];
        vault.from_edge.read_exact(&mut rest).await.unwrap();
        // One, though twenty fell due.
        vault.ping().await;
        assert_at(begin, 604);
        assert_eq!(vault.ended().await.1.why, End::Silent);
        assert_at(begin, 604 + 120);
    });
}

#[test]
fn a_body_that_nobody_takes_any_more_ends_the_link_120_s_after_the_last_bytes() {
    paused(async {
        let mut vault = start_real([], NARROW);
        let size = 6040 + NARROW;
        vault.port.body(1, Body { size, ..SMALL });
        vault.port.add([1]);
        for _ in 0..300 {
            sleep(seconds(1)).await;
            vault.from_edge.read_exact(&mut [0; 10]).await.unwrap();
        }
        let last = Instant::now();
        assert_eq!(vault.ended().await.1.why, End::Stuck);
        assert_at(last, 120);
    });
}

#[test]
fn a_vault_that_talks_and_never_reads_ends_the_link_after_120_s() {
    // A stream that buffers takes the whole record, and then the edge waits in `flush`.
    for buffer in [0, 4096] {
        paused(async {
            let port = Arc::new(FakePort::default());
            port.body(1, LONG);
            port.add([1]);
            let buffered = |input, output| join(input, BufWriter::with_capacity(buffer, output));
            let begin = Instant::now();
            let link = Link::new(64, 7, REAL);
            let mut vault = Vault::connect_over(link, &port, NARROW, buffered);
            keeps_talking(&mut vault, seconds(10));
            assert_eq!(vault.ended().await.1.why, End::Stuck, "{buffer}");
            assert_at(begin, 120);
            assert_eq!(port.delivered(), []);
        });
    }
}

/// Not even a record is needed: the `Ping`s fill the pipe.
#[test]
fn pings_that_nobody_reads_end_the_link_once_the_pipe_is_full() {
    paused(async {
        let begin = Instant::now();
        // Room for two.
        let mut vault = start_real([], 10);
        keeps_talking(&mut vault, seconds(10));
        assert_eq!(vault.ended().await.1.why, End::Stuck);
        assert_at(begin, 90 + 120);
    });
}

/// The edge itself was held up while the vault took the bytes, so the write is tried once more.
#[test]
fn a_write_that_can_go_on_when_its_time_is_over_keeps_the_link() {
    paused(async {
        let mut vault = start_real([], NARROW);
        vault.port.body(1, LONG);
        vault.port.add([1]);
        sleep(seconds(119)).await;
        vault.from_edge.read_exact(&mut [0; NARROW]).await.unwrap();
        advance(seconds(5)).await;
        let mut rest = [0; LONG.size - NARROW];
        soon(vault.from_edge.read_exact(&mut rest)).await.unwrap();
        vault.ping().await;
        vault.port.next_begun();
        vault.ack(1).await;
        sleep(TICK).await;
        assert_eq!(vault.port.delivered(), [1]);
        assert_eq!(vault.close().await.1.why, End::Closed);
    });
}

/// During a migration the vault withholds its answers and goes on answering each `Ping`.
#[test]
fn four_records_without_an_answer_for_three_days_keep_the_link_while_pongs_come() {
    paused(async {
        let begin = Instant::now();
        let mut vault = start_real(1..=5, PIPE);
        assert_eq!(vault.records(4).await, [1, 2, 3, 4]);
        for _ in 0..8640 {
            vault.ping().await;
            vault.say(&pong()).await;
        }
        assert_at(begin, 3 * DAY);
        for record in 1..=4 {
            vault.ack(record).await;
        }
        assert_eq!(vault.record().await, 5);
        assert_eq!(vault.port.delivered(), [1, 2, 3, 4]);
        assert_eq!(vault.close().await.1.why, End::Closed);
    });
}

#[test]
fn a_ping_that_falls_due_three_times_during_a_record_goes_once_and_right_behind_it() {
    paused(async {
        let begin = Instant::now();
        let mut vault = start_real([], PIPE);
        let takes = seconds(100);
        vault.port.body(1, Body { takes, ..SMALL });
        vault.port.add([1, 2]);
        assert_eq!(vault.record().await, 1);
        vault.ping().await;
        assert_eq!(vault.record().await, 2);
        assert_at(begin, 100);
        // The next one at its own time, and not 30 s after the late one.
        vault.ping().await;
        assert_at(begin, 120);
    });
}

#[test]
fn a_ping_goes_every_30_s_whatever_arrives() {
    for every in [seconds(30), seconds(1)] {
        paused(async {
            let begin = Instant::now();
            let mut vault = start_real([], PIPE);
            keeps_talking(&mut vault, every);
            for count in 1..=100 {
                vault.ping().await;
                assert_at(begin, count * 30);
            }
        });
    }
}

/// A frame that has begun keeps its own time, which is the shorter one.
#[test]
fn a_frame_that_stalls_on_a_link_with_real_times_ends_it_as_stalled() {
    paused(async {
        let mut vault = start_real([], PIPE);
        sleep(seconds(100)).await;
        let began = Instant::now();
        vault.say(&ack(1)[..20]).await;
        assert_eq!(vault.ended().await.1.why, End::Stalled);
        assert_at(began, super::fakes::WAIT.as_secs());
    });
}
