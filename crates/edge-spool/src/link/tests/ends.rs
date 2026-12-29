//! What each kind of end leaves behind, and what goes on the next connection.

use std::sync::Arc;

use inkfold_evp::FrameError;
use tokio::io::AsyncReadExt;
use tokio::time::{Instant, sleep};

use super::fakes::{
    Body, FakePort, SMALL, TICK, Vault, ack, link, nack, paused, pong, seconds, soon, start,
    start_real,
};
use crate::link::{End, Link};

/// Larger than the pipes of these tests, so that it cannot be written to its end.
const LONG: Body = Body {
    size: 1000,
    ..SMALL
};
const PIPE: usize = 64;

/// The first of the records in flight waits half a step to a whole one, and the others go at once.
async fn goes_again(mut link: Link, port: &Arc<FakePort>, first: u8, others: &[u8]) {
    let lost = Instant::now();
    let now = link.start.elapsed();
    assert_eq!(link.window.next_send(now), None, "the link counts as up");
    let mut vault = Vault::connect(link, port, PIPE);
    assert_eq!(vault.records(others.len()).await, others);
    assert!(lost.elapsed() < TICK);
    assert_eq!(vault.record().await, first);
    let waited = lost.elapsed().as_millis();
    assert!((2500..=5002).contains(&waited), "{waited}");
    for record in others.iter().chain([&first]) {
        vault.ack(*record).await;
    }
    sleep(TICK).await;
    assert_eq!(port.delivered(), [others, &[first]].concat());
    assert_eq!(vault.close().await.1.why, End::Closed);
}

#[test]
fn after_every_end_the_first_record_waits_and_the_others_go_at_once() {
    for end in [
        End::Closed,
        End::Refused(FrameError::Length),
        End::Stalled,
        End::Unfinished,
        End::EarlyAnswer,
        End::SecondWelcome,
        End::Silent,
        End::Stuck,
    ] {
        paused(async {
            let mut vault = match end {
                End::Silent | End::Stuck => start_real([], PIPE),
                _ => start([], PIPE),
            };
            let port = Arc::clone(&vault.port);
            match end {
                End::Unfinished => port.body(
                    4,
                    Body {
                        stops_at: Some(9),
                        ..LONG
                    },
                ),
                End::EarlyAnswer | End::Stuck => port.body(4, LONG),
                _ => {}
            }
            port.add(1..=4);
            assert_eq!(vault.records(3).await, [1, 2, 3]);
            assert_eq!(vault.beginning().await.0, 4);
            match end {
                End::Refused(_) => vault.say(&[0; 4]).await,
                End::Stalled => vault.say(&[0]).await,
                End::EarlyAnswer => vault.ack(4).await,
                End::SecondWelcome => vault.say(&[0, 0, 0, 2, 0x81, 1]).await,
                End::Stuck => {
                    sleep(seconds(60)).await;
                    vault.say(&pong()).await;
                }
                _ => {}
            }
            let (link, ended) = if end == End::Closed {
                vault.close().await
            } else {
                vault.ended().await
            };
            assert_eq!(ended.why, end);
            assert_eq!(port.delivered(), []);
            port.body(4, SMALL);
            goes_again(link, &port, 1, &[2, 3, 4]).await;
        });
    }
}

#[test]
fn a_writing_half_that_fails_ends_the_link_while_nothing_comes_in() {
    paused(async {
        let mut vault = start([1], PIPE);
        let port = Arc::clone(&vault.port);
        assert_eq!(vault.record().await, 1);
        // Nobody reads any more, and the other direction stays open.
        let (_, nobody) = tokio::io::duplex(1);
        vault.from_edge = nobody;
        port.add([2]);
        let (link, ended) = vault.ended().await;
        assert_eq!(ended.why, End::Closed);
        assert_eq!(port.begun(), 1);
        port.forget_begun();
        goes_again(link, &port, 1, &[2]).await;
    });
}

/// It cannot have the whole record, so nothing may be deleted.
#[test]
fn an_answer_for_the_record_that_is_being_written_ends_the_link_and_deletes_nothing() {
    for answer in [ack(1), nack(1, 0)] {
        paused(async {
            let mut vault = start([], PIPE);
            let port = Arc::clone(&vault.port);
            port.body(1, LONG);
            port.add([1]);
            vault.beginning().await;
            vault.say(&answer).await;
            let (link, ended) = vault.ended().await;
            assert_eq!(ended.why, End::EarlyAnswer);
            assert_eq!(ended.not_in_flight, 0);
            assert_eq!(port.delivered(), []);
            goes_again(link, &port, 1, &[]).await;
        });
    }
}

/// SCR-044: the vault would read any further byte as the rest of the body.
#[test]
fn after_an_unfinished_record_the_link_ends_at_once_and_no_byte_follows() {
    for written in [0, 1, 40] {
        paused(async {
            let mut vault = start([], PIPE);
            let port = Arc::clone(&vault.port);
            let stops_at = Some(written);
            port.body(1, Body { stops_at, ..LONG });
            let begin = Instant::now();
            port.add([1, 2, 3]);
            let (link, ended) = vault.ended().await;
            assert_eq!(ended.why, End::Unfinished);
            assert!(begin.elapsed() < TICK);
            let mut got = Vec::new();
            soon(vault.from_edge.read_to_end(&mut got)).await.unwrap();
            assert_eq!(got.len(), written);
            // The others never went, so they are not behind anything.
            assert_eq!(port.begun(), 1);
            port.forget_begun();
            port.body(1, SMALL);
            goes_again(link, &port, 1, &[2, 3]).await;
        });
    }
}

/// A caller that drops the future has told nobody of the loss. The next connection makes up for it.
#[test]
fn a_connection_that_the_caller_drops_loses_no_record() {
    paused(async {
        let port = Arc::new(FakePort::default());
        port.add([1]);
        let mut link = link();
        {
            let (_vault, stream) = tokio::io::duplex(PIPE);
            let serve = link.serve(stream, &*port);
            assert!(tokio::time::timeout(TICK, serve).await.is_err());
        }
        assert_eq!(port.begun(), 1);
        port.forget_begun();
        let mut vault = Vault::connect(link, &port, PIPE);
        assert_eq!(vault.record().await, 1);
        vault.ack(1).await;
        sleep(TICK).await;
        assert_eq!(port.delivered(), [1]);
    });
}
