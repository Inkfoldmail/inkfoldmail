use std::net::SocketAddr;

use tokio::io::{AsyncWriteExt, duplex};

use super::*;
use crate::testing::{hello_for, paused, settings};

const HOUR: Duration = Duration::from_hours(1);

fn nowhere() -> SocketAddr {
    "127.0.0.1:1".parse().unwrap()
}

fn numbers() -> Settings {
    settings(nowhere(), nowhere())
}

/// Sends `input` in pieces of `size`, one a second, and holds the connection open. Returns the end of the
/// wait and how long it took since the accept, which was `before` ago.
fn wait(input: Vec<u8>, size: usize, before: Duration) -> (Hello, Duration) {
    paused(async move {
        let accepted = Instant::now();
        sleep(before).await;
        let (mut near, mut gate) = duplex(64);
        tokio::spawn(async move {
            for piece in input.chunks(size) {
                near.write_all(piece).await.unwrap();
                sleep(Duration::from_secs(1)).await;
            }
            sleep(HOUR).await;
        });
        let end = hello(&mut gate, accepted, &numbers()).await;
        (end, accepted.elapsed())
    })
}

#[test]
fn inv_5_the_hello_deadline_counts_from_the_accept_and_does_not_start_again() {
    let input = hello_for("mail-api.example.org");
    // A byte every second; nothing at all; and one that was accepted a while ago.
    for (input, before) in [(input.clone(), 0), (Vec::new(), 0), (input, 4)] {
        let (end, took) = wait(input, 1, Duration::from_secs(before));
        assert!(matches!(end, Hello::Failed));
        assert_eq!(took, Duration::from_secs(10));
    }
}

#[test]
fn a_hello_just_inside_the_deadline_is_read() {
    let input = hello_for("mail-api.example.org");
    let (end, took) = wait(input.clone(), input.len().div_ceil(10), Duration::ZERO);
    let Hello::Named { name, received } = end else {
        panic!("not read");
    };
    assert_eq!(name, b"mail-api.example.org");
    assert_eq!(received, input);
    assert_eq!(took, Duration::from_secs(9));
}

#[test]
fn which_ends_count_towards_a_ban() {
    let ends = |input: &'static [u8]| {
        paused(async move { hello(&mut &input[..], Instant::now(), &numbers()).await })
    };
    // The client left before it sent anything.
    assert!(matches!(ends(b""), Hello::Close));
    for input in [
        &b"\x16"[..],
        b"GET /",
        b"\x16\x03\x01\x00\x00",
        b"\x16\x03\x01\x40\x00",
    ] {
        assert!(matches!(ends(input), Hello::Failed));
    }
    let nameless = include_bytes!("../../fuzz/seeds/no-name");
    assert!(matches!(ends(nameless), Hello::Close));
}

#[test]
fn inv_5_a_connection_without_a_byte_is_closed_after_the_idle_time() {
    paused(async {
        let ((mut near, client), (far, mut there)) = (duplex(64), duplex(64));
        let start = Instant::now();
        let joined =
            tokio::spawn(async move { join(client, b"first".to_vec(), far, &numbers()).await });
        let mut bytes = [0; 5];
        there.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"first");
        // A byte in either direction starts the time again.
        for _ in 0..3 {
            sleep(Duration::from_mins(29)).await;
            near.write_all(b"a").await.unwrap();
            assert_eq!(there.read_u8().await.unwrap(), b'a');
            sleep(Duration::from_mins(29)).await;
            there.write_all(b"b").await.unwrap();
            assert_eq!(near.read_u8().await.unwrap(), b'b');
        }
        assert_eq!(near.read(&mut bytes).await.unwrap(), 0);
        assert_eq!(there.read(&mut bytes).await.unwrap(), 0);
        joined.await.unwrap();
        assert_eq!(start.elapsed(), Duration::from_mins(29 * 6 + 30));
    });
}

#[test]
fn a_slow_reader_is_not_idle_and_one_that_stops_is() {
    paused(async {
        let sent: Vec<u8> = (0..200).collect();
        let ((near, client), (far, mut there)) = (duplex(8), duplex(8));
        let received = sent.clone();
        let joined = tokio::spawn(async move { join(client, received, far, &numbers()).await });
        for eight in sent[..160].chunks(8) {
            sleep(Duration::from_mins(20)).await;
            let mut bytes = [0; 8];
            there.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, eight);
        }
        let stopped = Instant::now();
        joined.await.unwrap();
        assert_eq!(stopped.elapsed(), Duration::from_mins(30));
        drop(near);
    });
}
