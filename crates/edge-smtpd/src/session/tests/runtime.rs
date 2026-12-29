//! On a real Tokio runtime with its real clock, over an in-memory pipe.

use std::marker::PhantomData;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::task::{JoinHandle, yield_now};

use super::fakes::{NoTls, Run, Seen, World};

fn on_the_real_clock<T>(work: impl Future<Output = T>) -> T {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_time().build().unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), work)
            .await
            .unwrap()
    })
}

fn connect() -> (DuplexStream, JoinHandle<World>) {
    let (client, server) = duplex(256);
    (
        client,
        tokio::spawn(Run::new().serve(server, NoTls(PhantomData))),
    )
}

/// Sends `bytes` and reads up to and including `last`.
async fn exchange(client: &mut DuplexStream, bytes: &str, last: &str) {
    client.write_all(bytes.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    while !got.ends_with(format!("{last}\r\n").as_bytes()) {
        got.push(client.read_u8().await.unwrap());
    }
}

const OPEN: &str = "EHLO a\r\nMAIL FROM:<a@example.org>\r\nRCPT TO:<b@example.com>\r\n";

#[test]
fn a_whole_session_by_data_and_one_in_chunks() {
    on_the_real_clock(async {
        let (mut client, session) = connect();
        exchange(&mut client, OPEN, "250 2.1.5").await;
        exchange(&mut client, "DATA\r\n", "354 Start mail input").await;
        exchange(&mut client, "Hi\r\n.\r\n", "250 2.6.0").await;
        exchange(&mut client, "QUIT\r\n", "221 2.0.0 edge.example").await;
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        let world = session.await.unwrap();
        assert_eq!(world.seen(), [Seen::Begin, Seen::Stored(r"Hi\r\n".into())]);

        let (mut client, session) = connect();
        exchange(&mut client, OPEN, "250 2.1.5").await;
        exchange(&mut client, "BDAT 3\r\nHi\r", "250 2.0.0").await;
        exchange(&mut client, "BDAT 1 LAST\r\n\n", "250 2.6.0").await;
        exchange(&mut client, "QUIT\r\n", "221 2.0.0 edge.example").await;
        let world = session.await.unwrap();
        assert_eq!(world.seen(), [Seen::Begin, Seen::Stored(r"Hi\r\n".into())]);
    });
}

/// A write of their own, right behind the one with `DATA`: they are there at the one look.
#[test]
fn bytes_after_data_in_a_write_of_their_own() {
    on_the_real_clock(async {
        let (mut client, session) = connect();
        exchange(&mut client, OPEN, "250 2.1.5").await;
        client.write_all(b"DATA\r\n").await.unwrap();
        client.write_all(b"Hi\r\n.\r\n").await.unwrap();
        let mut rest = String::new();
        client.read_to_string(&mut rest).await.unwrap();
        assert_eq!(rest, "554 5.5.1\r\n");
        assert_eq!(session.await.unwrap().stored(), 0);
    });
}

/// One look misses bytes that come after it. They are then content, and never commands.
#[test]
fn bytes_that_one_look_misses_are_content() {
    on_the_real_clock(async {
        let (mut client, session) = connect();
        exchange(&mut client, OPEN, "250 2.1.5").await;
        client.write_all(b"DATA\r\n").await.unwrap();
        // The session answers now, and the client does not wait to read it.
        yield_now().await;
        exchange(&mut client, "NOOP\r\n.\r\n", "250 2.6.0").await;
        drop(client);
        let world = session.await.unwrap();
        assert_eq!(
            world.seen(),
            [Seen::Begin, Seen::Stored(r"NOOP\r\n".into())]
        );
    });
}

#[test]
fn a_client_that_closes_in_the_middle_of_a_message() {
    on_the_real_clock(async {
        let (mut client, session) = connect();
        exchange(&mut client, OPEN, "250 2.1.5").await;
        exchange(&mut client, "DATA\r\n", "354 Start mail input").await;
        client.write_all(b"Hi\r\n.\r").await.unwrap();
        drop(client);
        let world = session.await.unwrap();
        assert_eq!(
            world.seen(),
            [Seen::Begin, Seen::Abandoned(r"Hi\r\n".into())]
        );
    });
}

#[test]
fn a_slow_session_does_not_hold_up_another() {
    on_the_real_clock(async {
        let (mut slow, slow_session) = connect();
        exchange(&mut slow, OPEN, "250 2.1.5").await;
        exchange(&mut slow, "DATA\r\n", "354 Start mail input").await;
        slow.write_all(b"slow").await.unwrap();

        let (mut quick, quick_session) = connect();
        exchange(&mut quick, OPEN, "250 2.1.5").await;
        exchange(&mut quick, "BDAT 5 LAST\r\nquick", "250 2.6.0").await;
        drop(quick);
        assert_eq!(quick_session.await.unwrap().stored(), 1);

        exchange(&mut slow, "\r\n.\r\n", "250 2.6.0").await;
        drop(slow);
        let world = slow_session.await.unwrap();
        assert_eq!(
            world.seen(),
            [Seen::Begin, Seen::Stored(r"slow\r\n".into())]
        );
    });
}
