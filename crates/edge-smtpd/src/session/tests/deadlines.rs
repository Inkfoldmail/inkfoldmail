//! How long the session waits, on tokio's paused clock.

use std::future::pending;
use std::marker::PhantomData;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};

use super::fakes::{NoTls, PEER, Run, Seen, World, paused, settings};
use crate::ports::Upgrade;

/// tokio's timers fire up to a millisecond late.
const TICK: Duration = Duration::from_millis(2);
const FIVE: Duration = Duration::from_mins(5);
const TEN: Duration = Duration::from_mins(10);
const ALMOST_FIVE: Duration = FIVE.saturating_sub(TICK);
const ALMOST_TEN: Duration = TEN.saturating_sub(TICK);

struct Client {
    stream: DuplexStream,
    session: JoinHandle<World>,
    world: World,
}

impl Client {
    /// `pipe` is how many bytes fit between the two.
    fn new(pipe: usize) -> Self {
        let (stream, server) = duplex(pipe);
        let run = Run::new();
        let world = run.world.clone();
        let session = tokio::spawn(run.serve(server, NoTls(PhantomData)));
        Self {
            stream,
            session,
            world,
        }
    }

    async fn greeted() -> Self {
        let mut client = Self::new(4096);
        client.expect("220 edge.example").await;
        client
    }

    /// With a transaction that has a recipient.
    async fn opened() -> Self {
        Self::opened_through(4096).await
    }

    async fn opened_through(pipe: usize) -> Self {
        let mut client = Self::new(pipe);
        client.expect("220 edge.example").await;
        for (command, last) in [
            ("EHLO a\r\n", "250 STARTTLS"),
            ("MAIL FROM:<>\r\n", "250 2.1.0"),
            ("RCPT TO:<b@x>\r\n", "250 2.1.5"),
        ] {
            client.send(command).await;
            while client.line().await != last {}
        }
        client
    }

    async fn send(&mut self, bytes: &str) {
        self.stream.write_all(bytes.as_bytes()).await.unwrap();
    }

    async fn line(&mut self) -> String {
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            line.push(self.stream.read_u8().await.unwrap());
        }
        line.truncate(line.len() - 2);
        String::from_utf8(line).unwrap()
    }

    async fn expect(&mut self, line: &str) {
        assert_eq!(self.line().await, line);
    }

    /// The session says that the time is over, `wait` after `start`, and closes.
    async fn expect_timeout(mut self, start: Instant, wait: Duration) -> World {
        self.expect("421 4.4.2 edge.example").await;
        let waited = start.elapsed();
        assert!(waited >= wait && waited <= wait + TICK, "{waited:?}");
        assert_eq!(self.stream.read(&mut [0; 1]).await.unwrap(), 0);
        self.session.await.unwrap()
    }
}

#[test]
fn inv_5_five_minutes_for_a_command() {
    paused(async {
        let mut client = Client::greeted().await;
        for _ in 0..3 {
            sleep(ALMOST_FIVE).await;
            client.send("NOOP\r\n").await;
            client.expect("250 2.0.0").await;
        }
        client.expect_timeout(Instant::now(), FIVE).await;
    });
}

#[test]
fn inv_5_a_byte_does_not_start_the_five_minutes_again() {
    paused(async {
        let mut client = Client::greeted().await;
        let start = Instant::now();
        for byte in ["N", "O", "O", "P"] {
            sleep(Duration::from_mins(1)).await;
            client.send(byte).await;
        }
        client.expect_timeout(start, FIVE).await;

        let mut client = Client::greeted().await;
        let start = Instant::now();
        for byte in ["N", "O", "O", "P", "\r"] {
            sleep(Duration::from_secs(59)).await;
            client.send(byte).await;
        }
        client.send("\nNO").await;
        client.expect("250 2.0.0").await;
        assert_eq!(start.elapsed(), Duration::from_secs(5 * 59));
        // The next command has begun, and its time runs from the answer to the last one.
        client.expect_timeout(Instant::now(), FIVE).await;
    });
}

#[test]
fn inv_5_ten_minutes_for_the_next_bytes_of_data() {
    paused(async {
        let mut client = Client::opened().await;
        client.send("DATA\r\n").await;
        client.expect("354 Start mail input").await;
        // More than an hour in all, and some bytes give the session nothing to hand on.
        for byte in ["H", "i", "\r", "\n", ".", ".", "\r", "\n"] {
            sleep(ALMOST_TEN).await;
            client.send(byte).await;
        }
        tokio::task::yield_now().await;
        let world = client.expect_timeout(Instant::now(), TEN).await;
        assert_eq!(
            world.seen(),
            [Seen::Begin, Seen::Abandoned(r"Hi\r\n.\r\n".into())]
        );

        let mut client = Client::opened().await;
        client.send("DATA\r\n").await;
        client.expect("354 Start mail input").await;
        client.expect_timeout(Instant::now(), TEN).await;
    });
}

#[test]
fn inv_5_ten_minutes_for_the_next_bytes_of_a_chunk() {
    paused(async {
        let mut client = Client::opened().await;
        client.send("BDAT 2\r\n").await;
        sleep(ALMOST_TEN).await;
        client.send("H").await;
        sleep(ALMOST_TEN).await;
        client.send("i").await;
        client.expect("250 2.0.0").await;
        // Between two chunks the session waits for a command.
        let world = client.expect_timeout(Instant::now(), FIVE).await;
        assert_eq!(world.seen(), [Seen::Begin, Seen::Abandoned("Hi".into())]);

        // A refused chunk is waited for as long.
        let mut client = Client::greeted().await;
        client.send("BDAT 3\r\n").await;
        sleep(ALMOST_TEN).await;
        client.send("H").await;
        tokio::task::yield_now().await;
        client.expect_timeout(Instant::now(), TEN).await;
    });
}

#[test]
fn inv_5_a_client_that_never_reads_is_closed() {
    paused(async {
        // The greeting does not fit, or the last reply does not: after a deadline it gets one try.
        for (pipe, sent) in [
            (8, ""),
            (20, ""),
            (20, "QUIT\r\n"),
            (20, "BDAT\r\n"),
            (20, "NOOP\r\n"),
        ] {
            let mut client = Client::new(pipe);
            let start = Instant::now();
            client.send(sent).await;
            let world = client.session.await.unwrap();
            let waited = start.elapsed();
            assert!(
                waited >= FIVE && waited <= FIVE + TICK,
                "{sent}: {waited:?}"
            );
            assert_eq!(world.stored(), 0);
            drop(client.stream);
        }
    });
}

/// After the last reply: what the client still sends is read, so that the reply is not lost with it, but not
/// for long and not without end.
#[test]
fn inv_5_the_end_of_a_connection_is_bounded() {
    const SECOND: Duration = Duration::from_secs(1);
    paused(async {
        // A client that says nothing more, and one that goes on byte by byte.
        for trickle in [false, true] {
            let mut client = Client::greeted().await;
            client.send("QUIT\r\n").await;
            client.expect("221 2.0.0 edge.example").await;
            assert_eq!(client.stream.read(&mut [0; 1]).await.unwrap(), 0);
            let start = Instant::now();
            while trickle && client.stream.write_all(b"a").await.is_ok() {
                sleep(SECOND / 7).await;
            }
            if !trickle {
                client.session.await.unwrap();
            }
            let waited = start.elapsed();
            let most = if trickle { SECOND + SECOND / 7 } else { SECOND } + TICK;
            assert!(waited >= SECOND && waited <= most, "{waited:?}");
        }

        // One that sends as fast as it can.
        let mut client = Client::new(1);
        client.expect("220 edge.example").await;
        client.send("\n").await;
        client.expect("554 5.5.2").await;
        let start = Instant::now();
        let mut sent = 0;
        // One byte too many ends the loop as well, so that a missing bound fails and does not hang.
        while sent <= 65_536 && client.stream.write_all(b"a").await.is_ok() {
            sent += 1;
        }
        assert_eq!(sent, 65_536);
        assert_eq!(start.elapsed(), Duration::ZERO);
        client.session.await.unwrap();

        // One that closes.
        let mut client = Client::greeted().await;
        client.send("QUIT\r\n").await;
        client.expect("221 2.0.0 edge.example").await;
        drop(client.stream);
        client.session.await.unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);
    });
}

/// SCR-029, rule 16: the reply at the door gets one try and no wait.
#[test]
fn inv_5_a_client_turned_away_that_never_reads_is_closed_at_once() {
    paused(async {
        let settings = settings();
        let enter = |_| settings.admission.enter(PEER).unwrap();
        let _places: Vec<_> = (0..5).map(enter).collect();
        // The reply does not fit.
        let (_client, server) = duplex(1);
        let start = Instant::now();
        let mut no_tls = NoTls(PhantomData);
        Run::new()
            .serve_from(&settings, PEER, server, &mut no_tls)
            .await;
        assert!(start.elapsed() <= TICK, "{:?}", start.elapsed());
    });
}

/// The sender will send it again (FR-2).
#[test]
fn a_message_stays_stored_when_its_reply_cannot_be_written() {
    paused(async {
        let mut client = Client::opened().await;
        client.send("BDAT 2 LAST\r\nHi").await;
        drop(client.stream);
        let world = client.session.await.unwrap();
        assert_eq!(world.seen(), [Seen::Begin, Seen::Stored("Hi".into())]);
    });
}

#[test]
fn a_dropped_session_abandons_its_message() {
    paused(async {
        let mut client = Client::opened().await;
        client.send("DATA\r\n").await;
        client.expect("354 Start mail input").await;
        client.send("Hi").await;
        tokio::task::yield_now().await;
        client.session.abort();
        assert!(client.session.await.is_err());
        assert_eq!(
            client.world.seen(),
            [Seen::Begin, Seen::Abandoned("Hi".into())]
        );
    });
}

struct EndlessTls;

impl Upgrade for EndlessTls {
    type Plain = DuplexStream;
    type Secure = DuplexStream;

    async fn ready(&mut self) -> bool {
        true
    }

    async fn upgrade(&mut self, _plain: DuplexStream) -> Option<DuplexStream> {
        pending().await
    }
}

#[test]
fn inv_5_five_minutes_for_the_handshake() {
    paused(async {
        let (mut client, server) = duplex(4096);
        let session = tokio::spawn(Run::new().serve(server, EndlessTls));
        client.write_all(b"EHLO a\r\n").await.unwrap();
        sleep(Duration::from_mins(1)).await;
        client.write_all(b"STARTTLS\r\n").await.unwrap();
        let start = Instant::now();
        let mut all = String::new();
        client.read_to_string(&mut all).await.unwrap();
        let waited = start.elapsed();
        assert!(waited >= FIVE && waited <= FIVE + TICK, "{waited:?}");
        assert!(
            all.ends_with("250 STARTTLS\r\n220 Ready to start TLS\r\n"),
            "{all}"
        );
        session.await.unwrap();
    });
}

struct SlowTls(Option<DuplexStream>);

impl Upgrade for SlowTls {
    type Plain = DuplexStream;
    type Secure = DuplexStream;

    async fn ready(&mut self) -> bool {
        true
    }

    async fn upgrade(&mut self, _plain: DuplexStream) -> Option<DuplexStream> {
        sleep(ALMOST_FIVE).await;
        self.0.take()
    }
}

/// The time of the handshake is not taken from the command after it.
#[test]
fn the_first_command_after_tls_has_its_five_minutes() {
    paused(async {
        let (mut client, server) = duplex(4096);
        let (mut secure, inner) = duplex(4096);
        let session = tokio::spawn(Run::new().serve(server, SlowTls(Some(inner))));
        client.write_all(b"EHLO a\r\nSTARTTLS\r\n").await.unwrap();
        sleep(FIVE + FIVE / 2).await;
        secure.write_all(b"NOOP\r\nQUIT\r\n").await.unwrap();
        let mut all = String::new();
        secure.read_to_string(&mut all).await.unwrap();
        assert_eq!(all, "250 2.0.0\r\n221 2.0.0 edge.example\r\n");
        session.await.unwrap();
    });
}

/// The store does not wait for a client that is slow to read the last reply.
#[test]
fn a_message_is_abandoned_before_the_last_reply_is_written() {
    paused(async {
        // `221 2.0.0 edge.example` does not fit.
        let mut client = Client::opened_through(20).await;
        client.send("BDAT 2\r\nHi").await;
        client.expect("250 2.0.0").await;
        client.send("QUIT\r\n").await;
        sleep(Duration::from_secs(1)).await;
        assert!(!client.session.is_finished());
        assert_eq!(
            client.world.seen(),
            [Seen::Begin, Seen::Abandoned("Hi".into())]
        );
        client.expect("221 2.0.0 edge.example").await;
        client.session.await.unwrap();
    });
}
