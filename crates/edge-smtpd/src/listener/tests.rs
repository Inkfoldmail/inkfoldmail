//! The listener on loopback TCP, with real sockets and the real clock.

mod cases;

use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::time::{Instant, timeout};

use super::*;
use crate::admission::Admission;
use crate::envelope::Envelope;
use crate::ports::{Message, Outcome};
use crate::session::tests::fakes::{
    FakeMessage, FakeMessages, FakeRecipients, NoTls, Panics, Seen, World, paused,
};

const GREETING: &str = "220 edge.example\r\n";
const TURNED_AWAY: &str = "421 4.3.2 edge.example\r\n";
const EHLO: &str = "250-edge.example\r\n250-PIPELINING\r\n250-SIZE 52428800\r\n250-8BITMIME\r\n\
                    250-SMTPUTF8\r\n250-ENHANCEDSTATUSCODES\r\n250-CHUNKING\r\n250 STARTTLS\r\n";
const OPEN: [(&str, &str); 3] = [
    ("EHLO client.example\r\n", EHLO),
    ("MAIL FROM:<a@example.org>\r\n", "250 2.1.0\r\n"),
    ("RCPT TO:<b@example.com>\r\n", "250 2.1.5\r\n"),
];
const QUIT: (&str, &str) = ("QUIT\r\n", "221 2.0.0 edge.example\r\n");

/// On the current-thread runtime. A test that hangs fails.
fn on_loopback<T>(work: impl Future<Output = T>) -> T {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().build().unwrap();
    runtime.block_on(async { timeout(Duration::from_mins(1), work).await.unwrap() })
}

/// An edge that listens, with fakes behind its ports.
struct Edge {
    address: SocketAddr,
    settings: Arc<Settings>,
    world: World,
}

impl Edge {
    async fn start() -> Self {
        Self::answering(Outcome::Stored).await
    }

    async fn answering(outcome: Outcome) -> Self {
        Self::with(5, outcome, |listener| listener, |messages| messages).await
    }

    async fn with<L: Listener<Stream = TcpStream> + Send + 'static, M: Messages + 'static>(
        accounts: usize,
        outcome: Outcome,
        listener: impl FnOnce(TcpListener) -> L,
        messages: impl Fn(FakeMessages) -> M + Send + 'static,
    ) -> Self {
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let edge = Self {
            address: bound.local_addr().unwrap(),
            settings: settings(accounts),
            world: World::default(),
        };
        let world = edge.world.clone();
        let ports = move || {
            let fake = FakeMessages {
                world: world.clone(),
                outcome,
                delay: Duration::ZERO,
            };
            (
                FakeRecipients(world.clone()),
                messages(fake),
                NoTls(PhantomData),
            )
        };
        tokio::spawn(listen(listener(bound), Arc::clone(&edge.settings), ports));
        edge
    }

    async fn connect(&self) -> Client {
        Client(TcpStream::connect(self.address).await.unwrap())
    }

    /// A client that has its greeting.
    async fn greeted(&self) -> Client {
        let mut client = self.connect().await;
        client.expect(GREETING).await;
        client
    }

    /// A client whose transaction has a recipient.
    async fn opened(&self) -> Client {
        let mut client = self.greeted().await;
        client.say(&OPEN).await;
        client
    }

    /// Waits until no session holds a place of the loopback network.
    async fn wait_until_free(&self) {
        let free = || {
            let enter = |_| self.settings.admission.enter(Ipv4Addr::LOCALHOST.into());
            let places: Vec<_> = (0..5).map_while(enter).collect();
            places.len() == 5
        };
        while !free() {
            sleep(Duration::from_millis(1)).await;
        }
    }
}

fn settings(accounts: usize) -> Arc<Settings> {
    Arc::new(Settings {
        name: "edge.example".into(),
        admission: Admission::new(accounts),
    })
}

struct Client(TcpStream);

impl Client {
    async fn send(&mut self, bytes: impl AsRef<[u8]>) {
        self.0.write_all(bytes.as_ref()).await.unwrap();
    }

    /// The next bytes from the edge are these.
    async fn expect(&mut self, reply: &str) {
        let mut got = Vec::new();
        while got.len() < reply.len() && reply.as_bytes().starts_with(&got) {
            got.push(self.0.read_u8().await.unwrap());
        }
        assert_eq!(String::from_utf8(got).unwrap(), reply);
    }

    /// Sends each and gets its reply.
    async fn say(&mut self, exchanges: &[(&str, &str)]) {
        for (bytes, reply) in exchanges {
            self.send(bytes).await;
            self.expect(reply).await;
        }
    }

    /// All that is left, and then the edge has ended the connection in order.
    async fn expect_last(&mut self, replies: &str) {
        let mut got = String::new();
        self.0.read_to_string(&mut got).await.unwrap();
        assert_eq!(got, replies);
    }
}

fn stored(text: &str) -> [Seen; 2] {
    [Seen::Begin, Seen::Stored(text.into())]
}

#[test]
fn a_sixth_connection_of_a_network_waits_for_one_to_end() {
    on_loopback(async {
        let edge = Edge::start().await;
        let mut open = Vec::new();
        for _ in 0..5 {
            open.push(edge.greeted().await);
        }
        edge.connect().await.expect_last(TURNED_AWAY).await;
        // The five go on.
        for client in &mut open {
            client.say(&[("NOOP\r\n", "250 2.0.0\r\n")]).await;
        }
        open.pop();
        while edge.settings.admission.enter(edge.address.ip()).is_none() {
            sleep(Duration::from_millis(1)).await;
        }
        open.push(edge.greeted().await);
        edge.connect().await.expect_last(TURNED_AWAY).await;
    });
}

/// The stand-in for the listener: the sockets are real, and each peer is in a network of its own, because a
/// machine may have too few loopback networks.
struct ManyNetworks(TcpListener, u32);

impl Listener for ManyNetworks {
    type Stream = TcpStream;

    async fn accept(&mut self) -> io::Result<(TcpStream, IpAddr)> {
        let (stream, _) = Listener::accept(&mut self.0).await?;
        self.1 += 1;
        Ok((stream, Ipv4Addr::from_bits(self.1 << 8).into()))
    }
}

#[test]
fn inv_5_a_full_house_is_twenty_without_accounts() {
    on_loopback(async {
        let networks = |listener| ManyNetworks(listener, 0);
        let edge = Edge::with(0, Outcome::Stored, networks, |messages| messages).await;
        let mut open = Vec::new();
        for _ in 0..20 {
            open.push(edge.greeted().await);
        }
        edge.connect().await.expect_last(TURNED_AWAY).await;
        open.pop();
        while edge.settings.admission.enter(edge.address.ip()).is_none() {
            sleep(Duration::from_millis(1)).await;
        }
        open.push(edge.greeted().await);
        edge.connect().await.expect_last(TURNED_AWAY).await;
    });
}

/// A store that ends a message only when it has a permit for it.
struct Held(FakeMessages, Arc<AtomicUsize>);
struct HeldMessage(FakeMessage, Arc<AtomicUsize>);

impl Messages for Held {
    type Message = HeldMessage;

    async fn mail(&mut self, peer: IpAddr, hello: &[u8], sender: &[u8]) {
        self.0.mail(peer, hello, sender).await;
    }

    async fn begin(&mut self, envelope: Envelope) -> HeldMessage {
        HeldMessage(self.0.begin(envelope).await, Arc::clone(&self.1))
    }
}

impl Message for HeldMessage {
    async fn piece(&mut self, bytes: &[u8]) -> Option<Outcome> {
        self.0.piece(bytes).await
    }

    async fn end(self) -> Outcome {
        while self.1.load(Ordering::Relaxed) == 0 {
            sleep(Duration::from_millis(1)).await;
        }
        self.1.fetch_sub(1, Ordering::Relaxed);
        self.0.end().await
    }
}

/// The CTO's ruling: a reply right after each `250 2.6.0`.
#[test]
fn the_first_of_two_messages_in_one_write_is_answered_before_the_second_is_stored() {
    on_loopback(async {
        let permits = Arc::new(AtomicUsize::new(1));
        let held = Arc::clone(&permits);
        let store = move |messages| Held(messages, Arc::clone(&held));
        let edge = Edge::with(5, Outcome::Stored, |listener| listener, store).await;
        let mut client = edge.opened().await;
        client
            .send(
                "BDAT 3 LAST\r\noneMAIL FROM:<>\r\nRCPT TO:<b@example.com>\r\n\
                 BDAT 3 LAST\r\ntwoQUIT\r\n",
            )
            .await;
        client.expect("250 2.6.0\r\n").await;
        assert_eq!(edge.world.stored(), 1, "the second is held up");
        permits.store(1, Ordering::Relaxed);
        client
            .expect_last("250 2.1.0\r\n250 2.1.5\r\n250 2.6.0\r\n221 2.0.0 edge.example\r\n")
            .await;
        assert_eq!(edge.world.seen(), [stored("one"), stored("two")].concat());
    });
}

/// It holds only its own place.
#[test]
fn a_slow_store_does_not_hold_up_another_connection() {
    on_loopback(async {
        let permits = Arc::new(AtomicUsize::new(0));
        let held = Arc::clone(&permits);
        let store = move |messages| Held(messages, Arc::clone(&held));
        let edge = Edge::with(5, Outcome::Stored, |listener| listener, store).await;
        let mut slow = edge.opened().await;
        slow.send("BDAT 4 LAST\r\nslow").await;
        let mut quick = edge.opened().await;
        quick.say(&[QUIT]).await;
        assert_eq!(edge.world.stored(), 0);
        permits.store(1, Ordering::Relaxed);
        slow.expect("250 2.6.0\r\n").await;
    });
}

#[test]
fn a_client_that_leaves_in_the_middle_of_a_message() {
    on_loopback(async {
        for reset in [false, true] {
            let edge = Edge::start().await;
            let mut client = edge.opened().await;
            client
                .say(&[("DATA\r\n", "354 Start mail input\r\n")])
                .await;
            client.send("Hi\r\n").await;
            if reset {
                client.0.set_zero_linger().unwrap();
            }
            drop(client);
            edge.wait_until_free().await;
            // A reset may come before the bytes were read.
            let seen = edge.world.seen();
            assert!(
                matches!(&seen[..], [Seen::Begin, Seen::Abandoned(_)]),
                "{seen:?}"
            );
        }
    });
}

/// The system answers bytes for a closed socket with a reset, and that can destroy what the client has not
/// read yet.
#[test]
fn the_last_reply_arrives_whole_at_a_client_that_sent_more_than_was_read() {
    on_loopback(async {
        let edge = Edge::start().await;
        let mut client = edge.opened().await;
        client
            .send(format!("DATA\r\n{}", "Hi\r\n".repeat(10_000)))
            .await;
        sleep(Duration::from_millis(100)).await;
        client.expect_last("554 5.5.1\r\n").await;
        assert_eq!(edge.world.stored(), 0);
    });
}

/// The CTO's ruling: the place stays taken until the socket is closed.
#[test]
fn a_place_is_taken_until_the_socket_is_closed() {
    on_loopback(async {
        let edge = Edge::start().await;
        let mut open = Vec::new();
        for _ in 0..4 {
            open.push(edge.greeted().await);
        }
        let mut last = edge.greeted().await;
        let start = Instant::now();
        last.send("QUIT\r\n").await;
        last.expect_last("221 2.0.0 edge.example\r\n").await;
        edge.connect().await.expect_last(TURNED_AWAY).await;
        while edge.settings.admission.enter(edge.address.ip()).is_none() {
            sleep(Duration::from_millis(1)).await;
        }
        assert!(start.elapsed() >= Duration::from_secs(1));
        drop(last);
    });
}

/// A panic is a defect of ours, and it takes only its own connection with it.
#[test]
fn a_session_that_panics_ends_no_other() {
    on_loopback(async {
        let edge = Edge::with(5, Outcome::Stored, |listener| listener, |_| Panics).await;
        let mut other = edge.opened().await;
        let mut panics = edge.opened().await;
        panics.send("DATA\r\n").await;
        panics.expect_last("").await;
        other.say(&[("NOOP\r\n", "250 2.0.0\r\n"), QUIT]).await;
        drop(other);
        edge.wait_until_free().await;
        edge.greeted().await;
    });
}

/// A stand-in that fails with each of these errors, has one client, and then waits. It notes when it is asked.
struct Failing {
    errors: std::vec::IntoIter<ErrorKind>,
    client: Option<DuplexStream>,
    asked: Arc<std::sync::Mutex<Vec<Instant>>>,
}

impl Listener for Failing {
    type Stream = DuplexStream;

    async fn accept(&mut self) -> io::Result<(DuplexStream, IpAddr)> {
        self.asked.lock().unwrap().push(Instant::now());
        if let Some(error) = self.errors.next() {
            return Err(error.into());
        }
        match self.client.take() {
            Some(stream) => Ok((stream, Ipv4Addr::LOCALHOST.into())),
            None => std::future::pending().await,
        }
    }
}

/// When the loop asks for a connection, in milliseconds. The client that comes after the errors is served.
fn asked_at(errors: Vec<ErrorKind>) -> Vec<u128> {
    paused(async {
        let asked = Arc::default();
        let (mut client, server) = duplex(64);
        let listener = Failing {
            errors: errors.into_iter(),
            client: Some(server),
            asked: Arc::clone(&asked),
        };
        let ports = || {
            let recipients = FakeRecipients(World::default());
            (recipients, Panics, NoTls(PhantomData))
        };
        let start = Instant::now();
        tokio::spawn(listen(listener, settings(5), ports));
        let mut greeting = [0; GREETING.len()];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, GREETING.as_bytes());
        // tokio's timers fire up to a millisecond late.
        let asked = asked.lock().unwrap();
        let at = |at: &Instant| (*at - start).as_millis() / 10 * 10;
        asked.iter().map(at).collect()
    })
}

#[test]
fn an_accept_that_fails_neither_ends_the_loop_nor_spins_it() {
    // The one after the client is asked for without a pause.
    assert_eq!(
        asked_at(vec![ErrorKind::Other; 3]),
        [0, 1_000, 2_000, 3_000, 3_000]
    );
}

/// Otherwise one peer could hold up all the others, a second at a time.
#[test]
fn an_error_of_one_connection_does_not_pause_the_loop() {
    for error in [
        ErrorKind::ConnectionAborted,
        ErrorKind::ConnectionReset,
        ErrorKind::Interrupted,
    ] {
        assert_eq!(asked_at(vec![error; 3]), [0; 5], "{error}");
    }
}
