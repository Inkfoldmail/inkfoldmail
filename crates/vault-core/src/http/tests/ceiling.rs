//! The install's ceiling, and the one answer's share of an account (SCR-060, decision 2, and its test 13a).

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpSocket;
use tokio::task::spawn_blocking;
use tokio::time::sleep;

use super::bodies::{Gate, announced, done, endings, fault, is_work, of, too_many, unavailable};
use super::fakes::{Call, Hangs, NONCE, World};
use super::*;
use crate::http::answer::Refusal;
use crate::http::serve::Listener;

/// The least that the settings take: one request of the API. Twice 1,048,576, and 16,777,216.
const ONE_REQUEST: usize = 18_874_368;
const EIGHT: usize = 8_388_608;
const SHORT: Duration = Duration::from_millis(300);
const LONG: Duration = Duration::from_secs(30);

/// An answer that no socket takes whole.
fn long_answers(bytes: usize) -> World {
    World {
        answer: Some(vec![b'a'; bytes]),
        ..World::default()
    }
}

fn limits(ceiling: usize, share: Duration) -> Limits {
    Limits {
        share,
        ceiling,
        ..Limits::START
    }
}

impl Vault {
    /// Sends a request and reads one byte of its answer, so the work has ended and the rest is unsent.
    async fn stuck(&self, request: Request) -> Client {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(65_536).unwrap();
        let mut client = Client(socket.connect(self.address).await.unwrap());
        client.send(request.bytes()).await;
        assert_eq!(client.0.read_u8().await.unwrap(), b'H');
        client
    }

    async fn send(&self, request: &Request) -> Client {
        let mut client = self.connect().await;
        client.send(request.bytes()).await;
        client
    }

    /// Requests with the largest body, which does not come, one for each letter: its account. One that is not
    /// declared counts as the largest.
    async fn open_bodies(&self, accounts: &str) -> Vec<Client> {
        self.world.calls();
        let mut open = Vec::new();
        for account in accounts.chars() {
            let mut client = self.connect().await;
            let request = of(&account.to_string(), api());
            let head = if open.len() % 2 == 0 {
                announced(request, 1_048_576)
            } else {
                request.with("Transfer-Encoding", "chunked").bytes()
            };
            client.send(head).await;
            open.push(client);
        }
        let first_step = |call: &Call| matches!(call, Call::FirstStep(..));
        self.world.until(open.len(), first_step).await;
        open
    }

    /// A request with room for its body, which does not come yet.
    async fn enter(&self, account: &str, bytes: usize) -> Client {
        let request = of(account, api()).with("Expect", "100-continue");
        let head = announced(request, bytes);
        loop {
            let mut client = self.connect().await;
            let mut line = [0; 25];
            // A connection that is turned away can fail at each of the two.
            if client.0.write_all(&head).await.is_ok()
                && client.0.read_exact(&mut line).await.is_ok()
                && &line == b"HTTP/1.1 100 Continue\r\n\r\n"
            {
                return client;
            }
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// Goes on only when the account has its four places, and nothing is taken of the smallest ceiling.
    async fn until_all_is_free(&self, account: &str) {
        // Twice this, twice the three single bytes, and one answer's share are the ceiling.
        const LARGE: usize = 1_048_573;
        let mut last = self.enter(account, LARGE).await;
        let mut others = Vec::new();
        for _ in 0..3 {
            others.push(self.enter(account, 1).await);
        }
        for client in &mut others {
            client.send("a").await;
            assert_eq!(client.reply().await, done());
        }
        last.send(vec![b'a'; LARGE]).await;
        assert_eq!(last.reply().await, done());
    }

    /// Asks until there is a share for the answer. Only its first line is read: the rest may be cut off by a
    /// deadline that the test has made short.
    async fn until_there_is_a_share(&self, request: &Request) {
        loop {
            let mut client = self.send(request).await;
            let mut line = vec![0; OK.len()];
            client.0.read_exact(&mut line).await.unwrap();
            if line == OK.as_bytes() {
                return;
            }
            assert_eq!(line, b"HTTP/1.1 503 Se");
        }
    }

    /// Waits until so many requests have come to row 15a, where they wait. Only for `on_one_thread`: the password
    /// request has its turn behind the readers of the others.
    async fn until_waiting(&self, count: usize) {
        self.until_read(count).await;
        let password = Request::new("POST", "/auth/password/start");
        let password = password
            .with("Content-Type", "application/json")
            .body("abc");
        // It has a small share, and no more than that is free.
        assert_eq!(short(&self.ask(&password).await), (OK, 2 * EIGHT));
    }

    /// Waits until so many bodies are read.
    async fn until_read(&self, count: usize) {
        let read = |call: &Call| matches!(call, Call::Read(_));
        self.world.until(count, read).await;
    }
}

fn short(reply: &Reply) -> (&str, usize) {
    (&reply.status, reply.body.len())
}

/// One thread for everything that blocks.
fn on_one_thread(work: impl Future<Output = ()>) {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async { timeout(Duration::from_mins(1), work).await.unwrap() });
}

const OK: &str = "HTTP/1.1 200 OK";

#[test]
fn bodies_take_twice_their_length_before_their_first_byte() {
    on_loopback(async {
        let vault = Vault::with(World::default(), limits(ONE_REQUEST, SHORT)).await;
        // Nine times twice the largest body is the ceiling.
        let mut open = vault.open_bodies("aaaabbbbc").await;
        let closes = unavailable().with("connection", "close");
        let password = Request::new("POST", "/auth/password/start")
            .with("Content-Type", "application/json")
            .with("Expect", "100-continue");
        for request in [
            of("d", api()),
            of("d", api().with("Expect", "100-continue")),
            password.clone(),
        ] {
            // Not a byte is free, and nobody is told to send one.
            assert_eq!(vault.ask_bytes(&announced(request, 1)).await, closes);
        }
        // The length stands before the place, and the place before the share.
        let long = vault.ask_bytes(&announced(of("a", api()), 1_048_577)).await;
        assert!(long.body.contains("maxSizeRequest"), "{long:?}");
        let fifth = vault.ask_bytes(&announced(of("a", api()), 1)).await;
        assert_eq!(fifth, too_many().with("connection", "close"));
        // No body takes nothing.
        assert_eq!(vault.ask(&password.without("Expect")).await, done());
        // One goes, and there is room for exactly one of its size.
        drop(open.pop());
        sleep(Duration::from_millis(100)).await;
        let mut again = vault.connect().await;
        vault.world.calls();
        again.send(announced(of("c", api()), 1_048_576)).await;
        vault
            .world
            .until(1, |call| matches!(call, Call::FirstStep(..)))
            .await;
        assert_eq!(vault.ask_bytes(&announced(of("d", api()), 1)).await, closes);
    });
}

#[test]
fn an_answer_holds_its_share_until_it_is_sent_or_given_up() {
    const DEADLINE: Duration = Duration::from_secs(3);
    on_loopback(async {
        for way in ["read", "broken", "deadline"] {
            let mut limits = limits(ONE_REQUEST, SHORT);
            if way == "deadline" {
                limits.answer = DEADLINE;
                // Nothing else may end that answer.
                limits.write = Duration::from_hours(1);
            }
            let vault = Vault::with(long_answers(2 * EIGHT), limits).await;
            let start = tokio::time::Instant::now();
            let mut first = vault.stuck(of("a", api())).await;
            let reply = vault.ask(&of("b", api())).await;
            // A machine that is slower than the deadline has nothing to compare.
            if way != "deadline" || start.elapsed() < DEADLINE {
                assert_eq!(reply, unavailable(), "{way}");
            }
            match way {
                "read" => {
                    // Without its first byte, which is read.
                    let reply = first.reply().await;
                    assert_eq!(short(&reply), ("TTP/1.1 200 OK", 2 * EIGHT));
                }
                "broken" => drop(first),
                _ => {}
            }
            vault.until_there_is_a_share(&of("b", api())).await;
            assert!(way != "deadline" || start.elapsed() >= DEADLINE);
        }
    });
}

#[test]
fn a_client_that_takes_a_few_bytes_at_a_time_loses_its_answer_at_the_deadline() {
    on_loopback(async {
        let limits = Limits {
            answer: 2 * SHORT,
            ..Limits::START
        };
        let vault = Vault::with(long_answers(2 * EIGHT), limits).await;
        let start = tokio::time::Instant::now();
        let mut client = vault.stuck(api()).await;
        let mut got = 0;
        let mut piece = vec![0; 65_536];
        // Each sip lets a write go on, so the deadline of a write never passes.
        while let Ok(read @ 1..) = client.0.read(&mut piece).await {
            got += read;
            sleep(Duration::from_millis(10)).await;
        }
        assert!(start.elapsed() >= 2 * SHORT);
        assert!(got < 2 * EIGHT, "{got}");
    });
}

#[test]
fn an_answer_gives_back_what_it_has_taken_and_no_more() {
    on_loopback(async {
        let vault = Vault::with(World::default(), limits(ONE_REQUEST, SHORT)).await;
        for _ in 0..3 {
            assert_eq!(vault.ask(&api()).await, done());
        }
        let _open = vault.open_bodies("aaaabbbbc").await;
        let one_byte = announced(of("d", api()), 1);
        let closes = unavailable().with("connection", "close");
        assert_eq!(vault.ask_bytes(&one_byte).await, closes);
    });
}

/// The reader has not come to an end, so the bytes are still there.
#[test]
fn a_body_that_is_read_too_long_is_a_fault_and_keeps_its_place_and_its_share() {
    on_loopback(async {
        let gate = Gate::default();
        let here = gate.clone();
        let world = World {
            reading: Box::new(move |body| {
                if !body.is_empty() {
                    here.pass();
                }
            }),
            ..World::default()
        };
        let limits = Limits {
            work: Duration::from_secs(1),
            ..limits(ONE_REQUEST, SHORT)
        };
        let vault = Vault::with(world, limits).await;
        let mut client = vault.connect().await;
        client.send(announced(of("a", api()), 1_048_576)).await;
        client.send(vec![b'a'; 1_048_576]).await;
        assert_eq!(client.reply().await, fault());
        // Of nine shares and of four places one is taken.
        let open = vault.open_bodies("aaabbbbc").await;
        let closes = |reply: Reply| reply.with("connection", "close");
        let fifth = vault.ask_bytes(&announced(of("a", api()), 1)).await;
        assert_eq!(fifth, closes(too_many()));
        let one_byte = announced(of("d", api()), 1);
        assert_eq!(vault.ask_bytes(&one_byte).await, closes(unavailable()));
        gate.open();
        drop(open);
        let calls = vault.world.calls();
        assert!(!calls.iter().any(is_work), "{calls:?}");
        vault.until_all_is_free("a").await;
    });
}

/// The deadline has passed or the client has left, and only then a thread is free. The caller may have been revoked
/// since.
#[test]
fn work_that_has_not_begun_does_not_begin_after_its_connection() {
    for leaves in [false, true] {
        on_one_thread(async {
            let gate = Gate::default();
            let busy = Mutex::new(Some(gate.clone()));
            let world = World {
                // In the one thread, so the next to have it is the gate, and then the work.
                reading: Box::new(move |_| {
                    if let Some(gate) = busy.lock().unwrap().take() {
                        spawn_blocking(move || gate.pass());
                    }
                }),
                ..World::default()
            };
            let limits = Limits {
                connections: 4,
                work: if leaves { LONG } else { Duration::from_secs(1) },
                ..limits(ONE_REQUEST, SHORT)
            };
            let vault = Vault::with(world, limits).await;
            let mut idle = Vec::new();
            for _ in 0..3 {
                let mut client = vault.send(&Request::new("GET", "/")).await;
                client.reply().await;
                idle.push(client);
            }
            let mut client = vault.send(&api().body("abc")).await;
            vault.until_read(1).await;
            if leaves {
                drop(client);
            } else {
                client.expect_end().await;
            }
            // The last of the four connections has ended on the side of the vault too.
            vault.wait_until_free().await;
            gate.open();
            // Behind everything that waits for the thread.
            spawn_blocking(|| ()).await.unwrap();
            let calls = vault.world.calls();
            assert!(!calls.iter().any(is_work), "{leaves}: {calls:?}");
            drop(idle);
            vault.until_all_is_free(ME).await;
        });
    }
}

#[test]
fn a_panic_in_the_work_gives_both_shares_back() {
    on_loopback(async {
        let world = World {
            during: Box::new(|account| assert_ne!(account, "bad")),
            ..World::default()
        };
        let vault = Vault::with(world, limits(ONE_REQUEST, SHORT)).await;
        for _ in 0..3 {
            let bad = of("bad", api()).body("abc");
            vault.send(&bad).await.expect_end().await;
        }
        let mut body = announced(api(), 1_048_576);
        body.extend(vec![b'a'; 1_048_576]);
        assert_eq!(vault.ask_bytes(&body).await, done());
    });
}

/// Test 13a of SCR-060. Four answers of one account are read slowly, and another account is served: the first share
/// has shrunk to the length of the answer, and the other three wait for it and not in the line of the install.
#[test]
fn an_account_holds_one_answers_share_and_only_the_length_of_the_answer() {
    on_loopback(async {
        let ceiling = ONE_REQUEST + EIGHT;
        let vault = Vault::with(long_answers(EIGHT), limits(ceiling, 5 * SHORT)).await;
        let first = vault.stuck(api()).await;
        let mut waiting = Vec::new();
        for _ in 0..3 {
            waiting.push(vault.send(&api()).await);
        }
        vault.until_read(4).await;
        let reply = vault.ask(&of("other", api())).await;
        assert_eq!(short(&reply), (OK, EIGHT));
        // At once: a request that has waited is asked once more who it is.
        let calls = vault.world.calls();
        let waited = |call: &Call| matches!(call, Call::StillAllowed(_));
        assert!(!calls.iter().any(waited), "{calls:?}");
        assert_eq!(calls.iter().filter(|call| is_work(call)).count(), 2);
        for client in &mut waiting {
            assert_eq!(client.reply().await, unavailable());
        }
        assert_eq!(vault.world.calls(), []);
        drop(first);
    });
}

#[test]
fn a_body_is_taken_while_an_answer_waits() {
    on_one_thread(async {
        let world = long_answers(2 * EIGHT);
        let vault = Vault::with(world, limits(ONE_REQUEST, LONG)).await;
        let first = vault.stuck(of("a", api())).await;
        let mut second = vault.send(&of("b", api())).await;
        vault.until_waiting(2).await;
        drop(first);
        assert_eq!(short(&second.reply().await), (OK, 2 * EIGHT));
        // It was asked once more who it is, because it had waited.
        let calls = vault.world.calls();
        let asked = calls
            .iter()
            .filter(|call| matches!(call, Call::StillAllowed(_)));
        assert_eq!(asked.collect::<Vec<_>>(), [&Call::StillAllowed("b".into())]);
        // Of the first, of the password and of the second, which ran as what that question gave and not as before.
        let again = vault.world.looked_up_again.lock().unwrap().clone();
        assert_eq!(again, [false, false, true]);
    });
}

#[test]
fn whoever_loses_the_right_while_an_answer_waits_gets_the_reason_and_nothing_runs() {
    on_one_thread(async {
        for (ended, refusal) in endings() {
            let world = long_answers(2 * EIGHT);
            let vault = Vault::with(world, limits(ONE_REQUEST, LONG)).await;
            let first = vault.stuck(of("a", api())).await;
            let mut second = vault.send(&of("b", api())).await;
            vault.until_waiting(2).await;
            *vault.world.ended.lock().unwrap() = Some(ended);
            drop(first);
            assert_eq!(second.reply().await, refusal, "{ended:?}");
            let calls = vault.world.calls();
            // Of the first and of the password.
            assert_eq!(calls.iter().filter(|call| is_work(call)).count(), 2);
            // Its share is free again.
            *vault.world.ended.lock().unwrap() = None;
            assert_eq!(short(&vault.ask(&api()).await), (OK, 2 * EIGHT));
        }
    });
}

#[test]
fn a_last_question_that_hangs_ends_and_frees_the_share() {
    on_one_thread(async {
        let limits = Limits {
            check: SHORT,
            ..limits(ONE_REQUEST, LONG)
        };
        let world = World {
            hangs: Some(Hangs::StillAllowed),
            ..long_answers(2 * EIGHT)
        };
        let vault = Vault::with(world, limits).await;
        let first = vault.stuck(of("a", api())).await;
        let mut second = vault.send(&of("b", api())).await;
        vault.until_waiting(2).await;
        drop(first);
        assert_eq!(second.reply().await, fault());
        assert_eq!(short(&vault.ask(&api()).await), (OK, 2 * EIGHT));
    });
}

/// Row 15 stands before row 15a.
#[test]
fn a_body_that_says_nothing_does_not_wait_for_an_answers_share() {
    on_loopback(async {
        let vault = Vault::with(long_answers(2 * EIGHT), limits(ONE_REQUEST, SHORT)).await;
        let _first = vault.stuck(of("a", api())).await;
        vault
            .world
            .unread
            .lock()
            .unwrap()
            .replace(Refusal::NotRequest);
        let reply = vault.ask(&of("b", api())).await;
        assert!(reply.status.contains(" 400 "), "{}", reply.status);
    });
}

#[test]
fn an_answer_above_its_share_is_a_fault_of_ours() {
    on_loopback(async {
        let vault = Vault::start(long_answers(16_777_216)).await;
        assert_eq!(short(&vault.ask(&api()).await), (OK, 16_777_216));
        let vault = Vault::start(long_answers(16_777_217)).await;
        // It has given its share back each time.
        for _ in 0..6 {
            let reply = vault.ask(&api()).await;
            assert_eq!(reply, fault());
            assert!(reply.fields.contains(&("dpop-nonce".into(), NONCE.into())));
        }
    });
}

/// Notes where the bytes stand that it is given, and says whether it takes several pieces at once.
struct Spy {
    stream: TcpStream,
    vectored: bool,
    seen: Arc<Mutex<Vec<usize>>>,
}

impl AsyncRead for Spy {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        to: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, to)
    }
}

impl AsyncWrite for Spy {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        from: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.seen.lock().unwrap().push(from.as_ptr().addr());
        Pin::new(&mut self.stream).poll_write(cx, from)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        from: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.vectored {
            let places = from.iter().map(|piece| piece.as_ptr().addr());
            self.seen.lock().unwrap().extend(places);
            return Pin::new(&mut self.stream).poll_write_vectored(cx, from);
        }
        // What `tokio` does for a stream that has no such call.
        let first = from.iter().find(|piece| !piece.is_empty());
        self.poll_write(cx, first.map_or(&[], |piece| piece))
    }

    fn is_write_vectored(&self) -> bool {
        self.vectored
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct Spying(TcpListener, bool, Arc<Mutex<Vec<usize>>>);

impl Listener for Spying {
    type Stream = Spy;

    async fn accept(&mut self) -> io::Result<Spy> {
        Ok(Spy {
            stream: Listener::accept(&mut self.0).await?,
            vectored: self.1,
            seen: Arc::clone(&self.2),
        })
    }
}

/// So a share counts an answer once. A copy would also end the share before the answer is sent.
#[test]
fn the_bytes_of_an_answer_are_written_from_where_the_work_has_put_them() {
    on_loopback(async {
        for vectored in [true, false] {
            let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = bound.local_addr().unwrap();
            let world = Arc::new(long_answers(EIGHT));
            let seen = Arc::default();
            let limits = limits(ONE_REQUEST, SHORT);
            tokio::spawn(listen(
                Spying(bound, vectored, Arc::clone(&seen)),
                Settings::new(String::new(), limits).unwrap(),
                Arc::clone(&world),
                Arc::clone(&world),
                Arc::clone(&world),
            ));
            let vault = Vault { address, world };
            let mut client = vault.stuck(of("a", api())).await;
            assert_eq!(vault.ask(&of("b", api())).await, unavailable());
            client.reply().await;
            let answer = vault.world.answered_at.lock().unwrap().unwrap();
            assert!(seen.lock().unwrap().contains(&answer), "{vectored}");
        }
    });
}

#[test]
fn each_answer_of_a_connection_has_a_deadline_of_its_own() {
    on_loopback(async {
        let limits = Limits {
            answer: SHORT,
            ..Limits::START
        };
        let vault = Vault::with(World::default(), limits).await;
        let mut client = vault.connect().await;
        for _ in 0..3 {
            client.send(api().bytes()).await;
            assert_eq!(client.reply().await, done());
            sleep(SHORT).await;
        }
    });
}
