//! The install's ceiling, and the one share of an account for the values and the answer of a request (SCR-060,
//! decision 2, and its test 13a; SCR-092).

use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{LazyLock, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpSocket;
use tokio::sync::Notify;
use tokio::task::spawn_blocking;
use tokio::time::{Instant, sleep};

use super::bodies::{
    Gate, announced, chunk, chunked, done, endings, fault, is_read, is_second_step, is_work, of,
    problem, too_many, unavailable,
};
use super::fakes::{Call, Hangs, NONCE, World};
use super::*;
use crate::http::answer::Refusal;
use crate::http::ceiling::hold;
use crate::http::serve::{Ended, Listener};

/// The least that the settings take: one request of the API. Twice 1,048,576, and 16,777,216, and 704 times 65,536.
/// It is also 31 times twice 1,048,576.
const ONE_REQUEST: usize = 65_011_712;
/// The largest body.
const LARGEST: usize = 1_048_576;
/// The shortest body whose values are counted as the most there can be. With its answer it takes 63,176,704 bytes, so
/// it does not fit under [`ONE_REQUEST`] beside 2 MB of another.
const MOST_VALUES: usize = 131_072;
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

/// A request of the API with so many bytes in its body.
fn filled(account: &str, bytes: usize) -> Request {
    static BODY: LazyLock<String> = LazyLock::new(|| "a".repeat(LARGEST));
    of(account, api()).body(&BODY[..bytes])
}

/// What happened from row 15a on: who was asked again who it is, how long a body was read, and who ran.
fn from_the_share_on(calls: &[Call]) -> Vec<String> {
    let line = |call: &Call| match call {
        Call::StillAllowed(account) => Some(format!("again {account}")),
        Call::Read(body) => Some(format!("read {}", body.len())),
        Call::Work(_, account, _) => Some(format!("run {account}")),
        _ => None,
    };
    calls.iter().filter_map(line).collect()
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

    /// Goes on only when exactly so many bytes are free: bodies that do not come take all of them. Fails when there is
    /// no room for the next of them for 5 s.
    async fn until_free(&self, bytes: usize) {
        const WAIT: Duration = Duration::from_secs(5);
        let mut open = Vec::new();
        let mut left = bytes / 2;
        while left > 0 {
            let body = left.min(LARGEST);
            // Four for each account.
            let account = format!("full{}", open.len() / 4);
            let entered = timeout(WAIT, self.enter(&account, body)).await;
            let taken = bytes - 2 * left;
            let next = taken + 2 * body;
            open.push(entered.unwrap_or_else(|_| {
                panic!("expected {bytes} bytes free, saw {taken} or more and fewer than {next}")
            }));
            left -= body;
        }
        let closes = unavailable().with("connection", "close");
        let reply = self.announce_one_byte("one-more").await;
        assert_eq!(reply, Some(closes), "expected {bytes} bytes free, saw more");
    }

    /// The answer to a request that announces one byte and does not send it. `None` if there is room for it: the vault
    /// would wait 30 s for that byte.
    async fn announce_one_byte(&self, account: &str) -> Option<Reply> {
        let head = announced(of(account, api()), 1);
        let reply = timeout(Duration::from_secs(5), self.ask_bytes(&head)).await;
        reply.ok()
    }

    /// Goes on only when the account has its four places, and nothing is taken of the smallest ceiling.
    async fn until_all_is_free(&self, account: &str) {
        // Twice this, twice the three single bytes, and the share of its values and its answer are the ceiling.
        const LARGE: usize = 1_048_573;
        let mut last = self.enter(account, LARGE).await;
        let mut others = Vec::new();
        for _ in 0..3 {
            others.push(self.enter(account, 1).await);
        }
        last.send(vec![b'a'; LARGE]).await;
        assert_eq!(last.reply().await, done());
        for client in &mut others {
            client.send("a").await;
            assert_eq!(client.reply().await, done());
        }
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

    /// Waits until so many requests have come to row 15a, where the last of them waits and is not read.
    async fn until_waiting(&self, count: usize) {
        self.until_checked(count).await;
        assert_eq!(self.world.has(is_read), count - 1);
        let password = Request::new("POST", "/auth/password/start");
        let password = password
            .with("Content-Type", "application/json")
            .body("abc");
        // Its share is taken at once, past the one that waits.
        assert_eq!(short(&self.ask(&password).await), (OK, 2 * EIGHT));
    }

    /// Waits until so many bodies are read.
    async fn until_read(&self, count: usize) {
        self.world.until(count, is_read).await;
    }

    /// Waits until so many requests have passed row 14. On the one thread of a test's runtime such a request has then
    /// also come as far as it can go: it has its share and its reader, or it waits. The reader's thread may not have
    /// begun.
    async fn until_checked(&self, count: usize) {
        self.world.until(count, is_second_step).await;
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
        // 31 times twice the largest body is the ceiling.
        let mut open = vault.open_bodies("aaaabbbbccccddddeeeeffffggggiii").await;
        let closes = unavailable().with("connection", "close");
        let password = Request::new("POST", "/auth/password/start")
            .with("Content-Type", "application/json")
            .with("Expect", "100-continue");
        for request in [
            of("z", api()),
            of("z", api().with("Expect", "100-continue")),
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
        again.send(announced(of("i", api()), 1_048_576)).await;
        vault
            .world
            .until(1, |call| matches!(call, Call::FirstStep(..)))
            .await;
        assert_eq!(vault.announce_one_byte("z").await, Some(closes));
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
            let reply = vault.ask(&filled("b", MOST_VALUES)).await;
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
            vault
                .until_there_is_a_share(&filled("b", MOST_VALUES))
                .await;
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
        let _open = vault.open_bodies("aaaabbbbccccddddeeeeffffggggiii").await;
        let closes = unavailable().with("connection", "close");
        assert_eq!(vault.announce_one_byte("z").await, Some(closes));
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
            ..limits(ONE_REQUEST, LONG)
        };
        let vault = Vault::with(world, limits).await;
        let mut client = vault.connect().await;
        client.send(announced(of("a", api()), 1_048_576)).await;
        client.send(vec![b'a'; 1_048_576]).await;
        assert_eq!(client.reply().await, fault());
        // Of four places one is taken, and of the ceiling everything. Without a body the other three need none of it, and
        // they wait for the account's turn, which the reader has too.
        let mut open = Vec::new();
        for _ in 0..3 {
            open.push(vault.send(&of("a", api())).await);
        }
        vault.until_checked(4).await;
        let closes = |reply: Reply| reply.with("connection", "close");
        let fifth = vault.ask_bytes(&announced(of("a", api()), 1)).await;
        assert_eq!(fifth, closes(too_many()));
        assert_eq!(
            vault.announce_one_byte("d").await,
            Some(closes(unavailable()))
        );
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
        vault.until_checked(4).await;
        // It needs every byte that the length of the first answer leaves.
        let reply = vault.ask(&filled("other", LARGEST)).await;
        assert_eq!(short(&reply), (OK, EIGHT));
        // At once: a request that has waited is asked once more who it is.
        let calls = vault.world.calls();
        let waited = |call: &Call| matches!(call, Call::StillAllowed(_));
        assert!(!calls.iter().any(waited), "{calls:?}");
        assert_eq!(calls.iter().filter(|call| is_work(call)).count(), 2);
        assert_eq!(calls.iter().filter(|call| is_read(call)).count(), 2);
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
        let mut second = vault.send(&filled("b", MOST_VALUES)).await;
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
            let mut second = vault.send(&filled("b", MOST_VALUES)).await;
            vault.until_waiting(2).await;
            *vault.world.ended.lock().unwrap() = Some(ended);
            drop(first);
            assert_eq!(second.reply().await, refusal, "{ended:?}");
            let calls = vault.world.calls();
            // Of the first and of the password.
            assert_eq!(calls.iter().filter(|call| is_work(call)).count(), 2);
            assert_eq!(calls.iter().filter(|call| is_read(call)).count(), 2);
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
        let mut second = vault.send(&filled("b", MOST_VALUES)).await;
        vault.until_waiting(2).await;
        drop(first);
        assert_eq!(second.reply().await, fault());
        assert_eq!(short(&vault.ask(&api()).await), (OK, 2 * EIGHT));
    });
}

/// Row 15a stands before row 15.
#[test]
fn a_body_that_says_nothing_waits_for_the_share_first() {
    on_loopback(async {
        let vault = Vault::with(long_answers(2 * EIGHT), limits(ONE_REQUEST, SHORT)).await;
        let mut first = vault.stuck(of("a", api())).await;
        vault.world.calls();
        vault.world.unread.lock().unwrap().replace(Refusal::NotJson);
        let start = Instant::now();
        assert_eq!(vault.ask(&filled("b", MOST_VALUES)).await, unavailable());
        assert!(start.elapsed() >= SHORT);
        assert_eq!(from_the_share_on(&vault.world.calls()), [""; 0]);
        first.reply().await;
        let not_json = r#"{"type":"urn:ietf:params:jmap:error:notJSON","status":400}"#;
        let reply = vault.ask(&filled("b", MOST_VALUES)).await;
        assert_eq!(reply, problem("400 Bad Request", not_json));
        assert_eq!(vault.world.has(is_read), 1);
    });
}

#[test]
fn the_hold_of_a_length() {
    for (length, bytes) in [
        (0, 0),
        (1, 0),
        (2, 704),
        (3, 704),
        (131_071, 46_136_640),
        (131_072, 46_137_344),
        (1_048_576, 46_137_344),
    ] {
        assert_eq!(hold(length), bytes, "{length}");
    }
}

/// With a share for the values and another for the answer, each account would get the first and wait for the second.
#[test]
fn two_accounts_with_100_000_bytes_are_served_one_after_the_other() {
    on_loopback(async {
        for bytes in [100_000, LARGEST] {
            let gate = Gate::default();
            let here = gate.clone();
            let world = World {
                reading: Box::new(move |_| here.pass()),
                ..World::default()
            };
            let vault = Vault::with(world, limits(75_497_472, Duration::from_secs(5))).await;
            let mut first = vault.send(&filled("a", bytes)).await;
            vault.until_checked(1).await;
            let mut second = vault.send(&filled("b", bytes)).await;
            vault.until_checked(2).await;
            gate.open();
            assert_eq!(first.reply().await, done());
            assert_eq!(second.reply().await, done());
            let read = format!("read {bytes}");
            let calls = from_the_share_on(&vault.world.calls());
            assert_eq!(calls, [&read, "run a", "again b", &read, "run b"]);
        }
    });
}

#[test]
fn the_second_request_of_an_account_waits_and_then_runs() {
    let endings = endings().into_iter();
    let revoked = endings.filter(|(ended, _)| *ended == Ended::Revoked);
    let revoked = revoked.map(|(ended, reply)| (Some(ended), reply));
    on_loopback(async {
        for (ended, answer) in revoked.chain([(None, done())]) {
            let gate = Gate::default();
            let here = gate.clone();
            let world = World {
                reading: Box::new(move |_| here.pass()),
                ..World::default()
            };
            let vault = Vault::start(world).await;
            let mut first = vault.send(&filled("a", 1)).await;
            vault.until_checked(1).await;
            let mut second = vault.send(&filled("a", 2)).await;
            vault.until_checked(2).await;
            *vault.world.ended.lock().unwrap() = ended;
            gate.open();
            assert_eq!(first.reply().await, done());
            assert_eq!(second.reply().await, answer);
            let mut wanted = vec!["read 1", "run a", "again a"];
            if ended.is_none() {
                wanted.extend(["read 2", "run a"]);
            }
            assert_eq!(from_the_share_on(&vault.world.calls()), wanted);
        }
    });
}

#[test]
fn the_share_is_whole_again_after_each_way_to_end() {
    let not_json = r#"{"type":"urn:ietf:params:jmap:error:notJSON","status":400}"#;
    let mut nothing = Reply::ours("204 No Content", &[("dpop-nonce", NONCE)], "");
    nothing.fields.retain(|(name, _)| name != "content-length");
    let ways: [(&str, World, Option<Reply>); 7] = [
        (
            "refused in row 15",
            World {
                unread: Mutex::new(Some(Refusal::NotJson)),
                ..World::default()
            },
            Some(problem("400 Bad Request", not_json)),
        ),
        (
            "a panic in read",
            World {
                reading: Box::new(|_| panic!("the reader panics")),
                ..World::default()
            },
            Some(fault()),
        ),
        (
            "refused by the work",
            World {
                refused: Some(Refusal::NotServing),
                ..World::default()
            },
            Some(unavailable()),
        ),
        (
            "no content",
            World {
                nothing: true,
                ..World::default()
            },
            Some(nothing),
        ),
        ("too long", long_answers(16_777_217), Some(fault())),
        (
            "a panic in run",
            World {
                during: Box::new(|_| panic!("the work panics")),
                ..World::default()
            },
            None,
        ),
        (
            "no answer",
            World {
                answer: None,
                ..World::default()
            },
            None,
        ),
    ];
    on_loopback(async {
        for (way, world, answer) in ways {
            // Shown only with a failure, also with one inside a helper.
            eprintln!("way to end: {way}");
            let vault = Vault::with(world, limits(ONE_REQUEST, SHORT)).await;
            let mut client = vault.send(&filled("a", LARGEST)).await;
            match answer {
                Some(answer) => assert_eq!(client.reply().await, answer, "{way}"),
                None => client.expect_end().await,
            }
            vault.until_free(ONE_REQUEST).await;
        }
    });
}

#[test]
fn a_connection_that_breaks_gives_the_share_back_when_its_reader_or_its_answer_ends() {
    on_loopback(async {
        let gate = Gate::default();
        let here = gate.clone();
        let begun = Arc::new(Notify::new());
        let begins = Arc::clone(&begun);
        let world = World {
            reading: Box::new(move |_| {
                begins.notify_one();
                here.pass();
            }),
            ..long_answers(2 * EIGHT)
        };
        let vault = Vault::with(world, limits(ONE_REQUEST, SHORT)).await;
        eprintln!("way to end: the client leaves while its body is read");
        // The reader goes on and keeps everything.
        let client = vault.send(&filled("a", LARGEST)).await;
        // A reader that still waits for its thread when the client leaves never begins, and gives everything back.
        begun.notified().await;
        drop(client);
        sleep(Duration::from_millis(100)).await;
        let closes = unavailable().with("connection", "close");
        assert_eq!(vault.announce_one_byte("b").await, Some(closes));
        gate.open();
        vault.until_free(ONE_REQUEST).await;
        assert_eq!(vault.world.has(is_work), 0);
        eprintln!("way to end: the client leaves while its answer is sent");
        // Exactly its length is held, after half of it too.
        let mut client = vault.stuck(filled("a", LARGEST)).await;
        vault.until_free(48_234_496).await;
        client.0.read_exact(&mut vec![0; EIGHT]).await.unwrap();
        vault.until_free(48_234_496).await;
        drop(client);
        vault.until_free(ONE_REQUEST).await;
        eprintln!("way to end: all of the answer is sent");
        let mut client = vault.stuck(filled("a", LARGEST)).await;
        vault.until_free(48_234_496).await;
        assert_eq!(client.reply().await.body.len(), 2 * EIGHT);
        vault.until_free(ONE_REQUEST).await;
    });
}

/// 1,001 bytes can have 500 items. While they are read, the ceiling lacks 500 times 704 bytes, the answer's 16,777,216,
/// and twice the length: the declared one, or the largest.
#[test]
fn a_chunked_body_holds_by_what_was_received() {
    on_loopback(async {
        let declared = filled("a", 1_001).bytes();
        let pieces = [chunk(1_000), chunk(1), b"0\r\n\r\n".into()].concat();
        let in_chunks = [chunked(of("a", api())), pieces].concat();
        for (request, free) in [(declared, 47_880_494), (in_chunks, 45_785_344)] {
            let gate = Gate::default();
            let here = gate.clone();
            let world = World {
                reading: Box::new(move |_| here.pass()),
                ..World::default()
            };
            let vault = Vault::with(world, limits(ONE_REQUEST, SHORT)).await;
            let mut client = vault.connect().await;
            client.send(request).await;
            vault.until_checked(1).await;
            vault.until_free(free).await;
            gate.open();
            assert_eq!(client.reply().await, done());
        }
    });
}

/// The order of the install's line, not of the sizes.
#[test]
fn who_comes_first_is_served_first() {
    const SHARE: Duration = Duration::from_secs(1);
    on_loopback(async {
        for room_comes in [true, false] {
            let share = if room_comes { LONG } else { SHARE };
            let vault = Vault::with(long_answers(2 * EIGHT), limits(ONE_REQUEST, share)).await;
            let mut first = vault.stuck(of("a", api())).await;
            vault.world.calls();
            let start = Instant::now();
            let mut large = vault.send(&filled("b", MOST_VALUES)).await;
            vault.until_checked(1).await;
            // So that the small one has time left when the large one gives up.
            sleep(SHARE / 2).await;
            let mut small = vault.send(&filled("c", 3)).await;
            vault.until_checked(2).await;
            if room_comes {
                sleep(SHORT).await;
                // The large one holds its body and no part of its share: the first answer's 16,777,216, 262,144 and 6.
                vault.until_free(47_972_346).await;
                // It would fit, and nobody has read it.
                assert_eq!(from_the_share_on(&vault.world.calls()), [""; 0]);
                first.reply().await;
                assert_eq!(short(&large.reply().await), (OK, 2 * EIGHT));
                assert_eq!(short(&small.reply().await), (OK, 2 * EIGHT));
                let calls = from_the_share_on(&vault.world.calls());
                let wanted = [
                    "again b",
                    "read 131072",
                    "run b",
                    "again c",
                    "read 3",
                    "run c",
                ];
                assert_eq!(calls, wanted);
            } else {
                assert_eq!(large.reply().await, unavailable());
                assert!(start.elapsed() >= SHARE);
                // The first answer is still unsent.
                assert_eq!(short(&small.reply().await), (OK, 2 * EIGHT));
                let calls = from_the_share_on(&vault.world.calls());
                assert_eq!(calls, ["again c", "read 3", "run c"]);
                drop(first);
            }
        }
    });
}

/// What the order of the line costs (SCR-092, decision 2).
#[test]
fn a_small_request_behind_a_large_one_can_be_late() {
    const SHARE: Duration = Duration::from_secs(1);
    on_loopback(async {
        let vault = Vault::with(long_answers(2 * EIGHT), limits(ONE_REQUEST, SHARE)).await;
        let _other = vault.stuck(of("a", api())).await;
        let mut before = vault.stuck(of("c", api())).await;
        vault.world.calls();
        // Its time begins while it waits for the turn of its own account.
        let start = Instant::now();
        let mut small = vault.send(&filled("c", 3)).await;
        vault.until_checked(1).await;
        sleep(SHARE / 2).await;
        let mut large = vault.send(&filled("b", MOST_VALUES)).await;
        vault.until_checked(2).await;
        // Now it has its turn, and stands behind the large one.
        before.reply().await;
        assert_eq!(small.reply().await, unavailable());
        assert!(start.elapsed() >= SHARE);
        assert_eq!(large.reply().await, unavailable());
        assert_eq!(from_the_share_on(&vault.world.calls()), [""; 0]);
        // It would have fitted all the time.
        assert_eq!(short(&vault.ask(&filled("c", 3)).await), (OK, 2 * EIGHT));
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

    async fn accept(&mut self) -> io::Result<(Spy, SocketAddr)> {
        let (stream, peer) = Listener::accept(&mut self.0).await?;
        let spy = Spy {
            stream,
            vectored: self.1,
            seen: Arc::clone(&self.2),
        };
        Ok((spy, peer))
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
                Settings::new(base(), limits).unwrap(),
                Arc::clone(&world),
                Arc::clone(&world),
                Arc::clone(&world),
            ));
            let vault = Vault { address, world };
            let mut client = vault.stuck(of("a", api())).await;
            assert_eq!(vault.ask(&filled("b", MOST_VALUES)).await, unavailable());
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

/// A call without a token takes twice its body from the ceiling, like every other body (card T22d4d, deliverables 2
/// and 6).
#[test]
fn a_call_without_a_token_takes_twice_its_body() {
    on_loopback(async {
        let vault = Vault::with(World::default(), limits(ONE_REQUEST, SHORT)).await;
        // 30 times twice the largest body, and one body that leaves twice 99 bytes.
        let _open = vault.open_bodies("aaaabbbbccccddddeeeeffffgggghh").await;
        let mut last = vault.connect().await;
        vault.world.calls();
        last.send(announced(of("i", api()), LARGEST - 99)).await;
        let first_step = |call: &Call| matches!(call, Call::FirstStep(..));
        vault.world.until(1, first_step).await;
        sleep(Duration::from_millis(200)).await;
        for path in ["/auth/login/start", "/auth/login/finish", "/auth/refresh"] {
            let call = Request::new("POST", path)
                .without("Authorization")
                .with("Content-Type", "application/json");
            // 198 bytes are free, and a body of 100 needs 200.
            let whole = [announced(call.clone(), 100), vec![b'a'; 100]].concat();
            let reply = vault.ask_bytes(&whole).await;
            assert_eq!(reply.status, "HTTP/1.1 503 Service Unavailable", "{path}");
            // A body of 99 gets its share: it is read, and it is no JSON.
            let whole = [announced(call, 99), vec![b'a'; 99]].concat();
            let reply = vault.ask_bytes(&whole).await;
            assert!(reply.body.contains("notJSON"), "{path}: {}", reply.body);
        }
    });
}

/// A head of a call without a token whose body does not come takes no share (CTO, on the review of card T22d4d).
#[test]
fn a_head_without_a_body_takes_no_share() {
    on_loopback(async {
        let vault = Vault::with(World::default(), limits(ONE_REQUEST, SHORT)).await;
        let _open = vault.open_bodies("aaaabbbbccccddddeeeeffffgggghh").await;
        let mut last = vault.connect().await;
        vault.world.calls();
        last.send(announced(of("i", api()), LARGEST - 99)).await;
        let first_step = |call: &Call| matches!(call, Call::FirstStep(..));
        vault.world.until(1, first_step).await;
        sleep(Duration::from_millis(200)).await;
        let call = Request::new("POST", "/auth/login/start")
            .without("Authorization")
            .with("Content-Type", "application/json");
        // 198 bytes are free. A head that announces 99 bytes and sends none would hold them all.
        let mut idle = vault.connect().await;
        idle.send(announced(call.clone(), 99)).await;
        sleep(Duration::from_millis(200)).await;
        let whole = [announced(call, 99), vec![b'a'; 99]].concat();
        let reply = vault.ask_bytes(&whole).await;
        assert!(reply.body.contains("notJSON"), "{}", reply.body);
    });
}

/// Card T37e2, test 3: a call of an enrolment is asked for its proof before it takes a share of twice its length, and
/// with no share its body is not asked for.
#[test]
fn an_enrolment_takes_no_share_before_its_proof() {
    on_loopback(async {
        // Whether the proof passes, the declared length, and the status. 198 bytes are free.
        for (passes, length, status) in [(false, 100, "500"), (true, 100, "503"), (true, 99, "100")]
        {
            let world = World {
                enrolment_passes: passes,
                ..World::default()
            };
            let vault = Vault::with(world, limits(ONE_REQUEST, SHORT)).await;
            // Bodies that do not come take the rest of the ceiling, four for each account.
            let mut held = Vec::new();
            let bodies = ONE_REQUEST / (2 * LARGEST);
            for body in 0..bodies {
                let bytes = LARGEST - if body + 1 == bodies { 99 } else { 0 };
                held.push(vault.enter(&format!("full{}", body / 4), bytes).await);
            }
            let request = format!(
                "POST /enrol/password/start HTTP/1.1\r\nHost: vault.example.org\r\n\
                 Content-Type: application/json\r\nContent-Length: {length}\r\n\
                 Expect: 100-continue\r\n\r\n"
            );
            let reply = vault.ask_bytes(request.as_bytes()).await;
            assert_eq!(&reply.status[9..12], status, "{passes} {length}");
        }
    });
}

/// The share of an enrolment is held until its call is answered, also past the deadline that ends the wait for it.
#[test]
fn an_enrolment_keeps_its_share_while_part_a_writes() {
    on_loopback(async {
        let world = World {
            enrolment_passes: true,
            enrolment_run: Some(Duration::MAX),
            ..World::default()
        };
        let limits = Limits {
            work: SHORT,
            ..limits(ONE_REQUEST, SHORT)
        };
        let vault = Vault::with(world, limits).await;
        // Bodies that do not come leave room for one body of 100 bytes.
        let mut held = Vec::new();
        let bodies = ONE_REQUEST / (2 * LARGEST);
        for body in 0..bodies {
            let bytes = LARGEST - if body + 1 == bodies { 100 } else { 0 };
            held.push(vault.enter(&format!("full{}", body / 4), bytes).await);
        }
        let fields = "POST /enrol/password/start HTTP/1.1\r\nHost: vault.example.org\r\n\
                    Content-Type: application/json\r\nContent-Length: 100\r\n";
        let mut first = vault.connect().await;
        first.send(format!("{fields}\r\n{}", " ".repeat(100))).await;
        // The wait ends with the deadline and no answer. Part A goes on.
        assert!(matches!(first.0.read(&mut [0]).await, Ok(0) | Err(_)));

        let second = format!("{fields}Expect: 100-continue\r\n\r\n");
        let reply = vault.ask_bytes(second.as_bytes()).await;
        assert!(reply.status.contains(" 503 "), "{}", reply.status);
    });
}
