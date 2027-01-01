//! Bodies in memory (card T20c2): their limits, the hash, the second step, the places, and the deadlines.

use std::sync::{Condvar, Mutex};

use hyper::body::Incoming;
use hyper::server::conn::http1::Builder;
use hyper::service::service_fn;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};

use super::fakes::{Call, Hangs, ME, NONCE, World};
use super::transfers::{DOWNLOAD, blob, stored};
use super::*;
use crate::fakes::FakeStore;
use crate::http::answer::{Content, Refusal};
use crate::http::body::{FILLED, Failure, Gathered, WIPED, gather};
use crate::http::io::Io;
use crate::http::serve::Ended;

/// Short enough to wait for. Nothing is asserted to be faster than the clock, only slower.
const SHORT: Duration = Duration::from_millis(300);

pub const DONE: &[(&str, &str)] = &[("content-type", "application/json"), ("dpop-nonce", NONCE)];

pub fn done() -> Reply {
    Reply::ours("200 OK", DONE, "done")
}

pub fn problem(status: &str, body: &str) -> Reply {
    Reply::ours(status, &[PROBLEM, ("dpop-nonce", NONCE)], body)
}

pub fn too_many() -> Reply {
    let body = r#"{"type":"urn:ietf:params:jmap:error:limit","status":429,"limit":"maxConcurrentRequests"}"#;
    problem("429 Too Many Requests", body)
}

pub fn unavailable() -> Reply {
    let body = r#"{"type":"urn:ietf:params:jmap:error:serverUnavailable","status":503}"#;
    problem("503 Service Unavailable", body)
}

pub fn fault() -> Reply {
    let body = r#"{"type":"urn:ietf:params:jmap:error:serverFail","status":500}"#;
    problem("500 Internal Server Error", body)
}

fn not_request() -> Reply {
    let body = r#"{"type":"urn:ietf:params:jmap:error:notRequest","status":400}"#;
    problem("400 Bad Request", body)
}

pub fn password() -> Request {
    Request::new("POST", "/auth/password/start").with("Content-Type", "application/json")
}

/// The same request of another account.
pub fn of(account: &str, request: Request) -> Request {
    request
        .without("Authorization")
        .with("Authorization", format!("DPoP of-{account}"))
}

/// Only the head, with this length declared.
pub fn announced(request: Request, bytes: usize) -> Vec<u8> {
    request.with("Content-Length", bytes.to_string()).bytes()
}

pub fn chunked(request: Request) -> Vec<u8> {
    request.with("Transfer-Encoding", "chunked").bytes()
}

pub fn chunk(bytes: usize) -> Vec<u8> {
    let head = format!("{bytes:x}\r\n").into_bytes();
    [head, vec![b'a'; bytes], b"\r\n".into()].concat()
}

/// Holds the work back in its thread until it is opened. It opens by itself, so that a test that fails ends.
#[derive(Clone, Default)]
pub struct Gate(Arc<(Mutex<bool>, Condvar)>);

impl Gate {
    pub fn pass(&self) {
        let (open, changed) = &*self.0;
        let wait = Duration::from_secs(20);
        drop(changed.wait_timeout_while(open.lock().unwrap(), wait, |open| !*open));
    }

    pub fn open(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }
}

impl World {
    pub fn has(&self, wanted: impl Fn(&Call) -> bool) -> usize {
        let calls = self.calls.lock().unwrap();
        calls.iter().filter(|call| wanted(call)).count()
    }

    pub async fn until(&self, count: usize, wanted: impl Fn(&Call) -> bool) {
        while self.has(&wanted) < count {
            sleep(Duration::from_millis(2)).await;
        }
    }
}

pub fn is_work(call: &Call) -> bool {
    matches!(call, Call::Work(..))
}

pub fn is_second_step(call: &Call) -> bool {
    matches!(call, Call::SecondStep(..))
}

pub fn is_read(call: &Call) -> bool {
    matches!(call, Call::Read(_))
}

pub fn is_first_step(call: &Call) -> bool {
    matches!(call, Call::FirstStep(..))
}

impl Vault {
    /// Asks until the account has a place again.
    async fn until_served(&self, request: &Request) {
        loop {
            let reply = self.ask(request).await;
            if reply == done() {
                return;
            }
            assert_eq!(reply, too_many());
            sleep(Duration::from_millis(5)).await;
        }
    }
}

#[test]
fn a_body_that_is_not_declared_is_counted_while_it_is_read() {
    let limit =
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxSizeRequest"}"#;
    let limit = problem("400 Bad Request", limit).with("connection", "close");
    let not_request = not_request().with("connection", "close");
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for (request, most, refusal) in
            [(api(), 1_048_576, limit), (password(), 4_096, not_request)]
        {
            for pieces in [1, 2, 1_024] {
                let mut client = vault.connect().await;
                client.send(chunked(request.clone())).await;
                client.send(chunk(most / pieces).repeat(pieces)).await;
                client.send("0\r\n\r\n").await;
                assert_eq!(client.reply().await, done());
                let calls = vault.world.calls();
                let Some(Call::Work(_, _, read)) = calls.last() else {
                    panic!("{calls:?}");
                };
                assert_eq!(*read, u64::try_from(most).ok());

                // One byte more, and the refusal does not wait for the end of the body.
                let mut client = vault.connect().await;
                client.send(chunked(request.clone())).await;
                client.send(chunk(most / pieces).repeat(pieces)).await;
                client.send("1\r\na\r\n").await;
                assert_eq!(client.reply().await, refusal);
                client.expect_end().await;
                assert_eq!(vault.world.calls().len(), 3);
            }
        }
    });
}

/// `sha256` of SCR-045's example body, and of no bytes, as those texts have them.
const OF_THE_EXAMPLE: &str = "c7540337b17ab313a0e84179a2355889fb663c7616f4c747e01494af4af881b1";
const OF_NOTHING: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn hex(bytes: [u8; 32]) -> String {
    bytes.map(|byte| format!("{byte:02x}")).concat()
}

fn hashes(calls: &[Call]) -> Vec<String> {
    let hash = |call: &Call| match call {
        Call::SecondStep(_, _, sha256) => Some(hex(*sha256)),
        _ => None,
    };
    calls.iter().filter_map(hash).collect()
}

#[test]
fn the_second_step_has_the_hash_of_the_body_as_sent_and_comes_before_the_work() {
    let body = r#"{"using":[],"methodCalls":[]}"#;
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let mut client = vault.connect().await;
        client.send(api().body(body).bytes()).await;
        assert_eq!(client.reply().await, done());
        let calls = vault.world.calls();
        assert_eq!(hashes(&calls), [OF_THE_EXAMPLE]);
        let [_, _, _, Call::SecondStep(account, step, _), rest @ ..] = &calls[..] else {
            panic!("{calls:?}");
        };
        assert_eq!((account.as_str(), step.as_str()), (ME, "example.proof.1"));
        let work = Call::Work("Api".into(), ME.into(), Some(29));
        assert_eq!(rest, [Call::Read(body.into()), work]);

        // In pieces, with an extension and a trailer, and the connection goes on behind it.
        client.send(chunked(api())).await;
        let pieces =
            "1;x=y\r\n{\r\n1c\r\n\"using\":[],\"methodCalls\":[]}\r\n0\r\nDigest: a\r\n\r\n";
        for byte in pieces.as_bytes().chunks(7) {
            client.send(byte).await;
            sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(client.reply().await, done());
        assert_eq!(hashes(&vault.world.calls()), [OF_THE_EXAMPLE]);
        client.send(api().bytes()).await;
        assert_eq!(client.reply().await, done());
        assert_eq!(hashes(&vault.world.calls()), [OF_NOTHING]);
    });
}

#[test]
fn a_request_without_a_body_has_a_second_step_too() {
    on_loopback(async {
        for (method, path) in [
            ("GET", "/.well-known/jmap"),
            ("GET", DOWNLOAD),
            ("GET", "/jmap/ws"),
            ("POST", "/auth/logout"),
        ] {
            let vault = Vault::start(World::default()).await;
            let request = Request::new(method, path);
            let answer = if path == DOWNLOAD { blob() } else { done() };
            assert_eq!(vault.ask(&request).await, answer, "{path}");
            assert_eq!(hashes(&vault.world.calls()), [OF_NOTHING], "{path}");
            *vault.world.ended.lock().unwrap() = Some(Ended::Revoked);
            assert_ne!(vault.ask(&request).await, answer, "{path}");
            assert_eq!(vault.world.calls().len(), 4, "{path}");
        }
    });
}

/// The answers of rows 6, 8 and 9 behind the first step: each has the nonce.
pub fn endings() -> Vec<(Ended, Reply)> {
    let unauthorized = |authenticate: &str| {
        let fields = [("www-authenticate", authenticate), ("dpop-nonce", NONCE)];
        Reply::ours("401 Unauthorized", &fields, "")
    };
    let forbidden = |name: &str| {
        let body = format!(r#"{{"type":"urn:{name}","status":403}}"#);
        problem("403 Forbidden", &body)
    };
    vec![
        (
            Ended::TokenNotValid,
            unauthorized(r#"DPoP error="invalid_token", algs="EdDSA""#),
        ),
        (
            Ended::Revoked,
            forbidden("x-inkfoldmail:error:deviceRevoked"),
        ),
        (
            Ended::WantsNonce,
            unauthorized(r#"DPoP error="use_dpop_nonce", algs="EdDSA""#),
        ),
        (
            Ended::NotValid,
            unauthorized(r#"DPoP error="invalid_dpop_proof", algs="EdDSA""#),
        ),
        (
            Ended::Suspended,
            forbidden("x-inkfoldmail:error:accountSuspended"),
        ),
        (
            Ended::NotActive,
            forbidden("ietf:params:jmap:error:forbidden"),
        ),
        (
            Ended::PasswordLoginNeeded,
            forbidden("x-inkfoldmail:error:passwordLoginNeeded"),
        ),
        (Ended::Away, unavailable()),
        (Ended::Fault, fault()),
    ]
}

/// The body is read, so the connection is kept, and the refusal does not say that it closes.
#[test]
fn what_ends_while_the_body_arrives_is_found_before_anything_runs() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for (ended, refusal) in endings() {
            for request in [api(), password()] {
                let mut client = vault.connect().await;
                client.send(announced(request, 10)).await;
                client.send("01234").await;
                vault.world.until(1, is_first_step).await;
                *vault.world.ended.lock().unwrap() = Some(ended);
                client.send("56789").await;
                assert_eq!(client.reply().await, refusal, "{ended:?}");
                let calls = vault.world.calls();
                assert!(matches!(calls[3], Call::SecondStep(..)), "{calls:?}");
                assert_eq!(calls.len(), 4, "{calls:?}");
                *vault.world.ended.lock().unwrap() = None;
                client.send(api().bytes()).await;
                assert_eq!(client.reply().await, done());
                vault.world.calls();
            }
        }
    });
}

#[test]
fn a_body_that_says_nothing_is_refused_after_the_second_step_and_before_the_work() {
    let not_json = r#"{"type":"urn:ietf:params:jmap:error:notJSON","status":400}"#;
    on_loopback(async {
        let world = World {
            unread: Mutex::new(Some(Refusal::NotJson)),
            ..World::default()
        };
        let vault = Vault::start(world).await;
        // More often than there are places.
        for _ in 0..5 {
            let reply = vault.ask(&api().body("{")).await;
            assert_eq!(reply, problem("400 Bad Request", not_json));
            let calls = vault.world.calls();
            assert_eq!(calls[4..], [Call::Read(b"{".into())]);
        }
    });
}

#[test]
fn an_answer_without_content_is_204() {
    on_loopback(async {
        let world = World {
            nothing: true,
            ..World::default()
        };
        let vault = Vault::start(world).await;
        let mut reply = Reply::ours("204 No Content", &[("dpop-nonce", NONCE)], "");
        reply.fields.retain(|(name, _)| name != "content-length");
        let logout = Request::new("POST", "/auth/logout");
        assert_eq!(vault.ask(&logout).await, reply);
    });
}

#[test]
fn a_transfer_has_one_coding_and_it_is_chunked() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let refusal = not_request().with("connection", "close");
        for (request, answer) in [(api(), done()), (password(), done()), (upload(), stored(0))] {
            let with = |coding: &str| request.clone().with("Transfer-Encoding", coding);
            for coded in [
                with("gzip, chunked"),
                with("Chunked"),
                with("identity, chunked"),
                with("chunked").with("transfer-encoding", "chunked"),
                with("gzip").with("Transfer-Encoding", "chunked"),
            ] {
                let mut client = vault.connect().await;
                client
                    .send([coded.bytes(), b"0\r\n\r\n".into()].concat())
                    .await;
                assert_eq!(client.reply().await, refusal);
                client.expect_end().await;
                assert_eq!(vault.world.calls().len(), 3);
            }
            let mut client = vault.connect().await;
            client
                .send([with("chunked").bytes(), b"0\r\n\r\n".into()].concat())
                .await;
            assert_eq!(client.reply().await, answer);
            vault.world.calls();
        }
    });
}

/// Requests of [`ME`] whose bodies do not come.
async fn without_bodies(vault: &Vault, count: usize) -> Vec<Client> {
    vault.world.calls();
    let mut open = Vec::new();
    for _ in 0..count {
        let mut client = vault.connect().await;
        client.send(announced(api(), 1)).await;
        open.push(client);
    }
    vault.world.until(count, is_first_step).await;
    open
}

#[test]
fn an_account_has_four_requests_of_the_api_at_once() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let mut open = without_bodies(&vault, 4).await;
        assert_eq!(vault.ask(&api()).await, too_many());
        // Its body is not read, so the connection ends, and nobody was told to send it.
        let waits = api().with("Expect", "100-continue");
        let reply = vault.ask_bytes(&announced(waits, 1)).await;
        assert_eq!(reply, too_many().with("connection", "close"));
        // The places are the account's, and the API's.
        assert_eq!(vault.ask(&of("other", api())).await, done());
        assert_eq!(vault.ask(&password().body("abc")).await, done());
        // The answer to the last byte gives the place back, before the client has it.
        for client in &mut open {
            client.send("a").await;
            assert_eq!(client.reply().await, done());
            assert_eq!(vault.ask(&api()).await, done());
        }
    });
}

#[test]
fn a_place_is_free_after_each_way_to_end() {
    let limits = Limits {
        piece: SHORT,
        check: SHORT,
        ..Limits::START
    };
    let panics = || World {
        during: Box::new(|_| panic!("the work panics")),
        ..World::default()
    };
    let silent = World {
        answer: None,
        ..World::default()
    };
    on_loopback(async {
        // The work panics or gives no answer: the connection ends without one.
        for world in [panics(), silent] {
            let vault = Vault::with(world, limits).await;
            for _ in 0..5 {
                let mut client = vault.connect().await;
                client.send(api().bytes()).await;
                client.expect_end().await;
            }
        }
        // The client breaks off, shuts its side too early, or falls silent.
        let vault = Vault::with(World::default(), limits).await;
        drop(without_bodies(&vault, 4).await);
        vault.until_served(&api()).await;
        vault.world.calls();
        for mut client in without_bodies(&vault, 4).await {
            client.0.shutdown().await.unwrap();
            client.expect_end().await;
        }
        vault.until_served(&api()).await;
        vault.world.calls();
        let start = Instant::now();
        for mut client in without_bodies(&vault, 4).await {
            client.expect_end().await;
        }
        assert!(start.elapsed() >= SHORT);
        assert_eq!(vault.world.calls().len(), 4 * 3);
        vault.until_served(&api()).await;
        // A check that never answers.
        let world = World {
            hangs: Some(Hangs::SecondStep),
            ..World::default()
        };
        let vault = Vault::with(world, limits).await;
        for _ in 0..5 {
            assert_eq!(vault.ask(&api()).await, fault());
        }
    });
}

#[test]
fn a_body_that_comes_byte_by_byte_has_one_deadline() {
    let limits = Limits {
        body: SHORT,
        ..Limits::START
    };
    on_loopback(async {
        let vault = Vault::with(World::default(), limits).await;
        let mut client = vault.connect().await;
        client.send(announced(api(), 1_000_000)).await;
        // The time starts with the first byte.
        sleep(2 * SHORT).await;
        let start = Instant::now();
        while client.0.write_all(b"a").await.is_ok() {
            sleep(Duration::from_millis(10)).await;
        }
        assert!(start.elapsed() >= SHORT);
        assert_eq!(vault.world.calls().len(), 3);
        vault.until_served(&api()).await;
    });
}

#[test]
fn a_client_that_waits_for_100_gets_it_once_there_is_room() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let mut client = vault.connect().await;
        let waits = api().with("Expect", "100-continue");
        client.send(announced(waits, 3)).await;
        let mut hundred = [0; 25];
        client.0.read_exact(&mut hundred).await.unwrap();
        assert_eq!(&hundred, b"HTTP/1.1 100 Continue\r\n\r\n");
        assert_eq!(vault.world.calls().len(), 3);
        client.send("abc").await;
        assert_eq!(client.reply().await, done());
    });
}

/// A world whose work waits at a gate.
fn held_back() -> (World, Gate) {
    let gate = Gate::default();
    let here = gate.clone();
    let world = World {
        during: Box::new(move |account| {
            if account == ME {
                here.pass();
            }
        }),
        ..World::default()
    };
    (world, gate)
}

#[test]
fn work_goes_on_without_its_client_and_keeps_its_place_until_it_ends() {
    on_loopback(async {
        let (world, gate) = held_back();
        let vault = Vault::start(world).await;
        let mut open = Vec::new();
        for _ in 0..4 {
            let mut client = vault.connect().await;
            client.send(api().bytes()).await;
            open.push(client);
        }
        // One runs. The other three wait for the account's one answer.
        vault.world.until(1, is_work).await;
        drop(open.remove(0));
        for client in &mut open {
            // Those that have not begun go with their clients.
            client.0.shutdown().await.unwrap();
        }
        drop(open);
        sleep(Duration::from_millis(50)).await;
        let three = without_bodies(&vault, 3).await;
        assert_eq!(vault.ask(&api()).await, too_many());
        gate.open();
        vault.until_served(&api()).await;
        drop(three);
    });
}

#[test]
fn work_that_takes_too_long_loses_its_client_and_not_its_place() {
    on_loopback(async {
        let (world, gate) = held_back();
        let limits = Limits {
            work: SHORT,
            ..Limits::START
        };
        let vault = Vault::with(world, limits).await;
        let start = Instant::now();
        let mut client = vault.connect().await;
        client.send(api().bytes()).await;
        client.expect_end().await;
        assert!(start.elapsed() >= SHORT);
        let three = without_bodies(&vault, 3).await;
        assert_eq!(vault.ask(&api()).await, too_many());
        gate.open();
        vault.until_served(&api()).await;
        drop(three);
    });
}

/// Only `run` can change something, so only behind it is the outcome not known.
#[test]
fn a_panic_in_reading_a_body_is_a_fault_and_the_connection_goes_on() {
    on_loopback(async {
        let world = World {
            reading: Box::new(|body| assert_ne!(body, b"bad", "the reader panics")),
            ..World::default()
        };
        let vault = Vault::start(world).await;
        let mut client = vault.connect().await;
        // More often than there are places.
        for _ in 0..5 {
            client.send(api().body("bad").bytes()).await;
            assert_eq!(client.reply().await, fault());
            assert_eq!(vault.world.calls().len(), 4);
        }
        client.send(api().body("good").bytes()).await;
        assert_eq!(client.reply().await, done());
    });
}

/// The client has left, but a second request stands before the end of its connection, so nobody reads that end.
#[test]
fn a_check_or_an_upload_that_hangs_gives_the_connections_place_back() {
    let limits = Limits {
        connections: 1,
        check: SHORT,
        work: SHORT,
        ..Limits::START
    };
    on_loopback(async {
        for (hangs, has_nonce) in [
            (Hangs::Serving, false),
            (Hangs::Token, false),
            (Hangs::FirstStep, false),
            (Hangs::SecondStep, true),
            (Hangs::Upload, true),
        ] {
            let gate = Gate::default();
            let world = || {
                let here = gate.clone();
                let first = move || {
                    here.pass();
                    Ok(())
                };
                World {
                    hangs: Some(hangs),
                    store: FakeStore {
                        first: Box::new(first),
                        ..FakeStore::default()
                    },
                    ..World::default()
                }
            };
            let request = if hangs == Hangs::Upload {
                // Nobody asks for its body, so it gets no `100`.
                upload().with("Expect", "100-continue").body("abc")
            } else {
                api()
            };
            let vault = Vault::with(world(), limits).await;
            let mut client = vault.connect().await;
            client
                .send([request.bytes(), request.bytes()].concat())
                .await;
            sleep(SHORT / 4).await;
            drop(client);
            // A free place takes a connection and keeps it open.
            loop {
                let mut client = vault.connect().await;
                let mut byte = [0];
                if client.0.write_all(b"G").await.is_ok()
                    && timeout(SHORT / 4, client.0.read(&mut byte)).await.is_err()
                {
                    break;
                }
            }

            let vault = Vault::with(world(), limits).await;
            let mut client = vault.connect().await;
            client.send(request.bytes()).await;
            if hangs == Hangs::Upload {
                client.expect_end().await;
            } else {
                let mut wanted = fault();
                if !has_nonce {
                    wanted.fields.retain(|(name, _)| name != "dpop-nonce");
                }
                assert_eq!(client.reply().await, wanted, "{hangs:?}");
            }
            gate.open();
        }
    });
}

/// Drive the real HTTP body separately from the connection so that the test can observe the read error or abort it.
async fn start_gathering(
    piece: Duration,
    whole: Duration,
) -> (Client, JoinHandle<Result<Gathered, Failure>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap());
    let mut client = Client(peer.await.unwrap());
    let (stream, _) = listener.accept().await.unwrap();
    let (send, mut receive) = mpsc::channel(1);
    let service = service_fn(move |request: hyper::Request<Incoming>| {
        assert!(send.try_send(request.into_body()).is_ok());
        std::future::pending::<Result<hyper::Response<Content>, std::convert::Infallible>>()
    });
    let connection = Builder::new()
        .header_read_timeout(None)
        .serve_connection(Io::new(stream, piece, whole), service);
    drop(tokio::spawn(connection));
    client.send(chunked(api())).await;
    let body = receive.recv().await.unwrap();
    (client, tokio::spawn(gather(body, 4_096, piece, whole)))
}

/// An address to compare on the success path, never dereferenced. Run on the connection's current-thread runtime.
async fn filled(len: usize) -> *const u8 {
    timeout(Duration::from_secs(3), async {
        loop {
            let (address, size) = FILLED.get();
            if size == len {
                return address;
            }
            sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("gather did not read the expected bytes")
}

#[test]
fn gather_wipes_every_piece_before_refusing_one_byte_over_the_limit() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let mut client = vault.connect().await;
        client.send(chunked(password())).await;
        client.send(chunk(2_048)).await;
        filled(2_048).await;
        client.send(chunk(2_048)).await;
        filled(4_096).await;
        client.send("1\r\na\r\n0\r\n\r\n").await;
        assert_eq!(
            client.reply().await,
            not_request().with("connection", "close")
        );
        client.expect_end().await;
        assert_eq!(WIPED.take(), [vec![0; 4_096]]);
    });
}

#[test]
fn gather_wipes_when_either_read_deadline_ends() {
    on_loopback(async {
        let short = Duration::from_secs(2);
        let long = Duration::from_secs(30);
        for (piece, whole) in [(short, long), (long, short)] {
            let (mut client, reading) = start_gathering(piece, whole).await;
            client.send(chunk(5)).await;
            filled(5).await;
            tokio::time::pause();
            tokio::time::advance(short / 2).await;
            assert!(!reading.is_finished());
            let result = timeout(short + Duration::from_secs(1), reading).await;
            tokio::time::resume();
            assert!(matches!(result, Ok(Ok(Err(Failure::Gone)))));
            assert_eq!(WIPED.take(), [vec![0; 5]]);
            FILLED.set((std::ptr::null(), 0));
        }
    });
}

#[test]
fn gather_wipes_when_the_connection_ends_mid_body() {
    on_loopback(async {
        let long = Duration::from_secs(30);
        let (mut client, reading) = start_gathering(long, long).await;
        client.send(chunk(5)).await;
        filled(5).await;
        client.0.shutdown().await.unwrap();
        let result = timeout(Duration::from_secs(3), reading).await;
        assert!(matches!(result, Ok(Ok(Err(Failure::Gone)))));
        assert_eq!(WIPED.take(), [vec![0; 5]]);
    });
}

#[test]
fn gather_wipes_when_its_task_is_cancelled() {
    on_loopback(async {
        let long = Duration::from_secs(30);
        let (mut client, reading) = start_gathering(long, long).await;
        client.send(chunk(5)).await;
        filled(5).await;
        reading.abort();
        assert!(matches!(reading.await, Err(error) if error.is_cancelled()));
        assert_eq!(WIPED.take(), [vec![0; 5]]);
    });
}

#[test]
fn gather_moves_its_complete_body_and_keeps_its_hash() {
    on_loopback(async {
        let long = Duration::from_secs(30);
        let (mut client, reading) = start_gathering(long, long).await;
        client.send("5\r\nhello\r\n6\r\n world\r\n").await;
        let allocation = filled(11).await;
        client.send("0\r\n\r\n").await;
        let result = reading.await.unwrap().ok().unwrap();
        assert_eq!(result.bytes, b"hello world");
        assert_eq!(result.bytes.as_ptr(), allocation);
        assert_eq!(
            hex(result.sha256),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
        assert_eq!(WIPED.take(), [Vec::<u8>::new()]);
    });
}
