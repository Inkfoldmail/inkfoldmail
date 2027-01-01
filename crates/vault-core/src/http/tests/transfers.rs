//! Uploads and downloads (card T20c3; SCR-060, decisions 3 and 8, and its tests 9 to 11), and the places of every
//! route outside the API.

use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{DuplexStream, duplex};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::time::{Instant, sleep};

use super::bodies::{
    Gate, announced, chunk, chunked, done, endings, fault, is_first_step, is_work, of, password,
    problem, too_many, unavailable,
};
use super::fakes::{BLOB, Call, Hangs, NONCE, World};
use super::*;
use crate::fakes::{FakeStore, Got, MINE, NEW_BLOB};
use crate::http::serve::Listener;
use crate::ports::{AccountId, BlobId, Opened, Refusal, Stored};

/// The blob of [`World::default`].
pub const DOWNLOAD: &str = "/jmap/download/a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1/b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1/application%2Foctet-stream/blob";
const OTHER: &str = "b2b2b2b2-b2b2-b2b2-b2b2-b2b2b2b2b2b2";
/// `maxSizeUpload`: 72 MiB.
const MOST: usize = 75_497_472;
const PIECE: usize = 65_536;
/// Short enough to wait for. Nothing is asserted to be faster than the clock, only slower.
const SHORT: Duration = Duration::from_millis(300);

/// The answer to an upload of so many bytes.
pub fn stored(size: usize) -> Reply {
    let body = format!(
        r#"{{"accountId":"a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1","blobId":"c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3","type":"application/octet-stream","size":{size}}}"#
    );
    let fields = [("content-type", "application/json"), ("dpop-nonce", NONCE)];
    Reply::ours("200 OK", &fields, &body)
}

fn a_blob(bytes: &str) -> Reply {
    let fields = [
        ("content-type", "application/octet-stream"),
        ("content-disposition", r#"attachment; filename="blob""#),
        ("dpop-nonce", NONCE),
    ];
    Reply::ours("200 OK", &fields, bytes)
}

/// The answer to [`DOWNLOAD`].
pub fn blob() -> Reply {
    a_blob("blob")
}

fn download() -> Request {
    Request::new("GET", DOWNLOAD)
}

/// The same upload or download of another account.
fn others(request: Request) -> Request {
    let mut request = of(OTHER, request);
    request.target = request.target.replace(ME, OTHER);
    request
}

fn not_found() -> Reply {
    let body = r#"{"type":"urn:ietf:params:jmap:error:notFound","status":404}"#;
    problem("404 Not Found", body)
}

fn too_many_uploads() -> Reply {
    let body =
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":429,"limit":"maxConcurrentUpload"}"#;
    problem("429 Too Many Requests", body)
}

fn too_long() -> Reply {
    let body =
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxSizeUpload"}"#;
    problem("400 Bad Request", body)
}

fn closes(reply: Reply) -> Reply {
    reply.with("connection", "close")
}

fn world(store: FakeStore) -> World {
    World {
        store,
        ..World::default()
    }
}

fn opening(opens: impl Fn() -> Result<Opened, Refusal> + Send + Sync + 'static) -> World {
    world(FakeStore {
        opens: Some(Box::new(opens)),
        ..FakeStore::default()
    })
}

/// A blob that nobody holds in memory.
fn large(bytes: usize) -> World {
    let bytes = u64::try_from(bytes).unwrap();
    opening(move || Ok((bytes, Box::new(io::repeat(b'a').take(bytes)))))
}

fn got(bytes: usize, ended: bool) -> Got {
    let bytes = u64::try_from(bytes).unwrap();
    Got { bytes, ended }
}

/// `100 Continue`, so the store waits for the first byte.
async fn hundred(client: &mut Client) {
    let mut hundred = [0; 25];
    client.0.read_exact(&mut hundred).await.unwrap();
    assert_eq!(&hundred, b"HTTP/1.1 100 Continue\r\n\r\n");
}

impl Vault {
    /// What the store has got of each body, once so many have ended, and since the last look.
    async fn got(&self, count: usize) -> Vec<Got> {
        while self.world.store.got.lock().unwrap().len() < count {
            sleep(Duration::from_millis(2)).await;
        }
        std::mem::take(&mut *self.world.store.got.lock().unwrap())
    }

    /// Uploads that the store reads and whose bodies do not come.
    async fn uploads(&self, request: &Request, count: usize) -> Vec<Client> {
        let mut open = Vec::new();
        for _ in 0..count {
            let mut client = self.connect().await;
            let waits = request.clone().with("Expect", "100-continue");
            client.send(announced(waits, 3)).await;
            hundred(&mut client).await;
            open.push(client);
        }
        open
    }

    /// Asks until the answer is no longer `refused`.
    async fn until_not(&self, refused: &Reply, request: &Request) -> Reply {
        loop {
            let reply = self.ask(request).await;
            if reply != *refused {
                return reply;
            }
            sleep(Duration::from_millis(5)).await;
        }
    }
}

#[test]
fn every_refusal_of_the_store_has_its_answer_and_no_byte_is_asked_for() {
    let overs = r#"{"type":"urn:ietf:params:jmap:error:overQuota","status":403}"#;
    let forbidden = r#"{"type":"urn:ietf:params:jmap:error:forbidden","status":403}"#;
    let invalid = Reply::ours(
        "401 Unauthorized",
        &[
            (
                "www-authenticate",
                r#"DPoP error="invalid_dpop_proof", algs="EdDSA""#,
            ),
            ("dpop-nonce", NONCE),
        ],
        "",
    );
    on_loopback(async {
        for (refusal, answer) in [
            (Refusal::NoDevice, invalid),
            (Refusal::NotYourAccount, problem("403 Forbidden", forbidden)),
            (Refusal::TooLarge, too_long()),
            (Refusal::TooManyUploads, too_many_uploads()),
            (Refusal::OverQuota, problem("403 Forbidden", overs)),
            (Refusal::NoSpace, unavailable()),
            (Refusal::NoSuchBlob, not_found()),
            (Refusal::BodyFailed, fault()),
            (Refusal::StoreFailed, fault()),
        ] {
            let vault = Vault::start(world(FakeStore {
                first: Box::new(move || Err(refusal)),
                opens: Some(Box::new(move || Err(refusal))),
                ..FakeStore::default()
            }))
            .await;
            assert_eq!(vault.ask(&download()).await, answer, "{refusal}");
            vault.world.calls();
            // A `100` would be the answer here.
            let waits = upload().with("Expect", "100-continue");
            let reply = vault.ask_bytes(&announced(waits, 3)).await;
            assert_eq!(reply, closes(answer.clone()), "{refusal}");
            // Nor is a second step made for it.
            assert_eq!(vault.world.calls().len(), 4, "{refusal}");
            // More often than there are places.
            for _ in 0..5 {
                assert_eq!(vault.ask(&download()).await, answer);
                assert_eq!(vault.ask(&upload().body("")).await, answer);
            }
        }
    });
}

#[test]
fn a_chunked_upload_is_counted_while_it_is_read() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let piece = chunk(PIECE);
        for over in [false, true] {
            let mut client = vault.connect().await;
            client.send(chunked(upload())).await;
            for _ in 0..MOST / PIECE {
                client.send(&piece).await;
            }
            // The refusal does not wait for the end of the body.
            client
                .send(if over { "1\r\na\r\n" } else { "0\r\n\r\n" })
                .await;
            let answer = if over {
                closes(too_long())
            } else {
                stored(MOST)
            };
            assert_eq!(client.reply().await, answer);
            assert_eq!(vault.got(1).await, [got(MOST, !over)]);
            let second = |call: &Call| matches!(call, Call::SecondStep(..));
            let asked = vault
                .world
                .calls()
                .iter()
                .filter(|call| second(call))
                .count();
            assert_eq!(asked, usize::from(!over));
        }
    });
}

/// Row 14: a token that is revoked while the body arrives, a changed byte (`NotValid`) and the others.
#[test]
fn an_upload_whose_right_ends_while_it_arrives_keeps_nothing() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for (ended, refusal) in endings() {
            let mut client = vault.connect().await;
            client.send(announced(upload(), 10)).await;
            client.send("01234").await;
            vault.world.until(1, |call| *call == Call::Put(MINE)).await;
            *vault.world.ended.lock().unwrap() = Some(ended);
            client.send("56789").await;
            assert_eq!(client.reply().await, refusal, "{ended:?}");
            // All bytes, and no end: so no commit and no id.
            assert_eq!(vault.got(1).await, [got(10, false)], "{ended:?}");
            assert_eq!(vault.world.calls().len(), 5);
            // The body is read, so the connection goes on.
            *vault.world.ended.lock().unwrap() = None;
            client.send(upload().body("abc").bytes()).await;
            assert_eq!(client.reply().await, stored(3));
            assert_eq!(vault.got(1).await, [got(3, true)]);
            vault.world.calls();
        }
    });
}

#[test]
fn the_store_sees_no_end_before_the_second_step_has_passed() {
    on_loopback(async {
        let vault = Vault::start(World {
            hangs: Some(Hangs::SecondStep),
            ..World::default()
        })
        .await;
        let mut client = vault.connect().await;
        client.send(upload().body("abc").bytes()).await;
        let second = |call: &Call| matches!(call, Call::SecondStep(..));
        vault.world.until(1, second).await;
        sleep(SHORT).await;
        assert_eq!(*vault.world.store.got.lock().unwrap(), []);
        // The client breaks off behind its last byte.
        drop(client);
        assert_eq!(vault.got(1).await, [got(3, false)]);
    });
}

#[test]
fn an_upload_that_breaks_keeps_nothing_and_gives_its_place_back() {
    on_loopback(async {
        let limits = Limits {
            uploads: 1,
            ..Limits::START
        };
        let vault = Vault::with(World::default(), limits).await;
        for sent in [0, 1, 5, 9] {
            for leaves in [true, false] {
                let mut client = vault.connect().await;
                client.send(announced(upload(), 10)).await;
                client.send(&b"0123456789"[..sent]).await;
                vault.world.until(1, |call| *call == Call::Put(MINE)).await;
                if leaves {
                    drop(client);
                } else {
                    // Shorter than declared, and a clean end.
                    client.0.shutdown().await.unwrap();
                    client.expect_end().await;
                }
                let [got] = vault.got(1).await[..] else {
                    panic!("one body");
                };
                assert!(!got.ended, "{sent} {leaves}");
                assert_eq!(vault.world.calls().len(), 4);
                let (full, whole) = (closes(unavailable()), upload().body("abc"));
                assert_eq!(vault.until_not(&full, &whole).await, stored(3));
                vault.got(1).await;
                vault.world.calls();
            }
        }
    });
}

#[test]
fn what_follows_the_declared_length_is_the_next_request() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let mut client = vault.connect().await;
        let next = api().bytes();
        client
            .send([upload().body("abc").bytes(), next].concat())
            .await;
        assert_eq!(client.reply().await, stored(3));
        assert_eq!(client.reply().await, done());
        assert_eq!(vault.got(1).await, [got(3, true)]);
    });
}

#[test]
fn an_upload_ends_when_the_client_is_silent_and_when_the_token_has_expired() {
    on_loopback(async {
        let limits = Limits {
            piece: SHORT,
            ..Limits::START
        };
        let vault = Vault::with(World::default(), limits).await;
        let start = Instant::now();
        let mut client = vault.connect().await;
        client.send(announced(upload(), 10)).await;
        client.expect_end().await;
        assert!(start.elapsed() >= SHORT);
        assert_eq!(vault.got(1).await, [got(0, false)]);

        let world = World {
            lives: 2 * SHORT,
            ..World::default()
        };
        let vault = Vault::with(world, limits).await;
        let start = Instant::now();
        let mut client = vault.connect().await;
        client.send(announced(upload(), MOST)).await;
        while client.0.write_all(b"a").await.is_ok() {
            sleep(Duration::from_millis(10)).await;
        }
        assert!(start.elapsed() >= 2 * SHORT);
        assert!(!vault.got(1).await[0].ended);
        assert_eq!(vault.world.calls().len(), 4);
    });
}

#[test]
fn a_store_that_refuses_in_the_middle_does_not_wait_for_the_next_byte() {
    on_loopback(async {
        let vault = Vault::start(world(FakeStore {
            each: Box::new(|| Err(Refusal::NoSpace)),
            ..FakeStore::default()
        }))
        .await;
        let start = Instant::now();
        let mut client = vault.connect().await;
        client.send(announced(upload(), 10)).await;
        client.send("a").await;
        assert_eq!(client.reply().await, closes(unavailable()));
        // That is the wait for the next piece.
        assert!(start.elapsed() < Limits::START.piece);
    });
}

/// Whether anything is stored is not known then.
#[test]
fn a_store_that_panics_or_takes_too_long_over_the_commit_gives_no_answer() {
    on_loopback(async {
        let limits = Limits {
            work: SHORT,
            uploads: 1,
            ..Limits::START
        };
        let gate = Gate::default();
        let here = gate.clone();
        let slow = move || {
            here.pass();
            Ok(())
        };
        let vault = Vault::with(
            world(FakeStore {
                then: Box::new(slow),
                ..FakeStore::default()
            }),
            limits,
        )
        .await;
        let mut client = vault.connect().await;
        client.send(upload().body("abc").bytes()).await;
        client.expect_end().await;
        // It goes on and keeps its place.
        let full = closes(unavailable());
        assert_eq!(vault.ask(&upload().body("abc")).await, full);
        gate.open();
        let reply = vault.until_not(&full, &upload().body("abc")).await;
        assert_eq!(reply, stored(3));

        let panics = FakeStore {
            then: Box::new(|| panic!("the store panics")),
            ..FakeStore::default()
        };
        let vault = Vault::with(world(panics), limits).await;
        for _ in 0..5 {
            let mut client = vault.connect().await;
            client.send(upload().body("abc").bytes()).await;
            client.expect_end().await;
        }
    });
}

/// Breaks the contract of [`Store::put`]: it does not wait for the end.
struct Hasty;

impl Store for Hasty {
    fn put(&self, _: AccountId, body: &mut dyn Read, _: u64) -> Result<Stored, Refusal> {
        assert_eq!(body.read(&mut [0; 3]).unwrap(), 3);
        let blob = NEW_BLOB;
        Ok(Stored { blob, size: 3 })
    }

    fn open(&self, _: AccountId, _: BlobId) -> Result<Opened, Refusal> {
        Err(Refusal::NoSuchBlob)
    }
}

#[test]
fn a_store_that_does_not_wait_for_the_end_is_a_fault_and_its_id_is_not_told() {
    on_loopback(async {
        let world = World {
            hangs: Some(Hangs::SecondStep),
            ..World::default()
        };
        let vault = Vault::on(Arc::new(world), Hasty, Limits::START).await;
        assert_eq!(vault.ask(&upload().body("abc")).await, fault());
    });
}

#[test]
fn four_uploads_of_one_account_and_the_installs_number_at_once() {
    on_loopback(async {
        for (uploads, answer) in [(5, too_many_uploads()), (4, unavailable())] {
            let limits = Limits {
                uploads,
                ..Limits::START
            };
            let vault = Vault::with(World::default(), limits).await;
            let mut open = vault.uploads(&upload(), 4).await;
            let waits = upload().with("Expect", "100-continue");
            let reply = vault.ask_bytes(&announced(waits, 3)).await;
            assert_eq!(reply, closes(answer.clone()));
            // A place is the account's, as long as the install has one.
            let other = vault.ask(&others(upload()).body("")).await;
            assert_eq!(other.status.contains(" 200 "), uploads == 5, "{other:?}");
            // The places of the uploads are nobody else's.
            assert_eq!(vault.ask(&api()).await, done());
            assert_eq!(vault.ask(&download()).await, blob());
            // Who has the answer finds the place free.
            for client in &mut open {
                client.send("abc").await;
                assert_eq!(client.reply().await, stored(3));
                assert_eq!(vault.ask(&upload().body("")).await, stored(0));
            }
        }
    });
}

/// A malformed id, an unknown one, another account's, and the caller's own upload.
#[test]
fn a_blob_that_the_caller_cannot_have_is_not_found_whatever_the_reason() {
    on_loopback(async {
        let vault = Vault::start(world(FakeStore {
            blobs: vec![
                (MINE, BLOB, b"blob"),
                (AccountId([0xb2; 16]), BlobId([2; 16]), b"no"),
            ],
            ..FakeStore::default()
        }))
        .await;
        assert_eq!(vault.ask(&upload().body("abc")).await, stored(3));
        assert_eq!(vault.ask(&download()).await, blob());
        vault.world.calls();
        let known = "b1".repeat(16);
        for (id, reaches_the_store) in [
            (NEW_BLOB.to_text(), true),
            ("02".repeat(16), true),
            ("03".repeat(16), true),
            (known.to_uppercase(), false),
            (known[1..].into(), false),
            (format!("{known}1"), false),
            (format!("%62{}", &known[1..]), false),
            ("%".into(), false),
        ] {
            let mut request = download();
            request.target = request.target.replace(&known, &id);
            assert_eq!(vault.ask(&request).await, not_found(), "{id}");
            let calls = vault.world.calls();
            // The second step stands in front of both.
            assert!(matches!(calls[3], Call::SecondStep(..)), "{calls:?}");
            assert_eq!(calls.len(), 4 + usize::from(reaches_the_store), "{id}");
        }
    });
}

#[test]
fn a_download_is_whole_at_each_side_of_a_piece_and_ignores_range() {
    on_loopback(async {
        for bytes in [0, 1, PIECE - 1, PIECE, PIECE + 1, 5 * PIECE] {
            let vault = Vault::start(large(bytes)).await;
            let mut client = vault.connect().await;
            // The connection goes on.
            for _ in 0..2 {
                let request = download().with("Range", "bytes=0-0");
                client.send(request.bytes()).await;
                assert_eq!(client.reply().await, a_blob(&"a".repeat(bytes)));
            }
        }
    });
}

/// A blob whose file takes long to close.
struct Closing(io::Take<io::Repeat>, Gate);

impl Read for Closing {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.0.read(to)
    }
}

impl Drop for Closing {
    fn drop(&mut self) {
        self.1.pass();
    }
}

#[test]
fn who_has_the_last_byte_of_a_download_finds_its_place_free() {
    on_loopback(async {
        for bytes in [0, 1, 3 * PIECE] {
            let gate = Gate::default();
            let here = gate.clone();
            let length = u64::try_from(bytes).unwrap();
            let opens = move || {
                let bytes = io::repeat(b'a').take(length);
                Ok((length, Box::new(Closing(bytes, here.clone())) as _))
            };
            let limits = Limits {
                downloads: 1,
                ..Limits::START
            };
            let vault = Vault::with(opening(opens), limits).await;
            for _ in 0..5 {
                assert_eq!(vault.ask(&download()).await, a_blob(&"a".repeat(bytes)));
            }
            gate.open();
        }
    });
}

/// Gives so many bytes and then fails, panics, or ends.
struct Breaking(usize, &'static str);

impl Read for Breaking {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        let read = self.0.min(to.len());
        if read == 0 {
            assert_ne!(self.1, "panics");
            if self.1 == "fails" {
                return Err(io::Error::other("the disk"));
            }
        }
        to[..read].fill(b'a');
        self.0 -= read;
        Ok(read)
    }
}

#[test]
fn a_store_that_fails_in_the_middle_breaks_the_connection_before_the_length() {
    on_loopback(async {
        let whole = 3 * PIECE;
        for how in ["fails", "panics", "ends"] {
            for good in [0, 1, PIECE - 1, PIECE, PIECE + 1, whole - 1] {
                let length = u64::try_from(whole).unwrap();
                let opens = move || Ok((length, Box::new(Breaking(good, how)) as _));
                let vault = Vault::start(opening(opens)).await;
                // More often than there are places.
                for _ in 0..5 {
                    let mut client = vault.connect().await;
                    client.send(download().bytes()).await;
                    let mut all = Vec::new();
                    // It ends or is reset. Either is before the length.
                    client.0.read_to_end(&mut all).await.ok();
                    let text = String::from_utf8(all).unwrap();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        assert!(head.contains("content-length: 196608"), "{head}");
                        assert!(body.len() <= good, "{how} {good}");
                    }
                }
            }
        }
    });
}

#[test]
fn a_store_that_panics_or_hangs_over_opening_gives_no_answer() {
    on_loopback(async {
        let gate = Gate::default();
        let here = gate.clone();
        let limits = Limits {
            work: SHORT,
            ..Limits::START
        };
        let hangs = opening(move || {
            here.pass();
            Err(Refusal::NoSuchBlob)
        });
        for world in [opening(|| panic!("the store panics")), hangs] {
            let vault = Vault::with(world, limits).await;
            let mut client = vault.connect().await;
            client.send(download().bytes()).await;
            client.expect_end().await;
        }
        gate.open();
    });
}

/// Reads a download of so many bytes and holds none.
async fn count(client: &mut Client, pause: Duration) -> usize {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.0.read_u8().await.unwrap());
    }
    let mut bytes = 0;
    let mut piece = vec![0; 1 << 20];
    while let Ok(read @ 1..) = client.0.read(&mut piece).await {
        bytes += read;
        sleep(pause).await;
    }
    bytes
}

/// Says when the vault has closed it.
struct Told(Breaking, Arc<AtomicBool>);

impl Read for Told {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.0.read(to)
    }
}

impl Drop for Told {
    fn drop(&mut self) {
        self.1.store(true, Ordering::SeqCst);
    }
}

/// Connections in memory, whose clients take no more than a kibibyte at once. A real socket takes what it likes.
struct Pipes(UnboundedReceiver<DuplexStream>);

impl Listener for Pipes {
    type Stream = DuplexStream;

    async fn accept(&mut self) -> io::Result<(DuplexStream, SocketAddr)> {
        match self.0.recv().await {
            // Nobody here is counted by an address.
            Some(stream) => Ok((stream, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))),
            None => std::future::pending().await,
        }
    }
}

/// Otherwise the bytes that wait in memory are bounded by the connections, and not by the places.
#[test]
fn a_download_keeps_its_place_until_its_last_byte_has_left() {
    on_loopback(async {
        // As many pieces as the vault takes in before the client reads. Whole, and from a store that fails behind them.
        for (pieces, good) in [(1, 1), (3, 3), (3, 2)] {
            let length = u64::try_from(pieces * PIECE).unwrap();
            let closed = Arc::new(AtomicBool::new(false));
            let here = Arc::clone(&closed);
            let opens = move || {
                let bytes = Told(Breaking(good * PIECE, "fails"), Arc::clone(&here));
                Ok((length, Box::new(bytes) as _))
            };
            let world = Arc::new(opening(opens));
            let limits = Limits {
                downloads: 1,
                ..Limits::START
            };
            let (pipes, accepts) = unbounded_channel();
            tokio::spawn(listen(
                Pipes(accepts),
                Settings::new(base(), limits).unwrap(),
                Arc::clone(&world),
                Arc::clone(&world),
                world,
            ));
            let ask = async |request: Request| {
                let (mut client, server) = duplex(1_024);
                pipes.send(server).unwrap();
                let request = request.with("Connection", "close").bytes();
                client.write_all(&request).await.unwrap();
                let mut line = [0; 12];
                client.read_exact(&mut line).await.unwrap();
                (client, String::from_utf8(line.into()).unwrap())
            };
            let (mut first, line) = ask(download()).await;
            assert_eq!(line, "HTTP/1.1 200");
            // The store has read everything, and its thread is done.
            while !closed.load(Ordering::SeqCst) {
                sleep(Duration::from_millis(2)).await;
            }
            for _ in 0..5 {
                let (_, line) = ask(others(download())).await;
                assert_eq!(line, "HTTP/1.1 503", "{pieces} {good}");
            }
            let mut rest = Vec::new();
            first.read_to_end(&mut rest).await.unwrap();
            assert!(rest.len() > PIECE);
            let (_, line) = ask(others(download())).await;
            assert_eq!(line, "HTTP/1.1 200", "{pieces} {good}");
        }
    });
}

/// The deadline of an answer in memory does not hold for a blob, which has a longer one of its own.
#[test]
fn a_download_may_take_longer_than_an_answer_and_not_longer_than_its_own_deadline() {
    on_loopback(async {
        for (download_ends, whole) in [(Duration::from_mins(1), true), (2 * SHORT, false)] {
            let limits = Limits {
                answer: SHORT,
                download: download_ends,
                downloads: 1,
                ..Limits::START
            };
            let vault = Vault::with(large(MOST), limits).await;
            let request = download().with("Connection", "close");
            let mut client = vault.connect().await;
            client.send(request.bytes()).await;
            let start = Instant::now();
            // At most a mebibyte each time, so 72 pauses at least.
            let bytes = count(&mut client, 2 * SHORT / 50).await;
            assert!(start.elapsed() >= 2 * SHORT);
            assert_eq!(bytes == MOST, whole, "{bytes}");
            // The place is free again. Only the status is read: the next blob is as large, and its deadline as short.
            loop {
                let mut next = vault.connect().await;
                next.send(others(download()).bytes()).await;
                let line = count_status(&mut next).await;
                if line == "HTTP/1.1 200 OK" {
                    break;
                }
                assert_eq!(line, "HTTP/1.1 503 Se");
                sleep(Duration::from_millis(5)).await;
            }
        }
    });
}

#[test]
fn a_download_that_nobody_reads_or_wants_any_more_gives_its_thread_back() {
    on_loopback(async {
        for leaves in [true, false] {
            let limits = Limits {
                write: if leaves { Limits::START.write } else { SHORT },
                downloads: 1,
                ..Limits::START
            };
            let vault = Vault::with(large(MOST), limits).await;
            let mut client = vault.connect().await;
            client.send(download().bytes()).await;
            assert_eq!(client.0.read_u8().await.unwrap(), b'H');
            assert_eq!(vault.ask(&others(download())).await, unavailable());
            if leaves {
                drop(client);
                sleep(Duration::from_millis(1)).await;
            }
            // Only one line is read of the next.
            loop {
                let mut next = vault.connect().await;
                next.send(download().bytes()).await;
                let mut line = [0; 15];
                next.0.read_exact(&mut line).await.unwrap();
                if &line == b"HTTP/1.1 200 OK" {
                    break;
                }
                sleep(Duration::from_millis(5)).await;
            }
        }
    });
}

#[test]
fn four_downloads_of_one_account_at_once_and_its_logout_still_works() {
    on_loopback(async {
        let vault = Vault::start(large(MOST)).await;
        let mut open = Vec::new();
        for _ in 0..4 {
            let mut client = vault.connect().await;
            client.send(download().bytes()).await;
            assert_eq!(client.0.read_u8().await.unwrap(), b'H');
            open.push(client);
        }
        assert_eq!(vault.ask(&download()).await, too_many());
        let logout = Request::new("POST", "/auth/logout");
        assert_eq!(vault.ask(&logout).await, done());
        assert_eq!(vault.ask(&api()).await, done());
        assert_eq!(vault.ask(&upload().body("")).await, stored(0));
        let mut other = vault.connect().await;
        other.send(others(download()).bytes()).await;
        assert_eq!(count_status(&mut other).await, "HTTP/1.1 200 OK");
    });
}

async fn count_status(client: &mut Client) -> String {
    let mut line = [0; 15];
    client.0.read_exact(&mut line).await.unwrap();
    String::from_utf8(line.into()).unwrap()
}

/// On so many threads for everything that blocks.
fn on_threads(threads: usize, work: impl Future<Output = ()>) {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let builder = builder.enable_all().max_blocking_threads(threads);
    let runtime = builder.build().unwrap();
    runtime.block_on(async { timeout(Duration::from_mins(1), work).await.unwrap() });
}

/// Measured before there were places: 16 requests for the Session filled all 16 threads, and another account's was
/// closed at its deadline.
#[test]
fn an_account_that_leaves_sixteen_requests_behind_does_not_hold_every_thread() {
    for request in [
        Request::new("GET", "/.well-known/jmap"),
        Request::new("POST", "/auth/logout"),
        password(),
        password_finish(),
    ] {
        on_threads(16, async {
            let gate = Gate::default();
            let here = gate.clone();
            let vault = Vault::start(World {
                during: Box::new(move |account| {
                    if account == ME {
                        here.pass();
                    }
                }),
                ..World::default()
            })
            .await;
            let mut left = Vec::new();
            for _ in 0..16 {
                let mut client = vault.connect().await;
                client.send(request.bytes()).await;
                left.push(client);
            }
            vault.world.until(16, is_first_step).await;
            vault.world.until(4, is_work).await;
            drop(left);
            sleep(Duration::from_millis(50)).await;
            // The four hold their places without their clients.
            assert_eq!(vault.ask(&request).await, too_many());
            assert_eq!(vault.ask(&of(OTHER, request.clone())).await, done());
            // Those of the API are others.
            assert_eq!(
                vault
                    .world
                    .calls()
                    .iter()
                    .filter(|call| is_work(call))
                    .count(),
                5
            );
            gate.open();
            assert_eq!(vault.until_not(&too_many(), &request).await, done());
        });
    }
}

fn password_finish() -> Request {
    Request::new("POST", "/auth/password/finish").with("Content-Type", "application/json")
}

/// SCR-060 has no CORS: a page of another origin gets nothing that a browser would hand to it.
#[test]
fn an_origin_changes_nothing_and_no_answer_allows_one() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let mut requests = vec![
            Request::new("GET", "/.well-known/jmap"),
            api(),
            api().body("abc"),
            upload().body("abc"),
            download(),
            password(),
            Request::new("POST", "/auth/logout"),
            // Refusals of ours, and one of the library.
            Request::new("GET", "/x"),
            Request::new("GET", "/jmap"),
            api().with("Content-Encoding", "gzip"),
            api().without("DPoP"),
            others(upload()).without("Authorization"),
            api().with("Content-Length", "+3"),
        ];
        // What a browser asks first.
        for path in [
            "/.well-known/jmap",
            "/jmap",
            &upload().target,
            DOWNLOAD,
            "/x",
        ] {
            requests.push(
                Request::new("OPTIONS", path)
                    .without("Authorization")
                    .without("DPoP"),
            );
        }
        for request in requests {
            let plain = vault.ask(&request).await;
            let calls = vault.world.calls();
            for origin in ["https://example.org", "https://vault.example.org", "null"] {
                let asked = request
                    .clone()
                    .with("Origin", origin)
                    .with("Access-Control-Request-Method", "POST")
                    .with("Access-Control-Request-Headers", "authorization, dpop");
                let reply = vault.ask(&asked).await;
                assert_eq!(reply, plain, "{origin}");
                assert_eq!(vault.world.calls(), calls);
                let mut names = reply.fields.iter().map(|(name, _)| name);
                assert!(!names.any(|name| name.starts_with("access-control-")));
            }
        }
    });
}

/// The bytes in the list of answers are those that the shared types write and read.
#[test]
fn the_new_refusals_are_problems_of_the_wire() {
    let mut budget = inkfold_wire::Budget {
        bytes: 1_000,
        items: 100,
        depth: 1,
    };
    let overs = r#"{"type":"urn:ietf:params:jmap:error:overQuota","status":403}"#;
    for body in [too_many_uploads().body, not_found().body, overs.into()] {
        let read: inkfold_wire::Problem = inkfold_wire::read(body.as_bytes(), &mut budget).unwrap();
        assert_eq!(inkfold_wire::write(&read).unwrap(), body.as_bytes());
    }
}
