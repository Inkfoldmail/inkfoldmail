//! Card T12c4e, tests 1 to 3 and 5 to 7, and test 2 at the seam of the hand-over. The stand-in for `edge-spool` takes
//! both kinds of connection on one real Unix socket, as the spool does; the one for `edge-keyd` signs. The keys are the
//! public test keys of the pinned documents: RFC 9980, A.1, and X-Wing, appendix C.
//!
//! The clock runs: a key is read and a message is checked on threads of their own. A test of a long time stops the clock
//! where no thread is at work, moves it, and starts it again.

#![expect(clippy::unused_async_trait_impl, reason = "the fakes answer at once")]

use std::fs;
use std::marker::PhantomData;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, UNIX_EPOCH};

use inkfold_authcheck::{
    Answer, Arc as ArcResult, Checker, Clock, Dmarc, DmarcResult, Name, Question, Resolver,
    Results, Spf, SpfResult, Used,
};
use inkfold_config::Pin as AikPin;
use inkfold_evp::{
    Budget as Frames, EdgeSig, KeydToSession, Record, SealSignature, SessionToKeyd, SessionToSpool,
    SignSeal, SpoolRefusal, SpoolToSession, SpoolToStaging, Staged as Back, StagingRefusal,
    StagingToSpool, Uuid,
};
use inkfold_obs::Registry;
use inkfold_signed::ed25519::SigningKey;
use inkfold_signed::labels::KEYBUNDLE;
use inkfold_signed::seal::{SealKeys, sign as sign_seal};
use inkfold_signed::{ed25519, fields::Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, Repeat, Take, repeat};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{advance, pause, resume, sleep, timeout};

use super::*;
use crate::authentication::{Authenticating, LIMITS};
use crate::envelope::MESSAGE_BYTES;
use crate::handover::{Part, Sealed, hand_over};
use crate::ports::{Account, Message, Messages};
use crate::routes::Folder;
use crate::session::serve;
use crate::session::tests::fakes::{
    FakeMessages, FakeRecipients, Flight, NoTls, PEER, Script, World, body, flight, lines, paused,
    settings,
};
use crate::session::tests::log;
use crate::staging::tests::Place;

const ALICE: [u8; 16] = [0xa1; 16];
/// Pinned, and with no key bundle.
const CAROL: [u8; 16] = [0xc3; 16];
const INSTALL: [u8; 16] = [0x07; 16];
const NOW: u64 = 1_798_502_400;
const EPOCH: u32 = 3;
const CHUNK: usize = 65_536;
// These two deadline tests read the same process log when libtest runs them together.
static DEADLINE_LOG: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// The session: what it answers to each outcome, and what it counts as dropped.

/// A store that ends the message at the piece number `at`, from 1, and answers `outcome` at the end.
struct Fails {
    inner: FakeMessages,
    at: usize,
    outcome: Outcome,
}

struct FailingMessage<M> {
    inner: M,
    left: usize,
    outcome: Outcome,
}

impl Messages for Fails {
    type Message = FailingMessage<<FakeMessages as Messages>::Message>;

    async fn mail(&mut self, peer: IpAddr, hello: &[u8], sender: &[u8]) {
        self.inner.mail(peer, hello, sender).await;
    }

    async fn begin(&mut self, envelope: Envelope) -> Self::Message {
        FailingMessage {
            inner: self.inner.begin(envelope).await,
            left: self.at,
            outcome: self.outcome,
        }
    }
}

impl<M: Message> Message for FailingMessage<M> {
    async fn piece(&mut self, bytes: &[u8]) -> Option<Outcome> {
        self.inner.piece(bytes).await;
        self.left = self.left.wrapping_sub(1);
        (self.left == 0).then_some(self.outcome)
    }

    async fn end(self) -> Outcome {
        let _stored = self.inner.end().await;
        self.outcome
    }
}

const OPEN: [&str; 3] = ["EHLO a", "MAIL FROM:<>", "RCPT TO:<b@example.com>"];

fn session(at: usize, outcome: Outcome, flights: Vec<Flight>) -> World {
    let world = World::default();
    paused(async {
        let inner = FakeMessages {
            world: world.clone(),
            outcome: Outcome::Stored,
            delay: Duration::ZERO,
        };
        let mut messages = Fails { inner, at, outcome };
        let mut recipients = FakeRecipients(world.clone());
        let mut no_tls = NoTls(PhantomData);
        let script = Script::new(&world, flights);
        serve(
            &settings(),
            PEER,
            script,
            &mut recipients,
            &mut messages,
            &mut no_tls,
        )
        .await;
    });
    world
}

const REPLIES: [(Outcome, &str); 6] = [
    (Outcome::NoKey, "451 4.7.0"),
    (Outcome::NoRoom, "452 4.3.1"),
    (Outcome::Refused, "554 5.6.0"),
    (Outcome::Policy, "550 5.7.1"),
    (Outcome::Failed, "451 4.3.0"),
    // Never a `250` from a piece.
    (Outcome::Stored, "451 4.3.0"),
];

fn chunk(size: usize, last: &str) -> Flight {
    let mut bytes = format!("BDAT {size}{last}\r\n").into_bytes();
    bytes.resize(bytes.len() + size, b'a');
    flight(1, bytes)
}

/// Test 1: each outcome at the end has its reply, by `DATA` and by a last chunk, and one for all recipients.
#[test]
fn each_outcome_has_its_reply() {
    for (outcome, reply) in REPLIES {
        if outcome == Outcome::Stored {
            continue;
        }
        let mut flights = lines(&OPEN);
        flights.extend(lines(&["RCPT TO:<c@example.com>", "DATA"]));
        flights.push(body("Hi\r\n.\r\n"));
        let world = session(usize::MAX, outcome, flights);
        assert_eq!(world.replies()[6..], [reply], "{outcome:?}");
        let mut flights = lines(&OPEN);
        flights.push(chunk(3, " LAST"));
        let world = session(usize::MAX, outcome, flights);
        assert_eq!(world.replies()[4..], [reply], "{outcome:?}");
    }
}

/// R4: the chunk in which staging ended gets the reply in place of `250`, every later one `503`, and the state ends at
/// `RSET`.
#[test]
fn inv_5_staging_that_ends_in_a_chunk_answers_there() {
    for (outcome, reply) in REPLIES {
        let mut flights = lines(&OPEN);
        flights.extend([chunk(3, ""), chunk(3, ""), chunk(3, "")]);
        flights.extend(lines(&["MAIL FROM:<>", "RSET", "MAIL FROM:<>"]));
        let world = session(2, outcome, flights);
        assert_eq!(
            world.replies()[4..],
            [
                "250 2.0.0",
                reply,
                "503 5.5.1",
                "503 5.5.1",
                "250 2.0.0",
                "250 2.1.0"
            ],
            "{outcome:?}"
        );
    }
}

#[test]
fn a_data_whose_staging_ended_is_answered_at_its_end() {
    for (outcome, reply) in REPLIES {
        let mut flights = lines(&OPEN);
        flights.push(flight(1, "DATA\r\n"));
        flights.push(body(format!("{}\r\n.\r\n", "a".repeat(9_000))));
        flights.push(flight(1, "NOOP\r\n"));
        let world = session(1, outcome, flights);
        assert_eq!(world.replies()[5..], [reply, "250 2.0.0"], "{outcome:?}");
    }
}

/// R8: a message above the size bound is `552`, also when its staging ended first.
#[test]
fn too_large_wins_over_a_failed_staging() {
    let mut flights = lines(&OPEN);
    flights.push(flight(1, "DATA\r\n"));
    let text = "a".repeat(998) + "\r\n";
    let text = text.repeat(MESSAGE_BYTES / 1_000 + 2);
    flights.push(body(format!("{text}.\r\n")));
    flights.push(flight(1, "NOOP\r\n"));
    let world = session(1, Outcome::Failed, flights);
    assert_eq!(world.replies()[5..], ["552 5.3.4", "250 2.0.0"]);
}

/// R9: a message of no byte has its line, by `DATA` and by an empty last chunk.
#[test]
fn an_empty_message_has_its_line() {
    log::install();
    for (command, data) in [("DATA", Some(".\r\n")), ("BDAT 0 LAST", None)] {
        let before = log::output().len();
        let mut flights = lines(&OPEN);
        flights.push(flight(1, format!("{command}\r\n")));
        flights.extend(data.map(body));
        session(usize::MAX, Outcome::Stored, flights);
        let written = log::output().split_off(before);
        assert!(
            written.lines().any(|line| {
                line.contains("message not stored")
                    && line.contains("empty")
                    && line.contains(" ms=")
            }),
            "{command}: {written}"
        );
    }
}

/// R8: of chunks, the one in which staging ended and those after it count, and not the ones before. The first message of
/// each case is refused at its end and takes all of the bound but 200 bytes.
#[test]
fn inv_5_the_dropped_count_of_chunks() {
    let first = |size: usize| {
        let mut flights = lines(&OPEN);
        flights.push(chunk(size, " LAST"));
        flights.extend(lines(&OPEN[1..]));
        flights
    };
    for (second, third, expected) in [
        // Exactly the bound.
        (100, 100, &["451 4.3.0", "503 5.5.1"][..]),
        // One more, found in the third chunk.
        (100, 101, &["451 4.3.0", "421 4.3.0 edge.example"]),
        // One more, found in the second, where the `421` is in place of the reply.
        (201, 1, &["421 4.3.0 edge.example"]),
    ] {
        let mut flights = first(MESSAGE_BYTES - 200);
        flights.extend([chunk(100, ""), chunk(second, ""), chunk(third, "")]);
        // The first message is refused by its one piece and more, so the store fails at the end of the first one and
        // at the second piece of the next.
        let world = World::default();
        let pieces = world_of(&world, flights);
        let replies = pieces.replies();
        assert_eq!(replies[7], "250 2.0.0", "{second} {third}");
        assert_eq!(replies[8..], *expected, "{second} {third}");
    }
}

/// A store that refuses the first message at its end, and ends the second one at its second chunk.
struct Twice {
    inner: FakeMessages,
    begun: usize,
}

struct TwiceMessage<M> {
    inner: M,
    second: bool,
    chunks: usize,
}

impl Messages for Twice {
    type Message = TwiceMessage<<FakeMessages as Messages>::Message>;

    async fn mail(&mut self, peer: IpAddr, hello: &[u8], sender: &[u8]) {
        self.inner.mail(peer, hello, sender).await;
    }

    async fn begin(&mut self, envelope: Envelope) -> Self::Message {
        self.begun += 1;
        TwiceMessage {
            inner: self.inner.begin(envelope).await,
            second: self.begun == 2,
            chunks: 0,
        }
    }
}

impl<M: Message> Message for TwiceMessage<M> {
    async fn piece(&mut self, bytes: &[u8]) -> Option<Outcome> {
        self.inner.piece(bytes).await;
        self.chunks += 1;
        // The second message: chunk one is one piece of 100 bytes, and what follows is the second chunk.
        (self.second && self.chunks == 2).then_some(Outcome::Failed)
    }

    async fn end(self) -> Outcome {
        let _stored = self.inner.end().await;
        Outcome::Refused
    }
}

fn world_of(world: &World, flights: Vec<Flight>) -> World {
    paused(async {
        let inner = FakeMessages {
            world: world.clone(),
            outcome: Outcome::Stored,
            delay: Duration::ZERO,
        };
        let mut messages = Twice { inner, begun: 0 };
        let mut recipients = FakeRecipients(world.clone());
        let mut no_tls = NoTls(PhantomData);
        let script = Script::new(world, flights);
        serve(
            &settings(),
            PEER,
            script,
            &mut recipients,
            &mut messages,
            &mut no_tls,
        )
        .await;
    });
    world.clone()
}

/// R8: by `DATA` the whole message counts, by the bytes handed on, also those behind the end of the staging. Stuffed
/// dots do not count.
#[test]
fn inv_5_the_dropped_count_of_a_data() {
    for (more, reply) in [(0, "451 4.3.0"), (1, "421 4.3.0 edge.example")] {
        let mut flights = lines(&OPEN);
        flights.push(chunk(MESSAGE_BYTES - 20_000, " LAST"));
        flights.extend(lines(&OPEN[1..]));
        flights.push(flight(1, "DATA\r\n"));
        // Handed on: 20,000 bytes and `more`. On the wire there is a dot more.
        let text = "a".repeat(20_000 - 6 + more);
        flights.push(body(format!("..x\r\n{text}\r\n.\r\n")));
        let world = World::default();
        let inner = FakeMessages {
            world: world.clone(),
            outcome: Outcome::Refused,
            delay: Duration::ZERO,
        };
        paused(async {
            let mut messages = Data { inner };
            let mut recipients = FakeRecipients(world.clone());
            let mut no_tls = NoTls(PhantomData);
            let script = Script::new(&world, flights);
            serve(
                &settings(),
                PEER,
                script,
                &mut recipients,
                &mut messages,
                &mut no_tls,
            )
            .await;
        });
        assert_eq!(world.replies().last().unwrap(), reply, "{more}");
    }
}

/// Refuses a first message of chunks at its end, and ends a `DATA` at its first piece.
struct Data {
    inner: FakeMessages,
}

struct DataMessage<M> {
    inner: M,
    data: bool,
}

impl Messages for Data {
    type Message = DataMessage<<FakeMessages as Messages>::Message>;

    async fn mail(&mut self, peer: IpAddr, hello: &[u8], sender: &[u8]) {
        self.inner.mail(peer, hello, sender).await;
    }

    async fn begin(&mut self, envelope: Envelope) -> Self::Message {
        DataMessage {
            inner: self.inner.begin(envelope).await,
            data: false,
        }
    }
}

impl<M: Message> Message for DataMessage<M> {
    async fn piece(&mut self, bytes: &[u8]) -> Option<Outcome> {
        self.inner.piece(bytes).await;
        // The message by `DATA` begins with its stuffed dot taken off.
        self.data |= bytes.starts_with(b".x");
        self.data.then_some(Outcome::Failed)
    }

    async fn end(self) -> Outcome {
        self.inner.end().await
    }
}

// The store, against the stand-ins.

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum HandOver {
    #[default]
    Stored,
    Refused(u8),
    /// Closes after this many frames, and answers nothing.
    Close(usize),
    /// Takes `Commit` and says nothing.
    Silent,
}

#[derive(Default)]
struct Plan {
    /// The code of the `Refused` to the first `Stage`.
    stage_refused: Option<u8>,
    /// The connection closes at the first `Stage`.
    stage_closed: bool,
    /// The read of the staged message with this number has one bit changed.
    tamper: Option<usize>,
    hand_over: HandOver,
    /// `edge-keyd` moves the clock this far before it signs.
    keyd_takes: Duration,
    /// `edge-keyd` does not answer.
    keyd_silent: bool,
    /// The first read of the staged message waits this long before each frame.
    slow_read_back: Duration,
    /// No thread can be started for the sealing.
    no_thread: bool,
}

#[derive(Default)]
struct Had {
    open: usize,
    closed: usize,
    read_backs: usize,
    hand_overs: usize,
    frames: usize,
    commits: usize,
    signed: usize,
    /// Of the last `Record` of a hand-over.
    routing: Vec<u8>,
}

struct Rig {
    spool: Place,
    keyd: Place,
    keys: PathBuf,
    store: Arc<KeyStore>,
    seal_keys: SealKeys,
    budgets: Budgets,
    slot: CheckSlot,
    plan: Arc<Mutex<Plan>>,
    had: Arc<Mutex<Had>>,
}

use crate::keys::KeyStore;

impl Drop for Rig {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.keys).ok();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap()
}

fn seal_key() -> SigningKey {
    SigningKey::from_seed(&[0x5e; 32])
}

fn dearmor(armored: &str) -> Vec<u8> {
    let body = armored
        .lines()
        .skip_while(|line| !line.is_empty())
        .take_while(|line| !line.starts_with('=') && !line.starts_with('-'));
    let mut out = Vec::new();
    let (mut held, mut bits) = (0u32, 0);
    for byte in body.flat_map(str::bytes) {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        held = held << 6 | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits).to_be_bytes()[3]);
            held &= (1 << bits) - 1;
        }
    }
    out
}

fn xwing_public() -> Vec<u8> {
    let text = include_str!("../../../../vectors/third-party/hpke/xwing-11-appendix-C.txt");
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix("pk: "))
        .unwrap();
    (0..line.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
        .collect()
}

/// A `KeyBundle` of ALICE in the layout of SCR-049.
fn bundle(aik: &SigningKey) -> Vec<u8> {
    let cert = dearmor(include_str!(
        "../../../../vectors/third-party/pgp/a1-2-public-key.asc"
    ));
    let mut bytes = Vec::new();
    inkfold_signed::fields::write(
        KEYBUNDLE,
        &[
            Value::Id(&ALICE),
            Value::U64(5),
            Value::Bytes(&cert),
            Value::Structure(&[
                Value::Bytes(&2u16.to_be_bytes()),
                Value::Bytes(&xwing_public()),
            ]),
            Value::Bytes(&[]),
            Value::Bytes(&[8; 32]),
            Value::U64(NOW + 100_000),
            Value::Id(&INSTALL),
        ],
        &mut bytes,
    );
    let signature = ed25519::sign(KEYBUNDLE, aik, &bytes).unwrap();
    bytes.extend_from_slice(&signature);
    bytes
}

impl Rig {
    fn new(plan: Plan) -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let number = COUNT.fetch_add(1, SeqCst);
        let name = format!("t12c4e-keys-{}-{number}", std::process::id());
        let keys = std::env::temp_dir().join(name);
        fs::create_dir(&keys).unwrap();
        let aik = |account: [u8; 16]| SigningKey::from_seed(&[account[0]; 32]);
        let file = format!("{:032x}", u128::from_be_bytes(ALICE));
        fs::write(keys.join(file), bundle(&aik(ALICE))).unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o710)).unwrap();
        let found = fs::metadata(&keys).unwrap();
        let folder = Folder {
            path: &keys,
            owner: found.uid(),
            group: found.gid(),
        };
        let pins = [ALICE, CAROL].map(|account| AikPin {
            account,
            aik: aik(account).public_half(),
        });
        let clock = || UNIX_EPOCH + Duration::from_secs(NOW);
        let store = KeyStore::open(folder, &pins, INSTALL, 7, clock, &Registry::default())
            .ok()
            .unwrap();
        let rig = Self {
            spool: Place::new(),
            keyd: Place::new(),
            keys,
            store: Arc::new(store),
            seal_keys: SealKeys::new(&[(EPOCH, seal_key().public_half())]).unwrap(),
            budgets: Budgets::new(0),
            slot: CheckSlot::new(),
            plan: Arc::new(Mutex::new(plan)),
            had: Arc::default(),
        };
        let listener = UnixListener::bind(rig.spool.path()).unwrap();
        let (plan, had) = (Arc::clone(&rig.plan), Arc::clone(&rig.had));
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                lock(&had).open += 1;
                let (plan, had) = (Arc::clone(&plan), Arc::clone(&had));
                tokio::spawn(async move {
                    spool_serve(stream, &plan, &had).await;
                    lock(&had).closed += 1;
                });
            }
        });
        let listener = UnixListener::bind(rig.keyd.path()).unwrap();
        let (plan, had) = (Arc::clone(&rig.plan), Arc::clone(&rig.had));
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(keyd_serve(stream, Arc::clone(&plan), Arc::clone(&had)));
            }
        });
        rig
    }

    /// `test` with the store of one message from `PEER` to these accounts.
    async fn with<T>(
        &self,
        accounts: &[[u8; 16]],
        points: fn(Reason) -> u32,
        test: impl AsyncFnOnce(Delivery<'_>) -> T,
    ) -> T {
        self.with_from(PEER, accounts, points, test).await
    }

    async fn with_from<T>(
        &self,
        peer: IpAddr,
        accounts: &[[u8; 16]],
        points: fn(Reason) -> u32,
        test: impl AsyncFnOnce(Delivery<'_>) -> T,
    ) -> T {
        let (spool, keyd) = (self.spool.path(), self.keyd.path());
        let uid = self.keyd.spool(&keyd).uid;
        let spawn = if lock(&self.plan).no_thread {
            |_| Err(std::io::Error::other("no thread"))
        } else {
            crate::check::Seams::REAL.spawn
        };
        let edge = Edge {
            sealing: Sealing {
                spool: self.spool.spool(&spool),
                keyd: &keyd,
                keyd_uid: uid,
                seal_limit: Duration::from_secs(20),
                seal_keys: &self.seal_keys,
                install_id: INSTALL,
                keys: &self.store,
                spawn,
            },
            budgets: &self.budgets,
            slot: &self.slot,
            points,
            now: || NOW,
        };
        let envelope = Envelope {
            sender: b"sender-marked@example.net".to_vec(),
            recipients: accounts
                .iter()
                .map(|_| b"rcpt-marked@example.com".to_vec())
                .collect(),
            accounts: accounts.iter().map(|id| Some(Account(*id))).collect(),
            ..Envelope::default()
        };
        let message = Deliver(&edge).begin(envelope, peer).await;
        test(message).await
    }

    /// The message in pieces, and what the session would answer.
    async fn deliver(&self, message: &[u8]) -> Outcome {
        self.deliver_to(&[ALICE], no_points, message).await
    }

    async fn deliver_to(
        &self,
        accounts: &[[u8; 16]],
        points: fn(Reason) -> u32,
        message: &[u8],
    ) -> Outcome {
        self.with(accounts, points, async |mut delivery| {
            for piece in message.chunks(4096) {
                if let Some(outcome) = delivery.piece(piece).await {
                    return outcome;
                }
            }
            delivery.end(checked_as_failed(), Instant::now()).await
        })
        .await
    }

    /// Until every connection to the spool is closed.
    async fn all_closed(&self) {
        let wait = async {
            loop {
                {
                    let had = lock(&self.had);
                    if had.open == had.closed {
                        return;
                    }
                }
                sleep(Duration::from_millis(1)).await;
            }
        };
        timeout(Duration::from_secs(10), wait).await.unwrap();
    }
}

async fn read_more(stream: &mut UnixStream, held: &mut Vec<u8>) -> bool {
    let mut buffer = vec![0; CHUNK];
    match stream.read(&mut buffer).await {
        Ok(0) | Err(_) => false,
        Ok(read) => {
            held.extend_from_slice(&buffer[..read]);
            true
        }
    }
}

/// One connection. The type of its first frame says which kind it is.
async fn spool_serve(mut stream: UnixStream, plan: &Mutex<Plan>, had: &Mutex<Had>) {
    let mut held = Vec::new();
    while held.len() < 5 {
        if !read_more(&mut stream, &mut held).await {
            return;
        }
    }
    // `Stage` and `ReadBack`.
    if matches!(held[4], 0x25 | 0x26) {
        staging_serve(stream, held, plan, had).await;
    } else {
        lock(had).hand_overs += 1;
        hand_over_serve(stream, held, plan, had).await;
    }
}

async fn staging_serve(
    mut stream: UnixStream,
    mut held: Vec<u8>,
    plan: &Mutex<Plan>,
    had: &Mutex<Had>,
) {
    let mut file = Vec::new();
    loop {
        let mut budget = Frames::new(usize::MAX);
        while let Some((frame, used)) = StagingToSpool::read(&held, &mut budget).unwrap() {
            let read_back = match frame {
                StagingToSpool::Stage(stage) => {
                    let (closed, refused) = {
                        let plan = lock(plan);
                        (plan.stage_closed, plan.stage_refused)
                    };
                    if closed {
                        return;
                    }
                    if let Some(code) = refused {
                        let mut out = Vec::new();
                        let code = match code {
                            1 => StagingRefusal::NoRoom,
                            _ => StagingRefusal::Failed,
                        };
                        SpoolToStaging::Refused(code).write(&mut out).unwrap();
                        stream.write_all(&out).await.ok();
                        return;
                    }
                    file.extend_from_slice(stage.bytes);
                    false
                }
                StagingToSpool::ReadBack => true,
            };
            held.drain(..used);
            if read_back {
                let number = {
                    let mut had = lock(had);
                    had.read_backs += 1;
                    had.read_backs
                };
                let mut bytes = file.clone();
                if lock(plan).tamper == Some(number) {
                    bytes[0] ^= 1;
                }
                let slow = lock(plan).slow_read_back;
                for bytes in bytes.chunks(CHUNK) {
                    if number == 1 && !slow.is_zero() {
                        pause();
                        advance(slow).await;
                        resume();
                        // Real time, for the reader to take the frame before and start its next wait.
                        sleep(Duration::from_millis(20)).await;
                    }
                    let mut out = Vec::new();
                    SpoolToStaging::Staged(Back { bytes })
                        .write(&mut out)
                        .unwrap();
                    if stream.write_all(&out).await.is_err() {
                        return;
                    }
                }
            }
        }
        if !read_more(&mut stream, &mut held).await {
            return;
        }
    }
}

async fn hand_over_serve(
    mut stream: UnixStream,
    mut held: Vec<u8>,
    plan: &Mutex<Plan>,
    had: &Mutex<Had>,
) {
    let mode = lock(plan).hand_over;
    let mut frames = 0;
    loop {
        loop {
            let mut budget = Frames::new(usize::MAX);
            let Some((frame, used)) = SessionToSpool::read(&held, &mut budget).unwrap() else {
                break;
            };
            let commit = matches!(frame, SessionToSpool::Commit);
            if let SessionToSpool::Record(record) = &frame {
                lock(had).routing = record.routing.to_vec();
            }
            held.drain(..used);
            frames += 1;
            {
                let mut had = lock(had);
                had.frames += 1;
                had.commits += usize::from(commit);
            }
            if mode == HandOver::Close(frames) {
                return;
            }
            let answer = match mode {
                HandOver::Refused(code) => Some(SpoolToSession::Refused(match code {
                    1 => SpoolRefusal::NoRoom,
                    _ => SpoolRefusal::Failed,
                })),
                HandOver::Stored if commit => Some(SpoolToSession::Stored),
                _ => None,
            };
            if let Some(answer) = answer {
                let mut out = Vec::new();
                answer.write(&mut out).unwrap();
                stream.write_all(&out).await.ok();
            }
        }
        if !read_more(&mut stream, &mut held).await {
            return;
        }
    }
}

async fn keyd_serve(mut stream: UnixStream, plan: Arc<Mutex<Plan>>, had: Arc<Mutex<Had>>) {
    let mut held = Vec::new();
    loop {
        let mut budget = Frames::new(usize::MAX);
        if let Some((SessionToKeyd::SignSeal(SignSeal { seal_epoch, digest }), _)) =
            SessionToKeyd::read(&held, &mut budget).unwrap()
        {
            lock(&had).signed += 1;
            let (takes, silent) = {
                let plan = lock(&plan);
                (plan.keyd_takes, plan.keyd_silent)
            };
            if silent {
                std::future::pending::<()>().await;
            }
            if !takes.is_zero() {
                pause();
                advance(takes).await;
                resume();
            }
            let epoch = NonZeroU32::new(seal_epoch).unwrap();
            let edge_sig = sign_seal(&seal_key(), &INSTALL, epoch, &digest).unwrap();
            let (low, high) = edge_sig.split_at(32);
            let edge_sig = [low.try_into().unwrap(), high.try_into().unwrap()];
            let mut out = Vec::new();
            KeydToSession::SealSignature(SealSignature { edge_sig })
                .write(&mut out)
                .unwrap();
            stream.write_all(&out).await.ok();
            held.clear();
        }
        if !read_more(&mut stream, &mut held).await {
            return;
        }
    }
}

fn no_points(_: Reason) -> u32 {
    0
}

fn reject(reason: Reason) -> u32 {
    if reason == Reason::SpfFail { 15 } else { 0 }
}

fn checked_as_failed() -> Authentication {
    Authentication::Checked(Box::new(Results {
        spf: Spf {
            result: SpfResult::Fail,
            domain: Name::default(),
        },
        dkim: Vec::new(),
        arc: ArcResult::None,
        dmarc: Dmarc {
            result: DmarcResult::None,
            domain: Name::default(),
            spf_aligned: false,
            dkim_aligned: false,
            published: None,
            in_effect: None,
        },
        header_counts: None,
        used: Used::default(),
    }))
}

const MARKED: &[u8] = b"Subject: subject-marked\r\n\r\nbody-marked\r\n";

#[tokio::test]
async fn a_message_that_is_stored_is_stored() {
    log::install();
    let rig = Rig::new(Plan::default());
    // Several chunks of staging, and a record of more than one piece.
    let message = [MARKED, &b"a".repeat(3 * CHUNK)].concat();
    let message = message.chunks(70).collect::<Vec<_>>().join(&b"\r\n"[..]);
    assert_eq!(rig.deliver(&message).await, Outcome::Stored);
    rig.all_closed().await;
    let had = lock(&rig.had);
    assert_eq!((had.hand_overs, had.commits, had.signed), (1, 1, 1));
    let alone = std::env::var_os("NEXTEST").is_some();
    assert!(!alone || !log::output().contains("message not stored"));
}

/// A sealing that fails is never a `250`.
#[tokio::test]
async fn a_sealing_that_fails_is_never_a_250() {
    log::install();
    let rig = Rig::new(Plan {
        no_thread: true,
        ..Plan::default()
    });
    assert_eq!(rig.deliver(MARKED).await, Outcome::Failed);
    assert!(log::output().contains("sealing failed"));
    assert_eq!(lock(&rig.had).commits, 0);
}

/// R4: the piece at which staging ends says so, every later one too, and `end` is never a `250` after it.
#[tokio::test]
async fn staging_that_ends_says_so_at_that_piece() {
    let rig = Rig::new(Plan {
        stage_refused: Some(1),
        ..Plan::default()
    });
    rig.with(&[ALICE], no_points, async |mut delivery| {
        let piece = b"a\r\n".repeat(CHUNK);
        let mut said = None;
        for _ in 0..40 {
            said = delivery.piece(&piece).await;
            let ended = matches!(delivery.state, State::Ended(_));
            assert_eq!(said.is_some(), ended, "a piece late");
            if ended {
                break;
            }
        }
        assert_eq!(said, Some(Outcome::NoRoom));
        assert_eq!(delivery.piece(&piece).await, Some(Outcome::NoRoom));
        let end = delivery.end(checked_as_failed(), Instant::now()).await;
        assert_eq!(end, Outcome::NoRoom);
    })
    .await;
}

/// R4: the sender's network is charged, and gets all of it back when the future is dropped, in staging and in the
/// wait for the slot.
#[tokio::test]
async fn the_network_of_the_sender_gets_its_part_back() {
    const NEAR: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200));
    const FAR: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    // Less than the part of a network, 52,441,616 bytes, by less than the probe.
    const HELD: usize = 50;
    let probe_message = [MARKED, &b"a\r\n".repeat(70_000)].concat();
    for step in ["staging", "slot"] {
        let rig = Rig::new(Plan::default());
        let probe = async |peer| {
            rig.with_from(peer, &[ALICE], no_points, async |mut delivery| {
                for piece in probe_message.chunks(4096) {
                    if let Some(outcome) = delivery.piece(piece).await {
                        return outcome;
                    }
                }
                delivery.end(checked_as_failed(), Instant::now()).await
            })
            .await
        };
        let permit = if step == "slot" {
            Some(rig.slot.take().await.unwrap())
        } else {
            None
        };
        Box::pin(rig.with(&[ALICE], no_points, async |mut delivery| {
            let piece = b"a\r\n".repeat((1 << 20) / 3);
            for _ in 0..HELD {
                assert_eq!(delivery.piece(&piece).await, None);
            }
            if step == "staging" {
                assert_eq!(probe(NEAR).await, Outcome::NoRoom);
                assert_eq!(probe(FAR).await, Outcome::Stored, "another network");
                return;
            }
            let end = delivery.end(checked_as_failed(), Instant::now());
            let reached = async {
                sleep(Duration::from_millis(500)).await;
                assert_eq!(probe(NEAR).await, Outcome::NoRoom);
            };
            tokio::select! {
                outcome = end => panic!("ended with {outcome:?}"),
                () = reached => {}
            }
        }))
        .await;
        drop(permit);
        assert_eq!(probe(NEAR).await, Outcome::Stored, "{step}");
    }
}

/// The reason in the log, the stand-ins, the accounts, the points, the message and the outcome.
type Row<'a> = (
    &'static str,
    Plan,
    &'a [[u8; 16]],
    fn(Reason) -> u32,
    &'a [u8],
    Outcome,
);

/// Test 1 and test 3: each row of R8 that the store decides, with its outcome, its line and nothing of the message.
/// `inv_6`: no record is committed in any of them.
#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one table of the rows")]
async fn inv_6_inv_7_each_row_has_its_outcome_and_a_line_and_no_commit() {
    log::install();
    let long = [&b"X: "[..], &b"a".repeat(5_000), b"\r\n\r\nx"].concat();
    let blocked: &[u8] = b"Content-Type: application/octet-stream; name=name-marked.exe\r\n\r\nx";
    // Far more than a socket holds, so the session is still sending when the spool answers.
    let large = [MARKED, &b"a\r\n".repeat(20 * CHUNK)].concat();
    let rows: [Row<'_>; 12] = [
        (
            "staging: no room",
            Plan {
                stage_refused: Some(1),
                ..Plan::default()
            },
            &[ALICE],
            no_points,
            &large,
            Outcome::NoRoom,
        ),
        (
            "staging failed",
            Plan {
                stage_closed: true,
                ..Plan::default()
            },
            &[ALICE],
            no_points,
            &large,
            Outcome::Failed,
        ),
        (
            "read back",
            Plan {
                tamper: Some(1),
                ..Plan::default()
            },
            &[ALICE],
            no_points,
            MARKED,
            Outcome::Failed,
        ),
        (
            "limit",
            Plan::default(),
            &[ALICE],
            no_points,
            &long,
            Outcome::Refused,
        ),
        (
            "attachment",
            Plan::default(),
            &[ALICE],
            no_points,
            blocked,
            Outcome::Policy,
        ),
        (
            "score",
            Plan::default(),
            &[ALICE],
            reject,
            MARKED,
            Outcome::Policy,
        ),
        (
            "no key",
            Plan::default(),
            &[ALICE, CAROL],
            no_points,
            MARKED,
            Outcome::NoKey,
        ),
        (
            "spool: no room",
            Plan {
                hand_over: HandOver::Refused(1),
                ..Plan::default()
            },
            &[ALICE],
            no_points,
            MARKED,
            Outcome::NoRoom,
        ),
        (
            "may be stored",
            Plan {
                hand_over: HandOver::Refused(3),
                ..Plan::default()
            },
            &[ALICE],
            no_points,
            MARKED,
            Outcome::Failed,
        ),
        (
            "not stored",
            Plan {
                hand_over: HandOver::Close(1),
                ..Plan::default()
            },
            &[ALICE],
            no_points,
            MARKED,
            Outcome::Failed,
        ),
        (
            "not stored",
            Plan {
                tamper: Some(2),
                ..Plan::default()
            },
            &[ALICE],
            no_points,
            MARKED,
            Outcome::Failed,
        ),
        (
            "empty",
            Plan::default(),
            &[ALICE],
            no_points,
            b"",
            Outcome::Refused,
        ),
    ];
    for (reason, plan, accounts, points, message, outcome) in rows {
        let before = log::output().len();
        let rig = Rig::new(plan);
        let got = rig.deliver_to(accounts, points, message).await;
        assert_eq!(got, outcome, "{reason}");
        rig.all_closed().await;
        assert_eq!(lock(&rig.had).commits, 0, "{reason}");
        // The sink belongs to the process: only nextest gives each test one of its own.
        let alone = std::env::var_os("NEXTEST").is_some();
        let written = log::output().split_off(before);
        let line: Vec<_> = written
            .lines()
            .filter(|line| line.contains("message not stored"))
            .collect();
        assert!(!alone || line.len() == 1, "{reason}: {written}");
        assert!(
            line.iter().any(|line| line.contains(reason)),
            "{reason}: {written}"
        );
        for secret in ["marked", "example.", "a1a1a1a1"] {
            assert!(!written.contains(secret), "{reason} {secret}: {written}");
        }
        // The time since the end of the data, and no time before it.
        assert!(
            line.iter()
                .all(|line| line.contains(" ms=") != reason.starts_with("staging")),
            "{reason}: {written}"
        );
        // A line of a session names the peer's network, as it may. This one names no address.
        assert!(
            line.iter().all(|line| !line.contains("192.0.2")),
            "{reason}: {written}"
        );
    }
}

/// R8: ours for every cause of the check, and the refusals of content.
#[test]
fn the_other_rows_of_the_check() {
    assert_eq!(
        not_accepted(NotAccepted::Unreadable),
        (Outcome::Refused, "unreadable")
    );
    for cause in ["slot wait", "buffer", "probe", "guard", "cut", "thread"] {
        assert_eq!(
            not_accepted(NotAccepted::Ours(cause)),
            (Outcome::Failed, cause)
        );
    }
}

/// Test 5: cut at every frame before `Stored`, no `250`, and no second hand-over.
#[tokio::test]
async fn a_cut_before_stored_is_never_a_250() {
    let message = [MARKED, &b"a\r\n".repeat(CHUNK)].concat();
    let whole = Rig::new(Plan::default());
    assert_eq!(whole.deliver(&message).await, Outcome::Stored);
    let frames = lock(&whole.had).frames;
    assert!(frames > 4, "{frames}");
    for cut in 1..=frames {
        let rig = Rig::new(Plan {
            hand_over: HandOver::Close(cut),
            ..Plan::default()
        });
        assert_eq!(rig.deliver(&message).await, Outcome::Failed, "{cut}");
        rig.all_closed().await;
        assert_eq!(lock(&rig.had).hand_overs, 1, "a second hand-over at {cut}");
    }
}

async fn until(had: &Mutex<Had>, what: impl Fn(&Had) -> bool) {
    let wait = async {
        while !what(&lock(had)) {
            sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(Duration::from_secs(10), wait).await.unwrap();
}

/// Test 6: a future that is dropped at each step. Its connections close and the slot is free.
#[tokio::test]
async fn a_dropped_future_gives_everything_back() {
    for step in ["staging", "slot", "sealing", "commit"] {
        let rig = Rig::new(Plan {
            keyd_silent: step == "sealing",
            hand_over: if step == "commit" {
                HandOver::Silent
            } else {
                HandOver::Stored
            },
            ..Plan::default()
        });
        let permit = if step == "slot" {
            Some(rig.slot.take().await.unwrap())
        } else {
            None
        };
        rig.with(&[ALICE], no_points, async |mut delivery| {
            if step == "staging" {
                assert_eq!(delivery.piece(&b"a".repeat(2 * CHUNK)).await, None);
                until(&rig.had, |had| had.open == 1).await;
                return;
            }
            assert_eq!(delivery.piece(MARKED).await, None);
            let end = delivery.end(checked_as_failed(), Instant::now());
            let reached = async {
                match step {
                    // The staging connection is there once the end of the data has been sent.
                    "slot" => until(&rig.had, |had| had.open == 1).await,
                    "sealing" => until(&rig.had, |had| had.signed == 1).await,
                    _ => until(&rig.had, |had| had.commits == 1).await,
                }
                sleep(Duration::from_millis(20)).await;
            };
            tokio::select! {
                outcome = end => panic!("{step} ended with {outcome:?}"),
                () = reached => {}
            }
        })
        .await;
        drop(permit);
        rig.all_closed().await;
        let slot = timeout(Duration::from_secs(5), rig.slot.take()).await;
        assert!(slot.is_ok(), "{step}");
    }
}

/// R7: 120 seconds to the slot, counted from the end of the data that the store is told.
#[tokio::test]
async fn the_slot_time_is_counted_from_the_end_of_the_data() {
    for (back, outcome) in [(60, Outcome::Stored), (120, Outcome::Failed)] {
        let rig = Rig::new(Plan::default());
        let got = rig
            .with(&[ALICE], no_points, async |mut delivery| {
                assert_eq!(delivery.piece(MARKED).await, None);
                let end = Instant::now() - Duration::from_secs(back);
                delivery.end(checked_as_failed(), end).await
            })
            .await;
        assert_eq!(got, outcome, "{back}");
    }
}

/// R7: no `Commit` after 480 seconds from the end of the data.
#[tokio::test]
async fn no_commit_after_480_seconds() {
    for (past, takes, outcome, commits) in [
        (0, 470, Outcome::Stored, 1),
        (0, 480, Outcome::Failed, 0),
        // The 480 seconds count from the end of the data, not from the hand-over.
        (100, 370, Outcome::Stored, 1),
        (100, 380, Outcome::Failed, 0),
    ] {
        let rig = Rig::new(Plan {
            keyd_takes: Duration::from_secs(takes),
            ..Plan::default()
        });
        // `edge-keyd` is given its time by `seal_limit`, which would pass first.
        let (spool, keyd) = (rig.spool.path(), rig.keyd.path());
        let uid = rig.keyd.spool(&keyd).uid;
        let edge = Edge {
            sealing: Sealing {
                spool: rig.spool.spool(&spool),
                keyd: &keyd,
                keyd_uid: uid,
                seal_limit: Duration::from_hours(1),
                seal_keys: &rig.seal_keys,
                install_id: INSTALL,
                keys: &rig.store,
                spawn: crate::check::Seams::REAL.spawn,
            },
            budgets: &rig.budgets,
            slot: &rig.slot,
            points: no_points,
            now: || NOW,
        };
        let envelope = Envelope {
            recipients: vec![b"b@example.com".to_vec()],
            accounts: vec![Some(Account(ALICE))],
            ..Envelope::default()
        };
        let mut delivery = Deliver(&edge).begin(envelope, PEER).await;
        assert_eq!(delivery.piece(MARKED).await, None);
        let end = Instant::now() - Duration::from_secs(past);
        let got = delivery.end(checked_as_failed(), end).await;
        assert_eq!(got, outcome, "{past} {takes}");
        rig.all_closed().await;
        assert_eq!(lock(&rig.had).commits, commits, "{past} {takes}");
    }
}

/// R7: a check that is still reading back at 480 seconds is `451`, and nothing is handed over.
#[tokio::test]
async fn a_check_past_480_seconds_is_451() {
    let _log = DEADLINE_LOG.lock().await;
    log::install();
    let rig = Rig::new(Plan {
        slow_read_back: Duration::from_secs(50),
        ..Plan::default()
    });
    let message = [MARKED, &b"a\r\n".repeat(4 * CHUNK)].concat();
    let before = log::output().len();
    assert_eq!(rig.deliver(&message).await, Outcome::Failed);
    let written = log::output().split_off(before);
    assert!(written.contains("check time"), "{written}");
    assert_eq!(lock(&rig.had).hand_overs, 0);
    // What the dropped check leaves behind: no connection and not the slot.
    rig.all_closed().await;
    let slot = timeout(Duration::from_secs(5), rig.slot.take()).await;
    assert!(slot.is_ok(), "the slot is held");
}

/// R7: the bound on the check is 480 seconds from the end of the data. The read back takes eight frames, 400 seconds.
#[tokio::test]
async fn the_check_ends_480_seconds_after_the_end_of_the_data() {
    let _log = DEADLINE_LOG.lock().await;
    log::install();
    for (past, outcome) in [(60, Outcome::Stored), (100, Outcome::Failed)] {
        let rig = Rig::new(Plan {
            slow_read_back: Duration::from_secs(50),
            ..Plan::default()
        });
        let message = [MARKED, &b"a\r\n".repeat(5 * CHUNK / 2)].concat();
        let before = log::output().len();
        let got = rig
            .with(&[ALICE], no_points, async |mut delivery| {
                assert_eq!(delivery.piece(&message).await, None);
                let end = Instant::now() - Duration::from_secs(past);
                delivery.end(checked_as_failed(), end).await
            })
            .await;
        assert_eq!(got, outcome, "{past}");
        let written = log::output().split_off(before);
        assert_eq!(
            written.contains("check time"),
            outcome == Outcome::Failed,
            "{past}: {written}"
        );
    }
}

/// Step 3a: one copy for each account, however many of its addresses the message has.
#[test]
fn the_copies_are_counted_by_account() {
    let accounts_of_nine = (0..9u8).map(|at| Some(Account([at % 8; 16]))).collect();
    let envelope = Envelope {
        accounts: accounts_of_nine,
        ..Envelope::default()
    };
    assert_eq!(accounts(&envelope), 8);
}

/// R7: the hour of the record is that of the end of the data. `NOW` is the first second of its hour.
#[tokio::test]
async fn the_record_has_the_hour_of_the_end_of_the_data() {
    for (back, expected) in [(0, 499_584), (10, 499_583)] {
        let rig = Rig::new(Plan::default());
        rig.with(&[ALICE], no_points, async |mut delivery| {
            assert_eq!(delivery.piece(MARKED).await, None);
            let end = Instant::now() - Duration::from_secs(back);
            let got = delivery.end(checked_as_failed(), end).await;
            assert_eq!(got, Outcome::Stored);
        })
        .await;
        let routing = lock(&rig.had).routing.clone();
        let mut budget = inkfold_wire::Budget {
            bytes: routing.len(),
            items: 0,
            depth: 0,
        };
        let read = inkfold_wire::RoutingRecord::read(&routing, &mut budget).unwrap();
        assert_eq!(read.received_hour, expected, "{back}");
    }
}

/// R7: 60 seconds from `Commit` to `Stored`, then `451`.
#[tokio::test]
async fn no_answer_for_60_seconds_is_451() {
    let rig = Rig::new(Plan {
        hand_over: HandOver::Silent,
        ..Plan::default()
    });
    let got = rig
        .with(&[ALICE], no_points, async |mut delivery| {
            assert_eq!(delivery.piece(MARKED).await, None);
            let end = delivery.end(checked_as_failed(), Instant::now());
            let short = async {
                until(&rig.had, |had| had.commits == 1).await;
                sleep(Duration::from_millis(50)).await;
                pause();
                advance(Duration::from_secs(50)).await;
                resume();
                sleep(Duration::from_millis(50)).await;
            };
            tokio::pin!(end);
            tokio::select! {
                biased;
                outcome = &mut end => panic!("early: {outcome:?}"),
                () = short => {}
            }
            pause();
            advance(Duration::from_secs(11)).await;
            resume();
            timeout(Duration::from_secs(5), end).await.unwrap()
        })
        .await;
    assert_eq!(got, Outcome::Failed);
}

/// Test 7: the cap of step 3a, before the wait for the slot.
#[test]
fn the_cap_is_tested_before_the_slot() {
    assert!(within_cap(536_870_912));
    assert!(!within_cap(536_870_913));
    // A message of more than 16 MiB has a bucket of 64 MiB, and eight of those are the cap.
    assert!(fits(8, 17_000_000));
    assert!(!fits(9, 17_000_000));
    assert!(fits(32, 16_000_000));
    assert!(!fits(33, 16_000_000));
}

#[tokio::test]
async fn a_message_above_the_cap_does_not_wait_for_the_slot() {
    let accounts: [[u8; 16]; 9] = std::array::from_fn(|at| [u8::try_from(at).unwrap(); 16]);
    let message = b"a\r\n".repeat(17_000_000 / 3);
    let rig = Rig::new(Plan::default());
    let _held = rig.slot.take().await.unwrap();
    let got = timeout(
        Duration::from_secs(60),
        rig.deliver_to(&accounts, no_points, &message),
    )
    .await;
    assert_eq!(got.ok(), Some(Outcome::NoRoom));
    assert_eq!(lock(&rig.had).read_backs, 0);
    // One account fewer passes the cap and waits.
    let waits = timeout(
        Duration::from_secs(2),
        rig.deliver_to(&accounts[..8], no_points, &message),
    )
    .await;
    assert!(waits.is_err());
}

// The seam of the hand-over: `commit_by`.

struct Opaque {
    part: Take<Repeat>,
    /// The parts after the first take this long.
    slow: bool,
    pause: Never,
}

struct Never;

impl AsyncRead for Never {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

impl Sealed for Opaque {
    fn record(&self) -> Record<'_> {
        Record {
            delivery_id: [1; 16],
            account: Uuid(ALICE),
            routing: b"routing",
            seal_epoch: 7,
            pkesk_len: 3,
            envelope_len: 0,
            seipd_len: 0,
            previews_len: 0,
        }
    }

    fn part(&mut self, part: Part) -> &mut (dyn AsyncRead + Send + Unpin) {
        match part {
            Part::Pkesk if self.slow => &mut self.pause,
            Part::Pkesk => &mut self.part,
            _ => {
                self.part = repeat(0).take(0);
                &mut self.part
            }
        }
    }

    async fn edge_sig(self) -> Option<EdgeSig> {
        Some(EdgeSig {
            edge_sig: [[0x55; 32]; 2],
        })
    }
}

/// `commit_by` is a time after which nothing goes out, and a `Commit` in time keeps its wait for the answer.
#[tokio::test]
async fn the_hand_over_keeps_its_time() {
    for (within, slow, expected, commits) in [
        (Some(0), false, HandedOver::NotStored, 0),
        (Some(5), true, HandedOver::NotStored, 0),
        (Some(5), false, HandedOver::Stored, 1),
        (None, false, HandedOver::Stored, 1),
    ] {
        let rig = Rig::new(Plan::default());
        let path = rig.spool.path();
        let record = Opaque {
            part: repeat(1).take(3),
            slow,
            pause: Never,
        };
        let from = Instant::now();
        let deadlines = Deadlines {
            answer: Duration::from_secs(20),
            room: Duration::from_secs(20),
            commit_by: within.map(|seconds| from + Duration::from_secs(seconds)),
        };
        let handing = hand_over(rig.spool.spool(&path), 1, [record], deadlines);
        let handed = timeout(Duration::from_secs(12), handing).await.unwrap();
        assert_eq!(handed, expected, "{within:?} {slow}");
        rig.all_closed().await;
        assert_eq!(lock(&rig.had).commits, commits, "{within:?} {slow}");
    }
}

#[test]
fn the_hour_is_that_of_the_end_of_the_data() {
    assert_eq!(hour(NOW + 5, Duration::ZERO), 499_584);
    assert_eq!(hour(NOW + 5, Duration::from_secs(10)), 499_583);
}

#[test]
fn the_times_of_r7() {
    let end = Instant::now();
    let times = deadlines(Some(end + COMMIT_WITHIN));
    assert_eq!(times.room, Duration::from_secs(30));
    assert_eq!(times.answer, Duration::from_secs(60));
    assert_eq!(times.commit_by, Some(end + Duration::from_secs(480)));
}

// `Authenticating`: the peer and the end of the data reach the store.

/// A resolver that takes five seconds for each answer.
struct Slow;

impl Resolver for Slow {
    async fn resolve(&self, _: Question<'_>, _: Duration) -> Answer {
        sleep(Duration::from_secs(5)).await;
        Answer::NoSuchName
    }
}

impl Clock for Slow {
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

type Told = Arc<Mutex<Option<(IpAddr, Duration)>>>;

struct Keeps(Told);
struct Kept(Told, IpAddr);

impl Store for Keeps {
    type Message = Kept;

    async fn begin(&mut self, _: Envelope, peer: IpAddr) -> Kept {
        Kept(Arc::clone(&self.0), peer)
    }
}

impl Stored for Kept {
    async fn piece(&mut self, _: &[u8]) -> Option<Outcome> {
        Some(Outcome::Policy)
    }

    async fn end(self, _: Authentication, end_of_data: Instant) -> Outcome {
        *lock(&self.0) = Some((self.1, end_of_data.elapsed()));
        Outcome::Stored
    }
}

#[test]
fn the_peer_and_the_end_of_the_data_reach_the_store() {
    paused(async {
        let told = Told::default();
        let checker = Checker::new(Slow, Slow).unwrap();
        let store = Keeps(Arc::clone(&told));
        let mut layer = Authenticating::new(store, &checker, "edge.example".into(), LIMITS, || NOW);
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
        layer.mail(peer, b"a.example", b"b@example.org").await;
        let mut message = layer.begin(Envelope::default()).await;
        let answered = message.piece(b"From: b@example.org\r\n\r\nx\r\n").await;
        assert_eq!(answered, Some(Outcome::Policy));
        assert_eq!(message.end().await, Outcome::Stored);
        let (from, since) = lock(&told).unwrap();
        assert_eq!(from, peer);
        assert!(since >= Duration::from_secs(5), "{since:?}");
    });
}
