//! The listener on the real spool, on real files, behind a store that can fail, hang or claim a stop.
//!
//! The clock is paused in every test but one. [`busy`] keeps the runtime at work while a thread of a message has to
//! answer, so the time moves only where a test moves it.

use std::fs;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};

use inkfold_evp::{EdgeSig, LARGEST_PIECE, Piece, Record, Uuid};
use inkfold_spool::{Name, Spool};
use tokio::io::{DuplexStream, ReadBuf, duplex};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::{JoinHandle, yield_now};
use tokio::time::advance;

use super::*;
use crate::staging::{Disk, Real, Space};
use crate::store::Files;

mod accepting;
mod bytes;
mod deadlines;
mod failures;
// The tests of `crate::staging` are on the listener, with the helpers of this file.
#[path = "../staging/tests.rs"]
mod staging;
mod stops;
mod stress;

const ACCOUNT: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
/// A delivery id begins with these. The last two bytes tell the records apart.
const DELIVERY: [u8; 14] = [
    0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd,
];
const ROUTING: [u8; 8] = [0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8];
/// In the name of every directory of a test, so that a path in a log line is found.
const PLACE: &str = "t15f-listener";

const STORED: [u8; 5] = [0, 0, 0, 1, 0xa1];
/// A close without an answer.
const NOTHING: [u8; 0] = [];

const fn refused(code: u8) -> [u8; 6] {
    [0, 0, 0, 2, 0xaf, code]
}

const MS: Duration = Duration::from_millis(1);
const FRAME: Duration = Duration::from_secs(30);
const MESSAGE: Duration = Duration::from_secs(100);
const ANSWER: Duration = Duration::from_secs(10);
const CLOSE: Duration = Duration::from_secs(20);
const UID: u32 = 71;
const BETWEEN: Duration = Duration::from_mins(19);

/// The last millisecond before a deadline.
fn before(deadline: Duration) -> Duration {
    deadline.saturating_sub(MS)
}

fn settings() -> Settings {
    Settings {
        uid: UID,
        connections: 8,
        frame: FRAME,
        message: MESSAGE,
        answer: ANSWER,
        close: CLOSE,
        between: BETWEEN,
    }
}

/// Runs `work` without letting the paused clock jump. The guard is in real time.
async fn busy<T>(work: impl Future<Output = T>) -> T {
    let started = std::time::Instant::now();
    let guard = async {
        while started.elapsed() < Duration::from_secs(60) {
            yield_now().await;
        }
    };
    select! {
        biased;
        done = work => done,
        () = guard => panic!("a test waits for something that does not come"),
    }
}

async fn until(met: impl Fn() -> bool) {
    busy(async {
        while !met() {
            yield_now().await;
        }
    })
    .await;
}

// The directory of a spool.

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            if let Some(dir) = Self::with_number(NEXT.fetch_add(1, SeqCst)) {
                return dir;
            }
        }
    }

    /// None if a directory of this name is there: an earlier process with the same id was killed and left it.
    fn with_number(number: usize) -> Option<Self> {
        let name = format!("{PLACE}-{}-{number}", std::process::id());
        let root = std::env::temp_dir().join(name);
        match fs::create_dir(&root) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => return None,
            made => made.unwrap(),
        }
        for dir in ["tmp", "ready", "staging"] {
            fs::create_dir(root.join(dir)).unwrap();
        }
        Some(Self(root))
    }

    fn files(&self, dir: &str) -> Vec<PathBuf> {
        let entries = fs::read_dir(self.0.join(dir)).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    }

    /// The numbers of the files in `tmp` and in `ready`.
    fn count(&self) -> (usize, usize) {
        (self.files("tmp").len(), self.files("ready").len())
    }

    /// The content of the only stored file.
    fn stored(&self) -> Vec<u8> {
        let [file] = &*self.files("ready") else {
            panic!("not one file");
        };
        fs::read(file).unwrap()
    }

    /// Deletes the only file in `tmp`, so that the spool can not.
    fn delete_unfinished(&self) {
        let [file] = &*self.files("tmp") else {
            panic!("not one file");
        };
        fs::remove_file(file).unwrap();
    }

    /// What a new start would find now: the numbers of the files in `tmp` and `ready` after it.
    fn after_a_crash(&self) -> (usize, usize) {
        let copy = Self::new();
        for dir in ["tmp", "ready"] {
            for file in self.files(dir) {
                fs::copy(&file, copy.0.join(dir).join(file.file_name().unwrap())).unwrap();
            }
        }
        drop(Spool::open(&copy.0, u64::MAX).unwrap());
        copy.count()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

#[test]
fn a_directory_that_was_left_is_not_used_again() {
    let left = Dir::with_number(usize::MAX).unwrap();
    assert!(Dir::with_number(usize::MAX).is_none());
    assert_eq!(left.count(), (0, 0));
}

// The store.

enum Act {
    Fail(fn() -> Error),
    /// Fails, and the spool has stopped.
    FailAndStop(fn() -> Error),
    HoldBefore(Held),
    HoldAfter(Held),
    Panic,
}

struct Held {
    arrived: oneshot::Sender<()>,
    release: mpsc::Receiver<()>,
}

impl Held {
    fn wait(self) {
        self.arrived.send(()).ok();
        // Ends when the test drops its end.
        self.release.recv().ok();
    }
}

/// The test's end of a call that is held. Dropping it lets the call go on.
struct Hand {
    arrived: oneshot::Receiver<()>,
    _release: mpsc::Sender<()>,
}

impl Hand {
    async fn arrived(&mut self) {
        busy(&mut self.arrived).await.unwrap();
    }
}

fn hold<T>(act: impl FnOnce(Held) -> T) -> (T, Hand) {
    let (arriving, arrived) = oneshot::channel();
    let (releasing, release) = mpsc::channel();
    let held = Held {
        arrived: arriving,
        release,
    };
    let hand = Hand {
        arrived,
        _release: releasing,
    };
    (act(held), hand)
}

/// The real store. The calls are counted from 0, and each can get an [`Act`].
struct Faulty {
    /// What staging gets: the root of the spool, the disk and `S`.
    root: PathBuf,
    disk: Mutex<Arc<dyn Disk>>,
    space: Mutex<Arc<Space>>,
    files: Files,
    calls: AtomicUsize,
    plan: Mutex<Vec<(usize, Act)>>,
    claims_stop: AtomicBool,
    /// Holds the next question whether the spool has stopped.
    hold_question: Mutex<Option<Held>>,
}

/// Keeps a spool as the process does: for ever, so the lock on its directory is never given back.
fn for_ever(spool: Spool) -> Files {
    // More than all tests of one process open.
    static SPOOLS: [OnceLock<Spool>; 512] = [const { OnceLock::new() }; 512];
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    Files(SPOOLS[NEXT.fetch_add(1, SeqCst)].get_or_init(|| spool))
}

impl Faulty {
    fn new(dir: &Dir) -> Arc<Self> {
        let (spool, _) = Spool::open(&dir.0, u64::MAX).unwrap();
        Arc::new(Self {
            root: dir.0.clone(),
            disk: Mutex::new(Arc::new(Real)),
            space: Mutex::new(Arc::new(Space::new(u64::MAX))),
            files: for_ever(spool),
            calls: AtomicUsize::new(0),
            plan: Mutex::default(),
            claims_stop: AtomicBool::new(false),
            hold_question: Mutex::default(),
        })
    }

    /// Lets the call that is `ahead` calls behind the next one do this.
    fn plan(&self, ahead: usize, act: Act) {
        let at = self.calls.load(SeqCst) + ahead;
        self.plan.lock().unwrap().push((at, act));
    }

    fn call<T>(&self, run: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        let call = self.calls.fetch_add(1, SeqCst);
        let act = {
            let mut plan = self.plan.lock().unwrap();
            let found = plan.iter().position(|(at, _)| *at == call);
            found.map(|at| plan.swap_remove(at).1)
        };
        match act {
            None => run(),
            Some(Act::Fail(error)) => {
                // It holds the message, so this undoes it, as a real failure does.
                drop(run);
                Err(error())
            }
            Some(Act::FailAndStop(error)) => {
                drop(run);
                self.claims_stop.store(true, SeqCst);
                Err(error())
            }
            Some(Act::HoldBefore(held)) => {
                held.wait();
                run()
            }
            Some(Act::HoldAfter(held)) => {
                let result = run();
                held.wait();
                result
            }
            Some(Act::Panic) => panic!("planned by the test"),
        }
    }
}

impl Stages for Faulty {
    fn staging(&self) -> Staging {
        Staging {
            disk: Arc::clone(&self.disk.lock().unwrap()),
            directory: self.root.join("staging"),
            space: Arc::clone(&self.space.lock().unwrap()),
        }
    }
}

impl Store for Faulty {
    type Message = <Files as Store>::Message;
    type Writer = <Files as Store>::Writer;

    fn message(&self) -> Self::Message {
        self.files.message()
    }
    fn create(&self, message: Self::Message, header: &VspHeader) -> Result<Self::Writer, Error> {
        self.call(move || self.files.create(message, header))
    }
    fn write(&self, writer: Self::Writer, bytes: &[u8]) -> Result<Self::Writer, Error> {
        self.call(move || self.files.write(writer, bytes))
    }
    fn finish(&self, writer: Self::Writer, edge_sig: &[u8; 64]) -> Result<Self::Message, Error> {
        self.call(move || self.files.finish(writer, edge_sig))
    }
    fn commit(&self, message: Self::Message) -> Result<(), Error> {
        self.call(move || self.files.commit(message))
    }
    fn has_stopped(&self) -> bool {
        let held = self.hold_question.lock().unwrap().take();
        if let Some(held) = held {
            held.wait();
        }
        self.claims_stop.load(SeqCst) || self.files.has_stopped()
    }
}

// The connection.

/// What the listener does with its end of a stream.
#[derive(Default)]
struct Seen {
    read: AtomicUsize,
    /// The last read found nothing.
    waits: AtomicBool,
    /// The last write found no room.
    stuck: AtomicBool,
    closed: AtomicBool,
}

struct Watched(DuplexStream, Arc<Seen>);

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let polled = Pin::new(&mut self.0).poll_read(cx, buffer);
        self.1
            .read
            .fetch_add(buffer.filled().len() - before, SeqCst);
        self.1.waits.store(polled.is_pending(), SeqCst);
        polled
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.0).poll_write(cx, bytes);
        self.1.stuck.store(polled.is_pending(), SeqCst);
        polled
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.1.closed.store(true, SeqCst);
    }
}

/// The session's end.
struct Client {
    stream: DuplexStream,
    seen: Arc<Seen>,
    sent: usize,
}

impl Client {
    fn new(room: usize) -> (Self, Watched) {
        let (stream, other) = duplex(room);
        let seen = Arc::<Seen>::default();
        let watched = Watched(other, Arc::clone(&seen));
        let client = Self {
            stream,
            seen,
            sent: 0,
        };
        (client, watched)
    }

    async fn send(&mut self, bytes: &[u8]) {
        busy(self.stream.write_all(bytes)).await.unwrap();
        self.sent += bytes.len();
    }

    /// Sends, and returns when the listener has worked on all of it and waits for more.
    async fn send_and_wait(&mut self, bytes: &[u8]) {
        self.send(bytes).await;
        self.waited_for().await;
    }

    async fn waited_for(&self) {
        until(|| self.seen.read.load(SeqCst) == self.sent && self.seen.waits.load(SeqCst)).await;
    }

    fn is_closed(&self) -> bool {
        self.seen.closed.load(SeqCst)
    }

    async fn closed(&self) {
        until(|| self.is_closed()).await;
    }

    async fn answer(&mut self) -> Vec<u8> {
        busy(answer(&mut self.stream)).await
    }

    /// Whether a byte or the end is there now.
    async fn hears(&mut self) -> bool {
        for _ in 0..50 {
            yield_now().await;
        }
        let mut byte = [0];
        let read = self.stream.read(&mut byte);
        select! { biased; _ = read => true, () = std::future::ready(()) => false }
    }

    /// Closes its side, and checks that no second answer came.
    async fn end(mut self) {
        self.stream.shutdown().await.unwrap();
        assert_eq!(self.answer().await, NOTHING);
        self.closed().await;
    }
}

/// The bytes of one answer, or none if the stream has ended.
async fn answer(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut len = [0; 4];
    if stream.read_exact(&mut len).await.is_err() {
        return Vec::new();
    }
    let mut body = vec![0; u32::from_be_bytes(len) as usize];
    stream.read_exact(&mut body).await.unwrap();
    [&len, &*body].concat()
}

type Peer = io::Result<(Watched, Option<u32>)>;

struct Peers(UnboundedReceiver<Peer>);

impl Listener for Peers {
    type Stream = Watched;

    async fn accept(&mut self) -> Peer {
        match self.0.recv().await {
            Some(peer) => peer,
            None => std::future::pending().await,
        }
    }
}

/// A listener at work.
struct Running {
    peers: UnboundedSender<Peer>,
    stop: Stop,
    quit: oneshot::Sender<()>,
    listening: JoinHandle<Ended>,
}

impl Running {
    fn new(store: &Arc<Faulty>) -> Self {
        Self::with(store, settings())
    }

    fn with(store: &Arc<Faulty>, settings: Settings) -> Self {
        let (peers, accepted) = unbounded_channel();
        let (quit, asked) = oneshot::channel();
        let stop = Stop::new();
        let listening = tokio::spawn(listen(
            Peers(accepted),
            Arc::clone(store),
            settings,
            stop.clone(),
            async {
                asked.await.ok();
            },
        ));
        Self {
            peers,
            stop,
            quit,
            listening,
        }
    }

    fn connect(&self) -> Client {
        self.connect_with(1 << 20, Some(UID))
    }

    fn connect_with(&self, room: usize, uid: Option<u32>) -> Client {
        let (client, watched) = Client::new(room);
        assert!(self.peers.send(Ok((watched, uid))).is_ok());
        client
    }

    /// Hands over one message and gives the answer.
    async fn hand_over(&self, message: &[Vec<u8>]) -> Vec<u8> {
        let mut client = self.connect();
        client.send(&message.concat()).await;
        let answer = client.answer().await;
        client.end().await;
        answer
    }

    async fn ended(self) -> Ended {
        busy(self.listening).await.unwrap()
    }

    async fn quit(self) -> Ended {
        self.quit.send(()).unwrap();
        busy(self.listening).await.unwrap()
    }
}

// The bytes of a message.

fn frame(frame: &SessionToSpool<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    frame.write(&mut bytes).unwrap();
    bytes
}

fn delivery(number: u16) -> [u8; 16] {
    let mut id = [0; 16];
    id[..14].copy_from_slice(&DELIVERY);
    id[14..].copy_from_slice(&number.to_be_bytes());
    id
}

fn begin(number: u16, lens: [u32; 4]) -> Vec<u8> {
    let [pkesk_len, envelope_len, seipd_len, previews_len] = lens;
    frame(&SessionToSpool::Record(Record {
        delivery_id: delivery(number),
        account: Uuid(ACCOUNT),
        routing: &ROUTING,
        seal_epoch: 7,
        pkesk_len,
        envelope_len,
        seipd_len,
        previews_len,
    }))
}

/// The frames of one record.
fn record(number: u16, lens: [u32; 4]) -> Vec<Vec<u8>> {
    let len: u32 = lens.iter().sum();
    let parts: Vec<u8> = (0..len).map(|at| at.to_le_bytes()[0] ^ 0x5a).collect();
    let pieces = parts.chunks(LARGEST_PIECE);
    let pieces = pieces.map(|bytes| frame(&SessionToSpool::Piece(Piece { bytes })));
    let edge_sig = [[0x55; 32]; 2];
    let edge_sig = frame(&SessionToSpool::EdgeSig(EdgeSig { edge_sig }));
    [begin(number, lens)]
        .into_iter()
        .chain(pieces)
        .chain([edge_sig])
        .collect()
}

fn commit() -> Vec<u8> {
    frame(&SessionToSpool::Commit)
}

/// Seven frames for seven calls of the store: two records with one piece each, and `Commit`.
fn two_records(number: u16) -> Vec<Vec<u8>> {
    let mut frames = record(number, [3, 4, 5, 2]);
    frames.extend(record(number + 1, [1, 0, 2, 0]));
    frames.push(commit());
    frames
}

/// The calls of [`two_records`]: `create`, `write` and `finish` twice, then `commit`.
const CALLS: usize = 7;

// A test in a process of its own.

const ALONE: &str = "T15F_ALONE";
/// The exit code that says that the test did run there.
const RAN: i32 = 42;

fn is_alone() -> bool {
    std::env::var_os(ALONE).is_some()
}

/// This program again, for one test only.
fn again(module: &str, test: &str) -> Command {
    let (_, module) = module.split_once("::").unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([&*format!("{module}::{test}"), "--exact", "--nocapture"])
        .env(ALONE, "1");
    command
}

/// Runs `work` in a process of its own, because the log belongs to the whole process, and gives the lines of the
/// log. None of them may hold what belongs to a message, or a path, or the text of an error (INV-7).
fn logged(module: &str, test: &str, work: impl Future<Output = ()>) -> Vec<String> {
    if is_alone() {
        inkfold_obs::log_to_stderr("edge-spool").unwrap();
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let runtime = runtime.enable_all().start_paused(true).build().unwrap();
        runtime.block_on(work);
        crate::stop::exit(RAN);
    }
    let output = again(module, test).output().unwrap();
    let log = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(RAN), "{log}");
    let name = Name::of(delivery(0), ACCOUNT);
    let account = name.as_str()[33..69].to_owned();
    let mut forms = vec![PLACE.to_owned(), "vsp".to_owned(), account];
    for bytes in [&DELIVERY[..8], &ACCOUNT[..8], &ROUTING] {
        let hex: Vec<String> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let hex = hex.concat();
        let list: Vec<String> = bytes.iter().map(u8::to_string).collect();
        forms.extend([hex.to_uppercase(), hex, list.join(", ")]);
        assert!(!output.stderr.windows(bytes.len()).any(|part| part == bytes));
    }
    forms.extend(ERRORS.iter().map(|(error, _)| error().to_string()));
    for form in forms {
        assert!(!log.contains(&form), "{form} is in {log}");
    }
    log.lines().map(str::to_owned).collect()
}

/// How many of the lines report a stop. There may be no other line.
fn reports(lines: &[String]) -> usize {
    for line in lines {
        assert!(line.contains(r#"level="ERROR""#), "{line}");
        assert!(line.ends_with(r#"message="spool stopped""#), "{line}");
    }
    lines.len()
}

/// Every error that a test can make, but `Stopped`, with its code if the spool goes on.
const ERRORS: [(fn() -> Error, u8); 11] = [
    (|| Error::NoRoom, 1),
    (|| Error::NameTaken, 2),
    (|| Error::BadRecord, 4),
    (|| Error::BadName, 3),
    (|| Error::NotFound, 3),
    (|| Error::Locked, 3),
    (|| Error::BadDirectory, 3),
    (|| Error::Damaged, 3),
    (|| Error::UnknownVersion, 3),
    (|| Error::OverBudget, 3),
    (|| Error::Io(ErrorKind::NotFound.into()), 3),
];
