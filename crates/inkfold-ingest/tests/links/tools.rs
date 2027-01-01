use std::cell::RefCell;
use std::io::{Read, Write};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll};
use std::time::Instant as RealInstant;

use inkfold_evp::{
    AuditHead, Budget, Deliver, DeliverPiece, EdgeToVault, FRAME, HANDSHAKE, LARGEST_FRAME,
    PING_EVERY, SILENT, Uuid, VaultToEdge,
};
use inkfold_ingest::{
    Checked, Links, LinksNotice, Listen, OutSaid, Outcome, Own, OwnFrame, OwnLink, Port, Take,
    Times, Why,
};
use tokio::io::{self, DuplexStream, ReadBuf, duplex};
use tokio::runtime::Builder;
use tokio::select;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{JoinHandle, yield_now};
use zeroize::Zeroizing;

pub use inkfold_ingest::Terms;
pub use std::time::Duration;
pub use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
pub use tokio::time::{Instant, sleep};

pub const REAL: Terms = Terms {
    proto: 1,
    handshake: HANDSHAKE,
    ping_every: PING_EVERY,
    link: Times {
        silent: SILENT,
        frame: FRAME,
    },
};
/// No link ends for its times.
pub const ENDLESS: Terms = Terms {
    link: Times {
        silent: Duration::MAX,
        frame: Duration::MAX,
    },
    ..REAL
};
pub const PIPE: usize = 1 << 18;
pub const PING: [u8; 5] = [0, 0, 0, 1, 6];
/// SCR-055, section 2, the row of `proto` 1.
pub const HELLO: [u8; 6] = [0, 0, 0, 2, 1, 1];
pub const WELCOME: [u8; 6] = [0, 0, 0, 2, 0x81, 1];

/// Far above the slowest test here (under three minutes on a loaded machine).
const WALL: Duration = Duration::from_secs(600);

/// Fails the process after [`WALL`] of real time, unless what it returns is dropped before. A link that spins inside one
/// poll never gives the paused clock or [`patiently`] a turn, so only another thread can end it. With `cargo test` that
/// ends the other tests of this binary too.
#[track_caller]
fn wall_clock() -> std::sync::mpsc::Sender<()> {
    let caller = std::panic::Location::caller();
    let (done, waits) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if waits.recv_timeout(WALL) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            // Not `eprintln!`: what the test harness captures is lost at the exit.
            let said = format!("the test at {caller} still runs after {WALL:?}: it hangs");
            std::io::stderr().write_all(said.as_bytes()).ok();
            std::process::exit(101);
        }
    });
    done
}

#[track_caller]
pub fn paused<T>(test: impl Future<Output = T>) -> T {
    let _done = wall_clock();
    let mut runtime = Builder::new_current_thread();
    let runtime = runtime.enable_time().start_paused(true).build();
    runtime.unwrap().block_on(test)
}

/// Waits for something that needs a real thread. The paused clock stands still. It fails after 30 real seconds.
#[track_caller]
pub fn patiently<T>(work: impl Future<Output = T>) -> impl Future<Output = T> {
    let caller = std::panic::Location::caller();
    async move {
        let late = RealInstant::now() + Duration::from_secs(30);
        let too_late = async {
            while RealInstant::now() < late {
                std::thread::yield_now();
                yield_now().await;
            }
        };
        select! {
            biased;
            done = work => done,
            () = too_late => panic!("nothing came, at {caller}"),
        }
    }
}

#[track_caller]
pub fn until(mut done: impl FnMut() -> bool) -> impl Future<Output = ()> {
    patiently(async move {
        while !done() {
            yield_now().await;
        }
    })
}

pub fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}

fn ids(id: u32) -> ([u8; 16], [u8; 16]) {
    let ids = [id, 0xa000_0000 | id].map(|id| id.to_be_bytes().repeat(4).try_into().unwrap());
    (ids[0], ids[1])
}

/// A good record, whole.
pub fn record(id: u32) -> Vec<u8> {
    frames(id, 20_000, 20_014)
}

/// A record that is cut behind its first piece, so its call into the store has begun.
pub fn cut(id: u32) -> Vec<u8> {
    frames(id, 70_000, 65_536)
}

/// A `Deliver`, and one piece.
fn frames(id: u32, seipd: u32, piece: usize) -> Vec<u8> {
    let (delivery_id, account) = ids(id);
    let mut routing = vec![1];
    routing.extend(account);
    routing.extend([0, 0, 7, 0x8a, 0x20, 2]);
    routing.extend(delivery_id);
    let deliver = EdgeToVault::Deliver(Deliver {
        delivery_id,
        account: Uuid(account),
        routing: &routing,
        seal_epoch: 1,
        lens: [3, 4, seipd, 7],
        edge_sig: [[0x55; 32]; 2],
    });
    let piece = vec![7; piece];
    let piece = EdgeToVault::DeliverPiece(DeliverPiece { bytes: &piece });
    let mut bytes = Vec::new();
    deliver.write(&mut bytes).unwrap();
    piece.write(&mut bytes).unwrap();
    bytes
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Said {
    Ack(u32),
    Nack(u32, u16),
    Pong,
}

/// The edge's end of a connection.
pub struct Edge {
    pub stream: DuplexStream,
    unread: Vec<u8>,
}

impl Edge {
    pub async fn say(&mut self, bytes: &[u8]) {
        patiently(self.stream.write_all(bytes)).await.unwrap();
    }

    /// The `Welcome`, byte for byte. No time passes.
    #[track_caller]
    pub fn welcome(&mut self) -> impl Future<Output = ()> {
        patiently(async {
            let mut welcome = [0; 6];
            self.stream.read_exact(&mut welcome).await.unwrap();
            assert_eq!(welcome, WELCOME);
        })
    }

    pub async fn greet(&mut self) {
        self.say(&HELLO).await;
        self.welcome().await;
    }

    /// The next answer or `Pong`. No time passes.
    #[track_caller]
    pub fn hear(&mut self) -> impl Future<Output = Said> {
        patiently(async {
            loop {
                let mut budget = Budget::new(LARGEST_FRAME);
                if let Some((frame, taken)) = VaultToEdge::read(&self.unread, &mut budget).unwrap()
                {
                    let id = |delivery_id: [u8; 16], account: Uuid| {
                        let id = u32::from_be_bytes(*delivery_id.first_chunk().unwrap());
                        assert_eq!((delivery_id, account.0), ids(id));
                        id
                    };
                    let said = match frame {
                        VaultToEdge::Ack(ack) => Said::Ack(id(ack.delivery_id, ack.account)),
                        VaultToEdge::Nack(nack) => {
                            Said::Nack(id(nack.delivery_id, nack.account), nack.code)
                        }
                        VaultToEdge::Pong => Said::Pong,
                        _ => panic!("no answer"),
                    };
                    self.unread.drain(..taken);
                    return said;
                }
                let read = self.stream.read_buf(&mut self.unread).await.unwrap();
                assert!(read > 0, "the link ended");
            }
        })
    }

    #[track_caller]
    pub fn only_pong(&mut self) -> impl Future<Output = ()> {
        let caller = std::panic::Location::caller();
        async move {
            self.say(&PING).await;
            assert_eq!(self.hear().await, Said::Pong, "at {caller}");
        }
    }

    /// Everything up to the close. Time passes until then.
    pub async fn rest(&mut self) -> Vec<u8> {
        let mut rest = std::mem::take(&mut self.unread);
        self.stream.read_to_end(&mut rest).await.unwrap();
        rest
    }

    /// It is closed, and nothing was said before.
    pub async fn nothing_more(&mut self) {
        assert_eq!(self.rest().await, [0; 0]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Did {
    Read,
    Wrote,
    Shut,
    Closed,
}

type Log = Arc<Mutex<Vec<(usize, Did)>>>;

/// The vault's end of a connection. It writes down what is done to it, with its number.
pub struct Watched {
    stream: DuplexStream,
    number: usize,
    log: Log,
    /// Its shutdown never returns.
    hangs: bool,
}

impl Watched {
    fn did(&self, did: Did) {
        self.log.lock().unwrap().push((self.number, did));
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.did(Did::Closed);
    }
}

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = Pin::new(&mut self.stream).poll_read(context, buffer);
        if read.is_ready() {
            self.did(Did::Read);
        }
        read
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.did(Did::Wrote);
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.did(Did::Shut);
        if self.hangs {
            return Poll::Pending;
        }
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// A connection for the stand-in of TLS: how long that takes, and which edge it finds.
pub struct Raw {
    stream: Watched,
    takes: Duration,
    edge: Option<usize>,
}

struct Socket(tokio::sync::Mutex<mpsc::UnboundedReceiver<Raw>>);

impl Listen for Socket {
    type Raw = Raw;
    type Stream = Watched;

    async fn accept(&self) -> Raw {
        match self.0.lock().await.recv().await {
            Some(raw) => raw,
            None => std::future::pending().await,
        }
    }

    async fn secure(&self, raw: Raw) -> Option<(Watched, usize)> {
        sleep(raw.takes).await;
        Some((raw.stream, raw.edge?))
    }
}

struct Nobody;

/// The links of `Own`, as they start and end, in their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Life {
    Started(usize),
    Dropped(usize),
}

/// What the vault has of its own, for all links. The objects are numbered from 0.
#[derive(Default)]
pub struct Mine {
    pub state: Mutex<Holding>,
    given: Notify,
}

#[derive(Default)]
pub struct Holding {
    pub bytes: Option<Vec<u8>>,
    /// The bytes are a `Directory`, not a `KeyBundle`.
    pub directory: bool,
    /// `ask` does not return.
    pub ask_hangs: bool,
    pub lives: Vec<Life>,
    /// The number of the object that was asked, and of the one whose bytes were written.
    pub asked: Vec<usize>,
    pub written: Vec<usize>,
    /// The link of each frame of outgoing mail that was heard.
    pub heard: Vec<usize>,
}

impl Mine {
    pub fn has(&self, bytes: &[u8]) {
        self.give(bytes, false);
    }

    pub fn has_directory(&self, bytes: &[u8]) {
        self.give(bytes, true);
    }

    fn give(&self, bytes: &[u8], directory: bool) {
        let mut state = self.state.lock().unwrap();
        state.bytes = Some(bytes.to_vec());
        state.directory = directory;
        self.given.notify_waiters();
    }

    pub fn lives(&self) -> Vec<Life> {
        self.state.lock().unwrap().lives.clone()
    }
}

pub struct Object {
    mine: Arc<Mine>,
    number: usize,
}

impl Drop for Object {
    fn drop(&mut self) {
        let dropped = Life::Dropped(self.number);
        self.mine.state.lock().unwrap().lives.push(dropped);
    }
}

/// `Mine`, shared with the test.
struct Shared(Arc<Mine>);

impl Own for Shared {
    type Link = Object;

    fn start(&self, _: usize) -> Object {
        let mut state = self.0.state.lock().unwrap();
        let started = |life: &&Life| matches!(life, Life::Started(_));
        let number = state.lives.iter().filter(started).count();
        state.lives.push(Life::Started(number));
        Object {
            mine: Arc::clone(&self.0),
            number,
        }
    }
}

impl OwnLink for Object {
    async fn ready(&self) {
        loop {
            let given = self.mine.given.notified();
            if self.mine.state.lock().unwrap().bytes.is_some() {
                return;
            }
            given.await;
        }
    }

    fn ask(&self) -> impl Future<Output = Option<OwnFrame>> + Send {
        let mut state = self.mine.state.lock().unwrap();
        state.asked.push(self.number);
        let answer = (!state.ask_hangs).then(|| state.bytes.clone());
        let directory = state.directory;
        async move {
            match answer {
                Some(answer) => answer.map(|bytes| {
                    if directory {
                        OwnFrame::Directory(Zeroizing::new(bytes))
                    } else {
                        OwnFrame::KeyBundle(bytes)
                    }
                }),
                None => std::future::pending().await,
            }
        }
    }

    fn heard(&self, _: OutSaid) -> bool {
        self.mine.state.lock().unwrap().heard.push(self.number);
        true
    }

    fn written(&self) {
        let mut state = self.mine.state.lock().unwrap();
        state.written.push(self.number);
        state.bytes = None;
    }
}

impl Port for Nobody {
    fn submission_key(&self, _: &[u8]) {}
    fn audit_head(&self, _: AuditHead) {}
}

/// Counts a thread when it ends: after the job of `Work`, whose last act is to give the place back.
struct OnEnd(Arc<AtomicUsize>);

impl Drop for OnEnd {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

thread_local! {
    static ON_END: RefCell<Option<OnEnd>> = const { RefCell::new(None) };
}

/// A store in memory, in which every commit hangs while `hangs`.
#[derive(Default)]
pub struct Disk {
    state: Mutex<Commits>,
    moved: Condvar,
    ended_threads: Arc<AtomicUsize>,
}

#[derive(Default)]
struct Commits {
    hangs: bool,
    /// This many may go although it hangs.
    let_go: usize,
    running: usize,
    most: usize,
    hanging: usize,
    stored: Vec<u32>,
}

impl Disk {
    pub fn hang(&self) {
        self.state.lock().unwrap().hangs = true;
    }

    pub fn go_on(&self) {
        self.state.lock().unwrap().hangs = false;
        self.moved.notify_all();
    }

    pub fn let_one_go(&self) {
        self.state.lock().unwrap().let_go += 1;
        self.moved.notify_all();
    }

    #[track_caller]
    pub fn hanging(&self, count: usize) -> impl Future<Output = ()> {
        until(move || self.state.lock().unwrap().hanging == count)
    }

    #[track_caller]
    pub fn running(&self, count: usize) -> impl Future<Output = ()> {
        until(move || self.state.lock().unwrap().running == count)
    }

    /// In the order of their ids.
    pub fn stored(&self) -> Vec<u32> {
        let mut stored = self.state.lock().unwrap().stored.clone();
        stored.sort_unstable();
        stored
    }

    /// How many threads that called the store have ended.
    pub fn ended_threads(&self) -> usize {
        self.ended_threads.load(Ordering::SeqCst)
    }

    /// The most calls that ran at once.
    pub fn most(&self) -> usize {
        self.state.lock().unwrap().most
    }
}

impl Take for Disk {
    fn take(&self, record: &Checked, _: &[u8], _: &[u8], body: &mut dyn Read) -> Outcome {
        ON_END.set(Some(OnEnd(Arc::clone(&self.ended_threads))));
        let mut state = self.state.lock().unwrap();
        state.running += 1;
        state.most = state.most.max(state.running);
        drop(state);
        let whole = body.read_to_end(&mut Vec::new()).is_ok();
        let mut state = self.state.lock().unwrap();
        state.hanging += 1;
        while whole && state.hangs && state.let_go == 0 {
            state = self.moved.wait(state).unwrap();
        }
        state.let_go = state.let_go.saturating_sub(1);
        state.hanging -= 1;
        state.running -= 1;
        if !whole {
            return Outcome::Refused(Why::TryAgain);
        }
        let id = u32::from_be_bytes(*record.delivery_id().first_chunk().unwrap());
        if !state.stored.contains(&id) {
            state.stored.push(id);
        }
        Outcome::Stored
    }
}

/// A running vault. Its links end with it.
pub struct Vault {
    socket: mpsc::UnboundedSender<Raw>,
    connections: usize,
    log: Log,
    /// The shutdown of the next connections never returns.
    pub shutdown_hangs: bool,
    pub disk: Arc<Disk>,
    pub migration: watch::Sender<bool>,
    notices: Arc<Mutex<Vec<LinksNotice>>>,
    pub mine: Arc<Mine>,
    pub running: JoinHandle<()>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        // The threads of a failed test, too.
        self.disk.go_on();
        self.running.abort();
    }
}

impl Vault {
    pub fn new(edges: usize, terms: Terms) -> Self {
        let (socket, connections) = mpsc::unbounded_channel();
        let disk = Arc::<Disk>::default();
        let migration = watch::Sender::new(false);
        let notices = Arc::<Mutex<Vec<_>>>::default();
        let mine = Arc::<Mine>::default();
        let own = Shared(Arc::clone(&mine));
        let (take, runs, told) = (
            Arc::clone(&disk),
            migration.subscribe(),
            Arc::clone(&notices),
        );
        let running = tokio::spawn(async move {
            let socket = Socket(tokio::sync::Mutex::new(connections));
            let notice = |notice| told.lock().unwrap().push(notice);
            let mut links = Links::new(edges);
            match links
                .serve(&socket, &take, &Nobody, &own, &notice, &runs, terms)
                .await {}
        });
        Self {
            socket,
            connections: 0,
            log: Arc::default(),
            shutdown_hangs: false,
            disk,
            migration,
            notices,
            mine,
            running,
        }
    }

    /// The next connection. Its number counts from 0.
    pub fn connect_over(&mut self, pipe: usize, edge: Option<usize>, takes: Duration) -> Edge {
        let (stream, vault) = duplex(pipe);
        let stream_of_vault = Watched {
            stream: vault,
            number: self.connections,
            log: Arc::clone(&self.log),
            hangs: self.shutdown_hangs,
        };
        self.connections += 1;
        let raw = Raw {
            stream: stream_of_vault,
            takes,
            edge,
        };
        assert!(self.socket.send(raw).is_ok(), "the vault runs");
        let unread = Vec::new();
        Edge { stream, unread }
    }

    pub fn connect(&mut self, edge: usize) -> Edge {
        self.connect_over(PIPE, Some(edge), Duration::ZERO)
    }

    /// A link that is up.
    #[track_caller]
    pub fn link(&mut self, edge: usize) -> impl Future<Output = Edge> {
        let mut link = self.connect(edge);
        async {
            link.greet().await;
            link
        }
    }

    pub fn notices(&self) -> Vec<LinksNotice> {
        self.notices.lock().unwrap().clone()
    }

    pub fn log(&self) -> Vec<(usize, Did)> {
        self.log.lock().unwrap().clone()
    }

    /// What was done to one connection.
    pub fn did(&self, number: usize) -> Vec<Did> {
        let of = |(of, did)| (of == number).then_some(did);
        self.log().into_iter().filter_map(of).collect()
    }

    pub fn open(&self) -> usize {
        let closed = |(_, did): &(usize, Did)| *did == Did::Closed;
        self.connections - self.log().iter().filter(|did| closed(did)).count()
    }
}
