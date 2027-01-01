#![forbid(unsafe_code)]
//! The loop of one link (card T17b3), against a hand-written edge, on tokio's paused clock. The two stores here are
//! stand-ins that work on real threads: these tests are about answers and times, and say nothing on storage.
//!
//! A paused clock jumps to the next timer as soon as nothing else runs, and it does not see those threads. So a test
//! waits for one with [`patiently`], in which the clock stands still, and lets time pass with `sleep`.

// `cfg(test)` is always on here. Clippy allows `unwrap` in a helper only where it sees that.
#[cfg(test)]
mod answers;
#[cfg(test)]
mod directory;
#[cfg(test)]
mod life;
#[cfg(test)]
mod migration;
#[cfg(test)]
mod order;
#[cfg(test)]
mod out;
#[cfg(test)]
mod own;
#[cfg(test)]
mod pair;

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant as RealInstant};

use inkfold_evp::{
    AuditHead, Budget, Deliver, DeliverPiece, EdgeToVault, FRAME, LARGEST_FRAME, SILENT, Uuid,
    VaultToEdge,
};
use inkfold_ingest::{
    Checked, End, Notice, OutSaid, Outcome, OwnFrame, OwnLink, Port, Take, Times, Why, Work, serve,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex};
use tokio::runtime::Builder;
use tokio::select;
use tokio::sync::Notify;
use tokio::sync::watch;
use tokio::task::{JoinHandle, yield_now};
use tokio::time::sleep;
use zeroize::Zeroizing;

const REAL: Times = Times {
    silent: SILENT,
    frame: FRAME,
};
/// Room for the largest record here.
const PIPE: usize = 1 << 21;
const PING: [u8; 5] = [0, 0, 0, 1, 6];
const STOP: [u8; 5] = [0, 0, 0, 1, 8];
/// The largest piece.
const PIECE: usize = 65_536;

/// Runs a test on a clock that moves only while everything waits.
/// Far above the slowest test here (under a minute on a loaded machine).
const WALL: Duration = Duration::from_secs(300);

/// Fails the process after [`WALL`] of real time, unless what it returns is dropped before. A link that spins inside one
/// poll never gives the paused clock or [`patiently`] a turn, so only another thread can end it. With `cargo test` that
/// ends the other tests of this binary too.
#[cfg(test)]
#[track_caller]
fn wall_clock() -> mpsc::Sender<()> {
    let caller = std::panic::Location::caller();
    let (done, waits) = mpsc::channel();
    std::thread::spawn(move || {
        if waits.recv_timeout(WALL) == Err(mpsc::RecvTimeoutError::Timeout) {
            // Not `eprintln!`: what the test harness captures is lost at the exit.
            let said = format!("the test at {caller} still runs after {WALL:?}: it hangs");
            std::io::stderr().write_all(said.as_bytes()).ok();
            std::process::exit(101);
        }
    });
    done
}

#[cfg(test)]
#[track_caller]
fn paused<T>(test: impl Future<Output = T>) -> T {
    let _done = wall_clock();
    let mut runtime = Builder::new_current_thread();
    let runtime = runtime.enable_time().start_paused(true).build();
    runtime.unwrap().block_on(test)
}

/// Waits for something that needs a real thread. The paused clock stands still. It fails after 30 real seconds.
#[track_caller]
fn patiently<T>(work: impl Future<Output = T>) -> impl Future<Output = T> {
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

async fn until(mut done: impl FnMut() -> bool) {
    patiently(async {
        while !done() {
            yield_now().await;
        }
    })
    .await;
}

fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}

/// Two ids that differ, made of one number.
fn ids(id: u8) -> ([u8; 16], [u8; 16]) {
    ([id; 16], [0xa0 | id; 16])
}

/// The routing record 1 of SCR-047 with other ids.
fn routing(delivery_id: [u8; 16], account: [u8; 16]) -> [u8; 39] {
    let mut routing = [0; 39];
    routing[0] = 1;
    routing[1..17].copy_from_slice(&account);
    routing[17..23].copy_from_slice(&[0, 0, 7, 0x8a, 0x20, 2]);
    routing[23..].copy_from_slice(&delivery_id);
    routing
}

#[cfg(test)]
fn bytes(frame: &EdgeToVault<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    frame.write(&mut bytes).unwrap();
    bytes
}

/// A `Deliver` with these ids beside `routing`.
fn deliver(ids: ([u8; 16], [u8; 16]), routing: &[u8], lens: [u32; 4]) -> Vec<u8> {
    bytes(&EdgeToVault::Deliver(Deliver {
        delivery_id: ids.0,
        account: Uuid(ids.1),
        routing,
        seal_epoch: 16_909_060,
        lens,
        edge_sig: [[0x55; 32]; 2],
    }))
}

/// All frames of a good record: its `Deliver`, then its pieces.
fn record(id: u8, lens: [u32; 4]) -> Vec<Vec<u8>> {
    let (delivery_id, account) = ids(id);
    let begins = deliver(ids(id), &routing(delivery_id, account), lens);
    let mut frames = vec![begins];
    let body = vec![id; lens.iter().sum::<u32>() as usize];
    for bytes in body.chunks(PIECE) {
        frames.push(self::bytes(&EdgeToVault::DeliverPiece(DeliverPiece {
            bytes,
        })));
    }
    frames
}

/// What the vault said, with the id of [`ids`]. A `Nack` has its code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    Ack(u8),
    Nack(u8, u16),
    Pong,
    /// A `KeyBundle`, by the first of its bytes.
    Own(u8),
    /// A `Directory`, by the first of its bytes.
    Directory(u8),
}

/// The edge's end of a link.
struct Edge<S = DuplexStream> {
    stream: S,
    unread: Vec<u8>,
}

#[cfg(test)]
impl<S: AsyncRead + AsyncWrite + Unpin> Edge<S> {
    fn new(stream: S) -> Self {
        let unread = Vec::new();
        Self { stream, unread }
    }

    async fn say(&mut self, bytes: &[u8]) {
        patiently(self.stream.write_all(bytes)).await.unwrap();
    }

    /// The next answer or `Pong`. No time passes.
    async fn hear(&mut self) -> Said {
        patiently(self.hear_or_end()).await.expect("the link ended")
    }

    /// `None` if the vault closed. Time passes if nothing comes.
    async fn hear_or_end(&mut self) -> Option<Said> {
        loop {
            let mut budget = Budget::new(LARGEST_FRAME);
            let read = VaultToEdge::read(&self.unread, &mut budget).unwrap();
            if let Some((frame, taken)) = read {
                let id = |delivery_id: [u8; 16], account: Uuid| {
                    assert_eq!((delivery_id, account.0), ids(delivery_id[0]));
                    delivery_id[0]
                };
                let said = match frame {
                    VaultToEdge::Ack(ack) => Said::Ack(id(ack.delivery_id, ack.account)),
                    VaultToEdge::Nack(nack) => {
                        assert_eq!(nack.retry_after_s, 0);
                        Said::Nack(id(nack.delivery_id, nack.account), nack.code)
                    }
                    VaultToEdge::Pong => Said::Pong,
                    VaultToEdge::KeyBundle(bundle) => Said::Own(bundle.signed[0]),
                    VaultToEdge::Directory(directory) => Said::Directory(directory.signed[0]),
                    VaultToEdge::Welcome(_)
                    | VaultToEdge::DeviceList(_)
                    | VaultToEdge::Submit(_)
                    | VaultToEdge::SubmitPiece(_)
                    | VaultToEdge::SubmitStop
                    | VaultToEdge::OutDone(_) => panic!("not its task"),
                };
                self.unread.drain(..taken);
                return Some(said);
            }
            if self.stream.read_buf(&mut self.unread).await.unwrap() == 0 {
                assert!(self.unread.is_empty(), "half a frame");
                return None;
            }
        }
    }

    /// Asks for a `Pong`, which must be the next frame: nothing else was said, or is said now. An answer that was
    /// queued before would come first.
    async fn only_pong(&mut self) {
        self.say(&PING).await;
        assert_eq!(self.hear().await, Said::Pong);
    }
}

/// What the vault has of its own. It never has anything, unless a test gives it a frame.
#[derive(Default)]
struct Says {
    state: Mutex<Saying>,
    given: Notify,
}

#[derive(Default)]
struct Saying {
    bytes: Option<Vec<u8>>,
    /// The bytes are a `Directory`, not a `KeyBundle`.
    directory: bool,
    /// The answer is no, and then there is nothing.
    no: bool,
    /// The bytes stay after they were written.
    for_ever: bool,
    /// How long the question takes.
    takes: Duration,
    asked: usize,
    written: usize,
    /// How many frames of outgoing mail it got.
    heard: usize,
}

#[cfg(test)]
impl Says {
    fn set<R>(&self, change: impl FnOnce(&mut Saying) -> R) -> R {
        let changed = change(&mut self.state.lock().unwrap());
        self.given.notify_one();
        changed
    }

    /// There is something to say from now on.
    fn has(&self, bytes: &[u8]) {
        self.give(bytes, false);
    }

    fn has_directory(&self, bytes: &[u8]) {
        self.give(bytes, true);
    }

    fn give(&self, bytes: &[u8], directory: bool) {
        self.set(|state| {
            state.bytes = Some(bytes.to_vec());
            state.directory = directory;
        });
    }

    fn asked(&self) -> usize {
        self.state.lock().unwrap().asked
    }

    fn written(&self) -> usize {
        self.state.lock().unwrap().written
    }
}

#[cfg(test)]
impl OwnLink for Says {
    async fn ready(&self) {
        while self.state.lock().unwrap().bytes.is_none() {
            self.given.notified().await;
        }
    }

    async fn ask(&self) -> Option<OwnFrame> {
        // What it will say is fixed when it is asked.
        let (answer, directory, takes) = self.set(|state| {
            state.asked += 1;
            if state.no {
                state.bytes = None;
            }
            (state.bytes.clone(), state.directory, state.takes)
        });
        sleep(takes).await;
        answer.map(|bytes| {
            if directory {
                OwnFrame::Directory(Zeroizing::new(bytes))
            } else {
                OwnFrame::KeyBundle(bytes)
            }
        })
    }

    fn heard(&self, _: OutSaid) -> bool {
        self.state.lock().unwrap().heard += 1;
        true
    }

    fn written(&self) {
        self.set(|state| {
            state.written += 1;
            if !state.for_ever {
                state.bytes = None;
            }
        });
    }
}

/// What outlives a link.
struct Vault<T> {
    work: Arc<Work>,
    take: Arc<T>,
    port: Arc<Counts>,
    own: Arc<Says>,
    notices: Arc<Mutex<Vec<Notice>>>,
    migration: watch::Sender<bool>,
}

/// Remembers what it got.
#[derive(Default)]
struct Counts {
    keys: Mutex<Vec<Vec<u8>>>,
    heads: Mutex<Vec<u64>>,
    /// Begins a migration in the call for a key: in the middle of what was read at once.
    begins: Mutex<Option<watch::Sender<bool>>>,
}

#[cfg(test)]
impl Port for Counts {
    fn submission_key(&self, signed: &[u8]) {
        self.keys.lock().unwrap().push(signed.to_vec());
        if let Some(migration) = &*self.begins.lock().unwrap() {
            migration.send_replace(true);
        }
    }

    fn audit_head(&self, head: AuditHead) {
        self.heads.lock().unwrap().push(head.seq);
    }
}

#[cfg(test)]
impl<T: Take> Vault<T> {
    fn new(take: Arc<T>) -> Self {
        Self {
            work: Arc::default(),
            take,
            port: Arc::default(),
            own: Arc::default(),
            notices: Arc::default(),
            migration: watch::Sender::new(false),
        }
    }

    /// One link, which the caller polls.
    fn serve(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        times: Times,
    ) -> impl Future<Output = End> + Send + 'static {
        let (work, take) = (Arc::clone(&self.work), Arc::clone(&self.take));
        let (port, notices) = (Arc::clone(&self.port), Arc::clone(&self.notices));
        let migration = self.migration.subscribe();
        let own = Arc::clone(&self.own);
        async move {
            let notice = |notice| notices.lock().unwrap().push(notice);
            serve(
                stream, &work, &take, &*port, &*own, &notice, migration, times,
            )
            .await
        }
    }

    fn link_over(&self, pipe: usize, times: Times) -> (Edge, JoinHandle<End>) {
        let (edge, vault) = duplex(pipe);
        (Edge::new(edge), tokio::spawn(self.serve(vault, times)))
    }

    fn link(&self) -> (Edge, JoinHandle<End>) {
        self.link_over(PIPE, REAL)
    }

    fn notices(&self) -> Vec<Notice> {
        self.notices.lock().unwrap().clone()
    }

    /// Waits until every call has ended and its outcome is told. A place is free before that, and holds `work` until
    /// after it. Beside the places, `work` and `port` are held by this and by each link alike.
    // shortcut: a link that clones the port and only borrows the work is not counted; a test of that shape must not call idle()
    async fn idle(&self) {
        until(|| {
            self.work.taken() == 0 && Arc::strong_count(&self.work) == Arc::strong_count(&self.port)
        })
        .await;
    }
}

/// How a link ended. No time passes.
#[cfg(test)]
#[track_caller]
fn end(link: JoinHandle<End>) -> impl Future<Output = End> {
    let link = patiently(link);
    async { link.await.unwrap() }
}

/// A store in memory. It knows what it has, and else reads the whole body.
#[derive(Default)]
struct Shelf {
    stored: Mutex<Vec<u8>>,
    full: AtomicBool,
}

#[cfg(test)]
impl Take for Shelf {
    fn take(&self, record: &Checked, _: &[u8], _: &[u8], body: &mut dyn Read) -> Outcome {
        let id = record.delivery_id()[0];
        if self.stored.lock().unwrap().contains(&id) {
            return Outcome::Stored;
        }
        if self.full.load(Ordering::SeqCst) {
            return Outcome::Refused(Why::MailboxFull);
        }
        let mut seipd = Vec::new();
        if body.read_to_end(&mut seipd).is_err() {
            return Outcome::Refused(Why::TryAgain);
        }
        assert_eq!(seipd.len(), record.seipd_len() as usize);
        self.stored.lock().unwrap().push(id);
        Outcome::Stored
    }
}

#[cfg(test)]
impl Shelf {
    fn stored(&self) -> Vec<u8> {
        self.stored.lock().unwrap().clone()
    }
}

/// A store in which every call hangs until the test answers it.
struct Hangs(Mutex<mpsc::Sender<Hanging>>);

struct Hanging {
    id: u8,
    /// The outcome, and whether to read the body before it is given.
    answer: mpsc::Sender<(Outcome, bool)>,
}

#[cfg(test)]
impl Take for Hangs {
    fn take(&self, record: &Checked, _: &[u8], _: &[u8], body: &mut dyn Read) -> Outcome {
        let (answer, answered) = mpsc::channel();
        let id = record.delivery_id()[0];
        // A test that has ended waits for nobody.
        self.0.lock().unwrap().send(Hanging { id, answer }).ok();
        let Ok((outcome, reads)) = answered.recv() else {
            return Outcome::Refused(Why::TryAgain);
        };
        if reads {
            body.read_to_end(&mut Vec::new()).ok();
        }
        outcome
    }
}

#[cfg(test)]
impl Hanging {
    fn reads_and_says(&self, outcome: Outcome) {
        self.answer.send((outcome, true)).unwrap();
    }

    fn says(&self, outcome: Outcome) {
        self.answer.send((outcome, false)).unwrap();
    }
}

#[cfg(test)]
fn hangs() -> (Vault<Hangs>, mpsc::Receiver<Hanging>) {
    let (report, calls) = mpsc::channel();
    (Vault::new(Arc::new(Hangs(Mutex::new(report)))), calls)
}

/// The next call into the store, which must be for this record.
#[cfg(test)]
async fn call(calls: &mpsc::Receiver<Hanging>, id: u8) -> Hanging {
    let mut call = None;
    until(|| {
        call = calls.try_recv().ok();
        call.is_some()
    })
    .await;
    let call = call.unwrap();
    assert_eq!(call.id, id);
    call
}
