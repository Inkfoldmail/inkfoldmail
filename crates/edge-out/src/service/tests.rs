use std::cell::RefCell;
use std::fmt::{Debug, Display};
use std::fs;
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use inkfold_evp::{OutCode, OutDone, Submit, SubmitPiece, Uuid};
use inkfold_mta::queue::{End, Fact, Outcome, Report};
use inkfold_mta::store::{self, Id, Limits, Line, Parcel, create};
use tokio::io::{DuplexStream, ReadBuf};
use tokio::sync::Mutex as Async;
use tokio::task::yield_now;
use tokio::time::advance;

use super::*;
use crate::accept::Judged;

const NOW: u64 = 1_798_761_600;
const SIZE: u32 = 6;
const LIMITS: Limits = Limits {
    parcel_bytes: 200_000,
    account_parcel_bytes: 200_000,
    account_journals: 100,
    journal_bytes: 1_000_000,
    entries: 600,
    lines: 100,
};
const ACCOUNT: [u8; 16] = [0xa5; 16];
/// The submission at whose key the port panics.
const PANICS: u8 = 99;

/// A new store in a temporary directory, which is removed at the end.
struct Root(PathBuf);

impl Root {
    fn new(test: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("inkfold-t24c2-{}-{test}", std::process::id()));
        fs::remove_dir_all(&root).ok();
        fs::create_dir(&root).unwrap();
        create(&root, [7; 16]).unwrap();
        Self(root)
    }

    fn files(&self, dir: &str) -> usize {
        fs::read_dir(self.0.join(dir)).unwrap().count()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the ports saw, and the gate at which the checks wait.
#[derive(Default)]
struct Seen {
    /// The key id of each `Submit` that the keys were asked for, by its first byte.
    asked: Mutex<Vec<u8>>,
    shut: Mutex<bool>,
    opened: Condvar,
    judging: AtomicUsize,
}

impl Seen {
    fn shut(&self) {
        *lock(&self.shut) = true;
    }

    fn open(&self) {
        *lock(&self.shut) = false;
        self.opened.notify_all();
    }
}

struct FakeKeys(Arc<Seen>);

impl Keys for FakeKeys {
    fn ends(&self, key_id: &[u8; 32]) -> Option<u64> {
        assert_ne!(key_id[0], PANICS, "a port that panics");
        lock(&self.0.asked).push(key_id[0]);
        Some(NOW + 86_400)
    }
}

struct NoWait;

impl Daily for NoWait {
    fn wait(&self, _: &[u8; 16], _: u64) -> Option<u64> {
        None
    }
}

struct Gate(Arc<Seen>);

impl Checks for Gate {
    fn judge(&self, _: &store::Submit, _: Parcel<'_>, _: u64) -> Judged {
        self.0.judging.fetch_add(1, Ordering::SeqCst);
        let mut shut = lock(&self.0.shut);
        while *shut {
            shut = self
                .0
                .opened
                .wait(shut)
                .unwrap_or_else(PoisonError::into_inner);
        }
        Judged::Fits { recipients: 2 }
    }
}

/// Holds the writes of `edge-out` back, as a peer does that takes nothing.
#[derive(Default)]
struct Stall {
    stalled: Mutex<bool>,
    waker: Mutex<Option<Waker>>,
    broken: AtomicBool,
}

impl Stall {
    fn set(&self, stalled: bool) {
        *lock(&self.stalled) = stalled;
        if let Some(waker) = lock(&self.waker).take() {
            waker.wake();
        }
    }
}

/// The end of a connection at `edge-out`, which counts the bytes that were read from it.
struct Counted(DuplexStream, Arc<AtomicUsize>, Arc<Stall>);

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        into: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = into.filled().len();
        let poll = Pin::new(&mut self.0).poll_read(context, into);
        self.1
            .fetch_add(into.filled().len() - before, Ordering::SeqCst);
        poll
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.2.broken.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if *lock(&self.2.stalled) {
            *lock(&self.2.waker) = Some(context.waker().clone());
            return Poll::Pending;
        }
        Pin::new(&mut self.0).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(context)
    }
}

#[derive(Debug, PartialEq)]
enum Told {
    Connected,
    Closed,
    Accepted(u8, u64),
}

/// Holds the paused clock still while the deciding thread works: time passes only by `advance`.
struct Still(#[allow(dead_code)] std::sync::mpsc::Sender<()>);

impl Still {
    fn new() -> Self {
        let (keep, waiting) = std::sync::mpsc::channel::<()>();
        drop(tokio::task::spawn_blocking(move || waiting.recv()));
        Self(keep)
    }
}

/// `future`, or a panic after 20 seconds of the real clock, which the paused one cannot give.
async fn soon<T>(future: impl Future<Output = T>) -> T {
    let began = std::time::Instant::now();
    let mut future = pin!(future);
    loop {
        tokio::select! {
            biased;
            out = &mut future => return out,
            () = yield_now() => assert!(began.elapsed().as_secs() < 20, "nothing came"),
        }
    }
}

async fn until(mut holds: impl FnMut() -> bool) {
    soon(async {
        while !holds() {
            yield_now().await;
        }
    })
    .await;
}

/// Lets every task run that can.
async fn settle() {
    for _ in 0..200 {
        yield_now().await;
    }
}

struct World {
    root: Root,
    store: Arc<Store>,
    seen: Arc<Seen>,
    now: Arc<AtomicU64>,
    ended: Arc<Notify>,
    dial: UnboundedSender<Counted>,
    dialled: Async<UnboundedReceiver<Counted>>,
    told: RefCell<Vec<Told>>,
    read: Arc<AtomicUsize>,
    stall: Arc<Stall>,
    /// The calls of `now`: one for each frame that is handled and for each job that looks at the store.
    looks: Arc<AtomicUsize>,
}

impl World {
    fn new(test: &str) -> Self {
        let root = Root::new(test);
        let store = Arc::new(Store::open(&root.0, LIMITS, NOW).unwrap().0);
        let (dial, dialled) = unbounded_channel();
        Self {
            root,
            store,
            seen: Arc::default(),
            now: Arc::new(AtomicU64::new(NOW)),
            ended: Arc::default(),
            dial,
            dialled: Async::new(dialled),
            told: RefCell::default(),
            read: Arc::default(),
            stall: Arc::default(),
            looks: Arc::default(),
        }
    }

    fn ports(&self) -> Ports {
        Ports {
            keys: Box::new(FakeKeys(Arc::clone(&self.seen))),
            daily: Box::new(NoWait),
            checks: Box::new(Gate(Arc::clone(&self.seen))),
        }
    }

    fn looks(&self) -> usize {
        self.looks.load(Ordering::SeqCst)
    }

    async fn serve(&self) -> Ended {
        let (now, looks) = (Arc::clone(&self.now), Arc::clone(&self.looks));
        serve(
            Arc::clone(&self.store),
            self.ports(),
            async || {
                let next = self.dialled.lock().await.recv().await;
                next.ok_or_else(|| io::Error::other("no more"))
            },
            move || {
                looks.fetch_add(1, Ordering::SeqCst);
                now.load(Ordering::SeqCst)
            },
            Arc::clone(&self.ended),
            |event| {
                self.told.borrow_mut().push(match event {
                    Event::Connected => Told::Connected,
                    Event::Closed => Told::Closed,
                    Event::Accepted(taken) => Told::Accepted(taken.id.submission[0], taken.number),
                });
            },
        )
        .await
    }

    /// `script` beside the service, which must not end.
    async fn run(&self, script: impl Future<Output = ()>) {
        let _still = Still::new();
        tokio::select! {
            _ = self.serve() => panic!("the service ended"),
            () = script => {}
        }
    }

    /// A new connection for the service: the end of `edge-spool`.
    fn vault(&self) -> Vault {
        let (here, there) = tokio::io::duplex(1 << 20);
        let there = Counted(there, Arc::clone(&self.read), Arc::clone(&self.stall));
        assert!(self.dial.send(there).is_ok());
        Vault(here)
    }

    /// Closes `vault`, and gives the end of the next connection, 5 s after the service saw the close.
    async fn again(&self, vault: Vault) -> Vault {
        let before = self.closed();
        drop(vault);
        until(|| self.closed() > before).await;
        let next = self.vault();
        settle().await;
        advance(RECONNECT).await;
        next
    }

    fn closed(&self) -> usize {
        let told = self.told.borrow();
        told.iter().filter(|told| **told == Told::Closed).count()
    }

    /// What the sender will write for a message with two recipients.
    fn end(&self, n: u8, end: End) {
        let result = match end {
            End::Delivered => Some(Outcome::Delivered(250)),
            End::Undelivered => Some(Outcome::Failed(Some(550))),
            End::Lost => None,
        };
        let mut facts = Vec::new();
        if let Some(result) = result {
            facts.push(Fact::Attempted {
                ended: Duration::from_secs(1),
                results: vec![(0, result), (1, result)],
            });
        }
        if end == End::Undelivered {
            let report = Report::Bounce(vec![0, 1]);
            facts.push(Fact::Reserved {
                id: [3; 16],
                report,
            });
            facts.push(Fact::Stored([3; 16]));
        }
        facts.push(Fact::Ended(end));
        for fact in facts {
            self.store.append(&id(n), &Line::Fact(fact)).unwrap();
        }
    }
}

fn id(n: u8) -> Id {
    Id {
        submission: [n; 16],
        account: ACCOUNT,
    }
}

/// The key id is the number too.
fn submit(n: u8) -> VaultToEdge<'static> {
    VaultToEdge::Submit(Submit {
        submission_id: [n; 16],
        account: Uuid(ACCOUNT),
        key_id: [n; 32],
        size: SIZE,
        ask: 1,
    })
}

fn piece(bytes: &[u8]) -> VaultToEdge<'_> {
    VaultToEdge::SubmitPiece(SubmitPiece { bytes })
}

fn done(n: u8) -> VaultToEdge<'static> {
    VaultToEdge::OutDone(OutDone {
        submission_id: [n; 16],
        account: Uuid(ACCOUNT),
    })
}

fn bytes_of(frame: &VaultToEdge<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    frame.write(&mut bytes).unwrap();
    bytes
}

/// What `edge-out` says, as a value that can be compared and shown.
#[derive(Debug, PartialEq)]
enum Heard {
    Store(u64),
    Send(u8),
    Later(u8, u64),
    Accepted(u8, u64),
    Delivered(u8),
    Lost(u8),
    Closed,
}

struct Vault(DuplexStream);

impl Vault {
    async fn send(&mut self, frame: &VaultToEdge<'_>) {
        self.0.write_all(&bytes_of(frame)).await.unwrap();
    }

    async fn hear(&mut self) -> Heard {
        soon(async {
            let mut frame = vec![0; 4];
            if self.0.read_exact(&mut frame).await.is_err() {
                return Heard::Closed;
            }
            let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
            frame.resize(4 + usize::try_from(len).unwrap(), 0);
            self.0.read_exact(&mut frame[4..]).await.unwrap();
            match EdgeToVault::read(&frame, &mut Budget::new(FRAME)) {
                Ok(Some((EdgeToVault::OutStore(hello), _))) => {
                    assert_eq!(hello.store, [7; 16]);
                    Heard::Store(hello.accepted)
                }
                Ok(Some((EdgeToVault::OutStatus(status), _))) => {
                    let n = status.submission_id[0];
                    match status.code {
                        OutCode::Send(1) => Heard::Send(n),
                        OutCode::Later(seconds) => Heard::Later(n, seconds),
                        OutCode::Accepted(number) => Heard::Accepted(n, number),
                        OutCode::Delivered => Heard::Delivered(n),
                        OutCode::Lost => Heard::Lost(n),
                        _ => panic!("another code"),
                    }
                }
                _ => panic!("no frame of edge-out"),
            }
        })
        .await
    }

    /// Nothing is there to be read, after every task has had its turns.
    async fn is_quiet(&mut self) -> bool {
        settle().await;
        let mut byte = [0];
        tokio::select! {
            biased;
            _ = self.0.read(&mut byte) => false,
            () = yield_now() => true,
        }
    }

    /// Submission `n`, whole.
    async fn take(&mut self, n: u8, number: u64) {
        self.send(&submit(n)).await;
        assert_eq!(self.hear().await, Heard::Send(n));
        self.send(&piece(b"sealed")).await;
        assert_eq!(self.hear().await, Heard::Accepted(n, number));
    }
}

/// A connection with a first `OutStore`, and the body of submission 1 at the shut gate.
async fn judging(world: &World) -> Vault {
    let mut vault = world.vault();
    assert_eq!(vault.hear().await, Heard::Store(0));
    world.seen.shut();
    vault.send(&submit(1)).await;
    assert_eq!(vault.hear().await, Heard::Send(1));
    vault.send(&piece(b"sealed")).await;
    until(|| world.seen.judging.load(Ordering::SeqCst) == 1).await;
    vault
}

#[tokio::test(start_paused = true)]
async fn a_new_connection_says_one_fresh_out_store_first_and_then_every_code_without_an_out_done() {
    let world = World::new("out-store");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            vault.take(1, 1).await;
            vault.take(2, 2).await;
            world.end(1, End::Delivered);
            world.end(2, End::Lost);
            let mut vault = world.again(vault).await;
            assert_eq!(vault.hear().await, Heard::Store(2));
            assert_eq!(vault.hear().await, Heard::Delivered(1));
            assert_eq!(vault.hear().await, Heard::Lost(2));
            assert!(vault.is_quiet().await);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_submit_read_while_a_body_is_judged_is_answered_behind_its_verdict() {
    let world = World::new("behind");
    world
        .run(async {
            let mut vault = judging(&world).await;
            let before = world.read.load(Ordering::SeqCst);
            vault.send(&submit(2)).await;
            vault.send(&done(9)).await;
            let both = bytes_of(&submit(2)).len() + bytes_of(&done(9)).len();
            until(|| world.read.load(Ordering::SeqCst) == before + both).await;
            assert!(vault.is_quiet().await);
            world.seen.open();
            assert_eq!(vault.hear().await, Heard::Accepted(1, 1));
            assert_eq!(vault.hear().await, Heard::Send(2));
            assert_eq!(
                *world.told.borrow(),
                [Told::Connected, Told::Accepted(1, 1)]
            );
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn and_if_that_body_is_stored_the_answer_is_accepted_from_the_journal() {
    let world = World::new("same-id");
    world
        .run(async {
            let mut vault = judging(&world).await;
            vault.send(&submit(1)).await;
            assert!(vault.is_quiet().await);
            world.seen.open();
            assert_eq!(vault.hear().await, Heard::Accepted(1, 1));
            assert_eq!(vault.hear().await, Heard::Accepted(1, 1));
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn the_connection_closes_while_a_body_is_judged() {
    let world = World::new("closes");
    world
        .run(async {
            let vault = judging(&world).await;
            let mut vault = world.again(vault).await;
            vault.send(&submit(1)).await;
            assert!(vault.is_quiet().await);
            world.seen.open();
            // No verdict of the connection before: the first frame is the `OutStore`.
            assert_eq!(vault.hear().await, Heard::Store(1));
            assert_eq!(vault.hear().await, Heard::Accepted(1, 1));
            assert!(world.told.borrow().contains(&Told::Accepted(1, 1)));
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn frames_of_a_closed_connection_are_never_handled() {
    let world = World::new("stale");
    world
        .run(async {
            let mut vault = judging(&world).await;
            for n in 2..=4 {
                vault.send(&submit(n)).await;
            }
            let mut vault = world.again(vault).await;
            world.seen.open();
            assert_eq!(vault.hear().await, Heard::Store(1));
            vault.send(&submit(5)).await;
            assert_eq!(vault.hear().await, Heard::Send(5));
            assert_eq!(*lock(&world.seen.asked), [1, 5]);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_dropped_service_handles_no_more_frames() {
    let world = World::new("dropped");
    world
        .run(async {
            let mut vault = judging(&world).await;
            let before = world.read.load(Ordering::SeqCst);
            for n in 2..=4 {
                vault.send(&submit(n)).await;
            }
            let all = before + 3 * bytes_of(&submit(2)).len();
            until(|| world.read.load(Ordering::SeqCst) == all).await;
            world.ended.notify_one();
            settle().await;
        })
        .await;
    let looks = world.looks();
    world.seen.open();
    until(|| Arc::strong_count(&world.store) == 1).await;
    assert_eq!(*lock(&world.seen.asked), [1]);
    // Nor a job that is no frame.
    assert_eq!(world.looks(), looks);
}

/// The real clock, for what must not happen on the deciding thread.
async fn a_while() {
    let began = std::time::Instant::now();
    while began.elapsed() < Duration::from_millis(500) {
        yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn no_frame_of_a_closed_connection_is_handled_before_the_next_one() {
    let world = World::new("no-next");
    world
        .run(async {
            let mut vault = judging(&world).await;
            let before = world.read.load(Ordering::SeqCst);
            for n in 2..=4 {
                vault.send(&submit(n)).await;
            }
            let all = before + 3 * bytes_of(&submit(2)).len();
            until(|| world.read.load(Ordering::SeqCst) == all).await;
            drop(vault);
            until(|| world.closed() == 1).await;
            // Inside the 5 s: there is no next connection yet.
            world.seen.open();
            a_while().await;
            assert_eq!(*lock(&world.seen.asked), [1]);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_closed_before_its_turn_costs_no_look_at_the_store() {
    let world = World::new("dead-connected");
    world
        .run(async {
            let vault = judging(&world).await;
            let second = world.again(vault).await;
            settle().await;
            let mut third = world.again(second).await;
            settle().await;
            let looks = world.looks();
            world.seen.open();
            assert_eq!(third.hear().await, Heard::Store(1));
            third.send(&submit(2)).await;
            assert_eq!(third.hear().await, Heard::Send(2));
            // The final codes of the third connection, and its `Submit`.
            assert_eq!(world.looks(), looks + 2);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn many_wakes_behind_a_judged_body_queue_one_job_of_each_kind() {
    let world = World::new("merged");
    world
        .run(async {
            let mut vault = judging(&world).await;
            for _ in 0..20 {
                world.ended.notify_one();
                settle().await;
            }
            for _ in 0..3 {
                advance(Duration::from_secs(600)).await;
                settle().await;
            }
            let looks = world.looks();
            world.seen.open();
            assert_eq!(vault.hear().await, Heard::Accepted(1, 1));
            vault.send(&submit(2)).await;
            assert_eq!(vault.hear().await, Heard::Send(2));
            // One `Finals`, one `RemoveOld`, and the `Submit`.
            assert_eq!(world.looks(), looks + 3);
        })
        .await;
}

/// `frame` written one byte at a time, each read before the next is there.
async fn trickle(vault: &mut Vault, frame: &VaultToEdge<'_>) {
    for byte in bytes_of(frame) {
        vault.0.write_all(&[byte]).await.unwrap();
        settle().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_frame_that_comes_a_byte_at_a_time_is_read_whole() {
    let world = World::new("trickle");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            trickle(&mut vault, &submit(1)).await;
            assert_eq!(vault.hear().await, Heard::Send(1));
            trickle(&mut vault, &piece(b"sealed")).await;
            assert_eq!(vault.hear().await, Heard::Accepted(1, 1));
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn an_end_inside_a_frame_closes_and_asks_no_port() {
    let world = World::new("half");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            let whole = bytes_of(&submit(1));
            vault.0.write_all(&whole[..whole.len() / 2]).await.unwrap();
            settle().await;
            let mut vault = world.again(vault).await;
            assert_eq!(vault.hear().await, Heard::Store(0));
            assert!(lock(&world.seen.asked).is_empty());
            vault.take(1, 1).await;
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn the_largest_piece_goes_through_the_service() {
    let world = World::new("largest");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            let VaultToEdge::Submit(mut large) = submit(1) else {
                panic!("not a submit");
            };
            large.size = 65_537;
            vault.send(&VaultToEdge::Submit(large)).await;
            assert_eq!(vault.hear().await, Heard::Send(1));
            vault.send(&piece(&vec![7; 65_536])).await;
            vault.send(&piece(&[7])).await;
            assert_eq!(vault.hear().await, Heard::Accepted(1, 1));
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_write_that_fails_closes_the_connection() {
    let world = World::new("write-fails");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            // The stream stays open for reading, so only the write can show it.
            world.stall.broken.store(true, Ordering::SeqCst);
            vault.send(&submit(1)).await;
            until(|| world.closed() == 1).await;
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_port_that_panics_ends_serve_with_the_store_given_up() {
    let world = World::new("panics");
    let _still = Still::new();
    let script = async {
        let mut vault = world.vault();
        assert_eq!(vault.hear().await, Heard::Store(0));
        vault.send(&submit(PANICS)).await;
        vault
    };
    let (ended, _vault) = soon(async { tokio::join!(world.serve(), script) }).await;
    assert!(matches!(ended, Ended::Stopped));
    assert_eq!(Arc::strong_count(&world.store), 1);
}

#[tokio::test(start_paused = true)]
async fn without_a_thread_serve_ends_before_it_connects() {
    let world = World::new("no-thread");
    // No system has room for such a stack.
    let builder = thread::Builder::new().stack_size(usize::MAX / 4);
    let ended = serve_on(
        builder,
        Arc::clone(&world.store),
        world.ports(),
        async || -> io::Result<DuplexStream> { panic!("asked for a connection") },
        || NOW,
        Arc::clone(&world.ended),
        |_| panic!("an event"),
    )
    .await;
    assert!(matches!(ended, Ended::NoThread));
    assert_eq!(Arc::strong_count(&world.store), 1);
}

#[tokio::test(start_paused = true)]
async fn the_reader_stops_at_four_and_loses_nothing() {
    let world = World::new("bound");
    world
        .run(async {
            let mut vault = judging(&world).await;
            let before = world.read.load(Ordering::SeqCst);
            for n in 2..=7 {
                vault.send(&submit(n)).await;
            }
            let four = before + 4 * bytes_of(&submit(2)).len();
            until(|| world.read.load(Ordering::SeqCst) >= four).await;
            settle().await;
            assert_eq!(world.read.load(Ordering::SeqCst), four);
            world.seen.open();
            assert_eq!(vault.hear().await, Heard::Accepted(1, 1));
            for n in 2..=7 {
                assert_eq!(vault.hear().await, Heard::Send(n));
            }
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_write_that_stalls_stops_the_deciding_and_loses_nothing() {
    let world = World::new("stalled");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            world.stall.set(true);
            for n in 1..=20 {
                vault.send(&submit(n)).await;
            }
            // One answer in the writer's hand, one waiting for it, one in the thread's.
            until(|| lock(&world.seen.asked).len() >= 3).await;
            let began = std::time::Instant::now();
            while began.elapsed() < Duration::from_millis(500) {
                yield_now().await;
            }
            assert_eq!(*lock(&world.seen.asked), [1, 2, 3]);
            world.stall.set(false);
            for n in 1..=20 {
                assert_eq!(vault.hear().await, Heard::Send(n));
            }
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_lost_connection_is_tried_again_after_5_s() {
    let world = World::new("again");
    let tries = AtomicUsize::new(0);
    let ports = Ports {
        keys: Box::new(FakeKeys(Arc::clone(&world.seen))),
        daily: Box::new(NoWait),
        checks: Box::new(Gate(Arc::clone(&world.seen))),
    };
    let _still = Still::new();
    // The first try fails; each later one gives a connection that is closed already.
    let connect = async || {
        if tries.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(io::Error::other("no socket"));
        }
        Ok(tokio::io::duplex(64).0)
    };
    let service = serve(
        Arc::clone(&world.store),
        ports,
        connect,
        || NOW,
        Arc::clone(&world.ended),
        |_| {},
    );
    let script = async {
        settle().await;
        assert_eq!(tries.load(Ordering::SeqCst), 1);
        for n in 1..=10 {
            advance(Duration::from_millis(4_999)).await;
            settle().await;
            assert_eq!(tries.load(Ordering::SeqCst), n);
            advance(Duration::from_millis(1)).await;
            settle().await;
            assert_eq!(tries.load(Ordering::SeqCst), n + 1);
        }
    };
    tokio::select! {
        _ = service => panic!("the service ended"),
        () = script => {}
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_connection_drops_the_open_body() {
    let world = World::new("open-body");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            vault.send(&submit(1)).await;
            assert_eq!(vault.hear().await, Heard::Send(1));
            vault.send(&piece(b"sea")).await;
            assert_eq!(world.root.files("tmp"), 1);
            let mut vault = world.again(vault).await;
            assert_eq!(vault.hear().await, Heard::Store(0));
            assert_eq!(world.root.files("tmp"), 0);
            vault.send(&piece(b"led")).await;
            vault.take(2, 1).await;
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_code_goes_out_when_ended_is_woken() {
    let world = World::new("ended");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            vault.take(1, 1).await;
            world.end(1, End::Delivered);
            assert!(vault.is_quiet().await);
            world.ended.notify_one();
            assert_eq!(vault.hear().await, Heard::Delivered(1));
        })
        .await;
}

/// A connection on which the code of submission 1 was said once.
async fn said_once(world: &World) -> Vault {
    let mut vault = world.vault();
    assert_eq!(vault.hear().await, Heard::Store(0));
    vault.take(1, 1).await;
    world.end(1, End::Delivered);
    world.ended.notify_one();
    assert_eq!(vault.hear().await, Heard::Delivered(1));
    vault
}

#[tokio::test(start_paused = true)]
async fn and_again_after_an_hour() {
    let world = World::new("hour");
    world
        .run(async {
            let mut vault = said_once(&world).await;
            // Nothing asks for it but the minute.
            world.now.store(NOW + 3_600, Ordering::SeqCst);
            advance(Duration::from_secs(60)).await;
            assert_eq!(vault.hear().await, Heard::Delivered(1));
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn and_never_after_its_out_done() {
    let world = World::new("never");
    world
        .run(async {
            let mut vault = said_once(&world).await;
            vault.send(&done(1)).await;
            // The clock moves only once the `OutDone` is stored.
            until(|| {
                let mut waiting = world.store.unconfirmed().unwrap();
                waiting.next().is_none()
            })
            .await;
            world.now.store(NOW + 3_600, Ordering::SeqCst);
            advance(Duration::from_secs(60)).await;
            settle().await;
            vault.send(&submit(2)).await;
            assert_eq!(vault.hear().await, Heard::Send(2));
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn an_out_done_lets_the_65th_code_out_at_once() {
    let world = World::new("sixty-fifth");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            for n in 1..=65 {
                vault.take(n, n.into()).await;
                world.end(n, End::Delivered);
            }
            world.ended.notify_one();
            for n in 1..=64 {
                assert_eq!(vault.hear().await, Heard::Delivered(n));
            }
            assert!(vault.is_quiet().await);
            vault.send(&done(1)).await;
            assert_eq!(vault.hear().await, Heard::Delivered(65));
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn the_parcels_of_ended_submissions_are_removed_every_600_s() {
    let world = World::new("remove-old");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            vault.take(1, 1).await;
            vault.take(2, 2).await;
            world.end(1, End::Delivered);
        })
        .await;
    // A new service: nothing is removed before its first 600 s are over.
    world
        .run(async {
            settle().await;
            assert_eq!(world.root.files("ready"), 4);
            advance(Duration::from_millis(599_999)).await;
            settle().await;
            assert_eq!(world.root.files("ready"), 4);
            advance(Duration::from_millis(1)).await;
            until(|| world.root.files("ready") == 3).await;
            // And again 600 s later.
            world.end(2, End::Delivered);
            advance(Duration::from_secs(600)).await;
            until(|| world.root.files("ready") == 2).await;
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn row_e1_a_start_inside_a_body_and_a_start_after_accepted() {
    let world = World::new("e1");
    let let_go = || Arc::strong_count(&world.store) == 1;
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            vault.send(&submit(1)).await;
            assert_eq!(vault.hear().await, Heard::Send(1));
            vault.send(&piece(b"sea")).await;
            settle().await;
        })
        .await;
    until(let_go).await;
    assert_eq!(world.root.files("tmp"), 0);
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            vault.take(1, 1).await;
        })
        .await;
    until(let_go).await;
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(1));
            vault.send(&submit(1)).await;
            assert_eq!(vault.hear().await, Heard::Accepted(1, 1));
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_stopped_store_ends_serve_and_says_later_first() {
    let world = World::new("stopped");
    let _still = Still::new();
    let script = async {
        let mut vault = world.vault();
        assert_eq!(vault.hear().await, Heard::Store(0));
        vault.take(1, 1).await;
        // A failed append stops the store: the journal of an accepted submission is gone.
        for entry in fs::read_dir(world.root.0.join("ready")).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
        assert!(
            world
                .store
                .append(&id(1), &Line::BeforeDot(vec![0]))
                .is_err()
        );
        vault.send(&submit(2)).await;
        assert_eq!(vault.hear().await, Heard::Later(2, 600));
        vault
    };
    let (Ended::Stopped, mut vault) = soon(async { tokio::join!(world.serve(), script) }).await
    else {
        panic!("another end");
    };
    // The thread has given up its hold: the caller can open the store again.
    assert_eq!(Arc::strong_count(&world.store), 1);
    assert_eq!(vault.hear().await, Heard::Closed);
}

#[tokio::test(start_paused = true)]
async fn a_broken_frame_closes_the_connection_and_the_next_one_works() {
    let world = World::new("broken");
    world
        .run(async {
            // A length of 0; a frame of `edge-out`'s own direction; one that `edge-spool` must not pass on.
            let mut pong = bytes_of(&VaultToEdge::Pong);
            pong.extend(bytes_of(&submit(9)));
            for broken in [vec![0, 0, 0, 0, 0], vec![0, 0, 0, 1, 0x01], pong] {
                let mut vault = world.vault();
                settle().await;
                advance(RECONNECT).await;
                assert_eq!(vault.hear().await, Heard::Store(0));
                vault.0.write_all(&broken).await.unwrap();
                assert_eq!(vault.hear().await, Heard::Closed);
            }
            let mut vault = world.vault();
            settle().await;
            advance(RECONNECT).await;
            assert_eq!(vault.hear().await, Heard::Store(0));
            vault.take(1, 1).await;
            // The frame behind the one of the pipe was not handled.
            assert_eq!(*lock(&world.seen.asked), [1]);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_frame_of_65545_bytes_is_refused_before_its_body_is_read() {
    let world = World::new("too-large");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            // The header of a `Directory`, whose own limit is larger, and no byte of its body.
            let mut header = 65_541_u32.to_be_bytes().to_vec();
            header.push(0x84);
            vault.0.write_all(&header).await.unwrap();
            assert_eq!(vault.hear().await, Heard::Closed);
        })
        .await;
}

#[tokio::test]
async fn the_largest_piece_is_read_whole() {
    let bytes = bytes_of(&piece(&vec![0; 65_536]));
    assert_eq!(bytes.len(), FRAME);
    assert_eq!(next(&mut bytes.as_slice()).await, Some(bytes.clone()));
}

#[tokio::test(start_paused = true)]
async fn test_17_at_the_edge() {
    let world = World::new("test-17");
    world
        .run(async {
            let mut vault = world.vault();
            assert_eq!(vault.hear().await, Heard::Store(0));
            vault.send(&submit(1)).await;
            assert_eq!(vault.hear().await, Heard::Send(1));
            vault.take(2, 1).await;
            assert_eq!(world.root.files("tmp"), 0);
            assert!(
                world
                    .store
                    .answer(&id(1))
                    .is_ok_and(|answer| answer == store::Answer::Unknown)
            );
        })
        .await;
}

#[test]
fn an_answer_is_for_the_present_connection_only() {
    assert!(present(2, 2));
    assert!(!present(1, 2));
    // There is none.
    assert!(!present(1, 0));
}

/// Builds only while `$type` has neither trait: with one, the trait below is there twice and the name is ambiguous.
macro_rules! has_no_text {
    ($($type:ty),*) => {$({
        trait Text<A> {
            fn none() {}
        }
        impl<T: ?Sized> Text<()> for T {}
        struct Shows;
        impl<T: ?Sized + Debug> Text<Shows> for T {}
        struct Says;
        impl<T: ?Sized + Display> Text<Says> for T {}
        <$type as Text<_>>::none();
    })*};
}

#[test]
fn no_event_and_no_error_has_an_id_but_accepted() {
    has_no_text!(Event, Ports, Ended, Job, Said, Then, Due);
    // `Accepted` alone carries something.
    for event in [Event::Connected, Event::Closed] {
        match event {
            Event::Connected | Event::Closed => {}
            Event::Accepted(_) => panic!("an id"),
        }
    }
}
