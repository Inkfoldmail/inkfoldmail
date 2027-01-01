//! The port over a real spool in a directory of its own, the real loop of the link and a fake vault, on tokio's paused
//! clock. The clock stands still while a blocking step runs, so the speed of the disk does not matter.
//!
//! **At every frame that the vault reads, [`World::check`] holds the one rule:** a file that is gone from `ready` is in the
//! vault, byte for byte.

mod bytes;
mod directory;
mod early;
mod errors;
mod keys;
mod listing;
mod losing;
mod network;
mod stops;

use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;

use inkfold_evp::{Ack, Budget as FrameBudget, LARGEST_FRAME, Nack, Records, VaultToEdge};
use inkfold_spool::VspHeader;
use tokio::io::{AsyncReadExt, DuplexStream, duplex};
use tokio::task::yield_now;
use tokio::time::{sleep, timeout};

use super::*;
use crate::link::tests::fakes::{REAL, bytes, paused, pong, seconds};
use crate::link::{End, Ended, Link};

const PIPE: usize = 8192;
/// The size of a pipe into which not even one `Deliver` fits.
const NARROW: usize = 64;
const SIG: [u8; 64] = [0x55; 64];

/// Longer than anything here takes on the paused clock.
async fn soon<T>(work: impl Future<Output = T>) -> T {
    let days = seconds(4 * 86_400);
    timeout(days, work).await.expect("nothing happens any more")
}

/// Waits on the paused clock.
async fn until(mut met: impl FnMut() -> bool) {
    soon(async {
        let mut wait = Duration::from_millis(1);
        while !met() {
            sleep(wait).await;
            wait = (wait * 2).min(Duration::from_millis(250));
        }
    })
    .await;
}

/// Waits while a blocking step is held, when the paused clock stands still.
async fn spin(mut met: impl FnMut() -> bool) {
    let began = std::time::Instant::now();
    while !met() {
        assert!(began.elapsed() < seconds(60), "it does not come");
        yield_now().await;
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let number = NEXT.fetch_add(1, Ordering::SeqCst);
            let name = format!("t15d2b-port-{}-{number}", std::process::id());
            let root = std::env::temp_dir().join(name);
            match fs::create_dir(&root) {
                // An earlier process with the same id was killed and left it.
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                made => made.unwrap(),
            }
            for dir in ["tmp", "ready"] {
                fs::create_dir(root.join(dir)).unwrap();
            }
            return Self(root);
        }
    }

    fn ready(&self) -> PathBuf {
        self.0.join("ready")
    }

    fn file(&self, key: Key) -> PathBuf {
        self.ready().join(name(key).as_str())
    }

    fn is_empty(&self) -> bool {
        fs::read_dir(self.ready()).unwrap().next().is_none()
    }

    /// With 0500 no file in `ready` can be deleted. Not for root.
    fn may_delete(&self, may: bool) {
        let mode = if may { 0o700 } else { 0o500 };
        fs::set_permissions(self.ready(), Permissions::from_mode(mode)).unwrap();
        if !may {
            let probe = fs::write(self.ready().join("probe"), []);
            assert!(probe.is_err(), "this test cannot run as root");
        }
    }

    fn damage(&self, key: Key) -> Vec<u8> {
        let whole = fs::read(self.file(key)).unwrap();
        let mut damaged = whole.clone();
        // The last byte of the parts: behind them are the signature and the trailer.
        let last = damaged.len() - 64 - 32 - 1;
        damaged[last] ^= 1;
        fs::write(self.file(key), damaged).unwrap();
        whole
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::set_permissions(self.ready(), Permissions::from_mode(0o700)).ok();
        fs::remove_dir_all(&self.0).ok();
    }
}

/// Records are numbered. One account for each number of `account`.
fn key(record: u16, account: u8) -> Key {
    let mut delivery_id = [0xd1; 16];
    delivery_id[..2].copy_from_slice(&record.to_be_bytes());
    Key {
        delivery_id,
        account: [account; 16],
    }
}

fn name(key: Key) -> Name {
    Name::of(key.delivery_id, key.account)
}

type Whole = (VspHeader, Vec<u8>);

/// What outlives a crash of the edge: the disk, and the vault.
struct World {
    dir: Dir,
    written: Mutex<BTreeMap<Key, Whole>>,
    /// Each record that the vault has stored. It is put here before the `Ack` goes out.
    vault: Mutex<BTreeSet<Key>>,
}

impl World {
    fn new() -> Self {
        Self {
            dir: Dir::new(),
            written: Mutex::default(),
            vault: Mutex::default(),
        }
    }

    /// The world after a crash now. `gone` is a file whose removal reached the disk.
    fn after_a_crash(&self, gone: Option<Key>) -> Self {
        let copy = Dir::new();
        for file in fs::read_dir(self.dir.ready()).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), copy.ready().join(file.file_name())).unwrap();
        }
        if let Some(gone) = gone {
            fs::remove_file(copy.file(gone)).unwrap();
        }
        let after = Self {
            dir: copy,
            written: Mutex::new(self.written.lock().unwrap().clone()),
            vault: Mutex::new(self.vault.lock().unwrap().clone()),
        };
        after.check();
        after
    }

    fn check(&self) {
        let vault = self.vault.lock().unwrap();
        for key in self.written.lock().unwrap().keys() {
            assert!(
                vault.contains(key) || self.dir.file(*key).exists(),
                "a record is lost"
            );
        }
    }

    /// The vault's durable commit. Whether it is new there.
    fn commit(&self, key: Key, whole: &Whole) -> bool {
        let written = self.written.lock().unwrap();
        assert!(written.get(&key) == Some(whole), "another record");
        self.vault.lock().unwrap().insert(key)
    }

    /// Everything is delivered and deleted.
    fn is_done(&self) -> bool {
        self.check();
        self.dir.is_empty()
            && self.vault.lock().unwrap().len() == self.written.lock().unwrap().len()
    }
}

/// One process of the edge on a world.
struct Edge {
    world: Arc<World>,
    spool: &'static Spool,
    port: SpoolPort,
    stop: Stop,
    calls: Arc<Calls>,
    notices: Arc<Mutex<Vec<Notice>>>,
    /// While this is false, `work` gets no turn.
    works: AtomicBool,
}

impl Edge {
    fn start(world: World) -> Self {
        // The process keeps its spool for ever. More than all tests of one process open.
        static SPOOLS: [OnceLock<Spool>; 512] = [const { OnceLock::new() }; 512];
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let (spool, _) = Spool::open(&world.dir.0, u64::MAX).unwrap();
        let spool = SPOOLS[NEXT.fetch_add(1, Ordering::SeqCst)].get_or_init(|| spool);
        let stop = Stop::new();
        let calls = Arc::<Calls>::default();
        let notices = Arc::<Mutex<Vec<Notice>>>::default();
        let heard = Arc::clone(&notices);
        let notice = move |notice| heard.lock().unwrap().push(notice);
        Self {
            world: Arc::new(world),
            spool,
            port: SpoolPort::new(spool, stop.clone(), Arc::clone(&calls), notice),
            stop,
            calls,
            notices,
            works: AtomicBool::new(true),
        }
    }

    /// One message with these records, each with so many bytes of parts. The caller says `stored`.
    fn commit(&self, records: impl IntoIterator<Item = (Key, usize)>) {
        let mut message = self.spool.message();
        for (key, size) in records {
            let parts: Vec<u8> = (0..size)
                .map(|at| u8::try_from(at % 251).unwrap() ^ key.delivery_id[1])
                .collect();
            let pkesk = size.min(3);
            let envelope = (size - pkesk).min(4);
            let previews = (size - pkesk - envelope).min(5);
            let seipd = size - pkesk - envelope - previews;
            let header = VspHeader {
                delivery_id: key.delivery_id,
                account: key.account,
                routing: b"route".to_vec(),
                seal_epoch: 7,
                lens: [pkesk, envelope, seipd, previews].map(|len| len.try_into().unwrap()),
            };
            let mut writer = message.create(&header).unwrap();
            for piece in parts.chunks(1 << 20) {
                writer = writer.write(piece).unwrap();
            }
            message = writer.finish(&SIG).unwrap();
            let mut written = self.world.written.lock().unwrap();
            written.insert(key, (header, parts));
        }
        message.commit().unwrap();
    }

    fn store(&self, records: impl IntoIterator<Item = (Key, usize)>) {
        self.commit(records);
        self.port.stored();
    }

    fn notices(&self) -> Vec<Notice> {
        self.notices.lock().unwrap().clone()
    }

    /// The calls into the spool that run now.
    fn running(&self) -> usize {
        self.calls.longer_than(Duration::ZERO).0
    }

    fn sealing_to(mut self, keys: Arc<crate::keys::Keys>) -> Self {
        self.port = self.port.with_keys(keys);
        self
    }

    /// Runs `work` beside this, as the process does.
    async fn beside_work<T>(&self, run: impl Future<Output = T>) -> T {
        let mut work = std::pin::pin!(self.port.work());
        let mut ended = false;
        let work = std::future::poll_fn(|context| {
            if self.works.load(Ordering::SeqCst) && !ended {
                ended = work.as_mut().poll(context).is_ready();
                assert!(!ended || self.stop.is_raised());
            }
            std::task::Poll::<Infallible>::Pending
        });
        select! {
            never = work => match never {},
            done = run => done,
        }
    }

    /// One connection, until `vault` has let go of its end and the link has noticed it.
    async fn connect<T, F: Future<Output = T>>(
        &self,
        link: &mut Link,
        pipe: usize,
        vault: impl FnOnce(Vault) -> F,
    ) -> (Ended, T) {
        let (edge, stream) = duplex(pipe);
        let vault = vault(Vault::new(stream, &self.world));
        tokio::join!(link.serve(edge, &self.port, &|_| ()), soon(vault))
    }

    /// Serves an honest vault until everything is delivered and deleted.
    async fn deliver_all(&self, link: &mut Link) {
        let done = until(|| self.world.is_done());
        self.connect(link, PIPE, |vault| vault.honest_until(done))
            .await;
    }
}

fn new_link() -> Link {
    Link::new(OFFERED, 7, REAL)
}

/// A frame of the edge, by what the vault does with it.
enum Got {
    /// The first frame of a record. True if it is whole with it.
    Deliver(Key, bool),
    /// True for the last one.
    Piece(bool),
    Stop,
    Ping,
}

/// The vault's end of one connection. It reads with the counter of `inkfold-evp`, which refuses a wrong order and a
/// piece of the wrong length.
struct Vault {
    stream: DuplexStream,
    world: Arc<World>,
    records: Records,
    input: Vec<u8>,
    open: Option<(Key, Whole)>,
    /// The records that came whole on this connection.
    whole: BTreeMap<Key, Whole>,
    pings: usize,
}

impl Vault {
    fn new(stream: DuplexStream, world: &Arc<World>) -> Self {
        Self {
            stream,
            world: Arc::clone(world),
            records: Records::new(),
            input: Vec::new(),
            open: None,
            whole: BTreeMap::new(),
            pings: 0,
        }
    }

    /// The next frame. None at the end of the connection.
    async fn frame(&mut self) -> Option<Got> {
        loop {
            let mut budget = FrameBudget::new(LARGEST_FRAME);
            let read = self.records.read(&self.input, &mut budget).unwrap();
            if let Some(counted) = read {
                self.world.check();
                assert!(!counted.over_limits);
                let got = match counted.frame {
                    EdgeToVault::Deliver(deliver) => {
                        assert_eq!(deliver.edge_sig.as_flattened(), SIG);
                        let key = Key {
                            delivery_id: deliver.delivery_id,
                            account: deliver.account.0,
                        };
                        let header = VspHeader {
                            delivery_id: deliver.delivery_id,
                            account: deliver.account.0,
                            routing: deliver.routing.to_vec(),
                            seal_epoch: deliver.seal_epoch,
                            lens: deliver.lens,
                        };
                        self.open = Some((key, (header, Vec::new())));
                        Got::Deliver(key, counted.whole)
                    }
                    EdgeToVault::DeliverPiece(piece) => {
                        let (_, (_, parts)) = self.open.as_mut().unwrap();
                        parts.extend(piece.bytes);
                        Got::Piece(counted.whole)
                    }
                    EdgeToVault::DeliverStop => {
                        self.open = None;
                        Got::Stop
                    }
                    EdgeToVault::Ping => {
                        self.pings += 1;
                        Got::Ping
                    }
                    _ => panic!("another frame"),
                };
                if counted.whole {
                    let (key, whole) = self.open.take().unwrap();
                    self.whole.insert(key, whole);
                }
                let taken = counted.taken;
                self.input.drain(..taken);
                return Some(got);
            }
            if self.stream.read_buf(&mut self.input).await.unwrap() == 0 {
                return None;
            }
        }
    }

    /// Reads one whole record and does not store it. A `Ping` gets its `Pong`.
    async fn record(&mut self) -> Option<Key> {
        let mut key = None;
        loop {
            match self.frame().await? {
                Got::Deliver(begun, whole) => {
                    key = Some(begun);
                    if whole {
                        return key;
                    }
                }
                Got::Piece(true) => return key,
                Got::Piece(false) => {}
                Got::Stop => panic!("a record was stopped"),
                Got::Ping => self.say(&pong()).await,
            }
        }
    }

    /// Reads on until the open record is stopped. Its last piece must not come.
    async fn stopped(&mut self) {
        loop {
            match self.frame().await {
                Some(Got::Stop) => return,
                Some(Got::Piece(false)) => {}
                _ => panic!("the record was not stopped"),
            }
        }
    }

    async fn say(&mut self, bytes: &[u8]) {
        // The edge may have closed the connection.
        self.stream.write_all(bytes).await.ok();
    }

    /// Stores a record that came whole. Whether it is new.
    fn commit(&mut self, key: Key) -> bool {
        let whole = self.whole.remove(&key).unwrap();
        self.world.commit(key, &whole)
    }

    async fn ack(&mut self, key: Key) {
        self.say(&ack(key)).await;
    }

    async fn nack(&mut self, key: Key) {
        let frame = VaultToEdge::Nack(Nack {
            delivery_id: key.delivery_id,
            account: Uuid(key.account),
            retry_after_s: 0,
            code: 9,
        });
        self.say(&bytes(frame)).await;
    }

    /// Stores what comes and says so, until the connection ends.
    async fn honest(&mut self) {
        while let Some(key) = self.record().await {
            self.commit(key);
            self.ack(key).await;
        }
    }

    async fn honest_until(mut self, done: impl Future<Output = ()>) {
        select! {
            () = self.honest() => panic!("the link ended"),
            () = done => {}
        }
    }
}

fn ack(key: Key) -> Vec<u8> {
    bytes(VaultToEdge::Ack(Ack {
        delivery_id: key.delivery_id,
        account: Uuid(key.account),
    }))
}

/// Holds the next first read inside its blocking step, until this is dropped.
struct Hold(#[expect(dead_code, reason = "its drop lets go")] mpsc::Sender<()>);

fn hold_reads(edge: &Edge) -> Hold {
    let shared = Arc::clone(&edge.port.shared);
    let (hold, let_go) = mpsc::channel::<()>();
    let (locking, locked) = mpsc::channel();
    std::thread::spawn(move || {
        let _returned = shared.returned();
        locking.send(()).unwrap();
        let_go.recv().ok();
    });
    locked.recv().unwrap();
    Hold(hold)
}

/// Stops the spool: the unlink of a record of its own fails and the file cannot be seen.
fn stop_the_spool(edge: &Edge) {
    let own = key(u16::MAX, 0xff);
    edge.commit([(own, 1)]);
    edge.world.written.lock().unwrap().remove(&own);
    let taken = edge.spool.take(&name(own)).unwrap();
    let ready = edge.world.dir.ready();
    let away = edge.world.dir.0.join("away");
    fs::rename(&ready, &away).unwrap();
    assert!(taken.remove().is_err());
    fs::rename(&away, &ready).unwrap();
    assert!(edge.spool.used_bytes().is_err());
}
