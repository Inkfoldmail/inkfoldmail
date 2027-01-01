//! A real daemon on a real Unix socket, under the UID of the test. Root cannot run these: UID 0 has no role.

use std::collections::VecDeque;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use inkfold_evp::{KeydToSession, SessionToKeyd, SignSeal, SignTls};
use rustls::SignatureScheme;
use rustls::sign::Signer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::frames::IpcFrames;
use crate::key::LinkKey;
use crate::key::tests::{ED25519, P256};

mod dkim;
mod frames;
mod handshake;
mod limits;
mod link;
pub mod log;
mod order;
mod properties;
mod refused;
mod seals;
mod sockets;
mod uids;

pub use dkim::{example as dkim_example, largest as largest_dkim};
pub use handshake::shakes;
pub use link::{link_frame, signs_link};

/// More than any test needs. A test that waits this long has failed.
const LONG: Duration = Duration::from_secs(10);
/// A guard for a client's read and write, longer than anything here takes. No test waits for it to pass.
const CLIENT_WAIT: Duration = Duration::from_secs(60);
pub const HASH: [u8; 32] = [9; 32];
/// The scheme of [`P256`].
pub const SCHEME: u16 = 0x0403;
/// The epoch of the daemon's edge seal.
const EPOCH: u32 = 5;
/// The install and the disposable seal key of SCR-089, "Worked example".
const INSTALL: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const SEAL_SEED: [u8; 32] = [5; 32];
/// The link's key of [`link_key`] is made from 32 of these. Not SCR-084's example: its key is also the DKIM key of
/// RFC 8463, which the daemon refuses.
const LINK_SEED: u8 = 11;

/// The key of the link that the daemons of these tests have.
pub fn link_key() -> LinkKey {
    LinkKey::load(ED25519.pkcs8(LINK_SEED)).unwrap()
}

/// The private seal key that fits [`settings`].
#[expect(clippy::unnecessary_wraps, reason = "as `Daemon::new` takes it")]
pub fn seal_key() -> Option<Box<SigningKey>> {
    Some(Box::new(SigningKey::from_seed(&SEAL_SEED)))
}

/// A list with the public half of each seed.
fn seal_keys(seeds: &[(u32, [u8; 32])]) -> SealKeys {
    let public = |&(epoch, seed)| (epoch, SigningKey::from_seed(&seed).public_half());
    SealKeys::new(&seeds.iter().map(public).collect::<Vec<_>>()).unwrap()
}

/// `start_at` then gives the daemon no private key either.
fn without_a_seal_key(settings: &mut Settings) {
    settings.seal_keys = seal_keys(&[]);
}

/// Reads as [`IpcFrames`] and never gets an answer out.
struct NeverAnswers;

impl Frames for NeverAnswers {
    async fn read(
        &self,
        role: Role,
        stream: &mut (impl AsyncRead + Unpin + Send),
        budget: Budget,
    ) -> Result<Request, Unreadable> {
        IpcFrames.read(role, stream, budget).await
    }

    fn write(
        &self,
        _: &mut (impl AsyncWrite + Unpin + Send),
        _: &Answer,
    ) -> impl Future<Output = io::Result<()>> + Send {
        std::future::pending()
    }
}

pub fn frame(scheme: u16, hash: &[u8]) -> Vec<u8> {
    written(&SessionToKeyd::SignTls(SignTls {
        scheme,
        transcript_hash: hash,
    }))
}

fn seal_frame(seal_epoch: u32) -> Vec<u8> {
    let digest = HASH;
    written(&SessionToKeyd::SignSeal(SignSeal { seal_epoch, digest }))
}

/// The seal that the daemon of [`settings`] owes for a digest, made by `inkfold-signed`.
fn seal_of(digest: &[u8; 32]) -> Reply {
    let (key, epoch) = (seal_key().unwrap(), NonZeroU32::new(EPOCH).unwrap());
    Reply::Seal(seal::sign(&key, &INSTALL, epoch, digest).unwrap())
}

fn written(request: &SessionToKeyd<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    request.write(&mut bytes).unwrap();
    bytes
}

/// What the audit does with one entry, in place of recording it at once.
#[derive(Clone, Copy)]
enum Act {
    Fails,
    /// The entry is in the audit, and the word comes later than this.
    IsLate(Duration),
    /// The entry is in the audit only after this time.
    IsKeptLate(Duration),
    Panics,
}

#[derive(Clone, Default)]
struct FakeAudit {
    /// Every entry that was sent.
    entries: Arc<Mutex<Vec<Entry>>>,
    /// Those that are in the audit.
    kept: Arc<Mutex<Vec<Entry>>>,
    fails: bool,
    /// Never comes back from an entry with this outcome.
    hangs_on: Option<Outcome>,
    /// For the first entry, the second, and so on.
    first: Arc<Mutex<VecDeque<Act>>>,
}

impl FakeAudit {
    fn at_first(acts: impl Into<VecDeque<Act>>) -> Self {
        Self {
            first: Arc::new(Mutex::new(acts.into())),
            ..Self::default()
        }
    }
}

impl Audit for FakeAudit {
    async fn record(&self, entry: Entry) -> Result<(), AuditFailed> {
        lock(&self.entries).push(entry);
        if self.hangs_on == Some(entry.outcome) {
            std::future::pending::<()>().await;
        }
        let act = lock(&self.first).pop_front();
        if self.fails || matches!(act, Some(Act::Fails)) {
            return Err(AuditFailed);
        }
        assert!(!matches!(act, Some(Act::Panics)), "a panic for the test");
        if let Some(Act::IsKeptLate(time)) = act {
            sleep(time).await;
        }
        lock(&self.kept).push(entry);
        if let Some(Act::IsLate(time)) = act {
            sleep(time).await;
        }
        Ok(())
    }
}

/// Held by each test that ends the writing task, because the log line about it does not say whose task it was.
static ENDS_THE_TASK: Mutex<()> = Mutex::new(());

/// How many connections or requests the entries stand for.
fn total(entries: &Mutex<Vec<Entry>>) -> u64 {
    lock(entries).iter().map(|entry| entry.count).sum()
}

fn wait_until(done: impl Fn() -> bool) {
    let begun = Instant::now();
    while !done() {
        assert!(begun.elapsed() < LONG, "it did not come");
        thread::sleep(Duration::from_millis(1));
    }
}

/// Counts how often it is used, and signs nothing.
#[derive(Clone, Debug, Default)]
struct FakeSigner {
    used: Arc<AtomicUsize>,
    fails: bool,
}

const FAKE_SIGNATURE: [u8; 32] = [0xab; 32];

impl Signer for FakeSigner {
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.used.fetch_add(1, Ordering::SeqCst);
        if self.fails {
            return Err(rustls::Error::General("fake".into()));
        }
        Ok(FAKE_SIGNATURE.to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        P256.scheme
    }
}

/// The settings of a daemon to which this process is `edge-smtpd`. `mine` is its UID.
pub fn settings(mine: u32) -> Settings {
    let role = |uid| RoleSettings {
        uid,
        connections: 8,
    };
    Settings {
        edge_smtpd: role(mine),
        edge_out: role(mine + 1),
        // Below, because `as_nobody` takes the number two above.
        edge_spool: role(mine.wrapping_sub(1)),
        // No window ever ends, however long a test takes.
        window: Duration::MAX,
        sign_tls_requests: 1_000_000,
        sign_seal_requests: 1_000_000,
        sign_dkim_requests: 1_000_000,
        sign_link_requests: 1_000_000,
        install_id: INSTALL,
        seal_keys: seal_keys(&[(EPOCH, SEAL_SEED)]),
        read_deadline: LONG * 10,
        write_deadline: LONG * 10,
        audit_deadline: LONG * 10,
        // Above the three deadlines together.
        sign_link_wait: LONG * 40,
        accept_pause: Duration::from_millis(1),
    }
}

fn as_edge_out(settings: &mut Settings) {
    std::mem::swap(&mut settings.edge_smtpd.uid, &mut settings.edge_out.uid);
}

fn as_nobody(settings: &mut Settings) {
    settings.edge_smtpd.uid += 2;
}

pub fn runtime() -> tokio::runtime::Runtime {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_all().build().unwrap()
}

/// A directory of one daemon or socket alone, removed with what is in it.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        Self::in_base(&std::env::temp_dir(), &NEXT)
    }

    fn in_base(base: &Path, next: &AtomicUsize) -> Self {
        loop {
            let number = next.fetch_add(1, Ordering::SeqCst);
            let path = base.join(format!("keyd-{}-{number}", std::process::id()));
            match fs::create_dir(&path) {
                // A process with the same id was killed and left it.
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                made => {
                    made.unwrap();
                    // The callers of `uids` have other UIDs.
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
                    return Self(path);
                }
            }
        }
    }

    /// One letter: the path of a socket has a limit.
    fn socket(&self) -> PathBuf {
        self.0.join("s")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

#[test]
fn a_leftover_directory_is_passed_by() {
    let base = Dir::new();
    let name = |number| base.0.join(format!("keyd-{}-{number}", std::process::id()));
    fs::create_dir(name(0)).unwrap();
    let made = Dir::in_base(&base.0, &AtomicUsize::new(0));
    assert_eq!(made.0, name(1));
}

#[test]
fn a_dropped_directory_is_gone_with_what_is_in_it() {
    let dir = Dir::new();
    let path = dir.0.clone();
    std::os::unix::net::UnixListener::bind(dir.socket()).unwrap();
    drop(dir);
    assert!(!path.exists());
}

/// A daemon on a thread of its own, until the test program ends.
struct Running {
    /// The socket of the role that this process has. If it has none, that of `edge-smtpd`.
    path: PathBuf,
    mine: u32,
    entries: Arc<Mutex<Vec<Entry>>>,
    kept: Arc<Mutex<Vec<Entry>>>,
    /// Where the sockets are, if this process made them.
    _dir: Option<Dir>,
}

fn no_domains() -> Domains {
    Domains::new(Vec::new()).unwrap()
}

fn start_with(
    frames: impl Frames,
    key: TlsKey,
    audit: FakeAudit,
    change: impl FnOnce(&mut Settings),
) -> Running {
    start_at(SystemTime::now, frames, key, no_domains(), audit, change)
}

/// A daemon with this clock. It gets the seal key if the changed settings have a public one.
fn start_at(
    clock: fn() -> SystemTime,
    frames: impl Frames,
    key: TlsKey,
    domains: Domains,
    audit: FakeAudit,
    change: impl FnOnce(&mut Settings),
) -> Running {
    start_linked(clock, frames, key, link_key(), domains, audit, change)
}

/// [`start_at`] with another key of the link.
fn start_linked(
    clock: fn() -> SystemTime,
    frames: impl Frames,
    key: TlsKey,
    link: LinkKey,
    domains: Domains,
    audit: FakeAudit,
    change: impl FnOnce(&mut Settings),
) -> Running {
    let dir = Dir::new();
    let path = dir.socket();
    let bind = |path: &PathBuf| {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        listener.set_nonblocking(true).unwrap();
        listener
    };
    let listener = bind(&path);
    // From the file system, so the kernel's word about the peer is not compared with itself.
    let mine = fs::metadata(&path).unwrap().uid();
    let mut settings = settings(mine);
    change(&mut settings);
    let (entries, kept) = (Arc::clone(&audit.entries), Arc::clone(&audit.kept));
    let seal_key = settings.seal_keys.current().and_then(|_| seal_key());
    let mut daemon = Daemon::new(settings, key, link, seal_key, domains, frames, audit).unwrap();
    daemon.clock = clock;
    let daemon = Arc::new(daemon);
    let running = Running {
        path,
        mine,
        entries,
        kept,
        _dir: Some(dir),
    };
    let own = daemon.callers.role(mine).unwrap_or(Role::EdgeSmtpd);
    let second = match own {
        Role::EdgeSmtpd => Role::EdgeOut,
        _ => Role::EdgeSmtpd,
    };
    let roles = [own, second];
    let sockets = [
        (listener, Some(roles[0])),
        (bind(&running.other()), Some(roles[1])),
        (bind(&running.of_nobody()), None),
    ];
    thread::spawn(move || {
        runtime().block_on(async {
            serve_all(sockets, &daemon).join_next().await;
        });
    });
    running
}

/// Serves each socket in a task of its own, until the set is dropped.
pub fn serve_all<F: Frames, A: Audit>(
    sockets: impl IntoIterator<Item = (std::os::unix::net::UnixListener, Option<Role>)>,
    daemon: &Arc<Daemon<F, A>>,
) -> JoinSet<()> {
    let mut serving = JoinSet::new();
    for (listener, served) in sockets {
        let listener = UnixListener::from_std(listener).unwrap();
        let daemon = Arc::clone(daemon);
        serving.spawn(async move { serve(listener, served, daemon).await });
    }
    serving
}

/// A daemon with the P-256 key made from 7.
fn start(change: impl FnOnce(&mut Settings)) -> Running {
    start_with(IpcFrames, P256.load(7), FakeAudit::default(), change)
}

#[test]
fn a_refusal_holds_through_a_wait_shorter_than_the_window() {
    let running = start(|settings| {
        settings.window = Duration::from_secs(3600);
        settings.sign_tls_requests = 1;
    });
    let mut client = running.connect();
    assert!(client.signs());
    assert_eq!(client.ask(SCHEME, &HASH), OVER_LIMIT);
    // So that a daemon which makes the window 1,000 times shorter, 3.6 s, is seen. With the whole window the
    // refusal holds for an hour, so a slow run cannot fail here.
    thread::sleep(Duration::from_secs(5));
    assert_eq!(client.ask(SCHEME, &HASH), OVER_LIMIT);
}

impl Running {
    /// The socket of the other role.
    fn other(&self) -> PathBuf {
        self.path.with_extension("other")
    }

    /// The socket that serves nobody.
    fn of_nobody(&self) -> PathBuf {
        self.path.with_extension("nobody")
    }

    fn connect(&self) -> Client {
        Client::connect(&self.path)
    }

    fn entries(&self) -> Vec<Entry> {
        lock(&self.entries).clone()
    }

    /// The outcomes in the audit, in order.
    fn outcomes(&self) -> Vec<Outcome> {
        self.entries().iter().map(|entry| entry.outcome).collect()
    }
}

pub struct Client(pub std::os::unix::net::UnixStream);

impl Client {
    pub fn connect(path: &Path) -> Self {
        let stream = std::os::unix::net::UnixStream::connect(path).unwrap();
        for set in [
            stream.set_read_timeout(Some(CLIENT_WAIT)),
            stream.set_write_timeout(Some(CLIENT_WAIT)),
        ] {
            // macOS says this when the daemon has closed already. Then no read and no write waits.
            if let Err(error) = set {
                assert_eq!(error.kind(), ErrorKind::InvalidInput);
            }
        }
        Self(stream)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Signature(Vec<u8>),
    Seal([u8; SIGNATURE_LEN]),
    Refused(u8),
    /// The end of the stream, and not one byte before it.
    Closed,
}

pub const NOT_ALLOWED: Reply = Reply::Refused(1);
const OVER_LIMIT: Reply = Reply::Refused(2);
const WRONG_VALUE: Reply = Reply::Refused(3);
const FAILED: Reply = Reply::Refused(4);

/// One whole answer of at most `largest` bytes, or nothing at the end of the stream.
pub fn read_answer(stream: &mut impl Read, largest: usize) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = vec![0];
    if stream.read(&mut bytes)? == 0 {
        return Ok(None);
    }
    bytes.resize(4, 0);
    stream.read_exact(&mut bytes[1..])?;
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let end = 4 + usize::try_from(len).unwrap();
    assert!(end <= largest);
    bytes.resize(end, 0);
    stream.read_exact(&mut bytes[4..])?;
    Ok(Some(bytes))
}

fn read_reply(stream: &mut impl Read) -> io::Result<Reply> {
    let Some(bytes) = read_answer(stream, KeydToSession::LARGEST_FRAME)? else {
        return Ok(Reply::Closed);
    };
    let mut budget = inkfold_evp::Budget::new(KeydToSession::LARGEST_FRAME);
    let Ok(Some((answer, used))) = KeydToSession::read(&bytes, &mut budget) else {
        panic!("a broken answer: {bytes:02x?}");
    };
    assert_eq!(used, bytes.len());
    Ok(match answer {
        KeydToSession::TlsSignature(answer) => Reply::Signature(answer.signature.to_vec()),
        KeydToSession::Refused(code) => Reply::Refused(code.into()),
        KeydToSession::SealSignature(answer) => {
            Reply::Seal(answer.edge_sig.concat().try_into().unwrap())
        }
    })
}

impl Client {
    /// The daemon may have closed already; then the next read says so.
    pub fn send(&mut self, bytes: &[u8]) {
        self.0.write_all(bytes).ok();
    }

    pub fn ask(&mut self, scheme: u16, hash: &[u8]) -> Reply {
        self.send(&frame(scheme, hash));
        self.reply()
    }

    fn ask_seal(&mut self, seal_epoch: u32) -> Reply {
        self.send(&seal_frame(seal_epoch));
        self.reply()
    }

    pub fn reply(&mut self) -> Reply {
        match read_reply(&mut self.0) {
            Ok(reply) => reply,
            // Linux says this when the daemon closes and bytes of ours are still unread.
            Err(error) if error.kind() == ErrorKind::ConnectionReset => Reply::Closed,
            Err(error) => panic!("no answer and no end: {error}"),
        }
    }

    pub fn signs(&mut self) -> bool {
        matches!(self.ask(SCHEME, &HASH), Reply::Signature(_))
    }
}
