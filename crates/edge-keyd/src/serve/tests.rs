//! A real daemon on a real Unix socket, under the UID of the test. Root cannot run these: UID 0 has no role.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use rustls::SignatureScheme;
use rustls::sign::Signer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::key::tests::P256;

mod handshake;
mod limits;
mod log;
mod order;
mod properties;

/// More than any test needs. A test that waits this long has failed.
const LONG: Duration = Duration::from_secs(10);
const HASH: [u8; 32] = [9; 32];
/// The scheme of [`P256`].
const SCHEME: u16 = 0x0403;
/// The largest request: a hash of 48 bytes in the frame below.
const BUDGET: usize = 53;

/// Bytes for the tests only, and no proposal for the real frames (SCR-051 has those).
///
/// A request is the length of what follows (`u16`), a byte 1, the scheme (`u16`) and the hash. An answer is a code,
/// 0 for a signature, then the signature with its length (`u16`), which is empty for a refusal.
struct TestFrames;

impl Frames for TestFrames {
    async fn read(
        &self,
        stream: &mut (impl AsyncRead + Unpin + Send),
        mut budget: Budget,
    ) -> Result<Request, Unreadable> {
        budget.charge(2)?;
        let length = stream.read_u16().await?.into();
        budget.charge(length)?;
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await?;
        let [1, high, low, hash @ ..] = &*body else {
            return Err(Unreadable::Broken);
        };
        Ok(Request::SignTls {
            scheme: u16::from_be_bytes([*high, *low]),
            transcript_hash: Redacted::new(hash.to_vec()),
        })
    }

    async fn write(
        &self,
        stream: &mut (impl AsyncWrite + Unpin + Send),
        answer: &Answer,
    ) -> io::Result<()> {
        let (code, signature) = match answer {
            Answer::TlsSignature(signature) => (0, &**signature.expose_redacted()),
            Answer::Refused(refusal) => (code(*refusal), &[][..]),
        };
        let length = u16::try_from(signature.len()).unwrap();
        let bytes = [&[code], &length.to_be_bytes()[..], signature].concat();
        stream.write_all(&bytes).await
    }
}

fn code(refusal: Refusal) -> u8 {
    match refusal {
        Refusal::NotAllowed => 1,
        Refusal::OverLimit => 2,
        Refusal::WrongValue => 3,
        Refusal::Failed => 4,
    }
}

/// Reads as [`TestFrames`] and never gets an answer out.
struct NeverAnswers;

impl Frames for NeverAnswers {
    async fn read(
        &self,
        stream: &mut (impl AsyncRead + Unpin + Send),
        budget: Budget,
    ) -> Result<Request, Unreadable> {
        TestFrames.read(stream, budget).await
    }

    fn write(
        &self,
        _: &mut (impl AsyncWrite + Unpin + Send),
        _: &Answer,
    ) -> impl Future<Output = io::Result<()>> + Send {
        std::future::pending()
    }
}

fn frame(scheme: u16, hash: &[u8]) -> Vec<u8> {
    let length = u16::try_from(3 + hash.len()).unwrap();
    [&length.to_be_bytes()[..], &[1], &scheme.to_be_bytes(), hash].concat()
}

#[derive(Clone, Default)]
struct FakeAudit {
    entries: Arc<Mutex<Vec<Entry>>>,
    fails: bool,
    /// Never comes back from an entry with this outcome.
    hangs_on: Option<Outcome>,
}

impl Audit for FakeAudit {
    async fn record(&self, entry: Entry) -> Result<(), AuditFailed> {
        lock(&self.entries).push(entry);
        if self.hangs_on == Some(entry.outcome) {
            std::future::pending::<()>().await;
        }
        if self.fails { Err(AuditFailed) } else { Ok(()) }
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
fn settings(mine: u32) -> Settings {
    let role = |uid| RoleSettings {
        uid,
        connections: 8,
        requests: 1_000_000,
    };
    Settings {
        edge_smtpd: role(mine),
        edge_out: role(mine + 1),
        window: LONG,
        read_deadline: LONG * 10,
        write_deadline: LONG * 10,
        audit_deadline: LONG * 10,
        budget: BUDGET,
        accept_pause: Duration::from_millis(1),
    }
}

fn as_edge_out(settings: &mut Settings) {
    std::mem::swap(&mut settings.edge_smtpd.uid, &mut settings.edge_out.uid);
}

fn as_nobody(settings: &mut Settings) {
    settings.edge_smtpd.uid += 2;
}

fn runtime() -> tokio::runtime::Runtime {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_all().build().unwrap()
}

fn new_path() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let next = NEXT.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("keyd-{}-{next}", std::process::id()))
}

/// A daemon on a thread of its own, until the test program ends.
struct Running {
    path: PathBuf,
    mine: u32,
    entries: Arc<Mutex<Vec<Entry>>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        fs::remove_file(&self.path).ok();
    }
}

fn start_with(
    frames: impl Frames,
    key: TlsKey,
    audit: FakeAudit,
    change: impl FnOnce(&mut Settings),
) -> Running {
    let path = new_path();
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    // From the file system, so the kernel's word about the peer is not compared with itself.
    let mine = fs::metadata(&path).unwrap().uid();
    let mut settings = settings(mine);
    change(&mut settings);
    let entries = Arc::clone(&audit.entries);
    let daemon = Arc::new(Daemon::new(settings, key, frames, audit).unwrap());
    thread::spawn(move || {
        runtime().block_on(async {
            serve(UnixListener::from_std(listener).unwrap(), daemon).await;
        });
    });
    Running {
        path,
        mine,
        entries,
    }
}

/// A daemon with the P-256 key made from 7.
fn start(change: impl FnOnce(&mut Settings)) -> Running {
    start_with(TestFrames, P256.load(7), FakeAudit::default(), change)
}

impl Running {
    fn connect(&self) -> Client {
        let stream = std::os::unix::net::UnixStream::connect(&self.path).unwrap();
        stream.set_read_timeout(Some(LONG)).unwrap();
        stream.set_write_timeout(Some(LONG)).unwrap();
        Client(stream)
    }

    fn entries(&self) -> Vec<Entry> {
        lock(&self.entries).clone()
    }

    /// The outcomes in the audit, in order.
    fn outcomes(&self) -> Vec<Outcome> {
        self.entries().iter().map(|entry| entry.outcome).collect()
    }
}

struct Client(std::os::unix::net::UnixStream);

#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Signature(Vec<u8>),
    Refused(u8),
    /// The end of the stream, and not one byte before it.
    Closed,
}

const NOT_ALLOWED: Reply = Reply::Refused(1);
const OVER_LIMIT: Reply = Reply::Refused(2);
const WRONG_VALUE: Reply = Reply::Refused(3);
const FAILED: Reply = Reply::Refused(4);

impl Client {
    /// The daemon may have closed already; then the next read says so.
    fn send(&mut self, bytes: &[u8]) {
        self.0.write_all(bytes).ok();
    }

    fn ask(&mut self, scheme: u16, hash: &[u8]) -> Reply {
        self.send(&frame(scheme, hash));
        self.reply()
    }

    fn reply(&mut self) -> Reply {
        let mut code = [0];
        match self.0.read(&mut code) {
            Ok(0) => return Reply::Closed,
            Ok(_) => {}
            // Linux says this when the daemon closes and bytes of ours are still unread.
            Err(error) if error.kind() == ErrorKind::ConnectionReset => return Reply::Closed,
            Err(error) => panic!("no answer and no end: {error}"),
        }
        let mut length = [0; 2];
        self.0.read_exact(&mut length).unwrap();
        let mut signature = vec![0; u16::from_be_bytes(length).into()];
        self.0.read_exact(&mut signature).unwrap();
        match code {
            [0] => Reply::Signature(signature),
            [code] => {
                assert_eq!(signature, b"");
                Reply::Refused(code)
            }
        }
    }

    fn signs(&mut self) -> bool {
        matches!(self.ask(SCHEME, &HASH), Reply::Signature(_))
    }
}
