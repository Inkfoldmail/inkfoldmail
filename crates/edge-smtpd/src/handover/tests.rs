//! Against a stand-in for `edge-spool` on a real Unix socket, with opaque bytes as records.
//!
//! The records run code of the test each time the hand-over asks them for something. There the stand-in acts between two
//! frames, and nothing else happens meanwhile. The clock is paused, so a deadline costs nothing and is met exactly.

use std::fs;
use std::future::ready;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use inkfold_evp::{
    CONNECTION_BUDGET, LARGEST_MESSAGE, LARGEST_PKESK_AND_ENVELOPE, LARGEST_RECORD, Uuid,
};
use tokio::io::{ReadBuf, duplex, repeat};
use tokio::join;
use tokio::task::yield_now;
use tokio::time::{Instant, sleep};

use super::*;
use crate::session::tests::log;

mod answers;
mod cuts;
mod records;
mod uids;

const ANSWER: Duration = Duration::from_secs(60);
const ROOM: Duration = Duration::from_secs(7);
const DEADLINES: Deadlines = Deadlines {
    answer: ANSWER,
    room: ROOM,
    commit_by: None,
};

const STORED: [u8; 5] = [0, 0, 0, 1, 0xa1];

const fn refused(code: u8) -> [u8; 6] {
    [0, 0, 0, 2, 0xaf, code]
}

const DELIVERY: [u8; 16] = *b"delivery-id-mark";
const ACCOUNT: [u8; 16] = *b"account-id-marks";
const ROUTING: &[u8] = b"routing-mark";
const SIG: [u8; 64] = [0x55; 64];
/// The bytes of `Commit`, by hand.
const COMMIT: [u8; 5] = [0, 0, 0, 1, 0x24];

/// A session that waits for something that does not come fails its test: then the clock runs on by itself.
fn paused<T>(work: impl Future<Output = T>) -> T {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().start_paused(true).build().unwrap();
    runtime.block_on(async { timeout(Duration::from_hours(1), work).await.unwrap() })
}

/// The socket of a stand-in, in a directory of its own.
struct Place {
    directory: PathBuf,
    listener: UnixListener,
}

impl Place {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = loop {
            let number = NEXT.fetch_add(1, SeqCst);
            let name = format!("t12c4a-{}-{number}", std::process::id());
            let directory = std::env::temp_dir().join(name);
            match fs::create_dir(&directory) {
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                made => {
                    made.unwrap();
                    break directory;
                }
            }
        };
        let listener = UnixListener::bind(directory.join("socket")).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self {
            directory,
            listener,
        }
    }

    fn path(&self) -> PathBuf {
        self.directory.join("socket")
    }

    fn uid(&self) -> u32 {
        fs::metadata(&self.directory).unwrap().uid()
    }

    /// The next connection, which has to be there.
    fn accept(&self) -> StdStream {
        let (stream, _) = self.listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();
        stream
    }

    /// The next connection, as soon as it is there.
    async fn accepted(&self) -> UnixStream {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true).unwrap();
                    return UnixStream::from_std(stream).unwrap();
                }
                Err(_) => yield_now().await,
            }
        }
    }

    fn is_left_alone(&self) -> bool {
        matches!(self.listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock)
    }

    async fn hand_over(&self, accounts: usize, records: Vec<Fake>) -> HandedOver {
        let path = self.path();
        let spool = Spool {
            path: &path,
            uid: self.uid(),
        };
        hand_over(spool, accounts, records, DEADLINES).await
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).ok();
    }
}

/// What the stand-in does each time a record is asked for a part or for its signature.
type Hook = Arc<Mutex<dyn FnMut() + Send>>;

/// Runs `act` when something is asked for the `asked`th time.
fn at(asked: usize, act: impl FnOnce() + Send + 'static) -> Hook {
    let mut act = Some(act);
    let mut count = 0;
    Arc::new(Mutex::new(move || {
        count += 1;
        if count == asked {
            act.take().unwrap()();
        }
    }))
}

/// One sealed record.
struct Fake {
    lens: [u32; 4],
    parts: [Box<dyn AsyncRead + Send + Unpin>; 4],
    sig: Option<EdgeSig>,
    hook: Option<Hook>,
}

fn sig() -> EdgeSig {
    EdgeSig {
        edge_sig: [[0x55; 32]; 2],
    }
}

/// A record whose parts have these lengths. The bytes of part `n` are all `n`, counted from 1.
fn record(lens: [u32; 4]) -> Fake {
    let mut byte = 0;
    Fake {
        lens,
        parts: lens.map(|len| {
            byte += 1;
            Box::new(repeat(byte).take(len.into())) as _
        }),
        sig: Some(sig()),
        hook: None,
    }
}

impl Fake {
    fn with(mut self, hook: &Hook) -> Self {
        self.hook = Some(Arc::clone(hook));
        self
    }

    fn ask(&self) {
        if let Some(hook) = &self.hook {
            hook.lock().unwrap()();
        }
    }
}

impl Sealed for Fake {
    fn record(&self) -> Record<'_> {
        let [pkesk_len, envelope_len, seipd_len, previews_len] = self.lens;
        Record {
            delivery_id: DELIVERY,
            account: Uuid(ACCOUNT),
            routing: ROUTING,
            seal_epoch: 7,
            pkesk_len,
            envelope_len,
            seipd_len,
            previews_len,
        }
    }

    fn part(&mut self, part: Part) -> &mut (dyn AsyncRead + Send + Unpin) {
        self.ask();
        &mut *self.parts[match part {
            Part::Pkesk => 0,
            Part::Envelope => 1,
            Part::Seipd => 2,
            Part::Previews => 3,
        }]
    }

    fn edge_sig(self) -> impl Future<Output = Option<EdgeSig>> + Send {
        self.ask();
        ready(self.sig)
    }
}

/// Never gives a byte and never ends.
struct Never;

impl AsyncRead for Never {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}

/// All that has arrived, and whether the session has closed.
fn drain(mut stream: &StdStream) -> (Vec<u8>, bool) {
    let mut seen = Vec::new();
    let closed = match stream.read_to_end(&mut seen) {
        Ok(_) => true,
        Err(error) => {
            assert_eq!(error.kind(), ErrorKind::WouldBlock);
            false
        }
    };
    (seen, closed)
}

/// Reads all frames up to and including `Commit`.
async fn read_message(stream: &mut UnixStream) -> Vec<u8> {
    let mut seen = Vec::new();
    while !seen.ends_with(&COMMIT) {
        assert_ne!(stream.read_buf(&mut seen).await.unwrap(), 0, "no Commit");
    }
    seen
}

/// The frames in `bytes` as letters, and what the pieces of each record hold together.
fn frames(bytes: &[u8]) -> (String, Vec<Vec<u8>>) {
    let mut budget = Budget::new(CONNECTION_BUDGET);
    let (mut letters, mut records) = (String::new(), Vec::new());
    let mut rest = bytes;
    while let Ok(Some((frame, taken))) = SessionToSpool::read(rest, &mut budget) {
        letters.push(match frame {
            SessionToSpool::Record(_) => {
                records.push(Vec::new());
                'R'
            }
            SessionToSpool::Piece(piece) => {
                records.last_mut().unwrap().extend(piece.bytes);
                'P'
            }
            SessionToSpool::EdgeSig(sig) => {
                assert!(sig.edge_sig.as_flattened() == SIG);
                'S'
            }
            SessionToSpool::Commit => 'C',
        });
        rest = &rest[taken..];
    }
    (letters, records)
}

/// What stays at the end: the frames that the stand-in never read.
fn left(stream: &StdStream) -> String {
    frames(&drain(stream).0).0
}
