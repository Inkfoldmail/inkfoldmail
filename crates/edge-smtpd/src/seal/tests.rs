//! Against a stand-in for `edge-keyd` on a real Unix socket. Where a time is tested the clock is paused, so a deadline
//! costs nothing and is met exactly.

use std::fmt::Debug;
use std::fs;
use std::future::{Future, poll_fn};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream as StdStream};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::task::Poll;

use inkfold_evp::{KeydToSession, TlsSignature};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::join;
use tokio::task::yield_now;
use tokio::time::{sleep, timeout};

use super::*;
use crate::session::tests::log;

const LIMIT: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(1);

/// SCR-089's example.
const EPOCH: u32 = 16_909_060;
const DIGEST: [u8; 32] = hex("c824c4822a05e80bce40730a5a9f86e3bb538e12381ed22f85376157b462a52b");
const EDGE_SIG: [u8; 64] = hex(
    "f5944b3e9651c148ace7a495e3d2fa74c6fc3ba4d6958811e7012a230dea94fe32debb09bc0bc3e3ef657a2e97f194989b6d90a60eadf9ae4faa7f7d6771bf08",
);
/// The literal request and answer, by hand.
const REQUEST_HEAD: [u8; 9] = [0, 0, 0, 0x25, 0x12, 0x84, 0x86, 0x88, 0x08];
const ANSWER_HEAD: [u8; 5] = [0, 0, 0, 0x41, 0x92];
const REQUEST_LEN: usize = 41;

const fn hex<const N: usize>(text: &str) -> [u8; N] {
    let text = text.as_bytes();
    assert!(text.len() == 2 * N);
    let mut out = [0; N];
    let mut at = 0;
    while at < 2 * N {
        let nibble = match text[at] {
            digit @ b'0'..=b'9' => digit - b'0',
            letter => letter - b'a' + 10,
        };
        out[at / 2] = out[at / 2] << 4 | nibble;
        at += 1;
    }
    out
}

fn request(digest: [u8; 32]) -> Vec<u8> {
    [&REQUEST_HEAD[..], &digest].concat()
}

fn answer(edge_sig: [u8; 64]) -> Vec<u8> {
    [&ANSWER_HEAD[..], &edge_sig].concat()
}

fn refused(code: u8) -> [u8; 6] {
    [0, 0, 0, 2, 0x9f, code]
}

/// A test that waits for something that does not come fails: then the clock runs on by itself.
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
            let name = format!("t13c3-{}-{number}", std::process::id());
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

    /// A connection and the stand-in's end of it, which does not block.
    async fn connected(&self) -> (Keyd, StdStream) {
        let keyd = connect(&self.path(), self.uid(), LIMIT).await;
        let Ok(keyd) = keyd else {
            panic!("no connection")
        };
        let (stream, _) = self.listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();
        (keyd, stream)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).ok();
    }
}

/// All that has arrived, and whether the session has closed.
fn drain(mut stream: &StdStream) -> (Vec<u8>, bool) {
    let mut seen = Vec::new();
    let closed = match stream.read_to_end(&mut seen) {
        Ok(_) => true,
        // A reset is a close too.
        Err(error) if error.kind() == ErrorKind::ConnectionReset => true,
        Err(error) => {
            assert_eq!(error.kind(), ErrorKind::WouldBlock);
            false
        }
    };
    (seen, closed)
}

fn peer(stream: StdStream) -> UnixStream {
    UnixStream::from_std(stream).unwrap()
}

async fn read_request(stream: &mut UnixStream) -> Vec<u8> {
    let mut seen = vec![0; REQUEST_LEN];
    stream.read_exact(&mut seen).await.unwrap();
    seen
}

/// One request against a stand-in that writes `answer` and stays. Gives the result, and what the stand-in saw.
async fn served(answer: &[u8]) -> (Result<(Keyd, EdgeSig), NoSeal>, StdStream) {
    let place = Place::new();
    let (keyd, mut stream) = place.connected().await;
    let (result, stream) = join!(keyd.seal(EPOCH, DIGEST, LIMIT), async {
        let mut seen = Vec::<u8>::new();
        while seen.len() < REQUEST_LEN {
            let mut buffer = [0; 64];
            match stream.read(&mut buffer) {
                Ok(0) => panic!("closed before the whole request"),
                Ok(read) => seen.extend(&buffer[..read]),
                Err(_) => yield_now().await,
            }
        }
        assert_eq!(seen, request(DIGEST));
        stream.write_all(answer).unwrap();
        stream
    });
    (result, stream)
}

/// Why there is no seal.
fn why(result: Result<(Keyd, EdgeSig), NoSeal>) -> NoSeal {
    result.err().expect("a seal")
}

fn seal_of(result: Result<(Keyd, EdgeSig), NoSeal>) -> (Keyd, [u8; 64]) {
    let Ok((keyd, sig)) = result else {
        panic!("no seal")
    };
    let mut bytes = [0; 64];
    bytes.copy_from_slice(sig.edge_sig.as_flattened());
    (keyd, bytes)
}

async fn once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    poll_fn(|context| Poll::Ready(future.as_mut().poll(context))).await
}

/// Polls `future` until the stand-in has the whole request, and then no more.
async fn until_asked<F: Future>(mut future: Pin<&mut F>, mut stream: &StdStream) {
    let mut seen = 0;
    while seen < REQUEST_LEN {
        assert!(once(future.as_mut()).await.is_pending());
        match stream.read(&mut [0; 64]) {
            Ok(0) => panic!("closed before the whole request"),
            Ok(read) => seen += read,
            Err(_) => yield_now().await,
        }
    }
    assert_eq!(seen, REQUEST_LEN);
}

#[test]
fn the_example_of_scr_089() {
    paused(async {
        let (result, stream) = served(&answer(EDGE_SIG)).await;
        let (_keyd, sig) = seal_of(result);
        assert_eq!(sig, EDGE_SIG);
        // Nothing more was sent, and the connection is open.
        assert_eq!(drain(&stream), (Vec::new(), false));
    });
}

#[test]
fn two_requests_on_one_connection() {
    paused(async {
        let place = Place::new();
        let (keyd, stream) = place.connected().await;
        let mut stream = peer(stream);
        let (result, ()) = join!(keyd.seal(EPOCH, DIGEST, LIMIT), async {
            assert_eq!(read_request(&mut stream).await, request(DIGEST));
            for byte in answer(EDGE_SIG) {
                // Nothing comes before the answer is whole.
                let early = stream.try_read(&mut [0; 1]);
                assert!(early.is_err_and(|error| error.kind() == ErrorKind::WouldBlock));
                stream.write_all(&[byte]).await.unwrap();
                for _ in 0..3 {
                    yield_now().await;
                }
            }
        });
        let (keyd, sig) = seal_of(result);
        assert_eq!(sig, EDGE_SIG);
        let (result, ()) = join!(keyd.seal(EPOCH, [7; 32], LIMIT), async {
            assert_eq!(read_request(&mut stream).await, request([7; 32]));
            stream.write_all(&answer([9; 64])).await.unwrap();
        });
        assert_eq!(seal_of(result).1, [9; 64]);
    });
}

#[test]
fn an_answer_that_waits_before_the_request_on_a_new_connection() {
    paused(async {
        let place = Place::new();
        let (keyd, mut stream) = place.connected().await;
        stream.write_all(&answer(EDGE_SIG)).unwrap();
        assert!(why(keyd.seal(EPOCH, DIGEST, LIMIT).await) == NoSeal::Broken);
        assert_eq!(drain(&stream), (Vec::new(), true));
    });
}

#[test]
fn an_answer_that_waits_before_the_request_on_a_used_connection() {
    paused(async {
        let place = Place::new();
        let (keyd, stream) = place.connected().await;
        let mut stream = peer(stream);
        let (result, ()) = join!(keyd.seal(EPOCH, DIGEST, LIMIT), async {
            read_request(&mut stream).await;
            stream.write_all(&answer(EDGE_SIG)).await.unwrap();
        });
        let (keyd, _) = seal_of(result);
        let mut stream = stream.into_std().unwrap();
        stream.write_all(&answer(EDGE_SIG)).unwrap();
        assert!(why(keyd.seal(EPOCH, DIGEST, LIMIT).await) == NoSeal::Broken);
        assert_eq!(drain(&stream), (Vec::new(), true));
    });
}

/// The 70th byte comes while nobody polls, in the same write as the answer or in one of its own.
#[test]
fn a_byte_behind_the_answer() {
    let mut long = answer(EDGE_SIG);
    long.push(0);
    for writes in [vec![long], vec![answer(EDGE_SIG), vec![0]]] {
        paused(async {
            let place = Place::new();
            let (keyd, mut stream) = place.connected().await;
            let mut asking = pin!(keyd.seal(EPOCH, DIGEST, LIMIT));
            until_asked(asking.as_mut(), &stream).await;
            for bytes in &writes {
                stream.write_all(bytes).unwrap();
            }
            assert!(why(asking.await) == NoSeal::Broken);
        });
    }
}

#[test]
fn a_close_behind_the_answer() {
    paused(async {
        let place = Place::new();
        let (keyd, mut stream) = place.connected().await;
        let mut asking = pin!(keyd.seal(EPOCH, DIGEST, LIMIT));
        until_asked(asking.as_mut(), &stream).await;
        stream.write_all(&answer(EDGE_SIG)).unwrap();
        drop(stream);
        assert!(why(asking.await) == NoSeal::Broken);
    });
}

#[test]
fn a_tls_signature_of_64_bytes_is_not_a_seal() {
    let mut bytes = Vec::new();
    let tls = TlsSignature {
        signature: &EDGE_SIG,
    };
    assert!(KeydToSession::TlsSignature(tls).write(&mut bytes).is_ok());
    paused(async {
        let (result, stream) = served(&bytes).await;
        assert!(why(result) == NoSeal::Broken);
        assert!(drain(&stream).1);
    });
    // With 63 bytes it has the `len` of a seal.
    let mut bytes = Vec::new();
    let tls = TlsSignature {
        signature: &EDGE_SIG[..63],
    };
    assert!(KeydToSession::TlsSignature(tls).write(&mut bytes).is_ok());
    assert_eq!(bytes.len(), answer(EDGE_SIG).len());
    paused(async {
        let (result, stream) = served(&bytes).await;
        assert!(why(result) == NoSeal::Broken);
        assert!(drain(&stream).1);
    });
}

/// The answer in `pieces` parts, the first after `first` and each other one `gap` after the one before.
async fn answered_after(first: Duration, gap: Duration, pieces: usize) -> Option<NoSeal> {
    let place = Place::new();
    let (keyd, stream) = place.connected().await;
    let mut stream = peer(stream);
    let (result, ()) = join!(keyd.seal(EPOCH, DIGEST, LIMIT), async {
        read_request(&mut stream).await;
        sleep(first).await;
        let bytes = answer(EDGE_SIG);
        for (number, piece) in bytes.chunks(bytes.len().div_ceil(pieces)).enumerate() {
            if number > 0 {
                sleep(gap).await;
            }
            // The session may be gone.
            stream.write_all(piece).await.ok();
        }
    });
    match result {
        Ok(_) => None,
        Err(why) => {
            // The close.
            assert_eq!(stream.read(&mut [0; 1]).await.unwrap_or(0), 0);
            Some(why)
        }
    }
}

#[test]
fn one_deadline_for_the_whole_exchange() {
    paused(async {
        assert!(
            answered_after(LIMIT.saturating_sub(TICK), Duration::ZERO, 1)
                .await
                .is_none()
        );
        assert!(answered_after(LIMIT + TICK, Duration::ZERO, 1).await == Some(NoSeal::Late));
        // Each part in time, and the whole of them not.
        assert!(answered_after(LIMIT / 2, LIMIT / 2 + TICK, 3).await == Some(NoSeal::Late));
        // The same in two parts: the last read starts at the first part and alone is in time.
        assert!(answered_after(LIMIT / 2, LIMIT / 2 + TICK, 2).await == Some(NoSeal::Late));
        // No byte at all.
        assert!(answered_after(LIMIT * 2, Duration::ZERO, 1).await == Some(NoSeal::Late));
    });
}

#[test]
fn a_refusal_closes_and_is_not_asked_again() {
    for (code, refusal) in [
        (1, Refusal::NotAllowed),
        (2, Refusal::OverLimit),
        (3, Refusal::WrongValue),
        (4, Refusal::Failed),
    ] {
        paused(async {
            let (result, stream) = served(&refused(code)).await;
            let why = why(result);
            assert!(why == NoSeal::Refused(refusal), "{code}");
            assert_eq!(drain(&stream), (Vec::new(), true), "{code}");
        });
    }
}

#[test]
fn an_answer_that_is_cut_or_broken() {
    let whole = answer(EDGE_SIG);
    for cut in 0..whole.len() {
        paused(async {
            let place = Place::new();
            let (keyd, stream) = place.connected().await;
            let mut stream = peer(stream);
            let (result, ()) = join!(keyd.seal(EPOCH, DIGEST, LIMIT), async {
                read_request(&mut stream).await;
                stream.write_all(&whole[..cut]).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            assert!(why(result) == NoSeal::Broken, "{cut}");
        });
    }
    // A `len` of 516 and a type of another link are refused before the body: the stand-in stays and sends none. And
    // code 5.
    for bytes in [&[0, 0, 2, 4][..], &[0, 0, 0, 0x41, 0xa1], &refused(5)] {
        paused(async {
            let (result, stream) = served(bytes).await;
            assert!(why(result) == NoSeal::Broken, "{bytes:?}");
            assert!(drain(&stream).1);
        });
    }
}

#[test]
fn a_listener_with_another_uid_gets_no_byte() {
    paused(async {
        let place = Place::new();
        let result = connect(&place.path(), place.uid() + 1, LIMIT).await;
        assert!(result.err() == Some(NoSeal::Absent));
        let (stream, _) = place.listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();
        assert_eq!(drain(&stream), (Vec::new(), true));
        // Nothing listens.
        let nowhere = place.directory.join("none");
        let result = connect(&nowhere, place.uid(), LIMIT).await;
        assert!(result.err() == Some(NoSeal::Absent));
    });
}

#[test]
fn a_dropped_future_closes() {
    paused(async {
        let place = Place::new();
        // `connect`, at its one await.
        {
            let path = place.path();
            let mut connecting = pin!(connect(&path, place.uid(), LIMIT));
            assert!(once(connecting.as_mut()).await.is_pending());
        }
        let (stream, _) = place.listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();
        assert_eq!(drain(&stream), (Vec::new(), true));

        // `seal`, before its first poll, and waiting for the `len` (0 bytes sent), the type byte (4) and the body (5).
        let (keyd, stream) = place.connected().await;
        drop(keyd.seal(EPOCH, DIGEST, LIMIT));
        assert_eq!(drain(&stream), (Vec::new(), true));
        for sent in [0, 4, 5] {
            let (keyd, mut stream) = place.connected().await;
            {
                let mut asking = pin!(keyd.seal(EPOCH, DIGEST, LIMIT));
                until_asked(asking.as_mut(), &stream).await;
                stream.write_all(&answer(EDGE_SIG)[..sent]).unwrap();
                for _ in 0..3 {
                    yield_now().await;
                    assert!(once(asking.as_mut()).await.is_pending());
                }
                assert_eq!(drain(&stream), (Vec::new(), false), "{sent}");
            }
            assert_eq!(drain(&stream), (Vec::new(), true), "{sent}");
        }
    });
}

/// Holds for a type without `Debug`. For one with it, the call does not compile.
trait NoDebug<Marker> {
    fn has_none() {}
}
struct WithDebug;
impl<T> NoDebug<()> for T {}
impl<T: Debug> NoDebug<WithDebug> for T {}

#[test]
fn inv_7_no_digest_and_no_seal_in_a_log_line_or_a_debug() {
    <Keyd as NoDebug<_>>::has_none();
    <EdgeSig as NoDebug<_>>::has_none();
    log::install();
    let digest = *b"digest-mark-digest-mark-digest-m";
    let sig = *b"seal-mark-seal-mark-seal-mark-seal-mark-seal-mark-seal-mark-seal";
    paused(async {
        let place = Place::new();
        for said in [
            answer(sig),
            refused(4).to_vec(),
            [answer(sig), vec![0]].concat(),
        ] {
            let (keyd, stream) = place.connected().await;
            let mut stream = peer(stream);
            let (_result, ()) = join!(keyd.seal(EPOCH, digest, LIMIT), async {
                read_request(&mut stream).await;
                stream.write_all(&said).await.unwrap();
            });
        }
    });
    let output = log::output();
    for mark in [
        "digest-mark",
        "seal-mark",
        "6469676573742d6d61726b",
        "7365616c2d6d61726b",
        "t13c3",
    ] {
        assert!(!output.contains(mark), "{mark}");
    }
}

// With real UIDs. Root starts this in the `musl` job of CI.

/// The path of the socket that the program binds.
const SOCKET: &str = "T13C3_SOCKET";
const LISTENS: &str = "the stand-in listens";
/// `edge-keyd` in the edge image (`crates/edge-keyd/src/socket.rs`).
const EDGE_KEYD: u32 = 47_104;
/// Nobody on the edge.
const OTHER: u32 = 47_103;

/// A stand-in as a process of its own. It answers a whole request with a seal, and any other bytes with its failure.
/// In any other run it does nothing.
#[test]
fn the_program() {
    let Some(path) = std::env::var_os(SOCKET) else {
        return;
    };
    let listener = UnixListener::bind(path).unwrap();
    println!("{LISTENS}");
    let (mut stream, _) = listener.accept().unwrap();
    let mut seen = Vec::<u8>::new();
    let mut buffer = [0; 64];
    while seen.len() < REQUEST_LEN {
        let read = stream.read(&mut buffer).unwrap();
        if read == 0 {
            // The exit code says whether a byte came.
            assert!(seen.is_empty(), "{} bytes", seen.len());
            return;
        }
        seen.extend(&buffer[..read]);
    }
    stream.write_all(&answer(EDGE_SIG)).unwrap();
    // Until the session closes: a close behind the answer would spoil it.
    assert_eq!(stream.read(&mut buffer).unwrap(), 0);
}

#[test]
#[ignore = "needs root"]
fn only_the_real_uid_of_edge_keyd_is_trusted() {
    let (_, module) = module_path!().split_once("::").unwrap();
    for (uid, expected) in [
        (EDGE_KEYD, None),
        (OTHER, Some(NoSeal::Absent)),
        (0, Some(NoSeal::Absent)),
    ] {
        let place = Place::new();
        let directory = place.directory.join("d");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&place.directory, fs::Permissions::from_mode(0o755)).unwrap();
        chown(&directory, Some(uid), Some(uid)).unwrap();
        let path = directory.join("socket");
        let mut listener = Command::new(std::env::current_exe().unwrap())
            .args([&*format!("{module}::the_program"), "--exact", "--nocapture"])
            .env(SOCKET, &path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .uid(uid)
            .gid(uid)
            .spawn()
            .unwrap();
        let mut said = BufReader::new(listener.stdout.take().unwrap()).lines();
        assert!(said.any(|line| line.unwrap().contains(LISTENS)));
        // On the real clock: a paused one does not wait for another process.
        let mut builder = tokio::runtime::Builder::new_current_thread();
        let runtime = builder.enable_all().build().unwrap();
        let why = runtime.block_on(async {
            let keyd = connect(&path, EDGE_KEYD, LIMIT).await?;
            let (_keyd, sig) = keyd.seal(EPOCH, DIGEST, LIMIT).await?;
            assert!(sig.edge_sig.as_flattened() == EDGE_SIG);
            Ok(())
        });
        assert!(why.err() == expected, "{uid}");
        said.for_each(drop);
        assert!(listener.wait().unwrap().success(), "{uid}");
    }
}
