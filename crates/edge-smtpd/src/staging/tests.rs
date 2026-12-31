//! Against a stand-in for `edge-spool` on a real Unix socket. The clock is paused, so a deadline costs nothing and is
//! met exactly.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use inkfold_evp::{Stage, Staged as Back};
use tokio::net::UnixListener;
use tokio::time::sleep;

use super::*;
use crate::session::tests::log;

mod uids;

pub(crate) const DEADLINES: Deadlines = Deadlines {
    answer: Duration::from_secs(60),
    room: Duration::from_secs(7),
};
const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
/// One chunk of plaintext.
const CHUNK: usize = 65_536;
/// The most that one network may hold with the least `S`.
const SHARE: u64 = 52_441_616;
const SHARE_BYTES: usize = 52_441_616;
const NO_ROOM: [u8; 6] = [0, 0, 0, 2, 0xaf, 1];
/// Far above what a socket holds on any system, so that the session is still sending when the stand-in answers.
const LONG: usize = 32 * CHUNK;

/// A session that waits for something that does not come fails its test: then the clock runs on by itself.
pub(crate) fn paused<T>(work: impl Future<Output = T>) -> T {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().start_paused(true).build().unwrap();
    runtime.block_on(async { timeout(Duration::from_hours(1), work).await.unwrap() })
}

/// The socket of a stand-in, in a directory of its own.
pub(crate) struct Place {
    directory: PathBuf,
}

impl Place {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = loop {
            let number = NEXT.fetch_add(1, SeqCst);
            let name = format!("t12c4b-{}-{number}", std::process::id());
            let directory = std::env::temp_dir().join(name);
            match fs::create_dir(&directory) {
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                made => {
                    made.unwrap();
                    break directory;
                }
            }
        };
        Self { directory }
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.directory.join("socket")
    }

    pub(crate) fn spool<'a>(&self, path: &'a Path) -> Spool<'a> {
        let uid = fs::metadata(&self.directory).unwrap().uid();
        Spool { path, uid }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).ok();
    }
}

/// What a stand-in has had.
#[derive(Default)]
pub(crate) struct Had {
    pub(crate) connections: usize,
    pub(crate) closed: usize,
    /// The bytes of every `Stage`, for each connection.
    pub(crate) files: Vec<Vec<Vec<u8>>>,
    pub(crate) read_backs: usize,
    /// Every byte that came, on any connection.
    pub(crate) bytes: Vec<u8>,
}

/// Changes the file on its way back: the number of the read, from 1, and the file.
type Change = Box<dyn FnMut(usize, &mut Vec<u8>) + Send>;

/// Does what `edge-spool` does with `Stage` and `ReadBack`.
pub(crate) struct Spool0 {
    pub(crate) place: Place,
    pub(crate) had: Arc<Mutex<Had>>,
}

impl Spool0 {
    pub(crate) fn honest() -> Self {
        Self::changing(Box::new(|_, _| {}))
    }

    fn changing(change: Change) -> Self {
        let place = Place::new();
        let listener = UnixListener::bind(place.path()).unwrap();
        let had = Arc::<Mutex<Had>>::default();
        let change = Arc::new(Mutex::new(change));
        let shared = Arc::clone(&had);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(serve(stream, Arc::clone(&shared), Arc::clone(&change)));
            }
        });
        Self { place, had }
    }

    pub(crate) fn had(&self) -> MutexGuard<'_, Had> {
        self.had.lock().unwrap()
    }

    /// The file of a connection.
    fn file(&self, connection: usize) -> Vec<u8> {
        self.had().files[connection].concat()
    }

    async fn all_closed(&self) {
        // A sleep, so that the paused clock moves on; a bound, so that this fails and does not hang.
        for _ in 0..1000 {
            {
                let had = self.had();
                if had.connections > 0 && had.closed == had.connections {
                    return;
                }
            }
            sleep(Duration::from_millis(1)).await;
        }
        panic!("a connection was not closed");
    }

    async fn stage<'a>(
        &self,
        budgets: &'a Budgets,
        message: &[u8],
    ) -> Result<Staged<'a>, NotStaged> {
        let path = self.place.path();
        stage(self.place.spool(&path), budgets, message).await
    }
}

async fn serve(mut stream: UnixStream, had: Arc<Mutex<Had>>, change: Arc<Mutex<Change>>) {
    let number = {
        let mut had = had.lock().unwrap();
        had.connections += 1;
        had.files.push(Vec::new());
        had.files.len() - 1
    };
    let mut held = Vec::new();
    let mut buffer = vec![0; CHUNK];
    'all: loop {
        let mut budget = Budget::new(usize::MAX);
        while let Some((frame, used)) = StagingToSpool::read(&held, &mut budget).unwrap() {
            let back = match frame {
                StagingToSpool::Stage(Stage { bytes }) => {
                    had.lock().unwrap().files[number].push(bytes.to_vec());
                    None
                }
                StagingToSpool::ReadBack => {
                    let mut had = had.lock().unwrap();
                    had.read_backs += 1;
                    let mut file = had.files[number].concat();
                    change.lock().unwrap()(had.read_backs, &mut file);
                    Some(file)
                }
            };
            held.drain(..used);
            if let Some(file) = back
                && stream.write_all(&staged_frames(&file)).await.is_err()
            {
                break 'all;
            }
        }
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                had.lock().unwrap().bytes.extend_from_slice(&buffer[..read]);
                held.extend_from_slice(&buffer[..read]);
            }
        }
    }
    had.lock().unwrap().closed += 1;
}

fn staged_frames(file: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for bytes in file.chunks(CHUNK) {
        SpoolToStaging::Staged(Back { bytes })
            .write(&mut out)
            .unwrap();
    }
    out
}

pub(crate) async fn stage<'a>(
    spool: Spool<'_>,
    budgets: &'a Budgets,
    message: &[u8],
) -> Result<Staged<'a>, NotStaged> {
    let mut staging = Staging::new(spool, budgets, PEER, DEADLINES)?;
    for piece in message.chunks(4096) {
        staging.piece(piece).await?;
    }
    staging.end().await
}

/// Reads to `None` or to an error, and gives what came too.
pub(crate) async fn read_all(staged: &mut Staged<'_>, room: usize) -> (Vec<u8>, Option<NotStaged>) {
    let mut out = vec![0; room];
    let mut text = Vec::new();
    loop {
        match staged.read_back(&mut out).await {
            Ok(Some(count)) => {
                text.extend_from_slice(&out[..count]);
                // A bound, so that a read that does not end fails and does not hang.
                let in_bounds = text.len() as u64 <= staged.length();
                assert!(in_bounds && (count > 0 || room == 0), "no end");
            }
            Ok(None) => return (text, None),
            Err(why) => return (text, Some(why)),
        }
    }
}

fn message(length: usize) -> Vec<u8> {
    (0..length)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect()
}

fn staged_length(message: usize) -> usize {
    message + 16 * message.div_ceil(CHUNK) + 16
}

fn budgets() -> Budgets {
    Budgets::new(0)
}

fn held(budgets: &Budgets) -> u64 {
    let state = budgets.state();
    // A network that holds nothing is not kept (INV-5).
    assert!(state.held.values().all(|bytes| *bytes > 0));
    state.held.values().sum()
}

fn contains(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

#[test]
fn the_spool_sees_no_plaintext() {
    paused(async {
        let spool = Spool0::honest();
        let budgets = budgets();
        let marker = b"the plaintext of this message is a marker ";
        let text: Vec<u8> = marker.iter().copied().cycle().take(3 * CHUNK).collect();
        let mut staged = spool.stage(&budgets, &text).await.unwrap();
        assert_eq!(staged.length(), text.len() as u64);
        assert_eq!(read_all(&mut staged, 1000).await, (text.clone(), None));
        let file = spool.file(0);
        // The key and the salt are inside `inkfold-pgp`, and no type gives them out. These bytes are all that was
        // sent: the chunks and their tags, with no room for either.
        assert_eq!(file.len(), staged_length(text.len()));
        let had = spool.had();
        let headers = had.files[0].iter().map(|frame| stage_header(frame.len()).1);
        assert_eq!(had.bytes.len(), file.len() + headers.sum::<usize>() + 5);
        assert!(!contains(&had.bytes, &marker[..16]));
        assert!(!contains(&file, &marker[..16]));
    });
}

#[test]
fn the_header_of_stage_is_that_of_the_codec() {
    for length in [1, 127, 128, 16_383, 16_384, 65_535, CHUNK] {
        let bytes = vec![7; length];
        let mut whole = Vec::new();
        StagingToSpool::Stage(Stage { bytes: &bytes })
            .write(&mut whole)
            .unwrap();
        let (header, at) = stage_header(length);
        assert_eq!(header[..at], whole[..whole.len() - length], "{length}");
    }
}

/// What is done to the file on its way back.
type Damage = fn(&mut Vec<u8>, &[u8]);

#[test]
fn inv_1_tampering_gives_451() {
    const SEAL: usize = 65_552;
    let cases: [(&str, Damage); 12] = [
        ("a bit of the first chunk", |file, _| file[10] ^= 1),
        ("a bit of the third chunk", |file, _| {
            file[2 * SEAL + 10] ^= 1;
        }),
        ("a bit of the last chunk", |file, _| {
            file[3 * SEAL + 10] ^= 1;
        }),
        ("a bit of the final tag", |file, _| {
            *file.last_mut().unwrap() ^= 1;
        }),
        ("two chunks swapped", |file, _| {
            let (first, second) = file.split_at_mut(SEAL);
            first.swap_with_slice(&mut second[..SEAL]);
        }),
        ("a chunk repeated", |file, _| file.copy_within(..SEAL, SEAL)),
        ("a chunk left out", |file, _| {
            file.drain(SEAL..2 * SEAL);
        }),
        ("cut at the end of a chunk", |file, _| {
            file.truncate(2 * SEAL);
        }),
        ("bytes added", |file, _| file.extend_from_slice(&[0; 100])),
        ("the file of another message", |file, other| {
            *file = other.to_vec();
        }),
        ("one byte more", |file, _| file.push(0)),
        ("one byte fewer", |file, _| {
            file.pop();
        }),
    ];
    let text = message(3 * CHUNK + 100);
    for (name, damage) in cases {
        paused(async {
            let other = Arc::new(Mutex::new(Vec::new()));
            let others = Arc::clone(&other);
            let spool = Spool0::changing(Box::new(move |_, file| {
                damage(file, &others.lock().unwrap());
            }));
            let budgets = budgets();
            // Staged first, so that its file is there to be given in place of the next one.
            drop(spool.stage(&budgets, &text).await.unwrap());
            spool.all_closed().await;
            *other.lock().unwrap() = spool.file(0);
            let mut staged = spool.stage(&budgets, &text).await.unwrap();
            let (given, end) = read_all(&mut staged, 5000).await;
            assert_eq!(end, Some(NotStaged::Failed), "{name}");
            assert!(text.starts_with(&given), "{name}");
            let flipped = match name {
                "a bit of the first chunk" => Some(0),
                "a bit of the third chunk" => Some(2),
                "a bit of the last chunk" => Some(3),
                _ => None,
            };
            if let Some(chunk) = flipped {
                assert!(given.len() <= chunk * CHUNK, "{name}: {}", given.len());
            }
            assert_eq!(spool.had().connections, 2, "{name}");
        });
    }
}

#[test]
fn each_message_has_its_own_key_and_salt() {
    paused(async {
        let spool = Spool0::honest();
        let budgets = budgets();
        for _ in 0..2 {
            drop(spool.stage(&budgets, b"the same text").await.unwrap());
        }
        spool.all_closed().await;
        assert_ne!(spool.file(0), spool.file(1));
    });
}

#[test]
fn frames_at_the_border() {
    // One chunk, so 32 bytes of tags.
    for (length, frames) in [
        (1, vec![33]),
        (CHUNK - 33, vec![CHUNK - 1]),
        (CHUNK - 32, vec![CHUNK]),
        (CHUNK - 31, vec![CHUNK, 1]),
        (CHUNK, vec![CHUNK, 32]),
    ] {
        paused(async {
            let spool = Spool0::honest();
            let budgets = budgets();
            let path = spool.place.path();
            let mut staging =
                Staging::new(spool.place.spool(&path), &budgets, PEER, DEADLINES).unwrap();
            // Nothing is opened at `DATA`, nor before a frame is full.
            staging.piece(&message(length)[..length / 2]).await.unwrap();
            sleep(Duration::from_secs(1)).await;
            assert_eq!(spool.had().connections, 0, "{length}");
            staging.piece(&message(length)[length / 2..]).await.unwrap();
            let mut staged = staging.end().await.unwrap();
            assert_eq!(read_all(&mut staged, CHUNK).await.1, None, "{length}");
            drop(staged);
            spool.all_closed().await;
            let had = spool.had();
            let sent: Vec<usize> = had.files[0].iter().map(Vec::len).collect();
            assert_eq!(sent, frames, "{length}");
            assert_eq!(had.connections, 1);
        });
    }
    paused(async {
        let spool = Spool0::honest();
        let budgets = budgets();
        let path = spool.place.path();
        let mut staging =
            Staging::new(spool.place.spool(&path), &budgets, PEER, DEADLINES).unwrap();
        staging.piece(b"").await.unwrap();
        assert_eq!(staging.end().await.err(), Some(NotStaged::Empty));
        sleep(Duration::from_secs(1)).await;
        assert_eq!(spool.had().connections, 0);
    });
}

fn with_held(budgets: &Budgets, peer: &str, bytes: u64) {
    let peer = network(peer.parse().unwrap());
    budgets.state().held.insert(peer, bytes);
}

#[test]
fn the_network_has_its_quarter() {
    assert_eq!(Budgets::new(0).share, SHARE);
    assert_eq!(Budgets::new(8_000_000_000).share, 250_000_000);
    paused(async {
        let spool = Spool0::honest();
        let text = message(1000);
        let cost = staged_length(text.len()) as u64;
        let fill = SHARE - cost;
        let budgets = budgets();
        // One byte above: nothing is sent.
        with_held(&budgets, "192.0.2.200", fill + 1);
        let refused = spool.stage(&budgets, &text).await;
        assert_eq!(refused.err(), Some(NotStaged::NoRoom));
        sleep(Duration::from_secs(1)).await;
        assert_eq!(spool.had().connections, 0);
        assert_eq!(held(&budgets), fill + 1);
        assert_eq!(budgets.state().network, 1);
        // Exactly at it. Given back when the staged message is dropped, not before.
        with_held(&budgets, "192.0.2.200", fill);
        let staged = spool.stage(&budgets, &text).await.unwrap();
        assert_eq!(held(&budgets), SHARE);
        drop(staged);
        assert_eq!(held(&budgets), fill);
    });
    // Two addresses of one /24 and of one /64 share; two outside do not.
    for (one, other, shared) in [
        ("192.0.2.1", "192.0.2.255", true),
        ("192.0.2.1", "192.0.3.1", false),
        ("2001:db8:0:1::1", "2001:db8:0:1:ffff::1", true),
        ("2001:db8:0:1::1", "2001:db8:0:2::1", false),
    ] {
        let budgets = budgets();
        let charge = |peer: &str, bytes| {
            let mut charge = Charge {
                budgets: &budgets,
                network: network(peer.parse().unwrap()),
                bytes: 0,
            };
            (charge.add(bytes), charge)
        };
        let (first, _keep) = charge(one, SHARE_BYTES);
        assert_eq!(first, Ok(()));
        assert_eq!(charge(other, 1).0.is_err(), shared, "{one} {other}");
    }
}

#[test]
fn a_full_spool_ends_one_message() {
    paused(async {
        let place = Place::new();
        let listener = UnixListener::bind(place.path()).unwrap();
        let path = place.path();
        let budgets = budgets();
        let text = message(LONG);
        let full = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.read_exact(&mut vec![0; CHUNK + 8]).await.unwrap();
            stream.write_all(&NO_ROOM).await.unwrap();
            stream
        };
        let (_stream, refused) = tokio::join!(full, stage(place.spool(&path), &budgets, &text));
        assert_eq!(refused.err(), Some(NotStaged::NoRoom));
        assert_eq!(budgets.state().spool, 1);
        assert_eq!(held(&budgets), 0);
        drop(listener);
        fs::remove_file(&path).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        let had = Arc::<Mutex<Had>>::default();
        let change: Change = Box::new(|_, _| {});
        let next = async {
            let (stream, _) = listener.accept().await.unwrap();
            serve(stream, had, Arc::new(Mutex::new(change))).await;
        };
        let small = async {
            let mut staged = stage(place.spool(&path), &budgets, b"small").await?;
            Ok::<_, NotStaged>(read_all(&mut staged, 10).await)
        };
        let ((), read) = tokio::join!(next, small);
        assert_eq!(read, Ok((b"small".to_vec(), None)));
    });
}

#[test]
fn the_counts_are_written_at_most_once_a_minute() {
    log::install();
    paused(async {
        let budgets = budgets();
        budgets.state().network = 7000;
        let lines = || {
            let output = log::output();
            let counts = |line: &&str| {
                line.contains("staging refused for a full budget") && line.contains("network=\"700")
            };
            output.lines().filter(counts).count()
        };
        budgets.refused(Full::Network);
        budgets.refused(Full::Spool);
        sleep(Duration::from_secs(59)).await;
        budgets.refused(Full::Spool);
        assert_eq!(lines(), 1);
        sleep(Duration::from_secs(1)).await;
        budgets.refused(Full::Spool);
        assert_eq!(lines(), 2);
    });
}

/// A stand-in by hand: the connection of one `stage`, which `act` has.
async fn against<T, F: Future<Output = T>>(
    budgets: &Budgets,
    text: &[u8],
    act: impl FnOnce(UnixStream) -> F,
) -> (T, Result<(Vec<u8>, Option<NotStaged>), NotStaged>) {
    let place = Place::new();
    let listener = UnixListener::bind(place.path()).unwrap();
    let path = place.path();
    let spool = async {
        let (stream, _) = listener.accept().await.unwrap();
        act(stream).await
    };
    let session = async {
        let mut staged = stage(place.spool(&path), budgets, text).await?;
        Ok(read_all(&mut staged, 1000).await)
    };
    tokio::join!(spool, session)
}

/// What came until the other end closed.
async fn drain(stream: &mut UnixStream) -> usize {
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    rest.len()
}

#[test]
fn a_refused_answer_is_seen_while_sending() {
    paused(async {
        let budgets = budgets();
        let text = message(LONG);
        let began = Instant::now();
        let (after, refused) = against(&budgets, &text, |mut stream| async move {
            // Reads no more than a little, and says that there is no room.
            stream.read_exact(&mut [0; 100]).await.unwrap();
            stream.write_all(&NO_ROOM).await.unwrap();
            drain(&mut stream).await
        })
        .await;
        assert_eq!(refused.err(), Some(NotStaged::NoRoom));
        assert_eq!(began.elapsed(), Duration::ZERO, "a deadline was waited out");
        assert!(after < LONG / 2, "it wrote on: {after}");
    });
}

#[test]
fn an_answer_that_is_wrong_is_a_failure() {
    let long = message(LONG);
    let short = message(100);
    let mut early = Vec::new();
    SpoolToStaging::Staged(Back { bytes: b"early" })
        .write(&mut early)
        .unwrap();
    // While sending, and as the answer to `ReadBack`.
    let answers: [(&str, &[u8]); 6] = [
        ("an unknown code", &[0, 0, 0, 2, 0xaf, 2]),
        ("code 3", &[0, 0, 0, 2, 0xaf, 3]),
        ("a broken frame", &[0, 0, 0, 0]),
        ("a `Staged` before `ReadBack`, or of a wrong length", &early),
        ("a frame that does not end", &[0, 0, 0, 9, 0xa2]),
        ("silence", &[]),
    ];
    for (name, answer) in answers {
        for (text, when) in [(&long, "sending"), (&short, "read back")] {
            paused(async {
                let budgets = budgets();
                let (_stream, result) = against(&budgets, text, |mut stream| async move {
                    let want = if when == "sending" { 100 } else { 137 + 5 };
                    stream.read_exact(&mut vec![0; want]).await.unwrap();
                    stream.write_all(answer).await.unwrap();
                    stream
                })
                .await;
                let why = result.map(|(text, why)| (text.len(), why));
                if when == "sending" {
                    assert_eq!(why, Err(NotStaged::Failed), "{name}");
                } else {
                    assert_eq!(why, Ok((0, Some(NotStaged::Failed))), "{name}");
                }
                assert_eq!(held(&budgets), 0);
            });
        }
    }
    // A close without an answer between two frames, as after the longest wait of `edge-spool`.
    for (text, want, sending) in [(&long, CHUNK + 8, true), (&short, 137 + 5, false)] {
        paused(async {
            let budgets = budgets();
            let ((), result) = against(&budgets, text, |mut stream| async move {
                stream.read_exact(&mut vec![0; want]).await.unwrap();
            })
            .await;
            let why = result.map(|(text, why)| (text.len(), why));
            if sending {
                assert_eq!(why, Err(NotStaged::Failed));
            } else {
                assert_eq!(why, Ok((0, Some(NotStaged::Failed))));
            }
            assert_eq!(budgets.state().spool, 0);
        });
    }
    // Before `ReadBack` is sent: the file itself is a wrong answer, and `Refused` 1 is still no room.
    for (name, early, expected) in [
        ("the whole file", usize::MAX, NotStaged::Failed),
        ("the first bytes of it", 3, NotStaged::Failed),
        ("a whole `Refused`", usize::MAX, NotStaged::NoRoom),
        ("the first bytes of a `Refused`", 3, NotStaged::NoRoom),
    ] {
        paused(async {
            let place = Place::new();
            let listener = UnixListener::bind(place.path()).unwrap();
            let path = place.path();
            let budgets = budgets();
            let before = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                // A `Stage` of 132 bytes with its header of 7.
                let mut sent = [0; 139];
                stream.read_exact(&mut sent).await.unwrap();
                let answer = if expected == NotStaged::NoRoom {
                    NO_ROOM.to_vec()
                } else {
                    staged_frames(&sent[7..])
                };
                let (first, rest) = answer.split_at(early.min(answer.len()));
                stream.write_all(first).await.unwrap();
                (stream, rest.to_vec())
            };
            let ((mut stream, rest), staged) =
                tokio::join!(before, stage(place.spool(&path), &budgets, &short));
            let mut staged = staged.unwrap();
            let after = async {
                stream.read_exact(&mut [0; 5]).await.unwrap();
                stream.write_all(&rest).await.unwrap();
            };
            let ((), result) = tokio::join!(after, read_all(&mut staged, 1000));
            assert_eq!(result, (Vec::new(), Some(expected)), "{name}");
            let counted = u64::from(expected == NotStaged::NoRoom);
            assert_eq!(budgets.state().spool, counted, "{name}");
        });
    }
    // `Refused` 1 in place of a `Staged` is no room.
    paused(async {
        let budgets = budgets();
        let (_stream, result) = against(&budgets, &short, |mut stream| async move {
            stream.read_exact(&mut [0; 137 + 5]).await.unwrap();
            stream.write_all(&NO_ROOM).await.unwrap();
            stream
        })
        .await;
        assert_eq!(result, Ok((Vec::new(), Some(NotStaged::NoRoom))));
        assert_eq!(budgets.state().spool, 1);
    });
}

#[test]
fn every_way_out_closes() {
    // A future that is dropped while it sends.
    paused(async {
        let place = Place::new();
        let listener = UnixListener::bind(place.path()).unwrap();
        let path = place.path();
        let budgets = budgets();
        let mut staging = Staging::new(place.spool(&path), &budgets, PEER, DEADLINES).unwrap();
        let text = message(LONG);
        let dropped = timeout(Duration::from_secs(1), staging.piece(&text));
        assert!(dropped.await.is_err());
        let (mut stream, _) = listener.accept().await.unwrap();
        drain(&mut stream).await;
        assert_eq!(held(&budgets), 0);
        // The key and the bytes are gone with it: it stays ended.
        assert_eq!(staging.piece(b"more").await, Err(NotStaged::Failed));
        assert_eq!(staging.end().await.err(), Some(NotStaged::Failed));
    });
    // `Staging` dropped after a `Stage` was sent: the close at 52,428,800 bytes.
    paused(async {
        let spool = Spool0::honest();
        let budgets = budgets();
        let path = spool.place.path();
        let mut staging =
            Staging::new(spool.place.spool(&path), &budgets, PEER, DEADLINES).unwrap();
        staging.piece(&message(2 * CHUNK)).await.unwrap();
        assert!(held(&budgets) > 0);
        drop(staging);
        assert_eq!(held(&budgets), 0);
        spool.all_closed().await;
        assert_eq!(spool.had().files[0][0].len(), CHUNK);
    });
    // A panic.
    paused(async {
        let spool = Spool0::honest();
        let budgets = Arc::new(budgets());
        let shared = Arc::clone(&budgets);
        let path = spool.place.path();
        let uid = spool.place.spool(&path).uid;
        let task = tokio::spawn(async move {
            let at = Spool { path: &path, uid };
            let mut staging = Staging::new(at, &shared, PEER, DEADLINES).unwrap();
            staging.piece(&message(2 * CHUNK)).await.unwrap();
            panic!("a defect");
        });
        assert!(task.await.unwrap_err().is_panic());
        spool.all_closed().await;
        assert_eq!(held(&budgets), 0);
    });
}

#[test]
fn inv_7_a_failure_shows_nothing_of_the_message() {
    log::install();
    paused(async {
        let budgets = budgets();
        let text = b"canary-of-the-text ".repeat(10);
        let (_stream, result) = against(&budgets, &text, |mut stream| async move {
            stream.read_exact(&mut [0; 100]).await.unwrap();
            stream.write_all(&NO_ROOM).await.unwrap();
            stream
        })
        .await;
        let shown = format!("{result:?}");
        let log = log::output();
        // The log belongs to the whole process, and a session of another test names its peer.
        let ours: String = log
            .lines()
            .filter(|line| line.contains("staging"))
            .collect();
        assert!(ours.contains("staging refused for a full budget"));
        for secret in ["canary", "192.0.2", "t12c4b-"] {
            assert!(!shown.contains(secret), "{shown}");
            assert!(!ours.contains(secret), "{ours}");
        }
        assert!(!log.contains("canary"));
    });
}

#[test]
fn the_reader_is_fed_to_chunk_ends() {
    let lengths = (1..=4).flat_map(|chunks| {
        let at = chunks * CHUNK;
        [at - 1, at, at + 1]
    });
    for length in lengths.chain([1]) {
        paused(async {
            let spool = Spool0::honest();
            let budgets = budgets();
            let text = message(length);
            let mut staged = spool.stage(&budgets, &text).await.unwrap();
            // Small, so that the text of each call of the reader is seen here.
            let mut out = [0; 7919];
            let mut given = Vec::new();
            while let Some(count) = staged.read_back(&mut out).await.unwrap() {
                given.extend_from_slice(&out[..count]);
                let shared = lock(&staged.shared);
                assert!(shared.text.len() <= TEXT, "{length}: {}", shared.text.len());
                assert_eq!(shared.text.capacity(), TEXT, "{length}");
            }
            assert_eq!(given, text, "{length}");
        });
    }
}

#[test]
fn a_second_read_gives_the_same() {
    paused(async {
        let spool = Spool0::honest();
        let budgets = budgets();
        let text = message(2 * CHUNK + 5);
        let mut staged = spool.stage(&budgets, &text).await.unwrap();
        for _ in 0..MOST_READ_BACKS {
            assert_eq!(read_all(&mut staged, CHUNK).await, (text.clone(), None));
        }
        // R2, rule 3: the 102nd is not sent.
        let failed = (Vec::new(), Some(NotStaged::Failed));
        assert_eq!(read_all(&mut staged, CHUNK).await, failed);
        assert_eq!(spool.had().read_backs, 101);
    });
}

#[test]
fn a_failed_read_stays_failed() {
    paused(async {
        let spool = Spool0::changing(Box::new(|_, file| *file.last_mut().unwrap() ^= 1));
        let budgets = budgets();
        let mut staged = spool.stage(&budgets, b"text").await.unwrap();
        for room in [10, 10, 0] {
            let end = staged.read_back(&mut vec![0; room]).await;
            assert_eq!(end, Err(NotStaged::Failed));
        }
        sleep(Duration::from_secs(1)).await;
        assert_eq!(spool.had().read_backs, 1);
    });
}

#[test]
fn an_exact_buffer_ends_in_none() {
    for length in [1, CHUNK, 2 * CHUNK + 1] {
        paused(async {
            let spool = Spool0::honest();
            let budgets = budgets();
            let text = message(length);
            let mut staged = spool.stage(&budgets, &text).await.unwrap();
            // With nothing to put it in, and text to come.
            assert_eq!(staged.read_back(&mut []).await, Ok(Some(0)), "{length}");
            let mut out = vec![0; usize::try_from(staged.length()).unwrap()];
            let mut at = 0;
            while at < out.len() {
                let count = staged.read_back(&mut out[at..]).await.unwrap().unwrap();
                assert!(count > 0, "no end");
                at += count;
            }
            assert_eq!(staged.read_back(&mut out[at..]).await, Ok(None), "{length}");
            assert_eq!(out, text);
        });
    }
    // A final tag that is wrong: never `None`.
    paused(async {
        let spool = Spool0::changing(Box::new(|_, file| *file.last_mut().unwrap() ^= 1));
        let budgets = budgets();
        let mut staged = spool.stage(&budgets, &message(CHUNK + 1)).await.unwrap();
        let (given, end) = read_all(&mut staged, CHUNK + 1).await;
        assert_eq!(end, Some(NotStaged::Failed), "{}", given.len());
    });
}

#[test]
fn an_answer_may_take_the_callers_time() {
    paused(async {
        let budgets = budgets();
        let text = message(100);
        // Longer than a frame may take, and less than `DEADLINES.answer`.
        let (_stream, result) = against(&budgets, &text, |mut stream| async move {
            // A `Stage` of 132 bytes with its header of 7, and `ReadBack`.
            let mut sent = [0; 144];
            stream.read_exact(&mut sent).await.unwrap();
            sleep(Duration::from_secs(45)).await;
            stream
                .write_all(&staged_frames(&sent[7..139]))
                .await
                .unwrap();
            stream
        })
        .await;
        assert_eq!(result, Ok((text.clone(), None)));
    });
}

/// Fault 6 of the review: what the watch of a `Stage` has read is part of the answer.
#[test]
fn a_refused_that_begins_while_a_stage_is_sent_is_no_room() {
    paused(async {
        let budgets = budgets();
        let text = message(LONG);
        let staged = staged_length(LONG);
        let headers = staged / CHUNK * stage_header(CHUNK).1 + stage_header(staged % CHUNK).1;
        let (_stream, result) = against(&budgets, &text, |mut stream| async move {
            stream.read_exact(&mut [0; 100]).await.unwrap();
            stream.write_all(&NO_ROOM[..3]).await.unwrap();
            // The session is in a write that waits for us, and reads them.
            sleep(Duration::from_secs(1)).await;
            let mut rest = vec![0; staged + headers - 100];
            stream.read_exact(&mut rest).await.unwrap();
            stream.write_all(&NO_ROOM[3..]).await.unwrap();
            stream
        })
        .await;
        assert_eq!(result, Ok((Vec::new(), Some(NotStaged::NoRoom))));
        assert_eq!(budgets.state().spool, 1);
    });
}

/// Faults 1 and 2: the buffer of ciphertext is reserved, and the writer is fed a chunk at a time.
#[test]
fn the_waiting_ciphertext_never_grows() {
    paused(async {
        let spool = Spool0::honest();
        let budgets = budgets();
        let path = spool.place.path();
        let mut staging =
            Staging::new(spool.place.spool(&path), &budgets, PEER, DEADLINES).unwrap();
        staging.piece(&message(3 * CHUNK)).await.unwrap();
        let Ok(live) = &staging.live else {
            panic!("staging ended");
        };
        assert_eq!(live.waiting.capacity(), WAITING);
    });
}

/// Fault 4: R2, rule 7, in both directions.
#[test]
fn a_frame_that_has_begun_has_thirty_seconds() {
    let thirty = Duration::from_secs(30);
    paused(async {
        let budgets = budgets();
        let began = Instant::now();
        let (_stream, result) = against(&budgets, &message(100), |mut stream| async move {
            stream.read_exact(&mut [0; 144]).await.unwrap();
            stream.write_all(&[0, 0, 0, 9, 0xa2]).await.unwrap();
            stream
        })
        .await;
        assert_eq!(result, Ok((Vec::new(), Some(NotStaged::Failed))));
        assert_eq!(began.elapsed(), thirty);
    });
    paused(async {
        let (mut out, _unread) = tokio::io::duplex(8);
        let began = Instant::now();
        let sent = write_frame(&mut out, &[0; 4], &[0; 100], DEADLINES.room).await;
        assert!(matches!(sent, Err(Unsent::Late)));
        assert_eq!(began.elapsed(), thirty);
    });
}

/// Fault 8: the wait until the first byte of a frame is taken is the caller's.
#[test]
fn a_frame_of_which_no_byte_is_taken_is_late() {
    paused(async {
        let (mut out, _unread) = tokio::io::duplex(1);
        out.write_all(&[0]).await.unwrap();
        let began = Instant::now();
        let sent = write_frame(&mut out, &[0; 4], &[0; 100], DEADLINES.room).await;
        assert!(matches!(sent, Err(Unsent::Late)));
        assert_eq!(began.elapsed(), DEADLINES.room);
    });
}

/// Fault 5: a `Staged` that is shorter than the rest of the file fails at once.
#[test]
fn a_short_answer_fails_at_once() {
    paused(async {
        let budgets = budgets();
        let began = Instant::now();
        let (_stream, result) = against(&budgets, &message(100), |mut stream| async move {
            stream.read_exact(&mut [0; 144]).await.unwrap();
            stream.write_all(&staged_frames(&[0; 131])).await.unwrap();
            stream
        })
        .await;
        assert_eq!(result, Ok((Vec::new(), Some(NotStaged::Failed))));
        assert_eq!(began.elapsed(), Duration::ZERO);
    });
}

/// Fault 7: a write that the spool closed still waits for the answer that says why.
// Linux only: there a stand-in that shuts down its reading end makes the next write fail.
#[cfg(target_os = "linux")]
#[test]
fn the_answer_after_a_closed_write_is_waited_for() {
    paused(async {
        let place = Place::new();
        let listener = UnixListener::bind(place.path()).unwrap();
        let path = place.path();
        let budgets = budgets();
        let mut staging = Staging::new(place.spool(&path), &budgets, PEER, DEADLINES).unwrap();
        // One frame is taken whole, and then nothing more: the next write finds the connection closed, with no
        // answer there yet.
        let closing = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.read_exact(&mut vec![0; CHUNK + 8]).await.unwrap();
            let stream = stream.into_std().unwrap();
            stream.shutdown(std::net::Shutdown::Read).unwrap();
            UnixStream::from_std(stream).unwrap()
        };
        let chunk = message(CHUNK);
        let (mut stream, first) = tokio::join!(closing, staging.piece(&chunk));
        first.unwrap();
        let answer = async {
            sleep(Duration::from_secs(1)).await;
            // The session may be gone, if it did not wait.
            stream.write_all(&NO_ROOM).await.ok();
        };
        let ((), second) = tokio::join!(answer, staging.piece(&chunk));
        assert_eq!(second, Err(NotStaged::NoRoom));
        assert_eq!(budgets.state().spool, 1);
    });
}
