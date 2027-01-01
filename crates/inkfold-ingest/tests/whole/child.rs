//! The vault's process: this test binary again, as the crash tests of `inkfold-store` do. One process may have one
//! `AccountStore` for a directory, and it is this one that gets the `SIGKILL`.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, SystemTime};

use inkfold_evp::{AuditHead, FRAME, HANDSHAKE, PING_EVERY, SILENT};
use inkfold_ingest::{Ingest, Links, Listen, OutSaid, Own, OwnFrame, OwnLink, Port, Terms, Times};
use inkfold_store::{AccountUuid, InsertDelivery, LimitSet, PushHandles, PushSink, SetQuotaLimit};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Builder;
use tokio::sync::watch;

use crate::vault::{self, Dir};

const DIRECTORY: &str = "INKFOLD_INGEST_CHILD";
/// How long a test waits for a line of the vault, in real time.
const HEAR: Duration = Duration::from_secs(30);

struct Socket(TcpListener);

impl Listen for Socket {
    type Raw = TcpStream;
    type Stream = TcpStream;

    async fn accept(&self) -> TcpStream {
        loop {
            if let Ok((stream, _)) = self.0.accept().await {
                return stream;
            }
        }
    }

    fn secure(&self, raw: TcpStream) -> impl Future<Output = Option<(TcpStream, usize)>> + Send {
        std::future::ready(Some((raw, 0)))
    }
}

/// Says on the pipe what the port got.
struct Heard;

impl Port for Heard {
    fn submission_key(&self, signed: &[u8]) {
        println!("GOT key {}", String::from_utf8_lossy(signed));
    }
    fn audit_head(&self, head: AuditHead) {
        println!("GOT audit {} {:?}", head.seq, head.hash);
    }
}

/// The vault has nothing of its own to say here.
struct Quiet;

impl Own for Quiet {
    type Link = Self;
    fn start(&self, _: usize) -> Self {
        Quiet
    }
}

impl OwnLink for Quiet {
    fn ready(&self) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }
    fn ask(&self) -> impl Future<Output = Option<OwnFrame>> + Send {
        std::future::ready(None)
    }
    fn heard(&self, _: OutSaid) -> bool {
        true
    }
    fn written(&self) {}
}

/// No push here.
struct NoPush;

impl PushSink for NoPush {
    fn committed(&self, _: AccountUuid, _: PushHandles) {}
}

/// The child's end of the two pipes: `raise` sets the quota limit. When the parent is gone, so is the child.
fn obey(limit: &SetQuotaLimit) {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split(' ').skip(1);
        let account = u128::from_str_radix(words.next().unwrap(), 16).unwrap();
        let account = AccountUuid(account.to_be_bytes());
        let bytes = words.next().unwrap().parse().unwrap();
        assert_eq!(limit.set(account, bytes), LimitSet::Set);
        println!("RAISED");
    }
    std::process::exit(0);
}

/// Nothing to test: it is the child of the other tests, and does nothing when nobody gave it a directory.
#[test]
fn the_vault_process() {
    let Some(directory) = std::env::var_os(DIRECTORY) else {
        return;
    };
    // The parent removes it.
    let dir = std::mem::ManuallyDrop::new(Dir(PathBuf::from(directory)));
    let store = vault::open(&dir);
    // Blob names must not repeat those of a child before, so they begin with the time.
    let started = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let started = u64::try_from(started.unwrap().as_nanos()).unwrap();
    let names = AtomicU64::new(0);
    let random = move || {
        let name = names.fetch_add(1, Ordering::Relaxed);
        Some((u128::from(started) << 64 | u128::from(name)).to_le_bytes())
    };
    let insert = InsertDelivery::made_by_vault_core(Arc::clone(&store), random);
    let take = Arc::new(Ingest::new(insert, Arc::new(NoPush)));
    let limit = SetQuotaLimit::made_by_vault_core(Arc::clone(&store));
    std::thread::spawn(move || obey(&limit));
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let socket = Socket(TcpListener::bind("127.0.0.1:0").await.unwrap());
        println!("PORT {}", socket.0.local_addr().unwrap().port());
        std::io::stdout().flush().unwrap();
        let terms = Terms {
            proto: 1,
            handshake: HANDSHAKE,
            ping_every: PING_EVERY,
            link: Times {
                silent: SILENT,
                frame: FRAME,
            },
        };
        let migration = watch::Sender::new(false);
        let runs = migration.subscribe();
        let mut links = Links::new(1);
        match links
            .serve(&socket, &take, &Heard, &Quiet, &|_| {}, &runs, terms)
            .await {}
    });
}

/// A running vault. Killed when dropped, also by a failed assertion.
pub struct Running {
    pub process: Child,
    commands: ChildStdin,
    said: Receiver<String>,
    pub port: u16,
}

impl Running {
    pub fn start(dir: &Dir) -> Self {
        let mut process = Command::new(std::env::current_exe().unwrap())
            .args([
                "child::the_vault_process",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(DIRECTORY, &dir.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let commands = process.stdin.take().unwrap();
        // A thread reads, so that `hear` can give up.
        let output = BufReader::new(process.stdout.take().unwrap());
        let (lines, said) = mpsc::channel();
        std::thread::spawn(move || {
            for line in output.lines().map_while(Result::ok) {
                if lines.send(line).is_err() {
                    break;
                }
            }
        });
        let mut running = Self {
            process,
            commands,
            said,
            port: 0,
        };
        let port = running.hear("PORT ");
        running.port = port.trim().parse().unwrap();
        running
    }

    /// What follows `word` in the next line that has it. The test harness writes on the same pipe.
    #[track_caller]
    pub fn hear(&mut self, word: &str) -> String {
        loop {
            let line = match self.said.recv_timeout(HEAR) {
                Ok(line) => line,
                Err(error) => panic!("awaited {word:?} from the vault's process: {error}"),
            };
            if let Some((_, rest)) = line.split_once(word) {
                return rest.to_owned();
            }
        }
    }

    pub fn raise(&mut self, account: [u8; 16], limit: i64) {
        let account = u128::from_be_bytes(account);
        writeln!(self.commands, "raise {account:x} {limit}").unwrap();
        self.hear("RAISED");
    }

    /// `SIGKILL`.
    pub fn kill(mut self) {
        use std::os::unix::process::ExitStatusExt;
        self.process.kill().unwrap();
        let ended = self.process.wait().unwrap();
        assert_eq!(ended.signal(), Some(9), "it had ended by itself");
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.process.kill().ok();
        self.process.wait().ok();
    }
}
