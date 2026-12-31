//! Task card T22d3, part one. Unless a test says otherwise it asks over a real socket, the listener is the one of the
//! product, and the database is a real file that is opened by the calls that the product uses. Only the monotonic clock
//! is the test's. Every password here is thrown away.

mod callers;
mod client;
mod crash;
mod enrolment;
mod guessing;
mod measured;
mod process;
mod questions;
// Card T28d: the real work, confined. It lies with the other tests of the sandbox, and needs the items of this module.
#[cfg(target_os = "linux")]
#[path = "../sandbox_tests/tests.rs"]
mod sandboxed;
mod started;
mod units;

use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Read, Write as _};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::thread::{self, JoinHandle};

use inkfold_authsvc::database::DeviceKey;
use inkfold_authsvc::opaque::ServerSetup;
use inkfold_evp::{Budget, Uuid};
use inkfold_wire::AccountId;
use tokio::net::UnixListener;
use tokio::sync::oneshot;

use super::*;
use crate::listen::{Settings, listen};

/// Longer than anything here takes. No test waits for it to pass.
const GUARD: Duration = Duration::from_secs(60);
const NOW: u64 = 1_798_502_400;
const DAY: u64 = 86_400;
/// The starting values of T22b3.
const RULES: Rules = Rules {
    access_seconds: 900,
    refresh_seconds: 30 * DAY,
    late_seconds: 120,
    max_access: 32,
};
const OPEN_SECONDS: u64 = 60;

const ACCOUNT: AccountId = AccountId([0xa1; 16]);
const OTHER_ACCOUNT: AccountId = AccountId([0xa2; 16]);
const PHONE: DeviceId = DeviceId([0xd1; 16]);
const LAPTOP: DeviceId = DeviceId([0xd2; 16]);
/// Of the other account.
const STRANGER: DeviceId = DeviceId([0xd3; 16]);
const NOBODY: DeviceId = DeviceId([0xd4; 16]);
/// The public key of RFC 8037, A.1, and its thumbprint, A.3.
const KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const JKT: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

/// The codes of SCR-064 as it writes them.
const NOT_KNOWN: Got = Got::Refused(1);
const SPENT: Got = Got::Refused(2);
const REUSED: Got = Got::Refused(3);
const MALFORMED: Got = Got::Refused(4);
const LOGIN_FAILED: Got = Got::Refused(5);
const NOT_FROM_LOGIN: Got = Got::Refused(6);
const ALREADY_STORED: Got = Got::Refused(7);
const FAILED: Got = Got::Refused(9);

fn until(what: &str, mut met: impl FnMut() -> bool) {
    let began = Instant::now();
    while !met() {
        assert!(began.elapsed() < GUARD, "{what} does not come");
        thread::sleep(Duration::from_millis(1));
    }
}

/// A directory with `auth.db` and the login secret. Two devices of an account and one of another; both accounts have a
/// record for [`client::PASSWORD`].
struct Place(PathBuf);

impl Place {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = loop {
            let next = NEXT.fetch_add(1, SeqCst);
            let name = std::env::temp_dir().join(format!("t22d3-{}-{next}", std::process::id()));
            // A process with the same id may have been killed and have left it.
            if fs::create_dir(&name).is_ok() {
                break name;
            }
        };
        let place = Self(name);
        AuthDb::create(&place.database(), NOW).unwrap();
        let mut db = AuthDb::open(&place.database(), RULES, NOW).unwrap();
        for (device, account) in [
            (PHONE, ACCOUNT),
            (LAPTOP, ACCOUNT),
            (STRANGER, OTHER_ACCOUNT),
        ] {
            let pubkey = KEY;
            db.add_device(device, &DeviceKey { account, pubkey })
                .unwrap();
        }
        let setup = ServerSetup::generate().unwrap();
        fs::write(place.0.join("setup"), setup.as_bytes()).unwrap();
        for account in [ACCOUNT, OTHER_ACCOUNT] {
            let record = client::record::<client::Cheap>(&setup, account, client::PASSWORD);
            place.store_record(account, &record);
        }
        place
    }

    fn database(&self) -> PathBuf {
        self.0.join("auth.db")
    }

    fn setup(&self) -> ServerSetup {
        let setup = fs::read(self.0.join("setup")).unwrap();
        ServerSetup::from_bytes(&setup.try_into().unwrap()).unwrap()
    }

    fn uid(&self) -> u32 {
        fs::metadata(&self.0).unwrap().uid()
    }

    fn sql(&self, sql: &str) {
        let conn = inkfold_tenancy::open_database(&self.database()).unwrap();
        conn.execute_batch(sql).unwrap();
    }

    fn count(&self, table: &str) -> i64 {
        let conn = inkfold_tenancy::open_database(&self.database()).unwrap();
        let sql = format!("SELECT count(*) FROM {table}");
        conn.query_row(&sql, [], |row| row.get(0)).unwrap()
    }

    /// A record without words, or another one in its place. Never `REPLACE`, which deletes the recovery key.
    fn store_record(&self, account: AccountId, record: &[u8]) {
        let conn = inkfold_tenancy::open_database(&self.database()).unwrap();
        let sql = "INSERT INTO credential(account_uuid, record) VALUES(?1, ?2) \
             ON CONFLICT(account_uuid) DO UPDATE SET record=excluded.record";
        conn.execute(sql, (account.0, record)).unwrap();
    }

    fn settings(&self) -> Settings {
        Settings {
            uid: self.uid(),
            connections: 16,
            // Longer than the client waits, so that a deadline is never taken for a refusal.
            idle: GUARD * 2,
            frame: GUARD * 2,
            answer: GUARD * 2,
        }
    }

    fn serve(&self) -> Vault {
        self.serve_with(RULES, self.settings())
    }

    fn serve_with(&self, rules: Rules, settings: Settings) -> Vault {
        self.serve_at(rules, settings, NOW)
    }

    fn serve_at(&self, rules: Rules, settings: Settings, now: u64) -> Vault {
        let clock = Arc::new(AtomicU64::new(1_000));
        let ticks = Arc::clone(&clock);
        let guesses = Guesses::new(
            OPEN_SECONDS,
            self.setup(),
            Box::new(move || ticks.load(SeqCst)),
        );
        let registry = Registry::default();
        let counters = Counters::new(&registry).unwrap();
        let answers = Answers::open(&self.database(), rules, now, guesses, counters).unwrap();
        let answers = Arc::new(answers);
        let socket = self.0.join("s");
        fs::remove_file(&socket).ok();
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (quit, quitting) = oneshot::channel::<()>();
        let shared = Arc::clone(&answers);
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let listener = UnixListener::from_std(listener).unwrap();
                let quit = async {
                    quitting.await.ok();
                };
                listen(listener, shared, settings, quit).await;
            });
        });
        Vault {
            socket,
            answers,
            clock,
            registry,
            quit: Some(quit),
            thread: Some(thread),
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

/// `vault-auth` in this process, on a thread of its own.
struct Vault {
    socket: PathBuf,
    answers: Arc<Answers>,
    /// The seconds of the monotonic clock.
    clock: Arc<AtomicU64>,
    registry: Registry,
    quit: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Vault {
    fn connect(&self) -> Core {
        Core::connect(&self.socket)
    }

    fn wait(&self, seconds: u64) {
        self.clock.fetch_add(seconds, SeqCst);
    }

    /// The value of a counter, by the part of its name that differs.
    fn counted(&self, name: &str) -> u64 {
        let mut text = String::new();
        self.registry.write_prometheus(&mut text).unwrap();
        let start = format!("inkfoldmail_vault_auth_{name}_total ");
        let line = text.lines().find_map(|line| line.strip_prefix(&start));
        line.map_or(0, |value| value.parse().unwrap())
    }

    /// Asks the listener to end. [`Self::ended`] waits for it.
    fn quit(&mut self) {
        self.quit.take().unwrap().send(()).unwrap();
    }

    fn ended(&mut self) {
        self.thread.take().unwrap().join().unwrap();
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        drop(self.quit.take());
        if let Some(thread) = self.thread.take() {
            // A second panic would hide the first one.
            let ended = thread.join();
            assert!(ended.is_ok() || thread::panicking());
        }
    }
}

/// An answer, with everything in it.
#[derive(Clone, PartialEq, Eq)]
enum Got {
    Access {
        account: [u8; 16],
        device: [u8; 16],
        jkt: String,
        expires: u64,
        from_login: bool,
        first_use: bool,
    },
    Device {
        account: [u8; 16],
        pubkey: [u8; 32],
    },
    Done,
    Pair(Tokens),
    LoginAnswer(Box<[u8; 320]>),
    PasswordAnswer(Box<[u8; 64]>),
    Recovery {
        account: [u8; 16],
        device: [u8; 16],
        body: [u8; 32],
    },
    Wait(u16),
    Refused(u8),
    /// The connection was closed without another byte.
    Closed,
}

impl std::fmt::Debug for Got {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Access { .. } => "Access",
            Self::Device { .. } => "Device",
            Self::Done => "Done",
            Self::Pair(_) => "Pair",
            Self::LoginAnswer(_) => "LoginAnswer",
            Self::PasswordAnswer(_) => "PasswordAnswer",
            Self::Recovery { .. } => "Recovery",
            Self::Wait(seconds) => return write!(f, "Wait({seconds})"),
            Self::Refused(code) => return write!(f, "Refused({code})"),
            Self::Closed => "Closed",
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Tokens {
    access: String,
    refresh: String,
    expires_in: u16,
}

impl Got {
    #[track_caller]
    fn pair(self) -> Tokens {
        let Self::Pair(pair) = self else {
            panic!("no pair: {self:?}")
        };
        pair
    }
}

/// `vault-core`, on one connection.
struct Core(UnixStream);

impl Core {
    fn connect(socket: &std::path::Path) -> Self {
        Self::on(UnixStream::connect(socket).unwrap())
    }

    fn on(stream: UnixStream) -> Self {
        // macOS refuses both once the other side has closed, and then nothing can hang.
        stream.set_read_timeout(Some(GUARD)).ok();
        stream.set_write_timeout(Some(GUARD)).ok();
        Self(stream)
    }

    fn send(&mut self, question: &CoreToAuth) {
        self.0.write_all(&bytes(question)).unwrap();
    }

    fn hear(&mut self) -> Got {
        let mut len = [0; 4];
        if let Err(error) = self.0.read_exact(&mut len) {
            // A connection that was closed with unread bytes in it can end with an error. A silence is no end.
            let silent = [ErrorKind::WouldBlock, ErrorKind::TimedOut].contains(&error.kind());
            assert!(!silent, "neither an answer nor the end");
            return Got::Closed;
        }
        let mut bytes = len.to_vec();
        bytes.resize(4 + u32::from_be_bytes(len) as usize, 0);
        self.0.read_exact(&mut bytes[4..]).unwrap();
        got(&bytes)
    }

    fn ask(&mut self, question: &CoreToAuth) -> Got {
        self.send(question);
        let got = self.hear();
        if got != Got::Closed {
            assert!(fits(&got, question), "{got:?} does not fit");
        }
        got
    }

    fn find_access(&mut self, token: &str, now: u64) -> Got {
        self.ask(&CoreToAuth::FindAccess(access(token, now)))
    }

    fn uses(&mut self, token: &str, now: u64) -> Got {
        self.ask(&CoreToAuth::Use(access(token, now)))
    }

    fn log_out(&mut self, token: &str, now: u64) -> Got {
        self.ask(&CoreToAuth::LogOut(access(token, now)))
    }

    fn find_refresh(&mut self, device: DeviceId, token: &str, now: u64) -> Got {
        self.ask(&CoreToAuth::FindRefresh(refresh(device, token, now)))
    }

    fn refresh(&mut self, device: DeviceId, token: &str, now: u64) -> Got {
        self.ask(&CoreToAuth::Refresh(refresh(device, token, now)))
    }

    fn find_device(&mut self, device: DeviceId) -> Got {
        self.ask(&CoreToAuth::FindDevice(Uuid(device.0)))
    }
}

fn bytes(question: &CoreToAuth) -> Vec<u8> {
    let mut bytes = Vec::new();
    question.write(&mut bytes).unwrap();
    bytes
}

fn got(bytes: &[u8]) -> Got {
    let mut budget = Budget::new(AuthToCore::LARGEST_FRAME);
    let read = AuthToCore::read(bytes, &mut budget);
    let (answer, len) = read.ok().flatten().expect("a whole answer");
    assert_eq!(len, bytes.len());
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    match answer {
        AuthToCore::Access(access) => Got::Access {
            account: access.account.0,
            device: access.device.0,
            jkt: text(access.jkt),
            expires: access.expires,
            from_login: access.from_login,
            first_use: access.first_use,
        },
        AuthToCore::Device(device) => Got::Device {
            account: device.account.0,
            pubkey: device.pubkey,
        },
        AuthToCore::Done => Got::Done,
        AuthToCore::Pair(pair) => Got::Pair(Tokens {
            access: text(pair.access),
            refresh: text(pair.refresh),
            expires_in: pair.expires_in,
        }),
        AuthToCore::LoginAnswer(ke2) => {
            Got::LoginAnswer(Box::new(ke2.as_flattened().try_into().unwrap()))
        }
        AuthToCore::PasswordAnswer(response) => {
            Got::PasswordAnswer(Box::new(response.as_flattened().try_into().unwrap()))
        }
        AuthToCore::Recovery(recovery) => Got::Recovery {
            account: recovery.account.0,
            device: recovery.device.0,
            body: recovery.body,
        },
        AuthToCore::Wait(wait) => Got::Wait(wait.seconds),
        AuthToCore::Refused(code) => Got::Refused(code.into()),
    }
}

/// The table of SCR-064, decision 3, as T22d2 has it.
fn fits(got: &Got, question: &CoreToAuth) -> bool {
    match got {
        Got::Refused(code) => {
            AuthToCore::Refused(AuthRefusal::try_from(*code).unwrap()).fits(question)
        }
        Got::Wait(seconds) => AuthToCore::Wait(Wait { seconds: *seconds }).fits(question),
        Got::Done => AuthToCore::Done.fits(question),
        Got::Access { .. } => matches!(question, CoreToAuth::FindAccess(_)),
        Got::Device { .. } => matches!(question, CoreToAuth::FindDevice(_)),
        Got::Pair(_) => matches!(
            question,
            CoreToAuth::Refresh(_) | CoreToAuth::LoginFinish(_)
        ),
        Got::LoginAnswer(_) => matches!(question, CoreToAuth::LoginStart(_)),
        Got::PasswordAnswer(_) => matches!(
            question,
            CoreToAuth::PasswordStart(_) | CoreToAuth::RegisterStart(_)
        ),
        Got::Recovery { .. } => matches!(question, CoreToAuth::FindRecovery(_)),
        Got::Closed => false,
    }
}

fn hash(token: &str) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(TokenHash::of(token).0)
}

fn access(token: &str, now: u64) -> AccessQuestion {
    let token = hash(token);
    AccessQuestion { now, token }
}

fn refresh(device: DeviceId, token: &str, now: u64) -> RefreshQuestion {
    RefreshQuestion {
        now,
        device: Uuid(device.0),
        token: hash(token),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}
