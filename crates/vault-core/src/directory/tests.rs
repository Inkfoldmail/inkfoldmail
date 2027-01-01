//! Card T17d2: a real `system.db`, the real `Links` with a fake edge behind them, and a clock of the test. The names of
//! the tests end with the number of the card's table where they are one of its tests.

use std::future::{Future, poll_fn};
use std::path::Path;
use std::pin::pin;
use std::process::Command;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering::SeqCst};
use std::task::Poll;

use inkfold_evp::{Budget as Frames, EdgeToVault, Hello, LARGEST_FRAME, VaultToEdge};
use inkfold_ingest::{Checked, Links, Listen, Outcome, Port, Take, Terms, Times, Why as Refused};
use inkfold_signed::directory::{Answer, BUDGET, Decision, decide, read, row_key};
use inkfold_tenancy::open_database;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};

use super::*;

const DOMAIN: &str = "example.org";
const DIR_KEY: [u8; 32] = [0x6b; 32];
const INSTALL: [u8; 16] = [0x17; 16];
const SEED: [u8; 32] = [0x5e; 32];
/// The wall clock of a test at its start.
const BASE: i64 = 1_800_000_000;
const ALICE: [u8; 16] = [0xa1; 16];
const BOB: [u8; 16] = [0xb2; 16];

fn public() -> [u8; 32] {
    SigningKey::from_seed(&SEED).public_half()
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::new(), |hex, byte| format!("{hex}{byte:02x}"))
}

fn runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap()
}

/// A `system.db` in a folder of its own, with the row of `directory`, one domain and two accounts with one address.
struct Vault {
    folder: PathBuf,
    system: Arc<SystemDb>,
    /// The seconds that the wall clock is off.
    off: Arc<AtomicI64>,
    start: Instant,
}

impl Drop for Vault {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.folder).ok();
    }
}

impl Vault {
    fn bare() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("t17d2-{}-{}", std::process::id(), NEXT.fetch_add(1, SeqCst));
        let folder = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&folder).unwrap();
        let folder = std::fs::canonicalize(folder).unwrap();
        let system = SystemDb::create(&folder.join("system.db"), 1_800_000_000).unwrap();
        Self {
            folder,
            system: Arc::new(system),
            off: Arc::default(),
            start: Instant::now(),
        }
    }

    fn new() -> Self {
        let vault = Self::bare();
        vault.sql(&format!(
            "INSERT INTO directory(id, dir_key) VALUES (1, x'{}'); \
             INSERT INTO domain VALUES (1, '{DOMAIN}', 'active', '')",
            hex(&DIR_KEY)
        ));
        vault.account(ALICE);
        vault.account(BOB);
        vault.address("alice", ALICE, "primary");
        vault.address("bob", BOB, "primary");
        vault
    }

    fn sql(&self, sql: &str) {
        let database = open_database(&self.folder.join("system.db")).unwrap();
        database.execute_batch(sql).unwrap();
    }

    fn account(&self, id: [u8; 16]) {
        self.sql(&format!(
            "INSERT INTO account VALUES (x'{}', 'planted-marker-{:02x}', 'member', 'active', 0, 0, NULL, 0)",
            hex(&id),
            id[0]
        ));
    }

    fn row(local: &str, account: [u8; 16], kind: &str) -> String {
        let hmac = row_key(&DIR_KEY, &[DOMAIN], local.as_bytes(), DOMAIN.as_bytes()).unwrap();
        format!(
            "INSERT INTO address VALUES (x'{}', 1, x'{}', '{kind}', 'active', NULL);",
            hex(&hmac),
            hex(&account)
        )
    }

    fn address(&self, local: &str, account: [u8; 16], kind: &str) {
        self.sql(&Self::row(local, account, kind));
    }

    fn number(&self, sql: &str) -> i64 {
        let database = open_database(&self.folder.join("system.db")).unwrap();
        database.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    fn last_version(&self) -> u64 {
        u64::try_from(self.number("SELECT last_version FROM directory")).unwrap()
    }

    fn wall(&self) -> u64 {
        let seconds = BASE + self.off.load(SeqCst);
        u64::try_from(seconds).unwrap() + self.start.elapsed().as_secs()
    }

    fn issuing(&self, mark: &Path) -> Arc<Issuing> {
        let (off, start) = (Arc::clone(&self.off), self.start);
        Arc::new(Issuing {
            system: Arc::clone(&self.system),
            key: SigningKey::from_seed(&SEED),
            install_id: INSTALL,
            mark: mark.to_path_buf(),
            wall: Box::new(move || {
                let seconds = u64::try_from(BASE + off.load(SeqCst)).unwrap();
                UNIX_EPOCH + Duration::from_secs(seconds) + start.elapsed()
            }),
            clock: Box::new(move || start.elapsed()),
            lines: Lines::new(|| Duration::ZERO),
        })
    }

    /// One step with no mark, and nothing issued before.
    fn step(&self) -> Step {
        self.issuing(&self.folder.join("routes-unconfirmed"))
            .step(None)
    }

    #[track_caller]
    fn issued(&self) -> Checked2 {
        match self.step() {
            Step::Issued(made) => Checked2::of(&made.signed, self.wall()),
            Step::Later(pause, why) => panic!("nothing issued: {pause:?} {why:?}"),
        }
    }

    #[track_caller]
    fn not_issued(&self) -> (Duration, Option<(No, u64)>) {
        match self.step() {
            Step::Issued(_) => panic!("issued"),
            Step::Later(pause, why) => (pause, why),
        }
    }
}

/// A container as the edge takes it: read under the configured key and accepted by `decide`.
struct Checked2 {
    version: u64,
    current: inkfold_signed::directory::Current,
}

impl Checked2 {
    #[track_caller]
    fn of(signed: &[u8], now: u64) -> Self {
        let mut budget = BUDGET;
        let read = read(&public(), Zeroizing::new(signed.to_vec()), &mut budget);
        let directory = read.unwrap_or_else(|why| panic!("{why}"));
        let version = directory.version();
        assert!(version <= now, "a version above the clock");
        match decide(directory, None, &INSTALL, Duration::from_secs(now)) {
            Ok(Decision::Take(current)) => Self { version, current },
            Ok(_) => panic!("not taken"),
            Err(why) => panic!("{why}"),
        }
    }

    fn find(&self, local: &str) -> Option<[u8; 16]> {
        let now = Duration::from_secs(self.version);
        match self.current.find(local.as_bytes(), DOMAIN.as_bytes(), now) {
            Answer::Account(account) => Some(account),
            _ => None,
        }
    }
}

// ---- One step.

#[test]
fn what_is_issued_is_read_decided_and_found_1() {
    let vault = Vault::new();
    vault.address("sales", BOB, "alias");
    let sent = vault.issued();
    assert_eq!(sent.find("alice"), Some(ALICE));
    assert_eq!(sent.find("bob"), Some(BOB));
    assert_eq!(sent.find("sales"), Some(BOB));
    assert_eq!(sent.find("nobody"), None);
    assert_eq!(sent.version, vault.wall());
    assert_eq!(vault.last_version(), sent.version);
}

#[test]
fn a_second_in_which_a_version_was_issued_is_waited_out() {
    let vault = Vault::new();
    let first = vault.issued();
    let (pause, why) = vault.not_issued();
    assert_eq!((pause, why), (Duration::from_secs(1), None));
    assert_eq!(vault.last_version(), first.version, "never last + 1");
}

#[test]
fn a_catch_all_or_a_filter_issues_nothing_and_a_killed_address_is_gone_4() {
    let vault = Vault::new();
    vault.sql("UPDATE address SET kind='catchall' WHERE account_uuid = x'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2'");
    assert_eq!(vault.not_issued().1, Some((No::Unfit, 0)));
    vault.sql("UPDATE address SET kind='primary', allowlist_hmac = iif(account_uuid = x'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2', x'00', NULL)");
    assert_eq!(vault.not_issued().1, Some((No::Unfit, 0)));
    vault.sql(
        "UPDATE address SET allowlist_hmac = NULL, state='killed' \
               WHERE account_uuid = x'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2'",
    );
    let sent = vault.issued();
    assert_eq!((sent.find("alice"), sent.find("bob")), (Some(ALICE), None));
}

#[test]
fn the_clock_set_back_waits_and_is_told_only_above_300_seconds_5() {
    let vault = Vault::new();
    let first = vault.issued();
    vault.off.store(-299, SeqCst);
    let (pause, why) = vault.not_issued();
    assert_eq!((pause, why), (LOOK, None));
    vault.off.store(-300, SeqCst);
    assert_eq!(vault.not_issued().1, None);
    vault.off.store(-301, SeqCst);
    assert_eq!(vault.not_issued().1, Some((No::Behind, first.version)));
    assert_eq!(vault.last_version(), first.version);
    vault.off.store(1, SeqCst);
    assert_eq!(vault.issued().version, first.version + 1);
}

#[test]
fn another_key_after_a_far_ahead_version_issues_at_the_clock_6() {
    let vault = Vault::new();
    let far = i64::try_from(vault.wall()).unwrap() + 1_000_000;
    vault.sql(&format!(
        "UPDATE directory SET last_version={far}, signer=x'{}'",
        hex(&public())
    ));
    assert_eq!(vault.not_issued().1.unwrap().0, No::Behind);
    vault.sql(&format!("UPDATE directory SET signer=x'{}'", hex(&[9; 32])));
    let sent = vault.issued();
    assert_eq!(sent.version, vault.wall());
    let ours = format!("SELECT signer = x'{}' FROM directory", hex(&public()));
    assert_eq!(vault.number(&ours), 1);
}

#[test]
fn a_stop_after_the_raise_gives_a_higher_version_next_7() {
    let vault = Vault::new();
    // Issued, on disk, and never sent: the process stops here.
    let lost = vault.issued().version;
    let again = Vault {
        folder: vault.folder.clone(),
        system: Arc::new(SystemDb::open(&vault.folder.join("system.db")).unwrap()),
        off: Arc::default(),
        start: vault.start,
    };
    // A clock that has not passed the lost version: only what is on disk can say so.
    let behind = i64::try_from(lost).unwrap() - 5 - i64::try_from(again.wall()).unwrap();
    again.off.store(behind, SeqCst);
    assert_eq!(again.not_issued().1, None);
    assert_eq!(again.last_version(), lost);
    again.off.store(1, SeqCst);
    assert!(again.issued().version > lost);
    std::mem::forget(again);
}

#[test]
fn nothing_is_given_whose_version_is_not_on_disk() {
    let vault = Vault::new();
    vault.sql(
        "CREATE TRIGGER no_raise BEFORE UPDATE ON directory BEGIN SELECT RAISE(ABORT, 'planted'); END",
    );
    assert_eq!(vault.not_issued().1, Some((No::Unraised, 0)));
    assert_eq!(vault.last_version(), 0);
}

#[test]
fn a_mark_that_is_there_or_cannot_be_looked_at_issues_nothing_8() {
    let vault = Vault::new();
    let mark = vault.folder.join("routes-unconfirmed");
    std::fs::write(&mark, "").unwrap();
    assert!(matches!(vault.step(), Step::Later(LOOK, None)));
    // Below a plain file nothing can be looked at, and that is not "not there".
    let below = vault.issuing(&mark.join("below"));
    assert!(matches!(below.step(None), Step::Later(LOOK, None)));
    assert_eq!(vault.last_version(), 0);
    std::fs::remove_file(&mark).unwrap();
    assert_eq!(vault.issued().find("alice"), Some(ALICE));
}

#[test]
fn no_row_of_directory_is_an_error_and_nothing_to_say_is_none_11() {
    let vault = Vault::bare();
    assert_eq!(vault.not_issued().1, Some((No::Unread, 0)));
    vault.sql(&format!(
        "INSERT INTO directory(id, dir_key) VALUES (1, x'{}')",
        hex(&DIR_KEY)
    ));
    assert_eq!(vault.not_issued(), (LOOK, None));
}

#[test]
fn more_rows_than_a_directory_holds_are_an_error() {
    let vault = Vault::new();
    vault.sql(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 8191) \
         INSERT INTO address SELECT randomblob(32), 1, x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1', 'alias', 'active', NULL FROM n",
    );
    assert_eq!(vault.not_issued().1, Some((No::Unwritable, 0)));
    assert_eq!(vault.last_version(), 0);
}

#[test]
fn the_same_content_is_not_issued_again_and_another_is() {
    let vault = Vault::new();
    let issuing = vault.issuing(&vault.folder.join("routes-unconfirmed"));
    let Step::Issued(first) = issuing.step(None) else {
        panic!("nothing issued");
    };
    vault.off.store(100, SeqCst);
    assert!(matches!(
        issuing.step(Some(first.hash)),
        Step::Later(LOOK, None)
    ));
    assert_eq!(vault.last_version(), vault.wall() - 100);
    vault.address("sales", BOB, "alias");
    let Step::Issued(second) = issuing.step(Some(first.hash)) else {
        panic!("the change is not issued");
    };
    assert_ne!(second.hash, first.hash);
}

#[test]
fn the_hash_is_over_a_fixed_order_with_the_length_of_each_name() {
    let row = |byte| Row {
        hmac_addr: [byte; 32],
        account: [byte; 16],
    };
    let of = |domains: &[&str], rows: &[u8]| {
        let mut domains: Vec<String> = domains.iter().map(ToString::to_string).collect();
        let mut rows: Vec<Row> = rows.iter().map(|byte| row(*byte)).collect();
        content(&mut domains, &mut rows)
    };
    assert_eq!(of(&["a", "b"], &[1, 2]), of(&["b", "a"], &[2, 1]));
    assert_ne!(of(&["ab", "c"], &[1]), of(&["a", "bc"], &[1]));
    assert_ne!(of(&["a"], &[1]), of(&["a"], &[2]));
}

// ---- With the real links and a fake edge.

struct Accepted(tokio::sync::Mutex<mpsc::Receiver<DuplexStream>>);

impl Listen for Accepted {
    type Raw = DuplexStream;
    type Stream = DuplexStream;

    async fn accept(&self) -> DuplexStream {
        match self.0.lock().await.recv().await {
            Some(stream) => stream,
            None => std::future::pending().await,
        }
    }

    fn secure(
        &self,
        raw: DuplexStream,
    ) -> impl Future<Output = Option<(DuplexStream, usize)>> + Send {
        std::future::ready(Some((raw, 0)))
    }
}

struct NoMail;

impl Take for NoMail {
    fn take(&self, _: &Checked, _: &[u8], _: &[u8], _: &mut dyn std::io::Read) -> Outcome {
        Outcome::Refused(Refused::TryAgain)
    }
}

struct Deaf;

impl Port for Deaf {
    fn submission_key(&self, _: &[u8]) {}

    fn audit_head(&self, _: inkfold_evp::AuditHead) {}
}

#[derive(Debug, PartialEq, Eq)]
enum Heard {
    Welcome,
    Directory(Vec<u8>),
    Pong,
}

struct Edge {
    stream: DuplexStream,
    unread: Vec<u8>,
}

impl Edge {
    /// A link that is up: `Hello` said and `Welcome` heard.
    async fn up(links: &mpsc::Sender<DuplexStream>) -> Self {
        let (stream, vault) = tokio::io::duplex(1 << 20);
        links.send(vault).await.unwrap();
        let mut edge = Self {
            stream,
            unread: Vec::new(),
        };
        edge.say(&EdgeToVault::Hello(Hello { proto: 1 })).await;
        assert_eq!(edge.hear(LOOK).await, Some(Heard::Welcome));
        edge
    }

    async fn say(&mut self, frame: &EdgeToVault<'_>) {
        let mut bytes = Vec::new();
        frame.write(&mut bytes).unwrap();
        self.stream.write_all(&bytes).await.unwrap();
    }

    /// The next frame, or `None` if none comes within `wait`.
    async fn hear(&mut self, wait: Duration) -> Option<Heard> {
        let next = async {
            loop {
                let mut budget = Frames::new(LARGEST_FRAME);
                if let Some((frame, taken)) = VaultToEdge::read(&self.unread, &mut budget).unwrap()
                {
                    let heard = match frame {
                        VaultToEdge::Welcome(_) => Heard::Welcome,
                        VaultToEdge::Directory(directory) => {
                            Heard::Directory(directory.signed.to_vec())
                        }
                        VaultToEdge::Pong => Heard::Pong,
                        _ => panic!("another frame"),
                    };
                    self.unread.drain(..taken);
                    return heard;
                }
                let mut bytes = [0; 4096];
                let read = self.stream.read(&mut bytes).await.unwrap();
                assert!(read > 0, "the link is over");
                self.unread.extend_from_slice(&bytes[..read]);
            }
        };
        timeout(wait, next).await.ok()
    }

    async fn directory(&mut self, wait: Duration, vault: &Vault) -> Checked2 {
        match self.hear(wait).await {
            Some(Heard::Directory(signed)) => Checked2::of(&signed, vault.wall()),
            other => panic!("no Directory within {wait:?}: {other:?}"),
        }
    }
}

/// The real links, serving the vault's Directory until the runtime ends.
fn serve(vault: &Vault) -> mpsc::Sender<DuplexStream> {
    let (connect, accepted) = mpsc::channel(4);
    let listen = Accepted(tokio::sync::Mutex::new(accepted));
    let own = Directories(vault.issuing(&vault.folder.join("routes-unconfirmed")));
    tokio::spawn(async move {
        let never = Duration::from_secs(100_000_000);
        let terms = Terms {
            proto: 1,
            handshake: never,
            ping_every: never,
            link: Times {
                silent: never,
                frame: never,
            },
        };
        let migration = watch::channel(false).1;
        let take = Arc::new(NoMail);
        match Links::new(1)
            .serve(&listen, &take, &Deaf, &own, &|_| {}, &migration, terms)
            .await {}
    });
    connect
}

#[test]
fn one_after_welcome_one_after_a_change_one_after_a_day_and_none_in_between_2() {
    runtime().block_on(async {
        let vault = Vault::new();
        let links = serve(&vault);
        let mut edge = Edge::up(&links).await;
        let first = edge.directory(Duration::from_secs(1), &vault).await;
        assert_eq!(first.find("alice"), Some(ALICE));
        // Many looks, and nothing to say.
        assert_eq!(edge.hear(Duration::from_secs(3600)).await, None);
        vault.address("sales", BOB, "alias");
        let second = edge.directory(Duration::from_secs(11), &vault).await;
        assert!(second.version > first.version);
        assert_eq!(second.find("sales"), Some(BOB));
        // Nothing until the day is over, and then one.
        let almost = Duration::from_mins(24 * 60 - 1);
        assert_eq!(edge.hear(almost).await, None);
        let third = edge.directory(Duration::from_secs(80), &vault).await;
        assert!(third.version > second.version);
        assert_eq!(edge.hear(Duration::from_secs(3600)).await, None);
    });
}

#[test]
fn a_thousand_aliases_at_once_are_one_issue_3() {
    runtime().block_on(async {
        let vault = Vault::new();
        let links = serve(&vault);
        let mut edge = Edge::up(&links).await;
        let first = edge.directory(Duration::from_secs(1), &vault).await;
        let mut sql = String::from("BEGIN;");
        for number in 0..1000 {
            sql += &Vault::row(&format!("alias{number}"), BOB, "alias");
        }
        vault.sql(&(sql + "COMMIT;"));
        let second = edge.directory(Duration::from_secs(11), &vault).await;
        assert!(second.version > first.version);
        for number in 0..1000 {
            assert_eq!(second.find(&format!("alias{number}")), Some(BOB));
        }
        assert_eq!(edge.hear(Duration::from_secs(60)).await, None);
    });
}

#[test]
fn a_second_link_begins_with_its_own_issue_a_second_later() {
    runtime().block_on(async {
        let vault = Vault::new();
        let links = serve(&vault);
        let mut first = Edge::up(&links).await;
        let older = first.directory(Duration::from_secs(1), &vault).await;
        let mut second = Edge::up(&links).await;
        let newer = second.directory(Duration::from_secs(2), &vault).await;
        assert!(newer.version > older.version);
    });
}

#[test]
fn without_a_row_nothing_is_sent_and_the_link_stays_11() {
    runtime().block_on(async {
        let vault = Vault::bare();
        let links = serve(&vault);
        let mut edge = Edge::up(&links).await;
        assert_eq!(edge.hear(Duration::from_secs(300)).await, None);
        edge.say(&EdgeToVault::Ping).await;
        assert_eq!(edge.hear(LOOK).await, Some(Heard::Pong));
    });
}

/// The loop drops `ready` for each frame of mail. A step that has begun is not lost with it.
#[test]
fn a_ready_that_is_dropped_keeps_the_step_that_it_began() {
    runtime().block_on(async {
        let vault = Vault::new();
        let own = Directories(vault.issuing(&vault.folder.join("routes-unconfirmed")));
        let link = own.start(0);
        loop {
            {
                let mut ready = pin!(link.ready());
                poll_fn(|context| {
                    let _state = ready.as_mut().poll(context);
                    Poll::Ready(())
                })
                .await;
            }
            if link.work.try_lock().unwrap().running.is_some() {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }
        link.ready().await;
        let Some(OwnFrame::Directory(signed)) = link.ask().await else {
            panic!("no container");
        };
        let sent = Checked2::of(&signed, vault.wall());
        assert_eq!(sent.version, vault.last_version());
        // The same one until it is written, and then none.
        assert!(link.ask().await.is_some());
        // What the edge says of outgoing mail never ends the link.
        assert!(link.heard(OutSaid::Store {
            store: [0; 16],
            accepted: 0
        }));
        link.written();
        assert!(link.ask().await.is_none());
        assert!(
            timeout(Duration::from_secs(60), link.ready())
                .await
                .is_err()
        );
    });
}

// ---- The lines, of a process of its own: the log belongs to a process.

const CHILD: &str = "T17D2_CHILD";

/// Not a test of its own: what the test below runs. Five minutes without a row, then five with a catch-all, then an
/// issue and five minutes of a clock that is an hour behind.
#[test]
fn the_lines_that_a_test_reads() {
    static SINCE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    inkfold_obs::log_to_stderr("vault-core").unwrap();
    runtime().block_on(async {
        let vault = Vault::bare();
        let (connect, accepted) = mpsc::channel(1);
        let listen = Accepted(tokio::sync::Mutex::new(accepted));
        let mut issuing = vault.issuing(&vault.folder.join("routes-unconfirmed"));
        SINCE.set(vault.start).unwrap();
        Arc::get_mut(&mut issuing).unwrap().lines =
            Lines::new(|| SINCE.get().map_or(Duration::ZERO, Instant::elapsed));
        let own = Directories(issuing);
        tokio::spawn(async move {
            let never = Duration::from_secs(100_000_000);
            let times = Times {
                silent: never,
                frame: never,
            };
            let terms = Terms {
                proto: 1,
                handshake: never,
                ping_every: never,
                link: times,
            };
            let migration = watch::channel(false).1;
            let take = Arc::new(NoMail);
            match Links::new(1)
                .serve(&listen, &take, &Deaf, &own, &|_| {}, &migration, terms)
                .await {}
        });
        let mut edge = Edge::up(&connect).await;
        let five = Duration::from_secs(300);
        assert_eq!(edge.hear(five).await, None);
        vault.sql(&format!(
            "INSERT INTO directory(id, dir_key) VALUES (1, x'{}'); \
             INSERT INTO domain VALUES (1, '{DOMAIN}', 'active', '')",
            hex(&DIR_KEY)
        ));
        vault.account(ALICE);
        vault.address("alice", ALICE, "catchall");
        assert_eq!(edge.hear(five).await, None);
        vault.sql("UPDATE address SET kind='primary'");
        edge.directory(LOOK + Duration::from_secs(1), &vault).await;
        vault.off.store(-3600, SeqCst);
        vault.address("sales", ALICE, "alias");
        assert_eq!(edge.hear(five).await, None);
    });
    let _in_time = inkfold_obs::log_written_within(Duration::from_secs(5));
}

#[test]
fn inv_7_no_address_key_or_hmac_is_in_a_line_10() {
    let (_, module) = module_path!().split_once("::").unwrap();
    let test = format!("{module}::the_lines_that_a_test_reads");
    let run = Command::new(std::env::current_exe().unwrap())
        .args([&test, "--exact", "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let log = String::from_utf8(run.stderr).unwrap();
    assert!(run.status.success(), "{log}");
    let count = |words: &str| log.lines().filter(|line| line.contains(words)).count();
    // At most one a minute for a kind, in five minutes of each, and a look every 10 s.
    for words in [
        "system.db does not give its content",
        "catch-all or has a sender filter",
        "more than 5 minutes behind",
    ] {
        assert!((4..=6).contains(&count(words)), "{words}: {log}");
    }
    assert!(log.contains("left_out="), "{log}");
    let hmac = row_key(&DIR_KEY, &[DOMAIN], b"alice", DOMAIN.as_bytes()).unwrap();
    for planted in [
        DOMAIN.to_owned(),
        "alice".to_owned(),
        "planted-marker".to_owned(),
        hex(&DIR_KEY[..4]),
        hex(&SEED[..4]),
        hex(&public()[..4]),
        hex(&hmac[..4]),
        hex(&ALICE[..4]),
    ] {
        assert!(!log.contains(&planted), "{planted}: {log}");
    }
}

/// One link, driven by hand, with a clock of the test for the 24 hours.
#[test]
fn the_same_content_goes_out_again_at_24_hours_to_the_nanosecond() {
    use std::sync::atomic::AtomicU64;
    runtime().block_on(async {
        let vault = Vault::new();
        let nanos = Arc::new(AtomicU64::new(0));
        let mut issuing = vault.issuing(&vault.folder.join("routes-unconfirmed"));
        let clock = Arc::clone(&nanos);
        Arc::get_mut(&mut issuing).unwrap().clock =
            Box::new(move || Duration::from_nanos(clock.load(SeqCst)));
        let link = Directories(issuing).start(0);
        link.ready().await;
        link.written();
        let day = u64::try_from(DAY.as_nanos()).unwrap();
        nanos.store(day - 1, SeqCst);
        let look = Duration::from_secs(25);
        assert!(
            timeout(look, link.ready()).await.is_err(),
            "before the day is over"
        );
        nanos.store(day, SeqCst);
        assert!(timeout(look, link.ready()).await.is_ok(), "at 24 hours");
    });
}

#[test]
fn a_raise_that_takes_nothing_gives_nothing_and_is_tried_after_a_second() {
    let vault = Vault::new();
    // The row is left as it is, without an error: what a second link that raised first looks like.
    vault.sql("CREATE TRIGGER skipped BEFORE UPDATE ON directory BEGIN SELECT RAISE(IGNORE); END");
    assert_eq!(vault.not_issued(), (Duration::from_secs(1), None));
    assert_eq!(vault.last_version(), 0);
}

#[test]
fn an_address_that_goes_to_another_account_is_a_change() {
    let vault = Vault::new();
    let issuing = vault.issuing(&vault.folder.join("routes-unconfirmed"));
    let Step::Issued(first) = issuing.step(None) else {
        panic!("nothing issued");
    };
    vault.off.store(100, SeqCst);
    vault.sql("UPDATE address SET account_uuid = x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1', kind = 'alias' WHERE account_uuid = x'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2'");
    let Step::Issued(second) = issuing.step(Some(first.hash)) else {
        panic!("the move is not issued");
    };
    assert_eq!(
        Checked2::of(&second.signed, vault.wall()).find("bob"),
        Some(ALICE)
    );
}

#[test]
fn a_directory_is_good_for_16_days_and_no_longer() {
    let vault = Vault::new();
    let sent = vault.issued();
    let find = |after: u64| {
        let now = Duration::from_secs(sent.version + after);
        matches!(
            sent.current.find(b"alice", DOMAIN.as_bytes(), now),
            Answer::Account(_)
        )
    };
    assert!(find(VALID_SECONDS - 1));
    assert!(!find(VALID_SECONDS));
}

/// Test 10's half on `Debug`: does not compile when one of these has it, as both impls would then apply.
trait NoDebug<A> {
    fn it() {}
}
impl<T: ?Sized> NoDebug<()> for T {}
impl<T: ?Sized + std::fmt::Debug> NoDebug<u8> for T {}
const _: fn() = || {
    let _ = <Made as NoDebug<_>>::it;
    let _ = <Issuing as NoDebug<_>>::it;
    let _ = <Issue as NoDebug<_>>::it;
    let _ = <Directories as NoDebug<_>>::it;
};

// ---- The key (test 9): step 6 with the second item.

#[cfg(feature = "test-install")]
mod keys {
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    use inkfold_config::Link;

    use crate::http::tls::tests::{CLIENT_KEY, VALID, certificate as for_clients};
    use crate::start::fixtures::{
        DIRECTORY_SEED, SEED as LINK_SEED, certificate, input, pkcs8, unhex,
    };
    use crate::unlock::{Locked, unlock_both};

    use super::*;

    fn given(items: &[&[u8]], directory_key: &[u8; 32]) -> Result<[u8; 32], Locked> {
        let (ours, mut other) = UnixStream::pair().unwrap();
        // The key for clients stands second (card T20d3); the cases name the other two.
        let mut items = items.to_vec();
        items.insert(items.len().min(1), CLIENT_KEY);
        other.write_all(&input(&items)).unwrap();
        drop(other);
        let link = Link {
            vault: ([127, 0, 0, 1], 0).into(),
            vault_certificate: unhex(&certificate()),
            edge_certificates: Vec::new(),
        };
        let certificate = for_clients(CLIENT_KEY, VALID);
        let file = File::from(OwnedFd::from(ours));
        unlock_both(file, &link, &certificate, directory_key)
            .map(|keys| keys.directory.public_half())
    }

    #[test]
    fn a_seed_that_is_not_the_configured_key_is_no_start_9() {
        let link = pkcs8(LINK_SEED);
        let seed: &[u8] = DIRECTORY_SEED;
        let public = SigningKey::from_seed(DIRECTORY_SEED).public_half();
        let of_link = SigningKey::from_seed(LINK_SEED).public_half();
        assert_eq!(given(&[&link, seed], &public), Ok(public));
        assert_eq!(
            given(&[&link, seed], &[9; 32]),
            Err(Locked::OtherDirectoryKey)
        );
        // The configuration names the link's key, and the seed is of it.
        assert_eq!(
            given(&[&link, LINK_SEED], &of_link),
            Err(Locked::DirectoryKeyIsLinkKey)
        );
        // Its first check comes first.
        assert_eq!(
            given(&[&link, LINK_SEED], &public),
            Err(Locked::OtherDirectoryKey)
        );
        assert_eq!(
            given(&[&link, &seed[..31]], &public),
            Err(Locked::KeyRefused)
        );
        let long = [seed, &[0]].concat();
        assert_eq!(given(&[&link, &long], &public), Err(Locked::KeyRefused));
        assert_eq!(given(&[&link], &public), Err(Locked::WrongCount));
        assert_eq!(
            given(&[&link, seed, seed], &public),
            Err(Locked::WrongCount)
        );
        // All items are of their kind before any is matched.
        let other = pkcs8(&[9; 32]);
        assert_eq!(
            given(&[&other, &seed[..31]], &public),
            Err(Locked::KeyRefused)
        );
        assert_eq!(given(&[&other, seed], &[9; 32]), Err(Locked::OtherLinkKey));
    }
}
