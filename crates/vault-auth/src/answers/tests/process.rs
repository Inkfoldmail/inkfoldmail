//! The whole of [`service::run`], in processes of their own: a lock and a log belong to a process.

use std::fs::{File, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use super::*;
use crate::service::{self, End};

const DIRECTORY: &str = "T22D3_DIRECTORY";
const TEST: &str = "answers::tests::process::the_program";

/// What a test starts. In any other run it does nothing.
#[test]
fn the_program() {
    let Some(directory) = std::env::var_os(DIRECTORY).map(PathBuf::from) else {
        return;
    };
    let place = std::mem::ManuallyDrop::new(Place(directory));
    inkfold_obs::log_to_stderr("vault-auth").unwrap();
    let made = fs::metadata(&place.0).unwrap();
    let settings = service::Settings {
        directory: place.0.join("d"),
        owner: made.uid(),
        group: made.gid(),
        database: place.database(),
        rules: RULES,
        open_seconds: OPEN_SECONDS,
        listener: place.settings(),
    };
    // The end of its standard input is the wish to quit.
    let (quit, quitting) = oneshot::channel::<()>();
    thread::spawn(move || {
        std::io::stdin().read_to_end(&mut Vec::new()).ok();
        quit.send(()).ok();
    });
    let quitting = async {
        quitting.await.ok();
    };
    let registry = Registry::default();
    let end = service::run(&settings, place.setup(), NOW, &registry, quitting);
    assert!(inkfold_obs::log_written_within(GUARD));
    std::process::exit(match end {
        End::Quit => 0,
        End::NotStarted => 1,
    });
}

impl Place {
    /// With the directory of the socket as the deployment makes it.
    fn deployed() -> Self {
        let place = Self::new();
        fs::create_dir(place.0.join("d")).unwrap();
        place.set_mode(0o710);
        place
    }

    fn set_mode(&self, mode: u32) {
        fs::set_permissions(self.0.join("d"), Permissions::from_mode(mode)).unwrap();
    }

    fn socket(&self) -> PathBuf {
        self.0.join("d/socket")
    }

    fn command(&self) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([TEST, "--exact", "--nocapture"])
            .env(DIRECTORY, &self.0);
        command
    }

    fn start(&self) -> Daemon {
        self.start_with(self.command())
    }

    fn start_with(&self, mut command: Command) -> Daemon {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let log = self.0.join(format!("log-{}", NEXT.fetch_add(1, SeqCst)));
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        Daemon { child, log }
    }

    /// Connects by the path as soon as somebody listens there. The first connection that succeeds is the one that is
    /// used: macOS names no UID for a caller that is gone already, and that would be a line in the log.
    fn core(&self) -> Core {
        let mut stream = None;
        until("the listener", || {
            stream = UnixStream::connect(self.socket()).ok();
            stream.is_some()
        });
        Core::on(stream.unwrap())
    }

    fn is_served(&self) {
        assert!(matches!(self.core().find_device(PHONE), Got::Device { .. }));
    }
}

struct Daemon {
    child: Child,
    log: PathBuf,
}

impl Daemon {
    fn has_ended(&mut self) -> bool {
        self.child.try_wait().unwrap().is_some()
    }

    fn end(&mut self) -> Option<i32> {
        until("the end of the program", || self.has_ended());
        self.child.wait().unwrap().code()
    }

    fn kill(&mut self) {
        self.child.kill().unwrap();
        assert_eq!(self.end(), None);
    }

    /// The lines without the time.
    fn log(&self) -> Vec<String> {
        let log = fs::read_to_string(&self.log).unwrap();
        let lines = log.lines();
        lines
            .map(|line| line.split_once(" message=").expect(line).1.to_owned())
            .collect()
    }

    fn is_refused(&mut self, log: &[&str]) {
        assert_eq!(self.end(), Some(1), "{log:?}");
        assert_eq!(self.log(), log);
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

const OPENING: &str = r#""opening the login database""#;
const NO_LISTENER: &str = r#""the listener does not start" os_error="0""#;
const HELD: &str = r#""the directory of the socket is held by another process""#;

#[test]
fn a_member_logs_in_and_the_process_ends_when_it_is_asked() {
    let place = Place::deployed();
    let mut daemon = place.start();
    let mut core = place.core();
    let first = core.log_in(PHONE, NOW);
    // Its own clock is that of the system. On a busy machine a wait of 1 s can be over before the next start.
    let waits = |core: &mut Core| matches!(core.guess(LAPTOP), Got::Wait(_));
    until("a wait", || waits(&mut core));
    until("the end of the wait", || !waits(&mut core));
    assert!(matches!(
        core.refresh(PHONE, &first.refresh, NOW),
        Got::Pair(_)
    ));
    drop(daemon.child.stdin.take());
    assert_eq!(daemon.end(), Some(0));
    assert_eq!(core.hear(), Got::Closed);
    assert_eq!(daemon.log(), [OPENING, r#""serving""#]);
}

#[test]
fn each_step_of_the_start_that_fails_ends_it_with_a_line() {
    let place = Place::deployed();
    let kept = place.0.join("kept");

    place.set_mode(0o750);
    let bad = r#""the directory of the socket is not as it must be""#;
    place.start().is_refused(&[bad, NO_LISTENER]);
    place.set_mode(0o710);

    // An empty database is never made: it would forget every spent token.
    fs::rename(place.database(), &kept).unwrap();
    let missing = r#""the login database does not open" what="no database" code="0""#;
    place.start().is_refused(&[OPENING, missing]);
    assert!(!place.database().exists());
    fs::rename(&kept, place.database()).unwrap();

    fs::write(place.socket(), "kept").unwrap();
    let no_socket = r#""something that is no socket lies in the place of the socket""#;
    place.start().is_refused(&[OPENING, no_socket, NO_LISTENER]);
    assert_eq!(fs::read(place.socket()).unwrap(), b"kept");
    fs::remove_file(place.socket()).unwrap();

    fs::rename(place.0.join("d"), &kept).unwrap();
    let gone = r#""the listener does not start" os_error="2""#;
    place.start().is_refused(&[gone]);
    fs::rename(&kept, place.0.join("d")).unwrap();
    let _daemon = place.start();
    place.is_served();
}

#[test]
fn a_second_process_is_refused_before_the_database_and_the_first_one_goes_on() {
    let place = Place::deployed();
    let _first = place.start();
    place.is_served();
    place.start().is_refused(&[HELD, NO_LISTENER]);
    place.is_served();
}

#[test]
fn of_two_starts_at_the_same_moment_one_serves() {
    for _ in 0..10 {
        let place = Place::deployed();
        let mut both = [place.start(), place.start()];
        until("the end of one", || both.iter_mut().any(Daemon::has_ended));
        let ended = usize::from(!both[0].has_ended());
        both[ended].is_refused(&[HELD, NO_LISTENER]);
        place.is_served();
        assert!(!both[1 - ended].has_ended());
    }
}

/// Without the mode of its own a caller of another user would be shut out.
#[test]
fn the_mode_of_the_socket_does_not_depend_on_the_umask() {
    for umask in ["077", "000"] {
        let place = Place::deployed();
        let wanted = place.command();
        let mut command = Command::new("sh");
        command
            .args(["-c", &format!(r#"umask {umask} && exec "$0" "$@""#)])
            .arg(wanted.get_program())
            .args(wanted.get_args())
            .env(DIRECTORY, &place.0);
        let _daemon = place.start_with(command);
        // An answer comes only after the mode is set.
        place.is_served();
        let mode = fs::metadata(place.socket()).unwrap().mode();
        assert_eq!(mode & 0o7777, 0o666, "{umask}");
    }
}

/// Longer than the 5 s that SQLite waits by itself. There is no socket before the database is there.
#[test]
fn a_database_that_is_busy_for_a_while_does_not_end_the_start() {
    let place = Place::deployed();
    let other = inkfold_tenancy::open_database(&place.database()).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let mut daemon = place.start();
    thread::sleep(Duration::from_millis(5_500));
    assert!(!daemon.has_ended());
    assert!(!place.socket().exists());
    drop(other);
    place.is_served();
}

/// A kill at any moment of a refresh: the client sends the same again and is never taken for a thief.
#[test]
fn a_refresh_during_which_the_process_is_killed_is_repeated() {
    let place = Place::deployed();
    let mut daemon = place.start();
    let mut token = place.core().log_in(PHONE, NOW).refresh;
    let mut stored = 0;
    for round in 0..20 {
        let before = place.count("access_token");
        let mut core = place.core();
        core.send(&CoreToAuth::Refresh(refresh(PHONE, &token, NOW)));
        thread::sleep(Duration::from_micros(100 * round));
        daemon.kill();
        drop(core);
        stored += u32::from(place.count("access_token") > before);

        // On the path that the killed process has left.
        assert!(place.socket().exists());
        daemon = place.start();
        let mut core = place.core();
        let pair = core.refresh(PHONE, &token, NOW + round).pair();
        assert_eq!(core.uses(&pair.access, NOW + round), Got::Done);
        assert_eq!(core.log_out(&pair.access, NOW + round), Got::Done);
        // The new process knows of no earlier start, so this one does not wait.
        token = core.log_in(PHONE, NOW).refresh;
    }
    println!("the refresh was stored before the kill in {stored} of 20 rounds");
}

/// INV-7. Everything that can write a line has written one.
#[test]
fn no_id_no_token_and_no_path_is_in_the_log() {
    let place = Place::deployed();
    let daemon = place.start();
    let mut core = place.core();
    let pair = core.log_in(PHONE, NOW);
    let more: Vec<_> = (0..16).map(|_| place.core()).collect();
    place.sql("ALTER TABLE access_token RENAME TO gone");
    assert_eq!(core.uses(&pair.access, NOW), FAILED);
    assert_eq!(core.uses(&pair.access, u64::MAX), FAILED);
    drop(more);
    until("the lines", || daemon.log().len() >= 4);

    let log = fs::read_to_string(&daemon.log).unwrap();
    let failed =
        r#""a question was answered with a failure" what="database" code="1" left_out="0""#;
    assert!(daemon.log().contains(&failed.to_owned()), "{log}");
    assert!(log.contains(r#""refused" uid="#), "{log}");
    assert!(log.contains(r#"reason="too many connections""#), "{log}");
    let hashes = [&pair.access, &pair.refresh].map(|token| hex(&*hash(token)));
    let ids = [PHONE.0, ACCOUNT.0].map(|id| hex(&id));
    let secrets = [pair.access, pair.refresh, hex(&KEY), JKT.to_owned()];
    let path = Path::new(&place.0).file_name().unwrap().to_str().unwrap();
    for text in hashes.iter().chain(&ids).chain(&secrets) {
        assert!(!log.contains(text));
    }
    assert!(!log.contains(path), "{log}");
}

const NOT_CLOSED: &str = r#""a restore is not closed""#;

impl Place {
    fn mark(&self) -> PathBuf {
        self.0.join("closing")
    }

    /// The records that are not the 192 zero bytes of a closed one.
    fn open_records(&self) -> i64 {
        let conn = inkfold_tenancy::open_database(&self.database()).unwrap();
        let sql = "SELECT count(*) FROM credential WHERE record <> zeroblob(192)";
        conn.query_row(sql, [], |row| row.get(0)).unwrap()
    }
}

/// SCR-078, test 5. The second start is the state that a kill between the closing and the removal leaves.
#[test]
fn a_start_after_a_restore_closes_and_removes_the_mark() {
    let place = Place::deployed();
    let mut daemon = place.start();
    place.core().log_in(PHONE, NOW);
    daemon.kill();
    assert!(place.count("access_token") > 0 && place.count("refresh_token") > 0);
    assert!(place.open_records() > 0);
    let devices = place.count("device_key");
    assert!(devices > 0);

    for _ in 0..2 {
        fs::write(place.mark(), "").unwrap();
        let mut daemon = place.start();
        place.is_served();
        assert!(!place.mark().exists());
        daemon.kill();
        assert_eq!(place.count("access_token"), 0);
        assert_eq!(place.count("refresh_token"), 0);
        assert_eq!(place.open_records(), 0);
        assert_eq!(place.count("credential"), 2);
        assert_eq!(place.count("device_key"), devices);
    }
}

#[test]
fn a_closing_that_fails_binds_no_socket_and_keeps_the_mark() {
    let place = Place::deployed();
    place.sql("CREATE TRIGGER no BEFORE UPDATE ON credential BEGIN SELECT RAISE(ABORT, 'no'); END");
    fs::write(place.mark(), "").unwrap();
    place.start().is_refused(&[OPENING, NOT_CLOSED]);
    assert!(!place.socket().exists());
    assert!(place.mark().exists());
    assert!(place.open_records() > 0);
}

#[test]
fn a_mark_that_is_no_plain_file_binds_no_socket() {
    let place = Place::deployed();
    let refused = || {
        place.start().is_refused(&[OPENING, NOT_CLOSED]);
        assert!(!place.socket().exists());
        assert!(fs::symlink_metadata(place.mark()).is_ok());
    };
    fs::create_dir(place.mark()).unwrap();
    refused();
    fs::remove_dir(place.mark()).unwrap();
    std::os::unix::fs::symlink("nowhere", place.mark()).unwrap();
    refused();
    fs::remove_file(place.mark()).unwrap();
    fs::write(place.0.join("plain"), "").unwrap();
    std::os::unix::fs::symlink("plain", place.mark()).unwrap();
    refused();
    assert!(place.open_records() > 0);
}
