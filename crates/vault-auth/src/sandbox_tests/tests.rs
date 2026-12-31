//! Tests 3 and 4 of SCR-075 and those of card T28d: the real work, confined. A child of the test program confines
//! itself as `main` does and runs [`service::run`] on real files; the test is `vault-core`. A module of
//! `answers::tests`, whose client and database it uses.

use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use seccompiler::SeccompAction;

use super::client::{Cheap, NEW_PASSWORD, PASSWORD};
use super::*;
use crate::sandbox::{View, linux};
use crate::service::{self, End};

/// The [`Place`] of the child.
const DIRECTORY: &str = "T28D_DIRECTORY";
/// The most connections that the product takes (`main.rs`).
const CONNECTIONS: u32 = 64;

/// What a test starts. In any other run it does nothing.
#[test]
fn the_program() {
    let Some(directory) = std::env::var_os(DIRECTORY).map(PathBuf::from) else {
        return;
    };
    let place = std::mem::ManuallyDrop::new(Place(directory));
    let setup = place.setup();
    let socket = place.0.join("d");
    let made = fs::metadata(&socket).unwrap();
    let view = View {
        folder: &place.0,
        socket: &socket,
    };
    // As `main` does it: before the log, and before any thread of its own.
    linux::confine(&view, SeccompAction::KillProcess).unwrap();
    inkfold_obs::log_to_stderr("vault-auth").unwrap();
    let settings = service::Settings {
        directory: socket,
        owner: made.uid(),
        group: made.gid(),
        database: place.database(),
        rules: RULES,
        open_seconds: OPEN_SECONDS,
        listener: Settings {
            connections: CONNECTIONS,
            uid: made.uid(),
            ..place.settings()
        },
    };
    // The end of its standard input is the wish to quit.
    let (quit, quitting) = oneshot::channel::<()>();
    thread::spawn(move || {
        std::io::stdin().read_to_end(&mut Vec::new()).ok();
        quit.send(()).ok();
    });
    let registry = Registry::default();
    let quitting = async {
        quitting.await.ok();
    };
    let end = service::run(&settings, setup, NOW, &registry, quitting);
    assert!(inkfold_obs::log_written_within(GUARD));
    std::process::exit(match end {
        End::Quit => 0,
        End::NotStarted => 1,
    });
}

struct Daemon {
    child: Child,
    socket: PathBuf,
}

impl Daemon {
    fn start(place: &Place) -> Self {
        let directory = place.0.join("d");
        if !directory.exists() {
            fs::create_dir(&directory).unwrap();
        }
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o710)).unwrap();
        let (_, module) = module_path!().split_once("::").unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([&*format!("{module}::the_program"), "--exact", "--nocapture"])
            .env(DIRECTORY, &place.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            child,
            socket: directory.join("socket"),
        }
    }

    /// Connects as soon as somebody listens. A process that the filter has ended fails the test here.
    fn core(&mut self) -> Core {
        let mut stream = None;
        until("the listener", || {
            self.runs();
            stream = UnixStream::connect(&self.socket).ok();
            stream.is_some()
        });
        Core::on(stream.unwrap())
    }

    fn runs(&mut self) {
        if let Some(status) = self.child.try_wait().unwrap() {
            panic!("it has ended: {}", why(status));
        }
    }

    fn end(&mut self) -> ExitStatus {
        until("the end of the program", || {
            self.child.try_wait().unwrap().is_some()
        });
        self.child.wait().unwrap()
    }

    fn kill(&mut self) {
        self.child.kill().unwrap();
        assert_eq!(self.end().signal(), Some(libc::SIGKILL));
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn why(status: ExitStatus) -> String {
    if status.signal() == Some(libc::SIGSYS) {
        "a call that is not on the list".to_owned()
    } else {
        status.to_string()
    }
}

fn wal(place: &Place) -> PathBuf {
    place.0.join("auth.db-wal")
}

/// SCR-075, test 4: every thread of the process is under the filter and cannot gain a right.
fn every_thread_is_confined(daemon: &Daemon) {
    let tasks = format!("/proc/{}/task", daemon.child.id());
    let tasks = fs::read_dir(tasks).unwrap();
    for task in tasks {
        let status = fs::read_to_string(task.unwrap().path().join("status")).unwrap();
        for line in ["NoNewPrivs:\t1", "Seccomp:\t2", "CapEff:\t0000000000000000"] {
            assert!(
                status.lines().any(|found| found == line),
                "{line}: {status}"
            );
        }
    }
}

#[test]
fn a_login_a_refresh_and_a_new_password() {
    let place = Place::new();
    let mut daemon = Daemon::start(&place);
    let mut core = daemon.core();
    let first = core.log_in(PHONE, NOW);
    let pair = core.refresh(PHONE, &first.refresh, NOW).pair();
    assert_eq!(core.uses(&pair.access, NOW), Got::Done);
    let login = core.log_in(LAPTOP, NOW);
    let upload = core.begin_change(&login.access, NEW_PASSWORD, NOW);
    let changed = core.ask(&client::password_finish_question(
        &login.access,
        &upload,
        NOW,
    ));
    assert_eq!(changed, Got::Done);
    core.log_in_with::<Cheap>(PHONE, NEW_PASSWORD, NOW);
    every_thread_is_confined(&daemon);
    daemon.runs();
}

/// `SQLite` writes the database file only at a checkpoint, which the commit that finds more than 1,000 pages in the
/// `-wal` makes. The test puts them there with no checkpoint of its own, so the next commit of the daemon makes it. A
/// quit closes both connections, which takes the `-wal` away.
#[test]
fn a_checkpoint_writes_the_database_and_a_quit_takes_the_wal_away() {
    const MORE: u64 = 4 * 1024 * 1024;
    let place = Place::new();
    let mut daemon = Daemon::start(&place);
    let mut core = daemon.core();
    let size = || fs::metadata(place.database()).unwrap().len();
    // Held open to the end, because a close would checkpoint.
    let other = inkfold_tenancy::open_database(&place.database()).unwrap();
    other
        .execute_batch(&format!(
            "PRAGMA wal_autocheckpoint=0; CREATE TABLE filler(b); INSERT INTO filler VALUES(zeroblob({MORE}))"
        ))
        .unwrap();
    assert!(size() < MORE, "the test's own commit made the checkpoint");
    core.log_in(PHONE, NOW);
    assert!(size() > MORE, "no checkpoint");
    drop(other);
    assert!(wal(&place).exists());
    drop(daemon.child.stdin.take());
    assert_eq!(daemon.end().code(), Some(0));
    assert!(!wal(&place).exists());
}

#[test]
fn after_a_kill_the_wal_is_taken_in_and_the_dead_socket_goes() {
    let place = Place::new();
    let mut daemon = Daemon::start(&place);
    let pair = daemon.core().log_in(PHONE, NOW);
    daemon.kill();
    assert!(fs::metadata(wal(&place)).unwrap().len() > 0);
    assert!(daemon.socket.exists());

    let mut daemon = Daemon::start(&place);
    let mut core = daemon.core();
    assert_eq!(core.uses(&pair.access, NOW), Got::Done);
    assert!(matches!(
        core.refresh(PHONE, &pair.refresh, NOW),
        Got::Pair(_)
    ));
}

/// Another writer's lock, as long as the connection lives.
fn holding(place: &Place) -> impl Drop + use<> {
    let conn = inkfold_tenancy::open_database(&place.database()).unwrap();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    conn
}

#[test]
fn a_database_held_for_a_second_is_waited_for_and_one_held_for_ever_is_a_failure() {
    let place = Place::new();
    let mut daemon = Daemon::start(&place);
    let mut core = daemon.core();
    let pair = core.log_in(PHONE, NOW);

    let held = holding(&place);
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_secs(1));
        drop(held);
    });
    assert_eq!(core.uses(&pair.access, NOW), Got::Done);
    release.join().unwrap();

    let held = holding(&place);
    assert_eq!(core.log_out(&pair.access, NOW), FAILED);
    daemon.runs();
    drop(held);
    assert_eq!(core.log_out(&pair.access, NOW), Got::Done);
}

/// The start waits in its own loop, with a sleep of `std`.
#[test]
fn a_start_waits_for_a_database_that_is_held() {
    let place = Place::new();
    let held = holding(&place);
    let mut daemon = Daemon::start(&place);
    // Longer than the 5 s that SQLite waits by itself.
    thread::sleep(Duration::from_millis(5_500));
    daemon.runs();
    drop(held);
    daemon.core().log_in(PHONE, NOW);
}

/// All connections of the product at once, each with a guess of its own device.
#[test]
fn the_most_guesses_at_a_time_are_answered() {
    let place = Place::new();
    let devices: Vec<_> = (0..CONNECTIONS)
        .map(|number| DeviceId([u8::try_from(number).unwrap(); 16]))
        .collect();
    let mut db = AuthDb::open(&place.database(), RULES, NOW).unwrap();
    for device in &devices {
        let key = DeviceKey {
            account: ACCOUNT,
            pubkey: KEY,
        };
        db.add_device(*device, &key).unwrap();
    }
    drop(db);
    let mut daemon = Daemon::start(&place);
    let mut cores: Vec<_> = devices.iter().map(|_| daemon.core()).collect();
    for (core, device) in cores.iter_mut().zip(&devices) {
        let login = client::Login::<Cheap>::new(PASSWORD);
        core.send(&client::login_start(*device, &login.ke1));
    }
    for core in &mut cores {
        let answer = core.hear();
        assert!(
            matches!(answer, Got::LoginAnswer(_) | Got::Wait(_)),
            "{answer:?}"
        );
    }
    every_thread_is_confined(&daemon);
    daemon.runs();
}

/// Writes until the file system has no room.
fn fill(disk: &Path) {
    let mut filler = File::create(disk.join("filler")).unwrap();
    for size in [65_536, 1] {
        let block = vec![0; size];
        while filler.write_all(&block).is_ok() {}
    }
}

/// `T28D_SMALL_DISK` is an empty file system of a few MB, mounted for this user.
#[test]
#[ignore = "needs a small file system: the job musl"]
fn a_full_disk_is_a_failed_login_and_not_an_end() {
    let disk = PathBuf::from(std::env::var_os("T28D_SMALL_DISK").expect("no small disk"));
    let made = Place::new();
    // Left in place: the mount point is not this test's to remove.
    let place = std::mem::ManuallyDrop::new(Place(disk.clone()));
    for name in ["auth.db", "setup"] {
        fs::copy(made.0.join(name), disk.join(name)).unwrap();
    }
    let mut daemon = Daemon::start(&place);
    let mut core = daemon.core();
    fill(&disk);
    let login = client::Login::<Cheap>::new(PASSWORD);
    let ke1 = login.ke1;
    let Got::LoginAnswer(ke2) = core.ask(&client::login_start(PHONE, &ke1)) else {
        panic!("a start of a login writes nothing")
    };
    let finish = client::login_finish(PHONE, &login.ke3(&ke2).unwrap(), NOW);
    assert_eq!(core.ask(&finish), FAILED);
    daemon.runs();
    fs::remove_file(disk.join("filler")).unwrap();
    // The failed one counts as a guess of its device, so the other device of the account logs in.
    core.log_in(LAPTOP, NOW);
}
