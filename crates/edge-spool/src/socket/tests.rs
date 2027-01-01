//! The tests of SCR-059. A lock ends with its process, so [`the_program`] is this test program once more: the real
//! service on a socket of [`bind`].

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{chown, symlink};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::thread;
use std::time::{Duration, Instant};

use super::*;
use crate::{receive, service};

/// Longer than anything here takes. No test waits for it to pass.
const GUARD: Duration = Duration::from_secs(60);
/// In the name of every directory of a test, so that a path in a log line is found.
const PLACE: &str = "t15g2";

const BAD_DIRECTORY: &str = "the directory of the socket is not as it must be";
const HELD: &str = "the directory of the socket is held by another process";
const NO_SOCKET: &str = "something that is no socket lies in the place of the socket";
const TOO_LONG: &str = "the path of the socket is too long";

fn until(what: &str, mut met: impl FnMut() -> bool) {
    let began = Instant::now();
    while !met() {
        assert!(began.elapsed() < GUARD, "{what} does not come");
        thread::sleep(Duration::from_millis(1));
    }
}

// The programs.

const DIRECTORY: &str = "T15G2_DIRECTORY";
/// The program is the service, with this spool.
const SPOOL: &str = "T15G2_SPOOL";
/// Owner and group of the directory, and the UID that is served.
const IDS: &str = "T15G2_IDS";
/// The program is a caller, and this is what it finds.
const FINDS: &str = "T15G2_FINDS";

/// What a test starts. In any other run it does nothing.
#[test]
fn the_program() {
    let Some(directory) = std::env::var_os(DIRECTORY).map(PathBuf::from) else {
        return;
    };
    if let Ok(finds) = std::env::var(FINDS) {
        let stream = UnixStream::connect(directory.join("socket"));
        match &*finds {
            "stored" => assert_eq!(hand_over(stream.unwrap()), STORED),
            "nothing" => assert_eq!(hand_over(stream.unwrap()), [0; 0]),
            "a wall" => assert_eq!(stream.unwrap_err().kind(), ErrorKind::PermissionDenied),
            other => panic!("{other}"),
        }
        return;
    }
    let ids = std::env::var(IDS).unwrap();
    let ids: Vec<u32> = ids.split(' ').map(|id| id.parse().unwrap()).collect();
    inkfold_obs::log_to_stderr("edge-spool").unwrap();
    let spool = PathBuf::from(std::env::var_os(SPOOL).unwrap());
    // Beside the spool, as `Place` made it. Its owner is what `run` is told to ask for.
    let routes = spool.with_file_name("routes");
    let made = fs::metadata(&routes).unwrap();
    let settings = service::Settings {
        routes,
        routes_owner: (made.uid(), made.gid()),
        directory_key: [0; 32],
        install_id: [0; 16],
        keys: spool.with_file_name("keys"),
        pins: Vec::new(),
        config_version: 0,
        root: spool,
        limit_bytes: 1 << 30,
        listener: receive::Settings {
            uid: ids[2],
            connections: 64,
            frame: GUARD,
            message: GUARD,
            answer: GUARD,
            close: GUARD,
            between: GUARD,
        },
        slow_call: GUARD,
    };
    let socket = || bind(&directory, ids[0], ids[1]);
    service::finish(service::run(
        settings,
        &inkfold_obs::Registry::default(),
        || socket().map(|socket| (socket, None)),
        service::tests::NoVault,
        std::future::pending(),
    ));
}

/// This test program, as [`the_program`].
fn program(directory: &Path) -> Command {
    let (_, module) = module_path!().split_once("::").unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([&*format!("{module}::the_program"), "--exact", "--nocapture"])
        .env(DIRECTORY, directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    command
}

const STORED: [u8; 5] = [0, 0, 0, 1, 0xa1];

/// Hands over the Part 3 example of SCR-051 with other ids, and gives all that is heard until the end.
fn hand_over(mut stream: UnixStream) -> Vec<u8> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    // No two messages may have one id, and a caller can be a process of its own.
    let mut id = [0; 16];
    id[..8].copy_from_slice(&NEXT.fetch_add(1, SeqCst).to_be_bytes());
    id[8..12].copy_from_slice(&std::process::id().to_be_bytes());
    let message = [
        &[0, 0, 0, 0x2f, 0x21][..],
        &id,
        &[0xa0; 16],
        &[5, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5],
        &[0x84, 0x86, 0x88, 0x08],
        &[3, 4, 5, 0],
        &[0, 0, 0, 0x0e, 0x22, 0x0c],
        &[0x11; 12],
        &[0, 0, 0, 0x41, 0x23],
        &[0x55; 64],
        &[0, 0, 0, 1, 0x24],
    ];
    stream.set_read_timeout(Some(GUARD)).unwrap();
    // A caller that is refused can find the stream closed already.
    stream.write_all(&message.concat()).ok();
    stream.shutdown(Shutdown::Write).ok();
    let mut heard = Vec::new();
    stream.read_to_end(&mut heard).ok();
    heard
}

// The test's side.

/// `d`, the directory of the socket, as the deployment makes it, and beside it the spools and the logs.
struct Place {
    root: PathBuf,
    started: AtomicUsize,
}

impl Place {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = loop {
            let number = NEXT.fetch_add(1, SeqCst);
            let name = format!("{PLACE}-{}-{number}", std::process::id());
            let root = std::env::temp_dir().join(name);
            match fs::create_dir(&root) {
                // A process with the same id was killed and left it.
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                made => {
                    made.unwrap();
                    break root;
                }
            }
        };
        set_mode(&root, 0o755);
        make_directory(&root.join("d"));
        make_directory(&root.join("routes"));
        make_directory(&root.join("keys"));
        let started = AtomicUsize::new(0);
        Self { root, started }
    }

    fn directory(&self) -> PathBuf {
        self.root.join("d")
    }

    fn socket(&self) -> PathBuf {
        self.root.join("d/socket")
    }

    /// A socket that nobody serves any more.
    fn leave_a_socket(&self) {
        drop(UnixListener::bind(self.socket()).unwrap());
    }

    /// Owner and group as the test made the directory.
    fn open(&self, directory: &Path) -> Result<(UnixListener, File), Refused> {
        let made = fs::metadata(&self.root).unwrap();
        open(directory, made.uid(), made.gid(), File::try_lock)
    }

    /// Starts the service on a spool of its own, under the UID of the test.
    fn start(&self) -> Daemon {
        self.start_with(program(&self.directory()))
    }

    fn start_with(&self, mut command: Command) -> Daemon {
        let made = fs::metadata(&self.root).unwrap();
        let ids = format!("{} {} {}", made.uid(), made.gid(), made.uid());
        let number = self.started.fetch_add(1, SeqCst);
        let spool = self.root.join(format!("spool-{number}"));
        for directory in [
            &spool,
            &spool.join("tmp"),
            &spool.join("ready"),
            &spool.join("staging"),
        ] {
            fs::create_dir(directory).unwrap();
        }
        command.env(SPOOL, spool).env(IDS, ids);
        Daemon::start(command, self.root.join(format!("log-{number}")))
    }

    /// Connects by the path and hands over a message.
    fn is_served(&self) {
        let mut stream = None;
        until("the listener", || {
            stream = UnixStream::connect(self.socket()).ok();
            stream.is_some()
        });
        assert_eq!(hand_over(stream.unwrap()), STORED);
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).ok();
    }
}

struct Daemon {
    child: Child,
    log: PathBuf,
}

impl Daemon {
    fn start(mut command: Command, log: PathBuf) -> Self {
        let child = command.stderr(File::create(&log).unwrap()).spawn().unwrap();
        Self { child, log }
    }

    /// The exit code, or none after a kill.
    fn end(&mut self) -> Option<i32> {
        until("the end of the service", || self.has_ended());
        self.child.wait().unwrap().code()
    }

    fn has_ended(&mut self) -> bool {
        self.child.try_wait().unwrap().is_some()
    }

    fn kill(&mut self) {
        self.child.kill().unwrap();
        assert_eq!(self.end(), None);
    }

    /// It ends with 1, and the lines after "the spool is open" are `why`, if it has a line, and that of `run`.
    fn is_refused(&mut self, why: Option<&str>, os_error: i32) {
        assert_eq!(self.end(), Some(1), "{why:?}");
        let log = fs::read_to_string(&self.log).unwrap();
        assert!(!log.contains(PLACE), "a path is in {log}");
        let lines = log.lines().skip(2).map(|line| {
            let (_, line) = line.split_once(" message=").expect(line);
            line.to_owned()
        });
        let why = why.map(|why| format!("{why:?}"));
        let last = format!(r#""the listener does not start" os_error="{os_error}""#);
        assert_eq!(
            lines.collect::<Vec<_>>(),
            why.into_iter().chain([last]).collect::<Vec<_>>()
        );
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn make_directory(path: &Path) {
    fs::create_dir(path).unwrap();
    set_mode(path, 0o710);
}

/// The system may drop a bit without an error, and then a test would test nothing.
fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    assert_eq!(mode_of(path), mode);
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// What a start that fails must not change: which file it is, its mode with its type, owner and group.
fn state(path: &Path) -> (u64, u32, u32, u32) {
    let found = fs::symlink_metadata(path).unwrap();
    (found.ino(), found.mode(), found.uid(), found.gid())
}

// The tests.

#[test]
fn a_directory_with_another_mode_is_refused_and_not_repaired() {
    let place = Place::new();
    place.leave_a_socket();
    // The last three differ from 0710 only in the bits above the nine.
    for mode in [0o750, 0o711, 0o730, 0o700, 0o770, 0o1710, 0o2710, 0o4710] {
        set_mode(&place.directory(), mode);
        let before = (state(&place.directory()), state(&place.socket()));
        let refused = place.open(&place.directory());
        assert!(matches!(refused, Err(Refused::BadDirectory)), "{mode:o}");
        let after = (state(&place.directory()), state(&place.socket()));
        assert_eq!(after, before, "{mode:o}");
    }
    place.start().is_refused(Some(BAD_DIRECTORY), 0);
    set_mode(&place.directory(), 0o710);
    place.open(&place.directory()).unwrap();
}

#[test]
fn a_directory_of_another_owner_or_group_is_refused() {
    let place = Place::new();
    place.leave_a_socket();
    let before = state(&place.socket());
    let made = fs::metadata(place.directory()).unwrap();
    let (uid, gid) = (made.uid(), made.gid());
    for (owner, group) in [(uid + 1, gid), (uid, gid + 1)] {
        let refused = open(&place.directory(), owner, group, File::try_lock);
        assert!(matches!(refused, Err(Refused::BadDirectory)));
        assert_eq!(state(&place.socket()), before);
    }
}

#[test]
fn a_directory_that_is_missing_a_file_or_a_link_is_refused() {
    let place = Place::new();
    place.leave_a_socket();
    let missing = place.root.join("missing");
    let refused = place.open(&missing);
    assert!(matches!(refused, Err(Refused::Io(error)) if error.kind() == ErrorKind::NotFound));
    assert!(!missing.exists());

    let file = place.root.join("file");
    fs::write(&file, "").unwrap();
    set_mode(&file, 0o710);
    assert!(matches!(place.open(&file), Err(Refused::BadDirectory)));

    let link = place.root.join("link");
    symlink(place.directory(), &link).unwrap();
    let before = state(&place.socket());
    for end in ["", "/", "/."] {
        let mut path = link.clone().into_os_string();
        path.push(end);
        let refused = place.open(Path::new(&path));
        assert!(matches!(refused, Err(Refused::BadDirectory)), "{end:?}");
    }
    assert_eq!(state(&place.socket()), before);

    fs::remove_dir_all(place.directory()).unwrap();
    place.start().is_refused(None, 2);
}

/// Held by another is the case of the processes below. This is every other reason.
#[test]
fn a_lock_that_the_system_does_not_give_fails_the_start() {
    let place = Place::new();
    place.leave_a_socket();
    let before = state(&place.socket());
    let made = fs::metadata(place.directory()).unwrap();
    let refused = open(&place.directory(), made.uid(), made.gid(), |_| {
        Err(TryLockError::Error(io::Error::from_raw_os_error(45)))
    });
    assert!(matches!(refused, Err(Refused::Io(error)) if error.raw_os_error() == Some(45)));
    assert_eq!(state(&place.socket()), before);
}

/// Else two daemons could each hold a lock and one of them would be deaf.
#[test]
fn a_directory_that_is_exchanged_before_the_lock_is_refused() {
    let place = Place::new();
    let made = fs::metadata(place.directory()).unwrap();
    let refused = open(&place.directory(), made.uid(), made.gid(), |held| {
        fs::rename(place.directory(), place.root.join("old")).unwrap();
        make_directory(&place.directory());
        place.leave_a_socket();
        held.try_lock()
    });
    assert!(matches!(refused, Err(Refused::BadDirectory)));
    assert!(place.socket().exists());
}

#[test]
fn a_start_after_a_kill_serves() {
    let place = Place::new();
    let mut first = place.start();
    place.is_served();
    first.kill();
    // The file is still there, and nobody is behind it.
    let dead = UnixStream::connect(place.socket()).unwrap_err();
    assert_eq!(dead.kind(), ErrorKind::ConnectionRefused);
    let _second = place.start();
    place.is_served();
}

#[test]
fn a_second_start_fails_and_the_first_one_still_serves_on_its_path() {
    let place = Place::new();
    let _first = place.start();
    place.is_served();
    let before = state(&place.socket());
    place.start().is_refused(Some(HELD), 0);
    assert_eq!(state(&place.socket()), before);
    place.is_served();
}

/// With a dead socket in the way, so that both want to remove it.
#[test]
fn of_two_starts_at_the_same_moment_one_serves() {
    for _ in 0..20 {
        let place = Place::new();
        place.leave_a_socket();
        let mut both = [place.start(), place.start()];
        until("the end of one", || both.iter_mut().any(Daemon::has_ended));
        let ended = usize::from(!both[0].has_ended());
        both[ended].is_refused(Some(HELD), 0);
        place.is_served();
        assert!(!both[1 - ended].has_ended());
    }
}

#[test]
fn what_is_no_socket_is_kept_and_fails_the_start() {
    let place = Place::new();
    let live = place.root.join("live");
    let listener = UnixListener::bind(&live).unwrap();
    let path = place.socket();
    let cases: [(&str, &dyn Fn()); 4] = [
        ("a file", &|| fs::write(&path, "kept").unwrap()),
        ("a link to a live socket", &|| {
            symlink(&live, &path).unwrap();
        }),
        ("a link to nothing", &|| symlink("nothing", &path).unwrap()),
        ("a directory", &|| fs::create_dir(&path).unwrap()),
    ];
    for (what, make) in cases {
        make();
        let before = state(&path);
        let refused = place.open(&place.directory());
        assert!(matches!(refused, Err(Refused::NoSocket)), "{what}");
        place.start().is_refused(Some(NO_SOCKET), 0);
        assert_eq!(state(&path), before, "{what}");
        if what == "a directory" {
            fs::remove_dir(&path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
    }
    UnixStream::connect(&live).unwrap();
    drop(listener);
    // Once it is gone, a start works.
    place.open(&place.directory()).unwrap();
}

#[test]
fn the_mode_of_the_socket_does_not_depend_on_the_umask() {
    for umask in ["077", "000"] {
        let place = Place::new();
        let wanted = program(&place.directory());
        let mut command = Command::new("sh");
        command
            .args(["-c", &format!(r#"umask {umask} && exec "$0" "$@""#)])
            .arg(wanted.get_program())
            .args(wanted.get_args())
            .env(DIRECTORY, place.directory())
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        let _daemon = place.start_with(command);
        // An answer comes only after the mode is set.
        place.is_served();
        assert_eq!(mode_of(&place.socket()), 0o666, "{umask}");
    }
}

/// Before anything is removed. 104 bytes are the least that a system allows here.
#[test]
fn a_path_that_is_too_long_fails_the_start_and_changes_nothing() {
    let place = Place::new();
    place.leave_a_socket();
    let long = place.root.join("d".repeat(110));
    fs::rename(place.directory(), &long).unwrap();
    let before = state(&long.join("socket"));
    assert!(matches!(place.open(&long), Err(Refused::PathTooLong)));
    place
        .start_with(program(&long))
        .is_refused(Some(TOO_LONG), 0);
    assert_eq!(state(&long.join("socket")), before);
}

/// The whole table of `plan/status/T15g2.md`. It serves the UIDs and the GIDs.
#[test]
fn no_two_processes_of_the_edge_share_a_uid_or_a_gid() {
    let edge_out = 47_102;
    let edge_public = 47_106;
    let edge_gate = 47_107;
    let ids = [
        EDGE_SMTPD,
        edge_out,
        EDGE_KEYD,
        EDGE_SPOOL,
        edge_public,
        edge_gate,
    ];
    assert_eq!(BTreeSet::from(ids).len(), ids.len());
    // Root, and the number that stands for an unknown one.
    assert!(!ids.contains(&0) && !ids.contains(&65_534));
}

// With real UIDs and GIDs. Root starts these two in the `musl` job of CI.

/// The UID and the group of nobody on the edge.
const OTHER: u32 = 47_103;

fn give(path: &Path, uid: u32, gid: u32) {
    chown(path, Some(uid), Some(gid)).unwrap();
}

#[test]
#[ignore = "needs root"]
fn a_directory_that_really_has_another_owner_or_group_is_refused() {
    let place = Place::new();
    place.leave_a_socket();
    let directory = place.directory();
    let refused = |uid, gid, mode| {
        give(&directory, uid, gid);
        // After `chown`, which can drop the bit.
        set_mode(&directory, mode);
        let before = (state(&directory), state(&place.socket()));
        let refused = open(&directory, EDGE_SPOOL, EDGE_SMTPD, File::try_lock);
        assert!(matches!(refused, Err(Refused::BadDirectory)));
        assert_eq!((state(&directory), state(&place.socket())), before);
    };
    refused(OTHER, EDGE_SMTPD, 0o710);
    refused(0, EDGE_SMTPD, 0o710);
    refused(EDGE_SPOOL, EDGE_SPOOL, 0o710);
    refused(EDGE_SPOOL, 0, 0o710);
    refused(EDGE_SPOOL, EDGE_SMTPD, 0o2710);
    set_mode(&directory, 0o710);
    open(&directory, EDGE_SPOOL, EDGE_SMTPD, File::try_lock).unwrap();
}

#[test]
#[ignore = "needs root"]
fn only_the_real_uid_of_edge_smtpd_is_served() {
    let place = Place::new();
    let spool = place.root.join("spool");
    for directory in [
        &spool,
        &spool.join("tmp"),
        &spool.join("ready"),
        &spool.join("staging"),
    ] {
        fs::create_dir(directory).unwrap();
        set_mode(directory, 0o700);
        give(directory, EDGE_SPOOL, EDGE_SPOOL);
    }
    give(&place.directory(), EDGE_SPOOL, EDGE_SMTPD);
    let mut command = program(&place.directory());
    command
        .env(SPOOL, spool)
        .env(IDS, format!("{EDGE_SPOOL} {EDGE_SMTPD} {EDGE_SMTPD}"))
        .uid(EDGE_SPOOL)
        .gid(EDGE_SPOOL);
    let mut daemon = Daemon::start(command, place.root.join("log"));
    until("the mode of the socket", || {
        assert!(!daemon.has_ended());
        place.socket().exists() && mode_of(&place.socket()) == 0o666
    });
    // The first one again at the end: the strangers have not hurt the service.
    for (uid, gid, finds) in [
        (EDGE_SMTPD, EDGE_SMTPD, "stored"),
        (OTHER, EDGE_SMTPD, "nothing"),
        (OTHER, OTHER, "a wall"),
        (EDGE_SMTPD, EDGE_SMTPD, "stored"),
    ] {
        let caller = program(&place.directory())
            .env(FINDS, finds)
            .uid(uid)
            .gid(gid)
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert!(caller.status.success(), "{uid} {gid} {finds}: {caller:?}");
    }
}

#[test]
fn neither_socket_changes_if_either_directory_is_bad_or_held() {
    let place = Place::new();
    let first = place.directory();
    let second = place.root.join("out");
    make_directory(&second);
    let made = fs::metadata(&first).unwrap();
    let directory = |path| Directory {
        path,
        owner: made.uid(),
        group: made.gid(),
    };

    for (invalid, valid) in [(&first, &second), (&second, &first)] {
        let path = valid.join(NAME);
        drop(UnixListener::bind(&path).unwrap());
        // Keep the old inode allocated even if a broken startup removes its directory entry.
        let witness = place.root.join("witness");
        fs::hard_link(&path, &witness).unwrap();
        let before = state(&witness);
        set_mode(invalid, 0o700);
        assert!(bind_pair(directory(&first), directory(&second)).is_err());
        assert_eq!(state(&path), before);
        set_mode(invalid, 0o710);

        let held = File::open(invalid).unwrap();
        held.try_lock().unwrap();
        assert!(bind_pair(directory(&first), directory(&second)).is_err());
        assert_eq!(state(&path), before);
        fs::remove_file(path).unwrap();
        fs::remove_file(witness).unwrap();
    }
}

#[test]
fn neither_socket_changes_if_either_locked_directory_is_exchanged() {
    for replace_first in [true, false] {
        let place = Place::new();
        let first = place.directory();
        let second = place.root.join("out");
        let old = place.root.join("old");
        make_directory(&second);
        let (exchanged, untouched) = if replace_first {
            (&first, &second)
        } else {
            (&second, &first)
        };
        let made = fs::metadata(&first).unwrap();
        let directory = |path| Directory {
            path,
            owner: made.uid(),
            group: made.gid(),
        };
        let stale = |folder: &Path| {
            let path = folder.join(NAME);
            drop(UnixListener::bind(&path).unwrap());
            fs::hard_link(&path, folder.join("witness")).unwrap();
            state(&path)
        };
        let original = stale(exchanged);
        let unchanged = stale(untouched);
        let exchanged_inode = fs::metadata(exchanged).unwrap().ino();
        let mut replacement = None;
        let refused = bind_pair_with(directory(&first), directory(&second), |file| {
            file.try_lock()?;
            if file.metadata().unwrap().ino() == exchanged_inode {
                fs::rename(exchanged, &old).unwrap();
                make_directory(exchanged);
                replacement = Some(stale(exchanged));
            }
            Ok(())
        });
        assert!(matches!(refused, Err(Refused::BadDirectory)));
        assert_eq!(state(&old.join(NAME)), original);
        assert_eq!(state(&exchanged.join(NAME)), replacement.unwrap());
        assert_eq!(state(&untouched.join(NAME)), unchanged);
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root"]
fn only_the_real_uid_of_edge_out_is_served() {
    service::tests::real_outgoing_uids();
}
