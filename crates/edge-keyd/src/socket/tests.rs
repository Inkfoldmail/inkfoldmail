//! The tests of SCR-059. A lock ends with its process, so [`the_program`] is this test program once more: the real
//! daemon on the sockets of [`bind`]. The tests of [`crate::memory`] start it too.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{chown, symlink};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::thread;
use std::time::{Duration, Instant};

use inkfold_evp::KeydToOut;

use super::*;
use crate::dkim::Domains;
use crate::dkim::tests::example_domain;
use crate::frames::IpcFrames;
use crate::key::tests::P256;
use crate::serve::tests::{
    Client, HASH, NOT_ALLOWED, Reply, SCHEME, dkim_example, frame, largest_dkim, link_frame,
    link_key, read_answer, runtime, seal_key, serve_all, settings, shakes, signs_link,
};
use crate::serve::{Audit, AuditFailed, Daemon, Entry};

/// Longer than anything here takes. No test waits for it to pass.
const GUARD: Duration = Duration::from_secs(60);
/// In the name of every directory of a test, so that a path in a log line is found.
const MARK: &str = "t13b2a";

const BAD_DIRECTORY: &str = "the directory of the socket is not as it must be";
const HELD: &str = "the directory of the socket is held by another process";
const NO_SOCKET: &str = "something that is no socket lies in the place of the socket";
const TOO_LONG: &str = "the path of the socket is too long";
const REFUSES: &str = "the system refuses the socket";

pub fn until(what: &str, mut met: impl FnMut() -> bool) {
    let began = Instant::now();
    while !met() {
        assert!(began.elapsed() < GUARD, "{what} does not come");
        thread::sleep(Duration::from_millis(1));
    }
}

// The programs.

/// The parent of the three directories.
const PARENT: &str = "KEYD_TEST_RUN";
/// Owner and groups of the directories, then the UIDs of `edge-smtpd`, `edge-out` and `edge-spool`.
const IDS: &str = "KEYD_TEST_IDS";
/// The daemon locks its memory first.
const LOCKS: &str = "KEYD_TEST_LOCKS";
/// The program is a caller of this directory.
const CALLS: &str = "KEYD_TEST_CALLS";
/// What the caller finds.
const FINDS: &str = "KEYD_TEST_FINDS";

/// The places of each role in the daemon that a test starts: the most sessions of port 25 (B5.1), and a number for
/// `edge-out` that no text gives.
pub const FROM_SMTPD: usize = 300;
pub const FROM_OUT: usize = 64;
/// And for `edge-spool` (SCR-084, decision 5).
pub const FROM_SPOOL: usize = 2;

struct NoAudit;

impl Audit for NoAudit {
    fn record(&self, _: Entry) -> impl Future<Output = Result<(), AuditFailed>> + Send {
        std::future::ready(Ok(()))
    }
}

/// What a test starts. In any other run it does nothing.
#[test]
fn the_program() {
    let Some(run) = std::env::var_os(PARENT).map(PathBuf::from) else {
        return;
    };
    if let Ok(directory) = std::env::var(CALLS) {
        return call(&run, &directory, &std::env::var(FINDS).unwrap());
    }
    if std::env::var_os(LOCKS).is_some()
        && let Err(refused) = crate::memory::lock()
    {
        eprintln!("{refused}");
        std::process::exit(1);
    }
    let ids = std::env::var(IDS).unwrap();
    let ids: Vec<u32> = ids.split(' ').map(|id| id.parse().unwrap()).collect();
    inkfold_obs::log_to_stderr("edge-keyd").unwrap();
    let mut places = PLACES;
    for (place, group) in places.iter_mut().zip(&ids[1..4]) {
        place.group = *group;
    }
    let Some(sockets) = bind(&run, ids[0], &places) else {
        assert!(inkfold_obs::log_written_within(GUARD));
        std::process::exit(1);
    };
    let mut settings = settings(ids[4]);
    settings.edge_out.uid = ids[5];
    settings.edge_smtpd.connections = FROM_SMTPD;
    settings.edge_out.connections = FROM_OUT;
    settings.edge_spool.uid = ids[6];
    settings.edge_spool.connections = FROM_SPOOL;
    // As many domains as a configuration may have (card T13d1).
    let domains = (0..7).map(|number| match number {
        0 => example_domain(crate::dkim::tests::DOMAIN),
        _ => example_domain(&format!("d{number}.example")),
    });
    let domains = Domains::new(domains.collect()).unwrap();
    let daemon = Daemon::new(
        settings,
        P256.load(7),
        link_key(),
        seal_key(),
        domains,
        IpcFrames,
        NoAudit,
    )
    .unwrap();
    let daemon = Arc::new(daemon);
    runtime().block_on(async {
        serve_all(sockets, &daemon).join_next().await;
    });
}

/// The caller of `directory`, in a process of its own.
fn call(run: &Path, directory: &str, finds: &str) {
    let path = run.join(directory).join("socket");
    let out = directory == "keyd-out";
    let spool = directory == "keyd-spool";
    let ask = |request: &[u8]| {
        let mut client = Client::connect(&path);
        client.send(request);
        client
    };
    match finds {
        "a signature" if out => {
            let answer = read_answer(&mut ask(&dkim_example()).0, KeydToOut::LARGEST_FRAME);
            // The two fields, and no refusal, which has 6 bytes.
            assert!(answer.unwrap().unwrap().len() > 1000);
        }
        // The key of [`link_key`].
        "a signature" if spool => assert!(signs_link(&mut Client::connect(&path), &[11; 32])),
        "a signature" => assert!(Client::connect(&path).signs()),
        "a signature of the test install" => {
            let seed = crate::unlock::tests::LINK_SEED;
            assert!(signs_link(&mut Client::connect(&path), seed));
        }
        "a handshake" => assert!(shakes(&path)),
        // The right frames of another role.
        "a refusal" => {
            let mut client = ask(&frame(SCHEME, &HASH));
            assert_eq!(client.reply(), NOT_ALLOWED);
            assert_eq!(client.reply(), Reply::Closed);
        }
        "nothing" => {
            assert_eq!(Client::connect(&path).reply(), Reply::Closed);
            assert_eq!(ask(&frame(SCHEME, &HASH)).reply(), Reply::Closed);
        }
        "a wall" => {
            let refused = UnixStream::connect(&path).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
        }
        "a full load" if out => load(&path, FROM_OUT, &largest_dkim()),
        "a full load" if spool => load(&path, FROM_SPOOL, &link_frame(&HASH)),
        "a full load" => load(&path, FROM_SMTPD, &frame(SCHEME, &HASH)),
        other => panic!("{other}"),
    }
}

/// Takes every place, sends each request but for its last byte, and then at once all last bytes: three times. It says
/// when the requests are held and when they are answered, and goes on when it gets a line.
fn load(path: &Path, places: usize, request: &[u8]) {
    let mut clients: Vec<_> = (0..places).map(|_| Client::connect(path)).collect();
    let (last, most) = request.split_last().unwrap();
    let say = |what| {
        println!("{what}");
        std::io::stdin().read_line(&mut String::new()).unwrap();
    };
    for _ in 0..3 {
        for client in &mut clients {
            client.0.write_all(most).unwrap();
        }
        say("held");
        for client in &mut clients {
            client.0.write_all(&[*last]).unwrap();
        }
        for client in &mut clients {
            let answer = read_answer(&mut client.0, KeydToOut::LARGEST_FRAME);
            // More than a refusal has.
            assert!(answer.unwrap().unwrap().len() > 6);
        }
        say("answered");
    }
}

/// This test program, as [`the_program`] with the three directories in `run`.
fn program(run: &Path) -> Command {
    let (_, module) = module_path!().split_once("::").unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([&*format!("{module}::the_program"), "--exact", "--nocapture"])
        .env(PARENT, run)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    command
}

/// The same program, started by a shell after `before`.
pub fn in_shell(before: &str, wanted: &Command) -> Command {
    let mut command = Command::new("sh");
    command
        .args(["-c", &format!(r#"{before} && exec "$0" "$@""#)])
        .arg(wanted.get_program())
        .args(wanted.get_args())
        .envs(
            wanted
                .get_envs()
                .map(|(name, value)| (name, value.unwrap())),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    command
}

/// A caller with these ids of the daemon whose directories lie in `run`.
pub fn caller(run: &Path, (uid, gid): (u32, u32), directory: &str, finds: &str) -> Command {
    let mut command = program(run);
    command
        .env(CALLS, directory)
        .env(FINDS, finds)
        .uid(uid)
        .gid(gid)
        .stderr(Stdio::piped());
    command
}

/// A process of each role that takes all its places.
pub fn full_load(run: &Path) -> [Load; 3] {
    [
        (EDGE_SMTPD, "keyd-smtpd"),
        (EDGE_OUT, "keyd-out"),
        (EDGE_SPOOL, "keyd-spool"),
    ]
    .map(|(id, directory)| {
        let mut command = caller(run, (id, id), directory, "a full load");
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.stderr(Stdio::inherit()).spawn().unwrap();
        Load {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    })
}

// The test's side.

/// `run`, with the three directories as the deployment makes them, and beside it the logs.
pub struct Edge {
    pub root: PathBuf,
    started: AtomicUsize,
}

impl Edge {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = loop {
            let number = NEXT.fetch_add(1, SeqCst);
            let name = format!("{MARK}-{}-{number}", std::process::id());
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
        let started = AtomicUsize::new(0);
        let edge = Self { root, started };
        fs::create_dir(edge.run()).unwrap();
        set_mode(&edge.run(), 0o755);
        for place in PLACES {
            make_directory(&edge.directory(place));
        }
        edge
    }

    fn run(&self) -> PathBuf {
        self.root.join("r")
    }

    fn directory(&self, place: Place) -> PathBuf {
        self.run().join(place.directory)
    }

    fn socket(&self, place: Place) -> PathBuf {
        self.directory(place).join("socket")
    }

    /// Sockets that nobody serves any more.
    pub fn leave_sockets(&self) {
        for place in PLACES {
            drop(UnixListener::bind(self.socket(place)).unwrap());
        }
    }

    /// Everything that a start that fails must not change.
    pub fn state(&self) -> Vec<Option<State>> {
        let paths = PLACES.map(|place| [self.directory(place), self.socket(place)]);
        paths
            .as_flattened()
            .iter()
            .map(|path| state(path))
            .collect()
    }

    /// The places with the group that the test gave the directories.
    fn places(&self) -> [Place; 3] {
        let group = fs::metadata(&self.root).unwrap().gid();
        PLACES.map(|place| Place { group, ..place })
    }

    fn open_with(
        &self,
        lock: impl Fn(&File) -> Result<(), TryLockError>,
    ) -> Result<Opened, (&'static str, Refused)> {
        let owner = fs::metadata(&self.root).unwrap().uid();
        open(&self.run(), owner, &self.places(), lock)
    }

    fn open(&self) -> Result<Opened, (&'static str, Refused)> {
        self.open_with(File::try_lock)
    }

    /// Starts the daemon under the UID of the test, which is `edge-smtpd` to it.
    fn start(&self) -> Running {
        self.start_with(program(&self.run()))
    }

    fn start_with(&self, mut command: Command) -> Running {
        let made = fs::metadata(&self.root).unwrap();
        let (uid, gid) = (made.uid(), made.gid());
        let ids = format!("{uid} {gid} {gid} {gid} {uid} {} {}", uid + 1, uid + 2);
        command.env(IDS, ids);
        self.spawn(command)
    }

    pub fn spawn(&self, mut command: Command) -> Running {
        let number = self.started.fetch_add(1, SeqCst);
        let log = self.root.join(format!("log-{number}"));
        let child = command.stderr(File::create(&log).unwrap()).spawn().unwrap();
        Running { child, log }
    }

    /// Connects by the path and gets a signature.
    fn is_served(&self) {
        let path = self.socket(PLACES[0]);
        until("the listener", || UnixStream::connect(&path).is_ok());
        assert!(Client::connect(&path).signs());
    }

    /// Gives the directories to the real UIDs and GIDs of the edge.
    pub fn give_away(&self) {
        for place in PLACES {
            give(&self.directory(place), EDGE_KEYD, place.group);
            set_mode(&self.directory(place), 0o710);
        }
    }

    /// The daemon for the real UIDs. The caller of this sets the one that it runs under.
    pub fn real(&self) -> Command {
        let mut command = program(&self.run());
        let ids = format!(
            "{EDGE_KEYD} {EDGE_SMTPD} {EDGE_OUT} {EDGE_SPOOL} {EDGE_SMTPD} {EDGE_OUT} {EDGE_SPOOL}"
        );
        command.env(IDS, ids);
        command
    }

    /// The same, and it locks its memory.
    pub fn real_and_locked(&self) -> Command {
        let mut command = self.real();
        command.env(LOCKS, "");
        command
    }

    pub fn until_it_listens(&self, daemon: &mut Running) {
        until("the mode of the last socket", || {
            assert!(!daemon.has_ended(), "{}", daemon.log());
            let last = state(&self.socket(PLACES[2]));
            last.is_some_and(|(_, mode, _, _)| mode & 0o7777 == 0o666)
        });
    }

    fn caller(&self, ids: (u32, u32), directory: &str, finds: &str) -> Command {
        caller(&self.run(), ids, directory, finds)
    }

    /// A process of each role that takes all its places.
    pub fn full_load(&self) -> [Load; 3] {
        full_load(&self.run())
    }
}

impl Drop for Edge {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).ok();
    }
}

/// [`load`], in its process.
pub struct Load {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Load {
    /// Waits until it says `what`.
    pub fn has(&mut self, what: &str) {
        let mut line = String::new();
        // The harness has written before it on the same line.
        while !line.trim_end().ends_with(what) {
            line.clear();
            assert!(self.output.read_line(&mut line).unwrap() > 0, "no {what}");
        }
    }

    pub fn go_on(&mut self) {
        self.input.write_all(b"\n").unwrap();
    }

    pub fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    pub fn ends_well(mut self) {
        assert!(self.child.wait().unwrap().success());
    }
}

pub struct Running {
    pub child: Child,
    log: PathBuf,
}

impl Running {
    pub fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap()
    }

    /// The exit code, or none after a kill.
    pub fn end(&mut self) -> Option<i32> {
        until("the end of the daemon", || self.has_ended());
        self.child.wait().unwrap().code()
    }

    pub fn has_ended(&mut self) -> bool {
        self.child.try_wait().unwrap().is_some()
    }

    /// It ends with 1, and `why` is its one line, about `directory`.
    fn is_refused(&mut self, why: &str, directory: &str, os_error: Option<i32>) {
        assert_eq!(self.end(), Some(1), "{why}");
        let log = self.log();
        assert!(!log.contains(MARK), "a path is in {log}");
        assert_eq!(log.lines().count(), 1, "{log}");
        let number = os_error.map(|number| format!(" os_error=\"{number}\""));
        let line = format!(
            "message={why:?} directory={directory:?}{}",
            number.unwrap_or_default()
        );
        assert!(log.trim_end().ends_with(&line), "{log}");
    }
}

impl Drop for Running {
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
pub fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    assert_eq!(fs::metadata(path).unwrap().mode() & 0o7777, mode);
}

/// Which file it is, its mode with its type, owner and group. None if there is no file.
pub type State = (u64, u32, u32, u32);

pub fn state(path: &Path) -> Option<State> {
    let found = fs::symlink_metadata(path).ok()?;
    Some((found.ino(), found.mode(), found.uid(), found.gid()))
}

// The tests.

/// Whichever it is, the dead sockets still lie in all three, also in those that come before it.
#[test]
fn one_directory_with_another_mode_is_refused_and_nothing_is_changed() {
    let edge = Edge::new();
    edge.leave_sockets();
    for place in PLACES {
        // The last three differ from 0710 only in the bits above the nine.
        for mode in [0o750, 0o711, 0o730, 0o700, 0o770, 0o1710, 0o2710, 0o4710] {
            set_mode(&edge.directory(place), mode);
            let before = edge.state();
            let refused = edge.open();
            assert!(
                matches!(refused, Err((name, Refused::BadDirectory)) if name == place.directory),
                "{mode:o}"
            );
            assert_eq!(edge.state(), before, "{mode:o}");
        }
        edge.start()
            .is_refused(BAD_DIRECTORY, place.directory, None);
        set_mode(&edge.directory(place), 0o710);
    }
    edge.open().unwrap();
}

#[test]
fn a_directory_of_another_owner_or_group_is_refused() {
    let edge = Edge::new();
    edge.leave_sockets();
    let before = edge.state();
    let made = fs::metadata(&edge.root).unwrap();
    let refused = open(&edge.run(), made.uid() + 1, &edge.places(), File::try_lock);
    assert!(matches!(
        refused,
        Err(("keyd-smtpd", Refused::BadDirectory))
    ));
    for number in 0..3 {
        let mut places = edge.places();
        places[number].group += 1;
        let refused = open(&edge.run(), made.uid(), &places, File::try_lock);
        let name = PLACES[number].directory;
        assert!(matches!(refused, Err((found, Refused::BadDirectory)) if found == name));
    }
    assert_eq!(edge.state(), before);
}

#[test]
fn a_directory_that_is_missing_a_file_or_a_link_is_refused() {
    let edge = Edge::new();
    edge.leave_sockets();
    let second = edge.directory(PLACES[1]);
    let away = edge.root.join("away");
    fs::rename(&second, &away).unwrap();
    let first = || state(&edge.socket(PLACES[0]));
    let before = first();
    edge.start().is_refused(REFUSES, "keyd-out", Some(2));
    assert!(!second.exists());

    fs::write(&second, "").unwrap();
    set_mode(&second, 0o710);
    let refused = edge.open();
    assert!(matches!(refused, Err(("keyd-out", Refused::BadDirectory))));
    fs::remove_file(&second).unwrap();

    symlink(&away, &second).unwrap();
    let refused = edge.open();
    assert!(matches!(refused, Err(("keyd-out", Refused::BadDirectory))));
    assert_eq!(first(), before);
    assert!(state(&away.join("socket")).is_some());
}

/// Held by another is the case of the processes below. This is every other reason.
#[test]
fn a_lock_that_the_system_does_not_give_fails_the_start() {
    let edge = Edge::new();
    edge.leave_sockets();
    let before = edge.state();
    for failing in 1..=3 {
        let asked = AtomicUsize::new(0);
        let refused = edge.open_with(|held| {
            if asked.fetch_add(1, SeqCst) + 1 == failing {
                return Err(TryLockError::Error(io::Error::from_raw_os_error(45)));
            }
            held.try_lock()
        });
        assert!(matches!(refused, Err((name, Refused::Io(error)))
                if name == PLACES[failing - 1].directory && error.raw_os_error() == Some(45)));
        assert_eq!(edge.state(), before);
    }
}

/// Else two daemons could each hold a lock and one of them would be deaf.
#[test]
fn a_directory_that_is_exchanged_before_the_lock_is_refused() {
    let edge = Edge::new();
    let first = edge.directory(PLACES[0]);
    let refused = edge.open_with(|held| {
        fs::rename(&first, edge.root.join("old")).unwrap();
        make_directory(&first);
        held.try_lock()
    });
    assert!(matches!(
        refused,
        Err(("keyd-smtpd", Refused::BadDirectory))
    ));
}

#[test]
fn a_start_after_a_kill_serves() {
    let edge = Edge::new();
    let mut first = edge.start();
    edge.is_served();
    first.child.kill().unwrap();
    assert_eq!(first.end(), None);
    // The files are still there, and nobody is behind them.
    for place in PLACES {
        let dead = UnixStream::connect(edge.socket(place)).unwrap_err();
        assert_eq!(dead.kind(), ErrorKind::ConnectionRefused);
    }
    let _second = edge.start();
    edge.is_served();
}

#[test]
fn a_second_start_fails_and_the_first_one_still_serves_on_its_path() {
    let edge = Edge::new();
    let _first = edge.start();
    edge.is_served();
    let before = edge.state();
    edge.start().is_refused(HELD, "keyd-smtpd", None);
    assert_eq!(edge.state(), before);
    edge.is_served();
}

/// With dead sockets in the way, so that both want to remove them.
#[test]
fn of_two_starts_at_the_same_moment_one_serves() {
    for _ in 0..20 {
        let edge = Edge::new();
        edge.leave_sockets();
        let mut both = [edge.start(), edge.start()];
        until("the end of one", || both.iter_mut().any(Running::has_ended));
        let ended = usize::from(!both[0].has_ended());
        both[ended].is_refused(HELD, "keyd-smtpd", None);
        edge.is_served();
        assert!(!both[1 - ended].has_ended());
    }
}

#[test]
fn what_is_no_socket_is_kept_and_fails_the_start() {
    let edge = Edge::new();
    let live = edge.root.join("live");
    let _listener = UnixListener::bind(&live).unwrap();
    let path = edge.socket(PLACES[1]);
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
        let refused = edge.open();
        assert!(
            matches!(refused, Err(("keyd-out", Refused::NoSocket))),
            "{what}"
        );
        edge.start().is_refused(NO_SOCKET, "keyd-out", None);
        assert!(before.is_some() && state(&path) == before, "{what}");
        if what == "a directory" {
            fs::remove_dir(&path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
    }
    UnixStream::connect(&live).unwrap();
    // Once it is gone, a start works.
    edge.open().unwrap();
}

#[test]
fn the_mode_of_the_sockets_does_not_depend_on_the_umask() {
    for umask in ["077", "000"] {
        let edge = Edge::new();
        let command = in_shell(&format!("umask {umask}"), &program(&edge.run()));
        let _daemon = edge.start_with(command);
        // An answer comes only after the last mode is set.
        edge.is_served();
        for place in PLACES {
            let (_, mode, _, _) = state(&edge.socket(place)).unwrap();
            assert_eq!(mode & 0o7777, 0o666, "{umask}");
        }
    }
}

/// Before the dead socket is removed. 104 bytes are the least that a system allows here.
#[test]
fn a_path_that_is_too_long_fails_the_start_and_changes_nothing() {
    let edge = Edge::new();
    edge.leave_sockets();
    let long = edge.root.join("r".repeat(110));
    fs::rename(edge.run(), &long).unwrap();
    let socket = long.join("keyd-smtpd/socket");
    let before = state(&socket);
    edge.start_with(program(&long))
        .is_refused(TOO_LONG, "keyd-smtpd", None);
    assert!(before.is_some() && state(&socket) == before);
}

/// S1 for the paths, card T13b2a for the groups and the roles.
#[test]
fn each_caller_has_its_directory_its_group_and_its_role() {
    let table = PLACES.map(|place| {
        let path = Path::new(RUN).join(place.directory);
        (path.to_str().unwrap().to_owned(), place.group, place.serves)
    });
    let path = |name: &str| format!("/run/inkfoldmail/{name}");
    assert_eq!(
        table,
        [
            (path("keyd-smtpd"), 47_101, Some(Role::EdgeSmtpd)),
            (path("keyd-out"), 47_102, Some(Role::EdgeOut)),
            (path("keyd-spool"), 47_105, Some(Role::EdgeSpool)),
        ]
    );
}

/// The whole table of `plan/status/T15g2.md`. It serves the UIDs and the GIDs.
#[test]
fn no_two_processes_of_the_edge_share_a_uid_or_a_gid() {
    let edge_public = 47_106;
    let edge_gate = 47_107;
    let ids = [
        EDGE_SMTPD,
        EDGE_OUT,
        EDGE_KEYD,
        EDGE_SPOOL,
        edge_public,
        edge_gate,
    ];
    assert_eq!(BTreeSet::from(ids).len(), ids.len());
    // Root, and the number that stands for an unknown one.
    assert!(!ids.contains(&0) && !ids.contains(&65_534));
}

// With real UIDs and GIDs. Root starts these in the `musl` job of CI.

/// The UID and the group of nobody on the edge.
const OTHER: u32 = 47_103;

fn give(path: &Path, uid: u32, gid: u32) {
    chown(path, Some(uid), Some(gid)).unwrap();
}

#[test]
#[ignore = "needs root"]
fn a_directory_that_really_has_another_owner_or_group_is_refused() {
    let edge = Edge::new();
    edge.leave_sockets();
    for place in PLACES {
        let directory = edge.directory(place);
        for (uid, gid, mode) in [
            (OTHER, place.group, 0o710),
            (0, place.group, 0o710),
            (EDGE_KEYD, EDGE_KEYD, 0o710),
            (EDGE_KEYD, 0, 0o710),
            (EDGE_KEYD, place.group, 0o2710),
        ] {
            edge.give_away();
            give(&directory, uid, gid);
            // After `chown`, which can drop the bit.
            set_mode(&directory, mode);
            let before = edge.state();
            let refused = open(&edge.run(), EDGE_KEYD, &PLACES, File::try_lock);
            assert!(
                matches!(refused, Err((name, Refused::BadDirectory)) if name == place.directory)
            );
            assert_eq!(edge.state(), before);
        }
    }
    edge.give_away();
    open(&edge.run(), EDGE_KEYD, &PLACES, File::try_lock).unwrap();
}

#[test]
#[ignore = "needs root"]
fn each_real_uid_is_served_on_its_own_socket_only() {
    let edge = Edge::new();
    edge.give_away();
    let mut command = edge.real();
    command.uid(EDGE_KEYD).gid(EDGE_KEYD);
    let mut daemon = edge.spawn(command);
    edge.until_it_listens(&mut daemon);
    let itself = |id| (id, id);
    for (ids, directory, finds) in [
        (itself(EDGE_SMTPD), "keyd-smtpd", "a signature"),
        (itself(EDGE_OUT), "keyd-out", "a signature"),
        // In the group of the caller, with another UID: a stranger's, and that of another role.
        ((OTHER, EDGE_SMTPD), "keyd-smtpd", "nothing"),
        ((EDGE_OUT, EDGE_SMTPD), "keyd-smtpd", "nothing"),
        ((OTHER, EDGE_OUT), "keyd-out", "nothing"),
        ((EDGE_SMTPD, EDGE_OUT), "keyd-out", "nothing"),
        (itself(EDGE_SPOOL), "keyd-spool", "a signature"),
        ((EDGE_SMTPD, EDGE_SPOOL), "keyd-spool", "nothing"),
        ((OTHER, EDGE_SPOOL), "keyd-spool", "nothing"),
        (itself(OTHER), "keyd-smtpd", "a wall"),
        (itself(EDGE_OUT), "keyd-smtpd", "a wall"),
        (itself(EDGE_SMTPD), "keyd-out", "a wall"),
        (itself(EDGE_SMTPD), "keyd-spool", "a wall"),
        // Again at the end: the strangers have not hurt the daemon.
        (itself(EDGE_SMTPD), "keyd-smtpd", "a signature"),
        (itself(EDGE_OUT), "keyd-out", "a signature"),
        (itself(EDGE_SPOOL), "keyd-spool", "a signature"),
    ] {
        let caller = edge.caller(ids, directory, finds).output().unwrap();
        assert!(
            caller.status.success(),
            "{ids:?} {directory} {finds}: {caller:?}"
        );
    }
}
