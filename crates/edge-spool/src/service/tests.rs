//! The service as a process of its own: `run` opens the spool of a process for ever, and the log belongs to the whole
//! process. So [`the_program`] is this test program once more, and a test talks to it as the world does: by its
//! directory, its socket, its log and its exit code. All of it is in real time.

use std::collections::BTreeSet;
use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, AtomicUsize};
use std::thread;

use inkfold_spool::Name;

use super::*;

const MS: Duration = Duration::from_millis(1);
/// Longer than anything here takes. No test waits for it to pass.
const GUARD: Duration = Duration::from_secs(60);
/// The time after which the program `held` reports a call.
const SLOW: Duration = Duration::from_secs(1);
/// In the name of every directory of a test, so that a path in a log line is found.
const PLACE: &str = "t15g1-service";

const STORED: [u8; 5] = [0, 0, 0, 1, 0xa1];
/// A close without an answer.
const NOTHING: [u8; 0] = [];

const ACCOUNT: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

fn until(what: &str, mut met: impl FnMut() -> bool) {
    let began = Instant::now();
    while !met() {
        assert!(began.elapsed() < GUARD, "{what} does not come");
        thread::sleep(MS);
    }
}

// The program.

const PROGRAM: &str = "T15G1_PROGRAM";
const ROOT: &str = "T15G1_ROOT";

/// What a test calls [`Place::start`] for. In any other run it does nothing.
#[test]
fn the_program() {
    let Some(root) = std::env::var_os(ROOT) else {
        return;
    };
    let root = PathBuf::from(root);
    inkfold_obs::log_to_stderr("edge-spool").unwrap();
    let mut settings = settings(&root);
    let socket = || {
        fs::remove_file(root.join("s")).ok();
        // As `bind` gives it: in blocking mode.
        Socket::bind(root.join("s"))
    };
    let quit = async {
        while !root.join("quit").exists() {
            sleep(MS).await;
        }
    };
    finish(match &*std::env::var(PROGRAM).unwrap() {
        "run" => run(settings, socket, quit),
        "held" => {
            let held = |spool| Held {
                files: Files(spool),
                root: root.clone(),
                holds: AtomicBool::new(false),
            };
            settings.slow_call = SLOW;
            run_with(settings, held, 10 * MS, socket, quit)
        }
        "nowhere" => {
            settings.root = root.join("nowhere");
            run(settings, socket, quit)
        }
        "no socket" => run(settings, || Err(io::Error::from_raw_os_error(13)), quit),
        "twice" => {
            let first = run(settings, socket, std::future::ready(()));
            assert_eq!(first, End::Quit);
            fs::remove_file(root.join("s")).unwrap();
            run(self::settings(&root.join("other")), socket, quit)
        }
        "again" => {
            settings.root = root.join("nowhere");
            assert_eq!(run(settings, socket, quit), End::NotStarted);
            run(self::settings(&root), socket, std::future::ready(()))
        }
        other => panic!("{other}"),
    })
}

fn settings(root: &Path) -> Settings {
    Settings {
        root: root.to_owned(),
        limit_bytes: 1 << 30,
        listener: receive::Settings {
            uid: fs::metadata(root).unwrap().uid(),
            connections: 64,
            frame: GUARD,
            message: GUARD,
            answer: 200 * MS,
            close: GUARD,
        },
        // So that a slow disk writes no line into the log of a test that is not about it.
        slow_call: GUARD,
    }
}

/// The real store. While the file `hold` names a call, one such call waits, and the file `held` says so.
struct Held {
    files: Files,
    root: PathBuf,
    holds: AtomicBool,
}

impl Held {
    fn wait(&self, call: &str) {
        let hold = self.root.join("hold");
        let waits = self.root.join("held");
        if fs::read(&hold).is_ok_and(|named| named == call.as_bytes())
            && !self.holds.swap(true, SeqCst)
        {
            File::create(&waits).unwrap();
            while hold.exists() {
                thread::sleep(MS);
            }
            fs::remove_file(waits).unwrap();
            self.holds.store(false, SeqCst);
        }
    }
}

impl Store for Held {
    type Message = <Files as Store>::Message;
    type Writer = <Files as Store>::Writer;

    fn message(&self) -> Self::Message {
        self.files.message()
    }
    fn create(&self, message: Self::Message, header: &VspHeader) -> Result<Self::Writer, Error> {
        self.wait("create");
        self.files.create(message, header)
    }
    fn write(&self, writer: Self::Writer, bytes: &[u8]) -> Result<Self::Writer, Error> {
        self.wait("write");
        self.files.write(writer, bytes)
    }
    fn finish(&self, writer: Self::Writer, edge_sig: &[u8; 64]) -> Result<Self::Message, Error> {
        self.wait("finish");
        self.files.finish(writer, edge_sig)
    }
    fn commit(&self, message: Self::Message) -> Result<(), Error> {
        self.wait("commit");
        self.files.commit(message)
    }
    fn has_stopped(&self) -> bool {
        self.files.has_stopped()
    }
}

// The test's side.

/// The directory of a spool, and in it the socket, the logs, and the files that steer the program.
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
        for dir in ["tmp", "ready"] {
            fs::create_dir(root.join(dir)).unwrap();
        }
        let started = AtomicUsize::new(0);
        Self { root, started }
    }

    fn start(&self, program: &str) -> Program<'_> {
        let log = format!("log-{}", self.started.fetch_add(1, SeqCst));
        let log = self.root.join(log);
        let (_, module) = module_path!().split_once("::").unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([&*format!("{module}::the_program"), "--exact", "--nocapture"])
            .env(PROGRAM, program)
            .env(ROOT, &self.root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            // No pipe: another child could inherit it.
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        Program {
            place: self,
            child,
            log,
        }
    }

    fn files(&self, dir: &str) -> Vec<PathBuf> {
        let entries = fs::read_dir(self.root.join(dir)).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    }

    fn is_there(&self, name: &str) -> bool {
        self.root.join(name).exists()
    }

    fn put(&self, name: &str, content: &[u8]) {
        fs::write(self.root.join(name), content).unwrap();
    }

    fn remove(&self, name: &str) {
        fs::remove_file(self.root.join(name)).unwrap();
    }

    /// A start works, one more message is stored, and a planned stop ends it with 0.
    fn works(&self) {
        let ready = self.files("ready").len();
        let mut program = self.start("run");
        assert_eq!(program.hand_over(&message(0xffff)), STORED);
        assert_eq!(program.quit(), Some(0));
        assert_eq!(program.log().len(), 2);
        assert_eq!(self.files("tmp").len(), 0);
        assert_eq!(self.files("ready").len(), ready + 1);
        self.remove("quit");
        self.remove(&format!("ready/{}", name(0xffff).as_str()));
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).ok();
    }
}

struct Program<'a> {
    place: &'a Place,
    child: Child,
    log: PathBuf,
}

impl Program<'_> {
    fn connect(&self) -> UnixStream {
        let mut stream = None;
        until("the listener", || {
            stream = UnixStream::connect(self.place.root.join("s")).ok();
            stream.is_some()
        });
        let stream = stream.unwrap();
        stream.set_read_timeout(Some(GUARD)).unwrap();
        stream
    }

    fn hand_over(&self, message: &[u8]) -> Vec<u8> {
        hand_over(self.connect(), message)
    }

    /// The exit code, or none after a kill.
    fn end(&mut self) -> Option<i32> {
        let mut status = None;
        until("the end of the program", || {
            status = self.child.try_wait().unwrap();
            status.is_some()
        });
        status.unwrap().code()
    }

    fn quit(&mut self) -> Option<i32> {
        self.place.put("quit", b"");
        self.end()
    }

    fn kill(&mut self) {
        self.child.kill().unwrap();
        assert_eq!(self.end(), None);
    }

    /// Breaks one message so that the spool stops: its file is gone when the spool wants to remove it.
    fn stop_the_spool(&self) {
        let before = self.place.files("tmp").len();
        let mut stream = self.connect();
        stream.write_all(&message(0xeeee)[..RECORD]).unwrap();
        until("a file in tmp", || self.place.files("tmp").len() > before);
        for file in self.place.files("tmp") {
            fs::remove_file(file).unwrap();
        }
        // Not only a drop: another child could have inherited the stream.
        stream.shutdown(Shutdown::Both).unwrap();
    }

    /// Each line from its level on, without the name of the program. None may hold an id or a path (INV-7).
    fn log(&self) -> Vec<String> {
        let log = fs::read_to_string(&self.log).unwrap();
        for form in [PLACE, "vsp", "vsi", "d1d2d3d4", "a0a1a2a3"] {
            assert!(!log.to_lowercase().contains(form), "{form} is in {log}");
        }
        let lines = log.lines().map(|line| {
            let (_, line) = line.split_once(" level=").expect(line);
            line.replacen(r#" program="edge-spool" message="#, " ", 1)
        });
        lines.collect()
    }
}

impl Drop for Program<'_> {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// Sends, says that nothing more comes, and gives all that is heard until the end, which has to come.
fn hand_over(stream: UnixStream, message: &[u8]) -> Vec<u8> {
    let (heard, ended) = try_hand_over(stream, message, GUARD);
    assert!(ended, "no end of the connection, heard {heard:?}");
    heard
}

/// Also says whether the end came. If nothing at all comes for `limit`, it did not.
fn try_hand_over(mut stream: UnixStream, message: &[u8], limit: Duration) -> (Vec<u8>, bool) {
    // macOS refuses it once the other side is gone, and then the read ends by itself.
    stream.set_read_timeout(Some(limit)).ok();
    // The program can be gone in the middle of it.
    stream.write_all(message).ok();
    stream.shutdown(Shutdown::Write).ok();
    let mut heard = Vec::new();
    let read = stream.read_to_end(&mut heard);
    let ended = !read.is_err_and(|error| error.kind() == ErrorKind::WouldBlock);
    (heard, ended)
}

fn delivery(number: u16) -> [u8; 16] {
    let mut id = [
        0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0, 0,
    ];
    id[14..].copy_from_slice(&number.to_be_bytes());
    id
}

fn name(number: u16) -> Name {
    Name::of(delivery(number), ACCOUNT)
}

/// The bytes of the first frame of [`message`].
const RECORD: usize = 51;

/// The Part 3 example of SCR-051 with another delivery id and account: one record of 12 bytes, and `Commit`.
fn message(number: u16) -> Vec<u8> {
    [
        &[0, 0, 0, 0x2f, 0x21][..],
        &delivery(number),
        &ACCOUNT,
        &[5, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5],
        &[0x84, 0x86, 0x88, 0x08],
        &[3, 4, 5, 0],
        &[0, 0, 0, 0x0e, 0x22, 0x0c],
        &[0x11; 12],
        &[0, 0, 0, 0x41, 0x23],
        &[0x55; 64],
        &[0, 0, 0, 1, 0x24],
    ]
    .concat()
}

const OPENING: &str = r#""INFO" "opening the spool""#;
const OPEN: &str =
    r#""INFO" "the spool is open" removed="0" foreign="0" taken_back="0" broken_lists="0""#;
const STOPPED: &str = r#""ERROR" "spool stopped""#;

// The tests.

#[test]
fn inv_7_a_message_is_stored_and_a_planned_stop_ends_with_0() {
    let place = Place::new();
    let mut program = place.start("run");
    assert_eq!(program.hand_over(&message(1)), STORED);
    let mut open = program.connect();
    open.write_all(&message(2)[..RECORD]).unwrap();
    until("a file in tmp", || place.files("tmp").len() == 1);
    assert_eq!(program.quit(), Some(0));
    assert_eq!(hand_over(open, &[]), NOTHING);
    assert_eq!(program.log(), [OPENING, OPEN]);
    assert_eq!(place.files("tmp").len(), 0);
    assert_eq!(
        place.files("ready"),
        [place.root.join("ready").join(name(1).as_str())]
    );
    place.remove("quit");
    place.works();
}

#[test]
fn inv_7_a_second_start_is_refused_while_the_first_one_serves() {
    let place = Place::new();
    let mut first = place.start("run");
    assert_eq!(first.hand_over(&message(1)), STORED);
    let mut second = place.start("run");
    assert_eq!(second.end(), Some(1));
    let locked = r#""ERROR" "the spool is held by another process""#;
    assert_eq!(second.log(), [OPENING, locked]);
    // The second one did not touch the socket.
    assert_eq!(first.hand_over(&message(2)), STORED);
    first.kill();
    place.works();
    assert_eq!(place.files("ready").len(), 2);
}

/// Kills the program while sessions hand over messages. What was answered is there after the next start. A killed process
/// loses nothing that it has written, so this shows nothing about a power cut.
///
/// macOS can lose the end of a connection that is made while the listener's process dies: `connect` works, no process
/// has the other end, and a read waits for ever (card T15g1, "The hang of the kill test"). Only such a connection may
/// stay without an end.
#[test]
fn a_start_after_a_kill_works_and_has_every_message_that_was_answered() {
    const ROUNDS: u32 = 20;
    let place = Place::new();
    let numbers = AtomicU16::new(0);
    let stored = Mutex::new(BTreeSet::new());
    for round in 0..ROUNDS {
        let mut program = place.start("run");
        drop(program.connect());
        let before = stored.lock().unwrap().len();
        let killing = AtomicBool::new(false);
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    while let Ok(stream) = UnixStream::connect(place.root.join("s")) {
                        let late = killing.load(SeqCst);
                        let number = numbers.fetch_add(1, SeqCst);
                        let limit = if late { SLOW } else { GUARD };
                        let (heard, ended) = try_hand_over(stream, &message(number), limit);
                        assert!(ended || late, "no end, and no kill when it connected");
                        if heard == STORED {
                            stored.lock().unwrap().insert(number);
                        }
                    }
                });
            }
            // Without one more answer the round has nothing to check, and a slow disk takes its time.
            let began = Instant::now();
            while stored.lock().unwrap().len() == before && began.elapsed() < GUARD {
                thread::sleep(MS);
            }
            thread::sleep(3 * MS * round);
            killing.store(true, SeqCst);
            program.kill();
        });
        // Not inside the scope: a panic there would wait for the sessions, and they end only with the program.
        assert!(stored.lock().unwrap().len() > before, "round {round}");
    }
    place.works();
    for number in stored.into_inner().unwrap() {
        assert!(place.is_there(&format!("ready/{}", name(number).as_str())));
    }
}

/// Each has its own line, and `socket` was not called. Once the operator has put it right, the next start works.
#[test]
fn inv_7_a_spool_that_does_not_open() {
    let no_directory = r#""ERROR" "the directories of the spool are not as they must be""#;
    let place = Place::new();
    fs::remove_dir(place.root.join("tmp")).unwrap();
    let mut program = place.start("run");
    assert_eq!(program.end(), Some(1));
    assert_eq!(program.log(), [OPENING, no_directory]);
    assert!(!place.is_there("s"));
    // Nobody repairs it but the operator.
    assert!(!place.is_there("tmp"));
    fs::create_dir(place.root.join("tmp")).unwrap();
    place.works();

    // Root may read it, so this part fails for root. The length is that of a list of two names: the shortest that is read at all.
    let list = format!("tmp/{}", name(1).as_str().replace(".vsp", ".vsi"));
    let place = Place::new();
    place.put(&list, &[0; 100]);
    fs::set_permissions(place.root.join(&list), Permissions::from_mode(0o000)).unwrap();
    assert!(
        File::open(place.root.join(&list)).is_err(),
        "root can read every file"
    );
    let mut program = place.start("run");
    assert_eq!(program.end(), Some(1));
    let unreadable = r#""ERROR" "a list in the spool cannot be read" os_error="13""#;
    assert_eq!(program.log(), [OPENING, unreadable]);
    assert!(!place.is_there("s"));
    place.remove(&list);
    place.works();
}

#[test]
fn inv_7_a_directory_that_is_not_there() {
    let place = Place::new();
    let mut program = place.start("nowhere");
    assert_eq!(program.end(), Some(1));
    let not_found = r#""ERROR" "the spool does not open" os_error="2""#;
    assert_eq!(program.log(), [OPENING, not_found]);
    assert!(!place.is_there("s") && !place.is_there("nowhere"));
}

#[test]
fn os_errors_have_a_number() {
    assert_eq!(os_error(&io::Error::from_raw_os_error(5)), 5);
    assert_eq!(os_error(&ErrorKind::StorageFull.into()), 0);
}

#[test]
fn inv_7_a_socket_that_fails_ends_the_start() {
    let place = Place::new();
    let mut program = place.start("no socket");
    assert_eq!(program.end(), Some(1));
    let no_socket = r#""ERROR" "the listener does not start" os_error="13""#;
    assert_eq!(program.log(), [OPENING, OPEN, no_socket]);
    place.works();
}

#[test]
fn a_process_opens_its_spool_once() {
    let place = Place::new();
    let other = place.root.join("other");
    fs::create_dir(&other).unwrap();
    let mut program = place.start("twice");
    assert_eq!(program.end(), Some(1));
    let again = r#""ERROR" "this process has opened its spool before""#;
    assert_eq!(program.log(), [OPENING, OPEN, again]);
    assert!(!place.is_there("s"));
}

#[test]
fn a_process_does_not_open_its_spool_after_a_failed_opening() {
    let place = Place::new();
    let mut program = place.start("again");
    assert_eq!(program.end(), Some(1));
    let not_found = r#""ERROR" "the spool does not open" os_error="2""#;
    let again = r#""ERROR" "this process has opened its spool before""#;
    assert_eq!(program.log(), [OPENING, not_found, again]);
    assert!(!place.is_there("s"));
    place.works();
}

/// What a crash and what a stranger left. The numbers are different, so that none stands for another.
#[test]
fn inv_7_what_the_start_found_is_in_the_log() {
    for (foreign, broken, level) in [(0, 0, "INFO"), (1, 0, "WARN"), (0, 2, "WARN")] {
        let place = Place::new();
        for number in 0..3 {
            place.put(&format!("tmp/{}", name(number).as_str()), b"x");
        }
        for number in 0..foreign {
            place.put(&format!("ready/x{number}"), b"x");
        }
        for number in 0..broken {
            let list = name(number).as_str().replace(".vsp", ".vsi");
            place.put(&format!("tmp/{list}"), b"x");
        }
        let mut program = place.start("run");
        assert_eq!(program.hand_over(&message(1)), STORED);
        assert_eq!(program.quit(), Some(0));
        let found = format!(
            r#""{level}" "the spool is open" removed="3" foreign="{foreign}" taken_back="0" broken_lists="{broken}""#
        );
        assert_eq!(program.log(), [OPENING, &found]);
    }
}

/// A few hundred, because what is lost at the end of a process is lost only sometimes.
#[test]
fn inv_7_a_stopped_spool_always_ends_the_process_with_its_line_in_the_log() {
    const RUNS: usize = 300;
    let left = AtomicUsize::new(RUNS);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let place = Place::new();
                while left
                    .try_update(SeqCst, SeqCst, |left| left.checked_sub(1))
                    .is_ok()
                {
                    let mut program = place.start("run");
                    program.stop_the_spool();
                    assert_eq!(program.end(), Some(1));
                    assert_eq!(program.log(), [OPENING, OPEN, STOPPED]);
                }
                place.works();
            });
        }
    });
}

#[test]
fn a_stopped_spool_ends_the_process_while_a_call_hangs() {
    for call in ["create", "write", "finish", "commit"] {
        let place = Place::new();
        place.put("hold", call.as_bytes());
        let mut program = place.start("held");
        let mut hangs = program.connect();
        hangs.write_all(&message(1)).unwrap();
        until("the held call", || place.is_there("held"));
        program.stop_the_spool();
        assert_eq!(program.end(), Some(1), "{call}");
        assert_eq!(hand_over(hangs, &[]), NOTHING, "{call}");
        // Not as the last line: one about the call that hangs can come behind it.
        let log = program.log();
        let stops = log.iter().filter(|line| *line == STOPPED).count();
        assert_eq!(stops, 1, "{call} {log:?}");
        assert_eq!(place.files("ready").len(), 0, "{call}");
        place.works();
    }
}

/// A real sync that takes long gets its two lines too, so the lines are not counted.
#[test]
fn inv_7_a_call_that_hangs_is_reported_once_and_ends_nothing() {
    let place = Place::new();
    let mut program = place.start("held");
    let is_first = |line: &String| {
        line.starts_with(r#""ERROR" "calls into the spool hang" seconds=""#)
            && line.ends_with(r#"" calls="1""#)
            && !line.contains(r#"seconds="0""#)
    };
    let is_second = |line: &String| line == r#""INFO" "no call into the spool hangs any more""#;
    for (number, call) in (1..).zip(["create", "write", "finish", "commit"]) {
        place.put("hold", call.as_bytes());
        let mut hangs = program.connect();
        hangs.write_all(&message(number)).unwrap();
        until("the held call", || place.is_there("held"));
        // From here on every look finds this call too slow, so no line may come.
        thread::sleep(SLOW + 100 * MS);
        until("the first line", || {
            program.log().last().is_some_and(is_first)
        });
        let log = program.log();
        // Another message meanwhile, and time for some more looks.
        assert_eq!(program.hand_over(&message(100 + number)), STORED);
        thread::sleep(100 * MS);
        assert_eq!(program.log(), log, "{call}");
        place.remove("hold");
        assert_eq!(hand_over(hangs, &[]), STORED);
        until("the second line", || {
            program.log().last().is_some_and(is_second)
        });
    }
    assert_eq!(program.quit(), Some(0));
    let log = program.log();
    assert_eq!(log[..2], [OPENING, OPEN]);
    for pair in log[2..].chunks(2) {
        assert!(
            is_first(&pair[0]) && pair.get(1).is_none_or(is_second),
            "{log:?}"
        );
    }
}

#[test]
fn calls_are_counted_while_they_run() {
    let calls = Calls::default();
    calls.time(|| {
        thread::sleep(20 * MS);
        calls.time(|| {
            thread::sleep(5 * MS);
            let (count, oldest) = calls.longer_than(4 * MS);
            assert_eq!(count, 2);
            assert!(oldest >= 25 * MS);
            assert_eq!(calls.longer_than(GUARD), (0, Duration::ZERO));
        });
        assert_eq!(calls.longer_than(Duration::ZERO).0, 1);
    });
    let panics = std::panic::AssertUnwindSafe(|| calls.time(|| panic!("planned by the test")));
    assert!(std::panic::catch_unwind(panics).is_err());
    assert_eq!(calls.longer_than(Duration::ZERO), (0, Duration::ZERO));
}

// TEMPORARY EXPERIMENT, not to be merged.
#[test]
fn tmp_race_child() {
    let Some(path) = std::env::var_os("TMP_RACE") else { return };
    let l = std::os::unix::net::UnixListener::bind(path).unwrap();
    loop {
        let (mut s, _) = l.accept().unwrap();
        thread::spawn(move || { let mut b = [0; 4096]; s.read(&mut b).ok(); s.write_all(b"hello").ok(); });
    }
}

/// Ended, late without an end, early without an end.
fn tmp_clients(path: &Path, killing: &AtomicBool, n: &[AtomicUsize; 3], act: impl FnOnce()) {
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| while let Ok(stream) = UnixStream::connect(path) {
                let late = killing.load(SeqCst);
                static NUMBER: AtomicU16 = AtomicU16::new(0);
                let (_, ended) = try_hand_over(stream, &message(NUMBER.fetch_add(1, SeqCst)), 3 * SLOW);
                n[if ended { 0 } else if late { 1 } else { 2 }].fetch_add(1, SeqCst);
            });
        }
        thread::sleep(MS * 3);
        killing.store(true, SeqCst);
        act();
    });
}

pub fn tmp_experiment() {
    let secs = std::env::var("TMP_SECS").map_or(150, |s| s.parse().unwrap());
    let mut report = String::new();
    for what in ["std kill", "std close", "service kill", "service quit"] {
        let n = [const { AtomicUsize::new(0) }; 3];
        let began = Instant::now();
        let mut rounds = 0;
        while began.elapsed() < Duration::from_secs(secs) {
            rounds += 1;
            let place = Place::new();
            let path = place.root.join("s");
            let killing = AtomicBool::new(false);
            match what {
                "std kill" => {
                    let (_, module) = module_path!().split_once("::").unwrap();
                    let mut child = Command::new(std::env::current_exe().unwrap())
                        .args([&*format!("{module}::tmp_race_child"), "--exact"])
                        .env("TMP_RACE", &path).stdout(Stdio::null()).spawn().unwrap();
                    until("tmp", || UnixStream::connect(&path).is_ok());
                    tmp_clients(&path, &killing, &n, || { child.kill().unwrap(); child.wait().unwrap(); });
                }
                "std close" => {
                    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
                    l.set_nonblocking(true).unwrap();
                    thread::scope(|scope| {
                        let k = &killing;
                        scope.spawn(move || while !k.load(SeqCst) {
                            if let Ok((mut s, _)) = l.accept() {
                                s.set_nonblocking(false).unwrap();
                                s.read(&mut [0; 4096]).ok(); s.write_all(b"hello").ok();
                            }
                        });
                        tmp_clients(&path, k, &n, || ());
                    });
                }
                _ => {
                    let mut program = place.start("run");
                    drop(program.connect());
                    tmp_clients(&path, &killing, &n, || {
                        if what == "service kill" { program.kill(); } else { assert_eq!(program.quit(), Some(0)); }
                    });
                }
            }
        }
        report += &format!("\n{what}: rounds {rounds}, ended {:?}, late without end {:?}, early without end {:?}", n[0], n[1], n[2]);
    }
    panic!("TMP {report}");
}

#[test]
#[ignore]
fn tmp_here() { tmp_experiment(); }
