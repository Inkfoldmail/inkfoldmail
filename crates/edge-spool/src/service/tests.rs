//! The service as a process of its own: `run` opens the spool of a process for ever, and the log belongs to the whole
//! process. So [`the_program`] is this test program once more, and a test talks to it as the world does: by its
//! directory, its socket, its log and its exit code. All of it is in real time.

use std::collections::BTreeSet;
use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, AtomicUsize};
use std::thread;

use inkfold_evp::{
    Ack, Budget, Deliver, DeliverPiece, Directory, EdgeSig, EdgeToVault, KeyBundle, LARGEST_FRAME,
    LARGEST_PIECE, OutCode, OutDone, OutStatus, OutStore, PROTO, Piece, Record, SessionToSpool,
    Stage, StagingToSpool, Submit, Uuid, VaultToEdge, Welcome,
};
use inkfold_obs::Registry;
use inkfold_spool::Name;
use tokio::net::TcpStream;
use tokio::task::spawn_blocking;

use super::*;
use crate::keys::tests::{ANN, Says as BundleSays, bundle, says as bundle_says};
use crate::routes::tests::{INSTALL, container, says, signer};
use crate::socket;
use crate::staging::{Real, START, Start, Unnamed};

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
    let vault = Vault(root.clone());
    let quit = async {
        while !root.join("quit").exists() {
            sleep(MS).await;
        }
    };
    finish(match std::env::var(PROGRAM).unwrap().as_str() {
        "run" => run_new(settings, socket, vault, quit),
        mode @ ("two sockets" | "wrong outgoing uid" | "real outgoing uid") => {
            run_paired(settings, &root, mode, vault, quit)
        }
        "held" => {
            let held = |spool| Held {
                files: Files(spool),
                root: root.clone(),
                holds: AtomicBool::new(false),
            };
            settings.slow_call = SLOW;
            run_with_new(settings, held, LOOKS, socket, vault, quit)
        }
        "nowhere" => {
            settings.root = root.join("nowhere");
            run_new(settings, socket, vault, quit)
        }
        "unnamed" => {
            let start = Start {
                disk: || Arc::new(Unremoved),
                ..START
            };
            let pace = Pace { start, ..PACE };
            run_with_new(settings, Files, pace, socket, vault, quit)
        }
        "marked" => {
            let start = Start {
                disk: || Arc::new(Marked(AtomicUsize::new(0))),
                ..START
            };
            let pace = Pace { start, ..PACE };
            run_with_new(settings, Files, pace, socket, vault, quit)
        }
        "other disk" => {
            let start = Start {
                device: |path| Ok(u64::from(path.ends_with("staging"))),
                ..START
            };
            swept_by(settings, start, &root, vault, quit)
        }
        "stuck file" => {
            let start = Start {
                remove: |_| Err(ErrorKind::PermissionDenied.into()),
                ..START
            };
            swept_by(settings, start, &root, vault, quit)
        }
        "swept" => swept_by(settings, START, &root, vault, quit),
        "no socket" => {
            let socket = || Err(io::Error::from_raw_os_error(13));
            run_new(settings, socket, vault, quit)
        }
        "twice" => {
            let first = run_new(settings, socket, vault.clone(), std::future::ready(()));
            assert_eq!(first, End::Quit);
            fs::remove_file(root.join("s")).unwrap();
            run_new(self::settings(&root.join("other")), socket, vault, quit)
        }
        "again" => {
            settings.root = root.join("nowhere");
            let first = run_new(settings, socket, vault.clone(), quit);
            assert_eq!(first, End::NotStarted);
            run_new(self::settings(&root), socket, vault, std::future::ready(()))
        }
        "slow" => {
            settings.slow_call = Duration::ZERO;
            let pace = Pace { look: MS, ..PACE };
            run_with_new(settings, Files, pace, socket, vault, quit)
        }
        "seed" => {
            fs::write(root.join("seed"), seed().to_string()).unwrap();
            End::Quit
        }
        "notices" => {
            every_notice();
            End::Quit
        }
        "keep_up returns" => with_link(settings, (async {}, pending::<()>()), socket, quit),
        "keep_up panics" => with_link(settings, (panics(), pending::<()>()), socket, quit),
        "work returns" => with_link(settings, (pending::<()>(), async {}), socket, quit),
        "work panics" => with_link(settings, (pending::<()>(), panics()), socket, quit),
        other => panic!("{other}"),
    })
}

fn run_paired(
    settings: Settings,
    root: &Path,
    program: &str,
    vault: Vault,
    quit: impl Future<Output = ()>,
) -> End {
    let sockets = || {
        let own = fs::metadata(root)?;
        let uid = own.uid();
        let first = root.join("smtpd");
        let second = root.join("out");
        let out_uid = match program {
            "real outgoing uid" => socket::EDGE_OUT,
            "wrong outgoing uid" => uid + 1,
            _ => uid,
        };
        let group = if program == "real outgoing uid" {
            socket::EDGE_OUT
        } else {
            own.gid()
        };
        let (first, second) = socket::bind_pair(
            socket::Directory {
                path: &first,
                owner: uid,
                group: own.gid(),
            },
            socket::Directory {
                path: &second,
                owner: uid,
                group,
            },
        )?;
        Ok((first, Some((out_uid, second))))
    };
    run(settings, &Registry::default(), sockets, vault, quit)
}

/// [`run`] with a registry of its own.
fn run_new(
    settings: Settings,
    socket: impl FnOnce() -> io::Result<Socket>,
    connect: impl Connect + Send + 'static,
    quit: impl Future<Output = ()>,
) -> End {
    run(
        settings,
        &Registry::default(),
        || socket().map(|socket| (socket, None)),
        connect,
        quit,
    )
}

/// [`run_with`] with a registry of its own.
fn run_with_new<S: Store>(
    settings: Settings,
    store: impl FnOnce(&'static Spool) -> S,
    pace: Pace,
    socket: impl FnOnce() -> io::Result<Socket>,
    connect: impl Connect + Send + 'static,
    quit: impl Future<Output = ()>,
) -> End {
    run_with(
        settings,
        &Registry::default(),
        store,
        pace,
        || socket().map(|socket| (socket, None)),
        connect,
        quit,
    )
}

/// Starts with a socket that leaves the file `socket` when it is asked for.
fn swept_by(
    settings: Settings,
    start: Start,
    root: &Path,
    vault: Vault,
    quit: impl Future<Output = ()>,
) -> End {
    let socket = || {
        File::create(root.join("socket"))?;
        Socket::bind(root.join("s"))
    };
    let pace = Pace { start, ..PACE };
    run_with_new(settings, Files, pace, socket, vault, quit)
}

/// The real disk, but no call to remove a name ever comes back.
struct Unremoved;

impl Disk for Unremoved {
    fn name(&self) -> String {
        Real.name()
    }
    fn create(&self, path: &Path) -> io::Result<Box<dyn Unnamed>> {
        Real.create(path)
    }
    fn remove(&self, _: &Path) -> io::Result<()> {
        loop {
            thread::sleep(GUARD);
        }
    }
    fn write(&self, file: &mut dyn Unnamed, bytes: &[u8]) -> io::Result<()> {
        Real.write(file, bytes)
    }
    fn rewind(&self, file: &mut dyn Unnamed) -> io::Result<()> {
        Real.rewind(file)
    }
    fn read(&self, file: &mut dyn Unnamed, into: &mut [u8]) -> io::Result<usize> {
        Real.read(file, into)
    }
}

/// The real disk, which leaves a file `written-N` beside the spool's directories after its Nth write.
struct Marked(AtomicUsize);

impl Disk for Marked {
    fn name(&self) -> String {
        Real.name()
    }
    fn create(&self, path: &Path) -> io::Result<Box<dyn Unnamed>> {
        Real.create(path)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        Real.remove(path)
    }
    fn write(&self, file: &mut dyn Unnamed, bytes: &[u8]) -> io::Result<()> {
        Real.write(file, bytes)?;
        let number = self.0.fetch_add(1, SeqCst) + 1;
        let root = PathBuf::from(std::env::var_os(ROOT).unwrap());
        File::create(root.join(format!("written-{number}"))).map(drop)
    }
    fn rewind(&self, file: &mut dyn Unnamed) -> io::Result<()> {
        Real.rewind(file)
    }
    fn read(&self, file: &mut dyn Unnamed, into: &mut [u8]) -> io::Result<usize> {
        Real.read(file, into)
    }
}

fn panics() -> impl Future<Output = ()> + Send {
    std::future::poll_fn(|_| panic!("planned by the test"))
}

/// The service with something else in the place of the link's two futures.
fn with_link(
    settings: Settings,
    link: (
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    ),
    socket: impl FnOnce() -> io::Result<Socket>,
    quit: impl Future<Output = ()>,
) -> End {
    let store = Timed {
        store: Files(open(&settings, PACE.start).unwrap()),
        calls: Arc::default(),
        committed: || {},
    };
    let stop = Stop::new();
    let staging = staging_in(&settings, (PACE.start.disk)(), Arc::default());
    end(serve(
        settings,
        (store, staging),
        LOOKS.look,
        &stop,
        link,
        socket,
        quit,
    ))
}

/// Every attempt fails. For the tests of other modules that start the service.
pub struct NoVault;

impl Connect for NoVault {
    type Stream = TcpStream;

    fn connect(&self) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        std::future::ready(Err(ErrorKind::ConnectionRefused.into()))
    }
}

/// It looks for a call that hangs all the time.
const LOOKS: Pace = Pace {
    look: Duration::from_millis(10),
    ..PACE
};

/// Plain TCP to the port that the file `vault` names. Without that file every attempt fails. The file `asked` says
/// that there was one. With the file `hang` each attempt leaves a blocking step that never ends, and the file `hangs`
/// says that it runs.
#[derive(Clone)]
struct Vault(PathBuf);

impl Connect for Vault {
    type Stream = TcpStream;

    async fn connect(&self) -> io::Result<Self::Stream> {
        File::create(self.0.join("asked"))?;
        if self.0.join("hang").exists() {
            let hangs = self.0.join("hangs");
            spawn_blocking(move || {
                File::create(hangs).unwrap();
                loop {
                    thread::sleep(GUARD);
                }
            });
        }
        let port = fs::read_to_string(self.0.join("vault"))?;
        let port = port.parse().map_err(io::Error::other)?;
        TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
    }
}

fn settings(root: &Path) -> Settings {
    let routes = root.join("routes");
    // Not there for a root that no test made, which the spool refuses first.
    let routes_owner = fs::metadata(&routes).map_or((0, 0), |made| (made.uid(), made.gid()));
    Settings {
        routes,
        routes_owner,
        keys: root.join("keys"),
        // With the file `pins` in the root, one account is pinned.
        pins: root
            .join("pins")
            .exists()
            .then(|| ANN.pin())
            .into_iter()
            .collect(),
        config_version: 41,
        directory_key: signer().public_half(),
        install_id: INSTALL,
        root: root.to_owned(),
        limit_bytes: 1 << 30,
        listener: receive::Settings {
            uid: fs::metadata(root).unwrap().uid(),
            connections: 64,
            frame: GUARD,
            message: GUARD,
            answer: 200 * MS,
            close: GUARD,
            between: GUARD,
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
        for dir in ["tmp", "ready", "staging", "routes", "keys"] {
            fs::create_dir(root.join(dir)).unwrap();
        }
        for dir in ["routes", "keys"] {
            fs::set_permissions(root.join(dir), Permissions::from_mode(0o710)).unwrap();
        }
        let started = AtomicUsize::new(0);
        Self { root, started }
    }

    fn start(&self, program: &str) -> Program<'_> {
        let log = format!("log-{}", self.started.fetch_add(1, SeqCst));
        let log = self.root.join(log);
        let file = File::create(&log).unwrap();
        self.start_into(program, log, file)
    }

    fn start_into(&self, program: &str, log: PathBuf, stderr: File) -> Program<'_> {
        let command = self.command(program);
        self.start_command(command, log, stderr)
    }

    fn command(&self, program: &str) -> Command {
        let (_, module) = module_path!().split_once("::").unwrap();
        let name = if program == "outgoing caller" {
            "outgoing_caller"
        } else {
            "the_program"
        };
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([&*format!("{module}::{name}"), "--exact", "--nocapture"])
            .env(PROGRAM, program)
            .env(ROOT, &self.root)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        command
    }

    fn start_command(&self, mut command: Command, log: PathBuf, stderr: File) -> Program<'_> {
        // No pipe: another child could inherit it.
        let child = command.stderr(stderr).spawn().unwrap();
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
        stream.set_write_timeout(Some(GUARD)).unwrap();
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

    /// Each line from its level on, without the name of the program. None may hold an id, a path or an address (INV-7).
    fn log(&self) -> Vec<String> {
        let log = fs::read_to_string(&self.log).unwrap();
        for form in [PLACE, "vsp", "vsi", "d1d2d3d4", "a0a1a2a3", "127.0.0"] {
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

/// A pipe that takes not one byte more. The first end gives what is in it and does not wait.
fn full_pipe() -> (File, File) {
    let (out, into) = io::pipe().unwrap();
    // Only a socket has the call that turns the waiting off and on, and it works on every descriptor.
    let [out, into] = [OwnedFd::from(out), OwnedFd::from(into)]
        .map(|end| (UnixStream::from(end.try_clone().unwrap()), File::from(end)));
    out.0.set_nonblocking(true).unwrap();
    into.0.set_nonblocking(true).unwrap();
    // Byte by byte: a longer write is refused while there is still some room.
    while (&into.1).write(b".").is_ok() {}
    into.0.set_nonblocking(false).unwrap();
    (out.1, into.1)
}

/// The program never got a byte into the pipe, so it ended with all of its lines still waiting.
fn is_still_full(mut pipe: File) {
    let mut held = Vec::new();
    // It ends with `WouldBlock`, because this side has an end to write into.
    pipe.read_to_end(&mut held).ok();
    assert!(!held.is_empty() && held.iter().all(|byte| *byte == b'.'));
}

/// Sends, says that nothing more comes, and gives all that is heard until the end, which has to come.
fn hand_over(stream: UnixStream, message: &[u8]) -> Vec<u8> {
    let (heard, ended) = try_hand_over(stream, message, GUARD);
    assert!(ended, "no end of the connection, heard {heard:?}");
    heard
}

/// Also says whether the end came. If nothing at all comes for `limit`, it did not.
fn try_hand_over(mut stream: UnixStream, message: &[u8], limit: Duration) -> (Vec<u8>, bool) {
    let limited = stream.set_read_timeout(Some(limit));
    if limited.is_err() {
        // The other side can be gone already. Then the end is there, and the read must not have to wait for it.
        stream.set_nonblocking(true).unwrap();
    }
    // The program can be gone in the middle of it.
    stream.write_all(message).ok();
    stream.shutdown(Shutdown::Write).ok();
    let mut heard = Vec::new();
    let read = stream.read_to_end(&mut heard);
    let ended = !read.is_err_and(|error| error.kind() == ErrorKind::WouldBlock);
    assert!(ended || limited.is_ok(), "no end, and {limited:?}");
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

/// A message with parts of these lengths and no two pieces alike: the bytes that the session sends, and the frames in
/// which the vault gets it.
fn patterned(number: u16, lens: [u32; 4]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let (routing, seal_epoch) = ([0xc1, 0xc2, 0xc3], 0x0102_0304);
    let edge_sig = [[0x51; 32], [0x52; 32]];
    let body: Vec<u8> = (0..=250)
        .cycle()
        .take(lens.iter().sum::<u32>() as usize)
        .collect();
    let mut session = Vec::new();
    let mut say = |frame: SessionToSpool<'_>| frame.write(&mut session).unwrap();
    say(SessionToSpool::Record(Record {
        delivery_id: delivery(number),
        account: Uuid(ACCOUNT),
        routing: &routing,
        seal_epoch,
        pkesk_len: lens[0],
        envelope_len: lens[1],
        seipd_len: lens[2],
        previews_len: lens[3],
    }));
    let mut link = vec![EdgeToVault::Deliver(Deliver {
        delivery_id: delivery(number),
        account: Uuid(ACCOUNT),
        routing: &routing,
        seal_epoch,
        lens,
        edge_sig,
    })];
    for bytes in body.chunks(LARGEST_PIECE) {
        say(SessionToSpool::Piece(Piece { bytes }));
        link.push(EdgeToVault::DeliverPiece(DeliverPiece { bytes }));
    }
    say(SessionToSpool::EdgeSig(EdgeSig { edge_sig }));
    say(SessionToSpool::Commit);
    let link = link.into_iter().map(|frame| {
        let mut bytes = Vec::new();
        frame.write(&mut bytes).unwrap();
        bytes
    });
    let link = link.collect();
    (session, link)
}

/// Five pieces, the last of them not full.
const FIVE_PIECES: [u32; 4] = [100, 200, 4 * 65_536, 300];

/// The vault, played by the test: the port that the programs of a place connect to.
struct Listening(TcpListener);

impl Listening {
    fn new(place: &Place) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        place.put("vault", port.to_string().as_bytes());
        Self(listener)
    }

    /// The next link, past its `Welcome`.
    fn link(&self) -> Edge {
        let mut stream = None;
        until("the link", || {
            stream = self.0.accept().ok();
            stream.is_some()
        });
        let (stream, _) = stream.unwrap();
        stream.set_nonblocking(false).unwrap();
        let mut edge = Edge(stream);
        let hello = edge.frame();
        let hello = EdgeToVault::read(&hello, &mut Budget::new(LARGEST_FRAME)).unwrap();
        assert!(matches!(hello, Some((EdgeToVault::Hello(_), _))));
        edge.say(VaultToEdge::Welcome(Welcome { proto: PROTO }));
        edge
    }

    fn nobody_asks(&self) {
        let asked = self.0.accept().map(|_| ());
        assert_eq!(asked.unwrap_err().kind(), ErrorKind::WouldBlock);
    }
}

/// A link, seen from the vault.
struct Edge(std::net::TcpStream);

impl Edge {
    fn say(&mut self, frame: VaultToEdge<'_>) {
        let mut bytes = Vec::new();
        frame.write(&mut bytes).unwrap();
        self.0.write_all(&bytes).unwrap();
    }

    /// The bytes of the next frame that is no `Ping`. It has to come within [`GUARD`], however many `Ping`s come.
    fn frame(&mut self) -> Vec<u8> {
        let began = Instant::now();
        loop {
            let left = GUARD.saturating_sub(began.elapsed());
            assert!(!left.is_zero(), "no frame but `Ping` comes");
            self.0.set_read_timeout(Some(left)).unwrap();
            let mut frame = vec![0; 4];
            self.0.read_exact(&mut frame).unwrap();
            let len = u32::from_be_bytes(frame[..].try_into().unwrap());
            frame.resize(4 + len as usize, 0);
            self.0.read_exact(&mut frame[4..]).unwrap();
            let read = EdgeToVault::read(&frame, &mut Budget::new(LARGEST_FRAME)).unwrap();
            if !matches!(read, Some((EdgeToVault::Ping, _))) {
                return frame;
            }
            self.say(VaultToEdge::Pong);
        }
    }

    /// These frames come next. A failure does not show their bytes, which would be long.
    fn gets(&mut self, frames: &[Vec<u8>]) {
        for (number, frame) in frames.iter().enumerate() {
            assert!(self.frame() == *frame, "frame {number} is another one");
        }
    }

    fn ack(&mut self, number: u16) {
        self.say(VaultToEdge::Ack(Ack {
            delivery_id: delivery(number),
            account: Uuid(ACCOUNT),
        }));
    }
}

fn socket_folders(place: &Place) {
    for name in ["smtpd", "out"] {
        let path = place.root.join(name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o710)).unwrap();
    }
}

fn outgoing_message() -> Vec<u8> {
    let mut store = Vec::new();
    EdgeToVault::OutStore(OutStore {
        store: [9; 16],
        accepted: 1,
    })
    .write(&mut store)
    .unwrap();
    store
}

const OUT_DONE: VaultToEdge<'static> = VaultToEdge::OutDone(OutDone {
    submission_id: [7; 16],
    account: Uuid(ACCOUNT),
});

/// Waits until the service has taken the Welcome and sees the outgoing pipe as up.
fn live_outgoing_link(vault: &Listening) -> Edge {
    let mut edge = vault.link();
    edge.say(VaultToEdge::Submit(Submit {
        submission_id: [5; 16],
        account: Uuid(ACCOUNT),
        key_id: [3; 32],
        size: 1,
        ask: 1,
    }));
    let later = edge.frame();
    assert!(matches!(
        EdgeToVault::read(&later, &mut Budget::new(48)).unwrap(),
        Some((
            EdgeToVault::OutStatus(OutStatus {
                code: OutCode::Later(60),
                ..
            }),
            _
        ))
    ));
    edge
}

fn outgoing_socket(root: &Path) -> UnixStream {
    let stream = UnixStream::connect(root.join("out/socket")).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
}

fn receives_out_done(stream: &mut UnixStream) {
    let mut expected = Vec::new();
    OUT_DONE.write(&mut expected).unwrap();
    let mut got = vec![0; expected.len()];
    stream.read_exact(&mut got).unwrap();
    assert_eq!(got, expected);
}

fn receives_no_byte(mut stream: UnixStream) {
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
}

#[test]
fn both_sockets_are_served_on_a_live_link() {
    let place = Place::new();
    socket_folders(&place);
    let vault = Listening::new(&place);
    let mut program = place.start("two sockets");
    let mut edge = live_outgoing_link(&vault);
    for name in ["smtpd", "out"] {
        let directory = File::open(place.root.join(name)).unwrap();
        assert!(matches!(
            directory.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
    }
    let smtpd = UnixStream::connect(place.root.join("smtpd/socket")).unwrap();
    smtpd.set_read_timeout(Some(GUARD)).unwrap();
    smtpd.set_write_timeout(Some(GUARD)).unwrap();
    assert_eq!(hand_over(smtpd, &message(0x1234)), STORED);
    assert!(matches!(
        EdgeToVault::read(&edge.frame(), &mut Budget::new(LARGEST_FRAME)).unwrap(),
        Some((EdgeToVault::Deliver(_), _))
    ));
    let mut out = outgoing_socket(&place.root);
    let store = outgoing_message();
    out.write_all(&store).unwrap();
    loop {
        let frame = edge.frame();
        if frame == store {
            break;
        }
        assert!(matches!(
            EdgeToVault::read(&frame, &mut Budget::new(LARGEST_FRAME)).unwrap(),
            Some((EdgeToVault::DeliverPiece(_), _))
        ));
    }
    edge.say(OUT_DONE);
    receives_out_done(&mut out);
    drop(out);
    assert_eq!(program.quit(), Some(0));
}

#[test]
fn the_service_refuses_the_wrong_outgoing_uid_before_a_byte() {
    let place = Place::new();
    socket_folders(&place);
    let vault = Listening::new(&place);
    let mut program = place.start("wrong outgoing uid");
    let _edge = live_outgoing_link(&vault);
    receives_no_byte(outgoing_socket(&place.root));
    assert_eq!(program.quit(), Some(0));
}

#[test]
fn a_failed_second_bind_refuses_start() {
    let place = Place::new();
    socket_folders(&place);
    place.put("out/socket", b"leave this file");
    place.put("quit", b"");
    let vault = Listening::new(&place);
    let mut program = place.start("two sockets");
    assert_eq!(program.end(), Some(1));
    assert_eq!(
        fs::read(place.root.join("out/socket")).unwrap(),
        b"leave this file"
    );
    vault.nobody_asks();
}

#[cfg(target_os = "linux")]
#[test]
fn outgoing_caller() {
    let Ok(finds) = std::env::var("T15I_FINDS") else {
        return;
    };
    let root = PathBuf::from(std::env::var_os(ROOT).unwrap());
    match finds.as_str() {
        "served" => {
            let mut stream = outgoing_socket(&root);
            stream.write_all(&outgoing_message()).unwrap();
            receives_out_done(&mut stream);
        }
        "nothing" => receives_no_byte(outgoing_socket(&root)),
        "wall" => assert_eq!(
            UnixStream::connect(root.join("out/socket"))
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        ),
        other => panic!("{other}"),
    }
}

#[cfg(target_os = "linux")]
pub fn real_outgoing_uids() {
    use std::os::unix::fs::chown;

    const OTHER: u32 = 47_103;
    let place = Place::new();
    socket_folders(&place);
    let vault = Listening::new(&place);
    for dir in [
        "", "tmp", "ready", "staging", "routes", "keys", "smtpd", "out",
    ] {
        let group = if dir == "out" {
            socket::EDGE_OUT
        } else {
            socket::EDGE_SPOOL
        };
        chown(place.root.join(dir), Some(socket::EDGE_SPOOL), Some(group)).unwrap();
    }
    fs::set_permissions(&place.root, Permissions::from_mode(0o755)).unwrap();
    let log = place.root.join("log");
    let mut command = place.command("real outgoing uid");
    command.uid(socket::EDGE_SPOOL).gid(socket::EDGE_SPOOL);
    let mut daemon = place.start_command(command, log.clone(), File::create(log).unwrap());
    let mut edge = live_outgoing_link(&vault);
    let caller = |uid, gid, finds| {
        let mut command = place.command("outgoing caller");
        command.uid(uid).gid(gid).env("T15I_FINDS", finds);
        command
    };
    for (gid, finds) in [(socket::EDGE_OUT, "nothing"), (OTHER, "wall")] {
        let output = caller(OTHER, gid, finds).output().unwrap();
        assert!(output.status.success(), "{finds}: {output:?}");
    }
    let accepted = caller(socket::EDGE_OUT, socket::EDGE_OUT, "served")
        .spawn()
        .unwrap();
    let mut accepted = Program {
        child: accepted,
        place: &place,
        log: daemon.log.clone(),
    };
    assert_eq!(edge.frame(), outgoing_message());
    edge.say(OUT_DONE);
    assert_eq!(accepted.end(), Some(0));
    assert_eq!(daemon.quit(), Some(0));
}

const OPENING: &str = r#""INFO" "opening the spool""#;
const OPEN: &str = r#""INFO" "the spool is open" removed="0" foreign="0" taken_back="0" broken_lists="0" staging_removed="0" staging_left="0""#;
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
/// On some platforms a connection made while the listener is closing may get no end. So one that was made after the kill
/// may stay without it, and one that was open before must end within [`GUARD`].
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
                        assert!(
                            ended || late,
                            "no end of a connection that was open before the kill"
                        );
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
            r#""{level}" "the spool is open" removed="3" foreign="{foreign}" taken_back="0" broken_lists="{broken}" staging_removed="0" staging_left="0""#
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
fn a_stopped_spool_ends_the_process_while_its_log_is_stuck() {
    let place = Place::new();
    let (pipe, full) = full_pipe();
    let mut program = place.start_into("run", PathBuf::new(), full);
    program.stop_the_spool();
    assert_eq!(program.end(), Some(1));
    is_still_full(pipe);
    place.works();
}

#[test]
fn a_planned_stop_ends_the_process_while_its_log_is_stuck() {
    let place = Place::new();
    let (pipe, full) = full_pipe();
    let mut program = place.start_into("run", PathBuf::new(), full);
    assert_eq!(program.hand_over(&message(1)), STORED);
    assert_eq!(program.quit(), Some(0));
    is_still_full(pipe);
    assert_eq!(place.files("ready").len(), 1);
    place.remove("quit");
    place.works();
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

// The link (card T15g3a).

#[test]
fn a_stored_message_reaches_the_vault_and_its_file_goes() {
    let place = Place::new();
    let vault = Listening::new(&place);
    let mut program = place.start("run");
    let mut edge = vault.link();
    let (message, frames) = patterned(1, FIVE_PIECES);
    assert_eq!(frames.len(), 6);
    assert_eq!(program.hand_over(&message), STORED);
    edge.gets(&frames);
    // Time for a deletion that comes too early.
    thread::sleep(200 * MS);
    assert_eq!(
        place.files("ready"),
        [place.root.join("ready").join(name(1).as_str())]
    );
    edge.ack(1);
    until("the end of the file", || place.files("ready").is_empty());
    assert_eq!(program.quit(), Some(0));
    assert_eq!(program.log(), [OPENING, OPEN]);
}

/// A pass comes every 60 s by itself, so 30 s tell the two apart.
#[test]
fn a_message_stored_while_the_link_is_idle_goes_at_once() {
    let place = Place::new();
    let vault = Listening::new(&place);
    let mut program = place.start("run");
    let mut edge = vault.link();
    // Two, because the first one could still be met by the first pass.
    for number in 1..=2 {
        let (message, frames) = patterned(number, [1, 2, 3, 4]);
        assert_eq!(program.hand_over(&message), STORED);
        let stored = Instant::now();
        edge.gets(&frames);
        assert!(stored.elapsed() < GUARD / 2, "{:?}", stored.elapsed());
        edge.ack(number);
        until("the end of the file", || place.files("ready").is_empty());
    }
    assert_eq!(program.quit(), Some(0));
    assert_eq!(program.log(), [OPENING, OPEN]);
}

#[test]
fn the_port_hears_of_every_commit_also_of_one_that_failed() {
    /// Its message says whether the commit succeeds.
    struct Commits(Arc<AtomicUsize>);

    impl Store for Commits {
        type Message = bool;
        type Writer = bool;

        fn message(&self) -> bool {
            true
        }
        fn create(&self, message: bool, _: &VspHeader) -> Result<bool, Error> {
            Ok(message)
        }
        fn write(&self, writer: bool, _: &[u8]) -> Result<bool, Error> {
            Ok(writer)
        }
        fn finish(&self, writer: bool, _: &[u8; 64]) -> Result<bool, Error> {
            Ok(writer)
        }
        fn commit(&self, message: bool) -> Result<(), Error> {
            // Nobody has heard of this commit yet.
            assert_eq!(self.0.load(SeqCst), usize::from(!message));
            message.then_some(()).ok_or(Error::NoRoom)
        }
        fn has_stopped(&self) -> bool {
            false
        }
    }

    let heard = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&heard);
    let store = Timed {
        store: Commits(Arc::clone(&heard)),
        calls: Arc::default(),
        committed: move || {
            counter.fetch_add(1, SeqCst);
        },
    };
    let writer = store.write(store.message(), b"x").unwrap();
    let message = store.finish(writer, &[0; 64]).unwrap();
    assert_eq!(heard.load(SeqCst), 0);
    assert!(store.commit(message).is_ok());
    assert_eq!(heard.load(SeqCst), 1);
    assert!(matches!(store.commit(false), Err(Error::NoRoom)));
    assert_eq!(heard.load(SeqCst), 2);
}

#[test]
fn without_a_vault_mail_is_stored_and_kept() {
    let place = Place::new();
    // Nobody listens there any more.
    drop(Listening::new(&place));
    let mut program = place.start("run");
    until("an attempt", || place.is_there("asked"));
    for number in 1..=3 {
        assert_eq!(program.hand_over(&message(number)), STORED);
    }
    place.remove("asked");
    until("another attempt", || place.is_there("asked"));
    assert_eq!(program.quit(), Some(0));
    assert_eq!(program.log(), [OPENING, OPEN]);
    assert_eq!(place.files("ready").len(), 3);
}

/// The next link gets the whole record from its first byte, and no second copy of it. It is still up afterwards.
fn sends_it_again(vault: &Listening, program: &Program<'_>, frames: &[Vec<u8>]) -> Edge {
    let place = program.place;
    let mut edge = vault.link();
    edge.gets(frames);
    assert_eq!(place.files("ready").len(), 1);
    edge.ack(1);
    until("the end of the file", || place.files("ready").is_empty());
    // A record that is stored afterwards comes next, so nothing came in between.
    let (message, frames) = patterned(2, [1, 2, 3, 4]);
    assert_eq!(program.hand_over(&message), STORED);
    edge.gets(&frames);
    edge
}

#[test]
fn a_link_that_breaks_in_the_middle_of_a_record_sends_it_again_from_the_first_byte() {
    let place = Place::new();
    let vault = Listening::new(&place);
    let mut program = place.start("run");
    let mut edge = vault.link();
    let (message, frames) = patterned(1, FIVE_PIECES);
    assert_eq!(program.hand_over(&message), STORED);
    edge.gets(&frames[..2]);
    drop(edge);
    let _edge = sends_it_again(&vault, &program, &frames);
    assert_eq!(program.quit(), Some(0));
    let ended = r#""WARN" "the link has ended" reason="Closed" not_in_flight="0""#;
    assert_eq!(program.log(), [OPENING, OPEN, ended]);
}

#[test]
fn a_process_killed_in_the_middle_of_a_record_sends_it_after_the_next_start() {
    let place = Place::new();
    let vault = Listening::new(&place);
    let mut program = place.start("run");
    let mut edge = vault.link();
    let (message, frames) = patterned(1, FIVE_PIECES);
    assert_eq!(program.hand_over(&message), STORED);
    edge.gets(&frames[..2]);
    program.kill();
    assert_eq!(place.files("ready").len(), 1);
    let mut program = place.start("run");
    let _edge = sends_it_again(&vault, &program, &frames);
    assert_eq!(program.quit(), Some(0));
    assert_eq!(program.log(), [OPENING, OPEN]);
}

#[test]
fn a_spool_that_stops_ends_the_link_and_the_process_with_one_line() {
    let place = Place::new();
    let vault = Listening::new(&place);
    let mut program = place.start("run");
    let mut edge = vault.link();
    // A record that waits for its answer is there too.
    let (message, frames) = patterned(1, FIVE_PIECES);
    assert_eq!(program.hand_over(&message), STORED);
    edge.gets(&frames);
    program.stop_the_spool();
    assert_eq!(program.end(), Some(1));
    assert_eq!(program.log(), [OPENING, OPEN, STOPPED]);
    assert_eq!(edge.0.read(&mut [0; 1]).unwrap(), 0);
    vault.nobody_asks();
    assert_eq!(place.files("ready").len(), 1);
}

/// The port has the `Stop` of the process: with another one there would be two lines.
#[test]
fn a_stop_that_the_link_finds_ends_the_process_with_one_line() {
    let place = Place::new();
    let vault = Listening::new(&place);
    let mut program = place.start("run");
    let mut edge = vault.link();
    let (message, frames) = patterned(1, FIVE_PIECES);
    assert_eq!(program.hand_over(&message), STORED);
    edge.gets(&frames);
    // Its deletion finds no file, and then nobody knows what the disk has.
    place.remove(&format!("ready/{}", name(1).as_str()));
    edge.ack(1);
    assert_eq!(program.end(), Some(1));
    assert_eq!(program.log(), [OPENING, OPEN, STOPPED]);
    vault.nobody_asks();
}

#[test]
fn an_end_of_the_link_code_is_a_stop() {
    for part in ["keep_up", "work"] {
        let place = Place::new();
        let mut program = place.start(&format!("{part} returns"));
        assert_eq!(program.end(), Some(1), "{part}");
        assert_eq!(program.log(), [OPENING, OPEN, STOPPED], "{part}");

        let mut program = place.start(&format!("{part} panics"));
        assert_eq!(program.end(), Some(1), "{part}");
        let log = program.log();
        assert_eq!(log.len(), 4, "{part} {log:?}");
        assert_eq!(log[..2], [OPENING, OPEN], "{part}");
        assert!(log[2].starts_with(r#""ERROR" "panic" file=""#), "{log:?}");
        assert_eq!(log[3], STOPPED, "{part}");
        place.works();
    }
}

/// A runtime that is dropped waits for its blocking steps, so it must not be.
#[test]
fn a_blocking_step_that_hangs_does_not_hold_up_the_end() {
    for stops in [false, true] {
        let place = Place::new();
        place.put("hang", b"");
        let mut program = place.start("run");
        until("the step that hangs", || place.is_there("hangs"));
        if stops {
            program.stop_the_spool();
            assert_eq!(program.end(), Some(1));
            assert_eq!(program.log(), [OPENING, OPEN, STOPPED]);
        } else {
            assert_eq!(program.quit(), Some(0));
            assert_eq!(program.log(), [OPENING, OPEN]);
        }
    }
}

/// The port and `watch` have the same `Calls`. The second start stores nothing, so the calls that take too long are
/// those of the link. Every call is too long there, and a look each millisecond meets one that reads 16 MiB.
#[test]
fn the_calls_of_the_link_are_watched() {
    let place = Place::new();
    let (message, frames) = patterned(1, [0, 0, 1 << 24, 0]);
    let mut program = place.start("run");
    assert_eq!(program.hand_over(&message), STORED);
    assert_eq!(program.quit(), Some(0));
    place.remove("quit");

    let vault = Listening::new(&place);
    let mut program = place.start("slow");
    let mut edge = vault.link();
    edge.gets(&frames);
    assert_eq!(program.quit(), Some(0));
    let log = program.log();
    let hangs = r#""ERROR" "calls into the spool hang" seconds=""#;
    assert!(log.iter().any(|line| line.starts_with(hangs)), "{log:?}");
}

#[test]
fn two_starts_have_two_seeds() {
    let seeds = [(); 2].map(|()| {
        let place = Place::new();
        assert_eq!(place.start("seed").end(), Some(0));
        fs::read_to_string(place.root.join("seed")).unwrap()
    });
    assert_ne!(seeds[0], seeds[1]);
}

/// What the program `notices` does.
fn every_notice() {
    use attempts::Notice::{Ended, MayBeBad, NoAnswer, OtherVersion};
    use link::End;

    log_attempts(OtherVersion { ours: 1, vault: 2 });
    let refused = [
        FrameError::Length,
        FrameError::UnknownType,
        FrameError::WrongDirection,
        FrameError::WrongFirst,
        FrameError::Order,
        FrameError::Body,
        FrameError::OverBudget,
    ];
    let ends = [
        End::Closed,
        End::Stalled,
        End::Unfinished,
        End::EarlyAnswer,
        End::SpoolStopped,
        End::SecondWelcome,
        End::Silent,
        End::Stuck,
    ];
    for why in ends.into_iter().chain(refused.map(End::Refused)) {
        let not_in_flight = 3;
        log_attempts(Ended(link::Ended { why, not_in_flight }));
    }
    log_attempts(NoAnswer);
    log_attempts(MayBeBad(4));
    for notice in [
        port::Notice::Damaged,
        port::Notice::Missing,
        port::Notice::Unsendable,
        port::Notice::NotRead,
        port::Notice::NotListed,
        port::Notice::NotDeleted,
    ] {
        log_port(notice);
    }
}

#[test]
fn inv_7_each_notice_is_one_line_without_an_id() {
    let place = Place::new();
    let mut program = place.start("notices");
    assert_eq!(program.end(), Some(0));
    let version = r#""ERROR" "the vault speaks another version of the link" ours="1" vault="2""#;
    let mut lines = vec![version.to_owned()];
    // None for `SpoolStopped`.
    for reason in [
        "Closed",
        "Stalled",
        "Unfinished",
        "EarlyAnswer",
        "SecondWelcome",
        "Silent",
        "Stuck",
        "Length",
        "UnknownType",
        "WrongDirection",
        "WrongFirst",
        "Order",
        "Body",
        "OverBudget",
    ] {
        lines.push(format!(
            r#""WARN" "the link has ended" reason="{reason}" not_in_flight="3""#
        ));
    }
    let others = [
        r#""WARN" "four records have waited an hour for their answer""#,
        r#""WARN" "records may be bad, or too long for the link" records="4""#,
        r#""ERROR" "a stored record is damaged""#,
        r#""ERROR" "the file of a stored record is gone""#,
        r#""ERROR" "a stored record cannot be sent""#,
        r#""ERROR" "the disk does not give a record""#,
        r#""ERROR" "the spool cannot be listed""#,
        r#""ERROR" "a delivered record cannot be deleted""#,
    ];
    lines.extend(others.map(str::to_owned));
    assert_eq!(program.log(), lines);
}

#[test]
fn a_start_that_fails_opens_no_connection() {
    let place = Place::new();
    let vault = Listening::new(&place);
    // As another instance would.
    let held = File::open(&place.root).unwrap();
    held.try_lock().unwrap();
    assert_eq!(place.start("run").end(), Some(1));
    drop(held);
    for program in ["nowhere", "no socket"] {
        assert_eq!(place.start(program).end(), Some(1), "{program}");
    }
    assert!(!place.is_there("asked"));
    vault.nobody_asks();
    // The connector does say when it was asked.
    let _program = place.start("run");
    vault.link();
    assert!(place.is_there("asked"));
}

// Staging (card T15l2).

/// A frame of a staging connection.
fn staging_frame(frame: &StagingToSpool<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    frame.write(&mut bytes).unwrap();
    bytes
}

/// 13.
#[test]
fn a_killed_process_leaves_no_name() {
    let full = vec![0x55; LARGEST_PIECE];
    let stage = staging_frame(&StagingToSpool::Stage(Stage { bytes: &full }));
    let short = staging_frame(&StagingToSpool::Stage(Stage { bytes: &[1] }));
    let read_back = staging_frame(&StagingToSpool::ReadBack);
    let after_the_first = [&*stage];
    let inside_a_frame = [&*stage, &stage[..100]];
    let after_the_last = [&*stage, &short];
    let during_a_read_back = [&*stage, &stage, &stage, &stage, &read_back];
    let between_two = [&*short, &read_back];
    for (at, sent) in [
        &after_the_first[..],
        &inside_a_frame,
        &after_the_last,
        &during_a_read_back,
        &between_two,
    ]
    .into_iter()
    .enumerate()
    {
        let place = Place::new();
        let mut program = place.start("marked");
        let mut stream = program.connect();
        stream.write_all(&sent.concat()).unwrap();
        // The first byte of an answer: the sending has begun.
        if sent.last() == Some(&&*read_back) {
            stream.read_exact(&mut [0]).unwrap();
        } else {
            // Each whole `Stage` has been written.
            let writes = sent
                .iter()
                .filter(|frame| frame.len() == stage.len() || **frame == short);
            let mark = format!("written-{}", writes.count());
            until("the write", || place.is_there(&mark));
        }
        program.kill();
        assert_eq!(place.files("staging").len(), 0, "{at}");
        place.works();
    }
}

/// 13: held between making the file and removing its name.
#[test]
fn a_process_killed_before_the_name_is_removed_leaves_one_empty_file() {
    let place = Place::new();
    let mut program = place.start("unnamed");
    let mut stream = program.connect();
    let frame = staging_frame(&StagingToSpool::Stage(Stage { bytes: &[1] }));
    stream.write_all(&frame).unwrap();
    until("the file", || place.files("staging").len() == 1);
    program.kill();
    let [left] = &*place.files("staging") else {
        panic!("not one file");
    };
    let found = fs::metadata(left).unwrap();
    assert_eq!((found.len(), found.mode() & 0o7777), (0, 0o600));
    let mut next = place.start("run");
    assert_eq!(next.hand_over(&message(1)), STORED);
    assert_eq!(next.quit(), Some(0));
    assert_eq!(place.files("staging").len(), 0);
    let removed = r#"staging_removed="1" staging_left="0""#;
    assert!(next.log()[1].ends_with(removed), "{:?}", next.log());
}

/// 15.
#[test]
fn inv_7_the_sweep_at_the_start() {
    let place = Place::new();
    place.put("outside", b"outside");
    place.put("staging/0123456789abcdef", b"x");
    place.put("staging/fedcba9876543210", b"x");
    fs::create_dir(place.root.join("staging/d")).unwrap();
    let link = place.root.join("staging/l");
    std::os::unix::fs::symlink(place.root.join("outside"), &link).unwrap();
    let mut program = place.start("swept");
    assert_eq!(program.hand_over(&message(1)), STORED);
    assert_eq!(program.quit(), Some(0));
    let found = OPEN.replace(r#""INFO""#, r#""WARN""#).replace(
        r#"staging_removed="0" staging_left="0""#,
        r#"staging_removed="2" staging_left="2""#,
    );
    // `log` checks that no line has a path, and here no name either.
    assert_eq!(program.log(), [OPENING, &found]);
    assert_eq!(place.files("staging").len(), 2);
    assert_eq!(fs::read(place.root.join("outside")).unwrap(), b"outside");
}

/// 15.
#[test]
fn inv_7_no_start_without_a_staging_directory_as_it_must_be() {
    const BAD: &str = r#""ERROR" "the directories of the spool are not as they must be""#;
    let cases = [
        ("swept", "not there"),
        ("swept", "a file"),
        ("swept", "a link"),
        ("other disk", "as it is"),
        ("stuck file", "with a file"),
    ];
    for (how, what) in cases {
        let place = Place::new();
        let staging = place.root.join("staging");
        match what {
            "not there" => fs::remove_dir(&staging).unwrap(),
            "a file" => {
                fs::remove_dir(&staging).unwrap();
                place.put("staging", b"x");
            }
            "a link" => {
                fs::remove_dir(&staging).unwrap();
                std::os::unix::fs::symlink(place.root.join("ready"), &staging).unwrap();
            }
            "with a file" => place.put("staging/0123456789abcdef", b"x"),
            _ => {}
        }
        let mut program = place.start(how);
        assert_eq!(program.end(), Some(1), "{what}");
        assert_eq!(program.log(), [OPENING, BAD], "{what}");
        assert!(!place.is_there("socket"), "{what}");
        // Nobody makes it.
        assert_eq!(staging.exists(), what != "not there", "{what}");
    }
}

/// 10: each call of a staged file is among those into the spool, so one that hangs is reported.
#[test]
fn the_calls_of_staging_are_watched() {
    struct Counted(Arc<Calls>);
    impl Counted {
        fn timed<T>(&self, result: T) -> T {
            thread::sleep(MS);
            assert_eq!(self.0.longer_than(Duration::ZERO).0, 1);
            result
        }
    }
    impl Disk for Counted {
        fn name(&self) -> String {
            String::new()
        }
        fn create(&self, _: &Path) -> io::Result<Box<dyn Unnamed>> {
            self.timed(Err(ErrorKind::Other.into()))
        }
        fn remove(&self, _: &Path) -> io::Result<()> {
            self.timed(Ok(()))
        }
        fn write(&self, _: &mut dyn Unnamed, _: &[u8]) -> io::Result<()> {
            self.timed(Ok(()))
        }
        fn rewind(&self, _: &mut dyn Unnamed) -> io::Result<()> {
            self.timed(Ok(()))
        }
        fn read(&self, _: &mut dyn Unnamed, _: &mut [u8]) -> io::Result<usize> {
            self.timed(Ok(0))
        }
    }
    let calls = Arc::<Calls>::default();
    let counted = Arc::new(Counted(Arc::clone(&calls)));
    let disk = staging_in(&settings(Path::new(".")), counted, calls).disk;
    let mut file = io::Cursor::new(Vec::new());
    assert!(disk.create(Path::new("x")).is_err());
    disk.remove(Path::new("x")).unwrap();
    disk.write(&mut file, b"x").unwrap();
    disk.rewind(&mut file).unwrap();
    assert_eq!(disk.read(&mut file, &mut [0]).unwrap(), 0);
}

/// 15: the sweep runs only behind the lock, so a second start deletes nothing of the one that serves.
#[test]
fn inv_7_a_second_start_sweeps_nothing() {
    let place = Place::new();
    let mut first = place.start("run");
    assert_eq!(first.hand_over(&message(1)), STORED);
    place.put("staging/0123456789abcdef", b"x");
    let mut second = place.start("run");
    assert_eq!(second.end(), Some(1));
    let held = r#""ERROR" "the spool is held by another process""#;
    assert_eq!(second.log(), [OPENING, held]);
    assert_eq!(place.files("staging").len(), 1);
    assert_eq!(first.quit(), Some(0));
}

// Owed since card T15g1, and built with card T15g4.

/// The real store, whose `commit` panics.
struct Panicking(Files);

impl Store for Panicking {
    type Message = <Files as Store>::Message;
    type Writer = <Files as Store>::Writer;

    fn message(&self) -> Self::Message {
        self.0.message()
    }
    fn create(&self, message: Self::Message, header: &VspHeader) -> Result<Self::Writer, Error> {
        self.0.create(message, header)
    }
    fn write(&self, writer: Self::Writer, bytes: &[u8]) -> Result<Self::Writer, Error> {
        self.0.write(writer, bytes)
    }
    fn finish(&self, writer: Self::Writer, edge_sig: &[u8; 64]) -> Result<Self::Message, Error> {
        self.0.finish(writer, edge_sig)
    }
    fn commit(&self, _: Self::Message) -> Result<(), Error> {
        panic!("planned by the test")
    }
    fn has_stopped(&self) -> bool {
        self.0.has_stopped()
    }
}

const PANICS: &str = "T15G4_PANICS";

/// The program of the next test. In any other run it does nothing.
#[test]
fn the_program_that_panics() {
    let Some(root) = std::env::var_os(PANICS) else {
        return;
    };
    let root = PathBuf::from(root);
    inkfold_obs::log_to_stderr("edge-spool").unwrap();
    let socket = || Socket::bind(root.join("s"));
    let store = |spool| Panicking(Files(spool));
    let settings = settings(&root);
    finish(run_with_new(
        settings,
        store,
        PACE,
        socket,
        NoVault,
        pending(),
    ));
}

#[test]
fn a_panic_in_a_call_stops_the_spool_and_ends_the_process() {
    let place = Place::new();
    let log = place.root.join("log");
    let (_, module) = module_path!().split_once("::").unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            &*format!("{module}::the_program_that_panics"),
            "--exact",
            "--nocapture",
        ])
        .env(PANICS, &place.root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let mut program = Program {
        place: &place,
        child,
        log,
    };
    assert_ne!(program.hand_over(&message(1)), STORED);
    assert_eq!(program.end(), Some(1));
    let log = program.log();
    assert!(
        log.iter()
            .any(|line| line.starts_with("\"ERROR\" \"panic\"")),
        "{log:?}"
    );
    assert_eq!(
        log.last().unwrap(),
        "\"ERROR\" \"spool stopped\"",
        "{log:?}"
    );
    assert_eq!(place.files("ready").len(), 0);
}

/// Makes the program `held` log a `refused` line and a line about a call that hangs, has it store, and ends it.
fn refused_and_hung(place: &Place, program: &mut Program<'_>) {
    // One connection more than `settings` allows, both kinds together: the last is refused, with a line.
    let mut open: Vec<_> = (0..=2 * 64).map(|_| program.connect()).collect();
    assert_eq!(open.last_mut().unwrap().read(&mut [0]).unwrap(), 0);
    drop(open);
    // The places come back one by one.
    until("a place", || {
        try_hand_over(program.connect(), &message(1), GUARD).0 == STORED
    });
    place.put("hold", b"commit");
    let held = program.connect();
    let held = thread::spawn(move || hand_over(held, &message(2)));
    until("the held call", || place.is_there("held"));
    // Longer than `SLOW`, after which the line about a call that hangs is logged.
    thread::sleep(SLOW + SLOW / 2);
    place.remove("hold");
    assert_eq!(held.join().unwrap(), STORED);
    assert_eq!(program.hand_over(&message(3)), STORED);
    assert_eq!(program.quit(), Some(0));
}

#[test]
fn the_service_stores_after_a_refused_line_and_a_hang_line() {
    // First with a log that is read: both lines are there.
    let place = Place::new();
    let mut program = place.start("held");
    refused_and_hung(&place, &mut program);
    let log = program.log();
    for start in [
        "\"WARN\" \"refused\"",
        "\"ERROR\" \"calls into the spool hang\"",
    ] {
        assert!(log.iter().any(|line| line.starts_with(start)), "{log:?}");
    }

    // Then the same with a standard error that nobody reads.
    let place = Place::new();
    let (pipe, full) = full_pipe();
    let mut program = place.start_into("held", PathBuf::new(), full);
    refused_and_hung(&place, &mut program);
    is_still_full(pipe);
}

/// Card T15k, tests 1 and 13: the real `run`, from the frame on the link to the file, and every line that this
/// writes (INV-7). The log check of [`Program::log`] is that of every test here.
#[test]
fn inv_7_a_directory_of_the_vault_is_stored_and_its_lines_hold_names_and_versions_only() {
    let place = Place::new();
    let vault = Listening::new(&place);
    let mut program = place.start("run");
    let mut edge = vault.link();
    let file = place.root.join("routes/directory");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let bytes = container(says(now));
    let lines = |program: &Program<'_>| -> Vec<String> {
        let all = program.log().into_iter();
        all.filter(|line| line.contains("directory")).collect()
    };
    let mut say = |signed: &[u8], count: usize| {
        let began = Instant::now();
        edge.say(VaultToEdge::Directory(Directory { signed }));
        until("its line", || lines(&program).len() >= count);
        began.elapsed()
    };

    let took = say(&bytes, 1);
    assert_eq!(fs::read(&file).unwrap(), bytes);
    let stored = fs::metadata(&file).unwrap();
    assert_eq!(stored.mode() & 0o7777, 0o644);
    // The same again, which has no line: the one behind it has, and the file is as it was.
    edge.say(VaultToEdge::Directory(Directory { signed: &bytes }));
    let mut say = |signed: &[u8], count: usize| {
        edge.say(VaultToEdge::Directory(Directory { signed }));
        until("its line", || lines(&program).len() >= count);
    };
    say(&container(says(now - 1)), 2);
    assert_eq!(fs::metadata(&file).unwrap().ino(), stored.ino());
    say(b"rubbish", 3);
    fs::create_dir(place.root.join("routes/directory.new")).unwrap();
    say(&container(says(now + 1)), 4);
    assert_eq!(fs::read(&file).unwrap(), bytes);
    println!("from the frame to the line of the first: {took:?}");

    assert_eq!(program.quit(), Some(0));
    let expected = [
        format!(r#""INFO" "a directory is taken" version="{now}""#),
        format!(
            r#""ERROR" "a directory is refused" refusal="Older" version="{}" left_out="0""#,
            now - 1
        ),
        r#""ERROR" "a directory is refused" refusal="WrongLabel" left_out="0""#.to_owned(),
        format!(
            r#""ERROR" "a directory is not safely stored" refusal="WriteFailed" version="{}" left_out="0""#,
            now + 1
        ),
    ];
    assert_eq!(lines(&program), expected);
    let log = fs::read_to_string(&program.log).unwrap().to_lowercase();
    // `dir_key`, the row, the account and the domain of the test's Directory.
    for marked in ["0d0d0d", "13, 13", "b1b1b1", "a0a0a0", "example.org"] {
        assert!(!log.contains(marked), "{marked}");
    }
}

/// Card T15m, tests 9, 11 and 15 over the real `run`: each frame of a `KeyBundle` goes to its file or to one line,
/// the link stays through every refusal and failed write, and no line has an account, a key or a version (INV-7).
#[test]
fn inv_7_a_key_bundle_is_stored_and_no_refusal_closes_the_link() {
    let place = Place::new();
    place.put("pins", b"");
    let folder = place.root.join("keys");
    let stale = folder.join("c3".repeat(16));
    fs::write(&stale, "no pin").unwrap();
    fs::write(folder.join("new"), "left").unwrap();
    let vault = Listening::new(&place);
    let mut program = place.start("run");
    let mut edge = vault.link();
    // Gone before the link is opened.
    assert!(!stale.exists() && !folder.join("new").exists());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let new = |version, expires| {
        bundle(BundleSays {
            expires,
            ..bundle_says(ANN, version)
        })
    };
    let first = new(7_777_777, now + 30 * 86_400);
    let file = folder.join(ANN.name());
    let lines = |program: &Program<'_>| -> Vec<String> {
        let all = program.log().into_iter();
        all.filter(|line| line.contains("keys of an account"))
            .collect()
    };
    let mut say = |signed: &[u8], count: usize| {
        edge.say(VaultToEdge::KeyBundle(KeyBundle { signed }));
        until("its line", || lines(&program).len() >= count);
    };
    // The look at the start: nothing is there for the pin.
    until("the look", || !lines(&program).is_empty());
    say(&first, 1);
    until("the file", || {
        fs::read(&file).is_ok_and(|held| held == first)
    });
    say(b"rubbish", 2);
    say(&new(7_777_776, now + 30 * 86_400), 3);
    fs::create_dir(folder.join("new")).unwrap();
    say(&new(7_777_778, now + 30 * 86_400), 4);
    fs::remove_dir(folder.join("new")).unwrap();
    // The folder loses its rights while the program runs.
    fs::set_permissions(&folder, Permissions::from_mode(0o000)).unwrap();
    say(&new(7_777_779, now - 1), 5);
    fs::set_permissions(&folder, Permissions::from_mode(0o710)).unwrap();
    assert_eq!(fs::read(&file).unwrap(), first);
    // Mail goes on over the same connection.
    assert_eq!(program.hand_over(&message(1)), STORED);
    edge.frame();
    assert_eq!(program.quit(), Some(0));
    let line = |rest: &str| format!(r#""ERROR" "the keys of an account need a look" {rest}"#);
    let expected = [
        line(r#"cause="Missing" pin="0" config_version="41""#),
        line(r#"cause="Malformed" config_version="41""#),
        line(r#"cause="LowerVersion" pin="0" config_version="41""#),
        line(r#"cause="WriteFailed" pin="0" config_version="41""#),
        line(r#"cause="Damaged" pin="0" config_version="41""#),
    ];
    assert_eq!(lines(&program), expected);
    let log = fs::read_to_string(&program.log).unwrap().to_lowercase();
    // The account, the key and the versions.
    let aik = u32::from_be_bytes(*ANN.pin().aik.first_chunk().unwrap());
    let aik = format!("{aik:08x}");
    for marked in ["a1a1", "161, 161", &aik, "777777"] {
        assert!(!log.contains(marked), "{marked}");
    }
}

/// Card T15m, test 14, without root: with a folder of the keys that is not as it must be, nothing is served, and it
/// is not repaired.
#[test]
fn a_folder_of_the_keys_that_is_not_as_it_must_be_ends_the_start() {
    let place = Place::new();
    let folder = place.root.join("keys");
    fs::write(folder.join("c3".repeat(16)), "no pin").unwrap();
    fs::set_permissions(&folder, Permissions::from_mode(0o750)).unwrap();
    let mut program = place.start("run");
    assert_eq!(program.end(), Some(1));
    let last = program.log().pop().unwrap();
    assert_eq!(
        last,
        r#""ERROR" "the folder of the keys is not as it must be""#
    );
    assert_eq!(fs::metadata(&folder).unwrap().mode() & 0o7777, 0o750);
    assert_eq!(place.files("keys").len(), 1);
}

/// Card T15k, test 8: with a folder that is not as it must be, nothing is served.
#[test]
fn a_folder_of_the_directory_that_is_not_as_it_must_be_ends_the_start() {
    let place = Place::new();
    let routes = place.root.join("routes");
    fs::set_permissions(&routes, Permissions::from_mode(0o750)).unwrap();
    let mut program = place.start("run");
    assert_eq!(program.end(), Some(1));
    let last = program.log().pop().unwrap();
    assert_eq!(
        last,
        r#""ERROR" "the folder of the directory is not as it must be""#
    );
    assert!(!place.is_there("s"), "it has listened");
    assert_eq!(fs::metadata(&routes).unwrap().mode() & 0o7777, 0o750);
}

const TAKEN_PANICS: &str = "T15K_TAKEN_PANICS";

/// Standard error, which panics at the line of a taken Directory. The worker writes it, in its own step.
struct PanicsAtTaken;

impl Write for PanicsAtTaken {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let line = String::from_utf8_lossy(bytes);
        assert!(
            !line.contains("a directory is taken"),
            "planned by the test"
        );
        io::stderr().write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

/// What [`a_step_of_the_directory_that_panics_stops_the_spool_and_ends_the_process`] starts.
#[test]
fn the_program_whose_directory_step_panics() {
    let Some(root) = std::env::var_os(TAKEN_PANICS).map(PathBuf::from) else {
        return;
    };
    inkfold_obs::log_to("edge-spool", PanicsAtTaken).unwrap();
    let socket = || Socket::bind(root.join("s"));
    finish(run_new(
        settings(&root),
        socket,
        Vault(root.clone()),
        pending(),
    ));
}

#[test]
fn a_step_of_the_directory_that_panics_stops_the_spool_and_ends_the_process() {
    let place = Place::new();
    let vault = Listening::new(&place);
    let log = place.root.join("log");
    let (_, module) = module_path!().split_once("::").unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            &*format!("{module}::the_program_whose_directory_step_panics"),
            "--exact",
            "--nocapture",
        ])
        .env(TAKEN_PANICS, &place.root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let mut program = Program {
        place: &place,
        child,
        log,
    };
    let mut edge = vault.link();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    edge.say(VaultToEdge::Directory(Directory {
        signed: &container(says(now)),
    }));
    assert_eq!(program.end(), Some(1));
    // The panic has lines of its own, so not `Program::log`.
    let log = fs::read_to_string(&program.log).unwrap();
    assert!(log.contains("planned by the test"), "{log}");
    assert!(log.contains(r#"message="spool stopped""#), "{log}");
}
