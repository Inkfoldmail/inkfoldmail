//! The tests of SCR-075, 1, 3, 4 and 5, for this process. What confines itself cannot go back, so [`the_program`] is
//! this test program once more, started by a test for one thing.
//!
//! **A call that is not on the list ends that program with `SIGSYS`,** and every test here fails then, unless it is
//! about that end. The message has the kernel's own line on it, with the number of the call, where `sudo` may read it.

use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};
use std::{env, thread};

use landlock::{
    ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
};
use seccompiler::SeccompAction;

use super::linux::{self, FLOOR};
use super::{Abi, Refused, View};

mod attempts;
mod starts;
mod work;

/// Longer than anything here takes. No test waits for it to pass.
const GUARD: Duration = Duration::from_secs(120);

/// What the program does.
const DOES: &str = "T28A_DOES";
/// The root of its [`Place`].
const PLACE: &str = "T28A_PLACE";
/// The port of the vault.
const PORT: &str = "T28A_PORT";
/// It does not confine itself.
const FREE: &str = "T28A_FREE";
/// Its view has the directory of `edge-keyd`.
const KEYD: &str = "T28A_KEYD";
/// It may write in `outside` as in the spool, but for the right to move files between directories.
const WRITABLE: &str = "T28A_WRITABLE";
/// With this, a call that is not on the list is allowed, and the kernel logs it. For whoever changes the list.
const TRACE: &str = "T28A_TRACE";

fn until(what: &str, mut met: impl FnMut() -> bool) {
    let began = Instant::now();
    while !met() {
        assert!(began.elapsed() < GUARD, "{what} does not come");
        thread::sleep(Duration::from_millis(1));
    }
}

/// What a test starts. In any other run it does nothing.
#[test]
fn the_program() {
    let Ok(does) = env::var(DOES) else {
        return;
    };
    let place = Place(env::var_os(PLACE).unwrap().into());
    match &*does {
        "the version" => println!("\nresult: {}", kernel()),
        "the service" => work::service(&place),
        "the link" => work::link(&place),
        "a start behind a wall" => starts::behind_a_wall(&place),
        attempt => attempts::try_it(attempt, &place),
    }
    // The directory is the test's.
    std::mem::forget(place);
}

/// Confines the program as its environment says.
fn confine(place: &Place) -> Option<Abi> {
    if env::var_os(FREE).is_some() {
        return None;
    }
    let keyd = place.keyd();
    let view = View {
        spool: &place.spool(),
        socket: &place.socket(),
        keyd: env::var_os(KEYD).is_some().then_some(&*keyd),
        vault_port: port(),
    };
    if env::var_os(WRITABLE).is_some() {
        let outside = PathFd::new(place.outside()).unwrap();
        let rule = PathBeneath::new(outside, linux::SPOOL & !AccessFs::Refer);
        let rules = linux::rules(&view).unwrap().add_rule(rule).unwrap();
        return Some(linux::enforce(rules, SeccompAction::KillProcess).unwrap());
    }
    Some(if env::var_os(TRACE).is_some() {
        linux::confine(&view, SeccompAction::Log).unwrap()
    } else {
        super::confine(&view).unwrap()
    })
}

fn port() -> u16 {
    env::var(PORT).map_or(1, |port| port.parse().unwrap())
}

/// The version of Landlock that the kernel has, without the code under test. It confines the thread that asks.
fn kernel() -> i32 {
    let all = Ruleset::default().handle_access(AccessFs::from_all(ABI::V1));
    let any = all.unwrap().create().unwrap();
    let status = any.no_new_privs(true).restrict_self().unwrap();
    match status.landlock {
        landlock::LandlockStatus::Available { effective_abi, .. } => effective_abi as i32,
        other => panic!("the kernel of this test has no Landlock: {other:?}"),
    }
}

// The test's side.

/// `spool`, the directory `d` of its socket, `keyd`, that of `edge-keyd`, and `outside`, with a file in it.
struct Place(PathBuf);

impl Place {
    fn new() -> Self {
        Self::within(&env::temp_dir())
    }

    fn within(parent: &Path) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = loop {
            let number = NEXT.fetch_add(1, SeqCst);
            let root = parent.join(format!("t28a-{}-{number}", std::process::id()));
            match fs::create_dir(&root) {
                // A process with the same id was killed and left it.
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                made => {
                    made.unwrap();
                    break root;
                }
            }
        };
        for directory in ["spool", "spool/tmp", "spool/ready", "d", "keyd", "outside"] {
            fs::create_dir(root.join(directory)).unwrap();
        }
        fs::set_permissions(root.join("d"), Permissions::from_mode(0o710)).unwrap();
        fs::write(root.join("outside/file"), "outside").unwrap();
        Self(root)
    }

    fn spool(&self) -> PathBuf {
        self.0.join("spool")
    }

    fn socket(&self) -> PathBuf {
        self.0.join("d")
    }

    fn keyd(&self) -> PathBuf {
        self.0.join("keyd")
    }

    fn outside(&self) -> PathBuf {
        self.0.join("outside")
    }

    fn count(&self, directory: &str) -> usize {
        fs::read_dir(self.spool().join(directory)).unwrap().count()
    }

    /// Owner and group of everything here.
    fn ids(&self) -> (u32, u32) {
        let made = fs::metadata(&self.0).unwrap();
        (made.uid(), made.gid())
    }

    /// This test program, as [`the_program`].
    fn program(&self, does: &str) -> Command {
        let (_, module) = module_path!().split_once("::").unwrap();
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .args([&*format!("{module}::the_program"), "--exact", "--nocapture"])
            .env(DOES, does)
            .env(PLACE, &self.0)
            .stdin(Stdio::null());
        command
    }

    /// Starts it, with its log in a file.
    fn start(&self, command: &mut Command) -> Daemon {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let log = self.0.join(format!("log-{}", NEXT.fetch_add(1, SeqCst)));
        let command = command.stdout(Stdio::null());
        let child = command.stderr(File::create(&log).unwrap()).spawn().unwrap();
        Daemon { child, log }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

struct Daemon {
    child: Child,
    log: PathBuf,
}

impl Daemon {
    fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap()
    }

    fn still_runs(&mut self) {
        if let Some(status) = self.child.try_wait().unwrap() {
            panic!("it ended: {}\n{}", why(status), self.log());
        }
    }

    fn kill(&mut self) {
        self.still_runs();
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn was_ended_by_the_filter(status: ExitStatus) -> bool {
    status.signal() == Some(libc::SIGSYS)
}

/// How a program ended, for a message.
fn why(status: ExitStatus) -> String {
    if !was_ended_by_the_filter(status) {
        return status.to_string();
    }
    let kernel = Command::new("sudo").args(["-n", "dmesg"]).output();
    let kernel = kernel.map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
    let kernel = kernel.unwrap_or_default();
    // `syscall=` in it is the number.
    let line = kernel.lines().rfind(|line| line.contains("type=1326"));
    let line = line.unwrap_or("the kernel's log cannot be read here");
    format!("a call that is not on the list: {line}")
}

/// What the program says behind `result: `.
fn result(output: &Output) -> String {
    let said = String::from_utf8_lossy(&output.stdout);
    let line = said.lines().find_map(|line| line.strip_prefix("result: "));
    let line = line.map(ToOwned::to_owned);
    match line {
        Some(line) if output.status.success() => line,
        _ => panic!("{}\n{output:?}", why(output.status)),
    }
}

/// The version of the running kernel.
fn abi() -> i32 {
    let output = Place::new().program("the version").output().unwrap();
    result(&output).parse().unwrap()
}
