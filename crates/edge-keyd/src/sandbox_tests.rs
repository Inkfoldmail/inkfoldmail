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
use std::process::{Command, ExitStatus, Output, Stdio};
use std::{env, thread};

use landlock::{ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr};
use seccompiler::SeccompAction;

use crate::sandbox::linux::{self, FLOOR};
use crate::sandbox::{Abi, Refused, View};
use crate::socket::PLACES;
use crate::socket::tests::{Edge, Running, until};

mod attempts;
mod starts;
mod work;

/// What the program does.
const DOES: &str = "T28B_DOES";
/// The root of its [`Place`].
const PLACE: &str = "T28B_PLACE";
/// It does not confine itself.
const FREE: &str = "T28B_FREE";
/// With this, a call that is not on the list is allowed, and the kernel logs it. Landlock then stands alone.
const TRACE: &str = "T28B_TRACE";

/// What a test starts. In any other run it does nothing.
#[test]
fn the_program() {
    let Ok(does) = env::var(DOES) else {
        return;
    };
    let root = PathBuf::from(env::var_os(PLACE).unwrap());
    match &*does {
        "the version" => println!("\nresult: {}", kernel()),
        "the daemon" => work::daemon(&root),
        "the lines of the versions" => starts::log_each_version(),
        "a start behind a wall" => starts::behind_a_wall(&root),
        attempt => attempts::try_it(attempt, &root),
    }
}

/// Confines the program as its environment says.
fn confine(root: &Path) -> Option<Abi> {
    if env::var_os(FREE).is_some() {
        return None;
    }
    let unlisted = if env::var_os(TRACE).is_some() {
        SeccompAction::Log
    } else {
        SeccompAction::KillProcess
    };
    let [smtpd, out, spool] = directories(root);
    let view = View {
        sockets: [&smtpd, &out, &spool],
    };
    Some(linux::confine(&view, unlisted).unwrap())
}

/// As `edge-keyd` does it, but for the count of threads: the harness has a second one. `one_thread.rs` has
/// none.
fn confine_as_it_is(sockets: &[PathBuf; 3]) -> Result<Abi, Refused> {
    let [smtpd, out, spool] = sockets;
    let view = View {
        sockets: [smtpd, out, spool],
    };
    linux::confine(&view, SeccompAction::KillProcess)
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

/// The parent of the directories, as [`Edge`] names it.
fn run(root: &Path) -> PathBuf {
    root.join("r")
}

/// The view of the daemon.
fn directories(root: &Path) -> [PathBuf; 3] {
    PLACES.map(|place| run(root).join(place.directory))
}

fn outside(root: &Path) -> PathBuf {
    root.join("outside")
}

// The test's side.

/// The three directories, and `outside`, with a file in it.
struct Place(Edge);

impl Place {
    fn new() -> Self {
        let edge = Edge::new();
        fs::create_dir(outside(&edge.root)).unwrap();
        fs::write(outside(&edge.root).join("file"), "outside").unwrap();
        Self(edge)
    }

    fn root(&self) -> &Path {
        &self.0.root
    }

    fn sockets(&self) -> [PathBuf; 3] {
        directories(self.root()).map(|directory| directory.join("socket"))
    }

    /// Owner and group of everything here.
    fn ids(&self) -> (u32, u32) {
        let made = fs::metadata(self.root()).unwrap();
        (made.uid(), made.gid())
    }

    /// This test program, as [`the_program`].
    fn program(&self, does: &str) -> Command {
        let (_, module) = module_path!().split_once("::").unwrap();
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .args([&*format!("{module}::the_program"), "--exact", "--nocapture"])
            .env(DOES, does)
            .env(PLACE, self.root())
            .stdin(Stdio::null());
        command
    }
}

fn still_runs(daemon: &mut Running) {
    if let Some(status) = daemon.child.try_wait().unwrap() {
        panic!("it ended: {}\n{}", why(status), daemon.log());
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
