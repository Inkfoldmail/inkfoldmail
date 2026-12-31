//! The tests of SCR-075, 1 and 5, and of SCR-099, 1, for this process. What confines itself cannot go back, so
//! [`the_program`] is this test program once more, started by a test for one thing. The real work, confined, is in
//! `sandbox_tests/tests.rs`, which is a module of `answers::tests`.
//!
//! **A call that is not on the list ends that program with `SIGSYS`,** and every test here fails then, unless it is
//! about that end.

use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::{env, thread};

use landlock::{ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr};
use seccompiler::SeccompAction;

use crate::sandbox::linux::{self, FLOOR};
use crate::sandbox::{Abi, Refused, View};

mod attempts;
mod starts;

/// What the program does.
const DOES: &str = "T28D_DOES";
/// The root of its [`Place`].
const PLACE: &str = "T28D_PLACE";
/// It does not confine itself.
const FREE: &str = "T28D_FREE";
/// With this, a call that is not on the list is allowed, and the kernel logs it. Landlock then stands alone.
const TRACE: &str = "T28D_TRACE";

/// What a test starts. In any other run it does nothing.
#[test]
fn the_program() {
    let Ok(does) = env::var(DOES) else {
        return;
    };
    let root = PathBuf::from(env::var_os(PLACE).unwrap());
    match &*does {
        "the version" => println!("\nresult: {}", kernel()),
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
    let (folder, socket) = (folder(root), socket(root));
    let view = View {
        folder: &folder,
        socket: &socket,
    };
    Some(linux::confine(&view, unlisted).unwrap())
}

/// As `vault-auth` does it, but for the count of threads: the harness has a second one. `one_thread.rs` has none.
fn confine_as_it_is(folder: &Path, socket: &Path) -> Result<Abi, Refused> {
    let view = View { folder, socket };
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

/// The folder of the login database, `/auth` on a host.
fn folder(root: &Path) -> PathBuf {
    root.join("auth")
}

/// The directory of the socket, in its parent as on a host.
fn socket(root: &Path) -> PathBuf {
    root.join("run/auth-core")
}

/// The folder of `vault-core`, `/data` on a host.
fn data(root: &Path) -> PathBuf {
    root.join("data")
}

fn outside(root: &Path) -> PathBuf {
    root.join("outside")
}

// The test's side.

/// The view's two directories, `/data` with what lies there, and `outside`, with a file in it.
struct Place(PathBuf);

impl Place {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!("t28d-{}-{}", std::process::id(), NEXT.fetch_add(1, SeqCst));
        let root = env::temp_dir().join(name);
        // A process with the same id may have been killed and have left it.
        fs::remove_dir_all(&root).ok();
        for directory in [
            folder(&root),
            socket(&root),
            data(&root).join("accounts"),
            outside(&root),
        ] {
            fs::create_dir_all(directory).unwrap();
        }
        fs::write(data(&root).join("system.db"), "system").unwrap();
        fs::write(outside(&root).join("file"), "outside").unwrap();
        Self(root)
    }

    fn root(&self) -> &Path {
        &self.0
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

fn was_ended_by_the_filter(status: ExitStatus) -> bool {
    status.signal() == Some(libc::SIGSYS)
}

/// How a program ended, for a message. The kernel's line about a call is not read here.
fn why(status: ExitStatus) -> String {
    if was_ended_by_the_filter(status) {
        "a call that is not on the list".to_owned()
    } else {
        status.to_string()
    }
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

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}
