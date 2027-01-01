//! The tests of SCR-075, 1, 3 and 5, and of cards T28e1 and T28e2, for this process. What confines itself cannot go
//! back, so [`the_program`] is this test program once more, started by a test for one thing. The work of the process
//! itself (the start, the databases, the health socket, the link) runs confined in the tests of `start`.
//!
//! **A call that is not on the list ends that program with `SIGSYS`,** and every test here fails then, unless it is
//! about that end.

use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{env, thread};

use landlock::{ABI, Access, AccessFs, BitFlags, Ruleset, RulesetAttr, RulesetCreatedAttr};
use seccompiler::SeccompAction;

use crate::sandbox::linux::{self, FLOOR};
use crate::sandbox::{Abi, View};

mod attempts;
mod login;
mod starts;

/// What the program does.
const DOES: &str = "T28E_DOES";
/// The root of its [`Place`].
const PLACE: &str = "T28E_PLACE";
/// It does not confine itself.
pub const FREE: &str = "T28E_FREE";
/// With this, a call that is not on the list is allowed, and the kernel logs it. Landlock then stands alone.
pub const TRACE: &str = "T28E_TRACE";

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
        "a start that is refused" => starts::refusal(&root),
        "the login folder" => login::try_the_login_folder(&root),
        "a hard link of the login database" => login::hard_link(&root),
        "the accounts of the pool" => attempts::every_account(&root),
        "the health socket" => attempts::health_socket(&root),
        attempt => attempts::try_it(attempt, &root),
    }
}

/// Confines the program as its environment says, as `vault-core` does it but for the count of threads and the look at
/// the login folder: the harness has a second thread. `one_thread.rs` has none.
pub fn confine(view: &View<'_>) -> Option<Abi> {
    confine_with(view, linux::ACCOUNTS)
}

fn confine_with(view: &View<'_>, accounts: BitFlags<AccessFs>) -> Option<Abi> {
    if env::var_os(FREE).is_some() {
        return None;
    }
    let unlisted = if env::var_os(TRACE).is_some() {
        SeccompAction::Log
    } else {
        SeccompAction::KillProcess
    };
    Some(linux::confine(view, accounts, unlisted).unwrap())
}

/// The version of Landlock that the kernel has, without the code under test. It confines the thread that asks.
pub fn kernel() -> i32 {
    let all = Ruleset::default().handle_access(AccessFs::from_all(ABI::V1));
    let any = all.unwrap().create().unwrap();
    let status = any.no_new_privs(true).restrict_self().unwrap();
    match status.landlock {
        landlock::LandlockStatus::Available { effective_abi, .. } => effective_abi as i32,
        other => panic!("the kernel of this test has no Landlock: {other:?}"),
    }
}

// The test's side.

/// A vault: `data` with `accounts` and `snapshots`, `run` for the health socket, `auth-core` for the socket of
/// `vault-auth`, and a file `outside`.
pub struct Place(pub PathBuf);

impl Place {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let place = Self(format!("/tmp/t28e-{}-{number}", std::process::id()).into());
        for folder in [
            "",
            "data",
            "data/accounts",
            "data/snapshots",
            "run",
            "auth-core",
        ] {
            fs::create_dir(place.0.join(folder)).unwrap();
        }
        // The root of a test is for the other UIDs to walk through.
        fs::set_permissions(&place.0, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(place.0.join("outside"), "a file").unwrap();
        place
    }

    pub fn root(&self) -> &Path {
        &self.0
    }

    /// This test program, as [`the_program`].
    pub fn program(&self, does: &str) -> Command {
        self.copy(&env::current_exe().unwrap(), does)
    }

    pub fn copy(&self, program: &Path, does: &str) -> Command {
        let (_, module) = module_path!().split_once("::").unwrap();
        let mut command = Command::new(program);
        command
            .args([&*format!("{module}::the_program"), "--exact", "--nocapture"])
            .env(DOES, does)
            .env(PLACE, self.root())
            .current_dir(self.root())
            .stdin(Stdio::null());
        command
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

pub fn was_ended_by_the_filter(status: ExitStatus) -> bool {
    status.signal() == Some(libc::SIGSYS)
}

/// What the program says behind `result: `.
pub fn result(output: &Output) -> String {
    let said = String::from_utf8_lossy(&output.stdout);
    let line = said.lines().find_map(|line| line.strip_prefix("result: "));
    let line = line.map(ToOwned::to_owned);
    match line {
        Some(line) if output.status.success() => line,
        _ => panic!("{}\n{output:?}", output.status),
    }
}

/// The version of the running kernel.
pub fn abi() -> i32 {
    let output = Place::new().program("the version").output().unwrap();
    result(&output).parse().unwrap()
}
