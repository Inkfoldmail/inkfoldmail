//! The tests of SCR-075, 1 to 5, for this process, as SCR-102 has them. What confines itself cannot go back, so [`the_program`] is
//! this test program once more, started by a test for one thing.
//!
//! **A call that is not on the list ends that program with `SIGSYS`,** and every test here fails then, unless it is
//! about that end. The message has the kernel's own line on it, with the number of the call, where `sudo` may read it.

use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{env, thread};

use landlock::{ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr};
use seccompiler::SeccompAction;

use crate::sandbox::linux::{self, FLOOR};
use crate::sandbox::{Abi, Refused, View};

mod attempts;
mod keys;
mod starts;
mod work;

const ROUTES: &str = "routes";
/// Beside `routes` in the view (card T33c). Not one of [`ALL`], whose places the tests of one missing place take.
const KEYS: &str = "keys";
const SPOOL: &str = "spool-smtpd";
const KEYD: &str = "keyd-smtpd";
/// The view.
const ALL: [&str; 3] = [ROUTES, SPOOL, KEYD];
/// Beside the view.
const OUTSIDE: &str = "outside";
/// The current directory of the program, beside the view too.
const HERE: &str = "here";

/// What the program does.
const DOES: &str = "T28C_DOES";
/// The root of its [`Place`].
const PLACE: &str = "T28C_PLACE";
/// It does not confine itself.
const FREE: &str = "T28C_FREE";
/// With this, a call that is not on the list is allowed, and the kernel logs it. Landlock then stands alone.
const TRACE: &str = "T28C_TRACE";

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
        "the key bundles" => keys::check_confined(&root),
        "the lines of the versions" => starts::log_each_version(),
        "a start behind a wall" => starts::behind_a_wall(&root),
        attempt => attempts::try_it(attempt, &root),
    }
}

/// Confines the program as its environment says.
fn confine(root: &Path, dns_port: u16) -> Option<Abi> {
    if env::var_os(FREE).is_some() {
        return None;
    }
    let unlisted = if env::var_os(TRACE).is_some() {
        SeccompAction::Log
    } else {
        SeccompAction::KillProcess
    };
    Some(confine_with(root, ALL, dns_port, unlisted).unwrap())
}

/// As `edge-smtpd` does it, but for the count of threads: the harness has a second one. `one_thread.rs` has none.
fn confine_with(
    root: &Path,
    places: [&str; 3],
    dns_port: u16,
    unlisted: SeccompAction,
) -> Result<Abi, Refused> {
    let [routes, spool, keyd] = places.map(|place| root.join(place));
    let bundles = root.join(KEYS);
    let view = View {
        read_only: &[&routes, &bundles],
        calls: [&spool, &keyd],
        dns_port,
    };
    linux::confine(&view, unlisted)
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

/// The places of the view, and `outside` and `here`, each with a file `file` in it. In `/tmp`, for INV-1.
struct Place(PathBuf);

impl Place {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let place = Self(format!("/tmp/t28c-{}-{number}", std::process::id()).into());
        fs::create_dir(&place.0).unwrap();
        for directory in [ROUTES, KEYS, SPOOL, KEYD, OUTSIDE, HERE] {
            fs::create_dir(place.0.join(directory)).unwrap();
            fs::write(place.0.join(directory).join("file"), directory).unwrap();
        }
        place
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
            .current_dir(self.root().join(HERE))
            .stdin(Stdio::null());
        command
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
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
