//! The sandbox of `vault-core` (cards T28e1 and T28e2; SCR-075, SCR-099, SCR-102, SCR-104): Landlock keeps it to the
//! data directory, the directory of its health socket, the socket of `vault-auth` and the ports of the link and of
//! clients (card T28e3), and seccomp limits what it asks of the kernel. A copy of that of `edge-gate`, as SCR-075, decision 3, has it; `plan/status/T28e1.md` says what differs.
#![cfg_attr(
    not(target_os = "linux"),
    expect(dead_code, reason = "off Linux it only refuses")
)]

use std::io::{Write, stderr};
use std::panic::PanicHookInfo;
use std::path::Path;
use std::sync::OnceLock;

use inkfold_obs::{info, warn};

/// What the process may reach. Every path has to exist, or [`confine`] refuses; the two below `data` too.
#[derive(Clone, Copy)]
pub struct View<'a> {
    /// The vault's `/data`: files are read, written, made and removed everywhere below it. Folders are made and removed
    /// below `accounts` and `snapshots` only, and files move between folders below `accounts` only.
    pub data: &'a Path,
    /// The directory of the health socket.
    pub health: &'a Path,
    /// The port of `link.vault`, which may be bound.
    pub link_port: u16,
    /// The directory of the socket of `vault-auth`, which alone is connected to.
    pub auth: &'a Path,
    /// The port of `client.listen`, which may be bound too. `None` if no client is served: public mode, or no key.
    pub client_port: Option<u16>,
}

/// The version of Landlock that the kernel has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Abi(pub i32);

impl Abi {
    /// Logs the version and what is open to this process below a later one. Every other right that a version lacks is
    /// covered by the filter: it has no call that truncates by a path or signals.
    pub fn log(self) {
        let abi = self.0;
        match abi {
            ..=3 => warn!(
                "landlock does not enforce: tcp ports, abstract sockets, unix sockets by path",
                abi = abi
            ),
            4..=5 => warn!(
                "landlock does not enforce: abstract sockets, unix sockets by path",
                abi = abi
            ),
            6..=8 => warn!("landlock does not enforce: unix sockets by path", abi = abi),
            9.. => info!("landlock enforces the whole view", abi = abi),
        }
    }
}

static IN_FORCE: OnceLock<Abi> = OnceLock::new();

/// The line of [`Abi::log`] for the sandbox that is in force, for the first lines of the log, which starts after
/// [`confine`]. Says nothing if none is.
pub fn log_in_force() {
    if let Some(abi) = IN_FORCE.get() {
        abi.log();
    }
}

/// Why the process must not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    SecondThread,
    LoginFolder,
    NoLandlock,
    NotInForce,
    PathMissing,
    NoFilter,
}

impl Refused {
    /// What `inkfold_obs::refuse` writes behind its own words (SCR-074, step 4).
    pub const fn line(self) -> &'static str {
        match self {
            Self::SecondThread => "/proc does not show a process with one thread",
            Self::LoginFolder => {
                "there is something at /data/auth: the login records belong in /auth, outside /data"
            }
            Self::NoLandlock => "this needs Landlock ABI 2 (Linux 5.19)",
            Self::NotInForce => "Landlock is not in force",
            Self::PathMissing => "a path of the sandbox is missing",
            Self::NoFilter => "the kernel refuses the filter of system calls",
        }
    }
}

/// Confines the process for ever. With more than one thread it refuses, because Landlock takes in the others only from
/// ABI 8 on; and with anything at `data/auth`, which the rule on `data` would reach (SCR-104, change 6). After a refusal
/// the process has to end: it can be confined in part.
///
/// It also changes the panic hook, for the time until the log starts and brings its own.
#[cfg(target_os = "linux")]
pub fn confine(view: &View<'_>) -> Result<Abi, Refused> {
    if !linux::one_thread(std::fs::read_to_string("/proc/self/status")) {
        return Err(Refused::SecondThread);
    }
    // A link is not followed, and nothing is opened.
    let found = std::fs::symlink_metadata(view.data.join("auth"));
    if !login_folder_absent(found.err().and_then(|error| error.raw_os_error())) {
        return Err(Refused::LoginFolder);
    }
    std::panic::set_hook(Box::new(write_panic));
    linux::confine(
        view,
        linux::ACCOUNTS,
        seccompiler::SeccompAction::KillProcess,
    )
}

#[cfg(not(target_os = "linux"))]
pub fn confine(_view: &View<'_>) -> Result<Abi, Refused> {
    Err(Refused::NoLandlock)
}

/// Whether the answer to the `lstat` of the login folder says that it is not there, by the number of its error. `None`
/// is no error: something is there.
#[cfg(target_os = "linux")]
pub fn login_folder_absent(error: Option<i32>) -> bool {
    error == Some(libc::ENOENT)
}

/// The place alone. Not the message, as in the hook of `inkfold-obs`: the configuration has been read by now (INV-7).
/// And never a backtrace, whatever `RUST_BACKTRACE` says: the filter ends a process that makes one.
fn write_panic(panic: &PanicHookInfo<'_>) {
    // A panic in here would abort, so an error is dropped.
    if let Some(place) = panic.location() {
        writeln!(stderr(), "panicked at {place}").ok();
    }
}

// `linux::confine` goes past the count of threads and the check of the login folder, so `main` must not reach it. The
// tests beside this module do.
#[cfg(all(target_os = "linux", not(test)))]
mod linux;
#[cfg(all(target_os = "linux", test))]
pub mod linux;

#[cfg(all(test, not(target_os = "linux")))]
#[test]
fn without_linux_nothing_starts() {
    let here = Path::new("/");
    let view = View {
        data: here,
        health: here,
        link_port: 1,
        auth: here,
        client_port: None,
    };
    assert_eq!(confine(&view), Err(Refused::NoLandlock));
}
