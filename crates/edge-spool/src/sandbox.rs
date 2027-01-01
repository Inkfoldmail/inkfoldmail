//! The sandbox of `edge-spool` (card T28a; SCR-075): Landlock limits what it reaches, seccomp what it asks of the
//! kernel. The pattern for the other processes: `plan/status/T28a.md` and
//! `plan/status/T28a2.md` say what each of them changes.
#![cfg_attr(
    not(target_os = "linux"),
    expect(dead_code, reason = "card T15g4 calls it; off Linux it only refuses")
)]

use std::io::{Write, stderr};
use std::panic::PanicHookInfo;
use std::path::Path;

use inkfold_obs::{info, warn};

/// What the process may reach. Every path has to exist, or [`confine`] refuses.
#[derive(Clone, Copy)]
pub struct View<'a> {
    /// The root of the spool, with `tmp` and `ready` in it.
    pub spool: &'a Path,
    /// The directory of the Directory, `/var/lib/inkfoldmail/routes` (SCR-088).
    pub routes: &'a Path,
    /// The folder of the accounts' keys, `/var/lib/inkfoldmail/keys` (SCR-004, part b, K5).
    pub keys: &'a Path,
    /// The directory of its own socket.
    pub socket: &'a Path,
    /// The directory of the socket of `edge-keyd`, and not that socket: a rule holds for one file, and a restart of
    /// `edge-keyd` makes another. `None` adds no rule.
    pub keyd: Option<&'a Path>,
    /// The directory of the socket for `edge-out`, with the rights of `socket`. `None` adds no rule: only tests
    /// have none.
    pub out: Option<&'a Path>,
    /// The TCP port of the vault.
    pub vault_port: u16,
}

/// The version of Landlock that the kernel has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Abi(pub i32);

impl Abi {
    /// Logs the version and what Landlock does not enforce below a later one (SCR-075, decision 7). For the first
    /// lines of the log, which starts after [`confine`].
    pub fn log(self) {
        let abi = self.0;
        match abi {
            ..=2 => warn!(
                "landlock does not enforce: truncation, tcp ports, device commands, abstract sockets, signals, unix sockets by path",
                abi = abi
            ),
            3 => warn!(
                "landlock does not enforce: tcp ports, device commands, abstract sockets, signals, unix sockets by path",
                abi = abi
            ),
            4 => warn!(
                "landlock does not enforce: device commands, abstract sockets, signals, unix sockets by path",
                abi = abi
            ),
            5 => warn!(
                "landlock does not enforce: abstract sockets, signals, unix sockets by path",
                abi = abi
            ),
            6..=8 => warn!("landlock does not enforce: unix sockets by path", abi = abi),
            9.. => info!("landlock enforces the whole view", abi = abi),
        }
    }
}

/// Why the process must not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    SecondThread,
    NoLandlock,
    NotInForce,
    PathMissing,
    NoFilter,
}

impl Refused {
    /// The one line for the operator. The log has not started yet, so the caller writes it (SCR-074, step 4).
    pub const fn line(self) -> &'static str {
        match self {
            Self::SecondThread => {
                "refusing to start: /proc does not show a process with one thread"
            }
            Self::NoLandlock => "refusing to start: this needs Landlock ABI 2 (Linux 5.19)",
            Self::NotInForce => "refusing to start: Landlock is not in force",
            Self::PathMissing => "refusing to start: a path of the sandbox is missing",
            Self::NoFilter => "refusing to start: the kernel refuses the filter of system calls",
        }
    }
}

/// Confines the process for ever. With more than one thread it refuses, because Landlock takes in the others only from
/// ABI 8 on. After a refusal the process has to end: it can be confined in part.
///
/// It also changes the panic hook, for the time until the log starts and brings its own.
#[cfg(target_os = "linux")]
pub fn confine(view: &View<'_>) -> Result<Abi, Refused> {
    if !linux::one_thread(std::fs::read_to_string("/proc/self/status")) {
        return Err(Refused::SecondThread);
    }
    std::panic::set_hook(Box::new(write_panic));
    linux::confine(view, linux::SPOOL, seccompiler::SeccompAction::KillProcess)
}

#[cfg(not(target_os = "linux"))]
pub fn confine(_view: &View<'_>) -> Result<Abi, Refused> {
    Err(Refused::NoLandlock)
}

/// The place alone. Not the message, as in the hook of `inkfold-obs`: the configuration has been read by now (INV-7).
/// And never a backtrace, whatever `RUST_BACKTRACE` says: the filter ends a process that makes one.
fn write_panic(panic: &PanicHookInfo<'_>) {
    // A panic in here would abort, so an error is dropped.
    if let Some(place) = panic.location() {
        writeln!(stderr(), "panicked at {place}").ok();
    }
}

// `linux::confine` goes past the count of threads, so `main` must not reach it. The tests beside this module do.
#[cfg(all(target_os = "linux", not(test)))]
mod linux;
#[cfg(all(target_os = "linux", test))]
pub mod linux;

#[cfg(all(test, not(target_os = "linux")))]
#[test]
fn without_linux_nothing_starts() {
    let here = Path::new("/");
    let view = View {
        spool: here,
        routes: here,
        keys: here,
        socket: here,
        keyd: None,
        out: None,
        vault_port: 1,
    };
    assert_eq!(confine(&view), Err(Refused::NoLandlock));
}
