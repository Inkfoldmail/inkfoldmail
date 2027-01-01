//! The sandbox of `vault-auth` (card T28d; SCR-075 and SCR-104): Landlock limits what it reaches, seccomp what it asks
//! of the kernel. A copy of that of `edge-keyd`, as SCR-075, decision 3, has it, with the two ways of `open` of
//! `edge-spool`; `plan/status/T28d.md` says what differs.
#![cfg_attr(
    not(target_os = "linux"),
    expect(dead_code, reason = "off Linux it only refuses")
)]

use std::io::{Write, stderr};
use std::panic::PanicHookInfo;
use std::path::Path;

use inkfold_obs::info;

/// What the process may reach, and there is nothing else. Every path has to exist, or [`confine`] refuses.
#[derive(Clone, Copy)]
pub struct View<'a> {
    /// The folder of the login database (SCR-104).
    pub folder: &'a Path,
    /// The directory of its own socket, `auth-core`.
    pub socket: &'a Path,
}

/// The version of Landlock that the kernel has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Abi(pub i32);

impl Abi {
    /// Logs the version, for the first lines of the log, which starts after [`confine`]. A later version enforces more
    /// (SCR-075, decision 7), but every right that is missing below it is closed to this process by the filter: it cannot
    /// cut a file by its name or at its opening, move or link one, connect, send a signal, make a network socket or
    /// command a device. So there is nothing to warn of.
    pub fn log(self) {
        let abi = self.0;
        match abi {
            ..=8 => info!(
                "landlock lacks rights of a later version, and the filter of system calls covers them",
                abi = abi
            ),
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
            Self::NoLandlock => "refusing to start: this needs Landlock ABI 1 (Linux 5.13)",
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
    linux::confine(view, seccompiler::SeccompAction::KillProcess)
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
        folder: here,
        socket: here,
    };
    assert_eq!(confine(&view), Err(Refused::NoLandlock));
}
