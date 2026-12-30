//! The sandbox of `edge-smtpd` (card T28c; SCR-075, SCR-102): Landlock limits what it reaches, seccomp what it asks of the
//! kernel, and no call that is left makes a file (INV-1). A copy of that of `edge-keyd`, as SCR-075, decision 3, has it;
//! `plan/status/T28c.md` says what differs.
#![cfg_attr(
    not(target_os = "linux"),
    expect(dead_code, reason = "off Linux it only refuses")
)]

use std::io::{Write, stderr};
use std::panic::PanicHookInfo;
use std::path::Path;

use inkfold_obs::{info, warn};

/// What the process may reach. Every path has to exist, or [`confine`] refuses.
#[derive(Clone, Copy)]
pub struct View<'a> {
    /// Directories whose files it may read, by their names and without a list of them (SCR-088, decision 7).
    pub read_only: &'a [&'a Path],
    /// The directories of the sockets that it calls, and not the sockets: a rule holds for one file, and a restart of
    /// the other process makes another.
    pub calls: [&'a Path; 2],
    /// The port of the local DNS, for TCP and UDP. No rule limits an address (SCR-102, decision 2).
    pub dns_port: u16,
}

/// The version of Landlock that the kernel has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Abi(pub i32);

impl Abi {
    /// Logs the version and what is open to this process below a later one, for the first lines of the log, which starts
    /// after [`confine`]. What the filter closes (truncation, device commands, signals) is not named.
    ///
    /// Where a port is not limited, nothing in this process limits it: only the firewall of the host does (SCR-102,
    /// decision 2).
    pub fn log(self) {
        let abi = self.0;
        match abi {
            ..=3 => warn!(
                "landlock does not enforce: tcp ports, udp ports, abstract sockets, unix sockets by path",
                abi = abi
            ),
            4..=5 => warn!(
                "landlock does not enforce: udp ports, abstract sockets, unix sockets by path",
                abi = abi
            ),
            6..=8 => warn!(
                "landlock does not enforce: udp ports, unix sockets by path",
                abi = abi
            ),
            9 => warn!("landlock does not enforce: udp ports", abi = abi),
            // The resolver chooses its own port, so no rule for one port fits.
            10.. => info!(
                "landlock enforces the whole view, and leaves the own port of a udp socket free",
                abi = abi
            ),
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
    /// What `inkfold_obs::refuse` writes behind its own words (SCR-074, step 4).
    pub const fn line(self) -> &'static str {
        match self {
            Self::SecondThread => "/proc does not show a process with one thread",
            Self::NoLandlock => "this needs Landlock ABI 1 (Linux 5.13)",
            Self::NotInForce => "Landlock is not in force",
            Self::PathMissing => "a path of the sandbox is missing",
            Self::NoFilter => "the kernel refuses the filter of system calls",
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
        read_only: &[here],
        calls: [here; 2],
        dns_port: 53,
    };
    assert_eq!(confine(&view), Err(Refused::NoLandlock));
}
