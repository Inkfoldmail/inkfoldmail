#![forbid(unsafe_code)]
//! The `vault-core` binary (spec B4). It opens the vault's data safely, says how it is on a health socket, and keeps
//! running (card T20d1a). **It serves no account yet.** The order and the limits of an upload, a download (card T20a),
//! the HTTP connection with its refusals (card T20c1), its bodies in memory (card T20c2) and its uploads and downloads
//! (card T20c3), what is said on the WebSocket (card T20b), and the row of a submission (card T25b1) are built, and
//! nothing calls them yet. Only a test install passes step 6: a release has no way to its keys, and refuses (SCR-074).
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use inkfold_config::{Error, Program, installed};
use inkfold_obs::{log_written_within, refuse};

use start::{NAME, Setup};

#[cfg_attr(not(test), expect(dead_code, reason = "card T37e2 calls it"))]
mod account_locks;
#[cfg_attr(not(test), expect(dead_code, reason = "card T20d3 joins it"))]
mod callers;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T20c4 has the socket that calls it")
)]
mod conversation;
mod databases;
#[cfg_attr(not(test), expect(dead_code, reason = "card T22d4c calls it"))]
mod devices;
mod directory;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T20d starts what calls it")
)]
mod download;
mod edge_link;
#[cfg_attr(not(test), expect(dead_code, reason = "card T37e2 calls it"))]
mod enrol;
#[cfg(test)]
mod fakes;
mod health;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "card T20d starts the listener, behind the TLS of T20c5"
    )
)]
mod http;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the join card of administration calls it")
)]
mod invites;
#[cfg_attr(not(test), expect(dead_code, reason = "card T37f calls it"))]
mod links;
#[cfg_attr(not(test), expect(dead_code, reason = "card T22d4c calls it"))]
mod logins;
#[cfg_attr(not(test), expect(dead_code, reason = "card T20d3 joins it"))]
mod methods;
mod names;
#[cfg_attr(not(test), expect(dead_code, reason = "card T25c has the sender"))]
mod outbox;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "uploads and the API take their places here")
)]
mod places;
#[cfg_attr(not(test), expect(dead_code, reason = "card T16c has the real store"))]
mod ports;
mod reserve;
mod sandbox;
#[cfg(test)]
#[cfg(target_os = "linux")]
mod sandbox_tests;
mod start;
mod unlock;
mod upkeep;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T20d starts what calls it")
)]
mod upload;
#[cfg_attr(not(test), expect(dead_code, reason = "card T20d3 calls it"))]
mod upload_store;

/// The directory of the health socket, which the deployment has made (SCR-102, decision 4).
const HEALTH: &str = "/run/inkfoldmail/vault-health";
/// The times of the process. All are judgments (T20, OP-30).
const IDLE_EVERY: Duration = Duration::from_secs(60);
const LOOK: Duration = Duration::from_secs(10);
const BUSY_PAUSE: Duration = Duration::from_secs(1);
const SWEEP_EVERY: Duration = Duration::from_hours(24);
/// The group of the operator, which alone with root may connect to the health socket (ruled by the CTO, 2026-12-30).
const OPERATOR_GROUP: u32 = 47_205;
/// How long the end waits for the last lines of the log.
const LAST_LINES: Duration = Duration::from_secs(1);

/// The steps of SCR-074, part 1, in their order. Whatever comes back here has gone wrong, so the end is always a failure;
/// a signal ends the process as a crash does (T20, OP-21).
fn main() -> ExitCode {
    if let Err(line) = protect() {
        return refuse(NAME, line);
    }
    let found = installed(Program::VaultCore, |config| {
        let directory_key = config.vault()?.directory_key;
        Ok((config.link()?.clone(), *config.install_id(), directory_key))
    });
    let (link, install_id, directory_key) = match found {
        Ok(found) => found,
        Err(error) => return refuse(NAME, Error::line(error)),
    };
    // Step 4, before the log and before any thread. Step 3 does nothing in this process.
    let view = sandbox::View {
        data: Path::new("/data"),
        health: Path::new(HEALTH),
        link_port: link.vault.port(),
    };
    if let Err(refused) = sandbox::confine(&view) {
        return refuse(NAME, refused.line());
    }
    // Never `Stdin` itself, which reads into a buffer that nobody wipes.
    let Ok(keys) = io::stdin().as_fd().try_clone_to_owned() else {
        return refuse(
            NAME,
            "the system gives no second descriptor of standard input",
        );
    };
    let setup = Setup {
        data: "/data".into(),
        health: HEALTH.into(),
        operator_group: OPERATOR_GROUP,
        link,
        install_id,
        directory_key,
        clock: since_boot,
        idle_every: IDLE_EVERY,
        look: LOOK,
        busy_pause: BUSY_PAUSE,
        wall: SystemTime::now,
        sweep_every: SWEEP_EVERY,
        random: reserve::random,
    };
    let code = start::run(&setup, File::from(keys));
    // Nobody is left who could be told that the time was over.
    let _in_time = log_written_within(LAST_LINES);
    code
}

/// Step 1: no core file, and not dumpable, which both are read back (SCR-058, steps 1 and 2).
#[cfg(target_os = "linux")]
fn protect() -> Result<(), &'static str> {
    use rustix::process::{
        DumpableBehavior, Resource, Rlimit, dumpable_behavior, getrlimit, set_dumpable_behavior,
        setrlimit,
    };
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    let core = setrlimit(Resource::Core, none);
    let read = getrlimit(Resource::Core);
    if core.is_err() || (read.current, read.maximum) != (Some(0), Some(0)) {
        return Err("step 1: core files cannot be turned off");
    }
    let dumpable = set_dumpable_behavior(DumpableBehavior::NotDumpable);
    if dumpable.is_err() || dumpable_behavior().ok() != Some(DumpableBehavior::NotDumpable) {
        return Err("step 1: this process cannot be made not dumpable");
    }
    // What the kernel tells every process at its start (the page size among it) is read here, before the sandbox of
    // step 4, and kept for the life of the process.
    let _ = rustix::param::page_size();
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn protect() -> Result<(), &'static str> {
    Err("only Linux can protect the memory of this process")
}

/// `CLOCK_BOOTTIME`, which goes on while the host sleeps (B5.9).
#[cfg(target_os = "linux")]
fn since_boot() -> Duration {
    now(rustix::time::ClockId::Boottime)
}

/// Another system has no such clock, and no vault runs on it.
#[cfg(not(target_os = "linux"))]
fn since_boot() -> Duration {
    now(rustix::time::ClockId::Monotonic)
}

fn now(clock: rustix::time::ClockId) -> Duration {
    // A clock that began at the boot is not negative.
    Duration::try_from(rustix::time::clock_gettime(clock)).unwrap_or_default()
}
