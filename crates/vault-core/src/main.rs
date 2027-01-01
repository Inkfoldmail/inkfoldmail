#![forbid(unsafe_code)]
//! The `vault-core` binary (spec B4). It opens the vault's data safely, says how it is on a health socket, and keeps
//! running (card T20d1a). In a test install it serves clients: the Session, the API, upload, download and the routes of
//! `/auth`, each for the caller's own account (card T20d3). What is said on the WebSocket (card T20b) and the row of a
//! submission (card T25b1) are built, and nothing calls them yet. Only a test install passes step 6: a release has no
//! way to its keys, and refuses (SCR-074).
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use inkfold_config::{Error, Link, Program, installed};
use inkfold_obs::{log_written_within, refuse};

use start::{NAME, Setup};

#[cfg_attr(
    not(any(test, feature = "test-install")),
    expect(dead_code, reason = "a release serves nothing (O-31)")
)]
mod account_locks;
#[cfg_attr(
    not(any(test, feature = "test-install")),
    expect(dead_code, reason = "a release serves nothing (O-31)")
)]
mod callers;
#[cfg(feature = "test-install")]
mod clients;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T20c4 has the socket that calls it")
)]
mod conversation;
mod databases;
#[cfg_attr(
    not(any(test, feature = "test-install")),
    expect(dead_code, reason = "a release serves nothing (O-31)")
)]
mod devices;
mod directory;
#[cfg_attr(
    not(any(test, feature = "test-install")),
    expect(dead_code, reason = "a release serves nothing (O-31)")
)]
mod download;
mod edge_link;
#[cfg_attr(
    not(any(test, feature = "test-install")),
    expect(dead_code, reason = "a release serves nothing (O-31)")
)]
mod enrol;
#[cfg(test)]
mod fakes;
mod health;
#[cfg_attr(
    not(any(test, feature = "test-install")),
    expect(dead_code, reason = "a release serves nothing (O-31)")
)]
mod http;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the join card of administration calls it")
)]
mod invites;
#[cfg_attr(not(test), expect(dead_code, reason = "card T37f calls it"))]
mod links;
// In a test install too: one of its items has no caller yet.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the enrolment card of recovery calls the rest of it"
    )
)]
mod logins;
// In a test install too: one of its items has no caller yet.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the push card calls `with_push` (SCR-159)")
)]
mod methods;
mod names;
#[cfg_attr(not(test), expect(dead_code, reason = "card T25c has the sender"))]
mod outbox;
#[cfg_attr(
    not(any(test, feature = "test-install")),
    expect(dead_code, reason = "a release serves nothing (O-31)")
)]
mod places;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "only tests refuse a caller that has no device")
)]
mod ports;
mod reserve;
mod sandbox;
#[cfg(test)]
#[cfg(target_os = "linux")]
mod sandbox_tests;
#[cfg(feature = "test-install")]
mod standing;
mod start;
mod unlock;
mod upkeep;
#[cfg_attr(
    not(any(test, feature = "test-install")),
    expect(dead_code, reason = "a release serves nothing (O-31)")
)]
mod upload;
#[cfg_attr(
    not(any(test, feature = "test-install")),
    expect(dead_code, reason = "a release serves nothing (O-31)")
)]
mod upload_store;

/// The directory of the health socket, which the deployment has made (SCR-102, decision 4).
const HEALTH: &str = "/run/inkfoldmail/vault-health";
/// The directory of the socket of `vault-auth` (SCR-074, part 3), which the deployment has made.
const AUTH: &str = "/run/inkfoldmail/auth-core";
/// The times of the process. All are judgments (T20, OP-30).
const IDLE_EVERY: Duration = Duration::from_secs(60);
const LOOK: Duration = Duration::from_secs(10);
const BUSY_PAUSE: Duration = Duration::from_secs(1);
const SWEEP_EVERY: Duration = Duration::from_hours(24);
/// The group of the operator, which alone with root may connect to the health socket (ruled by the CTO, 2026-12-30).
const OPERATOR_GROUP: u32 = 47_205;
/// How long the end waits for the last lines of the log.
const LAST_LINES: Duration = Duration::from_secs(1);

/// What step 2 takes from the configuration.
struct Configured {
    link: Link,
    install_id: [u8; 16],
    directory_key: [u8; 32],
    #[cfg(feature = "test-install")]
    clients: clients::Clients,
}

/// The steps of SCR-074, part 1, in their order. Whatever comes back here has gone wrong, so the end is always a failure;
/// a signal ends the process as a crash does (T20, OP-21).
fn main() -> ExitCode {
    if let Err(line) = protect() {
        return refuse(NAME, line);
    }
    let config = installed(Program::VaultCore, |config| {
        Ok(Configured {
            link: config.link()?.clone(),
            install_id: *config.install_id(),
            directory_key: config.vault()?.directory_key,
            #[cfg(feature = "test-install")]
            clients: clients::Clients::of(config)?,
        })
    });
    let config = match config {
        Ok(config) => config,
        Err(error) => return refuse(NAME, Error::line(error)),
    };
    // Step 4, before the log and before any thread. Step 3 does nothing in this process.
    let view = sandbox::View {
        data: Path::new("/data"),
        health: Path::new(HEALTH),
        link_port: config.link.vault.port(),
        auth: Path::new(AUTH),
        #[cfg(feature = "test-install")]
        client_port: config.clients.port(),
        #[cfg(not(feature = "test-install"))]
        client_port: None,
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
        link: config.link,
        install_id: config.install_id,
        directory_key: config.directory_key,
        #[cfg(feature = "test-install")]
        clients: config.clients,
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
