#![forbid(unsafe_code)]
//! The `edge-gate` binary (spec B4, B5.11; cards T39 and T39b): it starts from a verified configuration only (INV-8),
//! in the order of SCR-074.

use std::io;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use inkfold_config::{Error, Program, TEST_MARKER, installed};
use inkfold_obs::{error, info, log_to_stderr, log_written_within, refuse, warn};
use tokio::net::TcpSocket;
use tokio::runtime::Builder;

use crate::settings::Settings;

mod clock;
mod gate;
mod limits;
mod sandbox;
mod settings;
mod sni;
mod splice;
#[cfg(test)]
mod testing;

const NAME: &str = "edge-gate";

fn main() -> ExitCode {
    // No second thread before the log (SCR-074, part 1).
    let (socket, settings) = match prepare() {
        Ok(ready) => ready,
        Err(line) => return refuse(NAME, line),
    };
    // Step 4 of SCR-074, the sandbox, has its place here (card T28f). There is none yet.
    if log_to_stderr(NAME).is_err() {
        return refuse(NAME, "the log does not start");
    }
    if let Some(marker) = TEST_MARKER {
        warn!("test install", marker = marker);
    }
    let Ok(runtime) = Builder::new_current_thread().enable_all().build() else {
        error!("the runtime does not start");
        return end();
    };
    info!(
        "starting to listen",
        vault_names = settings.vault_names.count()
    );
    // It comes back only if it cannot listen.
    let _error = runtime.block_on(gate::run(socket, settings));
    error!("the port does not listen");
    end()
}

fn end() -> ExitCode {
    // Whether the lines are out or not, the process ends.
    let _written = log_written_within(Duration::from_secs(1));
    ExitCode::FAILURE
}

/// Steps 2 and 3 of SCR-074: the settings, and the bound port that does not listen yet. The error is the line to print.
fn prepare() -> Result<(TcpSocket, Settings), &'static str> {
    // An error of `installed` cannot say what only the gate refuses. It comes from inside, so the mark stays as it was.
    let mut refused = None;
    let settings = installed(Program::EdgeGate, |config| {
        Settings::from_config(config).map_err(|refusal| {
            refused = Some(refusal.line());
            Error::Value
        })
    })
    .map_err(|error| refused.unwrap_or(error.line()))?;
    let socket = bind(settings.listen).map_err(|_| "the port cannot be bound")?;
    give_up_capabilities().map_err(|_| "the right to bind the port cannot be given up")?;
    Ok((socket, settings))
}

/// Binds as the listener of tokio does, but does not listen.
fn bind(at: SocketAddr) -> io::Result<TcpSocket> {
    let socket = if at.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }?;
    socket.set_reuseaddr(true)?;
    socket.bind(at)?;
    Ok(socket)
}

/// All of them: `NET_BIND` was the only one that the gate has a use for.
#[cfg(target_os = "linux")]
fn give_up_capabilities() -> io::Result<()> {
    use rustix::thread::{CapabilitySet, CapabilitySets, set_capabilities};
    let none = CapabilitySets {
        effective: CapabilitySet::empty(),
        permitted: CapabilitySet::empty(),
        inheritable: CapabilitySet::empty(),
    };
    // `rustix` converts its error only with its feature `std`.
    set_capabilities(None, none).map_err(|error| io::Error::from_raw_os_error(error.raw_os_error()))
}

/// Where the engineers build there are none. The gate runs on Linux only.
#[cfg(not(target_os = "linux"))]
#[expect(clippy::unnecessary_wraps, reason = "it can fail on Linux")]
fn give_up_capabilities() -> io::Result<()> {
    Ok(())
}
