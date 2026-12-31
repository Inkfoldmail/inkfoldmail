#![forbid(unsafe_code)]
//! The `edge-gate` binary (spec B4, B5.11; cards T39 and T39b): it starts from a verified configuration only (INV-8),
//! in the order of SCR-074.

use std::io;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use inkfold_config::{Error, Program, TEST_MARKER, Verified, installed};
use inkfold_obs::{error, info, log_to_stderr, log_written_within, refuse, warn};
use tokio::net::TcpSocket;
use tokio::runtime::Builder;

use crate::settings::Settings;

mod clock;
mod gate;
mod limits;
mod sandbox;
// Two lines: clippy knows a test module by `cfg(test)` alone.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod sandbox_tests;
mod settings;
mod sni;
mod splice;
#[cfg(test)]
mod testing;

const NAME: &str = "edge-gate";

fn main() -> ExitCode {
    // No second thread before the log (SCR-074, part 1).
    let (socket, settings, connect) = match prepare() {
        Ok(ready) => ready,
        Err(line) => return refuse(NAME, line),
    };
    // The first reading of the clock of the limits, before the sandbox: without this line the started program ends at its
    // first connection (`tests/started.rs`).
    let _now = clock::now();
    // Step 4 of SCR-074. Everything that reads a file is done.
    let abi = match sandbox::confine(&sandbox::View { connect: &connect }) {
        Ok(abi) => abi,
        Err(refused) => return refuse(NAME, refused.line()),
    };
    if log_to_stderr(NAME).is_err() {
        return refuse(NAME, "the log does not start");
    }
    if let Some(marker) = TEST_MARKER {
        warn!("test install", marker = marker);
    }
    abi.log();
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

/// Steps 2 and 3 of SCR-074: the settings, the bound port that does not listen yet, and the ports that the sandbox lets
/// the gate connect to. The error is the line to print.
fn prepare() -> Result<(TcpSocket, Settings, Vec<u16>), &'static str> {
    // An error of `installed` cannot say what only the gate refuses. It comes from inside, so the mark stays as it was.
    let mut refused = None;
    let mut connect = Vec::new();
    let settings = installed(Program::EdgeGate, |config| {
        let settings = Settings::from_config(config).map_err(|refusal| {
            refused = Some(refusal.line());
            Error::Value
        })?;
        connect = ports(config, &settings)?;
        Ok(settings)
    })
    .map_err(|error| refused.unwrap_or(error.line()))?;
    let socket = bind(settings.listen).map_err(|_| "the port cannot be bound")?;
    give_up_capabilities().map_err(|_| "the right to bind the port cannot be given up")?;
    Ok((socket, settings, connect))
}

/// The port of every place that the gate sends to, and of no other. In private access `client.listen` is not one.
fn ports(config: &Verified, settings: &Settings) -> Result<Vec<u16>, Error> {
    let client = config.client()?;
    let web = client.web.as_ref().map(|(name, _)| name);
    let at_the_vault = [Some(&client.api_name), web]
        .into_iter()
        .flatten()
        .filter_map(|name| settings.vault_names.address(name.as_str().as_bytes()));
    Ok(at_the_vault
        .chain([settings.public])
        .map(|to| to.port())
        .collect())
}

/// Binds and does not listen. The address may be used again at once, so that a restart is not held up.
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
    set_capabilities(None, none).map_err(|error| io::Error::from_raw_os_error(error.raw_os_error()))
}

/// Where the engineers build there are none. The gate runs on Linux only.
#[cfg(not(target_os = "linux"))]
#[expect(clippy::unnecessary_wraps, reason = "it can fail on Linux")]
fn give_up_capabilities() -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::shared::{OWNER_KEY, TEST_BUILD, VERSION, config, install_id, mark};

    #[test]
    fn the_sandbox_gets_the_ports_of_the_places_that_the_gate_sends_to_and_no_other() {
        for (file, expected) in [
            ("public", &[8443, 8080][..]),
            ("public-web", &[8443, 8444, 8080]),
            // `client.listen`, 8443, is not used.
            ("tailnet-web", &[8444, 8080]),
        ] {
            let bytes = config(file, TEST_BUILD);
            let old = mark(VERSION - 1);
            let verified =
                inkfold_config::load(&bytes, &OWNER_KEY, &install_id(TEST_BUILD), &old).unwrap();
            let settings = Settings::from_config(&verified).ok().unwrap();
            assert_eq!(ports(&verified, &settings).unwrap(), expected, "{file}");
        }
    }
}
