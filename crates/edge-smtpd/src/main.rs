#![forbid(unsafe_code)]
//! The `edge-smtpd` binary (spec B4, B5.1). The SMTP session (card T12a) and its listener (card T12c1)
//! are built and nothing starts them yet: the process does the steps of its start (SCR-074) and ends at the Directory,
//! which it cannot read. Without one it may not listen (B3.2).

use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use inkfold_config::{Error, HostName, Program, TEST_MARKER, installed};
use inkfold_obs::{Registry, error, info, log_to_stderr, log_written_within, refuse};
use rustls::pki_types::CertificateDer;
use tokio::net::TcpSocket;

use crate::keys::KeyStore;
use crate::routes::Folder;

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod admission;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c puts the checks into a session")
)]
mod authentication;
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(dead_code, reason = "only Linux can read the file")
)]
mod certificate;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c5b1 starts the first session")
)]
mod check;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c4 calls the classifier in a session")
)]
mod classifier;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c5b1 makes the store of a session")
)]
mod deliver;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod envelope;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c5b1 starts the first session")
)]
mod handover;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c5b starts the first session")
)]
mod keys;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod listener;
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(dead_code, reason = "only Linux can do the steps")
)]
mod memory;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c4 calls the guard in a session")
)]
mod mime;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod order;
mod port;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod ports;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c5b1 starts the first session")
)]
mod record;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod reply;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c5b1 opens the Directory")
)]
mod routes;
mod sandbox;
// Here and not in `sandbox`, which `one_thread.rs` has too.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod sandbox_tests;
#[cfg_attr(not(test), expect(dead_code, reason = "card T12c4d asks for a seal"))]
mod seal;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c starts the first session")
)]
mod session;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c5b makes a `Tls` for each session")
)]
mod signer;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c5b1 starts the first session")
)]
mod staging;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "card T12c5b makes a `Tls` for each session")
)]
mod tls;

/// The name of the binary, in the log and in a refusal.
const NAME: &str = "edge-smtpd";

/// The directory of the Directory (SCR-088, decision 7).
const ROUTES: &str = "/var/lib/inkfoldmail/routes";
/// The directory of the key bundles (SCR-004, part b, K5), and the UID of `edge-spool`, which owns it, in the edge
/// image (`plan/status/T15g2.md`).
const KEYS: &str = "/var/lib/inkfoldmail/keys";
const EDGE_SPOOL: u32 = 47_105;
/// The directories of the sockets of `edge-spool` and `edge-keyd` for this process (SCR-059, S1).
const SPOOL: &str = "/run/inkfoldmail/spool-smtpd";
const KEYD: &str = "/run/inkfoldmail/keyd-smtpd";

/// How long the end waits for the last lines of the log.
const LAST_LINES: Duration = Duration::from_secs(1);

const MARKER: &str = match TEST_MARKER {
    Some(marker) => marker,
    None => "",
};

/// The steps of SCR-074, part 1, in their order. Up to the log there is one thread, and a refusal is one line.
fn main() -> ExitCode {
    // The name is for the sessions of card T12c5b, which also calls `listen` on the port.
    // The keys and the chain are for the sessions of card T12c5b too.
    let (_host_name, _port, resolver, _keys, _chain) = match start() {
        Ok(started) => started,
        Err(line) => return refuse(NAME, line),
    };
    // Step 4. From here on the process makes no file and reaches only these places (INV-1).
    let abi = match with_view(resolver, sandbox::confine) {
        Ok(abi) => abi,
        Err(refused) => return refuse(NAME, refused.line()),
    };
    if log_to_stderr(NAME).is_err() {
        return refuse(NAME, "the log did not start");
    }
    if TEST_MARKER.is_some() {
        info!(MARKER);
    }
    abi.log();
    // Card T12c5b reads the Directory in place of this line.
    error!("no Directory, not listening");
    // Nobody is left who could be told that the time was over.
    let _in_time = log_written_within(LAST_LINES);
    ExitCode::FAILURE
}

/// Gives `act` the view of step 4. `resolver` is the local DNS of the configuration.
fn with_view<R>(resolver: SocketAddr, act: impl FnOnce(&sandbox::View<'_>) -> R) -> R {
    act(&sandbox::View {
        read_only: &[Path::new(ROUTES), Path::new(KEYS)],
        calls: [Path::new(SPOOL), Path::new(KEYD)],
        dns_port: resolver.port(),
    })
}

/// What [`start`] gives: the name, the port, the address of the local DNS, the keys and the chain.
type Started = (
    HostName,
    TcpSocket,
    SocketAddr,
    KeyStore,
    Vec<CertificateDer<'static>>,
);

/// Steps 1 to 3: the locks, the configuration, and the port, bound and not listening. Also gives the address of the local
/// DNS, and the pins with their folder, which is looked at before the sandbox. Last the certificate of port 25
/// (SCR-111). An error is the line to end with.
fn start() -> Result<Started, &'static str> {
    memory::lock().map_err(memory::Refused::line)?;
    let (host_name, address, resolver, pins, install_id, version) =
        installed(Program::EdgeSmtpd, |config| {
            let edge = config.edge()?;
            Ok((
                edge.host_name.clone(),
                edge.smtp_listen,
                edge.resolver,
                config.pins()?.to_vec(),
                *config.install_id(),
                config.version(),
            ))
        })
        .map_err(Error::line)?;
    let port = port::bind(address)?;
    port::give_up_capabilities()?;
    memory::no_dump_again().map_err(memory::Refused::line)?;
    let folder = Folder {
        path: Path::new(KEYS),
        owner: EDGE_SPOOL,
        group: own_group(),
    };
    // Nobody serves the numbers of the edge yet (T15g1, OP-7).
    let keys = KeyStore::open(
        folder,
        &pins,
        install_id,
        version,
        SystemTime::now,
        &Registry::default(),
    )
    .map_err(keys::Refused::line)?;
    // The last step before the sandbox: the view does not hold the file.
    let chain =
        certificate::read(Path::new(certificate::PATH)).map_err(certificate::Refused::line)?;
    Ok((host_name, port, resolver, keys, chain))
}

/// The group that this process runs under: that of its folders.
#[cfg(target_os = "linux")]
fn own_group() -> u32 {
    rustix::process::getgid().as_raw()
}

/// Off Linux `memory::lock` has refused before.
#[cfg(not(target_os = "linux"))]
fn own_group() -> u32 {
    u32::MAX
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Card T28c2, test 5. A new field of the view does not compile here until somebody looks at it.
    #[test]
    fn the_view_is_these_places() {
        for port in [53, 5353] {
            with_view(SocketAddr::from(([127, 0, 0, 1], port)), |view| {
                let &sandbox::View {
                    read_only,
                    calls,
                    dns_port,
                } = view;
                let expected_read_only =
                    ["/var/lib/inkfoldmail/routes", "/var/lib/inkfoldmail/keys"];
                assert_eq!(read_only, expected_read_only.map(Path::new));
                let expected = [
                    "/run/inkfoldmail/spool-smtpd",
                    "/run/inkfoldmail/keyd-smtpd",
                ];
                assert_eq!(calls, expected.map(Path::new));
                assert_eq!(dns_port, port);
            });
        }
    }
}
