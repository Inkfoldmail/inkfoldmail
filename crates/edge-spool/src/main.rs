#![forbid(unsafe_code)]
//! The `edge-spool` binary (spec B4, B5.3): the start (card T15g4) of the service that takes messages from `edge-smtpd`
//! (card T15g1) and hands them to the vault (cards T15g3a, T15g3b). The steps of SCR-074, part 1, in their order.
//! Test installs and disposable keys only: `edge_sig` is never checked, and what the vault acknowledges is deleted.

use std::future::pending;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use inkfold_config::{Error, Pin, Program, TEST_MARKER, installed};
use inkfold_evp::SIGN_LINK_WAIT;
use inkfold_obs::{LogNotStarted, Registry, info, log_to_stderr, refuse};

use crate::vault::Vault;

mod attempts;
mod keys;
mod link;
mod out;
mod port;
mod receive;
mod routes;
mod sandbox;
// Here and not in `sandbox`, which `one_thread.rs` has too.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod sandbox_tests;
mod service;
mod signer;
mod socket;
mod staging;
mod stop;
mod store;
mod vault;

/// The name of the binary, in the log and in a refusal.
const NAME: &str = "edge-spool";

/// The root of the spool, the folders of the Directory and of the accounts' keys, and those of its own two sockets and of `edge-keyd`'s (SCR-059,
/// S1; SCR-084; SCR-088; SCR-004, part b, K5). The deployment makes them.
const SPOOL: &str = "/var/spool/inkfoldmail";
const ROUTES: &str = "/var/lib/inkfoldmail/routes";
const KEYS: &str = "/var/lib/inkfoldmail/keys";
const SOCKET: &str = "/run/inkfoldmail/spool-smtpd";
const KEYD: &str = "/run/inkfoldmail/keyd-spool";
const OUT: &str = "/run/inkfoldmail/spool-out";

/// The limits of the listener (card T15g1, "Limits"; SCR-107 for the number of connections and the wait between two
/// staging frames). To be measured with card T12c4.
const CONNECTIONS: u32 = 600;
const FRAME: Duration = Duration::from_secs(30);
const MESSAGE: Duration = Duration::from_secs(300);
const ANSWER: Duration = Duration::from_secs(10);
const CLOSE: Duration = Duration::from_secs(10);
// 1,140 s.
const BETWEEN: Duration = Duration::from_mins(19);
const SLOW_CALL: Duration = Duration::from_secs(60);

const MARKER: &str = match TEST_MARKER {
    Some(marker) => marker,
    None => "",
};

/// Up to the log there is one thread, and a refusal is one line.
fn main() -> ExitCode {
    // Steps 1 to 3.
    let (settings, vault, vault_port) = match start() {
        Ok(started) => started,
        Err(line) => return refuse(NAME, line),
    };
    // Step 4. From here on the process reaches only these places.
    let view = sandbox::View {
        spool: Path::new(SPOOL),
        routes: Path::new(ROUTES),
        keys: Path::new(KEYS),
        socket: Path::new(SOCKET),
        keyd: Some(Path::new(KEYD)),
        out: Some(Path::new(OUT)),
        vault_port,
    };
    let abi = match sandbox::confine(&view) {
        Ok(abi) => abi,
        // The line of `sandbox` says it too, and `refuse` does.
        Err(refused) => {
            let line = refused.line();
            return refuse(
                NAME,
                line.strip_prefix("refusing to start: ").unwrap_or(line),
            );
        }
    };
    // Step 5.
    if start_log(abi).is_err() {
        return refuse(NAME, "the log did not start");
    }
    // Steps 6 and 7. The sockets are bound once `run` holds the lock of the spool.
    let sockets = || {
        let inbound = socket::Directory {
            path: Path::new(SOCKET),
            owner: socket::EDGE_SPOOL,
            group: socket::EDGE_SMTPD,
        };
        let (outbound, uid) = out_socket();
        let (inbound, outbound) = socket::bind_pair(inbound, outbound)?;
        Ok((inbound, Some((uid, outbound))))
    };
    // Nothing reads it yet: the error line of a refusal is the alert (card T15k, deliverable 6).
    let registry = Registry::default();
    // A panic of this thread ends like a stop, or its line could be lost (card T27e).
    let run = AssertUnwindSafe(|| service::run(settings, &registry, sockets, vault, pending()));
    match catch_unwind(run) {
        Ok(end) => service::finish(end),
        Err(_) => stop::end_process(),
    }
}

fn out_socket() -> (socket::Directory<'static>, u32) {
    (
        socket::Directory {
            path: Path::new(OUT),
            owner: socket::EDGE_SPOOL,
            group: socket::EDGE_OUT,
        },
        socket::EDGE_OUT,
    )
}

/// Steps 1 to 3: the configuration, the check of the listener's deadline, and the connector, which opens nothing. Also
/// gives the port of the vault. An error is the line to end with.
fn start() -> Result<(service::Settings, Vault, u16), &'static str> {
    let (limit_bytes, address, vault, own, directory, pins) =
        installed(Program::EdgeSpool, |config| {
            let link = config.link()?;
            let own = link.edge_certificates.first().ok_or(Error::Value)?;
            Ok((
                config.edge()?.spool_bytes,
                link.vault,
                link.vault_certificate.clone(),
                own.clone(),
                (config.vault()?.directory_key, *config.install_id()),
                (config.pins()?.to_vec(), config.version()),
            ))
        })
        .map_err(Error::line)?;
    let listener = listener(ANSWER)?;
    let vault = connector(address, vault, own)?;
    Ok((
        settings(limit_bytes, listener, directory, pins),
        vault,
        address.port(),
    ))
}

/// The limits of the listener, if `answer` is at least twice the signer's limit (SCR-084, decision 2, rule 2).
fn listener(answer: Duration) -> Result<receive::Settings, &'static str> {
    if answer < 2 * SIGN_LINK_WAIT {
        return Err("the listener's deadline is below twice the signer's limit");
    }
    Ok(receive::Settings {
        uid: socket::EDGE_SMTPD,
        connections: CONNECTIONS,
        frame: FRAME,
        message: MESSAGE,
        answer,
        close: CLOSE,
        between: BETWEEN,
    })
}

fn connector(address: SocketAddr, vault: Vec<u8>, own: Vec<u8>) -> Result<Vault, &'static str> {
    let daemon = Path::new(KEYD).join("socket");
    Vault::new(
        address,
        &vault.into(),
        own.into(),
        daemon,
        socket::EDGE_KEYD,
    )
    // No certificate and no address (INV-7).
    .map_err(|_| "the certificates of the link cannot be used")
}

fn settings(
    limit_bytes: u64,
    listener: receive::Settings,
    (directory_key, install_id): ([u8; 32], [u8; 16]),
    (pins, config_version): (Vec<Pin>, u64),
) -> service::Settings {
    service::Settings {
        root: SPOOL.into(),
        limit_bytes,
        listener,
        slow_call: SLOW_CALL,
        routes: ROUTES.into(),
        routes_owner: (socket::EDGE_SPOOL, socket::EDGE_SMTPD),
        directory_key,
        install_id,
        keys: KEYS.into(),
        pins,
        config_version,
    }
}

/// The log, then the marker of a test build as its first line (SCR-074, part 2, rule 4), then what Landlock does.
fn start_log(abi: sandbox::Abi) -> Result<(), LogNotStarted> {
    log_to_stderr(NAME)?;
    if TEST_MARKER.is_some() {
        info!(MARKER);
    }
    abi.log();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn the_program_does_not_start() {
        assert_eq!(main(), ExitCode::FAILURE);
    }

    #[test]
    fn a_listener_deadline_below_twice_s_is_refused() {
        let ten = Duration::from_secs(10);
        assert_eq!(listener(ten).unwrap().answer, ten);
        assert_eq!(
            listener(Duration::new(9, 999_999_999)).err(),
            Some("the listener's deadline is below twice the signer's limit")
        );
    }

    /// The card's numbers, written out. SCR-107 makes 600 and 1,140 s ceilings, which nothing else holds.
    #[test]
    fn every_limit_of_the_start_is_as_written() {
        let service::Settings {
            root,
            limit_bytes,
            listener,
            slow_call,
            routes,
            routes_owner,
            directory_key,
            install_id,
            keys,
            pins,
            config_version,
        } = settings(
            123,
            listener(ANSWER).unwrap(),
            ([7; 32], [9; 16]),
            (
                vec![Pin {
                    account: [3; 16],
                    aik: [4; 32],
                }],
                11,
            ),
        );
        assert_eq!(keys, Path::new("/var/lib/inkfoldmail/keys"));
        let (out, out_uid) = out_socket();
        assert_eq!(out.path, Path::new("/run/inkfoldmail/spool-out"));
        assert_eq!((out.owner, out.group, out_uid), (47_105, 47_102, 47_102));
        assert_eq!(socket::EDGE_OUT, 47_102);
        let pins: Vec<_> = pins.iter().map(|pin| (pin.account, pin.aik)).collect();
        assert_eq!((pins, config_version), (vec![([3; 16], [4; 32])], 11));
        assert_eq!(root, Path::new("/var/spool/inkfoldmail"));
        assert_eq!(limit_bytes, 123);
        assert_eq!(slow_call, Duration::from_secs(60));
        assert_eq!(routes, Path::new("/var/lib/inkfoldmail/routes"));
        assert_eq!(routes_owner, (47_105, 47_101));
        assert_eq!((directory_key, install_id), ([7; 32], [9; 16]));
        let receive::Settings {
            uid,
            connections,
            frame,
            message,
            answer,
            close,
            between,
        } = listener;
        assert_eq!(uid, 47_101);
        assert_eq!(connections, 600);
        assert_eq!(frame, Duration::from_secs(30));
        assert_eq!(message, Duration::from_secs(300));
        assert_eq!(answer, Duration::from_secs(10));
        assert_eq!(close, Duration::from_secs(10));
        assert_eq!(between, Duration::new(1140, 0));
    }

    /// In a process of its own, because the log belongs to the whole process.
    #[test]
    fn the_marker_is_the_first_line_of_a_test_build_and_never_of_a_release() {
        const ALONE: &str = "T15G4_MARKER_ALONE";
        if std::env::var_os(ALONE).is_some() {
            start_log(sandbox::Abi(9)).unwrap();
            stop::exit(0);
        }
        let (_, module) = module_path!().split_once("::").unwrap();
        let test = format!(
            "{module}::the_marker_is_the_first_line_of_a_test_build_and_never_of_a_release"
        );
        let output = Command::new(std::env::current_exe().unwrap())
            .args([&*test, "--exact", "--nocapture"])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let log = String::from_utf8(output.stderr).unwrap();
        let messages: Vec<_> = log
            .lines()
            .map(|line| line.split_once(" message=").unwrap().1)
            .collect();
        let marker = TEST_MARKER.map(|marker| format!("\"{marker}\""));
        let landlock = "\"landlock enforces the whole view\" abi=\"9\"";
        let expected: Vec<_> = marker
            .iter()
            .map(String::as_str)
            .chain([landlock])
            .collect();
        assert_eq!(messages, expected, "{log}");
    }
}
