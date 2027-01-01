#![forbid(unsafe_code)]
//! The `edge-keyd` binary (spec B4, B5.4): the one process of the edge that holds private keys (INV-2). It gives out
//! signatures, never a key. Only a test install starts (SCR-074, part 2): a release has no way to its keys and no
//! durable audit, and refuses.
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use inkfold_config::{Dkim, Error, Link, Program, Verified, installed};
use inkfold_evp::{KEYD_READ, KEYD_WRITE, SIGN_LINK_WAIT};
use inkfold_obs::{error, log_to_stderr, log_written_within, refuse};
use inkfold_signed::seal::SealKeys;
use tokio::net::UnixListener;
use tokio::task::JoinSet;

use audit::CountedAudit;
use frames::IpcFrames;
use sandbox::{Abi, View};
use serve::{Daemon, RoleSettings, Settings, SettingsRefused, serve};
use socket::{EDGE_KEYD, EDGE_OUT, EDGE_SMTPD, EDGE_SPOOL, PLACES, RUN};
use unlock::Keys;

mod audit;
// Not in the file, where a macro makes the enum and lets no other attribute in.
#[expect(clippy::enum_variant_names, reason = "the names of the frames")]
mod callers;
#[cfg_attr(
    not(any(test, feature = "test-install")),
    expect(dead_code, reason = "a release has no key to load")
)]
mod dkim;
mod frames;
#[cfg_attr(
    not(any(test, feature = "test-install")),
    expect(dead_code, reason = "a release has no key to load")
)]
mod key;
mod limits;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "nothing makes keys yet (card T13d2b)")
)]
mod make;
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(dead_code, reason = "only Linux can do the steps")
)]
mod memory;
mod refusals;
mod sandbox;
// Here and not in `sandbox`, which `one_thread.rs` has too.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod sandbox_tests;
mod serve;
mod socket;
#[cfg(test)]
mod start_tests;
mod unlock;

/// The name of the binary, in the log and in a refusal.
const NAME: &str = "edge-keyd";

/// How long the end waits for the last lines of the log.
const LAST_LINES: Duration = Duration::from_secs(1);

/// The connections that each role may have open: the load that `memory::NEEDED` was measured with. More need a new
/// measurement.
const FROM_SMTPD: usize = 300;
const FROM_OUT: usize = 64;
/// SCR-084, decision 5.
const FROM_SPOOL: usize = 2;
const LINK_REQUESTS: u32 = 20;

/// How often each operation may be asked for in one [`WINDOW`]: twice the 10 messages a second of B1.
// shortcut: a starting value for test installs, until the CTO rules on OP-13.
const REQUESTS: u32 = 1_200;
const WINDOW: Duration = Duration::from_secs(60);

/// What this process takes from the configuration.
struct Config {
    install_id: [u8; 16],
    seal_keys: SealKeys,
    dkim: Vec<Dkim>,
    link: Link,
}

/// The steps of SCR-074, part 1, in their order. Up to the log there is one thread, and a refusal is one line. Whatever
/// comes back here has gone wrong, so the end is always a failure; a signal ends the process as a crash does.
fn main() -> ExitCode {
    let (config, abi) = match start() {
        Ok(started) => started,
        // Some lines have the words of `refuse` already.
        Err(line) => {
            let line = line.strip_prefix("refusing to start: ").unwrap_or(line);
            return refuse(NAME, line);
        }
    };
    if log_to_stderr(NAME).is_err() {
        return refuse(NAME, "the log did not start");
    }
    unlock::log_marker();
    abi.log();
    run(config);
    // Nobody is left who could be told that the time was over.
    let _in_time = log_written_within(LAST_LINES);
    ExitCode::FAILURE
}

/// Steps 1, 2 and 4: the locks, the configuration, the sandbox. An error is the line to end with.
fn start() -> Result<(Config, Abi), &'static str> {
    memory::lock().map_err(memory::Refused::line)?;
    let config = installed(Program::EdgeKeyd, take).map_err(Error::line)?;
    let abi = with_view(sandbox::confine).map_err(sandbox::Refused::line)?;
    Ok((config, abi))
}

/// Gives `act` the view of step 4: the directory of each socket that `socket::bind` makes, in the order of `PLACES`.
fn with_view<R>(act: impl FnOnce(&View<'_>) -> R) -> R {
    let [smtpd, out, spool] = PLACES.map(|place| Path::new(RUN).join(place.directory));
    act(&View {
        sockets: [&smtpd, &out, &spool],
    })
}

/// An install without an entry of `dkim` does not start.
fn take(config: &Verified) -> Result<Config, Error> {
    Ok(Config {
        install_id: *config.install_id(),
        seal_keys: config.edge()?.seal_keys.clone(),
        dkim: config.dkim()?.to_vec(),
        link: config.link()?.clone(),
    })
}

/// Steps 6 to 9: the keys, the sockets, and serving. It comes back only when that is over, and the log says why.
fn run(config: Config) {
    // Both, so that a release names all that it lacks.
    let keys = keys(&config);
    let audit = CountedAudit::open();
    let (Some(keys), Some(audit)) = (keys, audit) else {
        return;
    };
    let settings = settings(config.install_id, config.seal_keys);
    let daemon = Daemon::new(
        settings,
        keys.port_25,
        keys.link,
        keys.seal,
        keys.domains,
        IpcFrames,
        audit.clone(),
    );
    let daemon = match daemon {
        Ok(daemon) => Arc::new(daemon),
        Err(SettingsRefused::OtherSealKey) => {
            error!(
                "refusing to start: the seal key is not that of the last entry in edge.seal_keys"
            );
            return;
        }
        Err(SettingsRefused::LinkKeyShared) => {
            error!("refusing to start: the key of the link serves something else too");
            return;
        }
        Err(SettingsRefused::AuditTooSlow) => {
            error!(
                "refusing to start: the time for the audit does not fit into the wait of edge-spool"
            );
            return;
        }
        Err(_) => {
            error!("refusing to start: the settings of the daemon are refused");
            return;
        }
    };
    let Some(sockets) = socket::bind(Path::new(RUN), EDGE_KEYD, &PLACES) else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let Ok(runtime) = runtime else {
        error!("refusing to start: the system gives no runtime");
        return;
    };
    runtime.block_on(async {
        let mut tasks = JoinSet::new();
        tasks.spawn(audit.write_lines());
        for (listener, role) in sockets {
            let Ok(listener) = UnixListener::from_std(listener) else {
                error!("refusing to start: the system does not watch a socket");
                return;
            };
            let daemon = Arc::clone(&daemon);
            tasks.spawn(async move { serve(listener, role, daemon).await });
        }
        // None of them ends by itself.
        tasks.join_next().await;
        error!("a task of the daemon ended");
    });
}

fn keys(config: &Config) -> Option<Keys> {
    // Never `Stdin` itself, which reads into a buffer that nobody wipes.
    let Ok(input) = io::stdin().as_fd().try_clone_to_owned() else {
        error!("refusing to start: the system gives no second descriptor of standard input");
        return None;
    };
    let input = File::from(input);
    let keys = unlock::unlock(input, &config.dkim, &config.link, &config.seal_keys);
    keys.map_err(unlock::Locked::log).ok()
}

fn settings(install_id: [u8; 16], seal_keys: SealKeys) -> Settings {
    let role = |uid, connections| RoleSettings { uid, connections };
    Settings {
        edge_smtpd: role(EDGE_SMTPD, FROM_SMTPD),
        edge_out: role(EDGE_OUT, FROM_OUT),
        edge_spool: role(EDGE_SPOOL, FROM_SPOOL),
        window: WINDOW,
        sign_tls_requests: REQUESTS,
        sign_seal_requests: REQUESTS,
        sign_dkim_requests: REQUESTS,
        sign_link_requests: LINK_REQUESTS,
        install_id,
        seal_keys,
        // These are ruled (SCR-084, decision 6).
        read_deadline: KEYD_READ,
        write_deadline: KEYD_WRITE,
        audit_deadline: Duration::from_secs(2),
        sign_link_wait: SIGN_LINK_WAIT,
        accept_pause: Duration::from_millis(100),
    }
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;

    /// Set for the program that the test below starts.
    const STARTS: &str = "T13B2B_STARTS";

    /// In a process of its own, because the locks would hold for every other test. So little locked memory that the
    /// first step is refused everywhere (SCR-058). The start with a configuration is in `start_tests.rs`.
    #[test]
    fn the_program_does_not_start() {
        if std::env::var_os(STARTS).is_some() {
            assert_eq!(main(), ExitCode::FAILURE);
            return;
        }
        let output = Command::new("sh")
            .args(["-c", "ulimit -l 64 && exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args([
                "tests::the_program_does_not_start",
                "--exact",
                "--nocapture",
            ])
            .env(STARTS, "")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let said = if cfg!(target_os = "linux") {
            "edge-keyd: refusing to start: step 3, locked memory: the limit on locked memory (RLIMIT_MEMLOCK) is too \
             low; raise it in the unit (LimitMEMLOCK=) or in the container's settings (memlock)\n"
        } else {
            "edge-keyd: refusing to start: only Linux can lock the memory of this process\n"
        };
        assert_eq!(String::from_utf8_lossy(&output.stderr), said);
    }

    /// Card T28c2, test 5. A new field of the view does not compile here until somebody looks at it.
    #[test]
    fn the_view_is_these_places() {
        with_view(|view| {
            let &View { sockets } = view;
            let expected = [
                "/run/inkfoldmail/keyd-smtpd",
                "/run/inkfoldmail/keyd-out",
                "/run/inkfoldmail/keyd-spool",
            ];
            assert_eq!(sockets, expected.map(Path::new));
        });
    }

    /// The memory was measured with these connections (`plan/status/T13b2a.md`), and the deadlines are SCR-084's. The
    /// limit of requests is a working value (OP-13).
    #[test]
    fn inv_1_the_settings_are_those_that_were_measured_and_ruled() {
        let none = SealKeys::new(&[]).ok().unwrap();
        let settings = settings([7; 16], none);
        let roles = [settings.edge_smtpd, settings.edge_out, settings.edge_spool]
            .map(|role| (role.uid, role.connections));
        assert_eq!(roles, [(47_101, 300), (47_102, 64), (47_105, 2)]);
        assert_eq!(settings.sign_link_requests, 20);
        assert_eq!(settings.sign_link_wait.as_secs(), 5);
        assert_eq!(settings.install_id, [7; 16]);
        let times = [
            settings.read_deadline,
            settings.write_deadline,
            settings.audit_deadline,
        ];
        assert_eq!(times.map(|time| time.as_secs()), [1, 1, 2]);
        let requests = [
            settings.sign_tls_requests,
            settings.sign_seal_requests,
            settings.sign_dkim_requests,
        ];
        assert_eq!(requests, [1_200; 3]);
        assert_eq!(settings.window, Duration::from_secs(60));
        assert_eq!(settings.accept_pause, Duration::from_millis(100));
    }
}
