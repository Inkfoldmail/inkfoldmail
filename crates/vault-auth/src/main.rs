#![forbid(unsafe_code)]
//! The `vault-auth` binary (spec B4; `scr/064-vault-auth-socket.md`): it owns `auth.db`, the login secret and the open
//! logins, and answers `vault-core` alone. Only a test install starts (SCR-074, part 2): a release has no way to unlock
//! its login secret, and refuses. A signal ends the process as a crash does.
//!
//! Not reviewed by a cryptographer (spec B6.9). For disposable test keys only.

use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use inkfold_authsvc::tokens::Rules;
use inkfold_config::{Error, Program, installed};
use inkfold_obs::{Registry, error, info, log_to_stderr, log_written_within, refuse};
use tokio::time::sleep;

mod answers;
mod guesses;
mod listen;
mod sandbox;
mod seldom;
mod service;
mod socket;
mod unlock;

/// The name of the binary, in the log and in a refusal.
const NAME: &str = "vault-auth";

/// How long the end waits for the last lines of the log.
const LAST_LINES: Duration = Duration::from_secs(1);

/// The ids of the vault (SCR-074, part 3).
const VAULT_AUTH: u32 = 47_202;
const VAULT_CORE: u32 = 47_201;

/// How often the counters go to the log, if one of them has changed.
const COUNTED_EVERY: Duration = Duration::from_secs(60);

/// The counters of [`answers::Counters`], by their names.
const COUNTED: [&str; 5] = [
    "inkfoldmail_vault_auth_damaged_records_total",
    "inkfoldmail_vault_auth_reused_tokens_total",
    "inkfoldmail_vault_auth_late_copies_total",
    "inkfoldmail_vault_auth_refused_waits_total",
    "inkfoldmail_vault_auth_refused_full_total",
];

/// The steps of SCR-074, part 1, in their order. Up to the log there is one thread, and a refusal is one line. Whatever
/// comes back here has gone wrong, so the end is always a failure.
fn main() -> ExitCode {
    if let Err(line) = start() {
        // Some lines have the words of `refuse` already.
        let line = line.strip_prefix("refusing to start: ").unwrap_or(line);
        return refuse(NAME, line);
    }
    if log_to_stderr(NAME).is_err() {
        return refuse(NAME, "the log did not start");
    }
    unlock::log_marker();
    serve();
    // Nobody is left who could be told that the time was over.
    let _in_time = log_written_within(LAST_LINES);
    ExitCode::FAILURE
}

/// Steps 1 and 2: the locks and the configuration. The sandbox of step 4 comes here, after them (card T28d). An error is
/// the line to end with.
fn start() -> Result<(), &'static str> {
    lock()?;
    // No setting of this process is in the file yet: it has to be good, and of this install.
    installed(Program::VaultAuth, |_| Ok(())).map_err(Error::line)
}

/// No core file and no dump (SCR-058, steps 1 and 2): this process holds the login secret.
#[cfg(target_os = "linux")]
fn lock() -> Result<(), &'static str> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};

    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none)
        .map_err(|_| "step 1, no core file (RLIMIT_CORE), was refused")?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|_| "step 2, no dump (PR_SET_DUMPABLE), was refused")
}

#[cfg(not(target_os = "linux"))]
fn lock() -> Result<(), &'static str> {
    Err("only Linux can keep this process from leaving a core file or a dump")
}

/// Steps 6 to 9: the login secret, the database, the socket, and serving. It comes back only when that is over, and the
/// log says why.
fn serve() {
    // Never `Stdin` itself, which reads into a buffer that nobody wipes.
    let Ok(input) = io::stdin().as_fd().try_clone_to_owned() else {
        error!("refusing to start: the system gives no second descriptor of standard input");
        return;
    };
    let setup = match unlock::unlock(File::from(input)) {
        Ok(setup) => setup,
        Err(locked) => return locked.log(),
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        error!("refusing to start: the clock of this host is before 1970");
        return;
    };
    let registry = Registry::default();
    service::run(
        &settings(),
        setup,
        now.as_secs(),
        &registry,
        report(&registry),
    );
}

fn settings() -> service::Settings {
    service::Settings {
        directory: "/run/inkfoldmail/auth-core".into(),
        owner: VAULT_AUTH,
        group: VAULT_CORE,
        database: "/auth/auth.db".into(),
        rules: Rules {
            access_seconds: 900,
            refresh_seconds: 30 * 86_400,
            late_seconds: 120,
            max_access: 32,
        },
        open_seconds: 60,
        // shortcut: no text gives these four. To be measured with the pool of `vault-core` (card T22d4), which has to
        // be smaller than `connections` and close an idle connection sooner than `idle`.
        listener: listen::Settings {
            uid: VAULT_CORE,
            connections: 64,
            idle: Duration::from_secs(60),
            frame: Duration::from_secs(5),
            answer: Duration::from_secs(5),
        },
    }
}

/// Writes the counters to the log when they have changed, since nothing reads the [`Registry`] yet. It never ends, so
/// it is also the wish to quit that never comes.
async fn report(registry: &Registry) {
    let mut last = [0; 5];
    loop {
        sleep(COUNTED_EVERY).await;
        let now = counted(registry);
        if now != last {
            let [damaged, reused, late, waits, full] = now;
            info!(
                "counters",
                damaged_records = damaged,
                reused_tokens = reused,
                late_copies = late,
                refused_waits = waits,
                refused_full = full
            );
            last = now;
        }
    }
}

/// In the order of [`COUNTED`]. A counter that was never added to has no line, and is 0.
fn counted(registry: &Registry) -> [u64; 5] {
    let mut text = String::new();
    // Writing into a `String` does not fail.
    registry.write_prometheus(&mut text).ok();
    COUNTED.map(|name| {
        let mut lines = text.lines().filter_map(|line| line.strip_prefix(name));
        let value = lines.find_map(|rest| rest.strip_prefix(' ')?.parse().ok());
        value.unwrap_or(0)
    })
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use inkfold_obs::metric;

    use super::*;

    /// Set for the program that the test below starts.
    const STARTS: &str = "T22D3B_STARTS";

    /// In a process of its own, because the first steps would hold for every other test. This machine has no
    /// configuration, and not every one is Linux. The start with a configuration is in `answers/tests/started.rs`.
    #[test]
    fn the_program_does_not_start() {
        if std::env::var_os(STARTS).is_some() {
            assert_eq!(main(), ExitCode::FAILURE);
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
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
            "vault-auth: refusing to start: a file of the configuration is missing or is not as it must be\n"
        } else {
            "vault-auth: refusing to start: only Linux can keep this process from leaving a core file or a dump\n"
        };
        assert_eq!(String::from_utf8_lossy(&output.stderr), said);
    }

    #[test]
    fn the_settings_are_those_of_the_texts() {
        let settings = settings();
        assert_eq!(
            settings.directory.to_str(),
            Some("/run/inkfoldmail/auth-core")
        );
        assert_eq!(settings.database.to_str(), Some("/auth/auth.db"));
        let ids = [settings.owner, settings.group, settings.listener.uid];
        assert_eq!(ids, [47_202, 47_201, 47_201]);
        let rules = settings.rules;
        assert_eq!(
            [
                rules.access_seconds,
                rules.refresh_seconds,
                rules.late_seconds
            ],
            [900, 2_592_000, 120]
        );
        assert_eq!((rules.max_access, settings.open_seconds), (32, 60));
    }

    /// The names that the log takes its numbers from are those that are counted.
    #[test]
    fn each_counter_of_the_answers_is_read() {
        let registry = Registry::default();
        assert!(answers::Counters::new(&registry).is_ok());
        let mut text = String::new();
        registry.write_prometheus(&mut text).unwrap();
        for name in COUNTED {
            assert!(text.contains(&format!("# TYPE {name} counter\n")), "{text}");
        }
        assert_eq!(counted(&registry), [0; 5]);
    }

    #[test]
    fn a_counter_is_read_by_its_whole_name() {
        let registry = Registry::default();
        let counter = |name| registry.counter(name).unwrap();
        counter(metric!("inkfoldmail_vault_auth_reused_tokens_total", "r")).add([], 3);
        counter(metric!("inkfoldmail_vault_auth_refused_full_total", "f")).add([], 1);
        assert_eq!(counted(&registry), [0, 3, 0, 0, 1]);
    }
}
