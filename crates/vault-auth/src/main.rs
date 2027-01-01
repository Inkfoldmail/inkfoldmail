#![forbid(unsafe_code)]
//! The `vault-auth` binary (spec B4; `scr/064-vault-auth-socket.md`): it owns `auth.db`, the login secret and the open
//! logins, and answers `vault-core` alone. Only a test install starts (SCR-074, part 2): a release has no way to unlock
//! its login secret, and refuses. A signal ends the process as a crash does.
//!
//! Not reviewed by a cryptographer (spec B6.9). For disposable test keys only.

use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use inkfold_authsvc::tokens::Rules;
use inkfold_config::{Error, Program, installed};
use inkfold_obs::{Registry, error, info, log_to_stderr, log_written_within, refuse};
use sandbox::{Abi, View};
use tokio::time::sleep;

mod answers;
mod guesses;
mod listen;
mod sandbox;
// Here and not in `sandbox`, which `one_thread.rs` has too.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod sandbox_tests;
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

/// The folder of `vault-auth` (SCR-104).
const FOLDER: &str = "/auth";

/// The directory of its socket. The deployment makes it (SCR-059, S1).
const SOCKETS: &str = "/run/inkfoldmail/auth-core";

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
    let abi = match start() {
        Ok(abi) => abi,
        // The lines of the sandbox have the words of `refuse` already.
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
    serve();
    // Nobody is left who could be told that the time was over.
    let _in_time = log_written_within(LAST_LINES);
    ExitCode::FAILURE
}

/// Steps 1, 2 and 4: the locks, the configuration, the sandbox. An error is the line to end with.
fn start() -> Result<Abi, &'static str> {
    lock()?;
    // No setting of this process is in the file yet: it has to be good, and of this install.
    installed(Program::VaultAuth, |_| Ok(())).map_err(Error::line)?;
    // Before any thread starts: what is confined is the only thread there is.
    sandbox::confine(&view()).map_err(sandbox::Refused::line)
}

/// What the process may reach: its folder and the directory of its socket (SCR-104).
fn view() -> View<'static> {
    View {
        folder: Path::new(FOLDER),
        socket: Path::new(SOCKETS),
    }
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
    // Held until this function ends, which is the end of the process.
    let Ok(_held) = lock_folder(Path::new(FOLDER)) else {
        error!("refusing to start: the folder of the login database is held, or cannot be locked");
        return;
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

/// The lock of SCR-078, S1, on the folder as SCR-104 moves it: as long as it is held, no restore runs beside this
/// process.
fn lock_folder(folder: &Path) -> io::Result<File> {
    let held = File::open(folder)?;
    held.try_lock()?;
    Ok(held)
}

fn settings() -> service::Settings {
    service::Settings {
        directory: SOCKETS.into(),
        owner: VAULT_AUTH,
        group: VAULT_CORE,
        database: Path::new(FOLDER).join("auth.db"),
        rules: Rules {
            access_seconds: 900,
            refresh_seconds: 30 * 86_400,
            late_seconds: 120,
            max_access: 32,
        },
        open_seconds: 60,
        // No text gives the last four, and all are to be measured before real mail. The pool of `vault-core` (card
        // T22d4) has to be smaller than `connections` and to close an idle connection sooner than `idle`.
        listener: listen::Settings {
            uid: VAULT_CORE,
            // *judgment*
            connections: 64,
            // *judgment*
            idle: Duration::from_secs(60),
            // *judgment*
            frame: Duration::from_secs(5),
            // *judgment*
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
        if let Some([damaged, reused, late, waits, full]) = changed(&mut last, registry) {
            info!(
                "counters",
                damaged_records = damaged,
                reused_tokens = reused,
                late_copies = late,
                refused_waits = waits,
                refused_full = full
            );
        }
    }
}

/// The counters, if one of them is not what `last` has, which then has them.
fn changed(last: &mut [u64; 5], registry: &Registry) -> Option<[u64; 5]> {
    let now = counted(registry);
    (std::mem::replace(last, now) != now).then_some(now)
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

    /// Taken apart without `..`, so that a third place of the view has to come here.
    #[test]
    fn the_view_is_the_folder_and_the_directory_of_the_socket() {
        let View { folder, socket } = view();
        assert_eq!(folder.to_str(), Some("/auth"));
        assert_eq!(socket.to_str(), Some("/run/inkfoldmail/auth-core"));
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
        // A name that begins like a counted one is another counter.
        counter(metric!(
            "inkfoldmail_vault_auth_late_copies_total_of_others",
            "o"
        ))
        .add([], 7);
        assert_eq!(counted(&registry), [0, 3, 0, 0, 1]);
    }

    #[test]
    fn the_counters_are_given_only_when_one_has_changed() {
        let registry = Registry::default();
        let mut last = [0; 5];
        assert_eq!(changed(&mut last, &registry), None);
        let waits = metric!("inkfoldmail_vault_auth_refused_waits_total", "w");
        let waits = registry.counter(waits).unwrap();
        waits.add([], 2);
        assert_eq!(changed(&mut last, &registry), Some([0, 0, 0, 2, 0]));
        assert_eq!(changed(&mut last, &registry), None);
    }

    #[test]
    fn a_folder_is_locked_by_one_holder_at_a_time() {
        let folder = std::env::temp_dir().join(format!("t22d3b-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let held = lock_folder(&folder).unwrap();
        assert!(lock_folder(&folder).is_err());
        drop(held);
        assert!(lock_folder(&folder).is_ok());
        std::fs::remove_dir(&folder).unwrap();
        assert!(lock_folder(&folder).is_err());
    }
}
