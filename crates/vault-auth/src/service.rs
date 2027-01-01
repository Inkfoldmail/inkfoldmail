//! The life of the process between "the login secret is there" and "the process ends". Each step of the start that
//! fails ends it, with a log line. It never tries again: that is the supervisor's.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use inkfold_authsvc::database::AuthAfterRestore;
use inkfold_authsvc::opaque::ServerSetup;
use inkfold_authsvc::tokens::Rules;
use inkfold_obs::{Registry, error, info};
use tokio::net::UnixListener;
use tokio::runtime::Builder;

use crate::answers::{Answers, Counters, name};
use crate::guesses::Guesses;
use crate::listen::{self, listen};
use crate::socket;

/// Everything that the caller chooses. There is no default for any of it.
pub struct Settings {
    /// The directory of the socket. The deployment makes it (SCR-059, S1).
    pub directory: PathBuf,
    /// The UID of `vault-auth` and the GID of `vault-core`, to which the directory must belong.
    pub owner: u32,
    pub group: u32,
    pub database: PathBuf,
    pub rules: Rules,
    /// For how long an open login may be finished.
    pub open_seconds: u64,
    pub listener: listen::Settings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Nothing was served.
    NotStarted,
    /// The caller asked for it, and every question that was read has its answer.
    Quit,
}

/// Locks the directory of the socket, opens the database twice, deletes the expired tokens, and serves until `quit`
/// ends. Blocks. `now`, in seconds since 1970, is for the database at the start alone; every later time of a token comes
/// from `vault-core`.
pub fn run(
    settings: &Settings,
    setup: ServerSetup,
    now: u64,
    registry: &Registry,
    quit: impl Future<Output = ()>,
) -> End {
    // `Instant` never runs back. If it stands still while the host sleeps, a wait gets longer.
    let start = Instant::now();
    let clock = Box::new(move || start.elapsed().as_secs());
    let guesses = Guesses::new(settings.open_seconds, setup, clock);
    let Ok(counters) = Counters::new(registry) else {
        error!("the counters cannot be made");
        return End::NotStarted;
    };

    // First, so that no second process gets as far as the database.
    let held = match socket::lock(&settings.directory, settings.owner, settings.group) {
        Ok(held) => held,
        Err(error) => return no_listener(&error),
    };
    // Without this line an opening that hangs on the disk would show nothing.
    info!("opening the login database");
    let answers = Answers::open(&settings.database, settings.rules, now, guesses, counters);
    let answers = match answers {
        Ok(answers) => Arc::new(answers),
        Err(error) => {
            let (what, code) = name(error);
            error!("the login database does not open", what = what, code = code);
            return End::NotStarted;
        }
    };
    // A restored database is closed before anybody can ask, so before the socket is there.
    if close_after_restore(&settings.database, &answers).is_none() {
        error!("a restore is not closed");
        return End::NotStarted;
    }
    match held
        .bind()
        .and_then(|socket| serve(socket, answers, settings.listener, quit))
    {
        Ok(()) => End::Quit,
        Err(error) => no_listener(&error),
    }
}

/// SCR-078, R2, if the folder of the database has the mark `closing`. The mark goes only after the closing is on disk.
/// `None` for every failure, also for a mark that is no plain file.
fn close_after_restore(database: &Path, answers: &Answers) -> Option<()> {
    if let Some(mark) = AuthAfterRestore::found(database.parent()?).ok()? {
        answers.close_all(&mark).ok()?;
        mark.finish().ok()?;
    }
    Some(())
}

fn no_listener(error: &io::Error) -> End {
    let os_error = error.raw_os_error().unwrap_or(0);
    error!("the listener does not start", os_error = os_error);
    End::NotStarted
}

fn serve(
    socket: std::os::unix::net::UnixListener,
    answers: Arc<Answers>,
    settings: listen::Settings,
    quit: impl Future<Output = ()>,
) -> io::Result<()> {
    // Tokio asserts it in a debug build. In a release build a blocking socket would hold up everything.
    socket.set_nonblocking(true)?;
    // One thread: it only moves frames.
    let runtime = Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let listener = UnixListener::from_std(socket)?;
        info!("serving");
        listen(listener, answers, settings, quit).await;
        Ok(())
    })
}
