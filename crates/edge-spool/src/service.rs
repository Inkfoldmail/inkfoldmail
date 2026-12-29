//! The life of the process between "the configuration is verified" and "the process ends" (card T15g1): it opens the
//! spool once, serves it, and says how the process has to end. It never tries again: that is the supervisor's.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io;
use std::os::unix::net::UnixListener as Socket;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use inkfold_obs::{error, info, warn};
use inkfold_spool::{Error, Spool, VspHeader};
use tokio::net::UnixListener;
use tokio::runtime::Builder;
use tokio::select;
use tokio::time::sleep;

use crate::receive::{self, Ended, listen};
use crate::stop::{Stop, end_process};
use crate::store::{Files, Store};

/// How often [`run`] looks for a call that hangs.
const LOOK: Duration = Duration::from_secs(10);

/// Everything that the caller chooses. There is no default for any of it.
pub struct Settings {
    /// The directory of the spool, with `tmp` and `ready` in it. Nobody here makes them.
    pub root: PathBuf,
    pub limit_bytes: u64,
    pub listener: receive::Settings,
    /// A call into the spool that takes longer is reported. Nothing else happens to it.
    pub slow_call: Duration,
}

/// How [`run`] ended. [`finish`] is what the process does with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Nothing was served.
    NotStarted,
    /// The spool has stopped. Calls into it may still hang.
    Stopped,
    /// The caller asked for it, and every message is stored or undone.
    Quit,
}

/// Opens the spool, serves it until it stops or `quit` ends, and logs why if it does not start. Blocks. `socket` is
/// called once the lock of the spool is held, so it may remove a file that a crash left. Only the first call in a
/// process opens the spool, and the lock is held until the process ends.
pub fn run(
    settings: Settings,
    socket: impl FnOnce() -> io::Result<Socket>,
    quit: impl Future<Output = ()>,
) -> End {
    run_with(settings, Files, LOOK, socket, quit)
}

/// Ends the process. The caller does not return from `main` instead.
pub fn finish(end: End) -> ! {
    match end {
        End::NotStarted | End::Stopped => end_process(),
        End::Quit => std::process::exit(0),
    }
}

/// [`run`] with the store and the time between two looks, which the tests choose.
fn run_with<S: Store>(
    settings: Settings,
    store: impl FnOnce(&'static Spool) -> S,
    look: Duration,
    socket: impl FnOnce() -> io::Result<Socket>,
    quit: impl Future<Output = ()>,
) -> End {
    let Some(spool) = open(&settings) else {
        return End::NotStarted;
    };
    let calls = Arc::<Calls>::default();
    let store = Arc::new(Timed {
        store: store(spool),
        calls: Arc::clone(&calls),
    });
    match serve(settings, store, &calls, look, socket, quit) {
        Ok(Ended::Stopped) => End::Stopped,
        Ok(Ended::Quit) => End::Quit,
        Err(error) => {
            error!("the listener does not start", os_error = os_error(&error));
            End::NotStarted
        }
    }
}

/// The only place in the program that opens the spool.
fn open(settings: &Settings) -> Option<&'static Spool> {
    static CALLED: AtomicBool = AtomicBool::new(false);
    static SPOOL: OnceLock<Spool> = OnceLock::new();
    if CALLED.swap(true, SeqCst) {
        error!("this process has opened its spool before");
        return None;
    }
    // Without this line an opening that hangs on the disk would show nothing.
    info!("opening the spool");
    let (spool, found) = match Spool::open(&settings.root, settings.limit_bytes) {
        Ok(opened) => opened,
        Err(error) => {
            log_failure(&error);
            return None;
        }
    };
    macro_rules! log_found {
        ($level:ident) => {
            $level!(
                "the spool is open",
                removed = found.removed,
                foreign = found.foreign,
                taken_back = found.taken_back,
                broken_lists = found.broken_lists
            )
        };
    }
    if found.foreign > 0 || found.broken_lists > 0 {
        log_found!(warn);
    } else {
        log_found!(info);
    }
    Some(SPOOL.get_or_init(|| spool))
}

fn log_failure(error: &Error) {
    match error {
        Error::Locked => error!("the spool is held by another process"),
        Error::BadDirectory => error!("the directories of the spool are not as they must be"),
        // Its name holds an account id. The operator's guide says how to find it.
        Error::UnreadableList { error, .. } => {
            error!(
                "a list in the spool cannot be read",
                os_error = os_error(error)
            );
        }
        Error::NoRoom => error!("the disk is too full to open the spool"),
        Error::Io(error) => error!("the spool does not open", os_error = os_error(error)),
        _ => error!("the spool does not open", os_error = 0),
    }
}

/// The number of the system's error, or 0 if it has none.
fn os_error(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(0)
}

fn serve<S: Store>(
    settings: Settings,
    store: Arc<S>,
    calls: &Calls,
    look: Duration,
    socket: impl FnOnce() -> io::Result<Socket>,
    quit: impl Future<Output = ()>,
) -> io::Result<Ended> {
    let socket = socket()?;
    // Tokio asserts it in a debug build. In a release build a blocking socket would hold up everything.
    socket.set_nonblocking(true)?;
    // One thread: it only moves frames, since every message has its own.
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let ended = runtime.block_on(async {
        let listener = UnixListener::from_std(socket)?;
        select! {
            ended = listen(listener, store, settings.listener, Stop::new(), quit) => Ok(ended),
            // It never ends, so `listen` always runs to its own end.
            never = watch(calls, settings.slow_call, look) => match never {},
        }
    });
    // Not dropped: that would wait for calls that may hang on the disk.
    runtime.shutdown_background();
    ended
}

/// Reports once that calls hang, and once that none does any more.
async fn watch(calls: &Calls, slow_call: Duration, look: Duration) -> Infallible {
    let mut reported = false;
    loop {
        sleep(look).await;
        let (count, oldest) = calls.longer_than(slow_call);
        let any = count > 0;
        if any && !reported {
            let seconds = oldest.as_secs();
            error!(
                "calls into the spool hang",
                seconds = seconds,
                calls = count
            );
        } else if reported && !any {
            info!("no call into the spool hangs any more");
        }
        reported = any;
    }
}

/// When each call into the spool that still runs began. The key is a running number.
#[derive(Default)]
pub struct Calls(Mutex<BTreeMap<u64, Instant>>);

impl Calls {
    /// Nothing panics while it is locked, and a count is better than none.
    fn running(&self) -> MutexGuard<'_, BTreeMap<u64, Instant>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn time<T>(&self, call: impl FnOnce() -> T) -> T {
        /// Ends the call also if it panics.
        struct Running<'a>(&'a Calls, u64);

        impl Drop for Running<'_> {
            fn drop(&mut self) {
                self.0.running().remove(&self.1);
            }
        }

        let mut running = self.running();
        let number = running.last_key_value().map_or(0, |(last, _)| last + 1);
        running.insert(number, Instant::now());
        drop(running);
        let _running = Running(self, number);
        call()
    }

    /// The number of the calls that have taken longer, and the time of the oldest.
    pub fn longer_than(&self, limit: Duration) -> (usize, Duration) {
        let running = self.running();
        let times = running.values().map(Instant::elapsed);
        let long = times.filter(|time| *time > limit);
        long.fold((0, Duration::ZERO), |(count, oldest), time| {
            (count + 1, oldest.max(time))
        })
    }
}

/// A store whose calls are timed. An undo is no call of [`Store`], so one that hangs is not seen.
struct Timed<S> {
    store: S,
    calls: Arc<Calls>,
}

impl<S: Store> Store for Timed<S> {
    type Message = S::Message;
    type Writer = S::Writer;

    fn message(&self) -> Self::Message {
        self.store.message()
    }

    fn create(&self, message: Self::Message, header: &VspHeader) -> Result<Self::Writer, Error> {
        self.calls.time(|| self.store.create(message, header))
    }

    fn write(&self, writer: Self::Writer, bytes: &[u8]) -> Result<Self::Writer, Error> {
        self.calls.time(|| self.store.write(writer, bytes))
    }

    fn finish(&self, writer: Self::Writer, edge_sig: &[u8; 64]) -> Result<Self::Message, Error> {
        self.calls.time(|| self.store.finish(writer, edge_sig))
    }

    fn commit(&self, message: Self::Message) -> Result<(), Error> {
        self.calls.time(|| self.store.commit(message))
    }

    fn has_stopped(&self) -> bool {
        self.store.has_stopped()
    }
}

#[cfg(test)]
mod tests;
