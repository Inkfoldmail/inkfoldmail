//! The life of the process between "the configuration is verified" and "the process ends" (card T15g1): it opens the
//! spool once, serves it, hands what is stored to the vault meanwhile (card T15g3a), and says how the process has to
//! end. It never tries again: that is the supervisor's.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::pending;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io;
use std::os::unix::net::UnixListener as Socket;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use inkfold_config::Pin;
use inkfold_evp::{FRAME, FrameError, HANDSHAKE, PING_EVERY, SILENT};
use inkfold_obs::{Registry, error, info, warn};
use inkfold_spool::{Error, Spool, VspHeader};
use tokio::net::UnixListener;
use tokio::runtime::Builder;
use tokio::time::sleep;
use tokio::{select, spawn};

use crate::attempts::{self, Connect, keep_up};
use crate::keys::{self, Keys};
use crate::link::{self, Link, Times};
use crate::out;
use crate::port::{self, OFFERED, SpoolPort};
use crate::receive::{self, Ended, listen};
use crate::routes::{self, Routes, Why};
use crate::socket;
use crate::staging::{self, Disk, START, Space, Stages, Staging, Start, Unnamed};
use crate::stop::{Stop, end_process, exit};
use crate::store::{Files, Store};

/// The times that [`run`] uses. They are constants and no settings (SCR-055, section 5).
const PACE: Pace = Pace {
    look: Duration::from_secs(10),
    handshake: HANDSHAKE,
    link: Times {
        frame: FRAME,
        ping_every: PING_EVERY,
        silent: SILENT,
    },
    start: START,
};

#[derive(Clone, Copy)]
struct Pace {
    /// How often to look for a call that hangs.
    look: Duration,
    /// For [`keep_up`].
    handshake: Duration,
    link: Times,
    /// No time: how the start sees the disk, which the tests choose too.
    start: Start,
}

/// Everything that the caller chooses. There is no default for any of it.
pub struct Settings {
    /// The directory of the spool, with `tmp`, `ready` and `staging` in it. Nobody here makes them.
    pub root: PathBuf,
    pub limit_bytes: u64,
    pub listener: receive::Settings,
    /// A call into the spool that takes longer is reported. Nothing else happens to it.
    pub slow_call: Duration,
    /// The folder of the Directory, which the deployment makes (SCR-088, decision 7).
    pub routes: PathBuf,
    /// The UID of this daemon and the GID of `edge-smtpd`, which the folder of the Directory has to have, **and the
    /// folder of the keys too**.
    pub routes_owner: (u32, u32),
    /// `vault.directory_key` of the signed configuration.
    pub directory_key: [u8; 32],
    pub install_id: [u8; 16],
    /// The folder of the accounts' keys, which the deployment makes (SCR-004, part b, K5).
    pub keys: PathBuf,
    /// The pinned accounts of the signed configuration, in its order. **The file of every other account is deleted at
    /// the start.**
    pub pins: Vec<Pin>,
    /// The `version` of that configuration. A line about a pin names it, because positions move.
    pub config_version: u64,
}

/// The inbound listener and the optional outgoing listener with the UID it serves.
pub type Sockets = (Socket, Option<(u32, Socket)>);

/// Binds both listeners after the spool has taken its lock.
pub fn bind_sockets(
    inbound: socket::Directory<'_>,
    outbound: socket::Directory<'_>,
    out_uid: u32,
) -> io::Result<Sockets> {
    let (inbound, outbound) = socket::bind_pair(inbound, outbound)?;
    Ok((inbound, Some((out_uid, outbound))))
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

/// Opens the spool, serves it until it stops or `quit` ends, and logs why if it does not start. Blocks. `sockets` is
/// called once the lock of the spool is held, so it may remove files that a crash left. Only the first call in a
/// process opens the spool, and the lock is held until the process ends.
///
/// From the moment the listener stands, `connect` is asked for connections to the vault. **What the vault has
/// acknowledged is deleted.** A record that is on its way at the end goes again at the next start.
///
/// A folder of the Directory or of the keys that is not as it must be is a failed start. `registry` gets the counters.
/// Without a second listener nobody takes outgoing mail, and each `Submit` is answered with `Later`.
pub fn run(
    settings: Settings,
    registry: &Registry,
    sockets: impl FnOnce() -> io::Result<Sockets>,
    connect: impl Connect + Send + 'static,
    quit: impl Future<Output = ()>,
) -> End {
    run_with(settings, registry, Files, PACE, sockets, connect, quit)
}

/// Ends the process. The caller does not return from `main` instead.
pub fn finish(end: End) -> ! {
    match end {
        End::NotStarted | End::Stopped => end_process(),
        End::Quit => exit(0),
    }
}

/// [`run`] with the store and the times, which the tests choose.
fn run_with<S: Store>(
    settings: Settings,
    registry: &Registry,
    store: impl FnOnce(&'static Spool) -> S,
    pace: Pace,
    sockets: impl FnOnce() -> io::Result<Sockets>,
    connect: impl Connect + Send + 'static,
    quit: impl Future<Output = ()>,
) -> End {
    let Some(spool) = open(&settings, pace.start) else {
        return End::NotStarted;
    };
    let Some(routes) = routes_of(&settings, registry) else {
        return End::NotStarted;
    };
    let Some(keys) = keys_of(&settings, registry) else {
        return End::NotStarted;
    };
    let stop = Stop::new();
    let calls = Arc::<Calls>::default();
    let port = SpoolPort::new(spool, stop.clone(), Arc::clone(&calls), log_port);
    let port = Arc::new(port.with_keys(Arc::clone(&keys)));
    let (socket, out) = match sockets().and_then(nonblocking) {
        Ok(sockets) => sockets,
        Err(error) => return end(Err(error)),
    };
    let pipe = port.pipe();
    let listed = Arc::clone(&port);
    let directories = port.directories();
    let work = async move {
        // Neither ends before the spool has stopped, but for a fault.
        select! {
            _ = listed.work() => {}
            () = routes::work(routes, directories) => {}
            () = keys::work(keys) => {}
            () = serve_out(out, pipe) => {}
        }
    };
    let stored = Arc::clone(&port);
    let store = Timed {
        store: store(spool),
        calls,
        committed: move || stored.stored(),
    };
    let mut link = Link::new(OFFERED, seed(), pace.link);
    let link =
        async move { keep_up(&mut link, &connect, &*port, pace.handshake, &log_attempts).await };
    let staging = staging_in(&settings, (pace.start.disk)(), Arc::clone(&store.calls));
    end(serve(
        settings,
        (store, staging),
        pace.look,
        &stop,
        (link, work),
        || Ok(socket),
        quit,
    ))
}

fn nonblocking((inbound, outbound): Sockets) -> io::Result<Sockets> {
    if let Some((_, socket)) = &outbound {
        socket.set_nonblocking(true)?;
    }
    Ok((inbound, outbound))
}

/// Serves `edge-out` until the spool stops. It ends only if the runtime does not take the socket.
async fn serve_out(out: Option<(u32, Socket)>, pipe: out::Pipe) {
    let Some((uid, socket)) = out else {
        return pending().await;
    };
    match UnixListener::from_std(socket) {
        Ok(listener) => match out::serve(listener, pipe, uid, FRAME).await {},
        Err(error) => error!("the listener does not start", os_error = os_error(&error)),
    }
}

/// The check of the folder, and what stores a Directory into it.
fn routes_of(settings: &Settings, registry: &Registry) -> Option<Arc<Routes>> {
    let (owner, group) = settings.routes_owner;
    if !routes::folder_is_right(&settings.routes, owner, group) {
        error!("the folder of the directory is not as it must be");
        return None;
    }
    let routes = Routes::new(
        settings.routes.clone(),
        settings.directory_key,
        settings.install_id,
        routes::HOST,
        registry,
        log_routes,
    );
    let Ok(routes) = routes else {
        error!("the counter of the directory cannot be registered");
        return None;
    };
    Some(Arc::new(routes))
}

/// The check of the folder, the files that have no pin any more, and what stores a `KeyBundle`.
fn keys_of(settings: &Settings, registry: &Registry) -> Option<Arc<Keys>> {
    let (owner, group) = settings.routes_owner;
    if !routes::folder_is_right(&settings.keys, owner, group) {
        error!("the folder of the keys is not as it must be");
        return None;
    }
    let keys = Keys::new(
        settings.keys.clone(),
        settings.pins.clone(),
        settings.install_id,
        settings.config_version,
        routes::HOST,
        registry,
        log_keys,
    );
    let Ok(keys) = keys else {
        error!("the counter of the keys cannot be registered");
        return None;
    };
    keys.sweep();
    Some(Arc::new(keys))
}

/// For the operator. Must not block or panic, as [`log_port`].
fn log_keys(notice: keys::Notice) {
    let keys::Notice { cause, pin, config } = notice;
    match pin {
        Some(pin) => error!(
            "the keys of an account need a look",
            cause = cause,
            pin = pin,
            config_version = config
        ),
        None => error!(
            "the keys of an account need a look",
            cause = cause,
            config_version = config
        ),
    }
}

/// For the operator. Must not block or panic, as [`log_port`].
fn log_routes(notice: routes::Notice) {
    match notice {
        routes::Notice::Taken { version } => info!("a directory is taken", version = version),
        routes::Notice::Refused {
            why: why @ Why::WriteFailed,
            version: Some(version),
            left_out,
        } => error!(
            "a directory is not safely stored",
            refusal = why,
            version = version,
            left_out = left_out
        ),
        routes::Notice::Refused {
            why,
            version: Some(version),
            left_out,
        } => error!(
            "a directory is refused",
            refusal = why,
            version = version,
            left_out = left_out
        ),
        routes::Notice::Refused {
            why,
            version: None,
            left_out,
        } => error!("a directory is refused", refusal = why, left_out = left_out),
    }
}

fn end(served: io::Result<Ended>) -> End {
    match served {
        Ok(Ended::Stopped) => End::Stopped,
        Ok(Ended::Quit) => End::Quit,
        Err(error) => {
            error!("the listener does not start", os_error = os_error(&error));
            End::NotStarted
        }
    }
}

/// Differs from one start of the process to the next (SCR-043, "The caller on the edge", 1). It is no secret.
fn seed() -> u64 {
    RandomState::new().build_hasher().finish()
}

/// For the operator. Must not block or panic, as [`log_port`].
fn log_attempts(notice: attempts::Notice) {
    match notice {
        attempts::Notice::OtherVersion { ours, vault } => error!(
            "the vault speaks another version of the link",
            ours = ours,
            vault = vault
        ),
        attempts::Notice::Ended(ended) => {
            if let Some(reason) = reason(ended.why) {
                warn!(
                    "the link has ended",
                    reason = reason,
                    not_in_flight = ended.not_in_flight
                );
            }
        }
        attempts::Notice::NoAnswer => {
            warn!("four records have waited an hour for their answer");
        }
        attempts::Notice::MayBeBad(records) => warn!(
            "records may be bad, or too long for the link",
            records = records
        ),
    }
}

/// None for a stop of the spool: [`Stop::raise`] has written the one report.
fn reason(why: link::End) -> Option<&'static str> {
    Some(match why {
        link::End::Closed => "Closed",
        link::End::Refused(FrameError::Length) => "Length",
        link::End::Refused(FrameError::UnknownType) => "UnknownType",
        link::End::Refused(FrameError::WrongDirection) => "WrongDirection",
        link::End::Refused(FrameError::WrongFirst) => "WrongFirst",
        link::End::Refused(FrameError::Order) => "Order",
        link::End::Refused(FrameError::Body) => "Body",
        link::End::Refused(FrameError::OverBudget) => "OverBudget",
        link::End::Stalled => "Stalled",
        link::End::Unfinished => "Unfinished",
        link::End::EarlyAnswer => "EarlyAnswer",
        link::End::SpoolStopped => return None,
        link::End::SecondWelcome => "SecondWelcome",
        link::End::Silent => "Silent",
        link::End::Stuck => "Stuck",
    })
}

fn log_port(notice: port::Notice) {
    match notice {
        port::Notice::Damaged => error!("a stored record is damaged"),
        port::Notice::Missing => error!("the file of a stored record is gone"),
        port::Notice::Unsendable => error!("a stored record cannot be sent"),
        port::Notice::NotRead => error!("the disk does not give a record"),
        port::Notice::NotListed => error!("the spool cannot be listed"),
        port::Notice::NotDeleted => error!("a delivered record cannot be deleted"),
    }
}

/// The only place in the program that opens the spool.
fn open(settings: &Settings, start: Start) -> Option<&'static Spool> {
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
    // Behind the lock of the spool, and before anything is served.
    let Some(staged) = staging::sweep(&settings.root, start) else {
        log_failure(&Error::BadDirectory);
        return None;
    };
    macro_rules! log_found {
        ($level:ident) => {
            $level!(
                "the spool is open",
                removed = found.removed,
                foreign = found.foreign,
                taken_back = found.taken_back,
                broken_lists = found.broken_lists,
                staging_removed = staged.removed,
                staging_left = staged.left
            )
        };
    }
    if found.foreign > 0 || found.broken_lists > 0 || staged.left > 0 {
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

/// `link` is [`keep_up`] and [`SpoolPort::work`]. They start once the listener stands.
fn serve<S: Store, F: Fn() + Send + Sync + 'static>(
    settings: Settings,
    (store, staging): (Timed<S, F>, Staging),
    look: Duration,
    stop: &Stop,
    link: (
        impl Future<Output: Send> + Send + 'static,
        impl Future<Output: Send> + Send + 'static,
    ),
    socket: impl FnOnce() -> io::Result<Socket>,
    quit: impl Future<Output = ()>,
) -> io::Result<Ended> {
    let socket = socket()?;
    // Tokio asserts it in a debug build. In a release build a blocking socket would hold up everything.
    socket.set_nonblocking(true)?;
    // One thread: it only moves frames, since every message has its own, and so has every call of the link.
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let calls = Arc::clone(&store.calls);
    let store = Served(store, staging);
    let ended = runtime.block_on(async {
        let listener = UnixListener::from_std(socket)?;
        select! {
            ended = listen(listener, Arc::new(store), settings.listener, stop.clone(), quit) => Ok(ended),
            // These never end, so `listen` always runs to its own end.
            never = watch(&calls, settings.slow_call, look) => match never {},
            never = stop_after(link.0, stop) => match never {},
            never = stop_after(link.1, stop) => match never {},
        }
    });
    // Not dropped: that would wait for calls that may hang on the disk.
    runtime.shutdown_background();
    ended
}

/// What staging needs, with its calls timed beside those into the spool.
fn staging_in(settings: &Settings, disk: Arc<dyn Disk>, calls: Arc<Calls>) -> Staging {
    let disk = TimedDisk { disk, calls };
    Staging {
        disk: Arc::new(disk),
        directory: settings.root.join("staging"),
        space: Arc::new(Space::new(staging::space_limit(settings.limit_bytes))),
    }
}

/// Runs a part of the link. However it ends, that is a stop: the spool has stopped, or the part has a fault.
async fn stop_after(part: impl Future<Output: Send> + Send + 'static, stop: &Stop) -> Infallible {
    // A task, so that a panic ends here and does not unwind through the runtime.
    spawn(part).await.ok();
    stop.raise();
    pending().await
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
struct Timed<S, F> {
    store: S,
    calls: Arc<Calls>,
    /// Called after each commit, also after one that failed.
    committed: F,
}

impl<S: Store, F: Fn() + Send + Sync + 'static> Store for Timed<S, F> {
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
        let ended = self.calls.time(|| self.store.commit(message));
        (self.committed)();
        ended
    }

    fn has_stopped(&self) -> bool {
        self.store.has_stopped()
    }
}

/// The store of the listener, and beside it what staging needs.
struct Served<S>(S, Staging);

impl<S> Stages for Served<S> {
    fn staging(&self) -> Staging {
        self.1.clone()
    }
}

impl<S: Store> Store for Served<S> {
    type Message = S::Message;
    type Writer = S::Writer;

    fn message(&self) -> Self::Message {
        self.0.message()
    }

    fn create(&self, message: Self::Message, header: &VspHeader) -> Result<Self::Writer, Error> {
        self.0.create(message, header)
    }

    fn write(&self, writer: Self::Writer, bytes: &[u8]) -> Result<Self::Writer, Error> {
        self.0.write(writer, bytes)
    }

    fn finish(&self, writer: Self::Writer, edge_sig: &[u8; 64]) -> Result<Self::Message, Error> {
        self.0.finish(writer, edge_sig)
    }

    fn commit(&self, message: Self::Message) -> Result<(), Error> {
        self.0.commit(message)
    }

    fn has_stopped(&self) -> bool {
        self.0.has_stopped()
    }
}

/// A disk whose calls are timed beside those into the spool.
struct TimedDisk {
    disk: Arc<dyn Disk>,
    calls: Arc<Calls>,
}

impl Disk for TimedDisk {
    fn name(&self) -> String {
        // No call on the disk.
        self.disk.name()
    }

    fn create(&self, path: &Path) -> io::Result<Box<dyn Unnamed>> {
        self.calls.time(|| self.disk.create(path))
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        self.calls.time(|| self.disk.remove(path))
    }

    fn write(&self, file: &mut dyn Unnamed, bytes: &[u8]) -> io::Result<()> {
        self.calls.time(|| self.disk.write(file, bytes))
    }

    fn rewind(&self, file: &mut dyn Unnamed) -> io::Result<()> {
        self.calls.time(|| self.disk.rewind(file))
    }

    fn read(&self, file: &mut dyn Unnamed, into: &mut [u8]) -> io::Result<usize> {
        self.calls.time(|| self.disk.read(file, into))
    }
}

#[cfg(test)]
pub(crate) mod tests;
