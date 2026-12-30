//! Staging a received message (SCR-107, R2 to R4; card T15l2): the conversation of a staging connection, the file that
//! has no name, the count of `S` and the sweep at the start. The bytes are ciphertext: nothing here looks into them.
//!
//! The calls on the disk block, so each staging connection that has begun has a thread of its own, which owns the file.
//! **Every end is the same:** that thread closes the file, then gives its bytes back to `S`.

use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, mpsc};

use inkfold_evp::{
    Budget, LARGEST_PIECE, STAGING_BUDGET, SpoolRefusal, StagingOrder, StagingToSpool, Verdict,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::select;
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout};

use crate::receive::{Place, Settings, Work};
use crate::stop::Stop;

/// The smallest `S`: four of the largest messages (R4).
const FLOOR: u64 = 209_766_464;
/// The mode of a staged file (R3.1).
const MODE: u32 = 0o600;
/// The type of the frame `Staged`, whose header is written here: [`staged_header`].
const STAGED: u8 = 0xa2;

/// The open file of one staged message. Dropping it closes it.
pub trait Unnamed: Read + Write + Seek + Send {}

impl<T: Read + Write + Seek + Send> Unnamed for T {}

/// The seam to the disk: the calls that the conversation makes, so that a test can choose a name and let each call
/// fail or hang. It holds no rule.
pub trait Disk: Send + Sync + 'static {
    /// The name of the next file. It is no secret.
    fn name(&self) -> String;
    /// Makes the file, which must not be there, open for reading and writing.
    fn create(&self, path: &Path) -> io::Result<Box<dyn Unnamed>>;
    fn remove(&self, path: &Path) -> io::Result<()>;
    fn write(&self, file: &mut dyn Unnamed, bytes: &[u8]) -> io::Result<()>;
    /// Goes to the start of the file.
    fn rewind(&self, file: &mut dyn Unnamed) -> io::Result<()>;
    fn read(&self, file: &mut dyn Unnamed, into: &mut [u8]) -> io::Result<usize>;
}

/// The one implementation outside the tests.
pub struct Real;

impl Disk for Real {
    fn name(&self) -> String {
        // As `seed` in `service`: it differs from call to call.
        format!("{:016x}", RandomState::new().build_hasher().finish())
    }

    fn create(&self, path: &Path) -> io::Result<Box<dyn Unnamed>> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true).mode(MODE);
        Ok(Box::new(options.open(path)?))
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    fn write(&self, file: &mut dyn Unnamed, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)
    }

    fn rewind(&self, file: &mut dyn Unnamed) -> io::Result<()> {
        file.seek(SeekFrom::Start(0)).map(drop)
    }

    fn read(&self, file: &mut dyn Unnamed, into: &mut [u8]) -> io::Result<usize> {
        file.read(into)
    }
}

/// `S` for a spool of `limit_bytes` (R4). It counts beside the spool and not inside it.
pub fn space_limit(limit_bytes: u64) -> u64 {
    (limit_bytes / 8).max(FLOOR)
}

/// The count of `S`, over all connections.
pub struct Space {
    limit: u64,
    used: AtomicU64,
}

impl Space {
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            used: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub fn used(&self) -> u64 {
        self.used.load(SeqCst)
    }

    /// Charges all of `bytes`, or nothing.
    fn charge(&self, bytes: u64) -> bool {
        let fits = |used: u64| used.checked_add(bytes).filter(|used| *used <= self.limit);
        self.used.try_update(SeqCst, SeqCst, fits).is_ok()
    }
}

/// What the listener asks its store for, beside the calls into the spool.
pub trait Stages {
    fn staging(&self) -> Staging;
}

/// Where staged files are made, and what counts them.
#[derive(Clone)]
pub struct Staging {
    pub disk: Arc<dyn Disk>,
    /// `staging` in the root of the spool.
    pub directory: PathBuf,
    pub space: Arc<Space>,
}

/// What one connection holds: its file and its charge.
struct Held {
    file: Option<Box<dyn Unnamed>>,
    charged: u64,
    space: Arc<Space>,
}

impl Drop for Held {
    fn drop(&mut self) {
        // In this order: the bytes are free only when the file is gone.
        drop(self.file.take());
        self.space.used.fetch_sub(self.charged, SeqCst);
    }
}

/// What the thread does next. The buffer of the connection goes with it and comes back.
enum Step {
    /// The bytes of the file are the end of the buffer, from here on.
    Write(usize),
    Rewind,
    /// Fills the buffer with so many bytes of the file.
    Fill(usize),
}

struct Job {
    step: Step,
    buffer: Vec<u8>,
    done: oneshot::Sender<Result<Vec<u8>, SpoolRefusal>>,
}

/// The code of a failed call: 1 for no room, as `inkfold-spool` counts it, and 3 for the rest.
fn code(error: &io::Error) -> SpoolRefusal {
    match error.kind() {
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => SpoolRefusal::NoRoom,
        _ => SpoolRefusal::Failed,
    }
}

fn work(
    disk: &dyn Disk,
    directory: &Path,
    held: &mut Held,
    step: &Step,
    buffer: &mut Vec<u8>,
) -> Result<(), SpoolRefusal> {
    let failed = |error| code(&error);
    if let Step::Write(from) = *step {
        let length = (buffer.len() - from) as u64;
        // Before the write, and before the file is made.
        if !held.space.charge(length) {
            return Err(SpoolRefusal::NoRoom);
        }
        held.charged += length;
        if held.file.is_none() {
            let path = directory.join(disk.name());
            held.file = Some(disk.create(&path).map_err(failed)?);
            // The name goes before the first byte comes.
            disk.remove(&path).map_err(failed)?;
        }
    }
    // The order of the frames lets no `ReadBack` come before the first `Stage`.
    let Some(file) = held.file.as_deref_mut() else {
        return Err(SpoolRefusal::Failed);
    };
    match *step {
        Step::Write(from) => disk.write(file, &buffer[from..]).map_err(failed),
        Step::Rewind => disk.rewind(file).map_err(failed),
        Step::Fill(want) => {
            buffer.clear();
            buffer.resize(want, 0);
            let mut have = 0;
            while have < want {
                match disk.read(file, &mut buffer[have..]) {
                    // The file has fewer bytes than were counted.
                    Ok(0) => return Err(SpoolRefusal::Failed),
                    Ok(read) => have += read,
                    Err(error) if error.kind() == ErrorKind::Interrupted => {}
                    Err(error) => return Err(failed(error)),
                }
            }
            Ok(())
        }
    }
}

/// The life of one staged file, on its thread. It ends when the task drops its end, or with the first failure: the
/// file is gone before the task hears of that one. A panic ends this connection and no more, as it touches no record.
fn keep(disk: &dyn Disk, directory: &Path, mut held: Held, jobs: &mpsc::Receiver<Job>) {
    while let Ok(Job {
        step,
        mut buffer,
        done,
    }) = jobs.recv()
    {
        let worked = catch_unwind(AssertUnwindSafe(|| {
            work(disk, directory, &mut held, &step, &mut buffer)
        }));
        if let Err(code) = worked.unwrap_or(Err(SpoolRefusal::Failed)) {
            drop(held);
            done.send(Err(code)).ok();
            return;
        }
        done.send(Ok(buffer)).ok();
    }
}

/// The task's end of the thread that has the file.
struct Keeper {
    jobs: mpsc::Sender<Job>,
    /// Ends when the file is gone.
    ended: oneshot::Receiver<()>,
}

impl Keeper {
    fn start(
        staging: &Staging,
        spawn: fn(Work) -> io::Result<()>,
        place: &Arc<Place>,
    ) -> io::Result<Self> {
        let (jobs, todo) = mpsc::channel();
        let (ending, ended) = oneshot::channel::<()>();
        let disk = Arc::clone(&staging.disk);
        let directory = staging.directory.clone();
        let held = Held {
            file: None,
            charged: 0,
            space: Arc::clone(&staging.space),
        };
        let place = Arc::clone(place);
        spawn(Box::new(move || {
            keep(&*disk, &directory, held, &todo);
            drop(ending);
            drop(place);
        }))?;
        Ok(Self { jobs, ended })
    }
}

/// How a connection ends: `Some` is the code of its `Refused`, `None` a close without an answer.
type Over = Option<SpoolRefusal>;

/// `work`, unless the spool stops or the service is asked to end first.
async fn unless_over<T>(
    stop: &Stop,
    quitting: &mut watch::Receiver<bool>,
    work: impl Future<Output = T>,
) -> Result<T, Over> {
    select! {
        biased;
        () = stop.raised() => Err(Some(SpoolRefusal::Failed)),
        _ = quitting.wait_for(|quitting| *quitting) => Err(None),
        done = work => Ok(done),
    }
}

/// A whole frame of the session.
enum Frame {
    /// The bytes are the end of the buffer, from here on.
    Stage(usize),
    ReadBack,
}

/// Reads the rest of one frame, of which `buffer` has the start, and no byte of the next one. `None` closes: the
/// stream ended, or the frame is broken or out of order.
async fn next_frame(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &mut Vec<u8>,
    budget: &mut Budget,
    order: &mut StagingOrder,
) -> Option<Frame> {
    loop {
        match StagingToSpool::read(buffer, budget) {
            Ok(Some((frame, _))) => {
                // It never says `Refuse`.
                if order.next(&frame) != Verdict::GoOn {
                    return None;
                }
                return Some(match frame {
                    StagingToSpool::Stage(stage) => Frame::Stage(buffer.len() - stage.bytes.len()),
                    StagingToSpool::ReadBack => Frame::ReadBack,
                });
            }
            // First `len`, then the type with it: only a header that was accepted makes the buffer grow.
            Ok(None) => {
                let whole = match **buffer {
                    [a, b, c, d, _, ..] => 4 + u32::from_be_bytes([a, b, c, d]) as usize,
                    [_, _, _, _] => 5,
                    _ => 4,
                };
                let have = buffer.len();
                // Exactly, or the buffer doubles past the largest frame.
                buffer.reserve_exact(whole - have);
                buffer.resize(whole, 0);
                stream.read_exact(&mut buffer[have..]).await.ok()?;
            }
            Err(_) => return None,
        }
    }
}

/// The header of a `Staged` of `length` bytes. It is written here because the codec copies the bytes into a second
/// buffer, and a connection has one (R2.9; card T15l, deliverable 8). A test holds it against the codec.
pub(crate) fn staged_header(length: usize) -> Vec<u8> {
    let mut header = vec![0, 0, 0, 0, STAGED];
    let mut rest = length;
    while rest >= 0x80 {
        header.push(rest.to_le_bytes()[0] | 0x80);
        rest >>= 7;
    }
    header.push(rest.to_le_bytes()[0]);
    // At most 65,540.
    let len = u32::try_from(header.len() - 4 + length).unwrap_or(u32::MAX);
    header[..4].copy_from_slice(&len.to_be_bytes());
    header
}

struct Connection<'a, S> {
    staging: &'a Staging,
    settings: &'a Settings,
    spawn: fn(Work) -> io::Result<()>,
    stop: &'a Stop,
    quitting: watch::Receiver<bool>,
    stream: S,
    place: &'a Arc<Place>,
    keeper: Option<Keeper>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Connection<'_, S> {
    /// Lets the thread do `step`, and starts it if this is the first.
    async fn ask(&mut self, step: Step, buffer: Vec<u8>) -> Result<Vec<u8>, Over> {
        let keeper = match &mut self.keeper {
            Some(keeper) => keeper,
            empty => {
                let started = Keeper::start(self.staging, self.spawn, self.place);
                empty.insert(started.map_err(|_| Some(SpoolRefusal::Failed))?)
            }
        };
        let (done, result) = oneshot::channel();
        // If the thread is gone, `done` goes with the job, and the result says so.
        keeper.jobs.send(Job { step, buffer, done }).ok();
        let result = unless_over(self.stop, &mut self.quitting, result).await?;
        result.unwrap_or(Err(SpoolRefusal::Failed)).map_err(Some)
    }

    /// Sends the whole file from its start. A stop is looked for between two frames, never inside one.
    async fn read_back(&mut self, mut buffer: Vec<u8>, mut left: u64) -> Result<Vec<u8>, Over> {
        buffer = self.ask(Step::Rewind, buffer).await?;
        while left > 0 {
            let length =
                usize::try_from(left).map_or(LARGEST_PIECE, |left| left.min(LARGEST_PIECE));
            buffer = self.ask(Step::Fill(length), buffer).await?;
            let header = staged_header(length);
            let stream = &mut self.stream;
            let sending = timeout(self.settings.frame, async {
                stream.write_all(&header).await?;
                stream.write_all(&buffer).await?;
                stream.flush().await
            });
            select! {
                biased;
                _ = self.quitting.wait_for(|quitting| *quitting) => return Err(None),
                sent = sending => if !matches!(sent, Ok(Ok(()))) {
                    return Err(None);
                },
            }
            if self.stop.is_raised() {
                return Err(Some(SpoolRefusal::Failed));
            }
            left -= length as u64;
        }
        Ok(buffer)
    }

    /// The frames, strictly in turn. `buffer` has the first bytes of the first one, which has to be whole by `by`.
    async fn serve(&mut self, mut buffer: Vec<u8>, mut by: Instant) -> Over {
        let mut budget = Budget::new(STAGING_BUDGET);
        let mut order = StagingOrder::new();
        let mut staged = 0;
        loop {
            let rest = next_frame(&mut self.stream, &mut buffer, &mut budget, &mut order);
            let rest = timeout(by.saturating_duration_since(Instant::now()), rest);
            let frame = match unless_over(self.stop, &mut self.quitting, rest).await {
                Ok(Ok(Some(frame))) => frame,
                Ok(_) => return None,
                Err(over) => return over,
            };
            let done = match frame {
                Frame::Stage(from) => {
                    staged += (buffer.len() - from) as u64;
                    self.ask(Step::Write(from), buffer).await
                }
                Frame::ReadBack => self.read_back(buffer, staged).await,
            };
            buffer = match done {
                Ok(buffer) => buffer,
                Err(over) => return over,
            };
            // The wait for the next frame to begin counts from the last byte of this one, read or sent.
            buffer.clear();
            buffer.resize(1, 0);
            let first = timeout(self.settings.between, self.stream.read_exact(&mut buffer));
            match unless_over(self.stop, &mut self.quitting, first).await {
                Ok(Ok(Ok(_))) => {}
                Ok(_) => return None,
                Err(over) => return over,
            }
            by = Instant::now() + self.settings.frame;
        }
    }
}

/// Serves a staging connection, whose first bytes are `buffer`, and says what is left to answer. The file is gone when
/// this returns, unless the spool has stopped.
#[expect(
    clippy::too_many_arguments,
    reason = "all of it is what one connection needs"
)]
pub async fn converse(
    staging: &Staging,
    settings: &Settings,
    spawn: fn(Work) -> io::Result<()>,
    stop: &Stop,
    quitting: watch::Receiver<bool>,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    place: &Arc<Place>,
    (buffer, by): (Vec<u8>, Instant),
) -> Option<SpoolRefusal> {
    let mut connection = Connection {
        staging,
        settings,
        spawn,
        stop,
        quitting,
        stream,
        place,
        keeper: None,
    };
    let over = connection.serve(buffer, by).await;
    if let Some(Keeper { jobs, ended }) = connection.keeper {
        drop(jobs);
        // A call that hangs after a stop may never end, so nobody waits for it then.
        select! {
            _ = ended => {}
            () = stop.raised() => {}
        }
    }
    over
}

/// What the start needs of the disk, so that a test can let it see another one.
#[derive(Clone, Copy)]
pub struct Start {
    /// The disk of the staged files.
    pub disk: fn() -> Arc<dyn Disk>,
    /// The number of the file system on which a path lies.
    pub device: fn(&Path) -> io::Result<u64>,
    pub remove: fn(&Path) -> io::Result<()>,
}

pub const START: Start = Start {
    disk: || Arc::new(Real),
    device: |path| fs::symlink_metadata(path).map(|found| found.dev()),
    remove: |path| fs::remove_file(path),
};

/// How many names the sweep removed from `staging`, and how many it left.
#[derive(Debug, PartialEq, Eq)]
pub struct Swept {
    pub removed: u64,
    pub left: u64,
}

/// At the start, behind the lock of the spool: deletes each regular file in `staging` (R3.5). `None` means that the
/// directories are not as they must be (R3.4) or that a file cannot be deleted. Nothing here makes a directory.
pub fn sweep(root: &Path, start: Start) -> Option<Swept> {
    let staging = root.join("staging");
    // Not followed: a link is no directory.
    if !fs::symlink_metadata(&staging).ok()?.is_dir()
        || (start.device)(&staging).ok()? != (start.device)(&root.join("ready")).ok()?
    {
        return None;
    }
    let mut swept = Swept {
        removed: 0,
        left: 0,
    };
    for entry in fs::read_dir(&staging).ok()? {
        let entry = entry.ok()?;
        // Of the name itself, never of what a link points to.
        if entry.file_type().ok()?.is_file() {
            (start.remove)(&entry.path()).ok()?;
            swept.removed += 1;
        } else {
            swept.left += 1;
        }
    }
    Some(swept)
}
