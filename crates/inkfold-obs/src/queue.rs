//! The way to standard error that holds up nobody: a queue in memory and one thread that empties it.

use std::fmt;
use std::io::{self, Write};
use std::panic::{self, PanicHookInfo};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use tracing::Level;

use crate::LogSafe;
use crate::log::{log_to, whole_line};
use crate::value::Render;

/// The bytes of lines that wait. A judgment: about 2,000 lines of 130 bytes. In bytes and not in lines, because
/// nothing bounds the length of a line. The thread holds as much again while it writes, so the queue never takes
/// more than twice this.
const LIMIT: usize = 256 * 1024;

/// One for the process, as the sink is.
static QUEUE: Queue = Queue {
    state: Mutex::new(State {
        lines: Vec::new(),
        lost: 0,
        arrived: 0,
        done: 0,
        unreported: 0,
    }),
    work: Condvar::new(),
    progress: Condvar::new(),
};

struct Queue {
    state: Mutex<State>,
    /// A line arrived.
    work: Condvar,
    /// `done` grew.
    progress: Condvar,
}

/// The lock is held to copy or to count, never while something is written.
struct State {
    /// Whole lines, each with its line end. `whole_line` escapes every other line end.
    lines: Vec<u8>,
    /// The lines dropped since the thread last took `lines`. All of them came after `lines`.
    lost: u64,
    /// All lines so far, the lost ones too.
    arrived: u64,
    /// Those of `arrived` that the thread is through with.
    done: u64,
    /// Those of `done` that are not in the log and that no line there has counted yet.
    unreported: u64,
}

impl Queue {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, line: &[u8]) {
        let mut state = self.state();
        state.arrived += 1;
        // After a lost line no shorter one slips in, so the report of the loss stands where the gap is.
        if state.lost == 0 && state.lines.len() + line.len() <= LIMIT {
            state.lines.extend_from_slice(line);
        } else {
            state.lost += 1;
        }
        drop(state);
        self.work.notify_one();
    }

    /// The work of the thread.
    fn write_out(&self, program: &str) -> ! {
        let mut batch = Vec::with_capacity(LIMIT);
        let mut output = Output { torn: false };
        let mut missing = 0;
        loop {
            let mut state = self
                .work
                .wait_while(self.state(), |state| state.arrived == state.done)
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::swap(&mut state.lines, &mut batch);
            let lost = std::mem::take(&mut state.lost);
            drop(state);
            for line in batch.split_inclusive(|byte| *byte == b'\n') {
                // The report stands where the gap is, so no line passes it.
                missing = output.report(program, missing);
                if missing > 0 || !output.write(line) {
                    missing += 1;
                }
                self.through_with(1, missing);
            }
            batch.clear();
            missing = output.report(program, missing + lost);
            self.through_with(lost, missing);
        }
    }

    fn through_with(&self, count: u64, unreported: u64) {
        let mut state = self.state();
        state.done += count;
        state.unreported = unreported;
        drop(state);
        self.progress.notify_all();
    }
}

/// Standard error, which can refuse a line, or the rest of one: a pipe that does not wait, or one that nobody reads.
struct Output {
    /// The last byte that went out was not a line end.
    torn: bool,
}

impl Output {
    /// Says whether the whole line went out. A line that was torn before is ended first, so that no two are joined.
    fn write(&mut self, line: &[u8]) -> bool {
        let owed: &[u8] = if self.torn { b"\n" } else { b"" };
        let bytes = [owed, line].concat();
        let mut left = &bytes[..];
        while !left.is_empty() {
            match io::stderr().write(left) {
                Ok(0) => break,
                Ok(count) => {
                    let (gone, rest) = left.split_at(count);
                    self.torn = !gone.ends_with(b"\n");
                    left = rest;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        // A line without its end is there, and the end comes with the next line.
        left.is_empty() || left == b"\n"
    }

    /// Reports `missing` lines as lost, if there are any. Gives those that are still not reported.
    fn report(&mut self, program: &str, missing: u64) -> u64 {
        if missing == 0 {
            return 0;
        }
        let line = whole_line(
            program,
            Level::WARN,
            "log lines lost",
            &[("count", &missing)],
        );
        if self.write(line.as_bytes()) {
            0
        } else {
            missing
        }
    }
}

/// Queues what the sink writes. The sink writes a whole line at once.
struct ToQueue;

impl Write for ToQueue {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        QUEUE.push(line);
        Ok(line.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes the events of the whole process to standard error, in the format of [`log_to`], and never holds up a
/// caller.
///
/// A line goes into a queue of 256 KiB, and a thread of its own writes it. If the queue is full, the line is
/// dropped, and when the thread gets on again it writes how many were lost. A line that standard error refuses is
/// lost too, and is reported before the next one that it takes:
///
/// ```text
/// time="1798416000.123" level="WARN" program="edge-smtpd" message="log lines lost" count="3"
/// ```
///
/// **The end of the process loses the lines that still wait**: call [`log_written_within`] before it.
///
/// From this call on a panic is one line too, with the place in the source and nothing else, since its message can
/// hold mail data (INV-7). It takes the place of the panic hook that was there, and the panic goes on as before:
///
/// ```text
/// time="1798416000.123" level="ERROR" program="edge-smtpd" message="panic" file="src/main.rs" line="7"
/// ```
///
/// # Errors
/// When the process has a sink already, or when the thread does not start. Then nothing has changed.
pub fn log_to_stderr(program: &'static str) -> Result<(), LogNotStarted> {
    // The thread comes first, because a sink cannot be taken back. It ends if `start` is dropped unused.
    let (start, started) = mpsc::channel::<()>();
    thread::Builder::new()
        .name("log".to_owned())
        .spawn(move || {
            if started.recv().is_ok() {
                QUEUE.write_out(program);
            }
        })
        .map_err(LogNotStarted::NoThread)?;
    // All of the room at once: a vector that grows by itself can take twice what it needs.
    let mut state = QUEUE.state();
    let room = LIMIT - state.lines.len();
    state.lines.reserve_exact(room);
    drop(state);
    log_to(program, ToQueue).map_err(|_| LogNotStarted::SinkAlreadyInstalled)?;
    start.send(()).ok();
    panic::set_hook(Box::new(move |panic| log_panic(program, panic)));
    Ok(())
}

/// Not through `tracing`, so that a panic inside the sink is reported too.
fn log_panic(program: &str, panic: &PanicHookInfo<'_>) {
    let (file, line) = panic
        .location()
        .map_or(("", 0), |place| (place.file(), place.line()));
    let fields: [(_, &dyn LogSafe); 2] = [("file", &SourceFile(file)), ("line", &line)];
    QUEUE.push(whole_line(program, Level::ERROR, "panic", &fields).as_bytes());
}

/// The path of a source file, which the compiler put into the program.
struct SourceFile<'a>(&'a str);

impl LogSafe for SourceFile<'_> {}
impl Render for SourceFile<'_> {
    fn render(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Waits until every line that was logged before this call has gone to standard error, but no longer than `limit`.
/// For a process that is about to end. `true` says that each of them is in the log, or counted there as lost.
///
/// `false` says that the time was over first, or, without waiting for that, that standard error refused lines and no
/// report of it went out yet. With [`log_to`], and without a sink, nothing ever waits, and the answer is `true` at once.
#[must_use = "false says that lines are missing from the log"]
pub fn log_written_within(limit: Duration) -> bool {
    let state = QUEUE.state();
    let last = state.arrived;
    let (state, _) = QUEUE
        .progress
        .wait_timeout_while(state, limit, |state| state.done < last)
        .unwrap_or_else(PoisonError::into_inner);
    state.done >= last && state.unreported == 0
}

/// Why [`log_to_stderr`] did not start the log.
#[derive(Debug)]
pub enum LogNotStarted {
    /// The process has a log sink already.
    SinkAlreadyInstalled,
    /// The system gave no thread.
    NoThread(io::Error),
}

impl fmt::Display for LogNotStarted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SinkAlreadyInstalled => crate::SinkAlreadyInstalled.fmt(f),
            Self::NoThread(error) => write!(f, "the thread of the log did not start: {error}"),
        }
    }
}

impl std::error::Error for LogNotStarted {}
