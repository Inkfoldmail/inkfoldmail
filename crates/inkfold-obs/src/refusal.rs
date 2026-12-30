//! The last line of a process that does not start (SCR-074, part 1).

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(1);

/// Writes `<program>: refusing to start: <line>` and a line end to standard error, and gives the code that `main` ends with. For a refusal before the
/// log has started; nothing may follow it but the end of the process.
///
/// It never waits longer than a second: a full pipe that nobody reads must not keep the process from ending. Then the
/// line is lost, and so it is if the system gives no thread or no second descriptor.
#[must_use = "the process has to end with this code"]
pub fn refuse(program: &'static str, line: &'static str) -> ExitCode {
    // A descriptor of its own, because a writer that hangs holds the lock of `std`'s standard error.
    if let Ok(stderr) = io::stderr().as_fd().try_clone_to_owned() {
        let (done, written) = mpsc::channel();
        let text = format!("{program}: refusing to start: {line}\n");
        let write = move || {
            let result = File::from(stderr).write_all(text.as_bytes());
            done.send(result).ok();
        };
        if thread::Builder::new().spawn(write).is_ok() {
            // Whether the line is out or not, the process ends.
            written.recv_timeout(LIMIT).ok();
        }
    }
    ExitCode::FAILURE
}
