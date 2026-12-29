//! That the spool has stopped (SCR-051, Part 3; SCR-054, decision 4): the one place that reports it, for the
//! listener and for the link, and the end of the process that follows.

use std::sync::{Arc, Once};
use std::time::Duration;

use inkfold_obs::error;
use tokio::sync::watch;

/// The exit code after a stop.
const FAILURE: i32 = 1;
/// How long the end of the process waits for the last lines of the log. A judgment.
const LAST_LINES: Duration = Duration::from_secs(1);

/// Whether the spool has stopped. Every clone is the same value.
#[derive(Clone)]
pub struct Stop {
    raised: watch::Sender<bool>,
    report: Arc<Once>,
}

impl Stop {
    pub fn new() -> Self {
        Self {
            raised: watch::Sender::new(false),
            report: Arc::new(Once::new()),
        }
    }

    /// Any thread may call this. The first call reports the stop, every later one does nothing. The stop is raised
    /// when any of them returns.
    pub fn raise(&self) {
        self.report.call_once(|| {
            // The line comes first: whoever sees the stop ends the process, and the end waits only for the lines
            // that are in the log's queue by then.
            error!("spool stopped");
            self.raised.send_replace(true);
        });
    }

    pub fn is_raised(&self) -> bool {
        *self.raised.borrow()
    }

    /// Returns when the stop is raised, at once if it was.
    pub async fn raised(&self) {
        // It fails only without a sender, and `self` is one.
        self.raised
            .subscribe()
            .wait_for(|raised| *raised)
            .await
            .ok();
    }
}

/// Ends the process, after [`Stop::raise`]. It does not return from `main`, because a runtime then waits for calls
/// that may hang on the disk.
pub fn end_process() -> ! {
    exit(FAILURE)
}

/// The one way out of the process. The lines of the log that still wait are lost with it, so it gives them a moment,
/// and no more: standard error can be stuck for ever.
pub fn exit(code: i32) -> ! {
    // Nobody is left who could be told that the time was over.
    let _in_time = inkfold_obs::log_written_within(LAST_LINES);
    std::process::exit(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn every_clone_sees_a_stop_from_any_thread() {
        let stop = Stop::new();
        let clone = stop.clone();
        assert!(!stop.is_raised());
        std::thread::spawn(move || clone.raise()).join().unwrap();
        assert!(stop.is_raised());
        stop.raised().await;
    }

    /// Takes its time, and lets a second raiser come meanwhile.
    struct Slow(Stop);

    impl std::io::Write for Slow {
        fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
            let stop = self.0.clone();
            std::thread::spawn(move || {
                stop.raise();
                if !stop.is_raised() {
                    eprintln!("the second raiser came back before the stop was raised");
                }
            });
            std::thread::sleep(std::time::Duration::from_millis(100));
            std::io::stderr().write_all(line)?;
            Ok(line.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// In a process of its own, because the log belongs to the whole process. It ends as soon as the flag is set, as
    /// the service does.
    #[test]
    fn the_line_of_a_stop_is_there_before_anybody_sees_the_stop() {
        const ALONE: &str = "T15F_STOP_ALONE";
        if std::env::var_os(ALONE).is_some() {
            let stop = Stop::new();
            inkfold_obs::log_to("edge-spool", Slow(stop.clone())).unwrap();
            let raising = stop.clone();
            std::thread::spawn(move || raising.raise());
            while !stop.is_raised() {
                std::hint::spin_loop();
            }
            end_process();
        }
        let (_, module) = module_path!().split_once("::").unwrap();
        let test = format!("{module}::the_line_of_a_stop_is_there_before_anybody_sees_the_stop");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([&*test, "--exact", "--nocapture"])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(FAILURE), "{log}");
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(log.ends_with("message=\"spool stopped\"\n"), "{log}");
    }
}
