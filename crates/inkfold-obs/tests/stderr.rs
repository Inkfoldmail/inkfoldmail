#![forbid(unsafe_code)]
//! The log on standard error. The sink belongs to the whole process, so each test starts this program again for
//! itself alone, with the standard error that it needs.

// A module, because clippy allows `unwrap` in helpers only below `cfg(test)`.
#[cfg(test)]
mod tests {
    use std::io::{self, BufRead, BufReader, PipeReader, Read, Write};
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::{Child, Command, ExitCode, ExitStatus, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use inkfold_obs::{LogNotStarted, info, log_to_stderr, log_written_within, refuse};

    const ALONE: &str = "T27E_ALONE";
    /// Another writer hangs in standard error already.
    const HANGING: &str = "T27C2_HANGING";
    /// The exit code that says that the test did run there.
    const RAN: i32 = 42;
    /// Far longer than anything here takes: only a process that hangs gets there.
    const GUARD: Duration = Duration::from_mins(3);
    /// A wait that a stuck writer has to outlast.
    const SHORT: Duration = Duration::from_millis(200);
    /// No limit at all: a wait that does not return early ends in `GUARD`.
    const FOREVER: Duration = Duration::MAX;
    /// More bytes of lines than a pipe takes, and fewer than the queue does.
    const FILLS_THE_PIPE: u32 = 1_200;
    /// More than both take.
    const FILLS_THE_QUEUE: u32 = 20_000;
    /// What the text of a panic holds.
    const SECRET: &str = "canary@example.org";
    /// Longer than the queue.
    const LONG: &str = match str::from_utf8(&[b'a'; 300 * 1024]) {
        Ok(text) => text,
        Err(_) => "",
    };

    /// A panic, and the line of this file that it is on: both stand on one line.
    const PANIC: (fn(String), u32) = (|secret| panic!("a message of {secret}"), line!());

    fn is_alone() -> bool {
        std::env::var_os(ALONE).is_some()
    }

    /// This program again, for the test `test` only, on its main thread.
    fn again(test: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                &*format!("tests::{test}"),
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ALONE, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        command
    }

    /// Waits for the end of a process, and kills it if that does not come.
    fn end(child: &mut Child) -> ExitStatus {
        let began = Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            if began.elapsed() > GUARD {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("the process does not end");
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Runs `test` with a standard error that nobody reads until the process says [`answer`]. Gives the log.
    fn blocked_until_answer(test: &str, pipe: Option<(PipeReader, OwnedFd)>) -> String {
        let (mut stderr, into) = pipe.unwrap_or_else(|| {
            let (out, into) = io::pipe().unwrap();
            (out, into.into())
        });
        // The command holds the end to write into, and is gone after this line.
        let mut child = again(test).stderr(into).spawn().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (heard, answer) = mpsc::channel();
        let listener = thread::spawn(move || {
            let mut all = String::new();
            for line in stdout.lines() {
                let line = line.unwrap();
                if line.contains("ANSWER") {
                    heard.send(()).unwrap();
                }
                all += &line;
            }
            all
        });
        if answer.recv_timeout(GUARD).is_err() {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the process does not answer while its standard error is blocked");
        }
        let reader = thread::spawn(move || {
            let mut log = String::new();
            stderr.read_to_string(&mut log).unwrap();
            log
        });
        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        let status = end(&mut child);
        let log = reader.join().unwrap();
        assert_eq!(status.code(), Some(RAN), "{log}");
        assert!(!listener.join().unwrap().contains(SECRET));
        log
    }

    /// Says that the process still works, and returns when the other side has begun to read.
    fn answer() {
        println!("ANSWER");
        io::stdin().read_line(&mut String::new()).unwrap();
    }

    fn log_numbers(numbers: std::ops::Range<u32>) {
        for number in numbers {
            info!("line", number = number);
        }
    }

    fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
        let (_, rest) = line.split_once(&format!(" {key}=\""))?;
        Some(rest.split_once('"')?.0)
    }

    /// Checks that the lines carry the numbers from 0 on, and that each gap is as long as the line in its place says.
    /// Gives the end of the numbers and how many were lost.
    fn follow(log: &str) -> (u32, u32) {
        let (mut next, mut lost) = (0, 0);
        for line in log.lines() {
            if let Some(number) = field(line, "number") {
                assert_eq!(number, next.to_string(), "{line}");
                next += 1;
            } else {
                assert!(
                    line.contains(
                        r#" level="WARN" program="alone" message="log lines lost" count=""#
                    ),
                    "{line}"
                );
                let count: u32 = field(line, "count").unwrap().parse().unwrap();
                assert!(count > 0);
                next += count;
                lost += count;
            }
        }
        (next, lost)
    }

    fn panic_in_a_thread() {
        let secret = String::from(SECRET);
        let thread = thread::spawn(move || PANIC.0(secret));
        // The payload is still there for whoever joins: the panic went on as it does without the hook.
        let payload = thread.join().unwrap_err();
        assert!(payload.downcast_ref::<String>().unwrap().contains(SECRET));
    }

    #[test]
    fn a_blocked_standard_error_holds_nobody_and_each_lost_line_is_counted() {
        if is_alone() {
            log_to_stderr("alone").unwrap();
            log_numbers(0..FILLS_THE_QUEUE);
            answer();
            assert!(log_written_within(FOREVER));
            log_numbers(FILLS_THE_QUEUE..FILLS_THE_QUEUE + 1);
            assert!(log_written_within(FOREVER));
            std::process::exit(RAN);
        }
        let log = blocked_until_answer(
            "a_blocked_standard_error_holds_nobody_and_each_lost_line_is_counted",
            None,
        );
        let (end, lost) = follow(&log);
        assert_eq!(end, FILLS_THE_QUEUE + 1);
        assert!(lost > 0);
        assert!(field(log.lines().last().unwrap(), "number").is_some());
        // What waited was shown: the pipe alone holds 64 KiB at most.
        assert!(log.len() > 256 * 1024, "{}", log.len());
    }

    #[test]
    fn no_later_line_stands_before_the_report_of_a_loss() {
        if is_alone() {
            log_to_stderr("alone").unwrap();
            log_numbers(0..FILLS_THE_PIPE);
            assert!(!log_written_within(SHORT));
            // Lost, while there is still room for a short line.
            info!(LONG);
            log_numbers(FILLS_THE_PIPE + 1..FILLS_THE_PIPE + 10);
            answer();
            assert!(log_written_within(FOREVER));
            std::process::exit(RAN);
        }
        let log = blocked_until_answer("no_later_line_stands_before_the_report_of_a_loss", None);
        assert_eq!(follow(&log), (FILLS_THE_PIPE + 10, 10));
    }

    #[test]
    fn a_process_ends_while_standard_error_is_blocked() {
        if is_alone() {
            log_to_stderr("alone").unwrap();
            log_numbers(0..FILLS_THE_QUEUE);
            panic_in_a_thread();
            let in_time = !log_written_within(SHORT) && !log_written_within(Duration::ZERO);
            std::process::exit(if in_time { RAN } else { 1 });
        }
        let mut child = again("a_process_ends_while_standard_error_is_blocked")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        assert_eq!(end(&mut child).code(), Some(RAN));
    }

    #[test]
    fn inv_7_a_panic_is_one_line_without_its_message() {
        if is_alone() {
            log_to_stderr("alone").unwrap();
            log_numbers(0..FILLS_THE_PIPE);
            // The writer is stuck, and the queue has room.
            assert!(!log_written_within(SHORT));
            panic_in_a_thread();
            answer();
            assert!(log_written_within(FOREVER));
            std::process::exit(RAN);
        }
        let log = blocked_until_answer("inv_7_a_panic_is_one_line_without_its_message", None);
        assert!(!log.contains("canary"), "{log}");
        let (numbers, panic) = log.trim_end().rsplit_once('\n').unwrap();
        assert_eq!(follow(numbers), (FILLS_THE_PIPE, 0));
        let (_, panic) = panic.split_once(' ').unwrap();
        let line = PANIC.1;
        let file = file!().escape_default();
        assert_eq!(
            panic,
            format!(r#"level="ERROR" program="alone" message="panic" file="{file}" line="{line}""#)
        );
    }

    #[test]
    fn many_threads_lose_nothing_and_each_keeps_its_order() {
        const THREADS: u32 = 8;
        const LINES: u32 = 200;
        if is_alone() {
            log_to_stderr("alone").unwrap();
            thread::scope(|scope| {
                for thread in 0..THREADS {
                    scope.spawn(move || {
                        for number in 0..LINES {
                            info!("line", thread = thread, number = number);
                        }
                    });
                }
            });
            assert!(log_written_within(FOREVER));
            std::process::exit(RAN);
        }
        let log = read_at_once("many_threads_lose_nothing_and_each_keeps_its_order");
        assert_eq!(log.lines().count(), (THREADS * LINES) as usize);
        for thread in 0..THREADS {
            let of_thread = format!(" thread=\"{thread}\" ");
            let lines: Vec<_> = log.lines().filter(|l| l.contains(&of_thread)).collect();
            assert_eq!(follow(&lines.join("\n")), (LINES, 0));
        }
    }

    /// Runs `test` with a standard error that is always read. Gives the log.
    fn read_at_once(test: &str) -> String {
        let mut child = again(test).stderr(Stdio::piped()).spawn().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let reader = thread::spawn(move || {
            let mut log = String::new();
            stderr.read_to_string(&mut log).unwrap();
            log
        });
        let status = end(&mut child);
        let log = reader.join().unwrap();
        assert_eq!(status.code(), Some(RAN), "{log}");
        log
    }

    #[test]
    fn a_line_longer_than_the_queue_is_lost_alone() {
        if is_alone() {
            log_to_stderr("alone").unwrap();
            info!("line", number = 0_u32);
            info!(LONG);
            assert!(log_written_within(FOREVER));
            info!("line", number = 2_u32);
            assert!(log_written_within(FOREVER));
            std::process::exit(RAN);
        }
        let log = read_at_once("a_line_longer_than_the_queue_is_lost_alone");
        assert_eq!(follow(&log), (3, 1));
    }

    /// What a process does when its lines go nowhere: the same as ever. `written` is what the wait says, at once.
    fn log_into_the_void(written: bool) -> ! {
        log_to_stderr("alone").unwrap();
        log_numbers(0..3);
        panic_in_a_thread();
        assert_eq!(log_written_within(FOREVER), written);
        log_numbers(3..6);
        assert_eq!(log_written_within(FOREVER), written);
        std::process::exit(RAN)
    }

    #[test]
    fn a_closed_standard_error_changes_nothing() {
        if is_alone() {
            // The standard library puts `/dev/null` in its place.
            log_into_the_void(true);
        }
        let program = again("a_closed_standard_error_changes_nothing");
        let mut child = Command::new("/bin/sh")
            .args(["-c", r#"exec "$0" "$@" 2>&-"#])
            .arg(program.get_program())
            .args(program.get_args())
            .env(ALONE, "1")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(end(&mut child).code(), Some(RAN));
    }

    #[test]
    fn a_standard_error_that_nobody_can_read_changes_nothing() {
        if is_alone() {
            log_into_the_void(false);
        }
        // Not a pipe whose reader is dropped: the child of another test can have inherited that end.
        let (_other, into) = UnixStream::pair().unwrap();
        into.shutdown(Shutdown::Write).unwrap();
        let mut child = again("a_standard_error_that_nobody_can_read_changes_nothing")
            .stderr(OwnedFd::from(into))
            .spawn()
            .unwrap();
        assert_eq!(end(&mut child).code(), Some(RAN));
    }

    /// Lines of which a pipe takes some and then a part of one, on every system.
    fn log_long(number: u32) {
        const PAD: &str = LONG.split_at(5_000).0;
        info!("line", number = number, pad = PAD, end = true);
    }

    #[test]
    fn lines_that_standard_error_refuses_are_counted() {
        /// Fewer than the queue takes, so that none is lost there.
        const LINES: u32 = 45;
        if is_alone() {
            log_to_stderr("alone").unwrap();
            (0..LINES).for_each(log_long);
            // The pipe is full and does not wait, so the thread is through, and its report was refused too.
            assert!(!log_written_within(FOREVER));
            answer();
            let mut number = LINES;
            loop {
                log_long(number);
                if log_written_within(FOREVER) {
                    std::process::exit(RAN);
                }
                number += 1;
                thread::sleep(Duration::from_millis(5));
            }
        }
        let (out, into) = io::pipe().unwrap();
        // Only a socket has the call that turns the waiting off, and it works on every descriptor.
        let into = UnixStream::from(OwnedFd::from(into));
        into.set_nonblocking(true).unwrap();
        let log = blocked_until_answer(
            "lines_that_standard_error_refuses_are_counted",
            Some((out, OwnedFd::from(into))),
        );
        let (mut next, mut lost, mut torn) = (0, 0, 0);
        let mut last_is_torn = true;
        for line in log.lines() {
            last_is_torn = false;
            if line.ends_with(r#" end="true""#) {
                assert!(line.starts_with("time=\"") && line.matches("time=").count() == 1);
                assert_eq!(field(line, "number").unwrap(), next.to_string());
                next += 1;
            } else if let Some(count) = field(line, "count") {
                let count: u32 = count.parse().unwrap();
                next += count;
                lost += count;
            } else {
                // Its number is in the next report.
                torn += 1;
                last_is_torn = true;
            }
        }
        // The last one can be the report: the pipe can get room between a refused line and the report behind it.
        assert!(!last_is_torn && lost > 0 && torn > 0, "{lost} {torn}");
        assert!(next > LINES);
    }

    #[test]
    fn a_thread_that_does_not_start_is_an_error_and_changes_nothing() {
        if is_alone() {
            let error = log_to_stderr("alone").unwrap_err();
            assert!(matches!(error, LogNotStarted::NoThread(_)), "{error}");
            assert!(
                error
                    .to_string()
                    .starts_with("the thread of the log did not start: ")
            );
            // No sink is installed, and nothing waits.
            inkfold_obs::log_to("alone", io::stderr()).unwrap();
            log_numbers(0..1);
            assert!(log_written_within(FOREVER));
            std::process::exit(RAN);
        }
        // The size of a stack that no system can give.
        let mut child = again("a_thread_that_does_not_start_is_an_error_and_changes_nothing")
            .env("RUST_MIN_STACK", (1_u64 << 60).to_string())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let status = end(&mut child);
        let mut log = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut log)
            .unwrap();
        assert_eq!(status.code(), Some(RAN), "{log}");
        assert_eq!(follow(&log), (1, 0));
    }

    const REFUSAL: &str = "the configuration has no good signature";

    /// Refuses, and ends the process as a `main` with this answer does.
    fn refuse_alone() -> ! {
        // An `ExitCode` can only be printed. `RAN` here is for "the failure code".
        let failed =
            format!("{:?}", refuse("alone", REFUSAL)) == format!("{:?}", ExitCode::FAILURE);
        std::process::exit(if failed { RAN } else { 1 })
    }

    #[test]
    fn a_refusal_is_its_line_and_nothing_else() {
        if is_alone() {
            refuse_alone();
        }
        let log = read_at_once("a_refusal_is_its_line_and_nothing_else");
        assert_eq!(
            log,
            "alone: refusing to start: the configuration has no good signature\n"
        );
    }

    /// SCR-074, part 1. A socket stands in for the pipe, because `std` can fill one up without waiting.
    #[test]
    fn a_refusal_ends_within_2_seconds_when_nobody_reads() {
        if is_alone() {
            let hanging = std::env::var_os(HANGING).is_some();
            if hanging {
                // It holds the lock of `std`'s standard error for as long as it hangs.
                thread::spawn(|| eprintln!("a line"));
                thread::sleep(SHORT);
            }
            refuse_alone();
        }
        for hanging in [false, true] {
            let (_unread, mut full) = UnixStream::pair().unwrap();
            full.set_nonblocking(true).unwrap();
            let filled = loop {
                if let Err(error) = full.write(&[b'x'; 1024]) {
                    break error;
                }
            };
            assert_eq!(filled.kind(), io::ErrorKind::WouldBlock);
            while full.write(b"x").is_ok() {}
            full.set_nonblocking(false).unwrap();

            let mut command = again("a_refusal_ends_within_2_seconds_when_nobody_reads");
            if hanging {
                command.env(HANGING, "1");
            }
            let began = Instant::now();
            let mut child = command.stderr(OwnedFd::from(full)).spawn().unwrap();
            assert_eq!(end(&mut child).code(), Some(RAN));
            let took = began.elapsed();
            // It did wait: the line had its second.
            assert!(took >= Duration::from_secs(1), "{took:?}");
            assert!(took < Duration::from_secs(2), "{took:?}");
        }
    }

    #[test]
    fn a_refusal_ends_when_standard_error_has_no_reader() {
        if is_alone() {
            refuse_alone();
        }
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        let mut command = again("a_refusal_ends_when_standard_error_has_no_reader");
        let mut child = command.stderr(writer).spawn().unwrap();
        assert_eq!(end(&mut child).code(), Some(RAN));
    }
}
