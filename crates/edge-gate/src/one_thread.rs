#![forbid(unsafe_code)]
//! The tests of the sandbox that need a process with one thread (card T28f). The harness of every other test has a
//! second one, so this has no harness: it starts itself for each case, and that program calls `confine` on its first
//! thread, as `edge-gate` does.

use std::error::Error;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus, Output};
use std::time::{Duration, Instant};
use std::{env, thread};

mod sandbox;

/// What the program that this starts does.
const DOES: &str = "T28F_DOES";

/// The signal of the filter, on both processors.
const SIGSYS: i32 = 31;

fn main() -> Result<(), Box<dyn Error>> {
    if let Ok(does) = env::var(DOES) {
        return program(&does);
    }
    if cfg!(not(target_os = "linux")) {
        return Ok(());
    }
    // cargo-nextest asks for the names first.
    if env::args().any(|argument| argument == "--list") {
        if env::args().all(|argument| argument != "--ignored") {
            println!("one_thread: test");
        }
        return Ok(());
    }
    cases()
}

fn program(does: &str) -> Result<(), Box<dyn Error>> {
    if does == "make a unix datagram socket, free" {
        UnixDatagram::unbound()?;
        return Ok(());
    }
    if does == "start a second thread" {
        thread::spawn(|| {
            loop {
                thread::park();
            }
        });
    }
    let view = sandbox::View { connect: &[443] };
    let abi = sandbox::confine(&view).map_err(sandbox::Refused::line)?;
    abi.log();
    if does == "make a unix datagram socket" {
        UnixDatagram::unbound()?;
    }
    if does == "in a second thread" {
        thread::spawn(|| {})
            .join()
            .map_err(|_| "the second thread did not end")?;
    }
    if does == "in a second thread with a unix datagram" {
        thread::spawn(|| UnixDatagram::unbound().map(drop));
        // Stay alive if only the worker ends. The supervisor bounds the wait.
        loop {
            thread::park();
        }
    }
    let _again = (does == "panic in a panic").then_some(PanicsAgain);
    assert!(!does.starts_with("panic"), "the panic that was asked for");
    Ok(())
}

struct PanicsAgain;

impl Drop for PanicsAgain {
    fn drop(&mut self) {
        assert!(!thread::panicking(), "the second panic");
    }
}

fn cases() -> Result<(), Box<dyn Error>> {
    let program = |does: &str, backtrace: &str| -> Result<Command, Box<dyn Error>> {
        let mut command = Command::new(env::current_exe()?);
        command.env(DOES, does).env("RUST_BACKTRACE", backtrace);
        Ok(command)
    };
    let run = |does: &str, backtrace: &str| -> Result<Output, Box<dyn Error>> {
        Ok(program(does, backtrace)?.output()?)
    };

    let one = run("nothing", "0")?;
    assert_eq!(one.status.code(), Some(0), "{one:?}");
    println!("one thread: it starts");

    // This program is built with `cfg(test)`, so it could name `linux::confine`, which does not count: this case fails
    // then.
    let two = run("start a second thread", "0")?;
    assert_eq!(two.status.code(), Some(1), "{two:?}");
    let said = String::from_utf8(two.stderr)?;
    println!("two threads: {said}");
    assert!(said.contains(sandbox::Refused::SecondThread.line()));

    // What the one real entry does to a call that is not on the list. The other tests choose the answer themselves.
    let free = run("make a unix datagram socket, free", "0")?;
    assert_eq!(free.status.code(), Some(0), "{free:?}");
    let ended = run("make a unix datagram socket", "0")?;
    assert_eq!(ended.status.signal(), Some(SIGSYS), "{ended:?}");
    println!("a unix datagram socket after confine ends with signal {SIGSYS} ... ok");

    // The worker can start after confinement. The ordinary disallowed socket case ends the whole child.
    let finished = within(program("in a second thread", "0")?)?;
    assert_eq!(finished.code(), Some(0), "{finished:?}");
    let ended = within(program("in a second thread with a unix datagram", "0")?)?;
    assert_eq!(ended.signal(), Some(SIGSYS), "{ended:?}");

    // It ends as it would without the sandbox. It says where, and not the message (INV-7).
    let panic = run("panic", "0")?;
    let said = String::from_utf8_lossy(&panic.stderr);
    println!("a panic: {}: {said}", panic.status);
    assert_eq!(panic.status.code(), Some(101));
    assert!(said.contains("src/one_thread.rs:"), "no place: {said}");
    assert!(!said.contains("the panic that was asked for"));

    // A backtrace would make calls that are not on the list, so `confine` has a hook that makes none.
    let panic = run("panic", "1")?;
    let said = String::from_utf8_lossy(&panic.stderr);
    println!("a panic with a backtrace: {}: {said}", panic.status);
    assert!(said.contains("src/one_thread.rs:"), "no place: {said}");
    assert!(!said.contains("the panic that was asked for"));
    assert_eq!(panic.status.code(), Some(101));

    // It aborts, and the calls of an abort are not on the list. Printed and not held.
    let panic = run("panic in a panic", "0")?;
    let said = String::from_utf8_lossy(&panic.stderr);
    println!("a panic in a panic: {}: {said}", panic.status);

    println!("test one_thread ... ok");
    Ok(())
}

/// The sandbox cases run in children. Stop and reap a child if it cannot finish.
fn within(mut program: Command) -> Result<ExitStatus, Box<dyn Error>> {
    let mut child = program.spawn()?;
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.kill()?;
    child.wait()?;
    Err("the program did not end in time".into())
}
