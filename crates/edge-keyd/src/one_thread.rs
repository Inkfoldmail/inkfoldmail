#![forbid(unsafe_code)]
//! The tests of the sandbox that need a process with one thread (card T28b). The harness of every other test has a
//! second one, so this has no harness: it starts itself for each case, and that program calls `confine` on its first
//! thread, as `edge-keyd` does.

use std::error::Error;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Output};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

mod sandbox;

/// What the program that this starts does, and where.
const DOES: &str = "T28B_DOES";
const PLACE: &str = "T28B_PLACE";

/// The signal of the filter, on both processors.
const SIGSYS: i32 = 31;
/// How long the program with a second thread may take. A filter that ends the thread alone can leave it waiting for ever.
const LIMIT: Duration = Duration::from_secs(10);
const DIRECTORIES: [&str; 3] = ["keyd-smtpd", "keyd-out", "keyd-spool"];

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

    let place = env::temp_dir().join(format!("t28b-one-{}", std::process::id()));
    for directory in DIRECTORIES {
        fs::create_dir_all(place.join(directory))?;
    }
    let done = cases(&place);
    fs::remove_dir_all(&place)?;
    done
}

fn program(does: &str) -> Result<(), Box<dyn Error>> {
    if does == "make a udp socket, free" {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        return Ok(());
    }
    if does == "in a second thread, free" {
        return in_a_second_thread();
    }
    if does == "start a second thread" {
        thread::spawn(|| {
            loop {
                thread::park();
            }
        });
    }
    let place = env::var_os(PLACE).ok_or("no place")?;
    let place = Path::new(&place);
    let [smtpd, out, spool] = DIRECTORIES.map(|directory| place.join(directory));
    let view = sandbox::View {
        sockets: [&smtpd, &out, &spool],
    };
    let abi = sandbox::confine(&view).map_err(sandbox::Refused::line)?;
    abi.log();
    if does == "make a udp socket" {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    }
    if does == "in a second thread" {
        in_a_second_thread()?;
    }
    let _again = (does == "panic in a panic").then_some(PanicsAgain);
    assert!(!does.starts_with("panic"), "the panic that was asked for");
    Ok(())
}

/// Makes a udp socket, which is not on the list, in a thread that starts now, and waits for it.
fn in_a_second_thread() -> Result<(), Box<dyn Error>> {
    let made = thread::spawn(|| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map(drop));
    made.join()
        .map_err(|_| "the thread did not end as it should")??;
    Ok(())
}

struct PanicsAgain;

impl Drop for PanicsAgain {
    fn drop(&mut self) {
        assert!(!thread::panicking(), "the second panic");
    }
}

fn cases(place: &Path) -> Result<(), Box<dyn Error>> {
    let program = |does: &str, backtrace: &str| -> Result<Command, Box<dyn Error>> {
        let mut command = Command::new(env::current_exe()?);
        command.env(DOES, does).env(PLACE, place);
        command.env("RUST_BACKTRACE", backtrace);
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
    let free = run("make a udp socket, free", "0")?;
    assert_eq!(free.status.code(), Some(0), "{free:?}");
    let ended = run("make a udp socket", "0")?;
    assert_eq!(ended.status.signal(), Some(SIGSYS), "{ended:?}");
    println!("a udp socket after confine ends with signal {SIGSYS} ... ok");

    // A thread that starts after `confine` has the filter too, and it ends the whole program, not the thread.
    let free = within(program("in a second thread, free", "0")?)?;
    assert_eq!(free.code(), Some(0), "{free:?}");
    let ended = within(program("in a second thread", "0")?)?;
    assert_eq!(ended.signal(), Some(SIGSYS), "{ended:?}");
    println!("the same in a second thread ends the program with signal {SIGSYS} ... ok");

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

/// How the program ended. One that runs for longer than [`LIMIT`] is ended here, and that is an error.
fn within(mut program: Command) -> Result<ExitStatus, Box<dyn Error>> {
    let mut child = program.spawn()?;
    let end = Instant::now() + LIMIT;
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
