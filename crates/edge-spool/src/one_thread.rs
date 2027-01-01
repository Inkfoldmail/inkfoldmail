#![forbid(unsafe_code)]
//! The tests of the sandbox that need a process with one thread (card T28a). The harness of every other test has a
//! second one, so this has no harness: it starts itself for each case, and that program calls `confine` on its first
//! thread, as `edge-spool` does.

use std::error::Error;
use std::path::Path;
use std::process::{Command, Output};
use std::{env, fs, thread};

mod sandbox;

/// What the program that this starts does, and where.
const DOES: &str = "T28A_DOES";
const PLACE: &str = "T28A_PLACE";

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

    let place = env::temp_dir().join(format!("t28a-one-{}", std::process::id()));
    for directory in ["spool", "routes", "keys", "d"] {
        fs::create_dir_all(place.join(directory))?;
    }
    let done = cases(&place);
    fs::remove_dir_all(&place)?;
    done
}

fn program(does: &str) -> Result<(), Box<dyn Error>> {
    if does == "start a second thread" {
        thread::spawn(|| {
            loop {
                thread::park();
            }
        });
    }
    let place = env::var_os(PLACE).ok_or("no place")?;
    let place = Path::new(&place);
    let view = sandbox::View {
        spool: &place.join("spool"),
        routes: &place.join("routes"),
        keys: &place.join("keys"),
        socket: &place.join("d"),
        keyd: None,
        out: None,
        vault_port: 1,
    };
    let abi = sandbox::confine(&view).map_err(sandbox::Refused::line)?;
    abi.log();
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

fn cases(place: &Path) -> Result<(), Box<dyn Error>> {
    let run = |does: &str, backtrace: &str| -> Result<Output, Box<dyn Error>> {
        let mut command = Command::new(env::current_exe()?);
        let command = command.env(DOES, does).env(PLACE, place);
        Ok(command.env("RUST_BACKTRACE", backtrace).output()?)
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
