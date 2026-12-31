#![forbid(unsafe_code)]
//! The tests of the sandbox that need a process with one thread (cards T28e1 and T28e2). The harness of every other test has a
//! second one, so this has no harness: it starts itself for each case, and that program calls `confine` on its first
//! thread, as `vault-core` does.

use std::error::Error;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::{env, fs, thread};

mod sandbox;

/// What the program that this starts does.
const DOES: &str = "T28E_DOES";

/// The folder of the vault of a case.
const PLACE: &str = "T28E_PLACE";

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
    let place = PathBuf::from(env::var_os(PLACE).ok_or("no place")?);
    let view = sandbox::View {
        data: &place.join("data"),
        health: &place.join("run"),
        link_port: 0,
    };
    sandbox::confine(&view).map_err(sandbox::Refused::line)?;
    sandbox::log_in_force();
    if does == "make a unix datagram socket" {
        UnixDatagram::unbound()?;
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
    let place = Vault::new("one")?;
    let run = |does: &str, backtrace: &str| -> Result<Output, Box<dyn Error>> {
        let mut command = Command::new(env::current_exe()?);
        let command = command.env(DOES, does).env(PLACE, &place.0);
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

    // What the one real entry does to a call that is not on the list. The other tests choose the answer themselves.
    let free = run("make a unix datagram socket, free", "0")?;
    assert_eq!(free.status.code(), Some(0), "{free:?}");
    let ended = run("make a unix datagram socket", "0")?;
    assert_eq!(ended.status.signal(), Some(SIGSYS), "{ended:?}");
    println!("a unix datagram socket after confine ends with signal {SIGSYS} ... ok");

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

    login_folder()?;
    println!("test one_thread ... ok");
    Ok(())
}

/// Card T28e1, test 5: anything of that name is a refusal with its line, and nothing is opened.
fn login_folder() -> Result<(), Box<dyn Error>> {
    for what in ["a folder", "a file", "a link", "a dead link"] {
        let place = Vault::new(what)?;
        let auth = place.0.join("data/auth");
        match what {
            "a folder" => fs::create_dir(&auth)?,
            "a file" => fs::write(&auth, "")?,
            "a link" => symlink(&place.0, &auth)?,
            _ => symlink(place.0.join("nothing"), &auth)?,
        }
        let mut command = Command::new(env::current_exe()?);
        let output = command.env(DOES, "nothing").env(PLACE, &place.0).output()?;
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{what}: {said}");
        assert!(
            said.contains(sandbox::Refused::LoginFolder.line()),
            "{what}: {said}"
        );
        println!("{what} at data/auth: no start");
    }
    Ok(())
}

/// `data` with `accounts` and `snapshots`, and `run`, in a folder of its own.
struct Vault(PathBuf);

impl Vault {
    fn new(name: &str) -> Result<Self, Box<dyn Error>> {
        let name = format!("t28e-one-{}-{}", std::process::id(), name.replace(' ', "-"));
        let vault = Self(Path::new("/tmp").join(name));
        for folder in ["data/accounts", "data/snapshots", "run"] {
            fs::create_dir_all(vault.0.join(folder))?;
        }
        Ok(vault)
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}
