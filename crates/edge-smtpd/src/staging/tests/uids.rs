//! Who is at the other end (SCR-059, S6).

use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::UnixListener as StdListener;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use super::*;

/// What a listener of the wrong UID gets.
async fn sent_to(place: &Place, uid: u32) -> (Option<NotStaged>, usize) {
    let listener = UnixListener::bind(place.path()).unwrap();
    let path = place.path();
    let budgets = budgets();
    let spool = Spool { path: &path, uid };
    let stranger = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        drain(&mut stream).await
    };
    let (bytes, result) = tokio::join!(stranger, stage(spool, &budgets, b"text"));
    (result.err(), bytes)
}

#[test]
fn a_listener_of_another_uid_gets_nothing() {
    let place = Place::new();
    let uid = fs::metadata(&place.directory).unwrap().uid() + 1;
    assert_eq!(paused(sent_to(&place, uid)), (Some(NotStaged::Failed), 0));
}

// With real UIDs. Root starts this in the `musl` job of CI.

/// The path of the socket that the program binds.
const SOCKET: &str = "T12C4B_SOCKET";
const LISTENS: &str = "the stand-in listens";
/// `edge-spool` in the edge image (`plan/status/T15g2.md`).
const EDGE_SPOOL: u32 = 47_105;
/// Nobody on the edge.
const OTHER: u32 = 47_103;

/// A stand-in as a process of its own: its exit code says whether a byte came. In any other run it does nothing.
#[test]
fn the_program() {
    let Some(path) = std::env::var_os(SOCKET) else {
        return;
    };
    let listener = StdListener::bind(path).unwrap();
    println!("{LISTENS}");
    let (mut stream, _) = listener.accept().unwrap();
    let mut seen = Vec::new();
    stream.read_to_end(&mut seen).unwrap();
    println!("came: {}", seen.len());
}

#[test]
#[ignore = "needs root"]
fn a_stranger_at_the_socket_gets_nothing() {
    let (_, module) = module_path!().split_once("::").unwrap();
    for (uid, trusted) in [(EDGE_SPOOL, true), (OTHER, false), (0, false)] {
        let place = Place::new();
        let directory = place.directory.join("d");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&place.directory, fs::Permissions::from_mode(0o755)).unwrap();
        chown(&directory, Some(uid), Some(uid)).unwrap();
        let path = directory.join("socket");
        let mut listener = Command::new(std::env::current_exe().unwrap())
            .args([&*format!("{module}::the_program"), "--exact", "--nocapture"])
            .env(SOCKET, &path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .uid(uid)
            .gid(uid)
            .spawn()
            .unwrap();
        let mut said = BufReader::new(listener.stdout.take().unwrap()).lines();
        assert!(said.any(|line| line.unwrap().contains(LISTENS)));
        // On the real clock: a paused one does not wait for another process.
        let mut builder = tokio::runtime::Builder::new_current_thread();
        let runtime = builder.enable_all().build().unwrap();
        let spool = Spool {
            path: &path,
            uid: EDGE_SPOOL,
        };
        let budgets = budgets();
        let result = runtime.block_on(stage(spool, &budgets, b"text"));
        assert_eq!(result.is_ok(), trusted, "{uid}");
        drop(result);
        // All of it: a pipe that is closed early fails the stand-in.
        let rest: Vec<String> = said.map(Result::unwrap).collect();
        let came = rest
            .iter()
            .find_map(|line| line.split("came: ").nth(1))
            .unwrap();
        assert_eq!(came != "0", trusted, "{uid}");
        assert!(listener.wait().unwrap().success(), "{uid}");
    }
}
