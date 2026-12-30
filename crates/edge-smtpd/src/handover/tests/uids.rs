//! Who is at the other end (SCR-059, S6).

use std::io::{BufRead, BufReader};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::process::Stdio;

use super::*;

#[test]
fn a_listener_of_another_uid_gets_no_byte() {
    let place = Place::new();
    let path = place.path();
    let uid = place.uid() + 1;
    let result = paused(async {
        let spool = Spool { path: &path, uid };
        hand_over(spool, 1, [record([3, 4, 5, 2])], DEADLINES).await
    });
    assert_eq!(result, HandedOver::NotStored);
    assert_eq!(drain(&place.accept()), (Vec::new(), true));
}

// With real UIDs. Root starts this in the `musl` job of CI.

/// The path of the socket that the program binds.
const SOCKET: &str = "T12C4A_SOCKET";
const LISTENS: &str = "the stand-in listens";
/// `edge-spool` in the edge image (`plan/status/T15g2.md`).
const EDGE_SPOOL: u32 = 47_105;
/// Nobody on the edge.
const OTHER: u32 = 47_103;

/// A stand-in as a process of its own. It answers every message with `Stored`, and any other bytes with its failure.
/// In any other run it does nothing.
#[test]
fn the_program() {
    let Some(path) = std::env::var_os(SOCKET) else {
        return;
    };
    let listener = UnixListener::bind(path).unwrap();
    println!("{LISTENS}");
    let (mut stream, _) = listener.accept().unwrap();
    let mut seen = Vec::new();
    let mut buffer = [0; 1024];
    while !seen.ends_with(&COMMIT) {
        let read = stream.read(&mut buffer).unwrap();
        if read == 0 {
            // The exit code says whether a byte came.
            assert!(seen.is_empty(), "{} bytes", seen.len());
            return;
        }
        seen.extend(&buffer[..read]);
    }
    stream.write_all(&STORED).unwrap();
}

#[test]
#[ignore = "needs root"]
fn only_the_real_uid_of_edge_spool_is_trusted() {
    let (_, module) = module_path!().split_once("::").unwrap();
    for (uid, expected) in [
        (EDGE_SPOOL, HandedOver::Stored),
        (OTHER, HandedOver::NotStored),
        (0, HandedOver::NotStored),
    ] {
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
        let records = [record([3, 4, 5, 2])];
        let result = runtime.block_on(hand_over(spool, 1, records, DEADLINES));
        assert_eq!(result, expected, "{uid}");
        said.for_each(drop);
        assert!(listener.wait().unwrap().success(), "{uid}");
    }
}
