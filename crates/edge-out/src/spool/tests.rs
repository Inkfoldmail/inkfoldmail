use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use tokio::io::AsyncReadExt;
use tokio::net::UnixListener;

use super::*;

/// A directory of its own, which is removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("t24c2-{}-{test}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("socket")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

/// All that a caller sends to `listener`, up to its end.
async fn heard(listener: &UnixListener) -> Vec<u8> {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.unwrap();
    bytes
}

#[tokio::test]
async fn the_daemons_uid_is_asked_before_the_first_write() {
    let dir = Dir::new("asked");
    let listener = UnixListener::bind(dir.socket()).unwrap();
    let own = fs::metadata(&dir.0).unwrap().uid();

    let Err(refused) = connect(&dir.socket(), own + 1).await else {
        panic!("another user was let in");
    };
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(heard(&listener).await, b"");

    let stream = connect(&dir.socket(), own).await.unwrap();
    drop(stream);
    assert_eq!(heard(&listener).await, b"");
}

/// The variable with the path of the socket for [`the_other_daemon`].
const DAEMON_AT: &str = "T24C2_DAEMON_AT";

/// Not a test: the program that listens under another UID. Without the variable it does nothing.
#[tokio::test]
async fn the_other_daemon() {
    let Some(path) = std::env::var_os(DAEMON_AT) else {
        return;
    };
    let listener = UnixListener::bind(&path).unwrap();
    println!("bytes: {}", heard(&listener).await.len());
}

/// SCR-059, S6, with two real users. Root starts it.
#[tokio::test]
#[ignore = "needs root"]
async fn another_uid_at_the_socket_gets_no_byte() {
    const NOBODY: u32 = 47_103;
    let dir = Dir::new("other-uid");
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o777)).unwrap();
    let (_, module) = module_path!().split_once("::").unwrap();
    let daemon = Command::new(std::env::current_exe().unwrap())
        .args([
            &format!("{module}::the_other_daemon"),
            "--exact",
            "--nocapture",
        ])
        .env(DAEMON_AT, dir.socket())
        .stdout(Stdio::piped())
        .uid(NOBODY)
        .gid(NOBODY)
        .spawn()
        .unwrap();
    let began = Instant::now();
    // The socket file is there before the listener listens.
    let refused = loop {
        assert!(began.elapsed().as_secs() < 20);
        match connect(&dir.socket(), EDGE_SPOOL).await {
            Err(error) if error.kind() != io::ErrorKind::PermissionDenied => {
                tokio::task::yield_now().await;
            }
            result => break result,
        }
    };
    assert!(refused.is_err());
    let output = daemon.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        said.lines().any(|line| line.ends_with("bytes: 0")),
        "{said}"
    );
}
