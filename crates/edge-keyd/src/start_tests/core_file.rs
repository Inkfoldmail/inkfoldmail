//! A process that has done the first steps of `main` leaves no core when the filter of its sandbox ends it (owed by card
//! T28b). The finished program makes no call that the filter would end, so this test program does the steps.

use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::process::ExitStatusExt;

use seccompiler::SeccompAction;

use super::*;
use crate::memory;
use crate::sandbox::{View, linux};

/// Set for the program that the test starts: whether it locks its memory first.
const LOCKS: &str = "T13B2B_LOCKS";

#[test]
fn the_program() {
    let Ok(locks) = env::var(LOCKS) else {
        return;
    };
    if locks == "yes" {
        memory::lock().unwrap();
    }
    let directory = env::temp_dir();
    let view = View {
        sockets: [&directory; 3],
    };
    linux::confine(&view, SeccompAction::KillProcess).unwrap();
    // The filter knows no such socket.
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok();
}

#[test]
#[ignore = "needs root and Linux"]
fn inv_1_a_locked_process_that_the_filter_ends_leaves_no_core() {
    let logs = Edge::new();
    for locks in ["no", "yes"] {
        let mut wanted = Command::new(env::current_exe().unwrap());
        wanted
            .args(["start_tests::core_file::the_program", "--exact"])
            .env(LOCKS, locks);
        let limits = format!("ulimit -c unlimited && ulimit {}", needed());
        let mut command = in_shell(&limits, &wanted);
        command.uid(EDGE_KEYD).gid(EDGE_KEYD);
        let mut running = logs.spawn(command);
        assert_eq!(running.end(), None, "{}", running.log());
        let status = running.child.wait().unwrap();
        println!("locks its memory: {locks}: {status}");
        assert_eq!(status.signal(), Some(libc::SIGSYS), "{}", running.log());
        assert!(locks == "no" || !status.core_dumped());
    }
}
