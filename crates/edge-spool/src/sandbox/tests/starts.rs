//! Test 5, and every other reason not to start.

use std::collections::{BTreeMap, BTreeSet};

use landlock::LandlockStatus;
use seccompiler::{BpfProgram, SeccompFilter, TargetArch, apply_filter};

use super::*;

/// The call that the wall refuses.
const WALL: &str = "T28A_WALL";

/// The program's side: another filter stands around it, and refuses one call.
pub fn behind_a_wall(place: &Place) {
    let wall: libc::c_long = env::var(WALL).unwrap().parse().unwrap();
    let filter = SeccompFilter::new(
        BTreeMap::from([(wall, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS.cast_unsigned()),
        TargetArch::try_from(env::consts::ARCH).unwrap(),
    );
    let filter: BpfProgram = filter.unwrap().try_into().unwrap();
    apply_filter(&filter).unwrap();
    let view = View {
        spool: &place.spool(),
        routes: &place.routes(),
        socket: &place.socket(),
        keyd: None,
        vault_port: 1,
    };
    println!(
        "\nresult: {}",
        super::super::confine(&view).unwrap_err().line()
    );
}

#[test]
fn a_kernel_that_refuses_a_call_of_the_sandbox_is_no_start() {
    for (call, line) in [
        (
            libc::SYS_landlock_create_ruleset,
            "refusing to start: this needs Landlock ABI 2 (Linux 5.19)",
        ),
        (
            libc::SYS_landlock_add_rule,
            "refusing to start: Landlock is not in force",
        ),
        (
            libc::SYS_landlock_restrict_self,
            "refusing to start: Landlock is not in force",
        ),
        (
            libc::SYS_seccomp,
            "refusing to start: the kernel refuses the filter of system calls",
        ),
    ] {
        let place = Place::new();
        let mut command = place.program("a start behind a wall");
        let output = command.env(WALL, call.to_string()).output().unwrap();
        assert_eq!(result(&output), line);
        assert_eq!(place.count("tmp") + place.count("ready"), 0);
        assert!(!place.socket().join("socket").exists());
    }
}

/// No kernel of a test has version 1, so this is the second check of the floor alone.
#[test]
fn landlock_1_is_not_enough() {
    let kernel = |effective_abi| {
        linux::version(&LandlockStatus::Available {
            effective_abi,
            kernel_abi: None,
        })
    };
    assert_eq!(FLOOR, ABI::V2);
    assert_eq!(kernel(ABI::Unsupported), None);
    assert_eq!(kernel(ABI::V1), None);
    assert_eq!(kernel(ABI::V2), Some(Abi(2)));
    assert_eq!(kernel(ABI::V9), Some(Abi(9)));
    assert_eq!(linux::version(&LandlockStatus::NotEnabled), None);
    assert_eq!(linux::version(&LandlockStatus::NotImplemented), None);
}

/// Before anything is confined, so the test goes on.
#[test]
fn a_path_that_is_missing_is_no_start() {
    let place = Place::new();
    let (spool, routes) = (place.spool(), place.routes());
    let (socket, keyd) = (place.socket(), place.keyd());
    let missing = place.0.join("missing");
    for (spool, routes, socket, keyd) in [
        (&missing, &routes, &socket, None),
        (&spool, &missing, &socket, None),
        (&spool, &routes, &missing, None),
        (&spool, &routes, &socket, Some(&*missing)),
        (&missing, &routes, &socket, Some(&*keyd)),
    ] {
        let view = View {
            spool,
            routes,
            socket,
            keyd,
            vault_port: 1,
        };
        assert_eq!(super::super::confine(&view), Err(Refused::PathMissing));
    }
    fs::read(place.outside().join("file")).unwrap();
}

#[test]
fn the_list_has_no_call_twice_and_no_way_out() {
    let calls: Vec<_> = linux::CALLS.iter().map(|(call, _)| *call).collect();
    assert_eq!(BTreeSet::from_iter(&calls).len(), calls.len(), "one twice");
    for never in [
        libc::SYS_bpf,
        libc::SYS_clone3,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_io_uring_setup,
        libc::SYS_kill,
        libc::SYS_memfd_create,
        libc::SYS_mknodat,
        libc::SYS_mount,
        libc::SYS_openat2,
        libc::SYS_process_vm_writev,
        libc::SYS_ptrace,
        libc::SYS_setuid,
        libc::SYS_truncate,
        libc::SYS_unshare,
    ] {
        // glibc starts its threads with `clone3`; the program that ships is musl.
        let allowed = cfg!(target_env = "gnu") && never == libc::SYS_clone3;
        assert!(allowed || !calls.contains(&never), "{never}");
    }
}
