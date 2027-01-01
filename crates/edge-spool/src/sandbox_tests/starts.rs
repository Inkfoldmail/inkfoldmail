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
        keys: &place.keys(),
        socket: &place.socket(),
        keyd: None,
        out: None,
        vault_port: 1,
    };
    println!("\nresult: {}", confine_as_it_is(&view).unwrap_err().line());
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
    let bundles = place.keys();
    let (socket, keyd) = (place.socket(), place.keyd());
    let missing = place.0.join("missing");
    for (spool, routes, bundles, socket, keyd) in [
        (&missing, &routes, &bundles, &socket, None),
        (&spool, &missing, &bundles, &socket, None),
        (&spool, &routes, &missing, &socket, None),
        (&spool, &routes, &bundles, &missing, None),
        (&spool, &routes, &bundles, &socket, Some(&*missing)),
        (&missing, &routes, &bundles, &socket, Some(&*keyd)),
    ] {
        let view = View {
            spool,
            routes,
            keys: bundles,
            socket,
            keyd,
            out: None,
            vault_port: 1,
        };
        assert_eq!(confine_as_it_is(&view), Err(Refused::PathMissing));
    }
    fs::read(place.outside().join("file")).unwrap();
}

#[test]
fn the_list_has_no_call_twice_and_no_way_out() {
    #[cfg(target_arch = "x86_64")]
    const OLD: [libc::c_long; 7] = [
        libc::SYS_creat,
        libc::SYS_fork,
        libc::SYS_link,
        libc::SYS_mknod,
        libc::SYS_symlink,
        libc::SYS_vfork,
        libc::SYS_fchmodat,
    ];
    // This processor never had them.
    #[cfg(target_arch = "aarch64")]
    const OLD: [libc::c_long; 0] = [];
    let calls: Vec<_> = linux::CALLS.iter().map(|(call, _)| *call).collect();
    assert_eq!(BTreeSet::from_iter(&calls).len(), calls.len(), "one twice");
    for never in [
        libc::SYS_bpf,
        libc::SYS_clone3,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_fchmod,
        libc::SYS_ftruncate,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_io_uring_setup,
        libc::SYS_kill,
        libc::SYS_landlock_add_rule,
        libc::SYS_landlock_create_ruleset,
        libc::SYS_landlock_restrict_self,
        libc::SYS_linkat,
        libc::SYS_memfd_create,
        libc::SYS_mknodat,
        libc::SYS_mount,
        libc::SYS_name_to_handle_at,
        libc::SYS_open_by_handle_at,
        libc::SYS_openat2,
        libc::SYS_personality,
        libc::SYS_pidfd_getfd,
        libc::SYS_pkey_mprotect,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_ptrace,
        libc::SYS_renameat2,
        libc::SYS_rt_sigaction,
        libc::SYS_seccomp,
        libc::SYS_sendmmsg,
        libc::SYS_sendmsg,
        libc::SYS_setns,
        libc::SYS_setuid,
        libc::SYS_symlinkat,
        libc::SYS_tgkill,
        libc::SYS_tkill,
        libc::SYS_truncate,
        libc::SYS_unshare,
    ]
    .iter()
    .chain(&OLD)
    {
        assert!(!calls.contains(never), "{never}");
    }
    // Only the development builds are told that one is unknown.
    let unknown: &[_] = if cfg!(target_env = "gnu") {
        &[libc::SYS_clone3]
    } else {
        &[]
    };
    assert_eq!(linux::UNKNOWN, unknown);
}

/// Most of these calls cannot be tried without `unsafe`, so the conditions themselves are held here: the place of the
/// argument, the mask and the value. A call that is not here is allowed with any argument.
#[test]
fn these_calls_are_allowed_with_these_arguments_only() {
    let held: BTreeMap<_, Vec<_>> = linux::CALLS
        .iter()
        .filter(|(_, ways)| !ways.is_empty())
        .map(|(call, ways)| (*call, ways.iter().map(|way| way.to_vec()).collect()))
        .collect();
    // F_DUPFD_CLOEXEC, F_SETFD, and in a debug build F_GETFD and F_GETFL.
    let commands: &[i32] = if cfg!(debug_assertions) {
        &[1030, 2, 1, 3]
    } else {
        &[1030, 2]
    };
    let family = |family, protocol| vec![(0, -1, family), (1, 0xf, 1), (2, -1, protocol)];
    #[cfg(target_arch = "x86_64")]
    let mode = (libc::SYS_chmod, vec![vec![(1, 0o7000, 0)]]);
    #[cfg(target_arch = "aarch64")]
    let mode = (libc::SYS_fchmodat, vec![vec![(2, 0o7000, 0)]]);
    // O_CREAT, and O_TMPFILE without O_DIRECTORY: the same number on both processors.
    let opens = |flags, mode| vec![vec![(flags, 0x40_0040, 0)], vec![(mode, 0o7000, 0)]];
    let expected = BTreeMap::from([
        mode,
        #[cfg(target_arch = "x86_64")]
        (libc::SYS_open, opens(1, 2)),
        #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
        (libc::SYS_openat, opens(2, 3)),
        // CLONE_THREAD
        (libc::SYS_clone, vec![vec![(0, 0x1_0000, 0x1_0000)]]),
        (
            libc::SYS_fcntl,
            commands.iter().map(|way| vec![(1, -1, *way)]).collect(),
        ),
        // FIONBIO
        (libc::SYS_ioctl, vec![vec![(1, -1, 0x5421)]]),
        // PROT_EXEC
        (libc::SYS_mmap, vec![vec![(2, 4, 0)]]),
        (libc::SYS_mprotect, vec![vec![(2, 4, 0)]]),
        // PR_SET_NAME
        (libc::SYS_prctl, vec![vec![(0, -1, 15)]]),
        // AF_UNIX, AF_INET and AF_INET6
        (
            libc::SYS_socket,
            vec![
                family(1, 0),
                family(2, 0),
                family(2, 6),
                family(10, 0),
                family(10, 6),
            ],
        ),
        // SOL_SOCKET with SO_SNDBUF, SO_SNDTIMEO and SO_RCVTIMEO.
        (
            libc::SYS_setsockopt,
            [7, 21, 20]
                .map(|name| vec![(1, -1, 1), (2, -1, name)])
                .to_vec(),
        ),
    ]);
    assert_eq!(held, expected);
    // The table alone would not see a `setsockopt` without rules, which allows every option.
    let mut options = linux::CALLS
        .iter()
        .filter(|(call, _)| *call == libc::SYS_setsockopt);
    let ways = options.next().unwrap().1;
    assert_ne!(ways.len(), 0);
    for way in ways {
        assert!(matches!(way, [(1, -1, _), (2, -1, _)]), "{way:?}");
    }
}

/// The harness of this test has a second thread. The start of a process with one is in `one_thread.rs`.
#[test]
fn a_second_thread_is_no_start() {
    let place = Place::new();
    let view = View {
        spool: &place.spool(),
        routes: &place.routes(),
        keys: &place.keys(),
        socket: &place.socket(),
        keyd: None,
        out: None,
        vault_port: 1,
    };
    assert_eq!(crate::sandbox::confine(&view), Err(Refused::SecondThread));
    // It has confined nothing.
    fs::read(place.outside().join("file")).unwrap();
}

#[test]
fn a_count_that_cannot_be_read_is_not_one() {
    let status = |text: &str| linux::one_thread(Ok(text.to_owned()));
    assert!(status("Name:\tedge-spool\nThreads:\t1\nSigQ:\t0/1\n"));
    for other in [
        "",
        "Threads:\t2\n",
        "Threads:\t11\n",
        "Threads:\t\n",
        "Name:\t1\n",
    ] {
        assert!(!status(other), "{other}");
    }
    assert!(!linux::one_thread(Err(ErrorKind::NotFound.into())));
}
