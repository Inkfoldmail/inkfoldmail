//! Test 5, and every other reason not to start.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use landlock::LandlockStatus;
use seccompiler::{BpfProgram, SeccompFilter, TargetArch, apply_filter};

use super::*;

/// The call that the wall refuses.
const WALL: &str = "T28D_WALL";

/// The program's side: another filter stands around it, and refuses one call.
pub fn behind_a_wall(root: &Path) {
    let wall: libc::c_long = env::var(WALL).unwrap().parse().unwrap();
    let filter = SeccompFilter::new(
        BTreeMap::from([(wall, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS.cast_unsigned()),
        TargetArch::try_from(env::consts::ARCH).unwrap(),
    );
    let filter: BpfProgram = filter.unwrap().try_into().unwrap();
    apply_filter(&filter).unwrap();
    let refused = confine_as_it_is(&folder(root), &socket(root)).unwrap_err();
    println!("\nresult: {}", refused.line());
}

#[test]
fn a_kernel_that_refuses_a_call_of_the_sandbox_is_no_start() {
    for (call, line) in [
        (
            libc::SYS_landlock_create_ruleset,
            "refusing to start: this needs Landlock ABI 1 (Linux 5.13)",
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
    }
}

/// The program's side.
pub fn log_each_version() {
    inkfold_obs::log_to_stderr("vault-auth").unwrap();
    for abi in 1..=10 {
        Abi(abi).log();
    }
    assert!(inkfold_obs::log_written_within(Duration::from_secs(60)));
}

/// The filter closes every row that an older Landlock leaves open, so no line warns.
#[test]
fn each_version_of_landlock_has_its_line() {
    let place = Place::new();
    let output = place.program("the lines of the versions").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let log = String::from_utf8(output.stderr).unwrap();
    let lines: Vec<_> = log
        .lines()
        .filter(|line| line.contains("landlock"))
        .collect();
    assert_eq!(lines.len(), 10, "{log}");
    let covered =
        "landlock lacks rights of a later version, and the filter of system calls covers them";
    let whole = "landlock enforces the whole view";
    for (abi, line) in (1..).zip(lines) {
        let message = if abi < 9 { covered } else { whole };
        let expected = format!("message={message:?} abi=\"{abi}\"");
        assert!(line.ends_with(&expected), "{line}");
        assert!(!line.contains("WARN"), "{line}");
    }
}

/// No kernel of a test is that old, so this is the second check of the floor alone.
#[test]
fn landlock_1_is_enough_and_none_is_not() {
    let kernel = |effective_abi| {
        linux::version(&LandlockStatus::Available {
            effective_abi,
            kernel_abi: None,
        })
    };
    assert_eq!(FLOOR, ABI::V1);
    assert_eq!(kernel(ABI::Unsupported), None);
    assert_eq!(kernel(ABI::V1), Some(Abi(1)));
    assert_eq!(kernel(ABI::V9), Some(Abi(9)));
    // The newest that the crate knows (SCR-099, test 1).
    assert_eq!(kernel(ABI::V10), Some(Abi(10)));
    assert_eq!(linux::version(&LandlockStatus::NotEnabled), None);
    assert_eq!(linux::version(&LandlockStatus::NotImplemented), None);
}

/// Before anything is confined, so the test goes on.
#[test]
fn a_directory_that_is_missing_is_no_start() {
    let place = Place::new();
    let (folder, socket) = (folder(place.root()), socket(place.root()));
    let missing = place.root().join("missing");
    for (folder, socket) in [(&missing, &socket), (&folder, &missing)] {
        assert_eq!(confine_as_it_is(folder, socket), Err(Refused::PathMissing));
    }
    fs::read(outside(place.root()).join("file")).unwrap();
}

#[test]
fn the_list_has_no_call_twice_and_no_way_out() {
    #[cfg(target_arch = "x86_64")]
    const OLD: [libc::c_long; 9] = [
        libc::SYS_creat,
        libc::SYS_fork,
        libc::SYS_link,
        libc::SYS_mkdir,
        libc::SYS_mknod,
        libc::SYS_rename,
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
        libc::SYS_connect,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_fallocate,
        libc::SYS_fchown,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_io_uring_setup,
        libc::SYS_kill,
        libc::SYS_landlock_add_rule,
        libc::SYS_landlock_create_ruleset,
        libc::SYS_landlock_restrict_self,
        libc::SYS_linkat,
        libc::SYS_memfd_create,
        libc::SYS_mkdirat,
        libc::SYS_mknodat,
        libc::SYS_mlockall,
        libc::SYS_mount,
        libc::SYS_munlock,
        libc::SYS_munlockall,
        libc::SYS_name_to_handle_at,
        libc::SYS_open_by_handle_at,
        libc::SYS_openat2,
        libc::SYS_personality,
        libc::SYS_pidfd_getfd,
        libc::SYS_pkey_mprotect,
        libc::SYS_process_vm_readv,
        libc::SYS_prlimit64,
        libc::SYS_process_vm_writev,
        libc::SYS_ptrace,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_rt_sigaction,
        libc::SYS_seccomp,
        libc::SYS_sendmmsg,
        libc::SYS_sendmsg,
        libc::SYS_setns,
        libc::SYS_setrlimit,
        libc::SYS_setsockopt,
        libc::SYS_setuid,
        libc::SYS_socketpair,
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
    // F_DUPFD_CLOEXEC, F_SETFD, F_GETFD, F_GETLK, F_SETLK, and in a debug build F_GETFL.
    let commands: &[i32] = if cfg!(debug_assertions) {
        &[1030, 2, 1, 5, 6, 3]
    } else {
        &[1030, 2, 1, 5, 6]
    };
    #[cfg(target_arch = "x86_64")]
    let mode = (libc::SYS_chmod, vec![vec![(1, 0o7000, 0)]]);
    #[cfg(target_arch = "aarch64")]
    let mode = (libc::SYS_fchmodat, vec![vec![(2, 0o7000, 0)]]);
    // O_CREAT, O_TRUNC and O_TMPFILE without O_DIRECTORY, or O_TRUNC and a mode without the three special bits: the same
    // numbers on both processors.
    let opens = |flags| {
        vec![
            vec![(flags, 0o2000_1100, 0)],
            vec![(flags, 0o1000, 0), (flags + 1, 0o7000, 0)],
        ]
    };
    let expected = BTreeMap::from([
        mode,
        (libc::SYS_fchmod, vec![vec![(1, 0o7000, 0)]]),
        #[cfg(target_arch = "x86_64")]
        (libc::SYS_open, opens(1)),
        #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
        (libc::SYS_openat, opens(2)),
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
        // AF_UNIX, SOCK_STREAM and no protocol
        (
            libc::SYS_socket,
            vec![vec![(0, -1, 1), (1, 0xf, 1), (2, -1, 0)]],
        ),
    ]);
    assert_eq!(held, expected);
}

/// The harness of this test has a second thread. The start of a process with one is in `one_thread.rs`.
#[test]
fn a_second_thread_is_no_start() {
    let place = Place::new();
    let (folder, socket) = (folder(place.root()), socket(place.root()));
    let view = View {
        folder: &folder,
        socket: &socket,
    };
    assert_eq!(crate::sandbox::confine(&view), Err(Refused::SecondThread));
    // It has confined nothing.
    fs::read(outside(place.root()).join("file")).unwrap();
}

#[test]
fn a_count_that_cannot_be_read_is_not_one() {
    let status = |text: &str| linux::one_thread(Ok(text.to_owned()));
    assert!(status("Name:\tvault-auth\nThreads:\t1\nSigQ:\t0/1\n"));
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
