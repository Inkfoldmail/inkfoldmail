//! Test 5, and every other reason not to start.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use landlock::LandlockStatus;
use seccompiler::{BpfProgram, SeccompFilter, TargetArch, apply_filter};

use super::*;
use crate::sandbox::Refused;

/// The call that the wall refuses.
const WALL: &str = "T28F_WALL";

/// The program's side: another filter stands around it, and refuses one call.
pub fn behind_a_wall() {
    let wall: libc::c_long = env::var(WALL).unwrap().parse().unwrap();
    let filter = SeccompFilter::new(
        BTreeMap::from([(wall, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS.cast_unsigned()),
        TargetArch::try_from(env::consts::ARCH).unwrap(),
    );
    let filter: BpfProgram = filter.unwrap().try_into().unwrap();
    apply_filter(&filter).unwrap();
    let view = View { connect: &[443] };
    let refused = linux::confine(&view, SeccompAction::KillProcess).unwrap_err();
    println!("\nresult: {}", refused.line());
}

#[test]
fn a_kernel_that_refuses_a_call_of_the_sandbox_is_no_start() {
    for (call, line) in [
        (
            libc::SYS_landlock_create_ruleset,
            "this needs Landlock ABI 1 (Linux 5.13)",
        ),
        (libc::SYS_landlock_add_rule, "Landlock is not in force"),
        (libc::SYS_landlock_restrict_self, "Landlock is not in force"),
        (
            libc::SYS_seccomp,
            "the kernel refuses the filter of system calls",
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
    inkfold_obs::log_to_stderr("edge-gate").unwrap();
    for abi in 1..=10 {
        Abi(abi).log();
    }
    assert!(inkfold_obs::log_written_within(Duration::from_secs(60)));
}

/// Each line names what is open to this process: the filter closes the other rows of SCR-075, decision 7.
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
    for (abi, line) in (1..).zip(lines) {
        let (level, message) = line_of(abi);
        let expected =
            format!("level={level:?} program=\"edge-gate\" message={message:?} abi=\"{abi}\"");
        assert!(line.ends_with(&expected), "{line}");
    }
}

/// The level and the message of the line of this version. Below ABI 4 nothing limits a port.
pub fn line_of(abi: i32) -> (&'static str, &'static str) {
    match abi {
        1..=3 => ("WARN", "landlock does not enforce: tcp ports"),
        4..=8 => (
            "INFO",
            "landlock lacks rights of a later version, and the filter of system calls covers them",
        ),
        _ => ("INFO", "landlock enforces the whole view"),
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

/// An independent allowlist for both Linux processors. The kernel numbers come from the same
/// architecture tables as the edge-keyd and edge-smtpd sandbox tests.
#[test]
fn the_list_is_this_one_and_no_other() {
    // Name, x86-64 number, aarch64 number, restricted arguments.
    #[rustfmt::skip]
    let mut expected = vec![
        ("accept4",         288, 242, false),
        ("brk",              12, 214, false),
        ("clock_gettime",   228, 113, false),
        ("clone",            56, 220, true),
        ("close",             3,  57, false),
        ("connect",          42, 203, false),
        ("epoll_create1",   291,  20, false),
        ("epoll_ctl",       233,  21, false),
        ("epoll_pwait",     281,  22, false),
        ("eventfd2",        290,  19, false),
        ("exit",             60,  93, false),
        ("exit_group",      231,  94, false),
        ("fcntl",            72,  25, true),
        ("futex",           202,  98, false),
        ("getrandom",       318, 278, false),
        ("getsockopt",       55, 209, false),
        ("gettid",          186, 178, false),
        ("listen",           50, 201, false),
        ("madvise",          28, 233, false),
        ("mmap",              9, 222, true),
        ("mprotect",         10, 226, true),
        ("mremap",           25, 216, false),
        ("munmap",           11, 215, false),
        ("prctl",           157, 167, true),
        ("recvfrom",         45, 207, false),
        ("restart_syscall", 219, 128, false),
        ("rt_sigprocmask",   14, 135, false),
        ("sched_yield",      24, 124, false),
        ("sendto",           44, 206, true),
        ("shutdown",         48, 210, false),
        ("sigaltstack",     131, 132, false),
        ("socket",           41, 198, true),
        ("write",             1,  64, false),
    ];
    if cfg!(target_env = "gnu") {
        expected.extend([
            ("rseq", 334, 293, false),
            ("sched_getaffinity", 204, 123, false),
            ("set_robust_list", 273, 99, false),
        ]);
        if cfg!(target_arch = "x86_64") {
            expected.push(("epoll_wait", 232, 0, false));
        }
    }
    let listed: BTreeSet<_> = linux::CALLS
        .iter()
        .map(|(call, ways)| (*call, !ways.is_empty()))
        .collect();
    let expected: BTreeMap<_, _> = expected
        .into_iter()
        .map(|(name, x86_64, aarch64, restricted)| {
            let number = if cfg!(target_arch = "x86_64") {
                x86_64
            } else {
                aarch64
            };
            ((number, restricted), name)
        })
        .collect();
    let missing: Vec<_> = expected
        .iter()
        .filter(|(entry, _)| !listed.contains(entry))
        .collect();
    let extra: Vec<_> = listed
        .iter()
        .filter(|entry| !expected.contains_key(entry))
        .collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "missing: {missing:?}; extra (number, restricted): {extra:?}"
    );
    assert_eq!(linux::CALLS.len(), expected.len(), "one twice");
}

#[test]
fn the_list_has_no_call_twice_and_no_way_out() {
    #[cfg(target_arch = "x86_64")]
    const OLD: [libc::c_long; 12] = [
        libc::SYS_chmod,
        libc::SYS_chown,
        libc::SYS_creat,
        libc::SYS_fork,
        libc::SYS_link,
        libc::SYS_mkdir,
        libc::SYS_open,
        libc::SYS_rename,
        libc::SYS_rmdir,
        libc::SYS_symlink,
        libc::SYS_unlink,
        libc::SYS_vfork,
    ];
    // This processor never had them.
    #[cfg(target_arch = "aarch64")]
    const OLD: [libc::c_long; 0] = [];
    let calls: Vec<_> = linux::CALLS.iter().map(|(call, _)| *call).collect();
    assert_eq!(BTreeSet::from_iter(&calls).len(), calls.len(), "one twice");
    for never in [
        libc::SYS_bind,
        libc::SYS_bpf,
        libc::SYS_clone3,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_fallocate,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_fchownat,
        libc::SYS_fsync,
        libc::SYS_ftruncate,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_kill,
        libc::SYS_landlock_add_rule,
        libc::SYS_landlock_create_ruleset,
        libc::SYS_landlock_restrict_self,
        libc::SYS_linkat,
        libc::SYS_memfd_secret,
        libc::SYS_mkdirat,
        // Those of `memory::lock` come before the filter (SCR-058).
        libc::SYS_mlockall,
        libc::SYS_mount,
        libc::SYS_munlock,
        libc::SYS_munlockall,
        libc::SYS_name_to_handle_at,
        libc::SYS_open_by_handle_at,
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_personality,
        libc::SYS_pidfd_getfd,
        libc::SYS_pkey_mprotect,
        libc::SYS_prlimit64,
        libc::SYS_process_vm_readv,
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
        libc::SYS_setuid,
        libc::SYS_symlinkat,
        libc::SYS_tgkill,
        libc::SYS_tkill,
        libc::SYS_truncate,
        libc::SYS_unlinkat,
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

/// The card's "no call that opens a file", none that makes one, and no `bind`: by numbers that are written out for each processor and not
/// taken from `libc`.
#[test]
fn no_call_that_opens_a_file_is_on_the_list() {
    #[cfg(target_arch = "x86_64")]
    const NEVER: [(&str, libc::c_long); 10] = [
        ("open", 2),
        ("openat", 257),
        ("openat2", 437),
        ("creat", 85),
        ("open_by_handle_at", 304),
        ("io_uring_setup", 425),
        ("bind", 49),
        ("memfd_create", 319),
        ("mknodat", 259),
        ("mknod", 133),
    ];
    // It has neither `open`, `creat` nor `mknod`.
    #[cfg(target_arch = "aarch64")]
    const NEVER: [(&str, libc::c_long); 7] = [
        ("openat", 56),
        ("openat2", 437),
        ("open_by_handle_at", 265),
        ("io_uring_setup", 425),
        ("bind", 200),
        ("memfd_create", 279),
        ("mknodat", 33),
    ];
    for (name, number) in NEVER {
        let listed = linux::CALLS.iter().any(|(call, _)| *call == number);
        assert!(!listed && !linux::UNKNOWN.contains(&number), "{name}");
    }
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
    // F_DUPFD_CLOEXEC, F_SETFD with FD_CLOEXEC, and in a debug build F_GETFD and F_GETFL.
    let commands: &[i32] = if cfg!(debug_assertions) {
        &[1030, 2, 1, 3]
    } else {
        &[1030, 2]
    };
    let expected = BTreeMap::from([
        // CLONE_THREAD
        (libc::SYS_clone, vec![vec![(0, 0x1_0000, 0x1_0000)]]),
        (
            libc::SYS_fcntl,
            commands
                .iter()
                .map(|command| match command {
                    2 => vec![(1, -1, 2), (2, -1, 1)],
                    other => vec![(1, -1, *other)],
                })
                .collect(),
        ),
        // PROT_EXEC
        (libc::SYS_mmap, vec![vec![(2, 4, 0)]]),
        (libc::SYS_mprotect, vec![vec![(2, 4, 0)]]),
        // MSG_NOSIGNAL
        (libc::SYS_sendto, vec![vec![(3, -1, 0x4000)]]),
        // PR_SET_NAME
        (libc::SYS_prctl, vec![vec![(0, -1, 15)]]),
        (
            libc::SYS_socket,
            // AF_INET and AF_INET6; SOCK_STREAM; the protocol 0
            [2, 10]
                .map(|family| vec![(0, -1, family), (1, 0xf, 1), (2, -1, 0)])
                .to_vec(),
        ),
    ]);
    assert_eq!(held, expected);
}

/// The harness of this test has a second thread. The start of a process with one is in `one_thread.rs`.
#[test]
fn a_second_thread_is_no_start() {
    let view = View { connect: &[443] };
    assert_eq!(crate::sandbox::confine(&view), Err(Refused::SecondThread));
    // It has confined nothing.
    fs::read("/proc/self/status").unwrap();
}

#[test]
fn a_count_that_cannot_be_read_is_not_one() {
    let status = |text: &str| linux::one_thread(Ok(text.to_owned()));
    assert!(status("Name:\tedge-gate\nThreads:\t1\nSigQ:\t0/1\n"));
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
