//! Test 5, and every other reason not to start.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use landlock::{AccessNet, LandlockStatus};
use seccompiler::{BpfProgram, SeccompFilter, TargetArch, apply_filter};

use super::*;
use crate::sandbox::Refused;

/// The call that the wall refuses.
const WALL: &str = "T28E_WALL";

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
    refusal(root);
}

/// The program's side: it shows the line with which the view is refused.
pub fn refusal(root: &Path) {
    let (data, health) = (root.join("data"), root.join("run"));
    let view = View {
        data: &data,
        health: &health,
        link_port: 0,
        auth: &root.join("auth-core"),
        client_port: None,
    };
    let refused = linux::confine(&view, linux::ACCOUNTS, SeccompAction::KillProcess).unwrap_err();
    println!("\nresult: {}", refused.line());
}

#[test]
fn a_kernel_that_refuses_a_call_of_the_sandbox_is_no_start() {
    for (call, line) in [
        (
            libc::SYS_landlock_create_ruleset,
            "this needs Landlock ABI 2 (Linux 5.19)",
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
    inkfold_obs::log_to_stderr("vault-core").unwrap();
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
            format!("level={level:?} program=\"vault-core\" message={message:?} abi=\"{abi}\"");
        assert!(line.ends_with(&expected), "{line}");
    }
}

/// The level and the message of the line of this version. Below ABI 4 nothing limits a port.
pub fn line_of(abi: i32) -> (&'static str, &'static str) {
    match abi {
        1..=3 => (
            "WARN",
            "landlock does not enforce: tcp ports, abstract sockets, unix sockets by path",
        ),
        4..=5 => (
            "WARN",
            "landlock does not enforce: abstract sockets, unix sockets by path",
        ),
        6..=8 => ("WARN", "landlock does not enforce: unix sockets by path"),
        _ => ("INFO", "landlock enforces the whole view"),
    }
}

/// No kernel of a test is that old, so this is the second check of the floor alone.
#[test]
fn landlock_2_is_enough_and_1_is_not() {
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
    // The newest that the crate knows (SCR-099, test 1).
    assert_eq!(kernel(ABI::V10), Some(Abi(10)));
    assert_eq!(linux::version(&LandlockStatus::NotEnabled), None);
    assert_eq!(linux::version(&LandlockStatus::NotImplemented), None);
}

#[test]
fn the_list_has_no_call_twice_and_no_way_out() {
    #[cfg(target_arch = "x86_64")]
    const OLD: [libc::c_long; 6] = [
        libc::SYS_chown,
        libc::SYS_creat,
        libc::SYS_fork,
        libc::SYS_link,
        libc::SYS_symlink,
        libc::SYS_vfork,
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
        libc::SYS_fallocate,
        libc::SYS_fchownat,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_io_uring_setup,
        libc::SYS_kill,
        libc::SYS_landlock_add_rule,
        libc::SYS_landlock_create_ruleset,
        libc::SYS_landlock_restrict_self,
        libc::SYS_linkat,
        libc::SYS_memfd_create,
        libc::SYS_memfd_secret,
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

/// The whole list by name: a call that is added to what the filter is made of, or taken from it, changes this table.
const THE_LIST: &[libc::c_long] = &[
    libc::SYS_accept4,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_access,
    libc::SYS_bind,
    libc::SYS_brk,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_chmod,
    libc::SYS_clock_gettime,
    libc::SYS_clock_nanosleep,
    libc::SYS_clone,
    #[cfg(target_env = "gnu")]
    libc::SYS_clone3,
    libc::SYS_close,
    libc::SYS_connect,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    #[cfg(all(target_env = "gnu", target_arch = "x86_64"))]
    libc::SYS_epoll_wait,
    libc::SYS_eventfd2,
    libc::SYS_exit,
    libc::SYS_exit_group,
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    libc::SYS_faccessat,
    libc::SYS_fchmod,
    #[cfg(target_arch = "aarch64")]
    libc::SYS_fchmodat,
    libc::SYS_fcntl,
    libc::SYS_fdatasync,
    libc::SYS_flock,
    libc::SYS_fstat,
    libc::SYS_fsync,
    libc::SYS_ftruncate,
    libc::SYS_futex,
    libc::SYS_getcwd,
    libc::SYS_getdents64,
    libc::SYS_geteuid,
    libc::SYS_getpid,
    libc::SYS_getrandom,
    libc::SYS_getsockopt,
    libc::SYS_gettid,
    libc::SYS_ioctl,
    libc::SYS_listen,
    libc::SYS_lseek,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_lstat,
    libc::SYS_madvise,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_mkdir,
    #[cfg(target_arch = "aarch64")]
    libc::SYS_mkdirat,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_mremap,
    libc::SYS_munmap,
    libc::SYS_nanosleep,
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    libc::SYS_newfstatat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_open,
    libc::SYS_openat,
    libc::SYS_prctl,
    libc::SYS_pread64,
    libc::SYS_prlimit64,
    libc::SYS_pwrite64,
    libc::SYS_read,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_readlink,
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    libc::SYS_readlinkat,
    libc::SYS_recvfrom,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_rename,
    #[cfg(target_arch = "aarch64")]
    libc::SYS_renameat,
    libc::SYS_restart_syscall,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_rmdir,
    #[cfg(target_env = "gnu")]
    libc::SYS_rseq,
    libc::SYS_rt_sigprocmask,
    #[cfg(target_env = "gnu")]
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_yield,
    libc::SYS_sendto,
    #[cfg(target_env = "gnu")]
    libc::SYS_set_robust_list,
    libc::SYS_setsockopt,
    libc::SYS_shutdown,
    libc::SYS_sigaltstack,
    libc::SYS_socket,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_stat,
    libc::SYS_statfs,
    libc::SYS_statx,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_unlink,
    libc::SYS_unlinkat,
    libc::SYS_write,
    libc::SYS_writev,
];

#[test]
fn the_list_is_these_calls_and_no_other() {
    let expected: BTreeSet<_> = THE_LIST.iter().copied().collect();
    let built: BTreeSet<_> = linux::calls().unwrap().into_keys().collect();
    assert_eq!(built, expected);
}

/// The places and the rights, as a table, as the list of calls is held.
#[test]
fn the_view_is_these_places_with_these_rights() {
    use AccessFs::{
        MakeDir, MakeReg, MakeSock, ReadDir, ReadFile, Refer, RemoveDir, RemoveFile, Truncate,
        WriteFile,
    };
    let view = View {
        data: Path::new("/d"),
        health: Path::new("/h"),
        link_port: 1,
        auth: Path::new("/a"),
        client_port: Some(2),
    };
    let expected = [
        (
            PathBuf::from("/d"),
            ReadFile | ReadDir | WriteFile | MakeReg | RemoveFile | Truncate,
        ),
        (PathBuf::from("/d/accounts"), MakeDir | RemoveDir | Refer),
        (PathBuf::from("/d/snapshots"), MakeDir | RemoveDir),
        (PathBuf::from("/h"), ReadDir | RemoveFile | MakeSock),
    ];
    assert_eq!(linux::places(&view, linux::ACCOUNTS), expected);
    assert_eq!(linux::PORT, BitFlags::from(AccessNet::BindTcp));
    // Below `/a`, and no other right there.
    assert_eq!(linux::AUTH, BitFlags::from(AccessFs::ResolveUnix));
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
    // F_DUPFD_CLOEXEC, F_SETFD with FD_CLOEXEC, F_GETFD, F_GETLK, F_SETLK, and in a debug build F_GETFL.
    let commands: &[i32] = if cfg!(debug_assertions) {
        &[1030, 2, 1, 5, 6, 3]
    } else {
        &[1030, 2, 1, 5, 6]
    };
    // Each mode without the three special bits.
    let plain = |place| vec![vec![(place, 0o7000, 0)]];
    // No making flag, or a mode without the special bits.
    let opened = |flags| vec![vec![(flags, 0o20_000_100, 0)], vec![(flags + 1, 0o7000, 0)]];
    let mut expected = BTreeMap::from([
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
        (libc::SYS_fchmod, plain(1)),
        // FIONBIO
        (libc::SYS_ioctl, vec![vec![(1, -1, 0x5421)]]),
        // PROT_EXEC
        (libc::SYS_mmap, vec![vec![(2, 4, 0)]]),
        (libc::SYS_mprotect, vec![vec![(2, 4, 0)]]),
        (libc::SYS_openat, opened(2)),
        // PR_SET_NAME
        (libc::SYS_prctl, vec![vec![(0, -1, 15)]]),
        // Of this process, and nothing set.
        (libc::SYS_prlimit64, vec![vec![(0, -1, 0), (2, -1, 0)]]),
        // Never MSG_FASTOPEN.
        (libc::SYS_sendto, vec![vec![(3, 0x2000_0000, 0)]]),
        // SOL_SOCKET, SO_REUSEADDR
        (libc::SYS_setsockopt, vec![vec![(1, -1, 1), (2, -1, 2)]]),
        (
            libc::SYS_socket,
            // AF_UNIX, AF_INET and AF_INET6; SOCK_STREAM; the protocol 0
            [1, 2, 10]
                .map(|family| vec![(0, -1, family), (1, 0xf, 1), (2, -1, 0)])
                .to_vec(),
        ),
    ]);
    #[cfg(target_arch = "x86_64")]
    expected.extend([
        (libc::SYS_chmod, plain(1)),
        (libc::SYS_mkdir, plain(1)),
        (libc::SYS_open, opened(1)),
    ]);
    #[cfg(target_arch = "aarch64")]
    expected.extend([
        (libc::SYS_fchmodat, plain(2)),
        (libc::SYS_mkdirat, plain(2)),
    ]);
    assert_eq!(held, expected);
}

/// The harness of this test has a second thread. The start of a process with one is in `one_thread.rs`.
#[test]
fn a_second_thread_is_no_start() {
    let here = Path::new("/");
    let view = View {
        data: here,
        health: here,
        link_port: 1,
        auth: here,
        client_port: None,
    };
    assert_eq!(crate::sandbox::confine(&view), Err(Refused::SecondThread));
    // It has confined nothing.
    fs::read("/proc/self/status").unwrap();
}

#[test]
fn a_count_that_cannot_be_read_is_not_one() {
    let status = |text: &str| linux::one_thread(Ok(text.to_owned()));
    assert!(status("Name:\tvault-core\nThreads:\t1\nSigQ:\t0/1\n"));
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
