//! The view and the list of calls.

use std::collections::BTreeMap;
use std::io;

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus,
    PathBeneath, PathFd, RestrictSelfAttr, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError,
    RulesetStatus, Scope, make_bitflags,
};
use libc::{c_int, c_long};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter_all_threads,
};

use super::{Abi, Refused, View};

/// Below this the process does not start. It moves no file between directories, and `SQLite` as it is bundled renames
/// none, so the first version is enough (SCR-099).
pub const FLOOR: ABI = ABI::V1;
/// The newest version that the crate knows.
const NEWEST: ABI = ABI::V10;

/// The login database and the files that `SQLite` makes beside it, and the lock on the folder.
const FOLDER: BitFlags<AccessFs> =
    make_bitflags!(AccessFs::{ReadFile | ReadDir | WriteFile | MakeReg | RemoveFile});
/// The lock on the directory, a dead socket that goes, and the new one.
const SOCKET: BitFlags<AccessFs> = make_bitflags!(AccessFs::{ReadDir | RemoveFile | MakeSock});

/// Whether this `/proc/self/status` shows one thread. One that cannot be read does not.
pub fn one_thread(status: io::Result<String>) -> bool {
    status.is_ok_and(|status| {
        let mut lines = status.lines();
        let threads = lines.find_map(|line| line.strip_prefix("Threads:"));
        threads.is_some_and(|threads| threads.trim() == "1")
    })
}

/// `unlisted` is what a call that is not in [`CALLS`] meets. Only a test chooses it. Only a test comes here with a
/// second thread too: its harness has one.
pub fn confine(view: &View<'_>, unlisted: SeccompAction) -> Result<Abi, Refused> {
    let abi = restrict(view)?;
    // Of two filters the stricter answer counts. The second lets these calls pass, so the first decides them.
    for call in UNKNOWN {
        let answer = SeccompAction::Errno(libc::ENOSYS.cast_unsigned());
        let only = Rules::from([(*call, Vec::new())]);
        apply(only, SeccompAction::Allow, answer).ok_or(Refused::NoFilter)?;
    }
    let calls = calls().ok_or(Refused::NoFilter)?;
    apply(calls, unlisted, SeccompAction::Allow).ok_or(Refused::NoFilter)?;
    Ok(abi)
}

fn restrict(view: &View<'_>) -> Result<Abi, Refused> {
    let ruleset = handled().map_err(|_| Refused::NoLandlock)?;
    let open = |path| PathFd::new(path).map_err(|_| Refused::PathMissing);
    let (folder, socket) = (open(view.folder)?, open(view.socket)?);

    // No rule names a port, so every TCP port is refused where the kernel can (ABI 4).
    let hard = CompatLevel::HardRequirement;
    let status = ruleset.create().and_then(|rules| {
        let rules = rules
            .add_rule(PathBeneath::new(&folder, FOLDER).set_compatibility(hard))?
            .add_rule(PathBeneath::new(socket, SOCKET).set_compatibility(hard))?;
        // Of ABI 3: where the kernel has it, `SQLite` may cut its own files and nothing else is cut.
        let rules = rules
            .set_compatibility(CompatLevel::BestEffort)
            .add_rule(PathBeneath::new(&folder, AccessFs::Truncate))?;
        // A second wall for a second thread, where the kernel has it (ABI 8).
        rules.all_threads(true)?.restrict_self()
    });
    let status = status.map_err(|_| Refused::NotInForce)?;
    if status.ruleset == RulesetStatus::NotEnforced || !status.no_new_privs {
        return Err(Refused::NotInForce);
    }
    // The second check of the floor. The first is the hard requirement in `handled`.
    version(&status.landlock).ok_or(Refused::NoLandlock)
}

/// Everything that a kernel can refuse is refused, but for the rules. The rights of [`FLOOR`] are a hard requirement: an
/// error means a kernel below it.
fn handled() -> Result<Ruleset, RulesetError> {
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(FLOOR))?
        // From here on as much as the kernel has. `Abi::log` tells what it has not.
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(NEWEST))?
        .handle_access(AccessNet::from_all(NEWEST))?
        .scope(Scope::from_all(NEWEST))
}

/// The version, if it is not below [`FLOOR`].
pub fn version(status: &LandlockStatus) -> Option<Abi> {
    match status {
        LandlockStatus::Available { effective_abi, .. } if *effective_abi >= FLOOR => {
            Some(Abi(*effective_abi as i32))
        }
        _ => None,
    }
}

/// One way in which a call is allowed: each argument, by its place, has under the mask this value. Only the lower 32
/// bits are looked at, which is all that these arguments have.
type Way = &'static [(u8, c_int, c_int)];

const ANY: &[Way] = &[];
const WHOLE: c_int = -1;
/// The lower bits of a socket's type. Above them are its flags.
const KIND: c_int = 0xf;
/// `libc` gives it another type for each C library.
const FIONBIO: c_int = 0x5421;
/// The bits of a mode that lend a file's user or group to who runs it, and the sticky one.
const SPECIAL: c_int = 0o7000;
/// The flags with which an opening makes a file, and only then has a mode. `O_TMPFILE` has `O_DIRECTORY` in it, which
/// every opening of a directory has.
const MAKES: c_int = libc::O_CREAT | (libc::O_TMPFILE & !libc::O_DIRECTORY);
/// Nothing here cuts a file at its opening. Below ABI 3 Landlock would let one be cut anywhere that can be read.
const CUTS: c_int = libc::O_TRUNC;

/// The calls that are answered as by a kernel that has not got them. glibc then starts a thread with `clone`, whose
/// flags the filter can read (SCR-075, decision 5).
pub const UNKNOWN: &[c_long] = &[
    #[cfg(target_env = "gnu")]
    libc::SYS_clone3,
];

/// The calls that the process makes once it is confined, by name, and who needs each. Any other ends it.
///
/// Worked out from the sources of the crates, of `std` and of the bundled `SQLite`, and run under the filter by the
/// tests. "The database" is the bundled `SQLite` on `auth.db`, its `-wal` and its `-shm`. The memory lock and the dump
/// settings of the start come before the filter.
///
/// `target_env = "gnu"` marks what glibc asks for in the development builds. The program that ships is musl.
#[rustfmt::skip]
pub const CALLS: &[(c_long, &[Way])] = &[
    // `listen`: a new caller.
    (libc::SYS_accept4, ANY),
    // The database: whether a file is there.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_access, ANY),
    // `socket`.
    (libc::SYS_bind, ANY),
    // The allocator.
    (libc::SYS_brk, ANY),
    // `socket::bind`: `0666` for the new socket. Landlock does not look at modes.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_chmod, &[&[(1, SPECIAL, 0)]]),
    // The clocks, where the kernel cannot answer without a call.
    (libc::SYS_clock_gettime, ANY),
    // A wait: for a database that another process holds. Which of the two the C library makes is its own.
    (libc::SYS_clock_nanosleep, ANY),
    // The log and the threads of the database's work: a thread, and never a process.
    (libc::SYS_clone, &[&[(0, libc::CLONE_THREAD, libc::CLONE_THREAD)]]),
    (libc::SYS_close, ANY),
    // tokio's driver.
    (libc::SYS_epoll_create1, ANY),
    (libc::SYS_epoll_ctl, ANY),
    (libc::SYS_epoll_pwait, ANY),
    // glibc waits with it where the processor has it.
    #[cfg(all(target_env = "gnu", target_arch = "x86_64"))]
    (libc::SYS_epoll_wait, ANY),
    (libc::SYS_eventfd2, ANY),
    // The end of a thread, and of the process.
    (libc::SYS_exit, ANY),
    (libc::SYS_exit_group, ANY),
    // The database: `access`, which this processor has not.
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_faccessat, ANY),
    // The database: the mode of a new file.
    (libc::SYS_fchmod, &[&[(1, SPECIAL, 0)]]),
    // `socket::bind`: `chmod`, which this processor has not.
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_fchmodat, &[&[(2, SPECIAL, 0)]]),
    // tokio's driver, which copies its descriptor, and every opening. The database: its locks.
    (libc::SYS_fcntl, &[
        &[(1, WHOLE, libc::F_DUPFD_CLOEXEC)],
        &[(1, WHOLE, libc::F_SETFD)],
        &[(1, WHOLE, libc::F_GETFD)],
        &[(1, WHOLE, libc::F_GETLK)],
        &[(1, WHOLE, libc::F_SETLK)],
        // `std` and tokio look at their descriptors in a debug build only.
        #[cfg(debug_assertions)]
        &[(1, WHOLE, libc::F_GETFL)],
    ]),
    // `socket::lock` and `lock_folder`: the locks on the directories.
    (libc::SYS_flock, ANY),
    (libc::SYS_fstat, ANY),
    // The database: a commit, and the entry of a new file in its folder.
    (libc::SYS_fsync, ANY),
    // The database: it cuts its `-wal` and sizes its `-shm`. Only a file that is open already.
    (libc::SYS_ftruncate, ANY),
    // Every lock and channel.
    (libc::SYS_futex, ANY),
    // The database: the user that runs it, and the process.
    (libc::SYS_geteuid, ANY),
    (libc::SYS_getpid, ANY),
    // Tokens and logins. The seed of a hash map.
    (libc::SYS_getrandom, ANY),
    // `listen`: the UID of the caller.
    (libc::SYS_getsockopt, ANY),
    // The start of a thread.
    (libc::SYS_gettid, ANY),
    // `service`: the listener does not block.
    (libc::SYS_ioctl, &[&[(1, WHOLE, FIONBIO)]]),
    // `socket`.
    (libc::SYS_listen, ANY),
    // `socket` and the database: what lies at a path.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_lstat, ANY),
    // The allocator, and the stack of a thread.
    (libc::SYS_madvise, ANY),
    // Never memory that can be run. The database maps its `-shm` shared.
    (libc::SYS_mmap, &[&[(2, libc::PROT_EXEC, 0)]]),
    (libc::SYS_mprotect, &[&[(2, libc::PROT_EXEC, 0)]]),
    (libc::SYS_mremap, ANY),
    (libc::SYS_munmap, ANY),
    // A wait, as `clock_nanosleep`.
    (libc::SYS_nanosleep, ANY),
    // `lstat` and `stat`, which this processor has not. On x86-64 it is glibc that asks with it.
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    (libc::SYS_newfstatat, ANY),
    // The database and the directories. A file may be made, but without a special bit, and none is cut.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_open, &[&[(1, MAKES | CUTS, 0)], &[(1, CUTS, 0), (2, SPECIAL, 0)]]),
    // On x86-64 it is glibc that opens with it.
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    (libc::SYS_openat, &[&[(2, MAKES | CUTS, 0)], &[(2, CUTS, 0), (3, SPECIAL, 0)]]),
    // The name of a thread.
    (libc::SYS_prctl, &[&[(0, WHOLE, libc::PR_SET_NAME)]]),
    // The database: its pages, read and written at their place.
    (libc::SYS_pread64, ANY),
    (libc::SYS_pwrite64, ANY),
    (libc::SYS_read, ANY),
    // The database: whether a path is a link.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_readlink, ANY),
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_readlinkat, ANY),
    // Every socket.
    (libc::SYS_recvfrom, ANY),
    // The kernel makes it itself when a wait goes on after the process was halted.
    (libc::SYS_restart_syscall, ANY),
    // glibc registers each thread with the scheduler.
    #[cfg(target_env = "gnu")]
    (libc::SYS_rseq, ANY),
    // The start and the end of a thread.
    (libc::SYS_rt_sigprocmask, ANY),
    // glibc asks for it when `std` looks for the stack of a new thread.
    #[cfg(target_env = "gnu")]
    (libc::SYS_sched_getaffinity, ANY),
    // A channel of `std` that is waited for.
    (libc::SYS_sched_yield, ANY),
    // `listen`: the answer.
    (libc::SYS_sendto, ANY),
    // glibc names the locks of each thread to the kernel.
    #[cfg(target_env = "gnu")]
    (libc::SYS_set_robust_list, ANY),
    // The start and the end of a thread.
    (libc::SYS_sigaltstack, ANY),
    // `socket`: Unix streams, and no socket of a network on any kernel.
    (libc::SYS_socket, &[&[(0, WHOLE, libc::AF_UNIX), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)]]),
    // The database: what lies at a path, links followed.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_stat, ANY),
    // `std` looks at a file with it if the C library is glibc.
    #[cfg(target_env = "gnu")]
    (libc::SYS_statx, ANY),
    // A dead socket, and the files of the database at its close.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_unlink, ANY),
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_unlinkat, ANY),
    (libc::SYS_write, ANY),
];

type Rules = BTreeMap<c_long, Vec<SeccompRule>>;

/// [`CALLS`], and [`UNKNOWN`], which the filter before has answered. `None` if the table is wrong.
fn calls() -> Option<Rules> {
    let rules = CALLS.iter().map(|(call, ways)| {
        let ways: Option<Vec<_>> = ways.iter().map(|way| rule(way)).collect();
        Some((*call, ways?))
    });
    let unknown = UNKNOWN.iter().map(|call| Some((*call, Vec::new())));
    rules.chain(unknown).collect()
}

/// For every thread there is. `None` if the kernel refuses, or for a processor that `seccompiler` does not know.
fn apply(rules: Rules, others: SeccompAction, these: SeccompAction) -> Option<()> {
    let processor = TargetArch::try_from(std::env::consts::ARCH).ok()?;
    let filter = SeccompFilter::new(rules, others, these, processor).ok()?;
    let filter: BpfProgram = filter.try_into().ok()?;
    apply_filter_all_threads(&filter).ok()
}

fn rule(way: Way) -> Option<SeccompRule> {
    let bits = |value: c_int| u64::from(value.cast_unsigned());
    let conditions: Option<Vec<_>> = way
        .iter()
        .map(|&(argument, mask, value)| {
            let same = SeccompCmpOp::MaskedEq(bits(mask));
            SeccompCondition::new(argument, SeccompCmpArgLen::Dword, same, bits(value)).ok()
        })
        .collect();
    SeccompRule::new(conditions?).ok()
}
