//! The view and the list of calls.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus, NetPort,
    PathBeneath, PathFd, RestrictSelfAttr, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError,
    RulesetStatus, Scope, make_bitflags,
};
use libc::{c_int, c_long};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter_all_threads,
};

use super::{Abi, Refused, View};

/// Below this the process does not start: blobs move from one folder into another, which Landlock 1 refuses (SCR-099).
pub const FLOOR: ABI = ABI::V2;
/// The newest version that the crate knows.
const NEWEST: ABI = ABI::V10;

/// Below all of `data`: files only. Truncation is asked for from ABI 3 on.
const DATA: BitFlags<AccessFs> = make_bitflags!(AccessFs::{
    ReadFile | ReadDir | WriteFile | MakeReg | RemoveFile | Truncate
});
/// Below `data/accounts`, on top of that: folders, and the move between them. No other path has `Refer`.
pub const ACCOUNTS: BitFlags<AccessFs> = make_bitflags!(AccessFs::{MakeDir | RemoveDir | Refer});
/// Below `data/snapshots`, on top of that: folders. A set is renamed in the one directory, so it needs no move.
const SNAPSHOTS: BitFlags<AccessFs> = make_bitflags!(AccessFs::{MakeDir | RemoveDir});
/// The lock on the directory, a dead socket that goes, and the new one.
const HEALTH: BitFlags<AccessFs> = make_bitflags!(AccessFs::{ReadDir | RemoveFile | MakeSock});
/// The socket of `vault-auth` may be connected to, from ABI 9 on; below it nothing in the process limits that.
pub const AUTH: BitFlags<AccessFs> = make_bitflags!(AccessFs::{ResolveUnix});
/// The right on each port of the view: the link's, and the clients'.
pub const PORT: BitFlags<AccessNet> = make_bitflags!(AccessNet::{BindTcp});

/// The places of the view with the rights below each. The one other rule is [`AUTH`] below `view.auth`.
pub fn places(view: &View<'_>, accounts: BitFlags<AccessFs>) -> [(PathBuf, BitFlags<AccessFs>); 4] {
    [
        (view.data.to_owned(), DATA),
        (view.data.join("accounts"), accounts),
        (view.data.join("snapshots"), SNAPSHOTS),
        (view.health.to_owned(), HEALTH),
    ]
}

/// Whether this `/proc/self/status` shows one thread. One that cannot be read does not.
pub fn one_thread(status: io::Result<String>) -> bool {
    status.is_ok_and(|status| {
        let mut lines = status.lines();
        let threads = lines.find_map(|line| line.strip_prefix("Threads:"));
        threads.is_some_and(|threads| threads.trim() == "1")
    })
}

/// `accounts` is the rights below `data/accounts`, and `unlisted` what a call that is not in [`CALLS`] meets. Only a
/// test chooses them. Only a test comes here with a second thread too: its harness has one.
pub fn confine(
    view: &View<'_>,
    accounts: BitFlags<AccessFs>,
    unlisted: SeccompAction,
) -> Result<Abi, Refused> {
    let abi = restrict(view, accounts)?;
    // Of two filters the stricter answer counts. The second lets these calls pass, so the first decides them.
    for call in UNKNOWN {
        let answer = SeccompAction::Errno(libc::ENOSYS.cast_unsigned());
        let only = Rules::from([(*call, Vec::new())]);
        apply(only, SeccompAction::Allow, answer).ok_or(Refused::NoFilter)?;
    }
    let calls = calls().ok_or(Refused::NoFilter)?;
    apply(calls, unlisted, SeccompAction::Allow).ok_or(Refused::NoFilter)?;
    super::IN_FORCE.set(abi).ok();
    Ok(abi)
}

fn restrict(view: &View<'_>, accounts_rights: BitFlags<AccessFs>) -> Result<Abi, Refused> {
    let ruleset = handled().map_err(|_| Refused::NoLandlock)?;
    // All are opened before a rule is made.
    let [data, accounts, snapshots, health] =
        places(view, accounts_rights).map(|(path, rights)| {
            let folder = PathFd::new(path).map_err(|_| Refused::PathMissing);
            folder.map(|folder| PathBeneath::new(folder, rights))
        });
    let (data, accounts, snapshots, health) = (data?, accounts?, snapshots?, health?);
    let auth = PathFd::new(view.auth).map_err(|_| Refused::PathMissing)?;

    let hard = CompatLevel::HardRequirement;
    let status = ruleset.create().and_then(|rules| {
        // The rule on `data` asks for what the kernel has, so that truncation does not need ABI 3.
        let rules = rules
            .add_rule(data)?
            .add_rule(accounts.set_compatibility(hard))?
            .add_rule(snapshots.set_compatibility(hard))?
            .add_rule(health.set_compatibility(hard))?
            // Both left out by a kernel that has no such right.
            .set_compatibility(CompatLevel::BestEffort)
            .add_rule(PathBeneath::new(auth, AUTH))?
            .add_rule(NetPort::new(view.link_port, PORT))?;
        let rules = match view.client_port {
            Some(port) => rules.add_rule(NetPort::new(port, PORT))?,
            None => rules,
        };
        // A second wall for a second thread, where the kernel has it (ABI 8).
        rules
            .set_compatibility(CompatLevel::BestEffort)
            .all_threads(true)?
            .restrict_self()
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

/// The calls that are answered as by a kernel that has not got them. glibc then starts a thread with `clone`, whose
/// flags the filter can read (SCR-075, decision 5).
pub const UNKNOWN: &[c_long] = &[
    #[cfg(target_env = "gnu")]
    libc::SYS_clone3,
];

/// The calls that the process makes once it is confined, by name, and who needs each. Any other ends it.
///
/// Worked out from our code, the documented behaviour of the crates and of `std`, and the lists of the other processes,
/// and run under the filter by the tests. The configuration is read before the filter.
///
/// `target_env = "gnu"` marks what glibc asks for in the development builds. The program that ships is musl.
#[rustfmt::skip]
pub const CALLS: &[(c_long, &[Way])] = &[
    // The health socket, the link and the clients: a new connection.
    (libc::SYS_accept4, ANY),
    // The databases: whether a file is there.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_access, ANY),
    // The same, which aarch64 has only so.
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    (libc::SYS_faccessat, ANY),
    // The health socket, the link and the clients. Landlock limits the two ports, from ABI 4 on.
    (libc::SYS_bind, ANY),
    // The allocator.
    (libc::SYS_brk, ANY),
    // The health socket: `0666` for the new socket. Landlock does not look at modes.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_chmod, &[&[(1, SPECIAL, 0)]]),
    // The clocks, where the kernel cannot answer without a call.
    (libc::SYS_clock_gettime, ANY),
    // A pause while a database or `system.db` is busy, and the pauses of the timers' threads.
    (libc::SYS_clock_nanosleep, ANY),
    // The log, the disk work and the commits of mail: threads, and never a process.
    (libc::SYS_clone, &[&[(0, libc::CLONE_THREAD, libc::CLONE_THREAD)]]),
    (libc::SYS_close, ANY),
    // The socket of `vault-auth`. The filter cannot read an address, so a TCP `connect` is not ended by it: Landlock
    // refuses it from ABI 4 on (card T28e3, G-2).
    (libc::SYS_connect, ANY),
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
    // The databases and the blob store: modes of a new file, never with a special bit.
    (libc::SYS_fchmod, &[&[(1, SPECIAL, 0)]]),
    // The health socket: `chmod`, which aarch64 has only so.
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_fchmodat, &[&[(2, SPECIAL, 0)]]),
    // tokio's driver copies its descriptor; `SQLite` takes and asks for its locks.
    (libc::SYS_fcntl, &[
        &[(1, WHOLE, libc::F_DUPFD_CLOEXEC)],
        &[(1, WHOLE, libc::F_SETFD), (2, WHOLE, libc::FD_CLOEXEC)],
        &[(1, WHOLE, libc::F_GETFD)],
        &[(1, WHOLE, libc::F_GETLK)],
        &[(1, WHOLE, libc::F_SETLK)],
        // `std` and tokio look at their descriptors in a debug build only.
        #[cfg(debug_assertions)]
        &[(1, WHOLE, libc::F_GETFL)],
    ]),
    // The databases and the blob store: before anything is answered.
    (libc::SYS_fdatasync, ANY),
    // The locks of the data directory and of the health socket's.
    (libc::SYS_flock, ANY),
    (libc::SYS_fstat, ANY),
    (libc::SYS_fsync, ANY),
    (libc::SYS_ftruncate, ANY),
    // Every lock and channel.
    (libc::SYS_futex, ANY),
    // The blob store, the sets of copies and the sweep.
    (libc::SYS_getcwd, ANY),
    (libc::SYS_getdents64, ANY),
    // The check of the health socket's directory, and `SQLite`.
    (libc::SYS_geteuid, ANY),
    // `SQLite`.
    (libc::SYS_getpid, ANY),
    // The names of blobs, the reserve, and TLS.
    (libc::SYS_getrandom, ANY),
    // The link: whether a connection came up.
    (libc::SYS_getsockopt, ANY),
    // The start of a thread.
    (libc::SYS_gettid, ANY),
    // The listeners do not block.
    (libc::SYS_ioctl, &[&[(1, WHOLE, FIONBIO)]]),
    // The health socket and the link.
    (libc::SYS_listen, ANY),
    // The databases and the blob store.
    (libc::SYS_lseek, ANY),
    // What lies at a path.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_lstat, ANY),
    // The allocator, and the stack of a thread.
    (libc::SYS_madvise, ANY),
    // The blob store and the sets of copies. No special bit, as with `chmod`.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_mkdir, &[&[(1, SPECIAL, 0)]]),
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_mkdirat, &[&[(2, SPECIAL, 0)]]),
    // Never memory that can be run.
    (libc::SYS_mmap, &[&[(2, libc::PROT_EXEC, 0)]]),
    (libc::SYS_mprotect, &[&[(2, libc::PROT_EXEC, 0)]]),
    (libc::SYS_mremap, ANY),
    (libc::SYS_munmap, ANY),
    // A wait while a database is busy (the busy timeout that `inkfold-store` sets).
    (libc::SYS_nanosleep, ANY),
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    (libc::SYS_newfstatat, ANY),
    // The databases, the blob store and the copies. It makes no file, or one without a special bit.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_open, &[&[(1, MAKES, 0)], &[(2, SPECIAL, 0)]]),
    // On x86-64 the removal of a folder's content opens with it, and glibc everywhere.
    (libc::SYS_openat, &[&[(2, MAKES, 0)], &[(3, SPECIAL, 0)]]),
    // The name of a thread.
    (libc::SYS_prctl, &[&[(0, WHOLE, libc::PR_SET_NAME)]]),
    // The databases.
    (libc::SYS_pread64, ANY),
    (libc::SYS_pwrite64, ANY),
    // The limit of open files (step 7a): of this process only, and nothing is set. shortcut: the filter looks at the
    // lower half of the new limit's pointer only; a process can change no more than its own limit.
    (libc::SYS_prlimit64, &[&[(0, WHOLE, 0), (2, WHOLE, 0)]]),
    (libc::SYS_read, ANY),
    // Resolving the data directory without links.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_readlink, ANY),
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    (libc::SYS_readlinkat, ANY),
    // Every socket.
    (libc::SYS_recvfrom, ANY),
    // The blob store, the reserve and the sets of copies.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_rename, ANY),
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_renameat, ANY),
    // The kernel makes it itself when a wait goes on after the process was halted.
    (libc::SYS_restart_syscall, ANY),
    // The sweep and the old copies.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_rmdir, ANY),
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
    // Every socket. Never the flag for a fast open, with which a send on a new TCP socket connects it without
    // `connect`.
    (libc::SYS_sendto, &[&[(3, libc::MSG_FASTOPEN, 0)]]),
    // glibc names the locks of each thread to the kernel.
    #[cfg(target_env = "gnu")]
    (libc::SYS_set_robust_list, ANY),
    // The link: the listener takes its port again after a stop (`std`). No other option.
    (libc::SYS_setsockopt, &[&[(1, WHOLE, libc::SOL_SOCKET), (2, WHOLE, libc::SO_REUSEADDR)]]),
    // The end of a connection.
    (libc::SYS_shutdown, ANY),
    // The start and the end of a thread.
    (libc::SYS_sigaltstack, ANY),
    // The health socket and `vault-auth` (Unix streams), and the link and the clients (TCP over IPv4 and IPv6). No
    // UDP.
    (libc::SYS_socket, &[
        &[(0, WHOLE, libc::AF_UNIX), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
        &[(0, WHOLE, libc::AF_INET), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
        &[(0, WHOLE, libc::AF_INET6), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
    ]),
    // `std` looks at a file with it.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_stat, ANY),
    // The free room of the disk (the reserve).
    (libc::SYS_statfs, ANY),
    (libc::SYS_statx, ANY),
    // The sweep, the reserve and the sets of copies.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_unlink, ANY),
    (libc::SYS_unlinkat, ANY),
    (libc::SYS_write, ANY),
    // TLS: a write of several buffers.
    (libc::SYS_writev, ANY),
];

type Rules = BTreeMap<c_long, Vec<SeccompRule>>;

/// [`CALLS`], and [`UNKNOWN`], which the filter before has answered. `None` if the table is wrong.
pub(crate) fn calls() -> Option<Rules> {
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
