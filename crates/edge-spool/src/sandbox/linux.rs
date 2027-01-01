//! The view and the list of calls.

use std::collections::BTreeMap;
use std::io;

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

/// Below this the process does not start. Each process names its own: it is 1, and 2 for one that moves files between
/// directories, as the spool does from `tmp` to `ready`. Landlock 1 refuses every such move.
pub const FLOOR: ABI = ABI::V2;
/// The newest version that the crate knows.
const NEWEST: ABI = ABI::V10;

/// The rights in the root of the spool. `Refer` is the move, and no other path has it.
pub const SPOOL: BitFlags<AccessFs> =
    make_bitflags!(AccessFs::{ReadFile | ReadDir | WriteFile | MakeReg | RemoveFile | Refer});
/// The same without the move: a file there is replaced by one beside it. For the folders of the Directory and of the keys.
const ROUTES: BitFlags<AccessFs> =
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

/// `spool` is the rights in the root of the spool, and `unlisted` what a call that is not in [`CALLS`] meets. Only a
/// test chooses them. Only a test comes here with a second thread too: its harness has one.
pub fn confine(
    view: &View<'_>,
    spool: BitFlags<AccessFs>,
    unlisted: SeccompAction,
) -> Result<Abi, Refused> {
    let abi = restrict(view, spool)?;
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

fn restrict(view: &View<'_>, spool_rights: BitFlags<AccessFs>) -> Result<Abi, Refused> {
    let ruleset = handled().map_err(|_| Refused::NoLandlock)?;
    let open = |path| PathFd::new(path).map_err(|_| Refused::PathMissing);
    let (spool, routes, socket) = (open(view.spool)?, open(view.routes)?, open(view.socket)?);
    let bundles = open(view.keys)?;
    let keyd = view.keyd.map(open).transpose()?;
    let out = view.out.map(open).transpose()?;

    let hard = CompatLevel::HardRequirement;
    let status = ruleset.create().and_then(|rules| {
        let rules = rules
            .add_rule(PathBeneath::new(spool, spool_rights).set_compatibility(hard))?
            .add_rule(PathBeneath::new(routes, ROUTES).set_compatibility(hard))?
            .add_rule(PathBeneath::new(bundles, ROUTES).set_compatibility(hard))?
            .add_rule(PathBeneath::new(socket, SOCKET).set_compatibility(hard))?
            .add_rule(NetPort::new(view.vault_port, AccessNet::ConnectTcp))?;
        let rules = match keyd {
            Some(keyd) => rules.add_rule(PathBeneath::new(keyd, AccessFs::ResolveUnix))?,
            None => rules,
        };
        let rules = match out {
            Some(out) => rules.add_rule(PathBeneath::new(out, SOCKET).set_compatibility(hard))?,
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

/// Everything that a kernel can refuse is refused, but for the rules. The rights of [`FLOOR`], the move between
/// directories among them, are a hard requirement: an error means a kernel below it.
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
/// Worked out from the sources of the crates, of `std` and of musl, and run under the filter by the tests.
/// Not verified on aarch64: the tests pass there in CI, and no trace was made on a real host.
///
/// `target_env = "gnu"` marks what glibc asks for in the development builds. The program that ships is musl.
#[rustfmt::skip]
pub const CALLS: &[(c_long, &[Way])] = &[
    // `receive`: a new session.
    (libc::SYS_accept4, ANY),
    // `socket`.
    (libc::SYS_bind, ANY),
    // The allocator.
    (libc::SYS_brk, ANY),
    // `socket::bind`: `0666` for the new socket. Landlock does not look at modes.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_chmod, &[&[(1, SPECIAL, 0)]]),
    // The clocks, where the kernel cannot answer without a call.
    (libc::SYS_clock_gettime, ANY),
    // `receive`, `port`, the log: a thread, and never a process.
    (libc::SYS_clone, &[&[(0, libc::CLONE_THREAD, libc::CLONE_THREAD)]]),
    (libc::SYS_close, ANY),
    // `attempts`: the vault, and `edge-keyd`.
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
    // `socket::bind`: `chmod`, which this processor has not.
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_fchmodat, &[&[(2, SPECIAL, 0)]]),
    // tokio's driver, which copies its descriptor, and musl's `open`.
    (libc::SYS_fcntl, &[
        &[(1, WHOLE, libc::F_DUPFD_CLOEXEC)],
        &[(1, WHOLE, libc::F_SETFD)],
        // `std` and tokio look at their descriptors in a debug build only.
        #[cfg(debug_assertions)]
        &[(1, WHOLE, libc::F_GETFD)],
        #[cfg(debug_assertions)]
        &[(1, WHOLE, libc::F_GETFL)],
    ]),
    // `inkfold-spool` and `socket`: the locks.
    (libc::SYS_flock, ANY),
    (libc::SYS_fstat, ANY),
    // `inkfold-spool`: before the answer `Stored`.
    (libc::SYS_fsync, ANY),
    // Every lock and channel.
    (libc::SYS_futex, ANY),
    // `inkfold-spool`: the lists of `tmp` and `ready`.
    (libc::SYS_getdents64, ANY),
    // The seed of a hash map.
    (libc::SYS_getrandom, ANY),
    // `receive`: the UID of the caller. `attempts`: whether the connection came up.
    (libc::SYS_getsockopt, ANY),
    // The start of a thread.
    (libc::SYS_gettid, ANY),
    // `service`: the listener does not block.
    (libc::SYS_ioctl, &[&[(1, WHOLE, FIONBIO)]]),
    // `socket`.
    (libc::SYS_listen, ANY),
    // `staging`: back to the start of a staged file. It reaches only files that are open already.
    (libc::SYS_lseek, ANY),
    // `inkfold-spool` and `socket`: what lies at a path.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_lstat, ANY),
    // The allocator, and the stack of a thread.
    (libc::SYS_madvise, ANY),
    // Never memory that can be run.
    (libc::SYS_mmap, &[&[(2, libc::PROT_EXEC, 0)]]),
    (libc::SYS_mprotect, &[&[(2, libc::PROT_EXEC, 0)]]),
    (libc::SYS_mremap, ANY),
    (libc::SYS_munmap, ANY),
    // `lstat`, which aarch64 has not. Needed by the build for this target.
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    (libc::SYS_newfstatat, ANY),
    // `inkfold-spool` and `socket`. It makes no file, or one without a special bit, as with `chmod`.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_open, &[&[(1, MAKES, 0)], &[(2, SPECIAL, 0)]]),
    // On x86-64 it is glibc that opens with it.
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    (libc::SYS_openat, &[&[(2, MAKES, 0)], &[(3, SPECIAL, 0)]]),
    // The name of a thread.
    (libc::SYS_prctl, &[&[(0, WHOLE, libc::PR_SET_NAME)]]),
    (libc::SYS_read, ANY),
    // Every socket.
    (libc::SYS_recvfrom, ANY),
    // `inkfold-spool`: from `tmp` to `ready`.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_rename, ANY),
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_renameat, ANY),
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
    // `attempts`: what goes to the vault.
    (libc::SYS_sendto, ANY),
    // glibc names the locks of each thread to the kernel.
    #[cfg(target_env = "gnu")]
    (libc::SYS_set_robust_list, ANY),
    // `vault`: the send buffer. `signer`: the two time limits of its stream. No other option.
    (libc::SYS_setsockopt, &[
        &[(1, WHOLE, libc::SOL_SOCKET), (2, WHOLE, libc::SO_SNDBUF)],
        &[(1, WHOLE, libc::SOL_SOCKET), (2, WHOLE, libc::SO_SNDTIMEO)],
        &[(1, WHOLE, libc::SOL_SOCKET), (2, WHOLE, libc::SO_RCVTIMEO)],
    ]),
    // The start and the end of a thread.
    (libc::SYS_sigaltstack, ANY),
    // `socket`, `attempts` and `vault`: streams only, and of the protocol that each family has by itself, by the number
    // 0 or, for TCP, 6, which is needed by the build for this target. Landlock's rule on ports does not hold for another,
    // such as MPTCP.
    (libc::SYS_socket, &[
        &[(0, WHOLE, libc::AF_UNIX), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
        &[(0, WHOLE, libc::AF_INET), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
        &[(0, WHOLE, libc::AF_INET), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, libc::IPPROTO_TCP)],
        &[(0, WHOLE, libc::AF_INET6), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
        &[(0, WHOLE, libc::AF_INET6), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, libc::IPPROTO_TCP)],
    ]),
    // Needed by the build for this target.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_stat, ANY),
    // `std` looks at a file with it if the C library is glibc.
    #[cfg(target_env = "gnu")]
    (libc::SYS_statx, ANY),
    // `inkfold-spool` and `socket`.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_unlink, ANY),
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_unlinkat, ANY),
    (libc::SYS_write, ANY),
    // `vault`: a write of several buffers. Needed by the build for this target.
    (libc::SYS_writev, ANY),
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
