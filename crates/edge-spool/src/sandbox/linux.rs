//! The view and the list of calls.

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus, NetPort,
    PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError, RulesetStatus,
    Scope, make_bitflags,
};
use libc::{c_int, c_long};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter,
};

use super::{Abi, Refused, View};

/// Below this the process does not start. Each process names its own: it is 1, and 2 for one that moves files between
/// directories, as the spool does from `tmp` to `ready`. Landlock 1 refuses every such move.
pub const FLOOR: ABI = ABI::V2;

/// The rights in the root of the spool. `Refer` is the move, and no other path has it.
const SPOOL: BitFlags<AccessFs> =
    make_bitflags!(AccessFs::{ReadFile | ReadDir | WriteFile | MakeReg | RemoveFile | Refer});
/// The same without the move: the file there is replaced by one beside it.
const ROUTES: BitFlags<AccessFs> =
    make_bitflags!(AccessFs::{ReadFile | ReadDir | WriteFile | MakeReg | RemoveFile});
/// The lock on the directory, a dead socket that goes, and the new one.
const SOCKET: BitFlags<AccessFs> = make_bitflags!(AccessFs::{ReadDir | RemoveFile | MakeSock});

/// `unlisted` is what a call that is not in [`CALLS`] meets. Only a test chooses it.
pub fn confine(view: &View<'_>, unlisted: SeccompAction) -> Result<Abi, Refused> {
    let abi = restrict(view)?;
    let filter = filter(unlisted).ok_or(Refused::NoFilter)?;
    apply_filter(&filter).map_err(|_| Refused::NoFilter)?;
    Ok(abi)
}

fn restrict(view: &View<'_>) -> Result<Abi, Refused> {
    let ruleset = handled().map_err(|_| Refused::NoLandlock)?;
    let open = |path| PathFd::new(path).map_err(|_| Refused::PathMissing);
    let (spool, routes, socket) = (open(view.spool)?, open(view.routes)?, open(view.socket)?);
    let keyd = view.keyd.map(open).transpose()?;

    let hard = CompatLevel::HardRequirement;
    let status = ruleset.create().and_then(|rules| {
        let rules = rules
            .add_rule(PathBeneath::new(spool, SPOOL).set_compatibility(hard))?
            .add_rule(PathBeneath::new(routes, ROUTES).set_compatibility(hard))?
            .add_rule(PathBeneath::new(socket, SOCKET).set_compatibility(hard))?
            .add_rule(NetPort::new(view.vault_port, AccessNet::ConnectTcp))?;
        let rules = match keyd {
            Some(keyd) => rules.add_rule(PathBeneath::new(keyd, AccessFs::ResolveUnix))?,
            None => rules,
        };
        rules.restrict_self()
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
        .handle_access(AccessFs::from_all(ABI::V9))?
        .handle_access(AccessNet::from_all(ABI::V4))?
        .scope(Scope::from_all(ABI::V6))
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
    // `socket`: the mode of the socket.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_chmod, ANY),
    // The clocks, where the kernel cannot answer without a call.
    (libc::SYS_clock_gettime, ANY),
    // `receive`, `port`, the log: a thread, and never a process.
    (libc::SYS_clone, &[&[(0, libc::CLONE_THREAD, libc::CLONE_THREAD)]]),
    // glibc starts a thread with it. A filter cannot read its flags, so in these builds a process could be started.
    #[cfg(target_env = "gnu")]
    (libc::SYS_clone3, ANY),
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
    // `socket`: the mode of the socket.
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_fchmodat, ANY),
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
    // `inkfold-spool` and `socket`: what lies at a path.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_lstat, ANY),
    // The allocator, and the stack of a thread.
    (libc::SYS_madvise, ANY),
    (libc::SYS_mmap, ANY),
    (libc::SYS_mprotect, ANY),
    (libc::SYS_mremap, ANY),
    (libc::SYS_munmap, ANY),
    // `lstat`, which this processor has not.
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_newfstatat, ANY),
    // `inkfold-spool` and `socket`.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_open, ANY),
    // On x86-64 it is glibc that opens with it.
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    (libc::SYS_openat, ANY),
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
    // The start and the end of a thread.
    (libc::SYS_sigaltstack, ANY),
    // `socket` and `attempts`: streams only, and of the protocol that each family has by itself. Landlock's rule on
    // ports does not hold for another, such as MPTCP.
    (libc::SYS_socket, &[
        &[(0, WHOLE, libc::AF_UNIX), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
        &[(0, WHOLE, libc::AF_INET), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
        &[(0, WHOLE, libc::AF_INET6), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
    ]),
    // `std` looks at a file with it if the C library is glibc.
    #[cfg(target_env = "gnu")]
    (libc::SYS_statx, ANY),
    // `inkfold-spool` and `socket`.
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_unlink, ANY),
    #[cfg(target_arch = "aarch64")]
    (libc::SYS_unlinkat, ANY),
    (libc::SYS_write, ANY),
];

/// `None` for a processor that `seccompiler` does not know, or a table that is wrong.
fn filter(unlisted: SeccompAction) -> Option<BpfProgram> {
    let rules = CALLS
        .iter()
        .map(|(call, ways)| {
            let ways: Option<Vec<_>> = ways.iter().map(|way| rule(way)).collect();
            Some((*call, ways?))
        })
        .collect::<Option<_>>()?;
    let processor = TargetArch::try_from(std::env::consts::ARCH).ok()?;
    let filter = SeccompFilter::new(rules, unlisted, SeccompAction::Allow, processor).ok()?;
    filter.try_into().ok()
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
