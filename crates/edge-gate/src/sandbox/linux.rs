//! The view and the list of calls.

use std::collections::BTreeMap;
use std::io;

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, LandlockStatus, NetPort,
    RestrictSelfAttr, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError, RulesetStatus, Scope,
};
use libc::{c_int, c_long};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter_all_threads,
};

use super::{Abi, Refused, View};

/// Below this the process does not start. It moves no file, so the first version is enough (SCR-099).
pub const FLOOR: ABI = ABI::V1;
/// The newest version that the crate knows.
const NEWEST: ABI = ABI::V10;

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
    // No rule for a path, so none can be opened. A rule for a port is left out by a kernel that has no ports.
    let status = ruleset.create().and_then(|mut rules| {
        for &port in view.connect {
            rules = rules.add_rule(NetPort::new(port, AccessNet::ConnectTcp))?;
        }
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

/// The calls that are answered as by a kernel that has not got them. glibc then starts a thread with `clone`, whose
/// flags the filter can read (SCR-075, decision 5).
pub const UNKNOWN: &[c_long] = &[
    #[cfg(target_env = "gnu")]
    libc::SYS_clone3,
];

/// The calls that the process makes once it is confined, by name, and who needs each. Any other ends it, so also every
/// call that opens a file (card T28f): `/proc/self/status` is read before the filter.
///
/// Worked out from the sources of the crates and of `std`, and run under the filter by the tests.
/// The configuration and the bound port come before the filter, so their calls are not here.
///
/// `target_env = "gnu"` marks what glibc asks for in the development builds. The program that ships is musl.
#[rustfmt::skip]
pub const CALLS: &[(c_long, &[Way])] = &[
    // `gate`: a new connection.
    (libc::SYS_accept4, ANY),
    // The allocator.
    (libc::SYS_brk, ANY),
    // The clocks of the limits and of the deadlines, where the kernel cannot answer without a call.
    (libc::SYS_clock_gettime, ANY),
    // The log: a thread, and never a process.
    (libc::SYS_clone, &[&[(0, libc::CLONE_THREAD, libc::CLONE_THREAD)]]),
    (libc::SYS_close, ANY),
    // `gate`: the far side.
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
    // tokio's driver: the copy of a descriptor, and the flag of the copy.
    (libc::SYS_fcntl, &[
        &[(1, WHOLE, libc::F_DUPFD_CLOEXEC)],
        &[(1, WHOLE, libc::F_SETFD), (2, WHOLE, libc::FD_CLOEXEC)],
        // `std` and tokio look at their descriptors in a debug build only.
        #[cfg(debug_assertions)]
        &[(1, WHOLE, libc::F_GETFD)],
        #[cfg(debug_assertions)]
        &[(1, WHOLE, libc::F_GETFL)],
    ]),
    // Every lock and channel.
    (libc::SYS_futex, ANY),
    // The seed of the hash maps of `limits`.
    (libc::SYS_getrandom, ANY),
    // `gate`: whether the connection to the far side came up.
    (libc::SYS_getsockopt, ANY),
    // The start of a thread.
    (libc::SYS_gettid, ANY),
    // `gate`: the port, which is bound before.
    (libc::SYS_listen, ANY),
    // The allocator, and the stack of a thread.
    (libc::SYS_madvise, ANY),
    // Never memory that can be run.
    (libc::SYS_mmap, &[&[(2, libc::PROT_EXEC, 0)]]),
    (libc::SYS_mprotect, &[&[(2, libc::PROT_EXEC, 0)]]),
    (libc::SYS_mremap, ANY),
    (libc::SYS_munmap, ANY),
    // The name of a thread.
    (libc::SYS_prctl, &[&[(0, WHOLE, libc::PR_SET_NAME)]]),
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
    // Socket writes use MSG_NOSIGNAL (SCR-186).
    (libc::SYS_sendto, &[&[(3, WHOLE, libc::MSG_NOSIGNAL)]]),
    // glibc names the locks of each thread to the kernel.
    #[cfg(target_env = "gnu")]
    (libc::SYS_set_robust_list, ANY),
    // `splice`: the end of one direction.
    (libc::SYS_shutdown, ANY),
    // The start and the end of a thread.
    (libc::SYS_sigaltstack, ANY),
    // `gate`: the far side, TCP over IPv4 and IPv6 with the protocol 0, as tokio's `TcpStream::connect` asks. No Unix
    // socket and no UDP.
    (libc::SYS_socket, &[
        &[(0, WHOLE, libc::AF_INET), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
        &[(0, WHOLE, libc::AF_INET6), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
    ]),
    // The log.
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
