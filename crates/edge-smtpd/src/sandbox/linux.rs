//! The view and the list of calls.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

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

/// Below this the process does not start. It moves no file, so the first version is enough (SCR-099).
pub const FLOOR: ABI = ABI::V1;
/// The newest version that the crate knows.
const NEWEST: ABI = ABI::V10;

/// The ports that Landlock looks at. Not the own port of a UDP socket: the resolver chooses it, and no rule for one port
/// fits (card T28c, C-4).
const PORTS: BitFlags<AccessNet> =
    make_bitflags!(AccessNet::{BindTcp | ConnectTcp | ConnectSendUdp});
/// The port of the DNS. No rule lets the process bind a TCP port: that of mail is bound before.
const DNS: BitFlags<AccessNet> = make_bitflags!(AccessNet::{ConnectTcp | ConnectSendUdp});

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
    let open = |path: &&Path| PathFd::new(path).map_err(|_| Refused::PathMissing);
    let read_only: Result<Vec<_>, _> = view.read_only.iter().map(open).collect();
    let (read_only, [spool, keyd]) = (read_only?, view.calls);
    let calls = [open(&spool)?, open(&keyd)?];

    let hard = CompatLevel::HardRequirement;
    let status = ruleset.create().and_then(|mut rules| {
        for place in read_only {
            let rule = PathBeneath::new(place, AccessFs::ReadFile);
            rules = rules.add_rule(rule.set_compatibility(hard))?;
        }
        for place in calls {
            rules = rules.add_rule(PathBeneath::new(place, AccessFs::ResolveUnix))?;
        }
        let rules = rules.add_rule(NetPort::new(view.dns_port, DNS))?;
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
        .handle_access(PORTS)?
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
/// None of these bits is set in an opening that only reads: the access mode, `O_CREAT`, `O_TRUNC`, and the own bit of
/// `O_TMPFILE`. A number, because `libc` has other bits in two of these names (SCR-102, decision 1).
const MORE_THAN_READS: c_int = 0o2000_1103;
/// The request that sets a descriptor's blocking mode. A number, because `libc` gives it two types.
const FIONBIO: c_int = 0x5421;

/// The calls that are answered as by a kernel that has not got them. glibc then starts a thread with `clone`, whose
/// flags the filter can read (SCR-075, decision 5).
pub const UNKNOWN: &[c_long] = &[
    #[cfg(target_env = "gnu")]
    libc::SYS_clone3,
];

/// The calls that the process makes once it is confined, by name, and who needs each. Any other ends it, so also every
/// other way to make a file or a name (INV-1).
///
/// Worked out from the sources of the crates and of `std`, and run under the filter by the tests.
/// The locks, the configuration and the port of mail come before the filter, so their calls are not here.
///
/// `target_env = "gnu"` marks what glibc asks for in the development builds. The program that ships is musl.
#[rustfmt::skip]
pub const CALLS: &[(c_long, &[Way])] = &[
    // `listener`: a new session.
    (libc::SYS_accept4, ANY),
    // The resolver: the own port of a UDP socket. The filter cannot see what is bound: Landlock refuses the name of a
    // Unix socket, and a TCP port from ABI 4 on.
    (libc::SYS_bind, ANY),
    // The allocator.
    (libc::SYS_brk, ANY),
    // The clocks, where the kernel cannot answer without a call.
    (libc::SYS_clock_gettime, ANY),
    // The log: a thread, and never a process.
    (libc::SYS_clone, &[&[(0, libc::CLONE_THREAD, libc::CLONE_THREAD)]]),
    (libc::SYS_close, ANY),
    // `handover`, and the resolver over TCP.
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
    // tokio's driver and `handover`, which copy a descriptor, and musl's `open`.
    (libc::SYS_fcntl, &[
        &[(1, WHOLE, libc::F_DUPFD_CLOEXEC)],
        &[(1, WHOLE, libc::F_SETFD)],
        // `std` and tokio look at their descriptors in a debug build only.
        #[cfg(debug_assertions)]
        &[(1, WHOLE, libc::F_GETFD)],
        #[cfg(debug_assertions)]
        &[(1, WHOLE, libc::F_GETFL)],
    ]),
    // The size of a file that is read.
    (libc::SYS_fstat, ANY),
    // Every lock and channel.
    (libc::SYS_futex, ANY),
    // The resolver. The seed of a hash map. TLS.
    (libc::SYS_getrandom, ANY),
    // `handover` and `tls`: the UID of the spool and of the key daemon. The resolver: whether the connection came up.
    (libc::SYS_getsockopt, ANY),
    // The start of a thread.
    (libc::SYS_gettid, ANY),
    // `tls`: the connection to the key daemon becomes a blocking one (`std`'s `set_nonblocking`). No other request.
    (libc::SYS_ioctl, &[&[(1, WHOLE, FIONBIO)]]),
    // The port of mail, once there is a Directory (card T12c5b).
    (libc::SYS_listen, ANY),
    // The allocator, and the stack of a thread.
    (libc::SYS_madvise, ANY),
    // Never memory that can be run.
    (libc::SYS_mmap, &[&[(2, libc::PROT_EXEC, 0)]]),
    (libc::SYS_mprotect, &[&[(2, libc::PROT_EXEC, 0)]]),
    (libc::SYS_mremap, ANY),
    (libc::SYS_munmap, ANY),
    // glibc looks at a file with it, and so does musl on aarch64: the TLS library needs one metadata call during
    // the first handshake. The path is in memory, so no argument rule is possible. Test 13 guards a change of the
    // provider in CI.
    #[cfg(any(target_env = "gnu", target_arch = "aarch64"))]
    (libc::SYS_newfstatat, ANY),
    // The same with musl on x86-64.
    #[cfg(all(target_env = "musl", target_arch = "x86_64"))]
    (libc::SYS_stat, ANY),
    // The folder and the file of the Directory are looked at without following a link (card T12c3a).
    #[cfg(all(target_env = "musl", target_arch = "x86_64"))]
    (libc::SYS_lstat, ANY),
    // The files of the view, for reading only. No opening makes a file or cuts one (INV-1).
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_open, &[&[(1, MORE_THAN_READS, 0)]]),
    // On x86-64 it is glibc that opens with it.
    #[cfg(any(target_arch = "aarch64", target_env = "gnu"))]
    (libc::SYS_openat, &[&[(2, MORE_THAN_READS, 0)]]),
    // The name of a thread.
    (libc::SYS_prctl, &[&[(0, WHOLE, libc::PR_SET_NAME)]]),
    (libc::SYS_read, ANY),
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
    // Every socket. `std` sends every piece of a stream and every datagram with this one flag.
    (libc::SYS_sendto, &[&[(3, WHOLE, libc::MSG_NOSIGNAL)]]),
    // glibc names the locks of each thread to the kernel.
    #[cfg(target_env = "gnu")]
    (libc::SYS_set_robust_list, ANY),
    // The resolver over TCP: `TCP_NODELAY`. `signer`: the limits of a read and a write. No other option.
    (libc::SYS_setsockopt, &[
        &[(1, WHOLE, libc::IPPROTO_TCP), (2, WHOLE, libc::TCP_NODELAY)],
        &[(1, WHOLE, libc::SOL_SOCKET), (2, WHOLE, libc::SO_RCVTIMEO)],
        &[(1, WHOLE, libc::SOL_SOCKET), (2, WHOLE, libc::SO_SNDTIMEO)],
    ]),
    // `session`: its last words.
    (libc::SYS_shutdown, ANY),
    // The start and the end of a thread.
    (libc::SYS_sigaltstack, ANY),
    // `handover`, then the resolver over UDP and over TCP. tokio names the protocol of a TCP socket. Landlock's rule on
    // ports does not hold for another one, such as MPTCP.
    (libc::SYS_socket, &[
        &[(0, WHOLE, libc::AF_UNIX), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, 0)],
        &[(0, WHOLE, libc::AF_INET), (1, KIND, libc::SOCK_DGRAM), (2, WHOLE, 0)],
        &[(0, WHOLE, libc::AF_INET6), (1, KIND, libc::SOCK_DGRAM), (2, WHOLE, 0)],
        &[(0, WHOLE, libc::AF_INET), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, libc::IPPROTO_TCP)],
        &[(0, WHOLE, libc::AF_INET6), (1, KIND, libc::SOCK_STREAM), (2, WHOLE, libc::IPPROTO_TCP)],
    ]),
    // `std` looks at a file with it if the C library is glibc.
    #[cfg(target_env = "gnu")]
    (libc::SYS_statx, ANY),
    (libc::SYS_write, ANY),
    // The resolver over TCP: a question behind its length.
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
