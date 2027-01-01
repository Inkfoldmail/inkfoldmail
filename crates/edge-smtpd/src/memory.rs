//! Locked memory, no core file and no dump (SCR-058). The first thing that the process does: before the configuration,
//! a key or a socket, and before a second thread.

/// What the limit on locked memory (`RLIMIT_MEMLOCK`) must allow at least. **Not measured for this process:** it is the
/// figure of `edge-keyd`, as a floor before the configuration is read; [`enough_for`] then asks for the figure of the
/// accounts.
pub const NEEDED: u64 = 64 * 1024 * 1024;

/// How many sessions an install for `accounts` takes: `min(300, 20 + N)` (B5.1).
pub fn sessions_max(accounts: u8) -> u16 {
    (20 + u16::from(accounts)).min(300)
}

/// What the limit must allow once the configuration is read (SCR-107, R6): 96 + `sessions_max` × 2.867 + 685.4 MB.
/// A floor until card T12c5b2 has measured.
fn needed_for(accounts: u8) -> u64 {
    96_000_000 + u64::from(sessions_max(accounts)) * 2_867_000 + 685_400_000
}

/// The second check of locked memory, before anything is bound.
///
/// # Errors
/// [`Refused::Figure`] when the limit is below [`needed_for`].
#[cfg(target_os = "linux")]
pub fn enough_for(accounts: u8) -> Result<(), Refused> {
    use rustix::process::{Resource, getrlimit};

    judge_figure(accounts, getrlimit(Resource::Memlock).current)
}

#[cfg(not(target_os = "linux"))]
pub fn enough_for(_: u8) -> Result<(), Refused> {
    Err(Refused::System)
}

/// Pure. `None` is no limit.
#[cfg(any(target_os = "linux", test))]
fn judge_figure(accounts: u8, lock_limit: Option<u64>) -> Result<(), Refused> {
    if lock_limit.is_some_and(|limit| limit < needed_for(accounts)) {
        return Err(Refused::Figure);
    }
    Ok(())
}

/// The step that went wrong. The process must not start. Its text is the one line that says so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    CoreLimit,
    Dumpable,
    /// The lock was refused, or its limit is too low for later.
    Lock,
    ReadBack,
    /// The limit is below what the configured accounts need.
    Figure,
    #[cfg(not(target_os = "linux"))]
    System,
}

impl Refused {
    /// What `inkfold_obs::refuse` writes behind its own words.
    pub fn line(self) -> &'static str {
        match self {
            Self::CoreLimit => "step 1, no core file (RLIMIT_CORE), was refused",
            Self::Dumpable => "step 2, no dump (PR_SET_DUMPABLE), was refused",
            Self::Lock => {
                "step 3, locked memory: the limit on locked memory (RLIMIT_MEMLOCK) is too low; \
                 raise it in the unit (LimitMEMLOCK=) or in the container's settings (memlock)"
            }
            Self::ReadBack => "step 4: the core limit or the dumpable state is not as it was set",
            Self::Figure => {
                "locked memory: the limit on locked memory (RLIMIT_MEMLOCK) is below what the configured accounts need; \
                 raise it in the unit (LimitMEMLOCK=) or in the container's settings (memlock)"
            }
            #[cfg(not(target_os = "linux"))]
            Self::System => "only Linux can lock the memory of this process",
        }
    }
}

/// Steps 1 to 4: locks all memory of this process, present and future, and lets it leave no core file and no dump.
/// Called once.
#[cfg(target_os = "linux")]
pub fn lock() -> Result<(), Refused> {
    use rustix::mm::{MlockAllFlags, mlockall};
    use rustix::process::{Resource, Rlimit, setrlimit};

    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    read_back([
        setrlimit(Resource::Core, none).is_ok(),
        no_dump(),
        // `ONFAULT`: a page is locked when it is first used, so a stack that nobody uses takes no memory.
        mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT).is_ok(),
    ])
}

/// Steps 2 and 4 again, for a process that has given up a capability.
#[cfg(target_os = "linux")]
pub fn no_dump_again() -> Result<(), Refused> {
    read_back([true, no_dump(), true])
}

#[cfg(target_os = "linux")]
fn no_dump() -> bool {
    use rustix::process::{DumpableBehavior, set_dumpable_behavior};

    set_dumpable_behavior(DumpableBehavior::NotDumpable).is_ok()
}

/// Step 4.
#[cfg(target_os = "linux")]
fn read_back(done: [bool; 3]) -> Result<(), Refused> {
    use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};

    let core = getrlimit(Resource::Core);
    judge(
        done,
        [core.current, core.maximum],
        dumpable_behavior() == Ok(DumpableBehavior::NotDumpable),
        getrlimit(Resource::Memlock).current,
    )
}

#[cfg(not(target_os = "linux"))]
pub fn lock() -> Result<(), Refused> {
    Err(Refused::System)
}

#[cfg(not(target_os = "linux"))]
pub fn no_dump_again() -> Result<(), Refused> {
    Err(Refused::System)
}

/// Whether the process may start: what steps 1 to 3 gave, and what step 4 read back. Pure. `None` is no limit.
#[cfg(any(target_os = "linux", test))]
fn judge(
    done: [bool; 3],
    core_limits: [Option<u64>; 2],
    not_dumpable: bool,
    lock_limit: Option<u64>,
) -> Result<(), Refused> {
    let steps = [Refused::CoreLimit, Refused::Dumpable, Refused::Lock];
    if let Some((_, step)) = done.into_iter().zip(steps).find(|(done, _)| !done) {
        return Err(step);
    }
    if core_limits != [Some(0); 2] || !not_dumpable {
        return Err(Refused::ReadBack);
    }
    // `mlockall` looks only at what is mapped now. Too low a limit would end the process later, under load.
    if lock_limit.is_some_and(|limit| limit < NEEDED) {
        return Err(Refused::Lock);
    }
    Ok(())
}

/// T12c5b1 sets the pre-configuration floor at 64 MiB until T12c5b2 measures it.
#[test]
fn inv_1_the_first_lock_check_requires_64_mib() {
    let check = |bytes| judge([true; 3], [Some(0); 2], true, Some(bytes));
    assert_eq!(check(67_108_864), Ok(()));
    assert_eq!(check(67_108_863), Err(Refused::Lock));
}

#[cfg(test)]
mod tests;
