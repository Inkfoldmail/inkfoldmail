//! Locked memory, no core file and no dump (SCR-058). The first thing that the process does: before the configuration,
//! a key or a socket, and before a second thread.

use std::fmt;

/// What the limit on locked memory (`RLIMIT_MEMLOCK`) must allow at least: the whole address space at full load.
/// How it was measured is in `plan/status/T13b2a.md`.
pub const NEEDED: u64 = 64 * 1024 * 1024;

/// The step that went wrong. The process must not start. Its text is the one line that says so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    CoreLimit,
    Dumpable,
    /// The lock was refused, or its limit is too low for later.
    Lock,
    ReadBack,
    #[cfg(not(target_os = "linux"))]
    System,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CoreLimit => "refusing to start: step 1, no core file (RLIMIT_CORE), was refused",
            Self::Dumpable => "refusing to start: step 2, no dump (PR_SET_DUMPABLE), was refused",
            Self::Lock => {
                "refusing to start: step 3, locked memory: the limit on locked memory (RLIMIT_MEMLOCK) is too low; \
                 raise it in the unit (LimitMEMLOCK=) or in the container's settings (memlock)"
            }
            Self::ReadBack => {
                "refusing to start: step 4: the core limit or the dumpable state is not as it was set"
            }
            #[cfg(not(target_os = "linux"))]
            Self::System => "refusing to start: only Linux can lock the memory of this process",
        })
    }
}

impl std::error::Error for Refused {}

/// Locks all memory of this process, present and future, and lets it leave no core file and no dump. Called once.
#[cfg(target_os = "linux")]
pub fn lock() -> Result<(), Refused> {
    use rustix::mm::{MlockAllFlags, mlockall};
    use rustix::process::{
        DumpableBehavior, Resource, Rlimit, dumpable_behavior, getrlimit, set_dumpable_behavior,
        setrlimit,
    };

    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    let done = [
        setrlimit(Resource::Core, none).is_ok(),
        set_dumpable_behavior(DumpableBehavior::NotDumpable).is_ok(),
        // `ONFAULT`: a page is locked when it is first used, so a stack that nobody uses takes no memory.
        mlockall(match std::env::var("KEYD_FAULT").as_deref() {
            Ok("no-current") => MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT,
            Ok("no-onfault") => MlockAllFlags::CURRENT | MlockAllFlags::FUTURE,
            _ => MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT,
        })
        .is_ok(),
    ];
    let core = getrlimit(Resource::Core);
    judge(
        done,
        [core.current, core.maximum],
        dumpable_behavior() == Ok(DumpableBehavior::NotDumpable),
        if std::env::var("KEYD_FAULT").as_deref() == Ok("hard-limit") {
            getrlimit(Resource::Memlock).maximum
        } else {
            getrlimit(Resource::Memlock).current
        },
    )
}

#[cfg(not(target_os = "linux"))]
pub fn lock() -> Result<(), Refused> {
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

#[cfg(test)]
mod tests;
