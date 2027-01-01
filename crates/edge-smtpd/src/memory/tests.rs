use super::*;

const NO_LIMIT: Option<u64> = None;

/// Every step as it should be, with the lowest limit that will do.
fn fine() -> ([bool; 3], [Option<u64>; 2], bool, Option<u64>) {
    ([true; 3], [Some(0); 2], true, Some(NEEDED))
}

#[test]
fn inv_1_each_step_that_is_refused_is_named() {
    for (number, refused) in [Refused::CoreLimit, Refused::Dumpable, Refused::Lock]
        .into_iter()
        .enumerate()
    {
        let (mut done, core, not_dumpable, limit) = fine();
        done[number] = false;
        assert_eq!(judge(done, core, not_dumpable, limit), Err(refused));
        let step = format!("step {}", number + 1);
        assert!(refused.line().contains(&step), "{refused:?}");
    }
    // The first one is named.
    let (_, core, not_dumpable, limit) = fine();
    assert_eq!(
        judge([false; 3], core, not_dumpable, limit),
        Err(Refused::CoreLimit)
    );
}

#[test]
fn inv_1_each_value_that_reads_back_wrong_is_refused() {
    let (done, core, not_dumpable, limit) = fine();
    assert_eq!(judge(done, core, not_dumpable, limit), Ok(()));
    assert_eq!(judge(done, core, not_dumpable, NO_LIMIT), Ok(()));
    for wrong in [
        [Some(1), Some(0)],
        [Some(0), Some(1)],
        [NO_LIMIT, Some(0)],
        [Some(0), NO_LIMIT],
    ] {
        assert_eq!(
            judge(done, wrong, not_dumpable, limit),
            Err(Refused::ReadBack)
        );
    }
    assert_eq!(judge(done, core, false, limit), Err(Refused::ReadBack));
    assert!(Refused::ReadBack.line().contains("step 4"));
    // One byte too few has the line of step 3, which says what to raise.
    for low in [0, NEEDED - 1] {
        assert_eq!(
            judge(done, core, not_dumpable, Some(low)),
            Err(Refused::Lock)
        );
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn inv_1_a_system_that_is_not_linux_is_refused() {
    assert_eq!(lock(), Err(Refused::System));
    assert_eq!(no_dump_again(), Err(Refused::System));
}

/// The function alone. That `main` calls it is held by the lint for code that nobody uses.
#[cfg(target_os = "linux")]
#[test]
fn inv_1_the_repeated_steps_take_a_dump_away_again() {
    use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};

    set_dumpable_behavior(DumpableBehavior::Dumpable).unwrap();
    // The limits are those of the test, so what it says of them is not asked.
    let _limits = no_dump_again();
    assert_eq!(dumpable_behavior(), Ok(DumpableBehavior::NotDumpable));
}

/// SCR-107, R6, worked out by hand: 96 + sessions × 2.867 + 685.4 MB.
#[test]
fn inv_1_the_limit_must_hold_what_the_configured_accounts_need() {
    for (accounts, sessions, needed) in [
        (1, 21, 841_607_000),
        (2, 22, 844_474_000),
        (250, 270, 1_555_490_000),
        (255, 275, 1_569_825_000),
    ] {
        assert_eq!(sessions_max(accounts), sessions);
        assert_eq!(judge_figure(accounts, Some(needed)), Ok(()), "{accounts}");
        assert_eq!(
            judge_figure(accounts, Some(needed - 1)),
            Err(Refused::Figure)
        );
        assert_eq!(judge_figure(accounts, NO_LIMIT), Ok(()));
    }
}
