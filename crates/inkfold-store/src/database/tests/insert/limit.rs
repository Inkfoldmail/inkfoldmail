//! *Set the limit*, on real files and on both sources.

use super::*;

fn limit(data: &Data) -> String {
    text(&data.connection(), "SELECT limit_bytes FROM quota")
}

#[test]
fn the_same_limit_twice() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let seen = hook(&mut store, |_, _| Ok(()));
        for _ in 0..2 {
            assert_eq!(store.set_limit(ALICE, 5_000), LimitSet::Set);
            assert_eq!(limit(data), "5000");
        }
        let steps = [Step::Begin, Step::Commit, Step::Committed];
        assert_eq!(
            take(&seen),
            [&[Step::Checkpoint][..], &steps, &steps].concat()
        );
        // Again after a restart, and the largest there is.
        assert_eq!(data.on(source).set_limit(ALICE, 5_000), LimitSet::Set);
        assert_eq!(store.set_limit(ALICE, i64::MAX), LimitSet::Set);
        assert_eq!(data.check(true), 0);
    });
}

#[test]
fn a_limit_below_the_use_changes_nothing() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        for (new, expected) in [
            (75, LimitSet::BelowUse),
            (0, LimitSet::BelowUse),
            (-1, LimitSet::Failed),
            (i64::MIN, LimitSet::Failed),
        ] {
            assert_eq!(store.set_limit(ALICE, new), expected, "{new}");
            assert_eq!(limit(data), "1000000");
            assert!(store.is_settled(ALICE));
        }
        // Equal to the use: it holds, and nothing more goes in.
        assert_eq!(store.set_limit(ALICE, 76), LimitSet::Set);
        assert_eq!(mail(2, b"").send_unread(&store), Inserted::OverQuota);
        assert_eq!(data.check(true), 1);
    });
}

#[test]
fn a_limit_that_cannot_be_set_is_told_apart() {
    on_both(|data, source| {
        let refused = |expected| {
            assert_eq!(data.on(source).set_limit(ALICE, 5), expected);
        };
        for (version, expected) in [(0, LimitSet::NotMigrated), (2, LimitSet::Failed)] {
            data.sql(&format!("PRAGMA user_version={version}"));
            refused(expected);
        }
        data.sql("PRAGMA user_version=1; DELETE FROM quota");
        refused(LimitSet::Failed);
        data.sql("INSERT INTO quota VALUES(1,1000,0)");
        let holder = data.connection();
        let store = data.hasty(source);
        drop(store.writer(ALICE).unwrap());
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert_eq!(store.set_limit(ALICE, 5), LimitSet::Busy);
        holder.execute_batch("ROLLBACK").unwrap();
        drop((holder, store));
        assert_eq!(limit(data), "1000");
        fs::remove_file(data.file()).unwrap();
        refused(LimitSet::NoSuchAccount);
    });
}

/// As after a delivery: whether it took effect is not known, so the next call settles, and the limit is set again.
#[test]
fn a_limit_whose_commit_fails_can_be_set_again() {
    on_both(|data, source| {
        for (step, error, expected) in [
            (Step::Begin, BROKEN, LimitSet::Failed),
            (Step::Commit, BROKEN, LimitSet::Failed),
            (Step::Committed, BROKEN, LimitSet::Failed),
            (Step::Commit, StoreError::Busy, LimitSet::Failed),
            (Step::Commit, StoreError::NoSpace, LimitSet::NoSpace),
            (Step::Checkpoint, StoreError::NoSpace, LimitSet::NoSpace),
        ] {
            data.sql("UPDATE quota SET limit_bytes=1000");
            let mut store = data.on(source);
            fail_at(&mut store, &[step], error);
            assert_eq!(store.set_limit(ALICE, 5), expected, "{step:?}");
            assert_eq!(store.is_settled(ALICE), step == Step::Begin, "{step:?}");
            let in_force = if step == Step::Committed { "5" } else { "1000" };
            assert_eq!(limit(data), in_force, "{step:?}");
            assert_eq!(store.set_limit(ALICE, 5), LimitSet::Set);
        }
        for step in [Step::Commit, Step::Committed, Step::RollBack] {
            let found = settled_when_given_back(data, source, &[step], |store| {
                // Below the use, it is rolled back.
                data.sql("UPDATE quota SET limit_bytes=1000, used_bytes=10");
                let new = if step == Step::RollBack { 5 } else { 50 };
                assert_ne!(store.set_limit(ALICE, new), LimitSet::Set);
            });
            assert_eq!(found, [false], "{step:?}");
        }
    });
}

#[test]
fn a_limit_beside_deliveries() {
    on_both(|data, source| {
        let store = data.on(source);
        thread::scope(|scope| {
            for thread in 0..4 {
                let store = &store;
                scope.spawn(move || {
                    for n in 0..5 {
                        let sent = patiently(store, 1 + thread * 5 + n);
                        assert!(matches!(sent, Inserted::Committed(_) | Inserted::OverQuota));
                    }
                });
            }
            for n in 0..40 {
                // One is always above the use of all 20, the other may be below it.
                let set = store.set_limit(ALICE, [2_000, 700][n % 2]);
                assert!(
                    matches!(set, LimitSet::Set | LimitSet::BelowUse | LimitSet::Busy),
                    "{set:?}"
                );
            }
        });
        let stored = data.check(true);
        let used = i64::try_from(stored * 76).unwrap();
        assert_eq!(store.set_limit(ALICE, used - 1), LimitSet::BelowUse);
        assert_eq!(store.set_limit(ALICE, used), LimitSet::Set);
    });
}
