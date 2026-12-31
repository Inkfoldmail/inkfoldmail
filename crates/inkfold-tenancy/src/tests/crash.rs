//! Stops a process at every step of the runner and of the copy, and looks at what is left. This proves
//! nothing about a power cut: what the process wrote reaches the disk all the same.

use std::cell::Cell;
use std::os::unix::process::ExitStatusExt;

use super::*;
use crate::copy::copy_in_steps;
use crate::migrate::{migrate_account_in_steps, migrate_in_steps};

/// Tells a child where to work and at which step to stop, as `<step>:<directory>`.
const CHILD: &str = "TENANCY_CRASH";
const SIGABRT: i32 = 6;

pub(super) fn child() -> Option<(usize, PathBuf)> {
    let value = std::env::var(CHILD).ok()?;
    let (step, dir) = value.split_once(':').unwrap();
    Some((step.parse().unwrap(), dir.into()))
}

/// Aborts the process at the call with this number, counted from 0.
pub(super) fn abort_at(step: usize) -> impl FnMut() {
    let mut passed = 0;
    move || {
        if passed == step {
            std::process::abort();
        }
        passed += 1;
    }
}

/// Runs `test` as a child that stops at `step`. False if it came to its end before that step.
pub(super) fn stopped(test: &str, step: usize, dir: &Dir) -> bool {
    let value = format!("{step}:{}", dir.0.to_str().unwrap());
    let child = run_again(test, CHILD, &value);
    if child.status.success() {
        let output = String::from_utf8_lossy(&child.stdout);
        assert!(
            output.contains("1 passed"),
            "the child ran no test: {output}"
        );
        return false;
    }
    assert_eq!(child.status.signal(), Some(SIGABRT), "{child:?}");
    true
}

#[test]
fn a_crash_at_any_step_leaves_one_version_and_the_next_run_goes_on() {
    if let Some((step, dir)) = child() {
        let conn = open_database(&dir.join("a.db")).unwrap();
        migrate_in_steps(&conn, "system", 5, &list(&FILES), &mut abort_at(step)).unwrap();
        return;
    }
    let whole = Dir::new();
    let whole = create_database(&whole.file("a.db")).unwrap();
    crate::migrate(&whole, "system", 5, &list(&FILES)).unwrap();

    // Before a file's transaction, after its SQL, after its row, after its commit.
    let left = [0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3];
    for (step, version) in left.into_iter().enumerate() {
        let dir = Dir::new();
        let path = dir.file("a.db");
        drop(create_database(&path).unwrap());
        let test = "tests::crash::a_crash_at_any_step_leaves_one_version_and_the_next_run_goes_on";
        assert!(stopped(test, step, &dir), "step {step}");

        let conn = open_database(&path).unwrap();
        assert_intact(&conn);
        assert_eq!(tables(&conn), TABLES[version], "step {step}");
        if version > 0 {
            let log: Vec<i64> = conn
                .prepare("SELECT version FROM migration ORDER BY version")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!((1..).zip(&log).all(|(n, logged)| n == *logged));
            assert_eq!(log.len(), version, "step {step}");
        }
        crate::migrate(&conn, "system", 5, &list(&FILES)).unwrap();
        assert_eq!(content(&conn), content(&whole), "step {step}");

        if step + 1 == left.len() {
            let dir = Dir::new();
            drop(create_database(&dir.file("a.db")).unwrap());
            assert!(!stopped(test, step + 1, &dir), "a step is not covered");
        }
    }
}

#[test]
fn a_crash_at_any_step_leaves_an_account_at_one_version_and_the_next_run_goes_on() {
    use super::account::{self, FILES, TABLES};

    if let Some((step, dir)) = child() {
        let conn = open_database(&dir.join("a.db")).unwrap();
        migrate_account_in_steps(&conn, &list(&FILES), &mut abort_at(step)).unwrap();
        return;
    }
    let whole = Dir::new();
    let whole = account::at_version_1(&whole.file("a.db"));
    crate::migrate_account(&whole, &list(&FILES)).unwrap();

    // Before a file's transaction, after its SQL, after its number, after its commit.
    let left = [1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4];
    let test = "tests::crash::a_crash_at_any_step_leaves_an_account_at_one_version_and_the_next_run_goes_on";
    for (step, version) in left.into_iter().enumerate() {
        let dir = Dir::new();
        let path = dir.file("a.db");
        drop(account::at_version_1(&path));
        assert!(stopped(test, step, &dir), "step {step}");

        let conn = open_database(&path).unwrap();
        assert_intact(&conn);
        // The number and the tables together: either alone would not show that they differ.
        let number = usize::try_from(crate::account_version(&conn).unwrap()).unwrap();
        assert_eq!(number, version, "step {step}");
        assert_eq!(tables(&conn), TABLES[version - 1], "step {step}");
        crate::migrate_account(&conn, &list(&FILES)).unwrap();
        assert_eq!(crate::account_version(&conn), Ok(4), "step {step}");
        assert_eq!(content(&conn), content(&whole), "step {step}");
    }
    let dir = Dir::new();
    drop(account::at_version_1(&dir.file("a.db")));
    assert!(!stopped(test, left.len(), &dir), "a step is not covered");
}

#[test]
fn a_crash_at_any_step_of_a_copy_leaves_the_source_as_it_was() {
    if let Some((step, dir)) = child() {
        let conn = open_database(&dir.join("a.db")).unwrap();
        copy_in_steps(&conn, &dir.join("copy.db"), &mut abort_at(step)).unwrap();
        return;
    }
    // Before the file, after it, after its content, after its fsync, after that of the directory.
    let steps = 5;
    for step in 0..=steps {
        let dir = Dir::new();
        let (path, target) = (dir.file("a.db"), dir.file("copy.db"));
        let conn = create_database(&path).unwrap();
        crate::migrate(&conn, "system", 5, &list(&FILES)).unwrap();
        let before = content(&conn);
        drop(conn);
        let bytes = fs::read(&path).unwrap();

        let test = "tests::crash::a_crash_at_any_step_of_a_copy_leaves_the_source_as_it_was";
        assert_eq!(stopped(test, step, &dir), step < steps, "step {step}");

        assert_eq!(fs::read(&path).unwrap(), bytes, "step {step}");
        let conn = open_database(&path).unwrap();
        assert_intact(&conn);
        assert_eq!(content(&conn), before, "step {step}");
        assert_eq!(target.exists(), step > 0, "step {step}");
        // From the step after the content on, the copy is whole, and so it is after a success.
        if step >= 2 {
            let copied = open_database(&target).unwrap();
            assert_intact(&copied);
            assert_eq!(content(&copied), before, "step {step}");
        }
        // What a crash left is removed by the owner of the set, and the copy made again.
        if target.exists() {
            fs::remove_file(&target).unwrap();
        }
        crate::copy(&conn, &target).unwrap();
        assert_eq!(content(&open_database(&target).unwrap()), before);
    }
}

/// The product reports the steps to a hook that does nothing; this counts them.
#[test]
fn the_hooks_see_every_step() {
    let dir = Dir::new();
    let conn = create_database(&dir.file("a.db")).unwrap();
    let steps = Cell::new(0);
    let mut hook = || steps.set(steps.get() + 1);
    migrate_in_steps(&conn, "system", 5, &list(&FILES), &mut hook).unwrap();
    assert_eq!(steps.replace(0), 12);
    copy_in_steps(&conn, &dir.file("copy.db"), &mut hook).unwrap();
    assert_eq!(steps.get(), 5);
}
