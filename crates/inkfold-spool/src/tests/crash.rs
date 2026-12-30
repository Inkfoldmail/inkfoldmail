//! A crash at every step (spec B10.3).

use std::collections::BTreeSet;

use proptest::collection::vec;
use proptest::prelude::*;

use super::*;
use crate::fake::Fault;
use crate::fs::Fs;

type Script = &'static [(&'static str, Call)];

const ONE_RECORD: Script = &[
    ("a", Call::Create),
    ("a", Call::Write(b"on")),
    ("a", Call::Write(b"e")),
    ("a", Call::Commit),
    ("a", Call::Take),
    ("a", Call::DropTaken),
    ("a", Call::Take),
    ("a", Call::Remove),
];

const TWO_RECORDS: Script = &[
    ("a", Call::Create),
    ("a", Call::Write(b"on")),
    ("b", Call::Create),
    ("b", Call::Write(b"tw")),
    ("a", Call::Write(b"e")),
    ("b", Call::Commit),
    ("b", Call::Take),
    ("a", Call::Commit),
    ("a", Call::Take),
    ("b", Call::DropTaken),
    // A name that was used before, and a writer that gives up.
    ("a", Call::Remove),
    ("a", Call::Create),
    ("a", Call::Write(b"x")),
    ("b", Call::Take),
    ("a", Call::DropWriter),
    ("b", Call::Remove),
];

/// Runs a script on an empty spool. The faults count from the first operation after the start.
fn run(script: Script, faults: &[(usize, Fault)]) -> (FakeFs, Expected, usize) {
    let (fs, spool) = empty_spool(PLENTY);
    let start = fs.operations();
    for (operation, fault) in faults {
        fs.fail(start + operation, *fault);
    }
    let mut program = Program::new(&fs, &spool, Expected::new());
    for (stem, call) in script {
        program.call(&name(stem), *call);
    }
    let expected = std::mem::take(&mut program.expected);
    drop(program);
    if let Ok(used) = spool.used_bytes() {
        // More only if a removal failed after a failed write, or an operation failed after doing its work.
        let one_plain_error = matches!(faults, [] | [(_, Fault::ErrorBefore)]);
        assert!(used == fs.bytes() || !one_plain_error && used > fs.bytes());
    }
    let operations = fs.operations() - start;
    (fs, expected, operations)
}

/// Starts on every one of these disks, and again after a fault at every operation of that start, until
/// no disk is new. `check_start` starts on a disk and checks it against what was told.
pub(super) fn walk_every_start<T: Clone + Ord>(
    mut left: BTreeSet<(Disk, T)>,
    check_start: impl Fn(&Disk, &T),
) {
    let mut done = BTreeSet::new();
    while let Some((disk, expected)) = left.pop_first() {
        check_start(&disk, &expected);
        let fs = FakeFs::new(&disk);
        assert!(open(&fs, PLENTY).is_ok());
        for operation in 0..fs.operations() {
            for fault in Fault::ALL {
                let fs = FakeFs::new(&disk);
                fs.fail(operation, fault);
                assert!(open(&fs, PLENTY).is_err());
                for disk in fs.all_crashes() {
                    let next = (disk, expected.clone());
                    if !done.contains(&next) {
                        left.insert(next);
                    }
                }
            }
        }
        done.insert((disk, expected));
    }
}

/// `run` runs a program with these faults and gives what it left, what it was told, and its number of
/// operations. `check` looks at the spool after every start.
pub(super) fn check_every_fault(
    run: impl Fn(&[(usize, Fault)]) -> (FakeFs, Expected, usize),
    check: impl Fn(&Spool),
) {
    walk_every_fault(run, |disk, expected| {
        check(&check_start(disk, expected, PLENTY).1);
    });
}

pub(super) fn walk_every_fault<T: Clone + Ord>(
    run: impl Fn(&[(usize, Fault)]) -> (FakeFs, T, usize),
    check_start: impl Fn(&Disk, &T),
) {
    let (_, _, operations) = run(&[]);
    let mut left = BTreeSet::new();
    let mut add = |faults: &[(usize, Fault)]| {
        let (fs, expected, _) = run(faults);
        left.extend(
            fs.all_crashes()
                .into_iter()
                .map(|disk| (disk, expected.clone())),
        );
    };
    add(&[]);
    for first in 0..operations {
        for fault in Fault::ALL {
            add(&[(first, fault)]);
            if matches!(fault, Fault::CrashBefore | Fault::CrashAfter) {
                continue;
            }
            // The program goes on after an error, into every second fault.
            for second in first + 1..operations {
                for next in Fault::ALL {
                    add(&[(first, fault), (second, next)]);
                }
            }
        }
    }
    walk_every_start(left, check_start);
}

#[test]
fn fr_3_one_record_survives_a_fault_at_every_step() {
    check_every_fault(|faults| run(ONE_RECORD, faults), |_| ());
}

#[test]
fn fr_3_two_records_survive_a_fault_at_every_step() {
    check_every_fault(|faults| run(TWO_RECORDS, faults), |_| ());
}

/// The fake has to see a store that reports success too early, or the tests above prove nothing.
#[test]
fn fr_3_the_fake_catches_a_success_before_the_sync_of_ready() {
    let fs = FakeFs::new(&Disk::new());
    let mut file = fs.create(Dir::Tmp, name("a").as_str()).unwrap();
    file.write(b"one").unwrap();
    file.sync().unwrap();
    fs.publish(name("a").as_str()).unwrap();
    let whole: &[u8] = b"one";
    let (tmp, ready) = ((Dir::Tmp, "a.vsp", whole), (Dir::Ready, "a.vsp", whole));
    // In neither directory, in one of them, or in both.
    let every_way = [disk(&[]), disk(&[tmp]), disk(&[ready]), disk(&[tmp, ready])];
    assert_eq!(fs.all_crashes(), every_way.into());

    let told_stored = Expected::from([(name("a"), Expect::Stored(whole.to_vec()))]);
    let losses = || {
        let left = fs.all_crashes().into_iter();
        left.filter(|disk| {
            let check = || drop(check_start(disk, &told_stored, PLENTY));
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(check)).is_err()
        })
        .count()
    };
    assert_eq!(losses(), 2);
    fs.sync_dir(Dir::Ready).unwrap();
    assert_eq!(losses(), 0);
}

/// SCR-090: on a file system that leaves both names of a rename on a file with one link.
#[test]
fn fr_3_a_start_that_frees_what_it_removes_keeps_every_accepted_record() {
    let whole: &[u8] = b"one";
    let (tmp, ready) = ((Dir::Tmp, "a.vsp", whole), (Dir::Ready, "a.vsp", whole));
    let after_start = |fs: FakeFs| {
        open(&fs, PLENTY).unwrap();
        live(&fs)
    };
    // The fake has to show the loss, or the rest proves nothing.
    let both = disk(&[tmp, ready]);
    assert_eq!(after_start(FakeFs::new(&both)), disk(&[ready]));
    let freed = disk(&[(Dir::Ready, "a.vsp", b"")]);
    assert_eq!(after_start(FakeFs::with_one_link(&both)), freed);

    let (fs, spool) = empty_spool(PLENTY);
    store(&spool, "a", whole).unwrap();
    for left in fs.all_crashes() {
        assert_eq!(after_start(FakeFs::with_one_link(&left)), disk(&[ready]));
    }
}

fn calls() -> impl Strategy<Value = (Name, Call)> {
    let call = prop_oneof![
        Just(Call::Create),
        Just(Call::Write(b"")),
        Just(Call::Write(b"1")),
        Just(Call::Write(b"23")),
        Just(Call::Write(b"4567")),
        Just(Call::Commit),
        Just(Call::Commit),
        Just(Call::DropWriter),
        Just(Call::Take),
        Just(Call::Take),
        Just(Call::DropTaken),
        Just(Call::Remove),
    ];
    (prop_oneof!["a", "b", "c"], call).prop_map(|(stem, call)| (name(&stem), call))
}

proptest! {
    #[test]
    fn fr_3_and_inv_5_random_calls_and_crashes_lose_nothing_and_stay_below_the_limit(
        rounds in vec((vec(calls(), 0..60), 0_usize..150, vec(any::<usize>(), 20)), 1..5),
    ) {
        const LIMIT: u64 = 9;
        let mut left = Disk::new();
        let mut expected = Expected::new();
        for (calls, crash_at, picks) in rounds {
            let (fs, spool) = check_start(&left, &expected, LIMIT);
            // Only while it cleans up can a start see more: a removal from `tmp` is not synced, so a crash can
            // bring such a file back.
            prop_assert!(fs.bytes() <= LIMIT);
            fs.forget_most_bytes();
            // After a start nothing is in doubt.
            let found = live(&fs);
            for (name, expect) in &mut expected {
                let place = (Dir::Ready, name.as_str().to_owned());
                *expect = match found.get(&place) {
                    Some(Node::File(bytes)) => Expect::Stored(bytes.clone()),
                    _ => Expect::Gone,
                };
            }
            fs.fail(fs.operations() + crash_at, Fault::CrashBefore);
            let mut program = Program::new(&fs, &spool, expected);
            for (name, call) in &calls {
                program.call(name, *call);
            }
            expected = std::mem::take(&mut program.expected);
            // The crash comes before the program can clean up.
            let mut picks = picks.into_iter().cycle();
            left = fs.crash(|ways| picks.next().unwrap() % ways);
            prop_assert!(fs.most_bytes() <= LIMIT);
        }
        check_start(&left, &expected, LIMIT);
    }
}
