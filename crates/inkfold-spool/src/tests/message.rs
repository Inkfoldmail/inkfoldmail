//! A message with several records is stored whole or not at all (SCR-050).

use std::io::ErrorKind;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use super::crash::{walk_every_fault, walk_every_start};
use super::*;
use crate::fake::Fault;
use crate::fs::Fs;
use crate::list::{ListName, encode_list, read_list};
use crate::message::MessageWriter;
use crate::{Budget, Message, VspHeader};

type Records = [(&'static str, &'static [u8])];

const THREE: &Records = &[("a", b"on"), ("b", b"2"), ("c", b"3")];
const TWO: &Records = THREE.split_at(2).0;

/// The operations of a store of `TWO`, after 5 for each record: two looks, creation, write, sync.
const LIST_FILE: std::ops::RangeInclusive<usize> = 10..=12;
const SYNC_LIST: usize = 12;
const SYNC_TMP: usize = 13;
const LOOKS: usize = 14;
const RENAMES: usize = 16;
const SYNC_READY: usize = 18;
const REMOVE_LIST: usize = 19;
const LAST_SYNC: usize = 20;
/// And of the undo after its second rename was not done.
const UNDO: std::ops::RangeInclusive<usize> = 19..=24;

fn add(spool: &Spool, records: &Records) -> Result<(), Error> {
    let mut message = spool.message();
    for (stem, bytes) in records {
        message = add_one(message, stem, bytes)?;
    }
    message.commit()
}

fn add_one<'a>(message: Message<'a>, stem: &str, bytes: &[u8]) -> Result<Message<'a>, Error> {
    message.create_raw(name(stem), 0)?.write(bytes)?.finish()
}

/// These records, in `ready`.
fn stored(records: &Records) -> Disk {
    let place = |(stem, bytes): &(&str, &[u8])| {
        let key = (Dir::Ready, name(stem).as_str().to_owned());
        (key, Node::File(bytes.to_vec()))
    };
    records.iter().map(place).collect()
}

fn list_name(stem: &str) -> ListName {
    ListName::of(name(stem))
}

/// The list of these records, in `tmp`.
fn list(stems: &[&str]) -> ((Dir, String), Node) {
    let names: Vec<Name> = stems.iter().map(|stem| name(stem)).collect();
    let place = (Dir::Tmp, list_name(stems[0]).as_str().to_owned());
    (place, Node::File(encode_list(names.iter())))
}

fn is_stopped(spool: &Spool) -> bool {
    matches!(spool.used_bytes(), Err(Error::Stopped))
}

/// What a start may find in the end. Every disk here is one that needs no start.
type Allowed = BTreeSet<Disk>;

/// What the answer to a store allows at the next start.
fn allowed(fs: &FakeFs, spool: &Spool, told: &Result<(), Error>, records: &Records) -> Allowed {
    match told {
        Ok(()) => [stored(records)].into(),
        Err(_) if !fs.crashed() && !is_stopped(spool) => [Disk::new()].into(),
        Err(_) => [Disk::new(), stored(records)].into(),
    }
}

fn check_open(fs: &FakeFs, spool: &Spool, allowed: &Allowed) {
    let found = live(fs);
    assert!(allowed.contains(&found), "{found:?} of {allowed:?}");
    // What the start did is on the disk.
    assert_eq!(fs.all_crashes(), BTreeSet::from([found.clone()]));
    assert_eq!(spool.used_bytes().unwrap(), fs.bytes());
    let names = found.into_keys().map(|(_, name)| Name::new(&name).unwrap());
    assert_eq!(listed(spool), names.collect());
}

fn check_start(disk: &Disk, allowed: &Allowed) {
    let fs = FakeFs::new(disk);
    let (spool, _) = open(&fs, PLENTY).unwrap();
    check_open(&fs, &spool, allowed);
}

fn check_starts(fs: &FakeFs, allowed: &Allowed) {
    for disk in fs.all_crashes() {
        check_start(&disk, allowed);
    }
}

fn spool_with_faults(faults: &[(usize, Fault)]) -> (FakeFs, Spool, usize) {
    let (fs, spool) = empty_spool(PLENTY);
    let start = fs.operations();
    for (operation, fault) in faults {
        fs.fail(start + operation, *fault);
    }
    (fs, spool, start)
}

/// Stores the records as one message, then takes and removes each.
fn run(records: &Records, faults: &[(usize, Fault)]) -> (FakeFs, Allowed, usize) {
    let (fs, spool, start) = spool_with_faults(faults);
    let told = add(&spool, records);
    let mut allowed = allowed(&fs, &spool, &told, records);
    for (stem, bytes) in records {
        if told.is_err() || fs.crashed() {
            break;
        }
        let Ok(taken) = spool.take(&name(stem)) else {
            continue;
        };
        let mut read = Vec::new();
        let opened = taken.open().map(|mut file| file.read_to_end(&mut read));
        assert!(!matches!(opened, Ok(Ok(_))) || read == *bytes);
        let mut without = allowed.clone().into_iter().map(|mut disk| {
            disk.remove(&(Dir::Ready, name(stem).as_str().to_owned()));
            disk
        });
        match taken.remove() {
            Ok(()) => allowed = without.collect(),
            Err(_) => allowed.extend(without.by_ref()),
        }
    }
    let operations = fs.operations() - start;
    (fs, allowed, operations)
}

/// The CEO's demonstration 2, "Interrupt a two-recipient write at every commit boundary", with a second fault
/// after each error: that is also a fault at every operation of an undo.
#[test]
fn fr_3_a_message_survives_a_fault_at_every_step_whole_or_not_at_all() {
    for count in 1..=3 {
        walk_every_fault(|faults| run(&THREE[..count], faults), check_start);
    }
}

/// S3: a store that stops, starts on the same disk with no power cut between, and then a power cut.
#[test]
fn fr_3_a_start_with_no_power_cut_before_it_leaves_all_or_none() {
    for count in 1..=3 {
        let records = &THREE[..count];
        let either = Allowed::from([Disk::new(), stored(records)]);
        let left_by = |faults: &[(usize, Fault)]| {
            let (fs, spool, start) = spool_with_faults(faults);
            let told = add(&spool, records);
            assert!(faults.is_empty() || told.is_err());
            (
                is_stopped(&spool).then_some(fs.clone()),
                fs.operations() - start,
            )
        };
        let mut checked = BTreeSet::new();
        let mut check = |fs: &FakeFs| {
            for disk in fs.all_crashes() {
                if !checked.contains(&disk) {
                    check_start(&disk, &either);
                    checked.insert(disk);
                }
            }
        };
        // Every start after these faults ends whole, or with a power cut at each of its operations.
        let mut start_on = |again: &dyn Fn() -> FakeFs| {
            let fs = again();
            let before = fs.operations();
            let (spool, _) = open(&fs, PLENTY).unwrap();
            let operations = fs.operations() - before;
            check_open(&fs, &spool, &either);
            for operation in 0..operations {
                for fault in [Fault::CrashBefore, Fault::CrashAfter] {
                    let fs = again();
                    fs.fail(fs.operations() + operation, fault);
                    assert!(open(&fs, PLENTY).is_err());
                    check(&fs);
                }
            }
            operations
        };
        let errors = [Fault::ErrorBefore, Fault::ErrorAfter];
        let mut stops = 0;
        let (_, operations) = left_by(&[]);
        for first in (0..operations).flat_map(|at| errors.map(|fault| (at, fault))) {
            let (stopped, operations) = left_by(&[first]);
            for second in (first.0 + 1..operations).flat_map(|at| errors.map(|fault| (at, fault))) {
                let faults = [first, second];
                if left_by(&faults).0.is_some() {
                    stops += 1;
                    start_on(&|| left_by(&faults).0.unwrap());
                }
            }
            if stopped.is_none() {
                continue;
            }
            stops += 1;
            let start = start_on(&|| left_by(&[first]).0.unwrap());
            for failed in (0..start).flat_map(|at| errors.map(|fault| (at, fault))) {
                start_on(&|| {
                    let fs = left_by(&[first]).0.unwrap();
                    fs.fail(fs.operations() + failed.0, failed.1);
                    assert!(open(&fs, PLENTY).is_err());
                    fs
                });
            }
        }
        assert!(stops > 3, "{stops}");
    }
}

/// What a second message holds beside `TWO`: other names, or one that the two share.
const OTHERS: [&Records; 6] = [
    &[("c", b"3")],
    &[("a", b"new")],
    &[("b", b"new")],
    &[("c", b"3"), ("d", b"4")],
    &[("a", b"new"), ("c", b"3")],
    &[("c", b"3"), ("b", b"new")],
];

/// Every way to have one of the first and one of the second. Two that share a name are never both stored.
fn both(one: &Allowed, other: &Allowed) -> Allowed {
    let pairs = one.iter().flat_map(|one| {
        let apart = |other: &&Disk| other.keys().all(|key| !one.contains_key(key));
        other.iter().filter(apart).map(|other| {
            let mut disk = one.clone();
            disk.extend(other.clone());
            disk
        })
    });
    pairs.collect()
}

/// Every fault for a second message with one record, and a power cut after each step for one with two.
fn faults_beside(other: &Records) -> &'static [Fault] {
    if other.len() == 1 {
        &Fault::ALL
    } else {
        &[Fault::CrashAfter]
    }
}

/// Two messages, call by call in every order, with a fault at every operation of each order. Then the same with
/// an undo after the first rename.
#[test]
fn fr_3_two_messages_at_once_keep_their_own_expectations() {
    let run = |order: u32, other: &Records, undo: bool, faults: &[(usize, Fault)]| {
        let (fs, spool, start) = spool_with_faults(faults);
        if undo {
            fs.fail_rename(name("b").as_str());
        }
        let mut messages = [TWO, other].map(|records| {
            let told: Result<(), Error> = Ok(());
            (records, 0, Some(spool.message()), None, told, None)
        });
        for turn in 0..=5 + 2 * other.len() {
            let (records, call, message, writer, told, result) =
                &mut messages[(order >> turn & 1) as usize];
            let at = *call;
            *call += 1;
            if told.is_err() {
                continue;
            }
            *told = (|| {
                if at == 2 * records.len() {
                    message.take().unwrap().commit()?;
                } else if at % 2 == 0 {
                    let raw = message.take().unwrap();
                    *writer = Some(raw.create_raw(name(records[at / 2].0), 0)?);
                } else {
                    let raw: MessageWriter<'_> = writer.take().unwrap();
                    *message = Some(raw.write(records[at / 2].1)?.finish()?);
                }
                Ok(())
            })();
            if told.is_err() || at == 2 * records.len() {
                // Now, since the other message can still stop the spool.
                *result = Some(allowed(&fs, &spool, told, records));
            }
        }
        let [one, other] = messages.map(|message| message.5.unwrap());
        (fs, both(&one, &other), start)
    };
    let mut left = BTreeSet::new();
    for other in OTHERS {
        // Bit n says whose call the n-th one is: 5 are of `TWO`.
        let calls = u32::try_from(2 * other.len() + 1).unwrap();
        for order in (0_u32..1 << (5 + calls)).filter(|order| order.count_ones() == calls) {
            for undo in [false, true] {
                let (fs, _, start) = run(order, other, undo, &[]);
                for operation in 0..fs.operations() - start {
                    for fault in faults_beside(other) {
                        let (fs, allowed, _) = run(order, other, undo, &[(operation, *fault)]);
                        let disks = fs.all_crashes().into_iter();
                        left.extend(disks.map(|disk| (disk, allowed.clone())));
                    }
                }
            }
        }
    }
    for (disk, allowed) in left {
        check_start(&disk, &allowed);
    }
}

/// A second message stored whole between two operations of the first, wherever no lock forbids it: a look
/// together with its creation, and all from the look before the renames to the end of the store or its undo.
#[test]
fn fr_3_a_message_stored_inside_the_store_of_another_keeps_both_whole() {
    let run = |other: &'static Records, undo: bool, at: usize, faults: &[(usize, Fault)]| {
        let (fs, spool, start) = spool_with_faults(faults);
        let spool = Arc::new(spool);
        if undo {
            fs.fail_rename(name("b").as_str());
        }
        let inner = Arc::new(Mutex::new(None));
        let (result, seen, spool_inside) = (inner.clone(), fs.clone(), spool.clone());
        fs.before(start + at, move || {
            if spool_inside.taken.try_lock().is_ok() && spool_inside.syncing.try_lock().is_ok() {
                let told = add(&spool_inside, other);
                *result.lock().unwrap() = Some(allowed(&seen, &spool_inside, &told, other));
            }
        });
        let told = add(&spool, TWO);
        let outer = allowed(&fs, &spool, &told, TWO);
        let inner = inner.lock().unwrap().clone();
        let operations = fs.operations() - start;
        inner.map(|inner| (fs, both(&outer, &inner), operations))
    };
    let mut all_places = Vec::new();
    let mut in_undo = 0;
    let mut left = BTreeSet::new();
    for other in OTHERS {
        for undo in [false, true] {
            let mut places = 0;
            for at in 0..=*UNDO.end() {
                let Some((_, _, operations)) = run(other, undo, at, &[]) else {
                    continue;
                };
                places += 1;
                for operation in 0..operations {
                    for fault in faults_beside(other) {
                        if let Some((fs, allowed, _)) = run(other, undo, at, &[(operation, *fault)])
                        {
                            let disks = fs.all_crashes().into_iter();
                            left.extend(disks.map(|disk| (disk, allowed.clone())));
                        }
                    }
                }
            }
            all_places.push(places);
        }
        // Inside the undo after a failed list, which needs no lock: its order alone keeps the names in use.
        for failed in LIST_FILE {
            for fault in [Fault::ErrorBefore, Fault::ErrorAfter] {
                for at in failed + 1..=failed + 5 {
                    let first = (failed, fault);
                    // No other store gets into the sync of `tmp`, or behind the last removal.
                    let Some((fs, allowed, operations)) = run(other, false, at, &[first]) else {
                        continue;
                    };
                    in_undo += 1;
                    let disks = fs.all_crashes().into_iter();
                    left.extend(disks.map(|disk| (disk, allowed.clone())));
                    for operation in at..operations {
                        let faults = [first, (operation, Fault::CrashAfter)];
                        if let Some((fs, allowed, _)) = run(other, false, at, &faults) {
                            let disks = fs.all_crashes().into_iter();
                            left.extend(disks.map(|disk| (disk, allowed.clone())));
                        }
                    }
                }
            }
        }
    }
    for (disk, allowed) in left {
        check_start(&disk, &allowed);
    }
    // The write and the sync of each record, and the three operations of the list's file.
    assert_eq!(all_places, [7; 12]);
    assert!(in_undo > 100, "{in_undo}");
}

/// After a sync that failed, the next one can report success for what is lost (SCR-042).
#[test]
fn fr_3_no_store_succeeds_on_a_sync_after_another_message_failed_one() {
    let (fs, spool, start) = spool_with_faults(&[]);
    let other = add_one(spool.message(), "x", b"1").unwrap();
    let other = add_one(other, "y", b"2").unwrap();
    // Ten operations made `x` and `y`.
    let (arrived, go) = hold(&fs, start + 10 + REMOVE_LIST);
    thread::scope(|scope| {
        let store = scope.spawn(|| add(&spool, TWO));
        arrived.recv_timeout(Duration::from_secs(10)).unwrap();
        // If a step before it is missing, another operation is held, and `other` would wait for its lock.
        let at_removal = live(&fs).contains_key(&list(&["a", "b"]).0);
        let failed = at_removal.then(|| {
            // The held operation has no number yet.
            fs.fail(fs.operations() + SYNC_TMP - 10, Fault::ErrorBefore);
            other.commit()
        });
        drop(go);
        assert!(
            at_removal,
            "the held operation is not the removal of the list"
        );
        assert!(matches!(failed, Some(Err(Error::Io(_)))));
        assert!(matches!(store.join().unwrap(), Err(Error::Stopped)));
    });
    check_starts(&fs, &[Disk::new(), stored(TWO)].into());
}

/// Holds the operation with this number, once it has come, until the sender is dropped.
fn hold(fs: &FakeFs, operation: usize) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (here, arrived) = mpsc::channel();
    let (go, wait) = mpsc::channel::<()>();
    fs.before(operation, move || {
        here.send(()).unwrap();
        // An error, when `go` is dropped.
        wait.recv().unwrap_err();
    });
    (arrived, go)
}

/// S1, and the sync of `tmp` in an undo: a list that comes back must not find its names in use again.
#[test]
fn fr_3_a_name_used_again_after_an_undo_or_a_start_is_not_lost() {
    const AGAIN: &Records = &[("a", b"new")];
    let store_again = |fs: &FakeFs, spool: &Spool| {
        add(spool, AGAIN).unwrap();
        check_starts(fs, &[stored(AGAIN)].into());
    };
    let (mut undone, mut taken_back) = (0, 0);
    for operation in 0..=LAST_SYNC {
        for fault in [Fault::ErrorBefore, Fault::ErrorAfter] {
            let (fs, mut spool, _) = spool_with_faults(&[(operation, fault)]);
            add(&spool, TWO).unwrap_err();
            if is_stopped(&spool) {
                drop(spool);
                let found;
                (spool, found) = open(&fs, PLENTY).unwrap();
                taken_back += found.taken_back;
            } else {
                undone += 1;
            }
            // The creation of a record's file, done in spite of the error. The file goes at the next start.
            if fault == Fault::ErrorAfter && [2, 7].contains(&operation) {
                assert!(matches!(live(&fs).into_keys().next(), Some((Dir::Tmp, _))));
            } else if live(&fs).is_empty() {
                store_again(&fs, &spool);
            } else {
                assert_eq!(live(&fs), stored(TWO));
            }
        }
    }
    assert!(undone > 20 && taken_back > 0, "{undone} {taken_back}");

    for records in [TWO, &[]] {
        let mut left = stored(records);
        left.extend([list(&["a", "b"])]);
        let fs = FakeFs::new(&left);
        let (spool, found) = open(&fs, PLENTY).unwrap();
        assert_eq!(found.taken_back, records.len() as u64);
        store_again(&fs, &spool);
    }
}

/// The fake has to see a store that saves its last sync, or the tests above prove nothing.
#[test]
fn fr_3_the_fake_catches_a_success_before_the_last_sync() {
    let fs = FakeFs::new(&Disk::new());
    let create = |place: &str, bytes: &[u8]| {
        let mut file = fs.create(Dir::Tmp, place).unwrap();
        file.write(bytes).unwrap();
        file.sync().unwrap();
    };
    for (stem, bytes) in TWO {
        create(name(stem).as_str(), bytes);
    }
    let ((_, list_name), Node::File(bytes)) = list(&["a", "b"]) else {
        panic!("no file");
    };
    create(&list_name, &bytes);
    fs.sync_dir(Dir::Tmp).unwrap();
    for (stem, _) in TWO {
        fs.publish(name(stem).as_str()).unwrap();
    }
    fs.sync_dir(Dir::Ready).unwrap();
    fs.remove(Dir::Tmp, &list_name).unwrap();
    let losses = || {
        let left = fs.all_crashes().into_iter();
        left.filter(|disk| {
            let fs = FakeFs::new(disk);
            open(&fs, PLENTY).unwrap();
            live(&fs) != stored(TWO)
        })
        .count()
    };
    assert!(losses() > 0);
    fs.sync_dir(Dir::Tmp).unwrap();
    assert_eq!(losses(), 0);
}

/// SCR-090, for a message with several records. `crash.rs` has the same for one, and shows that the fake sees a loss.
#[test]
fn fr_3_a_start_that_frees_what_it_removes_keeps_every_accepted_message() {
    let (fs, spool) = empty_spool(PLENTY);
    add(&spool, TWO).unwrap();
    for left in fs.all_crashes() {
        let fs = FakeFs::with_one_link(&left);
        open(&fs, PLENTY).unwrap();
        assert_eq!(live(&fs), stored(TWO));
    }
}

#[test]
fn fr_3_nobody_takes_a_record_before_the_last_sync_of_its_message() {
    for step in [SYNC_READY, LAST_SYNC] {
        let (fs, spool, start) = spool_with_faults(&[]);
        let (arrived, go) = hold(&fs, start + step);
        thread::scope(|scope| {
            let store = scope.spawn(|| add(&spool, TWO));
            arrived.recv_timeout(Duration::from_secs(10)).unwrap();
            let renamed = live(&fs);
            let take = scope.spawn(|| spool.take(&name("a")).map(|taken| taken.len()));
            let names = scope.spawn(|| listed(&spool).len());
            thread::sleep(Duration::from_millis(100));
            let waiting = !take.is_finished() && !names.is_finished();
            drop(go);
            assert!(waiting, "a record was seen in operation {step}");
            assert!(stored(TWO).keys().all(|key| renamed.contains_key(key)));
            store.join().unwrap().unwrap();
            assert_eq!(take.join().unwrap().unwrap(), 2);
            assert!(names.join().unwrap() > 0);
        });
        assert_eq!(live(&fs), stored(TWO));
    }
}

/// The spool still works, and nothing of the message is on the disk or counted.
fn check_refused(fs: &FakeFs, spool: &Spool, before: &Disk) {
    assert_eq!(&live(fs), before);
    assert_eq!(spool.used_bytes().unwrap(), fs.bytes());
    for disk in fs.all_crashes() {
        let fs = FakeFs::new(&disk);
        open(&fs, PLENTY).unwrap();
        assert_eq!(&live(&fs), before);
    }
}

#[test]
fn fr_3_a_refused_message_leaves_nothing_and_the_spool_works() {
    // Room for the first record only, and for both but not for their list of 100 bytes.
    for limit in [2, 102] {
        let (fs, spool) = empty_spool(limit);
        assert!(matches!(add(&spool, TWO), Err(Error::NoRoom)));
        check_refused(&fs, &spool, &Disk::new());
        assert!(fs.most_bytes() <= limit);
        store(&spool, "a", b"on").unwrap();
    }
    let (fs, spool) = empty_spool(103);
    add(&spool, TWO).unwrap();
    assert_eq!((fs.most_bytes(), spool.used_bytes().unwrap()), (103, 3));

    // The bytes of the list are given back only when it cannot come back.
    let (fs, spool, start) = spool_with_faults(&[]);
    let spool = Arc::new(spool);
    let seen = spool.clone();
    fs.before(start + LAST_SYNC, move || {
        assert_eq!(seen.used_bytes().unwrap(), 103);
    });
    add(&spool, TWO).unwrap();
    assert_eq!(spool.used_bytes().unwrap(), 3);

    // A full disk at the second rename, and at every other step that refuses.
    let refusing = (0..=SYNC_LIST).chain(LOOKS..SYNC_READY);
    for operation in refusing {
        let (fs, spool, _) = spool_with_faults(&[(operation, Fault::ErrorBefore)]);
        fs.set_error(ErrorKind::StorageFull);
        assert!(
            matches!(add(&spool, TWO), Err(Error::NoRoom)),
            "{operation}"
        );
        check_refused(&fs, &spool, &Disk::new());
        add(&spool, TWO).unwrap();
    }
}

/// A record that was accepted earlier, under the name of a message's second record.
#[test]
fn fr_3_a_name_in_use_refuses_the_message_and_keeps_the_stored_record() {
    const OLD: &Records = &[("b", b"old")];
    let store_beside = |faults: &[(usize, Fault)]| {
        let (fs, spool) = empty_spool(PLENTY);
        store(&spool, "b", b"old").unwrap();
        let before = fs.operations();
        for (operation, fault) in faults {
            fs.fail(before + operation, *fault);
        }
        assert!(add(&spool, TWO).is_err());
        let operations = fs.operations() - before;
        (fs, Allowed::from([stored(OLD)]), operations)
    };
    walk_every_fault(store_beside, check_start);

    // Found at the look of the first step.
    let (fs, spool) = empty_spool(PLENTY);
    store(&spool, "b", b"old").unwrap();
    assert!(matches!(add(&spool, TWO), Err(Error::NameTaken)));
    check_refused(&fs, &spool, &stored(OLD));
    store(&spool, "a", b"on").unwrap();

    // Found at the look under the lock: a file that another program made since.
    let (fs, spool, start) = spool_with_faults(&[]);
    let other = fs.clone();
    fs.before(start + LOOKS, move || {
        let mut file = other.create(Dir::Ready, name("b").as_str()).unwrap();
        file.write(b"old").unwrap();
        file.sync().unwrap();
        other.sync_dir(Dir::Ready).unwrap();
    });
    assert!(matches!(add(&spool, TWO), Err(Error::NameTaken)));
    assert_eq!(live(&fs), stored(OLD));
    // The spool did not write that file, so it does not count it.
    assert_eq!(spool.used_bytes().unwrap(), 0);
    check_starts(&fs, &[stored(OLD)].into());
}

#[test]
fn fr_3_a_failure_that_leaves_the_disk_unknown_stops_the_spool() {
    use Fault::{ErrorAfter, ErrorBefore};
    let second_rename = RENAMES + 1;
    let mut stops = vec![
        vec![(second_rename, ErrorAfter)],
        // The look after a failed rename.
        vec![
            (second_rename, ErrorBefore),
            (second_rename + 1, ErrorBefore),
        ],
    ];
    for step in [SYNC_TMP, SYNC_READY, REMOVE_LIST, LAST_SYNC] {
        stops.extend([ErrorBefore, ErrorAfter].map(|fault| vec![(step, fault)]));
    }
    for step in UNDO {
        // Whether an error was reported by a look that was made or not is the same.
        stops.extend(
            [ErrorBefore, ErrorAfter]
                .map(|fault| vec![(second_rename, ErrorBefore), (step, fault)]),
        );
    }
    let either = Allowed::from([Disk::new(), stored(TWO)]);
    for faults in stops {
        let (fs, spool, _) = spool_with_faults(&faults);
        assert!(matches!(add(&spool, TWO), Err(Error::Io(_))), "{faults:?}");
        assert!(is_stopped(&spool), "{faults:?}");
        assert!(matches!(spool.take(&name("a")), Err(Error::Stopped)));
        let before = live(&fs);
        assert!(matches!(add(&spool, TWO), Err(Error::Stopped)));
        assert_eq!(live(&fs), before);
        check_starts(&fs, &either);
        drop(spool);
        let (spool, _) = open(&fs, PLENTY).unwrap();
        check_open(&fs, &spool, &either);
    }
    // The undo has no more steps than these.
    let (_, spool, _) =
        spool_with_faults(&[(second_rename, ErrorBefore), (UNDO.end() + 1, ErrorBefore)]);
    add(&spool, TWO).unwrap_err();
    assert!(!is_stopped(&spool));
}

/// The first step: after a failed write or a failed sync of a file, or if the caller gives up. T14a went on.
#[test]
fn fr_3_a_file_of_a_message_that_cannot_be_removed_stops_the_spool() {
    use Fault::{ErrorAfter, ErrorBefore};
    const ONE: &Records = TWO.split_at(1).0;
    let either = |records| Allowed::from([Disk::new(), stored(records)]);
    // The write of the last record is operation 3 or 8, and its file is removed before the one of the first.
    let cases: [(&Records, usize, usize); 7] = [
        (ONE, 3, 4),
        (ONE, 4, 5),
        // Its rename, and the look after that.
        (ONE, 6, 8),
        (TWO, 8, 9),
        (TWO, 8, 10),
        (TWO, 9, 10),
        (TWO, 9, 11),
    ];
    for (records, failed, removal) in cases {
        for fault in [ErrorBefore, ErrorAfter] {
            let (fs, spool, _) = spool_with_faults(&[(failed, ErrorBefore), (removal, fault)]);
            assert!(matches!(add(&spool, records), Err(Error::Io(_))));
            assert!(is_stopped(&spool), "{failed} {removal}");
            check_starts(&fs, &either(records));
            drop(spool);
            let (spool, _) = open(&fs, PLENTY).unwrap();
            check_open(&fs, &spool, &[Disk::new()].into());
        }
    }
    for records in [ONE, TWO] {
        for removal in 0..records.len() {
            let (fs, spool) = empty_spool(PLENTY);
            let mut message = spool.message();
            for (stem, bytes) in records {
                message = add_one(message, stem, bytes).unwrap();
            }
            fs.fail(fs.operations() + removal, ErrorBefore);
            drop(message);
            assert!(is_stopped(&spool));
            check_starts(&fs, &[Disk::new()].into());
        }
    }
}

/// A creation can report an error although it was done.
#[test]
fn a_list_that_was_made_in_spite_of_an_error_does_not_block_its_name() {
    let (fs, spool, _) = spool_with_faults(&[(10, Fault::ErrorAfter)]);
    assert!(matches!(add(&spool, TWO), Err(Error::Io(_))));
    check_refused(&fs, &spool, &Disk::new());
    add(&spool, TWO).unwrap();
    assert_eq!(live(&fs), stored(TWO));
}

/// Something that is no file, under the name that the list needs. It is not the undo's to remove.
#[test]
fn a_foreign_entry_under_the_name_of_the_list_refuses_the_message() {
    let left = Disk::from([(list(&["a", "b"]).0, Node::Foreign)]);
    let fs = FakeFs::new(&left);
    let (spool, _) = open(&fs, PLENTY).unwrap();
    assert!(matches!(add(&spool, TWO), Err(Error::Io(_))));
    assert_eq!(live(&fs), left);
    assert_eq!(spool.used_bytes().unwrap(), 0);
    store(&spool, "a", b"on").unwrap();
}

/// The same operations as the store of one record before SCR-050, and the sync of `tmp` of SCR-090, seen by what a power cut at each leaves.
#[test]
fn one_record_is_stored_as_before_without_a_list() {
    const ONE: &Records = &[("a", b"on")];
    let by_hand = |fs: &FakeFs| -> Result<(), Error> {
        let record = name("a");
        for dir in Dir::ALL {
            fs.stat(dir, record.as_ref())?;
        }
        let mut file = fs.create(Dir::Tmp, record.as_str())?;
        file.write(b"on")?;
        file.sync()?;
        fs.stat(Dir::Ready, record.as_ref())?;
        fs.publish(record.as_str())?;
        fs.sync_dir(Dir::Ready)?;
        Ok(fs.sync_dir(Dir::Tmp)?)
    };
    for operation in 0..9 {
        for fault in [Fault::CrashBefore, Fault::CrashAfter] {
            let left = |act: &dyn Fn(&FakeFs, &Spool) -> Result<(), Error>| {
                let (fs, spool, _) = spool_with_faults(&[(operation, fault)]);
                assert!(act(&fs, &spool).is_err());
                fs.all_crashes()
            };
            let before = left(&|fs, _| by_hand(fs));
            assert_eq!(left(&|_, spool| add(spool, ONE)), before);
            assert_eq!(left(&|_, spool| store(spool, "a", b"on")), before);
        }
    }
    for (records, operations, syncs) in [(ONE, 9, 3), (TWO, LAST_SYNC + 1, 6), (THREE, 28, 7)] {
        let (fs, spool, start) = spool_with_faults(&[]);
        let before = fs.syncs();
        add(&spool, records).unwrap();
        assert_eq!(fs.operations() - start, operations);
        assert_eq!(fs.syncs() - before, syncs);
        assert_eq!(live(&fs), stored(records));
    }
}

/// The example of SCR-050, copied by hand.
const EXAMPLE_LIST: &[u8; 100] = b"\x56\x53\x49\x31\
    \x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\
    \xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf\
    \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\
    \xb0\xb1\xb2\xb3\xb4\xb5\xb6\xb7\xb8\xb9\xba\xbb\xbc\xbd\xbe\xbf\
    \xea\x8c\x3d\xd8\x93\xdc\xa9\xa2\x0b\xa6\xb3\x7b\x38\xd9\xdf\xc5\
    \x25\xb1\xb6\x2a\x4f\x52\xfd\x36\xad\xcc\x2d\xf0\x4f\xb8\xf5\x78";
const EXAMPLE_LIST_NAME: &str =
    "000102030405060708090a0b0c0d0e0f-a0a1a2a3-a4a5-a6a7-a8a9-aaabacadaeaf.vsi";

fn example_names() -> [Name; 2] {
    let id = |first: u8| std::array::from_fn(|at| first + u8::try_from(at).unwrap());
    [Name::of(id(0), id(0xa0)), Name::of(id(0x10), id(0xb0))]
}

#[test]
fn the_list_has_the_bytes_and_the_name_of_the_request() {
    let names = example_names();
    assert_eq!(encode_list(names.iter()), EXAMPLE_LIST);
    assert_eq!(ListName::of(names[0].clone()).as_str(), EXAMPLE_LIST_NAME);

    // And so on the disk, while a message is stored.
    let (fs, spool, start) = spool_with_faults(&[]);
    fs.fail(start + SYNC_TMP, Fault::ErrorAfter);
    let first = spool.message().create_raw(names[0].clone(), 0).unwrap();
    let second = first.finish().unwrap().create_raw(names[1].clone(), 0);
    // Without two writes, the sync of `tmp` comes two operations earlier.
    fs.fail(start + SYNC_TMP - 2, Fault::ErrorAfter);
    second.unwrap().finish().unwrap().commit().unwrap_err();
    let place = (Dir::Tmp, EXAMPLE_LIST_NAME.to_owned());
    assert_eq!(live(&fs)[&place], Node::File(EXAMPLE_LIST.to_vec()));
}

fn read(bytes: &[u8], first: &Name) -> Result<Vec<Name>, Error> {
    let len = bytes.len() as u64;
    read_list(|| Ok(bytes), len, first, &mut Budget::new(3_236))
}

fn many(count: u8) -> Vec<Name> {
    (0..count).map(|n| Name::of([n; 16], [!n; 16])).collect()
}

#[test]
fn a_list_of_2_to_100_records_comes_back() {
    for count in 0..=101 {
        let names = many(count);
        let bytes = encode_list(names.iter());
        assert_eq!(bytes.len(), 36 + 32 * usize::from(count));
        let result = read(&bytes, &Name::of([0; 16], [255; 16]));
        if (2..=100).contains(&count) {
            assert_eq!(result.unwrap(), names);
        } else {
            assert!(matches!(result, Err(Error::Damaged)), "{count}");
        }
    }
}

#[test]
fn inv_5_a_list_is_bounded_before_it_is_read() {
    struct NoRead;
    impl Read for NoRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("a byte was read");
        }
    }
    let first = name("a");
    let opened = |len, budget: &mut Budget| {
        let mut opened = false;
        let open = || {
            opened = true;
            Ok(NoRead)
        };
        let result = read_list(open, len, &first, budget).map(|_| ());
        (result.unwrap_err(), opened)
    };
    for len in [0, 3, 36, 68, 99, 101, 3_237, 3_268, u64::MAX] {
        let mut budget = Budget::new(10_000);
        assert!(
            matches!(opened(len, &mut budget), (Error::Damaged, false)),
            "{len}"
        );
        assert_eq!(budget.remaining(), 10_000);
    }
    let mut budget = Budget::new(99);
    assert!(matches!(
        opened(100, &mut budget),
        (Error::OverBudget, false)
    ));
    let mut budget = Budget::new(100);
    let names = example_names();
    read_list(|| Ok(EXAMPLE_LIST.as_slice()), 100, &names[0], &mut budget).unwrap();
    assert_eq!(budget.remaining(), 0);
    // The longest list is within the budget of a start.
    let left = Disk::from([{
        let names = many(100);
        let place = ListName::of(names[0].clone()).as_str().to_owned();
        ((Dir::Tmp, place), Node::File(encode_list(names.iter())))
    }]);
    let (_, found) = open(&FakeFs::new(&left), PLENTY).unwrap();
    assert_eq!(found, Recovered::default());
}

/// Every subset of the two records of the example, in `ready`.
fn example_subsets() -> [Disk; 4] {
    let [one, two] = example_names().map(|name| {
        let place = (Dir::Ready, name.as_str().to_owned());
        (place, Node::File(b"mail".to_vec()))
    });
    [
        Disk::from([one.clone(), two.clone()]),
        [one].into(),
        [two].into(),
        Disk::new(),
    ]
}

/// D12: nothing that may have been accepted is deleted because of such a list.
#[test]
fn fr_3_a_list_that_is_not_whole_deletes_nothing_from_ready() {
    let mut broken: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |bytes: &[u8]| broken.push((EXAMPLE_LIST_NAME.to_owned(), bytes.to_vec()));
    for len in 0..EXAMPLE_LIST.len() {
        add(&EXAMPLE_LIST[..len]);
    }
    for at in 0..EXAMPLE_LIST.len() {
        let mut bytes = EXAMPLE_LIST.to_vec();
        bytes[at] ^= 1;
        add(&bytes);
        bytes[at] ^= 0x81;
        add(&bytes);
    }
    add(&[EXAMPLE_LIST.as_slice(), b"\0"].concat());
    let [one, two] = example_names();
    add(&encode_list([&one].into_iter()));
    add(&encode_list([&one, &two].into_iter().cycle().take(101)));
    let mut other_magic = EXAMPLE_LIST[..68].to_vec();
    other_magic[3] = b'2';
    let hash = blake3::hash(&other_magic);
    add(&[other_magic.as_slice(), hash.as_bytes()].concat());
    // A whole list, but under the name of its second record.
    // The longest list with one byte more.
    let longest = encode_list([&one, &two].into_iter().cycle().take(100));
    assert_eq!(longest.len(), 3_236);
    add(&[longest.as_slice(), b"\0"].concat());
    let second = ListName::of(two).as_str().to_owned();
    broken.push((second, EXAMPLE_LIST.to_vec()));

    for (list_name, bytes) in broken {
        for records in example_subsets() {
            let mut left = records.clone();
            left.insert((Dir::Tmp, list_name.clone()), Node::File(bytes.clone()));
            let fs = FakeFs::new(&left);
            let (spool, found) = open(&fs, PLENTY).unwrap();
            let expected = Recovered {
                broken_lists: 1,
                ..Recovered::default()
            };
            assert_eq!(found, expected);
            check_open(&fs, &spool, &[records].into());
        }
    }
}

/// The listing gives the length, and the file changes before it is read.
#[test]
fn a_list_that_changes_its_length_before_it_is_read_is_not_whole() {
    let changes: [fn(&mut Vec<u8>); 4] = [
        |bytes| bytes.truncate(99),
        Vec::clear,
        |bytes| bytes.push(0),
        |bytes| bytes.extend([0; 100]),
    ];
    let records = example_subsets()[0].clone();
    let mut left = records.clone();
    left.insert(
        (Dir::Tmp, EXAMPLE_LIST_NAME.to_owned()),
        Node::File(EXAMPLE_LIST.to_vec()),
    );
    for change in changes {
        let fs = FakeFs::new(&left);
        let disk = fs.clone();
        // Two devices, the listing, its first name, the look, and then the opening of the list.
        fs.before(5, move || {
            disk.change_in(Dir::Tmp, EXAMPLE_LIST_NAME, change);
        });
        let (spool, found) = open(&fs, PLENTY).unwrap();
        assert_eq!((found.broken_lists, found.taken_back), (1, 0));
        check_open(&fs, &spool, &[records.clone()].into());
    }
}

#[test]
fn a_whole_list_takes_back_its_records_and_nothing_else() {
    let [one, two] = example_names();
    let beside = stored(&[("c", b"3")]);
    for records in example_subsets() {
        let mut left = records.clone();
        left.extend(beside.clone());
        left.insert(
            (Dir::Tmp, EXAMPLE_LIST_NAME.to_owned()),
            Node::File(EXAMPLE_LIST.to_vec()),
        );
        // The rest of a rename that was not synced.
        left.insert(
            (Dir::Tmp, two.as_str().to_owned()),
            Node::File(b"mail".to_vec()),
        );
        let fs = FakeFs::new(&left);
        let (spool, found) = open(&fs, PLENTY).unwrap();
        let expected = Recovered {
            removed: 1,
            taken_back: records.len() as u64,
            ..Recovered::default()
        };
        assert_eq!(found, expected);
        check_open(&fs, &spool, &[beside.clone()].into());
    }

    let foreign = ((Dir::Ready, one.as_str().to_owned()), Node::Foreign);
    let mut left = example_subsets()[2].clone();
    left.extend([foreign.clone()]);
    left.insert(
        (Dir::Tmp, EXAMPLE_LIST_NAME.to_owned()),
        Node::File(EXAMPLE_LIST.to_vec()),
    );
    let fs = FakeFs::new(&left);
    let (_, found) = open(&fs, PLENTY).unwrap();
    assert_eq!((found.taken_back, found.foreign), (1, 1));
    assert_eq!(live(&fs), Disk::from([foreign]));
}

#[test]
fn fr_3_a_start_that_fails_while_it_settles_a_list_is_done_again_whole() {
    let mut left = stored(TWO);
    left.extend([list(&["a", "b"])]);
    let whole = FakeFs::new(&left);
    open(&whole, PLENTY).unwrap();
    for operation in 0..whole.operations() {
        for fault in [Fault::ErrorBefore, Fault::ErrorAfter] {
            let fs = FakeFs::new(&left);
            fs.fail(operation, fault);
            assert!(open(&fs, PLENTY).is_err());
            let (spool, _) = open(&fs, PLENTY).unwrap();
            check_open(&fs, &spool, &[Disk::new()].into());
        }
    }
}

/// D16. The error carries the name for the operator, and no text of it shows the name (INV-7).
#[test]
fn fr_3_a_list_that_cannot_be_read_keeps_the_spool_closed_until_it_is_removed() {
    let mut left = stored(TWO);
    left.extend([list(&["a", "b"])]);
    let whole = FakeFs::new(&left);
    open(&whole, PLENTY).unwrap();
    let mut unreadable = 0;
    // The last two are "no room" everywhere else.
    let kinds = [
        ErrorKind::Other,
        ErrorKind::StorageFull,
        ErrorKind::QuotaExceeded,
    ];
    let operations = 0..whole.operations();
    for (operation, kind) in operations.flat_map(|at| kinds.map(|kind| (at, kind))) {
        let fs = FakeFs::new(&left);
        fs.set_error(kind);
        fs.fail(operation, Fault::ErrorBefore);
        let error = open(&fs, PLENTY).err().unwrap();
        let Error::UnreadableList { list, .. } = &error else {
            continue;
        };
        unreadable += 1;
        assert_eq!(list.for_operator_alert(), list_name("a").as_str());
        let texts = [format!("{error:?}"), format!("{list:?}"), error.to_string()];
        for text in &texts {
            assert!(!text.contains("a5a5") && !text.contains(".vsi"), "{text}");
        }
        assert_eq!(texts[1], "ListName(..)");
        assert!(texts[2].starts_with("the list of a message cannot be read: "));
        assert!(kind != ErrorKind::Other || texts[2].ends_with(": other error"));
        assert_eq!(live(&fs), left);
        // The next opening fails in the same way.
        fs.fail(fs.operations() + operation, Fault::ErrorBefore);
        let again = open(&fs, PLENTY).err();
        assert!(matches!(again, Some(Error::UnreadableList { .. })));
        assert_eq!(live(&fs), left);
        // The operator's step.
        fs.remove(Dir::Tmp, list.as_str()).unwrap();
        let (spool, _) = open(&fs, PLENTY).unwrap();
        check_open(&fs, &spool, &[stored(TWO)].into());
    }
    // The look, the opening, two reads of 50 bytes, and the read that finds the end.
    assert_eq!(unreadable, 5 * kinds.len());
}

#[test]
fn what_is_no_list_is_left_alone_and_counted() {
    let bytes = Node::File(EXAMPLE_LIST.to_vec());
    let upper = EXAMPLE_LIST_NAME.to_uppercase();
    let left = Disk::from([
        ((Dir::Tmp, "x.vsi".to_owned()), bytes.clone()),
        ((Dir::Tmp, upper), bytes.clone()),
        ((Dir::Tmp, EXAMPLE_LIST_NAME.to_owned()), Node::Foreign),
        ((Dir::Ready, EXAMPLE_LIST_NAME.to_owned()), bytes),
    ]);
    let fs = FakeFs::new(&left);
    let (spool, found) = open(&fs, PLENTY).unwrap();
    let expected = Recovered {
        foreign: 4,
        ..Recovered::default()
    };
    assert_eq!(found, expected);
    assert_eq!(live(&fs), left);
    assert_eq!(spool.used_bytes().unwrap(), 300);
    assert!(listed(&spool).is_empty());
}

/// S2: the listing skips the second list when the first one goes.
#[test]
fn fr_3_two_lists_at_one_start_are_both_settled() {
    for (absent, there) in [(["a", "b"], ["c", "d"]), (["c", "d"], ["a", "b"])] {
        let mut left: Disk = there
            .iter()
            .map(|stem| {
                let place = (Dir::Ready, name(stem).as_str().to_owned());
                (place, Node::File(b"mail".to_vec()))
            })
            .collect();
        left.extend([list(&absent), list(&there)]);
        let (_, found) = open(&FakeFs::new(&left), PLENTY).unwrap();
        assert_eq!(found.taken_back, 2);
        walk_every_start([(left, Allowed::from([Disk::new()]))].into(), check_start);
    }
}

fn header(id: u8, lens: [u32; 4]) -> VspHeader {
    VspHeader {
        delivery_id: [id; 16],
        account: [0xa5; 16],
        routing: Vec::new(),
        seal_epoch: 1,
        lens,
    }
}

/// B5.1: 512 MiB. The lengths are counted, and no such bytes are written.
#[test]
fn inv_5_the_parts_of_a_message_stay_below_its_cap() {
    const CAP: u64 = 536_870_912;
    let (fs, spool) = empty_spool(PLENTY);
    for (first, second, fits) in [
        (CAP / 2, CAP / 2, true),
        (CAP / 2, CAP / 2 + 1, false),
        (CAP, 0, true),
        (CAP, 1, false),
        (1, u64::MAX, false),
    ] {
        let first = spool.message().create_raw(name("a"), first).unwrap();
        let message = first.finish().unwrap();
        let before = fs.operations();
        let result = message.create_raw(name("b"), second).map(drop);
        if fits {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(Error::NoRoom)));
            // Only the removal of the first file.
            assert_eq!(fs.operations() - before, 1);
        }
        assert_eq!(live(&fs), Disk::new());
        assert_eq!(spool.used_bytes().unwrap(), 0);
    }
    // The largest records that there are: seven, and what is left for the eighth.
    for (eighth, fits) in [(8_388_608, true), (8_388_609, false)] {
        let mut message = spool.message();
        for stem in ["a", "b", "c", "d", "e", "f", "g"] {
            let record = message.create_raw(name(stem), 75_497_472).unwrap();
            message = record.finish().unwrap();
        }
        let before = fs.operations();
        let result = message.create_raw(name("h"), eighth).map(drop);
        // Seven removals; before them two looks and a creation if it fits, and then an eighth removal.
        assert_eq!(fs.operations() - before, if fits { 11 } else { 7 });
        assert!(matches!(
            (fits, result),
            (true, Ok(())) | (false, Err(Error::NoRoom))
        ));
        assert_eq!(live(&fs), Disk::new());
    }
    // The public call counts all four lengths.
    for (lens, fits) in [([4, 3, 2, 1], true), ([4, 3, 2, 2], false)] {
        let mut message = spool.message();
        message.sealed = CAP - 10;
        let result = message.create(&header(1, lens)).map(drop);
        assert!(matches!(
            (fits, result),
            (true, Ok(())) | (false, Err(Error::NoRoom))
        ));
    }
}

#[test]
fn inv_5_a_message_has_1_to_100_records() {
    let (fs, spool) = empty_spool(PLENTY);
    let before = fs.operations();
    assert!(matches!(spool.message().commit(), Err(Error::BadRecord)));
    assert_eq!(fs.operations(), before);
    for count in [100, 101] {
        let mut result = Ok(spool.message());
        let mut before = 0;
        for id in 0..count {
            before = fs.operations();
            result =
                result.and_then(|message| message.create(&header(id, [0; 4]))?.finish(&[0x55; 64]));
        }
        let result = result.and_then(Message::commit);
        if count == 100 {
            result.unwrap();
            assert_eq!(listed(&spool).len(), 100);
            for name in listed(&spool) {
                spool.take(&name).unwrap().remove().unwrap();
            }
        } else {
            assert!(matches!(result, Err(Error::BadRecord)));
            // Refused when it was begun: only the hundred removals.
            assert_eq!(fs.operations() - before, 100);
        }
        assert_eq!(live(&fs), Disk::new());
        assert_eq!(spool.used_bytes().unwrap(), 0);
    }
}

#[test]
fn a_failed_or_dropped_record_ends_its_message() {
    let (fs, spool) = empty_spool(PLENTY);
    let first = || {
        let writer = spool.create(&header(1, [0, 1, 0, 0])).unwrap();
        writer.write(b"x").unwrap().finish(&[0x55; 64]).unwrap()
    };
    let nothing_is_left = || {
        assert_eq!(live(&fs), Disk::new());
        assert_eq!(spool.used_bytes().unwrap(), 0);
    };
    drop(first());
    nothing_is_left();
    let second = header(2, [0, 1, 0, 0]);
    drop(first().create(&second).unwrap());
    nothing_is_left();
    let result = first().create(&second).unwrap().finish(&[0x55; 64]);
    assert!(matches!(result, Err(Error::BadRecord)));
    nothing_is_left();
    let result = first().create(&second).unwrap().write(b"xy");
    assert!(matches!(result, Err(Error::BadRecord)));
    nothing_is_left();
    // The name of the first record, and a header that no record can have.
    let result = first().create(&header(1, [0; 4]));
    assert!(matches!(result, Err(Error::NameTaken)));
    nothing_is_left();
    let result = first().create(&header(2, [u32::MAX; 4]));
    assert!(matches!(result, Err(Error::BadRecord)));
    nothing_is_left();
    let writer = first().create(&second).unwrap().write(b"y").unwrap();
    writer.commit(&[0x55; 64]).unwrap();
    for (id, part) in [(1, b"x"), (2, b"y")] {
        let taken = spool.take(&header(id, [0; 4]).name()).unwrap();
        let record = taken.check(&mut Budget::new(1000)).unwrap();
        let mut parts = [0];
        assert_eq!(record.parts().unwrap().read(&mut parts).unwrap(), 1);
        assert_eq!(&parts, part);
    }
}
