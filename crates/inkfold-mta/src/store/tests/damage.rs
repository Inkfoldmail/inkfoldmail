//! What a start does with damage, with files that were never accepted, and with names it does not know; and the
//! operator's mark.

use std::collections::BTreeSet;

use super::*;
use crate::store::start::mark_by_hand;

/// That of [`id`].
const ACCOUNT: [u8; 16] = 0xa0a1_a2a3_a4a5_a6a7_a8a9_aaab_acad_aeaf_u128.to_be_bytes();

const A: FileName = FileName {
    number: 1,
    id: Id {
        submission: [b'a'; 16],
        account: ACCOUNT,
    },
};

fn parcel(name: FileName) -> ((Dir, String), Node) {
    file(Dir::Ready, name, Kind::Parcel, PARCEL)
}

fn ready_journal(name: FileName, lines: &[Line]) -> ((Dir, String), Node) {
    file(Dir::Ready, name, Kind::Journal, &journal(name, lines))
}

/// A journal with this byte changed.
fn broken(name: FileName, lines: &[Line], at: usize) -> ((Dir, String), Node) {
    let mut bytes = journal(name, lines);
    bytes[at] ^= 1;
    file(Dir::Ready, name, Kind::Journal, &bytes)
}

fn ready_mark(name: FileName, found: u64) -> ((Dir, String), Node) {
    file(Dir::Ready, name, Kind::Mark, &encode_mark(found))
}

/// Opens the store and expects it to stay closed with every file as it was.
fn closed(fs: &FakeFs) -> Error {
    let before = fs.live();
    let error = open(fs).err().unwrap();
    assert_eq!(fs.live(), before);
    error
}

/// SCR-005, test 15.
#[test]
fn a_damaged_journal_gets_a_mark_and_its_answer_is_lost() {
    for at in [0, 5, 100, 161, 162, 200, 400] {
        let fs = FakeFs::new(&disk([
            parcel(A),
            broken(A, &[before_dot(), both_delivered()], at),
            ready_journal(name(2, 'b'), &[]),
            parcel(name(2, 'b')),
        ]));
        let (store, found) = open(&fs).unwrap();
        assert_eq!((found.marked, found.bad_last_lines), (1, 0), "{at}");
        assert_eq!(store.answer(&A.id).unwrap(), Answer::Final(End::Lost));
        assert_eq!(store.answer(&id('b')).unwrap(), Answer::Accepted(2));
        assert_eq!(store.highest().unwrap(), 2);
        // The journal stays as it is, the parcel goes.
        let live = fs.live();
        let (key, node) = broken(A, &[before_dot(), both_delivered()], at);
        assert_eq!(live[&key], node);
        assert!(!live.contains_key(&parcel(A).0));
        assert_eq!(live[&ready_mark(A, NOW).0], ready_mark(A, NOW).1);
        // Nothing is appended to it: `OutDone` is kept in memory.
        assert!(matches!(
            store.append(&A.id, &before_dot()),
            Err(Error::BadLine)
        ));
        assert_eq!(store.unconfirmed().unwrap().count(), 1);
        store.append(&A.id, &Line::OutDone).unwrap();
        assert!(matches!(
            store.append(&A.id, &Line::OutDone),
            Err(Error::BadLine)
        ));
        assert_eq!(store.unconfirmed().unwrap().count(), 0);
        assert_eq!(fs.live(), live);
        // The daily count has only the journals that can be read.
        assert_eq!(store.accepted().unwrap().len(), 1);
    }
}

#[test]
fn a_bad_last_line_is_counted_by_itself_and_a_torn_one_is_cut() {
    let lines = [before_dot(), both_delivered()];
    let fs = FakeFs::new(&disk([broken(A, &lines, 162 + 257 + 3)]));
    let (_, found) = open(&fs).unwrap();
    assert_eq!((found.marked, found.bad_last_lines, found.cut), (1, 1, 0));

    let whole = journal(A, &lines);
    for len in 162..whole.len() {
        let fs = FakeFs::new(&disk([
            file(Dir::Ready, A, Kind::Journal, &whole[..len]),
            parcel(A),
        ]));
        let (store, found) = open(&fs).unwrap();
        let kept = (len - 162) / 257;
        assert_eq!(
            (found.marked, found.cut),
            (0, u64::from((len - 162) % 257 > 0))
        );
        assert_eq!(lines_on(&fs.live(), A.id).unwrap(), lines[..kept]);
        assert_eq!(found.waiting[0].before_dot.is_empty(), kept == 0);
        assert_eq!(
            fs.live()[&ready_journal(A, &[]).0],
            ready_journal(A, &lines[..kept]).1
        );
        // The next line is whole behind it.
        store.append(&A.id, &lines[kept]).unwrap();
    }
}

/// `Lost` is said once, and a start after any fault never takes it back.
#[test]
fn fr_3_lost_is_never_taken_back() {
    let damaged = |name| broken(name, &[], 60);
    let zero_mark = file(Dir::Ready, A, Kind::Mark, b"");
    let disks = [
        // Damage that is found now.
        (
            disk([
                damaged(A),
                parcel(A),
                ready_journal(name(2, 'b'), &[]),
                parcel(name(2, 'b')),
            ]),
            false,
        ),
        // A journal that is gone (O10).
        (
            disk([
                parcel(A),
                ready_journal(name(2, 'b'), &[]),
                parcel(name(2, 'b')),
            ]),
            false,
        ),
        // A mark that is damaged itself: `Lost` was said, and the journal reads well.
        (disk([ready_journal(A, &[]), zero_mark]), true),
        // A mark under both names.
        (
            disk([
                ready_journal(A, &[]),
                ready_mark(A, NOW),
                file(Dir::Tmp, A, Kind::Mark, &encode_mark(NOW)),
            ]),
            true,
        ),
    ];
    for make in [FakeFs::new, FakeFs::with_one_link] {
        for (disk, was_said) in &disks {
            // Each disk with whether `Lost` was said on the way to it.
            let mut left = BTreeSet::from([(disk.clone(), *was_said)]);
            let mut done = BTreeSet::new();
            while let Some((disk, was_said)) = left.pop_first() {
                let fs = make(&disk);
                let (store, _) = open(&fs).unwrap();
                assert_eq!(
                    store.answer(&A.id).unwrap(),
                    Answer::Final(End::Lost),
                    "{was_said}"
                );
                drop(store);
                let mut next: Vec<(Disk, bool)> = fs
                    .all_crashes()
                    .into_iter()
                    .map(|disk| (disk, true))
                    .collect();
                for operation in 0..make(&disk).operations_of_a_start() {
                    for fault in Fault::ALL {
                        let fs = make(&disk);
                        fs.fail(operation, fault);
                        assert!(open(&fs).is_err());
                        next.extend(fs.all_crashes().into_iter().map(|disk| (disk, was_said)));
                    }
                }
                done.insert((disk, was_said));
                left.extend(next.into_iter().filter(|next| !done.contains(next)));
            }
        }
    }
}

impl FakeFs {
    fn operations_of_a_start(&self) -> usize {
        open(self).unwrap();
        self.operations()
    }
}

/// SCR-097, test 5.
#[test]
fn the_date_of_damage_does_not_move_and_the_files_wait_for_out_done() {
    let fs = FakeFs::new(&disk([
        broken(A, &[], 60),
        ready_journal(name(2, 'b'), &[]),
    ]));
    drop(open(&fs).unwrap());
    let has_files = |fs: &FakeFs| {
        let live = fs.live();
        let there = |file: ((Dir, String), Node)| live.contains_key(&file.0);
        (there(ready_journal(A, &[])), there(ready_mark(A, 0)))
    };
    for (days, seconds) in [(20, 0), (21, 0), (30, 0)] {
        let now = NOW + days * DAY + seconds;
        let (store, found) = open_at(&fs, now).unwrap();
        assert_eq!((found.marked, found.marks_replaced), (0, 0));
        assert_eq!(fs.live()[&ready_mark(A, 0).0], ready_mark(A, NOW).1);
        // No `OutDone` since this start.
        store.remove_old(now).unwrap();
        assert_eq!(has_files(&fs), (true, true));
    }
    let (store, _) = open(&fs).unwrap();
    store.append(&A.id, &Line::OutDone).unwrap();
    store.remove_old(NOW + 21 * DAY - 1).unwrap();
    assert_eq!(has_files(&fs), (true, true));
    store.remove_old(NOW + 21 * DAY).unwrap();
    assert_eq!(has_files(&fs), (false, false));
    assert_eq!(store.answer(&A.id).unwrap(), Answer::Unknown);
}

#[test]
fn a_damaged_journal_goes_before_its_mark() {
    let start = [
        broken(A, &[], 60),
        ready_mark(A, NOW),
        ready_journal(name(2, 'b'), &[]),
    ];
    for operation in 0..5 {
        for fault in Fault::ALL {
            let fs = FakeFs::new(&disk(start.clone()));
            let (store, _) = open(&fs).unwrap();
            store.append(&A.id, &Line::OutDone).unwrap();
            fs.fail(fs.operations() + operation, fault);
            drop(store.remove_old(NOW + 21 * DAY));
            for left in fs.all_crashes() {
                let journal = left.contains_key(&start[0].0);
                assert!(
                    !journal || left.contains_key(&start[1].0),
                    "{operation} {fault:?}"
                );
            }
        }
    }
}

#[test]
fn an_empty_damaged_journal_goes_with_its_mark() {
    let empty = file(Dir::Ready, A, Kind::Journal, b"");
    let good = ready_journal(name(2, 'b'), &[]);
    let fs = FakeFs::new(&disk([empty, good.clone()]));
    let (store, found) = open(&fs).unwrap();
    assert_eq!(found.marked, 1);
    store.append(&A.id, &Line::OutDone).unwrap();
    let later = NOW + 21 * DAY;
    store.remove_old(later).unwrap();
    drop(store);
    assert_eq!(fs.live(), disk([good]));
    let (store, found) = open_at(&fs, later).unwrap();
    assert_eq!(found.marked, 0);
    assert_eq!(store.answer(&A.id).unwrap(), Answer::Unknown);
}

#[test]
fn a_mark_with_the_highest_number_stays_and_its_number_is_not_used_again() {
    let fs = FakeFs::new(&disk([ready_mark(name(7, 'a'), 0)]));
    let (store, _) = open(&fs).unwrap();
    assert_eq!(store.answer(&id('a')).unwrap(), Answer::Final(End::Lost));
    assert_eq!(store.highest().unwrap(), 7);
    store.append(&id('a'), &Line::OutDone).unwrap();
    store.remove_old(u64::MAX).unwrap();
    assert_eq!(store.highest().unwrap(), 7);
    assert_eq!(take(&store, id('b')).unwrap(), 8);
    store.remove_old(u64::MAX).unwrap();
    assert_eq!(store.answer(&id('a')).unwrap(), Answer::Unknown);
}

#[test]
fn a_mark_of_every_length_decides_and_the_journal_is_not_read_again() {
    let whole = [&encode_mark(NOW - 5)[..], &[0]].concat();
    for len in 0..=46 {
        let fs = FakeFs::new(&disk([
            ready_journal(A, &[]),
            file(Dir::Ready, A, Kind::Mark, &whole[..len]),
            parcel(A),
        ]));
        // Not even a disk error in the journal matters.
        fs.break_file(Dir::Ready, &A.file(Kind::Journal), 0);
        let (store, found) = open(&fs).unwrap();
        assert_eq!(found.marks_replaced, u64::from(len != 45), "{len}");
        assert_eq!(store.answer(&A.id).unwrap(), Answer::Final(End::Lost));
        // A parcel goes too when its journal has only the mark.
        assert_eq!(found.parcels_removed, 1);
        let found = if len == 45 { NOW - 5 } else { NOW };
        assert_eq!(fs.live()[&ready_mark(A, 0).0], ready_mark(A, found).1);
    }
}

#[test]
fn a_parcel_without_a_journal_is_lost_below_a_known_number_and_deleted_above_all() {
    let b = name(2, 'b');
    for other in [ready_journal(b, &[]), ready_mark(b, NOW)] {
        let fs = FakeFs::new(&disk([parcel(A), other.clone(), parcel(name(3, 'c'))]));
        let (store, found) = open(&fs).unwrap();
        assert_eq!((found.journals_gone, found.parcels_removed), (1, 2));
        assert_eq!(store.answer(&A.id).unwrap(), Answer::Final(End::Lost));
        assert_eq!(store.answer(&id('c')).unwrap(), Answer::Unknown);
        assert_eq!(store.highest().unwrap(), 2);
        assert_eq!(fs.live(), disk([ready_mark(A, NOW), other]));
    }
}

#[test]
fn a_listing_that_misses_a_journal_deletes_no_parcel() {
    for kind in [Kind::Journal, Kind::Mark] {
        let journal = match kind {
            Kind::Mark => ready_mark(A, NOW),
            _ => ready_journal(A, &[]),
        };
        let fs = FakeFs::new(&disk([parcel(A), journal]));
        fs.hide_from_listings(&A.file(kind));
        let before = fs.live();
        assert!(matches!(open(&fs), Err(Error::Io(_))));
        assert_eq!(fs.live(), before);
    }
}

#[test]
fn what_is_still_in_tmp_was_never_accepted() {
    let tmp = |kind, bytes: &[u8]| file(Dir::Tmp, A, kind, bytes);
    let head = journal(A, &[]);
    let start = [
        ready_journal(A, &[]),
        parcel(A),
        tmp(Kind::Journal, &head),
        tmp(Kind::Parcel, PARCEL),
        file(Dir::Tmp, name(9, 'c'), Kind::Mark, b"half"),
        ((Dir::Tmp, "note".into()), Node::File(b"by hand".to_vec())),
        ((Dir::Tmp, name(8, 'd').file(Kind::Parcel)), Node::Foreign),
    ];
    let fs = FakeFs::new(&disk(start.clone()));
    let (store, found) = open(&fs).unwrap();
    assert_eq!((found.removed, found.foreign), (3, 2));
    assert_eq!(store.answer(&A.id).unwrap(), Answer::Unknown);
    assert_eq!(store.highest().unwrap(), 0);
    assert_eq!(fs.live(), disk(start[5..].to_vec()));
}

#[test]
fn a_name_that_cannot_be_there_keeps_the_store_closed() {
    let entry = |name: &str, node| ((Dir::Ready, name.to_owned()), node);
    let other_id = FileName {
        number: 1,
        id: id('b'),
    };
    let other_number = FileName {
        number: 2,
        id: A.id,
    };
    let bad = [
        vec![entry("note", Node::File(Vec::new()))],
        vec![entry("store", Node::File(encode_store(STORE_NAME)))],
        // No regular file.
        vec![entry(&A.file(Kind::Journal), Node::Foreign)],
        // Two ids with one number, and one id with two numbers.
        vec![ready_journal(A, &[]), ready_journal(other_id, &[])],
        vec![ready_journal(A, &[]), parcel(other_id)],
        vec![ready_journal(A, &[]), ready_mark(other_number, NOW)],
    ];
    for bad in bad {
        let half = file(Dir::Tmp, name(9, 'c'), Kind::Parcel, b"half");
        let fs = FakeFs::new(&disk(bad.into_iter().chain([half])));
        assert!(matches!(closed(&fs), Error::BadEntry));
    }
}

#[test]
fn the_directories_the_store_file_and_the_bound_are_checked_before_a_change() {
    let half = || file(Dir::Tmp, A, Kind::Parcel, b"half");
    let good = disk([half(), broken(name(2, 'b'), &[], 60)]);
    let without = |name: &str| {
        let mut disk = good.clone();
        disk.remove(&(Dir::Root, name.to_owned()));
        FakeFs::new(&disk)
    };
    let with_store = |node| {
        let mut disk = good.clone();
        disk.insert((Dir::Root, "store".into()), node);
        FakeFs::new(&disk)
    };
    assert!(matches!(closed(&without("store")), Error::NoStore));
    assert!(matches!(closed(&without("ready")), Error::BadDirectory));
    assert!(matches!(open(&without("tmp")), Err(Error::BadDirectory)));
    let fs = FakeFs::new(&good);
    fs.set_device(Dir::Ready, 2);
    assert!(matches!(closed(&fs), Error::BadDirectory));

    let store = encode_store(STORE_NAME);
    assert!(matches!(
        closed(&with_store(Node::Foreign)),
        Error::DamagedStore
    ));
    assert!(matches!(
        closed(&with_store(Node::File(store[..52].to_vec()))),
        Error::DamagedStore
    ));
    let changed = |at: usize| {
        let mut bytes = store.clone();
        bytes[at] ^= 1;
        with_store(Node::File(bytes))
    };
    assert!(matches!(closed(&changed(10)), Error::DamagedStore));
    assert!(matches!(closed(&changed(4)), Error::NewerStore));

    // Two entries, in both directories together.
    let open_with = |entries| {
        let fs = FakeFs::new(&good);
        let limits = Limits { entries, ..PLENTY };
        let result = start::start(Box::new(fs.clone()), limits, NOW).map(|_| ());
        (result, fs.live() == good)
    };
    assert!(matches!(open_with(1), (Err(Error::TooManyEntries), true)));
    assert!(matches!(open_with(2), (Ok(()), false)));
    // A directory that cannot be listed: stat, stat, open, 2 reads, 2 devices, and then the lists.
    let fs = FakeFs::new(&good);
    fs.fail(7, Fault::ErrorBefore);
    assert!(matches!(closed(&fs), Error::Io(_)));
}

/// The fifth byte of a file is its version.
fn newer(entry: ((Dir, String), Node)) -> ((Dir, String), Node) {
    let (key, Node::File(mut bytes)) = entry else {
        panic!("no file");
    };
    bytes[4] = 2;
    (key, Node::File(bytes))
}

#[test]
fn an_unknown_version_or_a_disk_error_keeps_the_store_closed_until_the_operator_gives_the_file_up()
{
    let b = name(2, 'b');
    let half = || file(Dir::Tmp, name(9, 'c'), Kind::Parcel, b"half");
    let others = || [ready_journal(b, &[before_dot()]), parcel(b), half()];
    let good = [ready_journal(A, &[]), ready_mark(A, NOW - 9)];
    for (at, kind) in [Kind::Journal, Kind::Mark].into_iter().enumerate() {
        // The other version, and an error in step 3.
        for is_newer in [true, false] {
            let entry = good[at].clone();
            let entry = if is_newer { newer(entry) } else { entry };
            let fs = FakeFs::new(&disk(others().into_iter().chain([entry.clone()])));
            if !is_newer {
                fs.break_file(Dir::Ready, &A.file(kind), 0);
            }
            let (Error::NewerFile(named) | Error::Unreadable { file: named, .. }) = closed(&fs)
            else {
                panic!("another error");
            };
            assert_eq!(named, StoredFile { name: A, kind });
            mark_by_hand(&fs, &named.submission(), NOW).unwrap();
            // Only the mark of this submission is new.
            let mut expected = disk(others().into_iter().chain([entry]));
            expected.extend([ready_mark(A, NOW)]);
            assert_eq!(fs.live(), expected);
            // And it is on the disk, in one place, before any start.
            assert_eq!(fs.all_crashes(), BTreeSet::from([expected]));
            let (store, found) = open(&fs).unwrap();
            assert_eq!(store.answer(&A.id).unwrap(), Answer::Final(End::Lost));
            assert_eq!(found.waiting.len(), 1);
            assert_eq!(store.answer(&b.id).unwrap(), Answer::Accepted(2));
        }
    }
    // An error that shows only in step 5. By then `tmp` is clean, and nothing that was accepted has changed.
    let fs = FakeFs::new(&disk(others().into_iter().chain([ready_journal(A, &[])])));
    fs.break_file(Dir::Ready, &A.file(Kind::Journal), 90);
    assert!(matches!(open(&fs), Err(Error::Unreadable { .. })));
    let [journal, parcel, _] = others();
    assert_eq!(fs.live(), disk([journal, parcel, ready_journal(A, &[])]));
    mark_by_hand(&fs, &A, NOW).unwrap();
    assert!(open(&fs).is_ok());
}

#[test]
fn the_operators_mark_refuses_what_needs_none() {
    let b = name(2, 'b');
    let torn = [&journal(b, &[])[..], b"torn"].concat();
    let fs = FakeFs::new(&disk([
        ready_journal(A, &[]),
        file(Dir::Ready, b, Kind::Journal, &torn),
        ready_mark(name(3, 'c'), NOW - 9),
        parcel(name(4, 'd')),
    ]));
    let before = fs.live();
    let refused = |name: &FileName| {
        let error = mark_by_hand(&fs, name, NOW).unwrap_err();
        assert_eq!(fs.live(), before);
        error
    };
    assert!(matches!(refused(&A), Error::NotDamaged));
    assert!(matches!(refused(&b), Error::NotDamaged));
    // The date of a mark that reads well does not move.
    assert!(matches!(refused(&name(3, 'c')), Error::NotDamaged));
    assert!(matches!(refused(&name(4, 'd')), Error::NotFound));
    // The right id with a wrong number.
    assert!(matches!(refused(&name(9, 'a')), Error::NotFound));

    // The store has to be one.
    let mut disk = disk([newer(ready_journal(A, &[]))]);
    let store = disk.remove(&(Dir::Root, "store".into())).unwrap();
    let fs = FakeFs::new(&disk);
    assert!(matches!(mark_by_hand(&fs, &A, NOW), Err(Error::NoStore)));
    disk.insert((Dir::Tmp, "store".into()), store.clone());
    disk.insert((Dir::Root, "store".into()), store);
    let fs = FakeFs::new(&disk);
    assert!(matches!(mark_by_hand(&fs, &A, NOW), Err(Error::Unfinished)));
    assert_eq!(fs.live(), disk);
}

#[test]
fn the_operators_mark_refuses_when_the_disk_cannot_say_what_is_there() {
    let start = disk([newer(ready_journal(A, &[])), newer(ready_mark(A, NOW))]);
    let wrong = name(9, 'z');
    let fs = FakeFs::new(&start);
    assert!(matches!(
        mark_by_hand(&fs, &wrong, NOW),
        Err(Error::NotFound)
    ));
    // The last two operations are the looks for the mark and for the journal.
    let looks = fs.operations();
    let refused = |operation, name| {
        let fs = FakeFs::new(&start);
        fs.fail(operation, Fault::ErrorBefore);
        let error = mark_by_hand(&fs, name, NOW).err();
        assert!(matches!(error, Some(Error::Io(_))), "{operation} {error:?}");
        assert_eq!(fs.live(), start);
    };
    for operation in looks - 2..looks {
        refused(operation, &wrong);
        refused(operation, &A);
    }
}

#[test]
fn an_operators_mark_that_is_broken_off_can_be_made_again() {
    let start = disk([newer(ready_journal(A, &[])), newer(ready_mark(A, NOW))]);
    let fs = FakeFs::new(&start);
    mark_by_hand(&fs, &A, NOW).unwrap();
    for operation in 0..fs.operations() {
        for fault in Fault::ALL {
            let fs = FakeFs::new(&start);
            fs.fail(operation, fault);
            // Some looks may fail: a file that cannot be read is what the call is for.
            drop(mark_by_hand(&fs, &A, NOW));
            for left in fs.all_crashes() {
                let fs = FakeFs::new(&left);
                match mark_by_hand(&fs, &A, NOW) {
                    Ok(()) | Err(Error::NotDamaged) => {}
                    Err(error) => panic!("{operation} {fault:?}: {error}"),
                }
                let (store, _) = open(&fs).unwrap();
                assert_eq!(store.answer(&A.id).unwrap(), Answer::Final(End::Lost));
            }
        }
    }
}

/// SCR-097, test 9, "And this order".
#[test]
fn a_journal_under_both_names_with_another_version_is_taken_back_and_no_number_is_used_twice() {
    let both = |mark: Option<_>| {
        let journal = newer(ready_journal(A, &[]));
        let in_tmp = ((Dir::Tmp, journal.0.1.clone()), journal.1.clone());
        disk([journal, in_tmp, parcel(A)].into_iter().chain(mark))
    };
    for make in [FakeFs::new, FakeFs::with_one_link] {
        let fs = make(&both(None));
        assert!(matches!(mark_by_hand(&fs, &A, NOW), Err(Error::NotDamaged)));
        let (store, _) = open(&fs).unwrap();
        assert_eq!(store.answer(&A.id).unwrap(), Answer::Unknown);
        assert_eq!(take(&store, id('b')).unwrap(), 1);
        drop(store);
        assert_eq!(
            open(&fs).unwrap().0.answer(&id('b')).unwrap(),
            Answer::Accepted(1)
        );

        let fs = make(&both(Some(ready_mark(A, NOW))));
        let (store, _) = open(&fs).unwrap();
        assert_eq!(fs.live(), disk([ready_mark(A, NOW)]));
        assert_eq!(store.highest().unwrap(), 1);
        assert_eq!(take(&store, id('b')).unwrap(), 2);
        drop(store);
        assert_eq!(
            open(&fs).unwrap().0.answer(&A.id).unwrap(),
            Answer::Final(End::Lost)
        );
    }
}

/// SCR-097, test 10.
#[test]
fn a_line_whose_sync_failed_is_said_only_after_the_journals_own_sync() {
    let life = whole_life();
    let failed_at_the_end = || {
        let (fs, store) = empty();
        take(&store, id('a')).unwrap();
        store.append(&id('a'), &life[0]).unwrap();
        store.append(&id('a'), &life[1]).unwrap();
        // open, write, sync.
        fs.fail(fs.operations() + 2, Fault::ErrorBefore);
        assert!(store.append(&id('a'), &life[2]).is_err());
        drop(store);
        fs
    };
    // The line is whole, but a power cut can still take it away.
    let fs = failed_at_the_end();
    let lines = |disk: &Disk| lines_on(disk, id('a')).unwrap().len();
    assert!(fs.all_crashes().iter().any(|left| lines(left) == 2));
    let (store, _) = open(&fs).unwrap();
    assert_eq!(
        store.answer(&id('a')).unwrap(),
        Answer::Final(End::Delivered)
    );
    assert!(fs.all_crashes().iter().all(|left| lines(left) == 3));

    // The start removes the parcel only behind that sync, or the message could be neither sent nor ended.
    let operations = failed_at_the_end().operations_of_a_start();
    for operation in failed_at_the_end().operations()..operations {
        let fs = failed_at_the_end();
        fs.fail(operation, Fault::CrashAfter);
        assert!(open(&fs).is_err());
        for left in fs.all_crashes() {
            assert!(
                lines(&left) == 3 || left.contains_key(&parcel(A).0),
                "{operation}"
            );
        }
    }

    // Without a parcel the start itself syncs no ended journal: the answer does. If that fails, nothing is said.
    let ended = journal(A, &life[..3]);
    let start = disk([file(Dir::Ready, A, Kind::Journal, &ended)]);
    for ask in [
        (|store| store.answer(&A.id).err()) as fn(&Store) -> Option<Error>,
        |store| store.unconfirmed().unwrap().next()?.err(),
    ] {
        let fs = FakeFs::new(&start);
        let (store, _) = open(&fs).unwrap();
        let syncs = fs.syncs();
        fs.fail(fs.operations() + 1, Fault::ErrorBefore);
        assert!(matches!(ask(&store), Some(Error::Io(_))));
        assert!(matches!(ask_highest(&store), Err(Error::Stopped)));
        assert_eq!(fs.syncs(), syncs);
        // Once after each start.
        let (store, _) = open(&fs).unwrap();
        let syncs = fs.syncs();
        assert!(ask(&store).is_none());
        assert!(ask(&store).is_none());
        assert_eq!(fs.syncs() - syncs, 1);
    }
    // What has not ended is synced before the start gives it out.
    let fs = FakeFs::new(&disk([ready_journal(A, &life[..1]), parcel(A)]));
    let (store, _) = open(&fs).unwrap();
    // The three directories and the journal.
    assert_eq!(fs.syncs(), 4);
    store.answer(&A.id).unwrap();
    assert_eq!(fs.syncs(), 4);
}

fn ask_highest(store: &Store) -> Result<u64, Error> {
    store.highest()
}
