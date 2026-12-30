//! What the open store gives and refuses, its limits, and the end of its files.

use std::io::ErrorKind;

use super::*;

fn limited(fs: &FakeFs, change: impl FnOnce(&mut Limits)) -> Store {
    let mut limits = PLENTY;
    change(&mut limits);
    start::start(Box::new(fs.clone()), limits, NOW).unwrap().0
}

fn ready_files(fs: &FakeFs) -> Vec<String> {
    let live = fs.live();
    let ready = live.keys().filter(|(dir, _)| *dir == Dir::Ready);
    ready.map(|(_, name)| name.clone()).collect()
}

#[test]
fn a_message_is_accepted_answered_and_ended() {
    let (fs, store) = empty();
    assert_eq!(store.name(), STORE_NAME);
    assert_eq!(store.highest().unwrap(), 0);
    assert_eq!(store.answer(&id('a')).unwrap(), Answer::Unknown);
    let syncs = fs.syncs();
    assert_eq!(take(&store, id('a')).unwrap(), 1);
    assert_eq!(fs.syncs() - syncs, 6);
    assert_eq!(store.highest().unwrap(), 1);
    assert_eq!(store.answer(&id('a')).unwrap(), Answer::Accepted(1));
    assert_eq!(store.accepted().unwrap(), [(NOW, id('a').account, 2)]);
    assert!(matches!(store.begin(&submit(id('a'))), Err(Error::Known)));

    let expected = disk([
        file(Dir::Ready, name(1, 'a'), Kind::Parcel, PARCEL),
        file(
            Dir::Ready,
            name(1, 'a'),
            Kind::Journal,
            &journal(name(1, 'a'), &[]),
        ),
    ]);
    assert_eq!(fs.live(), expected);

    let syncs = fs.syncs();
    for line in whole_life() {
        assert_eq!(
            store.unconfirmed().unwrap().count(),
            usize::from(line == Line::OutDone)
        );
        assert_eq!(store.append(&id('a'), &line).unwrap(), line);
    }
    assert_eq!(fs.syncs() - syncs, 4);
    let bytes = journal(name(1, 'a'), &whole_life());
    let (key, node) = file(Dir::Ready, name(1, 'a'), Kind::Journal, &bytes);
    assert_eq!(fs.live()[&key], node);
    // SCR-005, test 6: the recorded outcome stays, whatever the time.
    assert_eq!(
        store.answer(&id('a')).unwrap(),
        Answer::Final(End::Delivered)
    );
    assert!(matches!(
        store.append(&id('b'), &before_dot()),
        Err(Error::NotFound)
    ));
}

#[test]
fn unconfirmed_has_each_final_code_until_its_out_done() {
    let (_, store) = empty();
    for letter in ['a', 'b', 'c'] {
        take(&store, id(letter)).unwrap();
    }
    store.append(&id('a'), &ended(End::Lost)).unwrap();
    store.append(&id('c'), &both_delivered()).unwrap();
    store.append(&id('c'), &ended(End::Delivered)).unwrap();
    let codes: Vec<_> = store.unconfirmed().unwrap().map(Result::unwrap).collect();
    assert_eq!(codes, [(id('a'), End::Lost), (id('c'), End::Delivered)]);
}

/// SCR-005, test 5.
#[test]
fn one_id_under_two_accounts_is_two_submissions() {
    let (fs, store) = empty();
    let other = Id {
        account: [0xbb; 16],
        ..id('a')
    };
    take(&store, id('a')).unwrap();
    assert_eq!(store.answer(&other).unwrap(), Answer::Unknown);
    assert_eq!(take(&store, other).unwrap(), 2);
    store.append(&other, &ended(End::Lost)).unwrap();
    drop(store);
    let (store, _) = open(&fs).unwrap();
    assert_eq!(store.answer(&id('a')).unwrap(), Answer::Accepted(1));
    assert_eq!(store.answer(&other).unwrap(), Answer::Final(End::Lost));
}

#[test]
fn a_body_of_another_size_or_out_of_range_is_refused_and_leaves_nothing() {
    let (fs, store) = empty();
    let clean = |fs: &FakeFs| assert_eq!(fs.live(), disk([]));
    for size in [0, MAX_PARCEL + 1] {
        let submit = Submit {
            size,
            ..submit(id('a'))
        };
        assert!(matches!(store.begin(&submit), Err(Error::BadSubmission)));
    }
    let begin = || store.begin(&submit(id('a'))).unwrap();
    assert!(matches!(
        begin().write(b"sealed!"),
        Err(Error::BadSubmission)
    ));
    clean(&fs);
    assert!(matches!(
        begin().write(b"seale").unwrap().finish(),
        Err(Error::BadSubmission)
    ));
    clean(&fs);
    drop(begin().write(b"seale").unwrap());
    clean(&fs);
    let whole = || begin().write(PARCEL).unwrap().finish().unwrap();
    // The caller's checks, on the bytes from the disk.
    let body = whole();
    assert_eq!(read_all(body.parcel().unwrap()).unwrap(), PARCEL);
    drop(body);
    clean(&fs);
    for (recipients, key_ends) in [(0, KEY_ENDS), (101, KEY_ENDS), (1, NOW - 1)] {
        let refused = whole().commit(recipients, key_ends, NOW);
        assert!(matches!(refused, Err(Error::BadSubmission)));
        clean(&fs);
    }
    assert_eq!(whole().commit(100, NOW, NOW).unwrap(), 1);
}

#[test]
fn one_body_at_a_time_and_the_highest_number_waits_for_the_last_sync() {
    let (_, store) = empty();
    let body = store.begin(&submit(id('a'))).unwrap();
    assert!(matches!(store.begin(&submit(id('b'))), Err(Error::Busy)));
    let body = body.write(PARCEL).unwrap().finish().unwrap();
    assert!(matches!(store.begin(&submit(id('b'))), Err(Error::Busy)));
    assert_eq!(store.highest().unwrap(), 0);
    assert_eq!(body.commit(1, KEY_ENDS, NOW).unwrap(), 1);
    assert_eq!(store.highest().unwrap(), 1);
    assert_eq!(take(&store, id('b')).unwrap(), 2);
}

/// Every operation of a take, by what a failure of it does (SCR-097, section 3, "When a step fails").
/// SCR-097, section 3, steps 4 and 8: `ready` is synced before `tmp`, so a name is never safely gone from `tmp` before
/// it is safe in `ready`.
#[test]
fn the_taking_syncs_ready_before_tmp() {
    let (fs, store) = empty();
    let before = fs.operations();
    take(&store, id('a')).unwrap();
    for operation in before..fs.operations() {
        let (fs, store) = empty();
        fs.fail(operation, Fault::CrashBefore);
        take(&store, id('a')).unwrap_err();
        let left = fs.all_crashes();
        for kind in [Kind::Parcel, Kind::Journal] {
            let file = name(1, 'a').file(kind);
            let having = |dir| {
                let has = |disk: &&Disk| disk.contains_key(&(dir, file.clone()));
                left.iter().filter(has).count()
            };
            let (in_tmp, in_ready) = (having(Dir::Tmp), having(Dir::Ready));
            assert!(
                in_tmp > 0 || in_ready == 0 || in_ready == left.len(),
                "{operation} {kind:?}"
            );
        }
    }
}

#[test]
fn a_failed_step_refuses_the_message_or_stops_the_store() {
    // create, write, write, sync; look, rename, 2 syncs; create, write, sync; look, rename, 2 syncs.
    let stops_before = [6, 7, 13, 14];
    for operation in 0..15 {
        let (fs, store) = empty();
        fs.fail(fs.operations() + operation, Fault::ErrorBefore);
        assert!(take(&store, id('a')).is_err(), "{operation}");
        if stops_before.contains(&operation) {
            assert!(
                matches!(store.highest(), Err(Error::Stopped)),
                "{operation}"
            );
            assert!(matches!(take(&store, id('b')), Err(Error::Stopped)));
        } else {
            assert_eq!(fs.live(), disk([]), "{operation}");
            assert_eq!(take(&store, id('b')).unwrap(), 1, "{operation}");
        }
    }
    // A rename that was done although it failed.
    for operation in [5, 12] {
        let (fs, store) = empty();
        fs.fail(fs.operations() + operation, Fault::ErrorAfter);
        assert!(take(&store, id('a')).is_err());
        assert!(matches!(store.highest(), Err(Error::Stopped)));
    }
    // A clean-up that fails: of step 1, and of step 5.
    for (operation, clean_ups) in [(1, 2), (8, 3)] {
        for clean_up in 1..=clean_ups {
            let (fs, store) = empty();
            for at in [operation, operation + clean_up] {
                fs.fail(fs.operations() + at, Fault::ErrorBefore);
            }
            assert!(take(&store, id('a')).is_err());
            assert!(
                matches!(store.highest(), Err(Error::Stopped)),
                "{operation} {clean_up}"
            );
        }
    }
}

#[test]
fn a_full_disk_at_each_write_refuses_a_message_and_stops_at_a_line() {
    for operation in 0..15 {
        let (fs, store) = empty();
        fs.set_error(ErrorKind::StorageFull);
        fs.fail(fs.operations() + operation, Fault::ErrorBefore);
        assert!(
            matches!(take(&store, id('a')), Err(Error::NoRoom)),
            "{operation}"
        );
    }
    let (fs, store) = empty();
    take(&store, id('a')).unwrap();
    fs.set_error(ErrorKind::StorageFull);
    fs.fail(fs.operations() + 1, Fault::ErrorBefore);
    // Before the final dot, so nothing was sent.
    assert!(matches!(
        store.append(&id('a'), &before_dot()),
        Err(Error::NoRoom)
    ));
    assert!(matches!(
        store.append(&id('a'), &before_dot()),
        Err(Error::Stopped)
    ));
    drop(store);
    let (store, found) = open(&fs).unwrap();
    assert_eq!(found.waiting[0].before_dot, [] as [u8; 0]);
    store.append(&id('a'), &before_dot()).unwrap();
}

#[test]
fn a_stopped_store_gives_nothing() {
    let (fs, store) = empty();
    take(&store, id('a')).unwrap();
    let mut parcel = store.parcel(&id('a')).unwrap();
    fs.fail(fs.operations() + 2, Fault::ErrorBefore);
    assert!(store.append(&id('a'), &before_dot()).is_err());
    let stopped = [
        store.highest().err(),
        store.answer(&id('a')).err(),
        store.unconfirmed().err(),
        store.accepted().err(),
        store.begin(&submit(id('b'))).err(),
        store.append(&id('a'), &both_delivered()).err(),
        store.parcel(&id('a')).err(),
        store.remove_old(NOW).err(),
        parcel.read(&mut [0; 9]).err(),
    ];
    for error in stopped {
        assert!(matches!(error, Some(Error::Stopped)));
    }
}

#[test]
fn an_age_is_stored_and_given_back_in_whole_seconds() {
    let (fs, store) = empty();
    take(&store, id('a')).unwrap();
    // The places come back in ascending order.
    let line = Line::Fact(Fact::Attempted {
        ended: Duration::from_millis(2_500),
        results: vec![(1, Outcome::Unanswered), (0, Outcome::Deferred(Some(450)))],
    });
    let whole = attempted(
        2,
        &[(0, Outcome::Deferred(Some(450))), (1, Outcome::Unanswered)],
    );
    assert_eq!(store.append(&id('a'), &line).unwrap(), whole);
    drop(store);
    let (_, found) = open(&fs).unwrap();
    assert_eq!(Line::Fact(found.waiting[0].facts[0].clone()), whole);
}

#[test]
fn append_refuses_what_a_reader_would_call_damaged_and_writes_nothing() {
    let (fs, store) = empty();
    take(&store, id('a')).unwrap();
    let refuse = |line: &Line| {
        let before = fs.live();
        assert!(matches!(store.append(&id('a'), line), Err(Error::BadLine)));
        assert_eq!(fs.live(), before);
    };
    refuse(&Line::OutDone);
    refuse(&attempted(2, &[(2, Outcome::Delivered(250))]));
    refuse(&attempted(2, &[(0, Outcome::Delivered(99))]));
    refuse(&Line::BeforeDot(vec![2]));
    refuse(&ended(End::Delivered));
    refuse(&Line::Fact(Fact::Stored([1; 16])));
    // While a dot is open only its results are taken.
    store.append(&id('a'), &before_dot()).unwrap();
    refuse(&before_dot());
    refuse(&ended(End::Lost));
    refuse(&attempted(2, &[(0, Outcome::Delivered(250))]));
    let one_left = attempted(
        2,
        &[(0, Outcome::Delivered(250)), (1, Outcome::Failed(None))],
    );
    store.append(&id('a'), &one_left).unwrap();
    // A dot for one that takes no result: nothing could ever follow it.
    refuse(&Line::BeforeDot(vec![0]));
    refuse(&Line::BeforeDot(vec![1]));
    store.append(&id('a'), &bounce(7)).unwrap();
    store
        .append(&id('a'), &Line::Fact(Fact::Stored([7; 16])))
        .unwrap();
    store.append(&id('a'), &ended(End::Undelivered)).unwrap();
    refuse(&before_dot());
    store.append(&id('a'), &Line::OutDone).unwrap();
    refuse(&Line::OutDone);
}

#[test]
fn a_damaged_parcel_is_damaged_and_stays() {
    let parcel = |bytes: Option<&[u8]>| {
        let journal = journal(name(1, 'a'), &[before_dot()]);
        let files = [file(Dir::Ready, name(1, 'a'), Kind::Journal, &journal)];
        let bytes = bytes.map(|bytes| file(Dir::Ready, name(1, 'a'), Kind::Parcel, bytes));
        let fs = FakeFs::new(&disk(files.into_iter().chain(bytes)));
        let (store, found) = open(&fs).unwrap();
        assert_eq!(found.waiting[0].before_dot, [0, 1]);
        (fs, store)
    };
    // Its length first, so not a byte comes out.
    for bytes in [None, Some(&b"seale"[..]), Some(b"sealed!")] {
        let (_, store) = parcel(bytes);
        assert!(matches!(store.parcel(&id('a')), Err(Error::Damaged)));
    }
    let (fs, store) = parcel(Some(b"sealeD"));
    let mut reader = store.parcel(&id('a')).unwrap();
    let mut buffer = [7; 4];
    assert_eq!(reader.read(&mut buffer).unwrap(), 4);
    assert_eq!(reader.read(&mut []).unwrap(), 0);
    for _ in 0..2 {
        buffer.fill(0);
        assert!(matches!(reader.read(&mut buffer), Err(Error::Damaged)));
        assert_eq!(buffer, [0; 4]);
    }
    assert!(ready_files(&fs).contains(&name(1, 'a').file(Kind::Parcel)));
    // The open dot gets its results first, and then the message is lost.
    assert!(matches!(
        store.append(&id('a'), &ended(End::Lost)),
        Err(Error::BadLine)
    ));
    let unanswered = attempted(9, &[(0, Outcome::Unanswered), (1, Outcome::Unanswered)]);
    store.append(&id('a'), &unanswered).unwrap();
    store.append(&id('a'), &ended(End::Lost)).unwrap();
    assert_eq!(store.answer(&id('a')).unwrap(), Answer::Final(End::Lost));
}

#[test]
fn a_disk_error_at_a_parcel_says_nothing_about_it() {
    let (fs, store) = empty();
    take(&store, id('a')).unwrap();
    fs.break_file(Dir::Ready, &name(1, 'a').file(Kind::Parcel), 0);
    let read = read_all(store.parcel(&id('a')).unwrap());
    assert!(matches!(read, Err(Error::Io(_))));
    assert_eq!(store.answer(&id('a')).unwrap(), Answer::Accepted(1));
}

#[test]
fn each_limit_refuses_a_new_submission_one_below_and_takes_it_at_the_limit() {
    type Set = fn(&mut Limits, u64);
    let head = 162;
    let line = 257;
    // With one message that has one line, and one that has ended.
    let limits: [(Set, u64); 5] = [
        (|limits, to| limits.parcel_bytes = to, 18),
        (|limits, to| limits.account_parcel_bytes = to, 18),
        (|limits, to| limits.account_journals = to, 2),
        (|limits, to| limits.journal_bytes = to, 3 * head + 5 * line),
        (|limits, to| limits.entries = to, 9),
    ];
    for (at, (set, enough)) in limits.into_iter().enumerate() {
        let (fs, store) = empty();
        take(&store, id('a')).unwrap();
        store.append(&id('a'), &before_dot()).unwrap();
        take(&store, id('b')).unwrap();
        for line in whole_life() {
            store.append(&id('b'), &line).unwrap();
        }
        drop(store);
        // The start removes the parcel of the one that has ended.
        let enough = if at < 2 { enough - 6 } else { enough };
        let below = limited(&fs, |limits| set(limits, enough - 1));
        assert!(matches!(take(&below, id('c')), Err(Error::NoRoom)), "{at}");
        // Nothing else is refused.
        below.append(&id('a'), &both_delivered()).unwrap();
        drop(below);
        let line = if at == 3 { line } else { 0 };
        let store = limited(&fs, |limits| set(limits, enough + line));
        assert_eq!(take(&store, id('c')).unwrap(), 3, "{at}");
    }
}

#[test]
fn the_limits_of_an_account_are_its_own() {
    let (fs, store) = empty();
    take(&store, id('a')).unwrap();
    drop(store);
    let store = limited(&fs, |limits| {
        limits.account_parcel_bytes = 6;
        limits.account_journals = 1;
    });
    assert!(matches!(take(&store, id('b')), Err(Error::NoRoom)));
    let other = Id {
        account: [0xbb; 16],
        ..id('b')
    };
    take(&store, other).unwrap();
}

#[test]
fn a_foreign_entry_in_tmp_counts_for_the_limit_of_entries() {
    let fs = FakeFs::new(&disk([((Dir::Tmp, "note".into()), Node::Foreign)]));
    let store = limited(&fs, |limits| limits.entries = 3);
    assert!(matches!(take(&store, id('a')), Err(Error::NoRoom)));
    drop(store);
    take(&limited(&fs, |limits| limits.entries = 4), id('a')).unwrap();
}

/// A journal with this many lines of a clock that was set back.
fn long_journal(lines: usize) -> FakeFs {
    let clock = Line::Fact(Fact::ClockSetBack(Duration::ZERO));
    let mut bytes = head(name(1, 'a')).encode();
    for _ in 0..lines {
        let before = *bytes.last_chunk().unwrap();
        bytes.extend(clock.encode(&before).unwrap());
    }
    FakeFs::new(&disk([
        file(Dir::Ready, name(1, 'a'), Kind::Journal, &bytes),
        file(Dir::Ready, name(1, 'a'), Kind::Parcel, PARCEL),
    ]))
}

#[test]
fn the_last_three_places_are_kept_for_a_result_the_end_and_out_done() {
    let clock = Line::Fact(Fact::ClockSetBack(Duration::ZERO));
    let later = attempted(
        2,
        &[(0, Outcome::Deferred(None)), (1, Outcome::Deferred(None))],
    );
    for (lines, limit) in [(16_380, MAX_LINES), (6, 10), (16_380, u32::MAX)] {
        let fs = long_journal(lines);
        let store = limited(&fs, |limits| limits.lines = limit);
        let append = |line: &Line| store.append(&id('a'), line);
        append(&before_dot()).unwrap();
        // Three places are left.
        append(&later).unwrap();
        for line in [&clock, &before_dot(), &bounce(7), &later] {
            assert!(matches!(append(line), Err(Error::JournalFull)));
        }
        append(&ended(End::Lost)).unwrap();
        append(&Line::OutDone).unwrap();
        drop(store);
        let (store, found) = open(&fs).unwrap();
        assert_eq!(found.marked, 0);
        assert_eq!(store.answer(&id('a')).unwrap(), Answer::Final(End::Lost));
    }
    // Four places are left, and the message ends without a last result.
    let store = limited(&long_journal(16_381), |_| ());
    assert!(matches!(
        store.append(&id('a'), &before_dot()),
        Err(Error::JournalFull)
    ));
    store.append(&id('a'), &ended(End::Lost)).unwrap();
    // A journal that is past the caller's value already can still end, also behind an open dot.
    let fs = long_journal(5);
    let (store, _) = open(&fs).unwrap();
    store.append(&id('a'), &before_dot()).unwrap();
    drop(store);
    let store = limited(&fs, |limits| limits.lines = 2);
    store.append(&id('a'), &later).unwrap();
    assert!(matches!(
        store.append(&id('a'), &later),
        Err(Error::JournalFull)
    ));
    store.append(&id('a'), &ended(End::Lost)).unwrap();
    store.append(&id('a'), &Line::OutDone).unwrap();
}

#[test]
fn a_parcel_goes_after_its_end_and_a_journal_when_all_its_times_are_over() {
    let (fs, store) = empty();
    take(&store, id('a')).unwrap();
    store.remove_old(NOW + 100 * DAY).unwrap();
    assert_eq!(ready_files(&fs).len(), 2);
    let [dot, results, end, out_done] = <[Line; 4]>::try_from(whole_life()).ok().unwrap();
    for line in [dot, results, end] {
        store.append(&id('a'), &line).unwrap();
    }
    let journal = [name(1, 'a').file(Kind::Journal)];
    store.remove_old(NOW).unwrap();
    assert_eq!(ready_files(&fs), journal);
    // No `OutDone` yet.
    take(&store, id('b')).unwrap();
    store.remove_old(KEY_ENDS).unwrap();
    assert_eq!(ready_files(&fs).len(), 3);
    store.append(&id('a'), &out_done).unwrap();
    // The key has not ended.
    store.remove_old(KEY_ENDS - 1).unwrap();
    assert_eq!(ready_files(&fs).len(), 3);
    store.remove_old(KEY_ENDS).unwrap();
    assert_eq!(store.answer(&id('a')).unwrap(), Answer::Unknown);
    assert_eq!(ready_files(&fs).len(), 2);
    // The highest number stays past every date.
    for line in whole_life() {
        store.append(&id('b'), &line).unwrap();
    }
    store.remove_old(u64::MAX).unwrap();
    assert_eq!(ready_files(&fs), [name(2, 'b').file(Kind::Journal)]);
    drop(store);
    assert_eq!(open(&fs).unwrap().0.highest().unwrap(), 2);
}

#[test]
fn a_journal_stays_two_days_also_when_its_key_ends_sooner() {
    let (fs, store) = empty();
    let body = store
        .begin(&submit(id('a')))
        .unwrap()
        .write(PARCEL)
        .unwrap();
    body.finish().unwrap().commit(2, NOW + 1, NOW).unwrap();
    for line in whole_life() {
        store.append(&id('a'), &line).unwrap();
    }
    take(&store, id('b')).unwrap();
    store.remove_old(NOW + 2 * DAY - 1).unwrap();
    assert_eq!(ready_files(&fs).len(), 3);
    store.remove_old(NOW + 2 * DAY).unwrap();
    assert_eq!(ready_files(&fs).len(), 2);
}

#[test]
fn a_removal_that_fails_stops_the_store() {
    for operation in 0..4 {
        let (fs, store) = empty();
        take(&store, id('a')).unwrap();
        for line in whole_life() {
            store.append(&id('a'), &line).unwrap();
        }
        take(&store, id('b')).unwrap();
        fs.fail(fs.operations() + operation, Fault::ErrorBefore);
        assert!(store.remove_old(KEY_ENDS).is_err());
        assert!(matches!(store.highest(), Err(Error::Stopped)));
    }
}

/// INV-7. The ids are a marker that is easy to find in a text.
#[test]
fn inv_7_no_error_and_no_debug_text_has_an_id() {
    let marker = [0xab; 16];
    let id = Id {
        submission: marker,
        account: marker,
    };
    let name = FileName { number: 1, id };
    let head = Head {
        key_id: [0xab; 32],
        ..head(name)
    };
    let stored = StoredFile {
        name,
        kind: Kind::Journal,
    };
    let reserved = Fact::Reserved {
        id: marker,
        report: Report::Bounce(vec![1]),
    };
    let found = Found {
        waiting: vec![Waiting {
            head: head.clone(),
            facts: vec![reserved.clone()],
            before_dot: Vec::new(),
        }],
        ..Found::default()
    };
    let error = || std::io::Error::other("bad sector");
    let mut texts = vec![
        format!("{id:?} {name:?} {head:?} {stored:?} {found:?}"),
        format!(
            "{:?} {:?}",
            Line::Fact(reserved),
            Line::Fact(Fact::Stored(marker))
        ),
    ];
    let errors = [
        Error::NewerFile(stored),
        Error::Unreadable {
            file: stored,
            error: error(),
        },
        Error::Io(error()),
        Error::Known,
    ];
    texts.extend(errors.iter().map(|error| format!("{error} {error:?}")));
    for text in texts {
        let text = text.to_lowercase();
        assert!(!text.contains("abab") && !text.contains("171"), "{text}");
    }
    // The one way out, for the operator.
    assert_eq!(stored.for_operator_alert(), name.file(Kind::Journal));
    assert_eq!(stored.submission(), name);
}

/// SCR-005, test 13, for the store: an address cannot get in, because no public function takes a text.
#[test]
fn inv_7_no_public_function_takes_a_text() {
    let sources = [
        include_str!("../mod.rs"),
        include_str!("../budget.rs"),
        include_str!("../error.rs"),
        include_str!("../journal.rs"),
        include_str!("../make.rs"),
        include_str!("../name.rs"),
        include_str!("../start.rs"),
        include_str!("../take.rs"),
    ];
    let mut functions = 0;
    for source in sources {
        for function in source.split("pub fn ").skip(1) {
            let arguments = function.split("->").next().unwrap();
            let arguments = arguments.split(" {").next().unwrap();
            for text in ["str", "String", "OsStr", "Cow", "char"] {
                assert!(!arguments.contains(text), "{arguments}");
            }
            functions += 1;
        }
    }
    assert!(functions > 15);
}
