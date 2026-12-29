//! Names, the byte limit, taking, and what a start finds.

use std::thread;
use std::time::Duration;

use super::*;
use crate::fake::Fault;

/// The name of the two example files of SCR-056.
pub(super) const EXAMPLE: &str =
    "000102030405060708090a0b0c0d0e0f-a0a1a2a3-a4a5-a6a7-a8a9-aaabacadaeaf.vsp";

fn is_no_name(bad: &str) {
    assert!(matches!(Name::new(bad), Err(Error::BadName)), "{bad:?}");
}

#[test]
fn a_name_is_letters_digits_and_hyphens_before_the_ending() {
    assert_eq!(Name::new(EXAMPLE).unwrap().as_str(), EXAMPLE);
    // Good names before SCR-044.
    for bad in ["a.vsp", "0az-9.vsp", "-.vsp"] {
        is_no_name(bad);
    }
    is_no_name(&format!("{}.vsp", "a".repeat(251)));
    let too_long = format!("{}.vsp", "a".repeat(252));
    let bad = [
        "",
        ".vsp",
        "a",
        "a.vsp.vsp",
        "a.b.vsp",
        "../a.vsp",
        "a/b.vsp",
        "a\\b.vsp",
        "a\0.vsp",
        "a_b.vsp",
        "a b.vsp",
        "\u{e9}.vsp",
        "a.VSP",
        "a.vsp\n",
        &too_long,
    ];
    for bad in bad {
        is_no_name(bad);
    }
    // The same faults in a name that is right but for them. The last one keeps the length in bytes.
    for bad in [".", "/", "\\", "\0", "_", " ", "\u{e9}"] {
        is_no_name(&EXAMPLE.replacen(&"0".repeat(bad.len()), bad, 1));
    }
    is_no_name(&EXAMPLE.replacen("000", "../", 1));
    let stem = EXAMPLE.strip_suffix(".vsp").unwrap();
    for ending in ["", ".VSP", ".vsp\n", ".vsp.vsp"] {
        is_no_name(&format!("{stem}{ending}"));
    }
}

/// On a file system that ignores case, two spellings would be one file.
#[test]
fn an_upper_case_name_is_refused() {
    for bad in ["A.vsp", "aBc.vsp", "0AZ-9.vsp"] {
        is_no_name(bad);
    }
    let stem = EXAMPLE.strip_suffix(".vsp").unwrap();
    is_no_name(&format!("{}.vsp", stem.to_uppercase()));
    is_no_name(&EXAMPLE.to_uppercase());
}

#[test]
fn a_name_in_use_is_refused_in_every_directory() {
    let (fs, spool) = empty_spool(PLENTY);
    let taken = |spool: &Spool| matches!(spool.create_raw(name("a")), Err(Error::NameTaken));
    let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
    assert!(taken(&spool));
    writer.commit().unwrap();
    assert!(taken(&spool));
    let record = spool.take(&name("a")).unwrap();
    assert!(taken(&spool));
    assert_eq!(live(&fs), disk(&[(Dir::Ready, "a.vsp", b"one")]));
    record.remove().unwrap();
    store(&spool, "a", b"two").unwrap();
}

#[test]
fn a_record_is_read_as_it_was_written() {
    let (_, spool) = empty_spool(PLENTY);
    let writer = spool.create_raw(name("a")).unwrap();
    writer
        .write(b"on")
        .unwrap()
        .write(b"")
        .unwrap()
        .write(b"e")
        .unwrap()
        .commit()
        .unwrap();
    store(&spool, "empty", b"").unwrap();

    let taken = spool.take(&name("a")).unwrap();
    let mut bytes = Vec::new();
    taken.open().unwrap().read_to_end(&mut bytes).unwrap();
    assert_eq!(
        (bytes.as_slice(), taken.len(), taken.is_empty()),
        (b"one".as_slice(), 3, false)
    );
    assert!(spool.take(&name("empty")).unwrap().is_empty());
}

#[test]
fn a_record_is_taken_once_until_it_is_dropped() {
    let (_, spool) = empty_spool(PLENTY);
    assert!(matches!(spool.take(&name("a")), Err(Error::NotFound)));
    store(&spool, "a", b"one").unwrap();
    let taken = spool.take(&name("a")).unwrap();
    assert!(matches!(spool.take(&name("a")), Err(Error::NotFound)));
    assert!(listed(&spool).is_empty());
    drop(taken);
    assert_eq!(listed(&spool), [name("a")].into());
    spool.take(&name("a")).unwrap().remove().unwrap();
    assert!(matches!(spool.take(&name("a")), Err(Error::NotFound)));
}

#[test]
fn fr_3_nobody_takes_a_record_before_its_directory_is_synced() {
    let (fs, spool) = empty_spool(PLENTY);
    let writer = spool.create_raw(name("a")).unwrap().write(b"one").unwrap();
    fs.block_syncs();
    thread::scope(|scope| {
        let commit = scope.spawn(|| writer.commit());
        let blocked = fs.a_sync_is_blocked();
        let renamed = live(&fs);
        let next = fs.operations();
        let take = scope.spawn(|| spool.take(&name("a")).err());
        thread::sleep(Duration::from_millis(100));
        let after = fs.operations();
        fs.fail(next, Fault::ErrorBefore);
        // Before the first assertion: a failure must not leave the threads waiting.
        fs.let_sync_go();
        assert!(blocked, "commit did not sync the directory");
        assert_eq!(renamed, disk(&[(Dir::Ready, "a.vsp", b"one")]));
        assert_eq!(after, next, "take did not wait");
        assert!(matches!(commit.join().unwrap(), Err(Error::Io(_))));
        assert!(matches!(take.join().unwrap(), Some(Error::Stopped)));
    });
}

#[test]
fn inv_5_the_limit_holds_at_the_byte() {
    let (fs, spool) = empty_spool(5);
    assert_eq!(spool.limit_bytes(), 5);
    store(&spool, "a", b"1234").unwrap();
    let writer = spool.create_raw(name("b")).unwrap();
    assert!(matches!(writer.write(b"56"), Err(Error::NoRoom)));
    assert_eq!(spool.used_bytes().unwrap(), 4);
    store(&spool, "b", b"5").unwrap();
    assert_eq!(spool.used_bytes().unwrap(), 5);
    let writer = spool.create_raw(name("c")).unwrap();
    assert!(matches!(writer.write(b"6"), Err(Error::NoRoom)));

    // A taken record still counts; a removed one does not.
    let taken = spool.take(&name("a")).unwrap();
    assert_eq!(spool.used_bytes().unwrap(), 5);
    taken.remove().unwrap();
    assert_eq!(spool.used_bytes().unwrap(), 1);
    store(&spool, "c", b"6789").unwrap();
    assert_eq!(fs.most_bytes(), 5);
}

#[test]
fn inv_5_a_dropped_writer_gives_its_bytes_back() {
    let (fs, spool) = empty_spool(3);
    drop(spool.create_raw(name("a")).unwrap().write(b"one").unwrap());
    assert_eq!(spool.used_bytes().unwrap(), 0);
    assert_eq!(live(&fs), Disk::new());
    store(&spool, "a", b"two").unwrap();
}

#[test]
fn inv_5_a_removal_gives_its_bytes_back_only_after_its_sync() {
    let (fs, spool) = empty_spool(3);
    store(&spool, "a", b"one").unwrap();
    let taken = spool.take(&name("a")).unwrap();
    fs.block_syncs();
    thread::scope(|scope| {
        let remove = scope.spawn(|| taken.remove());
        let blocked = fs.a_sync_is_blocked();
        let used = spool.used_bytes();
        fs.let_sync_go();
        assert!(blocked, "remove did not sync the directory");
        assert_eq!(used.unwrap(), 3);
        remove.join().unwrap().unwrap();
    });
    assert_eq!(spool.used_bytes().unwrap(), 0);
}

#[test]
fn inv_5_one_of_two_writers_gets_the_last_bytes() {
    for _ in 0..200 {
        let (fs, spool) = empty_spool(3);
        let writers = ["a", "b"].map(|stem| spool.create_raw(name(stem)).unwrap());
        let start = std::sync::Barrier::new(2);
        let results = thread::scope(|scope| {
            writers
                .map(|writer| {
                    scope.spawn(|| {
                        start.wait();
                        writer.write(b"12")
                    })
                })
                .map(|writer| writer.join().unwrap())
        });
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(fs.most_bytes(), 2);
    }
}

#[test]
fn inv_5_a_spool_above_its_limit_opens_keeps_everything_and_takes_nothing_new() {
    let left = disk(&[(Dir::Ready, "a.vsp", b"one"), (Dir::Ready, "b.vsp", b"two")]);
    let (fs, spool) = check_start(
        &left,
        &Expected::from([
            (name("a"), Expect::Stored(b"one".to_vec())),
            (name("b"), Expect::Stored(b"two".to_vec())),
        ]),
        5,
    );
    assert_eq!(spool.used_bytes().unwrap(), 6);
    assert!(matches!(spool.create_raw(name("c")), Err(Error::NoRoom)));
    assert_eq!(live(&fs), left);
    spool.take(&name("a")).unwrap().remove().unwrap();
    store(&spool, "c", b"34").unwrap();
}

#[test]
fn a_start_empties_tmp_and_takes_nothing() {
    let left = disk(&[
        (Dir::Tmp, "a.vsp", b"o"),
        (Dir::Tmp, "b.vsp", b"on"),
        (Dir::Tmp, "c.vsp", b"one"),
        (Dir::Ready, "c.vsp", b"one"),
        (Dir::Ready, "d.vsp", b"4"),
    ]);
    let fs = FakeFs::new(&left);
    let (spool, found) = open(&fs, PLENTY).unwrap();
    let expected = Recovered {
        removed: 3,
        foreign: 0,
        taken_back: 0,
        broken_lists: 0,
    };
    assert_eq!(found, expected);
    assert_eq!(spool.used_bytes().unwrap(), 4);
    assert_eq!(listed(&spool), ["c", "d"].map(name).into());
}

#[test]
fn a_start_forgets_which_records_were_taken() {
    let (fs, spool) = empty_spool(PLENTY);
    store(&spool, "a", b"one").unwrap();
    // A holder that hangs, so that its mark never ends.
    std::mem::forget(spool.take(&name("a")).unwrap());
    assert!(listed(&spool).is_empty());
    drop(spool);
    let (spool, _) = open(&fs, PLENTY).unwrap();
    assert_eq!(listed(&spool), [name("a")].into());
    spool.take(&name("a")).unwrap().remove().unwrap();
}

#[test]
fn two_takers_of_one_record_at_once_get_it_once() {
    for _ in 0..200 {
        let (_, spool) = empty_spool(PLENTY);
        store(&spool, "a", b"one").unwrap();
        let start = std::sync::Barrier::new(2);
        let taken = thread::scope(|scope| {
            [(); 2]
                .map(|()| {
                    scope.spawn(|| {
                        start.wait();
                        spool.take(&name("a"))
                    })
                })
                .map(|taker| taker.join().unwrap())
        });
        assert_eq!(taken.iter().filter(|taken| taken.is_ok()).count(), 1);
    }
}

#[test]
fn a_record_costs_three_syncs_and_a_failed_delivery_none() {
    let (fs, spool) = empty_spool(PLENTY);
    let syncs = |act: &dyn Fn()| {
        let before = fs.syncs();
        act();
        fs.syncs() - before
    };
    assert_eq!(syncs(&|| store(&spool, "a", b"one").unwrap()), 3);
    let changes = live(&fs);
    assert_eq!(syncs(&|| drop(spool.take(&name("a")).unwrap())), 0);
    assert_eq!(live(&fs), changes);
    assert_eq!(
        syncs(&|| spool.take(&name("a")).unwrap().remove().unwrap()),
        1
    );
}

#[test]
fn what_is_no_record_is_left_alone() {
    let mut left = disk(&[(Dir::Tmp, "a.txt", b"12"), (Dir::Ready, "a.txt", b"345")]);
    for dir in Dir::ALL {
        left.insert((dir, name("link").as_str().to_owned()), Node::Foreign);
    }
    let fs = FakeFs::new(&left);
    let (spool, found) = open(&fs, PLENTY).unwrap();
    let expected = Recovered {
        removed: 0,
        foreign: 4,
        taken_back: 0,
        broken_lists: 0,
    };
    assert_eq!(found, expected);
    // The bytes of a regular file count, whatever its name.
    assert_eq!(spool.used_bytes().unwrap(), 5);
    assert!(listed(&spool).is_empty());
    assert!(matches!(spool.take(&name("link")), Err(Error::NotFound)));
    assert!(matches!(
        spool.create_raw(name("link")),
        Err(Error::NameTaken)
    ));
    assert_eq!(live(&fs), left);
}

#[test]
fn a_missing_directory_or_one_on_another_file_system_is_refused() {
    let left = disk(&[(Dir::Tmp, "a.vsp", b"one")]);
    for dir in Dir::ALL {
        for device in [None, Some(2)] {
            let fs = FakeFs::new(&left);
            fs.set_device(dir, device);
            assert!(matches!(open(&fs, PLENTY), Err(Error::BadDirectory)));
            assert_eq!(live(&fs), left);
        }
    }
    let fs = FakeFs::new(&left);
    for dir in Dir::ALL {
        fs.set_device(dir, None);
    }
    assert!(matches!(open(&fs, PLENTY), Err(Error::BadDirectory)));
}
