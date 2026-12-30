//! Making the store (SCR-097, test 8).

use std::collections::BTreeSet;

use super::*;
use crate::store::make::make;

const OTHER_NAME: [u8; 16] = [0xf0; 16];

fn made() -> Disk {
    disk([])
}

#[test]
fn the_store_is_made_with_its_directories_and_opens() {
    let fs = FakeFs::new(&Disk::new());
    assert!(matches!(open(&fs), Err(Error::NoStore)));
    assert_eq!(fs.live(), Disk::new());
    make(&fs, STORE_NAME).unwrap();
    assert_eq!(fs.live(), made());
    assert_eq!(fs.all_crashes(), BTreeSet::from([made()]));
    assert_eq!(open(&fs).unwrap().0.name(), STORE_NAME);
}

#[test]
fn a_directory_that_holds_anything_is_refused_and_not_changed() {
    let a = name(1, 'a');
    let journal = || file(Dir::Ready, a, Kind::Journal, &journal(a, &[]));
    let unfinished = || ((Dir::Tmp, "store".into()), Node::File(b"VOS".to_vec()));
    let note = || ((Dir::Tmp, "note".into()), Node::File(Vec::new()));
    let without_store = |mut disk: Disk| {
        disk.remove(&(Dir::Root, "store".into()));
        disk
    };
    for disk in [
        made(),
        without_store(disk([journal()])),
        without_store(disk([note()])),
        without_store(disk([unfinished(), note()])),
        without_store(disk([unfinished(), journal()])),
        disk([unfinished(), journal()]),
    ] {
        let fs = FakeFs::new(&disk);
        assert!(matches!(make(&fs, OTHER_NAME), Err(Error::NotEmpty)));
        assert_eq!(fs.live(), disk);
    }
}

/// After any fault the store opens or says why not, and a second call makes it or finds it made.
#[test]
fn fr_3_making_the_store_survives_a_fault_at_every_step() {
    for make_fs in [FakeFs::new, FakeFs::with_one_link] {
        let mut left = BTreeSet::from([Disk::new()]);
        let mut done = BTreeSet::new();
        while let Some(disk) = left.pop_first() {
            let fs = make_fs(&disk);
            // A start: without a fault, it opens a whole store and changes nothing else.
            let opened = open(&fs).map(|_| ());
            match &opened {
                Ok(()) => {}
                Err(Error::Unfinished) => {
                    assert!(disk.contains_key(&(Dir::Tmp, "store".into())));
                    assert_eq!(fs.live(), make_fs(&disk).live());
                }
                Err(Error::NoStore) => assert_eq!(fs.live(), disk),
                Err(error) => panic!("{error}"),
            }
            let fs = make_fs(&disk);
            match make(&fs, STORE_NAME) {
                Ok(()) => assert!(opened.is_err()),
                Err(Error::NotEmpty) => assert!(opened.is_ok()),
                Err(error) => panic!("{error}"),
            }
            assert_eq!(fs.live(), made());
            open(&fs).unwrap();
            for operation in 0..fs.operations() {
                for fault in Fault::ALL {
                    let fs = make_fs(&disk);
                    fs.fail(operation, fault);
                    let failed = make(&fs, STORE_NAME).is_err();
                    left.extend(fs.all_crashes().into_iter().filter(|it| !done.contains(it)));
                    // Without a power cut: what was accepted since outlives the next one.
                    if fs.crashed() || !failed {
                        continue;
                    }
                    if let Ok((store, _)) = open(&fs) {
                        take(&store, id('a')).unwrap();
                        for left in fs.all_crashes() {
                            let (store, _) = open(&make_fs(&left)).unwrap();
                            assert_eq!(store.answer(&id('a')).unwrap(), Answer::Accepted(1));
                        }
                    }
                }
            }
            done.insert(disk);
        }
    }
}
