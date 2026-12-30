#![forbid(unsafe_code)]
//! The store over the real file system, in a temporary directory under `target/`.

// Always on here. Clippy allows `unwrap` in helpers only where it sees this.
#![cfg(test)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use inkfold_mta::queue::{End, Fact, Outcome};
use inkfold_mta::store::{Answer, Error, Id, Limits, Line, Store, Submit, create, mark};

const NOW: u64 = 1_798_761_600;
const DAY: u64 = 86_400;
const NAME: [u8; 16] = [7; 16];
const LIMITS: Limits = Limits {
    parcel_bytes: 1_000,
    account_parcel_bytes: 1_000,
    account_journals: 10,
    journal_bytes: 100_000,
    entries: 30,
    lines: 100,
};

/// A new and empty root. The name keeps the tests apart.
fn new_root(test: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    if root.exists() {
        fs::remove_dir_all(&root).unwrap();
    }
    fs::create_dir_all(&root).unwrap();
    root
}

fn id(byte: u8) -> Id {
    Id {
        submission: [byte; 16],
        account: [0xa5; 16],
    }
}

fn take(store: &Store, byte: u8) -> u64 {
    let submit = Submit {
        id: id(byte),
        key_id: [1; 32],
        size: 6,
    };
    let writer = store.begin(&submit).unwrap().write(b"sea").unwrap();
    let body = writer.write(b"led").unwrap().finish().unwrap();
    body.commit(1, NOW + DAY, NOW).unwrap()
}

fn files(root: &Path, dir: &str) -> Vec<PathBuf> {
    let entries = fs::read_dir(root.join(dir)).unwrap();
    let mut files: Vec<_> = entries.map(|entry| entry.unwrap().path()).collect();
    files.sort();
    files
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn fr_3_messages_are_taken_ended_found_again_and_removed() {
    let root = new_root("life");
    assert!(matches!(
        Store::open(&root, LIMITS, NOW),
        Err(Error::NoStore)
    ));
    create(&root, NAME).unwrap();
    assert!(matches!(create(&root, NAME), Err(Error::NotEmpty)));
    let (store, _) = Store::open(&root, LIMITS, NOW).unwrap();
    assert!(matches!(
        Store::open(&root, LIMITS, NOW),
        Err(Error::Locked)
    ));
    assert!(matches!(create(&root, NAME), Err(Error::Locked)));
    assert_eq!(store.name(), NAME);
    assert_eq!((take(&store, 1), take(&store, 2)), (1, 2));
    let stored = files(&root, "ready");
    assert_eq!(stored.len(), 4);
    assert!(stored.iter().all(|file| mode(file) == 0o600));
    assert!(
        ["tmp", "ready"]
            .iter()
            .all(|dir| mode(&root.join(dir)) == 0o700)
    );

    let delivered = Fact::Attempted {
        ended: Duration::from_secs(3),
        results: vec![(0, Outcome::Delivered(250))],
    };
    for line in [
        Line::BeforeDot(vec![0]),
        Line::Fact(delivered),
        Line::Fact(Fact::Ended(End::Delivered)),
        Line::OutDone,
    ] {
        store.append(&id(1), &line).unwrap();
    }
    store.append(&id(2), &Line::BeforeDot(vec![0])).unwrap();
    drop(store);

    // A torn line at the end of the second journal.
    let journal = files(&root, "ready").remove(2);
    let whole = fs::read(&journal).unwrap();
    let mut file = OpenOptions::new().append(true).open(&journal).unwrap();
    file.write_all(&[1; 100]).unwrap();
    drop(file);
    let (store, found) = Store::open(&root, LIMITS, NOW).unwrap();
    assert_eq!((found.cut, found.parcels_removed, found.marked), (1, 1, 0));
    assert_eq!(fs::read(&journal).unwrap(), whole);
    assert_eq!(found.waiting[0].before_dot, [0]);
    assert_eq!(store.answer(&id(1)).unwrap(), Answer::Final(End::Delivered));
    assert_eq!(store.answer(&id(2)).unwrap(), Answer::Accepted(2));
    let mut parcel = store.parcel(&id(2)).unwrap();
    let mut buffer = [0; 9];
    assert_eq!(parcel.read(&mut buffer).unwrap(), 6);
    assert_eq!(buffer[..6], *b"sealed");
    drop(parcel);
    store.remove_old(NOW + 2 * DAY).unwrap();
    assert_eq!(files(&root, "ready").len(), 2);
    drop(store);

    // Opened again, nothing is left to do.
    let (_, found) = Store::open(&root, LIMITS, NOW).unwrap();
    assert_eq!((found.cut, found.removed, found.parcels_removed), (0, 0, 0));
}

#[test]
fn a_damaged_journal_a_link_and_an_unknown_version_on_real_files() {
    let root = new_root("damage");
    create(&root, NAME).unwrap();
    let (store, _) = Store::open(&root, LIMITS, NOW).unwrap();
    take(&store, 1);
    take(&store, 2);
    drop(store);
    let journal = files(&root, "ready").remove(0);
    let whole = fs::read(&journal).unwrap();

    // A link is never followed, also under a name of the store.
    let link = journal.with_extension("vol");
    symlink(&journal, &link).unwrap();
    assert!(matches!(
        Store::open(&root, LIMITS, NOW),
        Err(Error::BadEntry)
    ));
    fs::remove_file(link).unwrap();

    let mut newer = whole.clone();
    newer[4] = 2;
    fs::write(&journal, &newer).unwrap();
    let Err(Error::NewerFile(file)) = Store::open(&root, LIMITS, NOW) else {
        panic!("the store opened");
    };
    assert_eq!(
        journal.file_name().unwrap().to_str(),
        Some(&*file.for_operator_alert())
    );
    mark(&root, &file.submission(), NOW).unwrap();
    let (store, _) = Store::open(&root, LIMITS, NOW).unwrap();
    assert_eq!(store.answer(&id(1)).unwrap(), Answer::Final(End::Lost));
    assert_eq!(store.answer(&id(2)).unwrap(), Answer::Accepted(2));
    assert_eq!(fs::read(&journal).unwrap(), newer);
}
