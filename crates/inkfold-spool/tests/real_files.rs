#![forbid(unsafe_code)]
//! The store over the real file system, in a temporary directory under `target/`.

// Always on here. Clippy allows `unwrap` in helpers only where it sees this.
#![cfg(test)]

use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use inkfold_spool::{Budget, Error, Name, Record, Recovered, Spool, VspHeader};

const DIRS: [&str; 2] = ["tmp", "ready"];

/// A new root with the two directories. The name keeps the tests apart.
fn new_root(test: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    if root.exists() {
        fs::remove_dir_all(&root).unwrap();
    }
    for dir in DIRS {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    root
}

/// The header of a record that a short name stands for, with parts of this length in all.
fn header(stem: &str, parts: usize) -> VspHeader {
    let mut delivery_id = [0; 16];
    delivery_id[..stem.len()].copy_from_slice(stem.as_bytes());
    VspHeader {
        delivery_id,
        account: [0xa5; 16],
        routing: b"route".to_vec(),
        seal_epoch: 1,
        lens: [0, parts.try_into().unwrap(), 0, 0],
    }
}

fn name(stem: &str) -> Name {
    header(stem, 0).name()
}

fn sent(record: &Record<'_>) -> Vec<u8> {
    let mut parts = record.parts().unwrap();
    let mut bytes = Vec::new();
    let mut buffer = [0; 5];
    loop {
        match parts.read(&mut buffer).unwrap() {
            0 => return bytes,
            read => bytes.extend(&buffer[..read]),
        }
    }
}

/// The bytes of a file beside its parts: 4 + 2 + 53 + 5 before them, and the signature and the trailer.
const AROUND: u64 = 160;

#[test]
fn fr_3_records_are_stored_taken_dropped_removed_and_found_again() {
    let root = new_root("round");
    let limit = 5 * (AROUND + 8);
    let (spool, found) = Spool::open(&root, limit).unwrap();
    assert_eq!(found, Recovered::default());
    for stem in ["a", "b", "c"] {
        let writer = spool.message().create(&header(stem, 8)).unwrap();
        writer
            .write(b"sealed ")
            .unwrap()
            .write(stem.as_bytes())
            .unwrap()
            .finish(&[0x55; 64])
            .unwrap()
            .commit()
            .unwrap();
    }
    let mode = fs::metadata(root.join("ready").join(name("a").as_str()))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    drop(
        spool
            .message()
            .create(&header("d", 8))
            .unwrap()
            .write(b"given up")
            .unwrap(),
    );
    drop(spool.take(&name("a")).unwrap());
    let taken = spool.take(&name("b")).unwrap();
    let place = root.join("ready").join(name("b").as_str());
    assert!(place.exists());
    taken.remove().unwrap();
    assert!(!place.exists());
    assert!(matches!(
        spool.message().create(&header("a", 8)),
        Err(Error::NameTaken)
    ));
    assert!(matches!(spool.take(&name("b")), Err(Error::NotFound)));

    assert!(matches!(Spool::open(&root, limit), Err(Error::Locked)));
    // A program that ends without cleaning up.
    std::mem::forget(spool.take(&name("c")).unwrap());
    std::mem::forget(
        spool
            .message()
            .create(&header("e", 8))
            .unwrap()
            .write(b"half")
            .unwrap(),
    );
    drop(spool);

    let (spool, found) = Spool::open(&root, limit).unwrap();
    assert_eq!(found.removed, 1);
    assert_eq!(spool.used_bytes().unwrap(), 2 * (AROUND + 8));
    let mut names: Vec<Name> = spool.ready().unwrap().map(Result::unwrap).collect();
    names.sort();
    assert_eq!(names, [name("a"), name("c")]);
    let taken = spool.take(&name("c")).unwrap();
    let record = taken.check(&mut Budget::new(1000)).unwrap();
    assert_eq!(*record.header(), header("c", 8));
    assert_eq!(sent(&record), b"sealed c");
    drop(record);
    drop(taken);
    drop(spool);

    let (_, found) = Spool::open(&root, limit).unwrap();
    assert_eq!(found, Recovered::default());
}

#[test]
fn fr_3_a_message_is_stored_whole_and_a_list_that_was_left_is_settled() {
    let root = new_root("message");
    let (spool, _) = Spool::open(&root, 1000).unwrap();
    let store = || {
        let mut message = spool.message();
        for stem in ["a", "b"] {
            let record = message.create(&header(stem, 8)).unwrap();
            let record = record.write(b"sealed ").unwrap();
            message = record
                .write(stem.as_bytes())
                .unwrap()
                .finish(&[0x55; 64])
                .unwrap();
        }
        message
    };
    drop(store());
    let files = |dir: &str| root.join(dir).read_dir().unwrap().count();
    assert_eq!((files("tmp"), files("ready")), (0, 0));
    store().commit().unwrap();
    assert_eq!((files("tmp"), files("ready")), (0, 2));
    drop(spool);

    let (spool, found) = Spool::open(&root, 1000).unwrap();
    assert_eq!(found, Recovered::default());
    assert_eq!(spool.used_bytes().unwrap(), 2 * (AROUND + 8));
    for stem in ["a", "b"] {
        let taken = spool.take(&name(stem)).unwrap();
        let record = taken.check(&mut Budget::new(1000)).unwrap();
        assert_eq!(sent(&record), [b"sealed ", stem.as_bytes()].concat());
    }
    drop(spool);

    // What a power cut before the removal of the list leaves.
    let ids = |stem| [header(stem, 0).delivery_id, header(stem, 0).account].concat();
    let mut list = [b"VSI1".to_vec(), ids("a"), ids("b")].concat();
    list.extend(blake3::hash(&list).as_bytes());
    let place = name("a").as_str().replace(".vsp", ".vsi");
    fs::write(root.join("tmp").join(place), list).unwrap();
    let (spool, found) = Spool::open(&root, 1000).unwrap();
    let expected = Recovered {
        taken_back: 2,
        ..Recovered::default()
    };
    assert_eq!(found, expected);
    assert_eq!((files("tmp"), files("ready")), (0, 0));
    assert_eq!(spool.used_bytes().unwrap(), 0);
}

#[test]
fn links_directories_and_other_endings_are_never_followed_or_touched() {
    let root = new_root("foreign");
    let outside = root.join("outside");
    fs::write(&outside, "not ours").unwrap();
    for dir in DIRS {
        symlink(&outside, root.join(dir).join(name("link").as_str())).unwrap();
        fs::create_dir(root.join(dir).join(name("dir").as_str())).unwrap();
        File::create(root.join(dir).join("note.txt")).unwrap();
    }
    let (spool, found) = Spool::open(&root, 100).unwrap();
    let expected = Recovered {
        removed: 0,
        foreign: 6,
        taken_back: 0,
        broken_lists: 0,
    };
    assert_eq!(found, expected);
    assert_eq!(spool.used_bytes().unwrap(), 0);
    assert!(matches!(spool.take(&name("link")), Err(Error::NotFound)));
    assert_eq!(fs::read(&outside).unwrap(), b"not ours");
    for dir in DIRS {
        assert_eq!(root.join(dir).read_dir().unwrap().count(), 3);
    }
}

#[test]
fn a_root_without_its_two_directories_is_refused_and_nothing_is_created() {
    let root = new_root("incomplete");
    for dir in DIRS {
        let place = root.join(dir);
        let refused = || assert!(matches!(Spool::open(&root, 100), Err(Error::BadDirectory)));
        fs::remove_dir(&place).unwrap();
        refused();
        assert!(!place.exists());
        File::create(&place).unwrap();
        refused();
        fs::remove_file(&place).unwrap();
        // A link to a directory is a link.
        symlink(&root, &place).unwrap();
        refused();
        fs::remove_file(&place).unwrap();
        fs::create_dir(&place).unwrap();
    }
    assert!(matches!(
        Spool::open(&root.join("missing"), 100),
        Err(Error::Io(_))
    ));

    let file = root.join("file");
    File::create(&file).unwrap();
    assert!(matches!(Spool::open(&file, 100), Err(Error::Io(_))));
}

/// Every kind of refusal on a real file, and none of them touches it.
#[test]
fn fr_3_a_damaged_file_is_refused_and_kept() {
    let root = new_root("damaged");
    let (spool, _) = Spool::open(&root, 1000).unwrap();
    let writer = spool.message().create(&header("a", 8)).unwrap();
    let message = writer
        .write(b"sealed a")
        .unwrap()
        .finish(&[0x55; 64])
        .unwrap();
    message.commit().unwrap();
    let place = root.join("ready").join(name("a").as_str());
    let whole = fs::read(&place).unwrap();
    assert_eq!(whole.len() as u64, AROUND + 8);
    let check = |bytes: &[u8]| {
        fs::write(&place, bytes).unwrap();
        let taken = spool.take(&name("a")).unwrap();
        let result = taken.check(&mut Budget::new(1000)).map(|_| ());
        assert_eq!(fs::read(&place).unwrap(), bytes);
        result
    };
    let with = |at: usize| {
        let mut bytes = whole.clone();
        bytes[at] ^= 0xff;
        bytes
    };
    assert!(matches!(check(&with(6)), Err(Error::UnknownVersion)));
    assert!(matches!(check(&with(66)), Err(Error::Damaged)));
    assert!(matches!(check(&whole[..100]), Err(Error::Damaged)));
    assert!(matches!(check(&[]), Err(Error::Damaged)));
    check(&whole).unwrap();

    // Damage that comes after the check.
    let taken = spool.take(&name("a")).unwrap();
    let record = taken.check(&mut Budget::new(1000)).unwrap();
    fs::write(&place, with(66)).unwrap();
    let mut parts = record.parts().unwrap();
    assert!(matches!(parts.read(&mut [0; 64]), Err(Error::Damaged)));
    assert!(place.exists());
}

/// A caller that sends from task to task holds the record and its parts apart from the `Taken` (card T15d2).
#[test]
fn a_record_and_its_parts_outlive_their_taken() {
    let root = new_root("outlive");
    let (spool, _) = Spool::open(&root, 1000).unwrap();
    let writer = spool.message().create(&header("a", 8)).unwrap();
    let message = writer.write(b"sealed a").unwrap().finish(&[0x55; 64]);
    message.unwrap().commit().unwrap();

    let taken = spool.take(&name("a")).unwrap();
    let record = taken.check(&mut Budget::new(1000)).unwrap();
    let mut parts = record.parts().unwrap();
    let mut first = [0; 3];
    assert_eq!(parts.read(&mut first).unwrap(), 3);
    drop(taken);
    assert_eq!(sent(&record), b"sealed a");
    drop(record);
    let mut rest = [0; 9];
    assert_eq!(parts.read(&mut rest).unwrap(), 5);
    assert_eq!([&first[..], &rest[..5]].concat(), b"sealed a");
    // Its mark has ended with it.
    assert!(spool.take(&name("a")).is_ok());
}

#[test]
fn a_name_gives_its_ids_back() {
    let ids: [u8; 32] = std::array::from_fn(|at| u8::try_from(at).unwrap().wrapping_mul(9) ^ 0xf0);
    let (delivery_id, account) = ids.split_at(16);
    let name = Name::of(delivery_id.try_into().unwrap(), account.try_into().unwrap());
    assert_eq!(name.ids(), ids);
}
