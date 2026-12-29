#![forbid(unsafe_code)]
//! The store over the real file system, in a temporary directory under `target/`.

// Always on here. Clippy allows `unwrap` in helpers only where it sees this.
#![cfg(test)]

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use inkfold_spool::{Error, Name, Recovered, Spool};

const DIRS: [&str; 3] = ["tmp", "ready", "inflight"];

/// A new root with the three directories. The name keeps the tests apart.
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

fn name(stem: &str) -> Name {
    Name::new(&format!("{stem}.vsp")).unwrap()
}

#[test]
fn fr_3_records_are_stored_taken_dropped_removed_and_found_again() {
    let root = new_root("round");
    let (spool, found) = Spool::open(&root, 100).unwrap();
    assert_eq!(found, Recovered::default());
    for stem in ["a", "b", "c"] {
        let writer = spool.create(name(stem)).unwrap();
        writer
            .write(b"sealed ")
            .unwrap()
            .write(stem.as_bytes())
            .unwrap()
            .commit()
            .unwrap();
    }
    let mode = fs::metadata(root.join("ready/a.vsp"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    drop(spool.create(name("d")).unwrap().write(b"given up").unwrap());
    drop(spool.take(&name("a")).unwrap());
    let taken = spool.take(&name("b")).unwrap();
    assert!(root.join("inflight/b.vsp").exists());
    taken.remove().unwrap();
    assert!(!root.join("inflight/b.vsp").exists());
    assert!(matches!(spool.create(name("a")), Err(Error::NameTaken)));
    assert!(matches!(spool.take(&name("b")), Err(Error::NotFound)));

    assert!(matches!(Spool::open(&root, 100), Err(Error::Locked)));
    // A program that ends without cleaning up.
    std::mem::forget(spool.take(&name("c")).unwrap());
    std::mem::forget(spool.create(name("e")).unwrap().write(b"half").unwrap());
    drop(spool);

    let (spool, found) = Spool::open(&root, 100).unwrap();
    assert_eq!((found.removed, found.returned), (1, 1));
    assert_eq!(spool.used_bytes().unwrap(), 16);
    let mut names: Vec<Name> = spool.ready().unwrap().map(Result::unwrap).collect();
    names.sort();
    assert_eq!(names, [name("a"), name("c")]);
    let mut bytes = Vec::new();
    spool
        .take(&name("c"))
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes, b"sealed c");
    drop(spool);

    let (_, found) = Spool::open(&root, 100).unwrap();
    assert_eq!(found, Recovered::default());
}

#[test]
fn links_directories_and_other_endings_are_never_followed_or_touched() {
    let root = new_root("foreign");
    let outside = root.join("outside");
    fs::write(&outside, "not ours").unwrap();
    for dir in DIRS {
        symlink(&outside, root.join(dir).join("link.vsp")).unwrap();
        fs::create_dir(root.join(dir).join("dir.vsp")).unwrap();
        File::create(root.join(dir).join("note.txt")).unwrap();
    }
    let (spool, found) = Spool::open(&root, 100).unwrap();
    let expected = Recovered {
        foreign: 9,
        ..Recovered::default()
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
fn a_root_without_its_three_directories_is_refused_and_nothing_is_created() {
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
