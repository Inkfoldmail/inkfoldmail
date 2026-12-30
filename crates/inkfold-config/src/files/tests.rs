//! On real files. A crash is this test program once more, which ends itself in the middle of a start.

use std::cell::Cell;
use std::os::unix::fs::{PermissionsExt, chown, symlink};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;
use crate::testing::{head, owner_key, signed};

/// An id that this build takes: a test install's, or a real one.
fn install_id() -> [u8; 16] {
    let mut id = [0xa5; 16];
    if TEST_MARKER.is_some() {
        id[..12].fill(0);
    }
    id
}

/// A configuration of `version`. Two of one version differ in `accounts`.
fn config(version: u64, accounts: u32) -> Vec<u8> {
    signed(&format!(
        "{}accounts = {accounts}\n",
        head(version, install_id())
    ))
}

/// The mark of a file that nobody has seen here.
fn mark(version: u64) -> Vec<u8> {
    [&version.to_be_bytes()[..], &[0xee; 32]].concat()
}

/// The mark of `file`, worked out here.
fn mark_of(version: u64, file: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    [&version.to_be_bytes()[..], &sha2::Sha256::digest(file)].concat()
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A host in a directory of its own: `etc` for the shared files and `own` for the mark. Removed at the end.
struct Place(PathBuf);

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

impl Place {
    /// With the file of version 9 and the mark of version 7.
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("t27c2-{}-{number}", std::process::id());
        let place = Self(std::env::temp_dir().join(name));
        fs::create_dir(&place.0).unwrap();
        fs::create_dir(place.0.join("etc")).unwrap();
        set_mode(&place.0.join("etc"), 0o755);
        fs::create_dir(place.0.join("own")).unwrap();
        set_mode(&place.0.join("own"), 0o700);
        place.write("etc/config", &config(9, 25));
        place.write("etc/owner-key", &owner_key());
        place.write("etc/install-id", &install_id());
        place.write("own/config-mark", &mark(7));
        place
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        fs::write(self.0.join(name), bytes).unwrap();
        set_mode(&self.0.join(name), 0o644);
    }

    fn host(&self) -> Host {
        let user = fs::metadata(&self.0).unwrap().uid();
        Host {
            shared: self.0.join("etc"),
            root: user,
            own: self.0.join("own"),
            user,
        }
    }

    /// A start that takes the accounts.
    fn start(&self) -> Result<u8, Error> {
        self.host().installed(Verified::accounts, File::sync_all)
    }

    fn mark(&self) -> Vec<u8> {
        fs::read(self.0.join("own/config-mark")).unwrap()
    }

    /// The names in the directory of the mark.
    fn names(&self) -> Vec<String> {
        let entries = fs::read_dir(self.0.join("own")).unwrap();
        let mut names: Vec<_> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// The start is refused, and the mark is as it was.
    fn refuses(&self, kind: Error, what: &str) {
        let before = self.mark();
        assert_eq!(self.start(), Err(kind), "{what}");
        assert_eq!(self.mark(), before, "{what}");
    }
}

#[test]
fn inv_8_a_higher_version_raises_the_mark_and_then_a_lower_one_is_older() {
    let place = Place::new();
    let nine = config(9, 25);
    // While `take` runs the old mark is still there, and so it would be if `take` failed.
    let taken = place.host().installed(
        |verified| {
            assert_eq!(place.mark(), mark(7));
            verified.accounts()
        },
        File::sync_all,
    );
    assert_eq!(taken, Ok(25));
    assert_eq!(place.mark(), mark_of(9, &nine));
    assert_eq!(place.names(), ["config-mark"]);
    let written = fs::metadata(place.0.join("own/config-mark")).unwrap();
    assert_eq!(written.mode() & 0o777, 0o600);

    // Above the first mark, below the one of now.
    place.write("etc/config", &config(8, 25));
    place.refuses(Error::Older, "8");
    place.write("etc/config", &config(9, 26));
    place.refuses(Error::Replaced, "another 9");

    place.write("etc/config", &nine);
    assert_eq!(place.start(), Ok(25));
    let now = fs::metadata(place.0.join("own/config-mark")).unwrap();
    assert_eq!(
        (now.ino(), now.mtime_nsec()),
        (written.ino(), written.mtime_nsec())
    );
}

/// The new file is whole and synced before it takes the place of the mark, and then the directory is synced.
#[test]
fn inv_8_the_mark_is_synced_before_and_after_it_is_renamed() {
    let place = Place::new();
    let new = mark_of(9, &config(9, 25));
    let calls = Cell::new(0);
    let taken = place.host().installed(Verified::accounts, |synced: &File| {
        calls.set(calls.get() + 1);
        let found = synced.metadata()?;
        if calls.get() == 1 {
            let path = place.0.join("own/config-mark.new");
            assert!(is_same(&found, &fs::symlink_metadata(&path)?));
            assert_eq!((fs::read(path)?, place.mark()), (new.clone(), mark(7)));
        } else {
            assert!(is_same(&found, &fs::symlink_metadata(place.0.join("own"))?));
            assert_eq!(
                (place.mark(), place.names()),
                (new.clone(), vec!["config-mark".into()])
            );
        }
        Ok(())
    });
    assert_eq!((taken, calls.get()), (Ok(25), 2));
}

#[test]
fn inv_8_an_equal_mark_needs_no_lock_and_writes_nothing() {
    let place = Place::new();
    let equal = mark_of(9, &config(9, 25));
    place.write("own/config-mark", &equal);
    let held = File::open(place.0.join("own")).unwrap();
    held.try_lock().unwrap();
    // The start before may have ended between the rename and the sync of the directory, so that one is made up for.
    let mut calls = 0;
    let taken = place.host().installed(Verified::accounts, |synced: &File| {
        calls += 1;
        let own = fs::symlink_metadata(place.0.join("own"))?;
        assert!(is_same(&synced.metadata()?, &own));
        Ok(())
    });
    assert_eq!((taken, calls), (Ok(25), 1));
    let failed = |_: &File| Err(ErrorKind::Other.into());
    let taken = place.host().installed(Verified::accounts, failed);
    assert_eq!(taken, Err(Error::MarkWrite));
    assert_eq!((place.mark(), place.names().len()), (equal, 1));
}

/// SCR-033's rows 4 to 15, as far as each can fail here.
#[test]
fn inv_8_a_file_that_is_refused_leaves_the_mark_as_it_was() {
    let other_build = if TEST_MARKER.is_some() {
        [0xa5; 16]
    } else {
        [0; 16]
    };
    let mut unsigned = config(9, 25);
    unsigned[0] ^= 1;
    let mut other_install = install_id();
    other_install[15] ^= 1;
    let good = head(9, install_id());
    let cases: [(&str, Vec<u8>, Error); 13] = [
        ("etc/install-id", other_build.into(), Error::Install),
        ("etc/config", vec![0; 64], Error::Size),
        ("etc/config", signed(&"#".repeat(65_473)), Error::Size),
        ("etc/owner-key", owner_key()[1..].into(), Error::Key),
        (
            "etc/owner-key",
            [&owner_key()[..], &[0]].concat(),
            Error::Key,
        ),
        ("etc/config", unsigned, Error::Signature),
        ("etc/config", signed("= ="), Error::Shape),
        ("etc/config", signed("a.b.c.d.e = 1"), Error::Budget),
        ("etc/config", signed(&head(0, install_id())), Error::Version),
        (
            "etc/config",
            signed(&head(9, other_install)),
            Error::Install,
        ),
        ("etc/config", config(6, 25), Error::Older),
        ("etc/config", config(7, 25), Error::Replaced),
        (
            "etc/config",
            signed(&format!("{good}accounts = 0")),
            Error::Value,
        ),
    ];
    for (name, bytes, kind) in cases {
        let place = Place::new();
        place.write(name, &bytes);
        place.refuses(kind, &format!("{name}: {kind:?}"));
        assert_eq!(place.names(), ["config-mark"]);
    }
    for wrong in [&mark(7)[1..], &[&mark(7)[..], &[0]].concat(), &mark(0)] {
        let place = Place::new();
        place.write("own/config-mark", wrong);
        place.refuses(Error::Mark, "a mark that is none");
    }
}

#[test]
fn inv_8_a_table_that_the_program_needs_and_a_bad_value_that_it_does_not_ask_for() {
    let place = Place::new();
    let edge = place
        .host()
        .installed(|v| v.edge().cloned().map(|_| ()), File::sync_all);
    assert_eq!((edge, place.mark()), (Err(Error::Value), mark(7)));

    let bad = signed(&format!("{}accounts = 0", head(9, install_id())));
    place.write("etc/config", &bad);
    let nothing = place.host().installed(|_| Ok(()), File::sync_all);
    assert_eq!((nothing, place.mark()), (Err(Error::Value), mark(7)));
}

/// Tells a child where to work and at which step to end, as `<step>:<directory>`.
const CHILD: &str = "T27C2_CRASH";

/// A kill proves nothing about a power cut: what the process wrote reaches the disk all the same. The order of the syncs
/// is the test above.
#[test]
fn inv_8_a_crash_at_each_step_leaves_the_old_mark_or_the_new_one() {
    const SIGABRT: i32 = 6;
    if let Ok(value) = std::env::var(CHILD) {
        let (step, path) = value.split_once(':').unwrap();
        // Not dropped: the parent removes it.
        let place = std::mem::ManuallyDrop::new(Place(path.into()));
        let end_at = |here: &str| {
            if step == here {
                std::process::abort();
            }
        };
        let mut calls = 0;
        let taken = place.host().installed(
            |verified| {
                end_at("before the write");
                verified.accounts()
            },
            |file: &File| {
                calls += 1;
                end_at(["", "after the write", "after the rename"][calls]);
                file.sync_all()?;
                end_at(["", "after the sync", "after the last sync"][calls]);
                Ok(())
            },
        );
        assert_eq!(taken, Ok(25));
        return;
    }
    let new = mark_of(9, &config(9, 25));
    for (step, raised, left) in [
        ("before the write", false, false),
        ("after the write", false, true),
        ("after the sync", false, true),
        ("after the rename", true, false),
        ("after the last sync", true, false),
        ("none", true, false),
    ] {
        let place = Place::new();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "files::tests::inv_8_a_crash_at_each_step_leaves_the_old_mark_or_the_new_one",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD, format!("{step}:{}", place.0.to_str().unwrap()))
            .output()
            .unwrap();
        if step == "none" {
            assert!(child.status.success(), "{child:?}");
            assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        } else {
            assert_eq!(child.status.signal(), Some(SIGABRT), "{step}: {child:?}");
        }
        let expected = if raised { new.clone() } else { mark(7) };
        assert_eq!(place.mark(), expected, "{step}");
        assert_eq!(place.names().len(), 1 + usize::from(left), "{step}");
        // The lock went with the process, and what it left is no hindrance.
        assert_eq!(place.start(), Ok(25), "{step}");
        assert_eq!(
            (place.mark(), place.names().len()),
            (new.clone(), 1),
            "{step}"
        );
    }
}

#[test]
fn inv_8_what_a_crash_left_is_emptied_first() {
    let place = Place::new();
    place.write("own/config-mark.new", &[0xcc; 100]);
    assert_eq!(place.start(), Ok(25));
    assert_eq!(place.mark(), mark_of(9, &config(9, 25)));
}

/// A disk that takes half of the mark, or that does not give the new file to the user.
struct Failing {
    write: bool,
}

impl Disk for Failing {
    fn give(&mut self, _: &File, _: u32) -> io::Result<()> {
        if self.write {
            Ok(())
        } else {
            Err(ErrorKind::PermissionDenied.into())
        }
    }

    fn write(&mut self, mut file: &File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(&bytes[..20])?;
        Err(ErrorKind::StorageFull.into())
    }

    fn sync(&mut self, _: &File) -> io::Result<()> {
        panic!("nothing is synced after a failure")
    }
}

#[test]
fn inv_8_a_failed_write_or_a_file_of_another_user_gives_no_value() {
    for (write, left) in [(true, 2), (false, 1)] {
        let place = Place::new();
        let taken = place
            .host()
            .installed(Verified::accounts, Failing { write });
        assert_eq!(taken, Err(Error::MarkWrite));
        // A file that is not the user's would hold up every later start, so its name goes.
        assert_eq!((place.mark(), place.names().len()), (mark(7), left));
        assert_eq!(place.start(), Ok(25));
        assert_eq!(place.mark(), mark_of(9, &config(9, 25)));
    }
}

/// No space, or a disk that fails, comes from the test: `sync` is where a file system may tell it at the latest.
#[test]
fn inv_8_a_failed_sync_gives_no_value() {
    for failing in [1, 2] {
        let place = Place::new();
        let mut calls = 0;
        let taken = place.host().installed(Verified::accounts, |_: &File| {
            calls += 1;
            if calls == failing {
                return Err(ErrorKind::StorageFull.into());
            }
            Ok(())
        });
        assert_eq!(taken, Err(Error::MarkWrite));
        // After the rename the new mark is there, and whole.
        let expected = if failing == 1 {
            mark(7)
        } else {
            mark_of(9, &config(9, 25))
        };
        assert_eq!(place.mark(), expected);
        assert_eq!(place.start(), Ok(25));
    }
}

#[test]
fn inv_8_a_mark_that_cannot_be_raised_gives_no_value() {
    let place = Place::new();
    let new = place.0.join("own/config-mark.new");
    let other = place.0.join("other");
    fs::write(&other, "kept").unwrap();

    symlink(&other, &new).unwrap();
    place.refuses(Error::MarkWrite, "a link to a file");
    fs::remove_file(&new).unwrap();

    symlink(place.0.join("nothing"), &new).unwrap();
    place.refuses(Error::MarkWrite, "a link to nothing");
    assert!(!place.0.join("nothing").exists());
    fs::remove_file(&new).unwrap();

    fs::hard_link(place.0.join("own/config-mark"), &new).unwrap();
    place.refuses(Error::MarkWrite, "the mark by another name");
    fs::remove_file(&new).unwrap();

    fs::create_dir(&new).unwrap();
    place.refuses(Error::MarkWrite, "a directory");
    fs::remove_dir(&new).unwrap();

    place.write("own/config-mark.new", b"kept");
    set_mode(&new, 0o664);
    place.refuses(Error::MarkWrite, "a file that others may write");
    assert_eq!(fs::read(&new).unwrap(), b"kept");
    fs::remove_file(&new).unwrap();
    assert_eq!(fs::read(&other).unwrap(), b"kept");

    let held = File::open(place.0.join("own")).unwrap();
    held.try_lock().unwrap();
    place.refuses(Error::MarkWrite, "the lock is held");
    assert_eq!(place.names(), ["config-mark"]);
    drop(held);
    assert_eq!(place.start(), Ok(25));
}

/// What happens to the host between the check and the lock happens in `take`.
#[test]
fn inv_8_a_mark_or_a_directory_that_changed_since_the_check_gives_no_value() {
    let place = Place::new();
    let after = |change: &dyn Fn()| {
        let taken = place.host().installed(
            |verified| {
                change();
                verified.accounts()
            },
            File::sync_all,
        );
        assert_eq!(taken, Err(Error::MarkWrite));
    };
    after(&|| place.write("own/config-mark", &mark(8)));
    assert_eq!(place.mark(), mark(8));
    after(&|| fs::remove_file(place.0.join("own/config-mark")).unwrap());
    assert_eq!(place.names(), [""; 0]);

    // Another directory with the same mark: the lock would be on the old one.
    place.write("own/config-mark", &mark(7));
    after(&|| {
        fs::rename(place.0.join("own"), place.0.join("old")).unwrap();
        fs::create_dir(place.0.join("own")).unwrap();
        set_mode(&place.0.join("own"), 0o700);
        place.write("own/config-mark", &mark(7));
    });
    assert_eq!((place.mark(), place.names().len()), (mark(7), 1));
}

/// Root may write everywhere, so there the test of the owner in the `musl` job is the one that counts.
#[test]
fn inv_8_a_directory_that_becomes_read_only_gives_no_value() {
    let place = Place::new();
    let own = place.0.join("own");
    // Of mode 0500 it is refused at once, so it changes in `take`; then it is refused as another mode, before any write.
    let taken = place.host().installed(
        |verified| {
            set_mode(&own, 0o500);
            verified.accounts()
        },
        File::sync_all,
    );
    assert_eq!((taken, place.mark()), (Err(Error::MarkWrite), mark(7)));
    place.refuses(Error::Files, "mode 0500");
    set_mode(&own, 0o700);
    assert_eq!(place.names(), ["config-mark"]);
}

/// **A known limit** (SCR-033, decision 6, what the mark does not stop, (b)): each program has a mark of its own, so an old
/// file is taken by the one that never saw the newer one. `doctor` is to report it, and nothing stops it.
#[test]
fn inv_8_two_programs_that_saw_different_versions_differ_on_an_old_file() {
    let place = Place::new();
    place.write("etc/config", &config(8, 25));
    place.write("own/config-mark", &mark(9));
    fs::create_dir(place.0.join("second")).unwrap();
    set_mode(&place.0.join("second"), 0o700);
    place.write("second/config-mark", &mark(7));
    let mut second = place.host();
    second.own = place.0.join("second");

    place.refuses(Error::Older, "the first");
    assert_eq!(second.installed(Verified::accounts, File::sync_all), Ok(25));
    assert_eq!(
        fs::read(second.own.join(MARK)).unwrap(),
        mark_of(8, &config(8, 25))
    );
}

#[test]
fn inv_8_a_test_build_and_a_real_install_refuse_each_other() {
    let id = |zeros: usize| {
        let mut id = [0xa5; 16];
        id[..zeros].fill(0);
        id
    };
    let test_build = cfg!(feature = "test-install");
    for (zeros, reserved) in [(0, false), (11, false), (12, true), (13, true), (16, true)] {
        let place = Place::new();
        place.write("etc/install-id", &id(zeros));
        place.write(
            "etc/config",
            &signed(&format!("{}accounts = 25", head(9, id(zeros)))),
        );
        if reserved == test_build {
            assert_eq!(place.start(), Ok(25), "{zeros}");
        } else {
            place.refuses(Error::Install, "the other kind of install");
        }
    }
    // Zeros elsewhere are nothing.
    let mut id = [0; 16];
    id[11] = 1;
    assert_eq!(is_of_this_build(&id).is_ok(), !test_build);
}

const NAMES: [&str; 4] = [
    "etc/config",
    "etc/owner-key",
    "etc/install-id",
    "own/config-mark",
];

/// Rows 1 to 3.
#[test]
fn inv_8_a_file_that_is_not_as_it_must_be_is_refused() {
    for name in NAMES {
        let place = Place::new();
        let path = place.0.join(name);
        let kept = place.0.join("kept");
        for mode in [0o664, 0o646, 0o666] {
            set_mode(&path, mode);
            place.refuses(Error::Files, &format!("{name} of mode {mode:o}"));
        }
        set_mode(&path, 0o444);

        fs::rename(&path, &kept).unwrap();
        assert_eq!(place.start(), Err(Error::Files), "no {name}");
        // The right file, by a link.
        symlink(&kept, &path).unwrap();
        assert_eq!(place.start(), Err(Error::Files), "a link for {name}");
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(place.start(), Err(Error::Files), "a directory for {name}");
        fs::remove_dir(&path).unwrap();
        // It would hold up whoever opens it.
        assert!(
            Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        set_mode(&path, 0o600);
        assert_eq!(place.start(), Err(Error::Files), "a pipe for {name}");
        fs::remove_file(&path).unwrap();

        fs::rename(&kept, &path).unwrap();
        assert_eq!(place.start(), Ok(25), "{name}");
    }
    for len in [0, 15, 17] {
        let place = Place::new();
        place.write("etc/install-id", &vec![0; len]);
        place.refuses(Error::Files, "the length of the install's id");
    }
}

#[test]
fn inv_8_a_directory_that_is_not_as_it_must_be_is_refused() {
    let place = Place::new();
    for (name, good, bad) in [
        ("etc", 0o755, &[0o775, 0o757, 0o777][..]),
        (
            "own",
            0o700,
            &[0o710, 0o701, 0o750, 0o755, 0o770, 0o1700, 0o500],
        ),
    ] {
        let path = place.0.join(name);
        for mode in bad {
            set_mode(&path, *mode);
            place.refuses(Error::Files, &format!("{name} of mode {mode:o}"));
        }
        set_mode(&path, good);
        let kept = place.0.join("kept");
        fs::rename(&path, &kept).unwrap();
        assert_eq!(place.start(), Err(Error::Files), "no {name}");
        symlink(&kept, &path).unwrap();
        assert_eq!(place.start(), Err(Error::Files), "a link for {name}");
        fs::remove_file(&path).unwrap();
        fs::write(&path, "").unwrap();
        set_mode(&path, good);
        assert_eq!(place.start(), Err(Error::Files), "a file for {name}");
        fs::remove_file(&path).unwrap();
        fs::rename(&kept, &path).unwrap();
    }
    assert_eq!(place.start(), Ok(25));
}

#[test]
fn inv_8_another_owner_than_the_expected_one_is_refused() {
    let place = Place::new();
    let mut host = place.host();
    host.root += 1;
    let refused = host.installed(Verified::accounts, File::sync_all);
    assert_eq!(refused, Err(Error::Files));
    let mut host = place.host();
    host.user += 1;
    let refused = host.installed(Verified::accounts, File::sync_all);
    assert_eq!((refused, place.mark()), (Err(Error::Files), mark(7)));
}

/// Rows 1 to 5, and 15 and 16: what comes first is the answer.
#[test]
fn inv_8_of_two_refusals_of_the_files_the_earlier_one_is_given() {
    let place = Place::new();
    let other_build = if TEST_MARKER.is_some() {
        [0xa5; 16]
    } else {
        [0; 16]
    };
    place.write("etc/install-id", &other_build);
    place.write("etc/config", &[0; 64]);
    // Row 4 before row 5, and the mark's own file, row 1, before both.
    place.refuses(Error::Install, "4 and 5");
    set_mode(&place.0.join("own/config-mark"), 0o666);
    place.refuses(Error::Files, "1, 4 and 5");

    // Row 15 before row 16.
    let place = Place::new();
    let bad = signed(&format!("{}accounts = 0", head(9, install_id())));
    place.write("etc/config", &bad);
    let held = File::open(place.0.join("own")).unwrap();
    held.try_lock().unwrap();
    place.refuses(Error::Value, "15 and 16");
}

/// Between the look and the open a link takes the place of the file.
#[test]
fn inv_8_a_file_that_is_exchanged_while_it_is_opened_is_refused() {
    let place = Place::new();
    let path = place.0.join("etc/config");
    place.write("other", b"other");
    let user = place.host().user;
    assert!(open(&path, user, |path| File::open(path)).is_some());
    let exchanged = open(&path, user, |path| {
        fs::rename(path, place.0.join("kept"))?;
        symlink(place.0.join("other"), path)?;
        File::open(path)
    });
    assert!(exchanged.is_none());
}

/// Half a terabyte without a byte on the disk: whoever read it whole would not come back.
#[test]
fn inv_5_a_file_that_is_too_long_is_not_read_whole() {
    for (name, kind) in NAMES
        .into_iter()
        .zip([Error::Size, Error::Key, Error::Files, Error::Mark])
    {
        let place = Place::new();
        let options = OpenOptions::new().write(true).open(place.0.join(name));
        options.unwrap().set_len(1 << 39).unwrap();
        assert_eq!(place.start(), Err(kind), "{name}");
    }
    let place = Place::new();
    place.write("long", &[7; 100]);
    let read = |most| {
        read(&place.0.join("long"), place.host().user, most)
            .unwrap()
            .len()
    };
    assert_eq!((read(40), read(100)), (41, 100));
}

/// On the real paths, which this machine has not, or has with other owners than the program's own.
#[test]
fn inv_8_a_host_without_a_configuration_starts_nothing() {
    // The numbers of `plan/status/T15g2.md` and of SCR-074, part 3.
    for (program, expected) in [
        Program::EdgeSmtpd,
        Program::EdgeOut,
        Program::EdgeKeyd,
        Program::EdgeSpool,
        Program::EdgePublic,
        Program::EdgeGate,
        Program::VaultCore,
        Program::VaultAuth,
        Program::InkfoldmailAdmin,
    ]
    .into_iter()
    .zip([
        ("edge-smtpd", 47_101),
        ("edge-out", 47_102),
        ("edge-keyd", 47_104),
        ("edge-spool", 47_105),
        ("edge-public", 47_106),
        ("edge-gate", 47_107),
        ("vault-core", 47_201),
        ("vault-auth", 47_202),
        ("inkfoldmail-admin", 47_203),
    ]) {
        let taken = installed(program, |_| -> Result<(), Error> {
            panic!("no file is good")
        });
        assert_eq!(taken, Err(Error::Files));
        let (name, _) = program.identity();
        assert_eq!(program.identity(), expected);
        // Each is a program of this workspace, with a user that no other one has.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        assert!(root.join(name).join("src/main.rs").exists(), "{name}");
    }
}

/// Tells a child of the next test where its host lies.
const AS_THE_USER: &str = "T27C2_USER";

/// Root owns the shared files and the program's user its mark, with the numbers of a real host.
#[test]
#[ignore = "needs root"]
fn inv_8_only_files_of_the_real_owners_are_taken() {
    const STRANGER: u32 = 47_103;
    let (_, user) = Program::EdgeSpool.identity();
    let start_in = |place: &Place| {
        let host = Host {
            root: 0,
            user,
            ..place.host()
        };
        host.installed(Verified::accounts, File::sync_all)
    };
    if let Some(path) = std::env::var_os(AS_THE_USER) {
        // Not dropped: the parent removes it.
        let place = std::mem::ManuallyDrop::new(Place(path.into()));
        assert_eq!(start_in(&place), Ok(25));
        return;
    }
    let place = Place::new();
    let give = |name: &str, owner| chown(place.0.join(name), Some(owner), Some(owner)).unwrap();
    let shared = ["etc", "etc/config", "etc/owner-key", "etc/install-id"];
    let own = ["own", "own/config-mark"];
    for name in shared {
        give(name, 0);
    }
    for name in own {
        give(name, user);
    }
    let start = || start_in(&place);
    for (names, right, wrong) in [
        (&shared[..], 0, [user, STRANGER]),
        (&own, user, [0, STRANGER]),
    ] {
        for name in names {
            for owner in wrong {
                give(name, owner);
                assert_eq!(start(), Err(Error::Files), "{name} of {owner}");
                assert_eq!(place.mark(), mark(7));
            }
            give(name, right);
        }
    }
    // What another user left in the way is not written to.
    place.write("own/config-mark.new", b"kept");
    give("own/config-mark.new", STRANGER);
    assert_eq!(start(), Err(Error::MarkWrite));
    assert_eq!(
        fs::read(place.0.join("own/config-mark.new")).unwrap(),
        b"kept"
    );
    give("own/config-mark.new", user);
    assert_eq!(start(), Ok(25));

    // Root raises the mark with nothing left over, and the program can still read it, and raise it itself.
    place.write("etc/config", &config(10, 25));
    assert_eq!(place.names(), ["config-mark"]);
    assert_eq!(start(), Ok(25));
    assert_eq!(place.mark(), mark_of(10, &config(10, 25)));
    let owner = || fs::metadata(place.0.join("own/config-mark")).unwrap().uid();
    assert_eq!(owner(), user);
    // A copy, because this user may not get to where the test program lies.
    set_mode(&place.0, 0o755);
    let program = place.0.join("program");
    fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
    set_mode(&program, 0o755);
    for version in [10, 11] {
        place.write("etc/config", &config(version, 25));
        let child = Command::new(&program)
            .args([
                "files::tests::inv_8_only_files_of_the_real_owners_are_taken",
                "--ignored",
                "--exact",
                "--nocapture",
            ])
            .env(AS_THE_USER, &place.0)
            .current_dir("/")
            .uid(user)
            .gid(user)
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        assert_eq!(place.mark(), mark_of(version, &config(version, 25)));
        assert_eq!(owner(), user);
    }
    assert_eq!(start(), Ok(25));
}
