//! `init vault` in a scratch folder. The test's own user and group stand for root and for both daemons: only
//! root can give a file away. The real ids are held by the test of `tests/binary.rs` that is run as root.

use super::{
    ABOVE, BUSY, MADE_ALREADY, NOT_A_FOLDER, NOT_ROOT, OWNERS, Owner, Owners, STRANGER,
    above_is_roots, from_the_root, make, own_names, remove,
};
use crate::options::{Command, parse};
use inkfold_authsvc::database::AuthDb;
use inkfold_authsvc::tokens::Rules;
use inkfold_tenancy::system::Founding;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

mod first_owner;

/// A folder of its own for one test, removed at the end. The vault is `vault` in it.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let exe = std::env::current_exe().unwrap();
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("{}-{next}", std::process::id());
        let path = exe.parent().unwrap().join("init-tests").join(name);
        fs::remove_dir_all(&path).ok();
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        Self(path)
    }

    /// With the vault's folder there as a fresh disk has it.
    fn mounted() -> Self {
        let scratch = Self::new();
        scratch.folder("vault", 0o755);
        scratch.folder("vault/lost+found", 0o700);
        scratch
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn folder(&self, name: &str, mode: u32) {
        fs::create_dir_all(self.path(name)).unwrap();
        fs::set_permissions(self.path(name), Permissions::from_mode(mode)).unwrap();
    }

    fn file(&self, name: &str) {
        fs::write(self.path(name), b"mine").unwrap();
    }

    fn owners(&self) -> Owners {
        let found = fs::metadata(&self.0).unwrap();
        let own = Owner {
            uid: found.uid(),
            gid: found.gid(),
        };
        Owners {
            root: own,
            core: own,
            auth: own,
        }
    }

    /// Runs the command and stops after change number `stop`. Gives the number of changes made.
    fn run_until(&self, stop: usize) -> (usize, Result<(), String>) {
        let mut done = 0;
        let result = self.run_with(&mut || {
            done += 1;
            if done == stop {
                return Err(io::Error::other("stopped"));
            }
            Ok(())
        });
        (done, result)
    }

    fn run_with(&self, step: &mut dyn FnMut() -> io::Result<()>) -> Result<(), String> {
        let owners = self.owners();
        let vault = self.path("vault");
        make(&vault, owners, Some(owners.root.uid), &self.0, step)
            .map_err(|error| error.to_string())
    }

    fn run(&self) -> Result<(), String> {
        self.run_until(0).1
    }

    /// Everything below the scratch folder: the name, the mode, the owner, and of a file its bytes, of a link
    /// its target.
    fn tree(&self) -> Vec<String> {
        fn walk(base: &Path, path: &Path, lines: &mut Vec<String>) {
            let found = fs::symlink_metadata(path).unwrap();
            let name = path.strip_prefix(base).unwrap().display();
            let content = if found.is_symlink() {
                format!("-> {}", fs::read_link(path).unwrap().display())
            } else if found.is_file() {
                format!("{:?}", fs::read(path).unwrap())
            } else {
                String::new()
            };
            lines.push(format!(
                "{name} {:o} {} {} {content}",
                found.mode(),
                found.uid(),
                found.gid()
            ));
            if found.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    walk(base, &entry.unwrap().path(), lines);
                }
            }
        }
        let mut lines = Vec::new();
        walk(&self.0, &self.0, &mut lines);
        lines.sort();
        lines
    }

    /// The names and modes below the vault, without the bytes of the databases, which hold the time.
    fn layout(&self) -> Vec<(String, u32)> {
        fn walk(base: &Path, path: &Path, list: &mut Vec<(String, u32)>) {
            for entry in fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                let found = fs::symlink_metadata(&path).unwrap();
                let name = path.strip_prefix(base).unwrap().display().to_string();
                list.push((name, found.mode() & 0o7777));
                if found.is_dir() {
                    walk(base, &path, list);
                }
            }
        }
        let vault = self.path("vault");
        let mut list = vec![(String::new(), fs::metadata(&vault).unwrap().mode() & 0o7777)];
        walk(&vault, &vault, &mut list);
        list.sort();
        list
    }

    /// Both databases open as their owners open them.
    fn databases_open(&self) {
        const RULES: Rules = Rules {
            access_seconds: 900,
            refresh_seconds: 2_592_000,
            late_seconds: 120,
            max_access: 32,
        };
        drop(Founding::open(&self.path("vault/data/system.db")).unwrap());
        drop(AuthDb::open(&self.path("vault/auth/auth.db"), RULES, 2_000_000_000).unwrap());
    }

    fn refused_and_unchanged(&self, why: &str) {
        let before = self.tree();
        assert_eq!(self.run(), Err(why.to_owned()));
        assert_eq!(self.tree(), before);
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn expected(with_lost: bool) -> Vec<(String, u32)> {
    let mut list: Vec<(String, u32)> = [
        ("", 0o755),
        (".init-done", 0o600),
        ("auth", 0o700),
        ("auth/auth.db", 0o600),
        ("backup", 0o700),
        ("data", 0o755),
        ("data/accounts", 0o700),
        ("data/snapshots", 0o700),
        ("data/system.db", 0o600),
        ("data/tls", 0o700),
    ]
    .map(|(name, mode)| (name.to_owned(), mode))
    .into();
    if with_lost {
        list.push(("lost+found".to_owned(), 0o700));
        list.sort();
    }
    list
}

#[test]
fn a_vault_is_made() {
    for (scratch, with_lost) in [(Scratch::new(), false), (Scratch::mounted(), true)] {
        assert_eq!(scratch.run(), Ok(()));
        assert_eq!(scratch.layout(), expected(with_lost));
        scratch.databases_open();
    }
}

#[test]
fn a_run_stopped_after_any_change_is_finished_by_the_next() {
    for mounted in [false, true] {
        let scratch = || {
            if mounted {
                Scratch::mounted()
            } else {
                Scratch::new()
            }
        };
        let changes = scratch().run_until(0).0;
        assert!(changes > 20, "{changes}");
        for stop in 1..=changes {
            let scratch = scratch();
            assert_eq!(scratch.run_until(stop).1, Err("stopped".to_owned()));
            let made = scratch.path("vault/.init-done").exists();
            // Only the last change is `.init-done`.
            assert_eq!(made, stop == changes, "{stop}");
            let again = scratch.run();
            if made {
                assert_eq!(again, Err(MADE_ALREADY.to_owned()));
            } else {
                assert_eq!(again, Ok(()), "{stop}");
                assert_eq!(scratch.layout(), expected(mounted), "{stop}");
            }
            scratch.databases_open();
        }
    }
}

#[test]
fn a_run_stopped_while_it_removes_is_finished_by_the_next() {
    let changes = Scratch::new().run_until(0).0;
    // After the last move and before `.init-done`, and in the middle of the moves.
    for first in [changes - 1, changes - 3] {
        let mut second = 1;
        loop {
            let scratch = Scratch::new();
            assert!(scratch.run_until(first).1.is_err());
            let (done, result) = scratch.run_until(second);
            if done < second {
                assert_eq!(result, Ok(()));
                break;
            }
            if !scratch.path("vault/.init-done").exists() {
                assert_eq!(scratch.run(), Ok(()), "{first} {second}");
            }
            assert_eq!(scratch.layout(), {
                // Stopped after `.init-done`, an empty `.init` may stay.
                let mut expected = expected(false);
                if scratch.path("vault/.init").exists() {
                    expected.push((".init".to_owned(), 0o700));
                    expected.sort();
                }
                expected
            });
            second += 1;
        }
    }
}

/// What a kill inside `create` leaves: an empty file, and `SQLite`'s files beside it.
#[test]
fn half_made_databases_are_removed() {
    for place in ["vault/.init/", "vault/"] {
        let scratch = Scratch::mounted();
        scratch.folder("vault/.init", 0o700);
        scratch.file("vault/.init/.init-done");
        // As init makes it; the rename keeps the mode.
        let mark = scratch.path("vault/.init/.init-done");
        fs::set_permissions(mark, Permissions::from_mode(0o600)).unwrap();
        for (folder, database) in [("data", "system.db"), ("auth", "auth.db")] {
            scratch.folder(&format!("{place}{folder}"), 0o700);
            for end in ["", "-wal", "-shm", "-journal"] {
                scratch.file(&format!("{place}{folder}/{database}{end}"));
            }
        }
        assert_eq!(scratch.run(), Ok(()), "{place}");
        assert_eq!(scratch.layout(), expected(true));
        scratch.databases_open();
    }
}

#[test]
fn a_finished_vault_is_left_as_it_is() {
    let scratch = Scratch::new();
    assert_eq!(scratch.run(), Ok(()));
    scratch.refused_and_unchanged(MADE_ALREADY);
}

/// Without the mark in `.init` nothing says that init made these folders: a vault that lost `.init-done` keeps its files.
#[test]
fn a_vault_without_its_end_mark_is_not_removed() {
    let scratch = Scratch::new();
    assert_eq!(scratch.run(), Ok(()));
    fs::remove_file(scratch.path("vault/.init-done")).unwrap();
    scratch.refused_and_unchanged(STRANGER);
    // Nor with the empty `.init` that a kill after the end can leave.
    scratch.folder("vault/.init", 0o700);
    scratch.refused_and_unchanged(STRANGER);
}

#[test]
fn a_stranger_ends_the_run_and_nothing_is_removed() {
    let folders = [
        "vault/other",
        "vault/data",
        "vault/.init/other",
        "vault/.init/data/other",
        "vault/.init/data/accounts/one",
        "vault/.init/data/system.db",
        "vault/.init/backup/one",
        "vault/.init/.init-done",
    ];
    let files = [
        "vault/other",
        "vault/lost+found",
        "vault/.init",
        "vault/.init/data",
        "vault/.init/other",
        "vault/.init/data/other",
        "vault/.init/data/system.db.bak",
        "vault/.init/data/tls",
        "vault/.init/data/snapshots/one",
        "vault/.init/auth/system.db",
        "vault/.init/backup/auth.db",
        "vault/data/auth.db",
    ];
    let cases = folders.map(|name| (name, true));
    for (name, is_folder) in cases.into_iter().chain(files.map(|name| (name, false))) {
        let scratch = Scratch::new();
        scratch.folder("vault", 0o755);
        // Something of ours beside the stranger, which has to stay too.
        if name != "vault/.init" && name != "vault/data" {
            scratch.folder("vault/.init/auth", 0o700);
            scratch.file("vault/.init/auth/auth.db");
            if name != "vault/.init/.init-done" {
                scratch.file("vault/.init/.init-done");
            }
        }
        let parent = Path::new(name).parent().unwrap();
        scratch.folder(parent.to_str().unwrap(), 0o755);
        if is_folder {
            scratch.folder(name, 0o755);
        } else {
            scratch.file(name);
        }
        scratch.refused_and_unchanged(STRANGER);
    }
}

#[test]
fn the_other_name_of_the_vaults_folder_is_removed_only_when_empty() {
    let empty = Scratch::new();
    empty.folder("vault.init-new", 0o700);
    assert_eq!(empty.run(), Ok(()));
    assert!(!empty.path("vault.init-new").exists());

    let used = Scratch::new();
    used.folder("vault.init-new/one", 0o755);
    used.refused_and_unchanged(STRANGER);
}

#[test]
fn what_lies_in_init_without_the_mark_is_not_removed() {
    let scratch = Scratch::mounted();
    scratch.folder("vault/.init/auth", 0o700);
    scratch.file("vault/.init/auth/auth.db");
    scratch.refused_and_unchanged(STRANGER);
}

#[test]
fn the_other_name_of_the_vaults_folder_is_left_when_it_is_another_users() {
    let scratch = Scratch::new();
    scratch.folder("vault.init-new", 0o755);
    let mut owners = scratch.owners();
    owners.root.uid += 1;
    let before = scratch.tree();
    let vault = scratch.path("vault");
    let refused = make(
        &vault,
        owners,
        Some(owners.root.uid),
        &vault,
        &mut || Ok(()),
    );
    assert_eq!(refused.unwrap_err().to_string(), STRANGER);
    assert_eq!(scratch.tree(), before);
}

/// The vault is `a/b/vault`, so that a folder that is not the next one above is looked at too.
fn refused_below(scratch: &Scratch, owners: Owners) {
    let before = scratch.tree();
    let vault = scratch.path("a/b/vault");
    let refused = make(
        &vault,
        owners,
        Some(owners.root.uid),
        &scratch.0,
        &mut || Ok(()),
    );
    assert_eq!(refused.unwrap_err().to_string(), ABOVE);
    assert_eq!(scratch.tree(), before);
}

#[test]
fn a_folder_above_of_another_user_is_refused() {
    let scratch = Scratch::new();
    scratch.folder("a/b", 0o755);
    let mut owners = scratch.owners();
    owners.root.uid += 1;
    refused_below(&scratch, owners);
}

#[test]
fn a_folder_above_that_others_may_write_in_is_refused() {
    for mode in [0o775, 0o757, 0o1777] {
        let scratch = Scratch::new();
        scratch.folder("a", 0o755);
        scratch.folder("a/b", 0o755);
        scratch.folder("a", mode);
        refused_below(&scratch, scratch.owners());
    }
}

#[test]
fn a_link_above_is_refused() {
    let scratch = Scratch::new();
    scratch.folder("elsewhere", 0o755);
    scratch.folder("elsewhere/b", 0o755);
    symlink(scratch.path("elsewhere"), scratch.path("a")).unwrap();
    refused_below(&scratch, scratch.owners());
}

#[test]
fn the_next_folder_above_is_a_link_or_open() {
    let linked = Scratch::new();
    linked.folder("a", 0o755);
    linked.folder("elsewhere", 0o755);
    symlink(linked.path("elsewhere"), linked.path("a/b")).unwrap();
    refused_below(&linked, linked.owners());

    for mode in [0o775, 0o757, 0o1777] {
        let open = Scratch::new();
        open.folder("a", 0o755);
        open.folder("a/b", mode);
        refused_below(&open, open.owners());
    }
}

/// The scratch folder is the test's own, and `/` is never that user's, also when the suite is run as root.
#[test]
fn the_commands_walk_starts_at_the_root() {
    let scratch = Scratch::new();
    let mut owners = scratch.owners();
    owners.root.uid += 1;
    let before = scratch.tree();
    let refused = from_the_root(&scratch.path("vault"), owners, Some(owners.root.uid));
    assert_eq!(refused.unwrap_err().to_string(), ABOVE);
    assert_eq!(scratch.tree(), before);
}

/// The folder above `<dir>` passes here, so only a folder higher up can refuse. As root there is none that would.
#[test]
fn the_commands_walk_goes_above_the_folder_directly_above() {
    let scratch = Scratch::new();
    scratch.folder("a", 0o755);
    let owners = scratch.owners();
    if owners.root.uid == 0 {
        return;
    }
    let before = scratch.tree();
    let refused = from_the_root(&scratch.path("a/vault"), owners, Some(owners.root.uid));
    assert_eq!(refused.unwrap_err().to_string(), ABOVE);
    assert_eq!(scratch.tree(), before);
}

#[test]
fn a_path_that_is_not_below_the_top_is_refused() {
    let scratch = Scratch::new();
    scratch.folder("a", 0o755);
    let root = scratch.owners().root;
    for (vault, top) in [
        (PathBuf::from("no-such/vault"), PathBuf::from("/")),
        (scratch.path("a/vault"), scratch.path("b")),
        // The same letters at the front, and another folder.
        (scratch.path("ax/vault"), scratch.path("a")),
    ] {
        assert!(!above_is_roots(&vault, &top, root).unwrap(), "{vault:?}");
    }
}

/// Runs the command on a missing `vault` and calls `swap` after step `at`.
fn swapped_after(scratch: &Scratch, at: usize, swap: impl Fn()) -> Result<(), String> {
    let mut done = 0;
    scratch.run_with(&mut || {
        done += 1;
        if done == at {
            swap();
        }
        Ok(())
    })
}

/// Puts `other` where the vault's folder was.
fn swap_for(scratch: &Scratch, other: &str) {
    fs::rename(scratch.path("vault"), scratch.path("away")).unwrap();
    fs::rename(scratch.path(other), scratch.path("vault")).unwrap();
}

/// Steps 1 to 3 are those of the making of `<dir>`; 4 is the second look; 5 is the lock.
#[test]
fn the_vaults_folder_is_looked_at_again_after_it_is_made() {
    for link in [true, false] {
        let scratch = Scratch::new();
        if link {
            scratch.folder("elsewhere", 0o755);
            symlink(scratch.path("elsewhere"), scratch.path("other")).unwrap();
        } else {
            scratch.folder("other", 0o700);
        }
        let result = swapped_after(&scratch, 3, || swap_for(&scratch, "other"));
        assert_eq!(result, Err(NOT_A_FOLDER.to_owned()), "{link}");
        // Nothing went into what took its place.
        assert_eq!(fs::read_dir(scratch.path("vault")).unwrap().count(), 0);
    }
}

#[test]
fn a_swap_around_the_lock_ends_the_run() {
    for at in [4, 5] {
        let scratch = Scratch::new();
        scratch.folder("other", 0o755);
        let result = swapped_after(&scratch, at, || swap_for(&scratch, "other"));
        assert_eq!(result, Err(NOT_A_FOLDER.to_owned()), "{at}");
        assert_eq!(fs::read_dir(scratch.path("vault")).unwrap().count(), 0);
    }
}

/// A second run that removes, led to another vault after its first removal.
#[test]
fn a_run_that_removes_takes_nothing_from_another_vault() {
    let scratch = Scratch::new();
    let other = Scratch::new();
    assert_eq!(other.run(), Ok(()));
    let changes = Scratch::new().run_until(0).0;
    // After two of the three moves.
    assert!(scratch.run_until(changes - 2).1.is_err());
    let mut before = Vec::new();
    let mut done = 0;
    let result = scratch.run_with(&mut || {
        done += 1;
        // Step 1 is the second look, 2 the lock, 3 the first removal.
        if done == 3 {
            fs::rename(scratch.path("vault"), scratch.path("away")).unwrap();
            fs::rename(other.path("vault"), scratch.path("vault")).unwrap();
            before = scratch.tree();
        }
        Ok(())
    });
    assert_eq!(result, Err(NOT_A_FOLDER.to_owned()));
    assert_eq!(scratch.tree(), before);
}

/// With a umask that leaves more, `.init` still has its mode from the start.
#[test]
fn init_is_made_with_its_mode() {
    let scratch = Scratch::mounted();
    let mut first = None;
    let result = scratch.run_with(&mut || {
        if first.is_none() {
            let found = fs::symlink_metadata(scratch.path("vault/.init"));
            first = found.ok().map(|found| found.mode() & 0o7777);
        }
        Ok(())
    });
    assert_eq!(result, Ok(()));
    assert_eq!(first, Some(0o700));
}

/// The removal alone, without the look that comes before it: it has no way to reach another name.
#[test]
fn the_removal_takes_no_name_that_init_does_not_make() {
    for folder in ["data/accounts", "data", "auth", "backup"] {
        for base in ["vault/", "vault/.init/"] {
            let scratch = Scratch::new();
            let stranger = format!("{base}{folder}/mine");
            scratch.folder(&format!("{base}{folder}"), 0o700);
            scratch.file(&stranger);
            let list = own_names(&scratch.path("vault")).unwrap();
            assert!(remove(&list, &mut || Ok(())).is_err(), "{stranger}");
            assert_eq!(fs::read(scratch.path(&stranger)).unwrap(), b"mine");
        }
    }
}

#[test]
fn a_link_is_never_followed() {
    for name in [
        "vault/lost+found",
        "vault/.init",
        "vault/.init-done",
        "vault/.init/.init-done",
        "vault/data",
        "vault/.init/data",
        "vault/.init/data/accounts",
        "vault/.init/data/system.db",
        "vault/.init/auth",
        "vault/.init/backup",
        "vault.init-new",
    ] {
        let scratch = Scratch::new();
        // What a link could lead to looks like ours.
        scratch.folder("elsewhere", 0o755);
        scratch.folder("elsewhere/data", 0o755);
        scratch.file("elsewhere/data/system.db");
        scratch.file("elsewhere/system.db");
        if name != "vault.init-new" {
            scratch.folder("vault", 0o755);
            let parent = Path::new(name).parent().unwrap();
            scratch.folder(parent.to_str().unwrap(), 0o755);
        }
        if name != "vault/.init" && name.starts_with("vault/") {
            scratch.folder("vault/.init", 0o700);
            if name != "vault/.init/.init-done" {
                scratch.file("vault/.init/.init-done");
            }
        }
        let target = if name.ends_with("system.db") {
            "elsewhere/system.db"
        } else {
            "elsewhere"
        };
        symlink(scratch.path(target), scratch.path(name)).unwrap();
        let why = if name == "vault/.init-done" {
            MADE_ALREADY
        } else {
            STRANGER
        };
        scratch.refused_and_unchanged(why);
    }
}

#[test]
fn the_vaults_folder_is_a_real_folder_with_its_mode() {
    for mode in [0o700, 0o750, 0o775, 0o777, 0o1755, 0o2755] {
        let scratch = Scratch::new();
        scratch.folder("vault", mode);
        scratch.refused_and_unchanged(NOT_A_FOLDER);
    }
    let file = Scratch::new();
    file.file("vault");
    file.refused_and_unchanged(NOT_A_FOLDER);

    let link = Scratch::new();
    link.folder("elsewhere", 0o755);
    symlink(link.path("elsewhere"), link.path("vault")).unwrap();
    link.refused_and_unchanged(NOT_A_FOLDER);
    // Nor with a final slash, which would follow it.
    let before = link.tree();
    let owners = link.owners();
    let slash = PathBuf::from(format!("{}/", link.path("vault").display()));
    let refused = make(&slash, owners, Some(owners.root.uid), &link.0, &mut || {
        Ok(())
    });
    assert_eq!(refused.unwrap_err().to_string(), NOT_A_FOLDER);
    assert_eq!(link.tree(), before);
}

#[test]
fn a_folder_of_another_user_is_refused() {
    let scratch = Scratch::mounted();
    let mut owners = scratch.owners();
    owners.root.uid += 1;
    let before = scratch.tree();
    // The vault's folder itself as `top`: nothing above it is looked at.
    let vault = scratch.path("vault");
    let refused = make(
        &vault,
        owners,
        Some(owners.root.uid),
        &vault,
        &mut || Ok(()),
    );
    assert_eq!(refused.unwrap_err().to_string(), NOT_A_FOLDER);
    assert_eq!(scratch.tree(), before);
}

#[test]
fn only_root_runs_it() {
    let scratch = Scratch::new();
    let owners = scratch.owners();
    let before = scratch.tree();
    for me in [None, Some(owners.root.uid + 1)] {
        let refused = make(&scratch.path("vault"), owners, me, &scratch.0, &mut || {
            Ok(())
        });
        assert_eq!(refused.unwrap_err().to_string(), NOT_ROOT);
    }
    assert_eq!(scratch.tree(), before);
}

#[test]
fn a_folder_that_another_run_holds_is_left() {
    let scratch = Scratch::mounted();
    let held = File::open(scratch.path("vault")).unwrap();
    held.try_lock().unwrap();
    scratch.refused_and_unchanged(BUSY);
}

#[test]
fn the_ids_are_those_of_the_texts() {
    // SCR-074, part 3; root is 0.
    let ids = [OWNERS.root, OWNERS.core, OWNERS.auth].map(|owner| (owner.uid, owner.gid));
    assert_eq!(ids, [(0, 0), (47_201, 47_201), (47_202, 47_202)]);
}

#[test]
fn the_command_line() {
    let words = |line: &str| parse(line.split(' ').map(Into::into));
    let Ok(Command::InitVault(dir)) = words("init vault --vault /vault") else {
        panic!("refused");
    };
    assert_eq!(dir, Path::new("/vault"));
    for line in [
        "init vault",
        "init vault --vault",
        "init vault --vault vault",
        "init vault --data /vault",
        "init edge --vault /vault",
        "init vault --vault /vault more",
        "doctor vault --vault /vault",
    ] {
        assert!(words(line).is_err(), "{line}");
    }
}
