//! Every directory here is real, and so is each database that has to be whole.

use crate::report::Outcome::{self, Fail, NotCheckedYet, Pass};
use crate::vault_files::{IDS, Ids, Line, doctor, free, inspect, report, set_time, strangers};
use inkfold_tenancy::system::SystemDb;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const ANNA: &str = "data/accounts/a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1";
const BEN: &str = "data/accounts/b2b2b2b2-b2b2-b2b2-b2b2-b2b2b2b2b2b2";

/// 2028-06-15T12:00:00Z, and a set made one hour before.
const NOW: u64 = 1_844_683_200;
const YOUNG: &str = "backup/backup-20280615T110000Z";
/// Half of the disk is free.
const SPARE: Option<(u64, u64)> = Some((50, 100));

const PASSING: &str = "\
PASS  system database: system.db can be read and holds no damaged id
PASS  login database: auth/auth.db is there; only its length was checked
PASS  account databases: each of the 2 accounts has its file; only the lengths were checked
PASS  blob directories: every directory can be read
PASS  rights of auth: only vault-auth may enter the directory auth
PASS  owners: system.db and all that is in accounts belong to vault-core
PASS  backup: a backup set is younger than 48 hours
PASS  space: at least a tenth of the disk of the vault's folder is free
PASS  vault's folder: the vault's folder is root's and only root may write in it
PASS  rights of backup: only root may enter the directory backup
PASS  old login folder: nothing is named data/auth
PASS  copies below data: no backup and no restore folder lies in data
PASS  logins in data: nothing directly in data belongs to vault-auth
PASS  folders above: every folder above the vault's folder is root's and only root may write in it
NOT CHECKED  web address: no web name was given
NOT CHECKED  CAA: no web name was given
";

const SYSTEM: usize = 0;
const LOGIN: usize = 1;
const ACCOUNTS: usize = 2;
const BLOBS: usize = 3;
const RIGHTS: usize = 4;
const OWNERS: usize = 5;
const SETS: usize = 6;
const SPACE: usize = 7;
const FOLDER: usize = 8;
const BACKUP: usize = 9;
const OLD_LOGIN: usize = 10;
const COPIES: usize = 11;
const LOGINS: usize = 12;
const ABOVE: usize = 13;

/// A vault's folder of its own for one test, removed at the end.
struct Vault(PathBuf);

impl Vault {
    fn empty() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let exe = std::env::current_exe().unwrap();
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("{}-{next}", std::process::id());
        let path = exe.parent().unwrap().join("doctor-tests").join(name);
        let vault = path.join("vault");
        fs::create_dir_all(&vault).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        Self(vault)
    }

    /// Two accounts, one of them with mail, and nothing wrong.
    fn healthy() -> Self {
        let vault = Self::empty();
        for dir in ["auth", YOUNG, BEN] {
            fs::create_dir_all(vault.path(dir)).unwrap();
        }
        for dir in ["blobs/tmp", "blobs/0a/bc", "blobs/0a/bd", "blobs/ff/00"] {
            fs::create_dir_all(vault.path(ANNA).join(dir)).unwrap();
        }
        // Set here and not left to the umask.
        for (dir, mode) in [
            ("", 0o755),
            ("data", 0o755),
            ("auth", 0o700),
            ("backup", 0o700),
        ] {
            vault.mode(dir, mode);
        }
        drop(SystemDb::create(&vault.path("data/system.db"), 5).unwrap());
        for file in ["auth/auth.db".into(), account_db(ANNA), account_db(BEN)] {
            drop(inkfold_tenancy::create_database(&vault.path(&file)).unwrap());
        }
        vault
    }

    /// The test's own user is root, `vault-core` and the owner of `auth`; nothing is `vault-auth`'s.
    fn ids(&self) -> Ids {
        let own = fs::metadata(&self.0).unwrap().uid();
        Ids {
            root: own,
            core: own,
            auth_owner: own,
            logins_of: own + 1,
        }
    }

    fn top(&self) -> &Path {
        self.0.parent().unwrap()
    }

    fn lines(&self) -> Vec<Line> {
        inspect(&self.0, self.top(), &self.ids(), Some(NOW), SPARE)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn mode(&self, name: &str, mode: u32) {
        fs::set_permissions(self.path(name), Permissions::from_mode(mode)).unwrap();
    }

    /// The report, which must be the passing one but for one line.
    fn only(&self, wrong: usize) -> (Outcome, String) {
        let mut lines = self.lines();
        let mut healthy = Self::healthy().lines();
        if wrong == BLOBS {
            // Behind a closed directory nobody but root can see who owns what.
            assert_ne!(lines.remove(OWNERS).outcome, NotCheckedYet);
            healthy.remove(OWNERS);
        }
        let line = lines.remove(wrong);
        healthy.remove(wrong);
        assert_eq!(lines, healthy);
        assert!(!line.text.contains("a1a1"), "{}", line.text);
        (line.outcome, line.text)
    }

    #[track_caller]
    fn fails(&self, check: usize, words: &str) {
        let (outcome, text) = self.only(check);
        assert_eq!(outcome, Fail, "{text}");
        assert!(text.contains(words), "{text}");
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(self.top()).ok();
    }
}

fn account_db(account: &str) -> String {
    format!("{account}/account.db")
}

/// Everything below a directory: name, rights, owner, time of the last change, and the bytes of a file.
fn everything(dir: &Path) -> Vec<(PathBuf, u32, u32, i64, i64, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let about = fs::symlink_metadata(&path).unwrap();
        let bytes = if about.is_dir() {
            found.extend(everything(&path));
            Vec::new()
        } else {
            fs::read(&path).unwrap()
        };
        found.push((
            path,
            about.mode(),
            about.uid(),
            about.mtime(),
            about.mtime_nsec(),
            bytes,
        ));
    }
    found.sort();
    found
}

#[test]
fn a_healthy_vault_passes_what_can_be_checked_and_no_file_changes() {
    let vault = Vault::healthy();
    let before = everything(&vault.0);
    let mut out = Vec::new();
    // SCR-040: the checks of DNS and of the hosts have no line here.
    assert_eq!(
        report(vault.lines(), crate::web::not_checked(), &mut out).unwrap(),
        1
    );
    assert_eq!(String::from_utf8(out).unwrap(), PASSING);
    assert_eq!(everything(&vault.0), before);
}

#[test]
fn an_empty_or_missing_directory_fails_every_check_that_is_made() {
    let vault = Vault::empty();
    // With a good mode the line on the vault's folder passes on an empty one, rightly.
    vault.mode("", 0o777);
    fs::set_permissions(vault.top(), Permissions::from_mode(0o757)).unwrap();
    for dir in [vault.0.clone(), vault.path("missing")] {
        let lines = inspect(&dir, vault.top(), &vault.ids(), Some(NOW), None);
        let outcomes: Vec<_> = lines.iter().map(|line| line.outcome).collect();
        assert_eq!(outcomes, [Fail; 14]);
    }
}

const ABOVE_PASS: &str =
    "every folder above the vault's folder is root's and only root may write in it";
const ABOVE_BAD: &str =
    "a folder above the vault's folder is not a folder of root's that only root may write in";
const ABOVE_UNREADABLE: &str = "a folder above the vault's folder cannot be looked at";

fn marked_vault(scratch: &Vault) -> PathBuf {
    let path = scratch.path("outer-mark/inner-mark/vault-mark");
    fs::create_dir_all(&path).unwrap();
    for folder in [
        "outer-mark",
        "outer-mark/inner-mark",
        "outer-mark/inner-mark/vault-mark",
    ] {
        scratch.mode(folder, 0o755);
    }
    scratch.mode("", 0o755);
    path
}

fn assert_folders_above(lines: Vec<Line>, outcome: Outcome, text: &str) {
    assert_eq!(
        lines[ABOVE],
        Line {
            name: "folders above",
            outcome,
            text: text.to_owned(),
        }
    );
    let mut out = Vec::new();
    assert_eq!(
        report(lines, crate::web::not_checked(), &mut out).unwrap(),
        1
    );
    let report = String::from_utf8(out).unwrap();
    for mark in ["outer-mark", "inner-mark", "vault-mark"] {
        assert!(!report.contains(mark), "{report}");
    }
}

#[test]
fn folders_above_checks_owner_and_both_write_bits_up_to_the_top() {
    let scratch = Vault::empty();
    let vault = marked_vault(&scratch);
    let report = |ids: &Ids| inspect(&vault, &scratch.0, ids, Some(NOW), SPARE);

    let ids = scratch.ids();
    assert_folders_above(report(&ids), Pass, ABOVE_PASS);
    let mut other = scratch.ids();
    other.root += 1;
    assert_folders_above(report(&other), Fail, ABOVE_BAD);

    for mode in [0o775, 0o757, 0o1777] {
        scratch.mode("outer-mark", mode);
        assert_folders_above(report(&ids), Fail, ABOVE_BAD);
    }
    scratch.mode("outer-mark", 0o755);
    scratch.mode("", 0o757);
    assert_folders_above(report(&ids), Fail, ABOVE_BAD);
}

#[test]
fn folders_above_does_not_follow_a_link_to_a_good_directory() {
    let scratch = Vault::empty();
    let vault = marked_vault(&scratch);
    fs::rename(scratch.path("outer-mark"), scratch.path("target")).unwrap();
    symlink(scratch.path("target"), scratch.path("outer-mark")).unwrap();

    assert_folders_above(
        inspect(&vault, &scratch.0, &scratch.ids(), Some(NOW), SPARE),
        Fail,
        ABOVE_BAD,
    );
    // A lookup below the link would now fail before the link itself was reported.
    fs::remove_dir_all(scratch.path("target/inner-mark")).unwrap();
    assert_folders_above(
        inspect(&vault, &scratch.0, &scratch.ids(), Some(NOW), SPARE),
        Fail,
        ABOVE_BAD,
    );
}

#[test]
fn folders_above_reports_a_missing_ancestor() {
    let scratch = Vault::empty();
    let vault = marked_vault(&scratch);
    fs::remove_dir_all(scratch.path("outer-mark/inner-mark")).unwrap();

    assert_folders_above(
        inspect(&vault, &scratch.0, &scratch.ids(), Some(NOW), SPARE),
        Fail,
        ABOVE_UNREADABLE,
    );
}

#[test]
fn folders_above_reports_an_ancestor_it_cannot_enter_to_look_below() {
    let scratch = Vault::empty();
    let vault = marked_vault(&scratch);
    let ids = scratch.ids();
    if ids.root == 0 {
        eprintln!("root can enter the mode-000 ancestor; this case requires an unprivileged user");
        return;
    }
    scratch.mode("outer-mark", 0);
    let lines = inspect(&vault, &scratch.0, &ids, Some(NOW), SPARE);
    scratch.mode("outer-mark", 0o755);

    assert_folders_above(lines, Fail, ABOVE_UNREADABLE);
}

#[test]
fn a_database_that_is_missing_half_made_or_cut_off() {
    for (check, name, at) in [
        (SYSTEM, "system.db", "data/system.db"),
        (LOGIN, "auth/auth.db", "auth/auth.db"),
    ] {
        let vault = Vault::healthy();
        let file = vault.path(at);
        for length in [0, 99] {
            fs::write(&file, vec![0; length]).unwrap();
            vault.fails(
                check,
                &format!("{name} was never made whole: it holds nothing and may be removed if the vault is not running"),
            );
        }
        // An empty log holds nothing either.
        let log = vault.path(&format!("{at}-wal"));
        fs::write(&log, "").unwrap();
        vault.fails(check, "may be removed");
        fs::write(&log, "x").unwrap();
        vault.fails(check, "delete neither");
        fs::remove_file(log).unwrap();

        fs::remove_file(&file).unwrap();
        vault.fails(check, &format!("{name} is missing"));
        fs::create_dir(&file).unwrap();
        vault.fails(check, &format!("{name} cannot be read"));
        fs::remove_dir(&file).unwrap();
        symlink("/dev/null", &file).unwrap();
        vault.fails(check, &format!("{name} cannot be read"));
        // A link to a file that is long enough: followed, it would pass for the database.
        fs::remove_file(&file).unwrap();
        fs::write(vault.path("long"), [7; 100]).unwrap();
        symlink(vault.path("long"), &file).unwrap();
        vault.fails(check, &format!("{name} cannot be read"));
    }
}

/// The boundary of the header, by length only.
#[test]
fn a_login_database_of_100_bytes_is_not_opened() {
    let vault = Vault::healthy();
    fs::write(vault.path("auth/auth.db"), [7; 100]).unwrap();
    assert_eq!(vault.only(LOGIN).0, Pass);
}

#[test]
fn a_system_database_whose_creation_was_killed_may_be_removed() {
    const CHILD: &str = "DOCTOR_CREATE";
    if let Ok(path) = std::env::var(CHILD) {
        let _open = inkfold_tenancy::create_database(Path::new(&path)).unwrap();
        std::process::abort();
    }
    let vault = Vault::healthy();
    let file = vault.path("data/system.db");
    fs::remove_file(&file).unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "tests::vault_files::a_system_database_whose_creation_was_killed_may_be_removed",
            "--exact",
        ])
        .env(CHILD, &file)
        .output()
        .unwrap();
    assert!(!child.status.success());
    assert!(fs::metadata(&file).unwrap().len() >= 100);
    vault.fails(
        SYSTEM,
        "system.db was never made whole: it holds nothing and may be removed if the vault is not running",
    );
}

#[test]
fn a_system_database_that_opens_and_is_wrong() {
    let sql = |sql: &str| {
        let vault = Vault::healthy();
        inkfold_tenancy::open_database(&vault.path("data/system.db"))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
        vault
    };
    sql("INSERT INTO migration VALUES('system', 6, 5)").fails(SYSTEM, "newer version");
    sql("DELETE FROM migration").fails(SYSTEM, "another database; do not delete it");
    sql("INSERT INTO account VALUES('x', 'anna', 'owner', 'active', 1, 1, NULL, 1), (NULL, 'ben', 'member', 'active', 1, 1, NULL, 1)")
        .fails(SYSTEM, "system.db holds 2 damaged ids");
    let vault = Vault::healthy();
    fs::write(vault.path("data/system.db"), [7; 5000]).unwrap();
    vault.fails(SYSTEM, "system.db cannot be read");

    // A copy of a healthy database and its log, without the index.
    let vault = Vault::healthy();
    fs::write(vault.path("data/system.db-wal"), "x").unwrap();
    vault.fails(SYSTEM, "start the vault");
}

#[test]
fn accounts_without_a_usable_database_are_counted() {
    let vault = Vault::healthy();
    // What is no directory is no account.
    fs::write(vault.path("data/accounts/note"), "").unwrap();
    assert_eq!(vault.only(ACCOUNTS).0, Pass);
    fs::write(vault.path(&account_db(ANNA)), [0; 99]).unwrap();
    vault.fails(ACCOUNTS, "1 of 2 accounts");
    fs::remove_file(vault.path(&account_db(BEN))).unwrap();
    vault.fails(ACCOUNTS, "2 of 2 accounts");
}

#[test]
fn directories_of_blobs_that_a_sweep_fails_at_are_counted() {
    let vault = Vault::healthy();
    // The sweep passes over these.
    let passed_over = ["blobs/other", "blobs/AA", "blobs/0a/tmp", "blobs/0a/bc/00"];
    for mode in [0, 0o700] {
        for name in passed_over.map(|name| format!("{ANNA}/{name}")) {
            fs::create_dir_all(vault.path(&name)).unwrap();
            vault.mode(&name, mode);
        }
        assert_eq!(vault.only(BLOBS).0, Pass);
    }
    let closed = ["blobs/tmp", "blobs/0a/bc", "blobs/ff"].map(|name| format!("{ANNA}/{name}"));
    for (count, name) in (1..).zip(&closed) {
        // Root can list it all the same; the vault cannot.
        vault.mode(name, 0);
        vault.fails(BLOBS, &format!("{count} directories cannot be read"));
    }
    for name in &closed {
        // Listing needs the one right, looking up what is in it the other.
        vault.mode(name, 0o300);
    }
    vault.fails(BLOBS, "3 directories cannot be read");
    for name in &closed {
        vault.mode(name, 0o400);
    }
    vault.fails(BLOBS, "3 directories cannot be read");
    for name in &closed {
        vault.mode(name, 0o700);
    }
    fs::write(vault.path(&format!("{BEN}/blobs")), "").unwrap();
    vault.fails(BLOBS, "1 directories cannot be read");
}

#[test]
fn a_closed_account_counts_for_both_of_the_checks_of_accounts() {
    let vault = Vault::healthy();
    vault.mode(BEN, 0);
    let lines = vault.lines();
    vault.mode(BEN, 0o700);
    assert!(lines[ACCOUNTS].text.starts_with("1 of 2 accounts"));
    assert!(lines[BLOBS].text.starts_with("1 directories"));

    vault.mode("data/accounts", 0);
    let lines = vault.lines();
    vault.mode("data/accounts", 0o700);
    for check in [ACCOUNTS, BLOBS] {
        assert!(lines[check].text.contains("the directory accounts"));
    }
}

#[test]
fn a_login_database_behind_a_closed_door_is_not_a_missing_one() {
    let vault = Vault::healthy();
    vault.mode("auth", 0);
    let is_root = fs::metadata(vault.path("auth/auth.db")).is_ok();
    let login = vault.lines().swap_remove(LOGIN);
    vault.mode("auth", 0o700);
    assert_eq!(login.outcome, if is_root { Pass } else { Fail });
    assert_eq!(login.text.contains("cannot be read"), !is_root);
}

#[test]
fn accounts_that_cannot_be_listed_fail_both_of_their_checks() {
    let vault = Vault::healthy();
    fs::remove_dir_all(vault.path("data/accounts")).unwrap();
    fs::write(vault.path("data/accounts"), "").unwrap();
    let lines = vault.lines();
    for check in [ACCOUNTS, BLOBS] {
        assert_eq!(lines[check].outcome, Fail);
        assert!(lines[check].text.contains("the directory accounts"));
    }
    assert_eq!(lines[OWNERS].outcome, Fail);
    fs::remove_file(vault.path("data/accounts")).unwrap();
    assert!(vault.lines()[OWNERS].text.contains("not every file"));
}

#[test]
fn the_rights_of_auth_are_exactly_0700() {
    let vault = Vault::healthy();
    for mode in [0o710, 0o701, 0o750, 0o755, 0o1700] {
        vault.mode("auth", mode);
        vault.fails(RIGHTS, "must have the mode 0700");
    }
    fs::remove_dir_all(vault.path("auth")).unwrap();
    fs::write(vault.path("auth"), "").unwrap();
    vault.mode("auth", 0o700);
    assert_eq!(vault.lines()[RIGHTS].text, "auth is not a directory");
}

/// Only root can give a file away, so any other user asks for an owner that nothing here has.
#[test]
fn what_belongs_to_another_user_is_counted() {
    let vault = Vault::healthy();
    let data = vault.path("data");
    let owner = fs::metadata(&data).unwrap().uid();
    assert_eq!(strangers(&data, owner), Some(0));
    // `accounts`, two accounts with a database each, `blobs` with its six directories, and `system.db`.
    assert_eq!(strangers(&data, owner + 1), Some(1 + 4 + 7 + 1));
    // The log and the index of `system.db` count; the login database and the snapshots do not.
    for name in ["system.db-wal", "system.db-shm", "snapshots", "closing"] {
        fs::write(data.join(name), "").unwrap();
    }
    assert_eq!(strangers(&data, owner + 1), Some(15));

    let vault = Vault::healthy();
    if chown(vault.path(&account_db(BEN)), Some(owner + 1), None).is_ok() {
        vault.fails(OWNERS, "1 files or directories do not belong");
    }
}

#[test]
fn a_file_that_cannot_be_looked_at_does_not_pass_for_one_of_the_right_owner() {
    let vault = Vault::healthy();
    let closed = format!("{ANNA}/blobs/0a");
    // Not to be listed, and to be listed but not entered.
    for mode in [0, 0o400] {
        vault.mode(&closed, mode);
        // As root everything can be looked at all the same.
        let is_root = fs::metadata(vault.path(&closed).join("bc")).is_ok();
        let owners = vault.lines().swap_remove(OWNERS);
        vault.mode(&closed, 0o700);
        assert_eq!(owners.outcome, if is_root { Pass } else { Fail });
        assert_eq!(owners.text.contains("not every file"), !is_root);
    }
}

#[test]
fn the_ids_are_those_of_the_vault() {
    let Ids {
        root,
        core,
        auth_owner,
        logins_of,
    } = IDS;
    assert_eq!(
        [root, core, auth_owner, logins_of],
        [0, 47201, 47202, 47202]
    );
}

#[test]
fn the_folder_of_the_vault_is_roots_and_only_root_may_write_in_it() {
    let vault = Vault::healthy();
    for mode in [0o775, 0o757, 0o777] {
        vault.mode("", mode);
        vault.fails(FOLDER, "no other user can write in");
    }
    for mode in [0o700, 0o711, 0o1755] {
        vault.mode("", mode);
        assert_eq!(vault.only(FOLDER).0, Pass);
    }
    let mut ids = vault.ids();
    ids.root += 1;
    assert_eq!(
        inspect(&vault.0, vault.top(), &ids, Some(NOW), SPARE)[FOLDER].outcome,
        Fail
    );
    // An empty folder with a good mode: this line alone passes.
    let empty = Vault::empty();
    empty.mode("", 0o755);
    fs::set_permissions(empty.top(), Permissions::from_mode(0o757)).unwrap();
    let passing: Vec<_> = inspect(&empty.0, empty.top(), &empty.ids(), Some(NOW), None)
        .iter()
        .enumerate()
        .filter(|(_, line)| line.outcome == Pass)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(passing, [FOLDER]);
    // Nor is a file, even one that only its owner may write.
    let file = vault.path("file");
    fs::write(&file, "").unwrap();
    vault.mode("file", 0o644);
    assert_eq!(
        inspect(&file, vault.top(), &vault.ids(), Some(NOW), SPARE)[FOLDER].outcome,
        Fail
    );
    // A link to the folder is not the folder.
    let link = vault.path("link");
    symlink(&vault.0, &link).unwrap();
    assert_eq!(
        inspect(&link, vault.top(), &vault.ids(), Some(NOW), SPARE)[FOLDER].outcome,
        Fail
    );
}

#[test]
fn auth_and_backup_are_directories_of_their_owners_with_the_mode_0700() {
    for (check, name, mode_text, owner_text, missing_text) in [
        (
            RIGHTS,
            "auth",
            "the directory auth must have the mode 0700",
            "the directory auth must belong to vault-auth",
            "the directory auth is missing or cannot be read; run doctor as root",
        ),
        (
            BACKUP,
            "backup",
            "backup must be a directory of root's with the mode 0700",
            "backup must be a directory of root's with the mode 0700",
            "backup must be a directory of root's with the mode 0700",
        ),
    ] {
        let not_a_directory = if check == RIGHTS {
            "auth is not a directory"
        } else {
            missing_text
        };
        let vault = Vault::healthy();
        let text = |ids: &Ids| {
            inspect(&vault.0, vault.top(), ids, Some(NOW), SPARE)
                .swap_remove(check)
                .text
        };
        let mut other = vault.ids();
        other.auth_owner += 1;
        other.root += 1;
        assert_eq!(text(&other), owner_text);
        for mode in [0o1700, 0o2700] {
            vault.mode(name, mode);
            assert_eq!(text(&vault.ids()), mode_text, "{mode:o}");
        }
        vault.mode(name, 0o750);
        assert_eq!(text(&vault.ids()), mode_text);
        // The mode is judged before the owner.
        assert_eq!(text(&other), mode_text);
        vault.mode(name, 0o700);

        let folder = vault.path(name);
        fs::rename(&folder, vault.path("good")).unwrap();
        assert_eq!(text(&vault.ids()), missing_text, "{name} missing");
        symlink(vault.path("good"), &folder).unwrap();
        assert_eq!(text(&vault.ids()), not_a_directory, "{name} a link");
        fs::remove_file(&folder).unwrap();
        fs::write(&folder, "").unwrap();
        vault.mode(name, 0o700);
        assert_eq!(text(&vault.ids()), not_a_directory, "{name} a file");
    }
}

#[test]
fn anything_named_data_auth_fails() {
    let vault = Vault::healthy();
    let old = vault.path("data/auth");
    let words = "data/auth is there or cannot be looked at";
    fs::create_dir(&old).unwrap();
    vault.fails(OLD_LOGIN, words);
    fs::remove_dir(&old).unwrap();
    fs::write(&old, "").unwrap();
    vault.fails(OLD_LOGIN, words);
    fs::remove_file(&old).unwrap();
    for target in [vault.path("auth"), vault.path("nothing")] {
        symlink(target, &old).unwrap();
        vault.fails(OLD_LOGIN, words);
        fs::remove_file(&old).unwrap();
    }
}

#[test]
fn backups_and_restore_folders_below_data_are_counted() {
    let vault = Vault::healthy();
    for name in [
        "backup/backup-1",
        "data/backup-1",
        "data/snapshots/other",
        "data/snapshots/replaced-1",
    ] {
        fs::create_dir_all(vault.path(name)).unwrap();
        assert_eq!(vault.lines()[COPIES].outcome, Pass, "{name}");
    }
    let found = [
        "data/replaced-1",
        "data/incoming-1",
        "data/snapshots/backup-1",
    ];
    for name in found {
        fs::create_dir(vault.path(name)).unwrap();
        vault.fails(COPIES, "1 folders of backups or restores lie in data");
        fs::remove_dir(vault.path(name)).unwrap();
    }
    for name in found {
        fs::create_dir(vault.path(name)).unwrap();
    }
    vault.fails(COPIES, "3 folders of backups or restores lie in data");
    // What is no directory in the place of `snapshots` is not looked through.
    fs::remove_dir_all(vault.path("data/snapshots")).unwrap();
    fs::write(vault.path("data/snapshots"), "").unwrap();
    vault.fails(COPIES, "data cannot be looked through");
    fs::remove_file(vault.path("data/snapshots")).unwrap();
    symlink(vault.path("backup"), vault.path("data/snapshots")).unwrap();
    vault.fails(COPIES, "data cannot be looked through");
}

#[test]
fn what_is_directly_in_data_and_belongs_to_vault_auth_is_counted() {
    let vault = Vault::healthy();
    let own = vault.ids().auth_owner;
    let mut ids = vault.ids();
    ids.logins_of = own;
    let entries = fs::read_dir(vault.path("data")).unwrap().count();
    // `system.db` and `accounts` at least; what lies deeper is not counted.
    assert!(entries >= 2);
    let line = inspect(&vault.0, vault.top(), &ids, Some(NOW), SPARE).swap_remove(LOGINS);
    assert_eq!(line.outcome, Fail);
    assert!(
        line.text
            .starts_with(&format!("{entries} entries in data belong to vault-auth")),
        "{}",
        line.text
    );
    assert_eq!(vault.lines()[LOGINS].outcome, Pass);
}

/// The merged comparison with the owner of `data` passed a tree that is all of one other user.
#[test]
fn owners_compares_with_vault_core_and_not_with_the_owner_of_data() {
    let vault = Vault::healthy();
    let mut ids = vault.ids();
    ids.core += 1;
    assert_eq!(
        inspect(&vault.0, vault.top(), &ids, Some(NOW), SPARE)[OWNERS].outcome,
        Fail
    );
}

#[test]
fn a_link_in_the_place_of_data_is_not_data() {
    let vault = Vault::healthy();
    fs::rename(vault.path("data"), vault.path("good")).unwrap();
    symlink(vault.path("good"), vault.path("data")).unwrap();
    let lines = vault.lines();
    for check in [OWNERS, OLD_LOGIN, COPIES, LOGINS] {
        assert_eq!(lines[check].outcome, Fail, "{}", lines[check].name);
    }
}

#[test]
fn a_data_that_cannot_be_listed_passes_nothing_for_want_of_input() {
    let vault = Vault::healthy();
    fs::create_dir(vault.path("data/snapshots")).unwrap();
    // As root everything can be looked at all the same.
    let is_root = fs::metadata(&vault.0).unwrap().uid() == 0;
    // Not to be listed; to be listed but not entered; and `snapshots` alone closed.
    for (name, mode, failing) in [
        ("data", 0o300, &[COPIES, LOGINS][..]),
        ("data", 0o400, &[COPIES, LOGINS, OLD_LOGIN][..]),
        ("data/snapshots", 0, &[COPIES][..]),
    ] {
        vault.mode(name, mode);
        let lines = vault.lines();
        vault.mode(name, 0o755);
        for &check in failing {
            assert_eq!(
                lines[check].outcome,
                if is_root { Pass } else { Fail },
                "{} at {mode:o}",
                lines[check].name
            );
        }
    }
}

#[test]
fn inv_7_no_line_names_an_account_or_the_vault_folder() {
    let vault = Vault::healthy();
    for name in [
        "data/auth",
        "data/replaced-a1a1a1a1",
        "data/snapshots/backup-b2b2b2b2",
    ] {
        fs::create_dir_all(vault.path(name)).unwrap();
    }
    fs::remove_file(vault.path(&account_db(ANNA))).unwrap();
    vault.mode(BEN, 0);
    vault.mode("auth", 0o755);
    let ids = Ids {
        root: 61_001,
        core: 61_002,
        auth_owner: 61_003,
        logins_of: vault.ids().auth_owner,
    };
    let before = everything_but(&vault);
    let mut out = Vec::new();
    report(
        inspect(&vault.0, vault.top(), &ids, Some(NOW), SPARE),
        crate::web::not_checked(),
        &mut out,
    )
    .unwrap();
    assert_eq!(everything_but(&vault), before);
    vault.mode(BEN, 0o700);
    let text = String::from_utf8(out).unwrap();
    for secret in ["a1a1", "b2b2", "6100", vault.0.to_str().unwrap()] {
        assert!(!text.contains(secret), "{secret}: {text}");
    }
}

/// The tree, but for the closed account, which only root could read.
fn everything_but(vault: &Vault) -> Vec<(PathBuf, u32, u32, i64, i64, Vec<u8>)> {
    vault.mode(BEN, 0o700);
    let found = everything(&vault.0);
    vault.mode(BEN, 0);
    found
}

/// The ids of the product, without root: nothing here is `vault-auth`'s or `vault-core`'s. A wrong
/// `logins_of` inside `doctor` needs a run as root to be seen.
#[test]
fn doctor_looks_at_the_given_folder_with_the_ids_of_the_product() {
    let vault = Vault::healthy();
    let mut out = Vec::new();
    doctor(&vault.0, crate::web::not_checked(), &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    for line in [
        "PASS  system database: ",
        "FAIL  rights of auth: the directory auth must belong to vault-auth\n",
        " files or directories do not belong to vault-core, ",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    assert!(!text.contains("the free space cannot be read"), "{text}");
    // The clock of the machine: a set of 2020 is old, and one of 9999 is still to come.
    fs::remove_dir(vault.path(YOUNG)).unwrap();
    for (name, words) in [
        (
            "backup/backup-20200101T000000Z",
            "younger than 48 hours; make",
        ),
        ("backup/backup-99990101T000000Z", "after this host's clock"),
    ] {
        fs::create_dir(vault.path(name)).unwrap();
        let mut out = Vec::new();
        doctor(&vault.0, crate::web::not_checked(), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(words), "{words}: {text}");
    }
}

/// With the folder lines failing, a tool that repaired what it looks at would change something.
#[test]
fn a_vault_that_is_wrong_is_not_repaired() {
    let vault = Vault::healthy();
    for name in ["data/auth", "data/replaced-1"] {
        fs::create_dir(vault.path(name)).unwrap();
    }
    for (name, mode) in [("", 0o777), ("auth", 0o750), ("backup", 0o750)] {
        vault.mode(name, mode);
    }
    let state = || (fs::metadata(&vault.0).unwrap().mode(), everything(&vault.0));
    let before = state();
    let lines = vault.lines();
    for check in [FOLDER, RIGHTS, BACKUP, OLD_LOGIN, COPIES] {
        assert_eq!(lines[check].outcome, Fail, "{}", lines[check].name);
    }
    assert_eq!(state(), before);
}

#[test]
fn a_link_in_the_place_of_accounts_is_not_looked_through() {
    let vault = Vault::healthy();
    fs::rename(vault.path("data/accounts"), vault.path("good")).unwrap();
    symlink(vault.path("good"), vault.path("data/accounts")).unwrap();
    let lines = vault.lines();
    for check in [ACCOUNTS, BLOBS, OWNERS] {
        assert_eq!(lines[check].outcome, Fail, "{}", lines[check].name);
    }
}

#[test]
fn below_a_tenth_of_free_space_fails() {
    let vault = Vault::healthy();
    let space =
        |found| inspect(&vault.0, vault.top(), &vault.ids(), Some(NOW), found).swap_remove(SPACE);
    for found in [(10, 100), (u64::MAX, u64::MAX), (1, 1)] {
        assert_eq!(space(Some(found)).outcome, Pass, "{found:?}");
    }
    for found in [(9, 100), (0, 1), (u64::MAX / 11, u64::MAX)] {
        let line = space(Some(found));
        assert_eq!(line.outcome, Fail, "{found:?}");
        assert!(line.text.starts_with("less than a tenth"), "{}", line.text);
    }
    for found in [None, Some((0, 0))] {
        let line = space(found);
        assert_eq!(
            (line.outcome, line.text.as_str()),
            (Fail, "the free space cannot be read")
        );
    }
}

#[test]
fn the_free_space_is_that_of_the_folders_disk() {
    let vault = Vault::empty();
    let (free_blocks, blocks) = free(&vault.0).unwrap();
    assert!(blocks > 0 && free_blocks <= blocks);
    assert_eq!(free(&vault.path("missing")), None);
}

/// The numbers are those that `date -u` gives.
#[test]
fn the_name_of_a_set_gives_its_time() {
    for (name, time) in [
        ("backup-19700101T000000Z", 0),
        ("backup-20000229T123456Z", 951_827_696),
        ("backup-20271231T230000Z", 1_830_294_000),
        ("backup-20280229T235959Z", 1_835_481_599),
        ("backup-20280301T000000Z", 1_835_481_600),
        ("backup-21000301T000000Z", 4_107_542_400),
    ] {
        assert_eq!(set_time(name), Some(time), "{name}");
    }
    for name in [
        "backup-2027",
        "backup-20281315T110000Z",
        "backup-20280015T110000Z",
        "backup-20280600T110000Z",
        "backup-20280631T110000Z",
        "backup-20270229T110000Z",
        "backup-21000229T110000Z",
        "backup-19691231T235959Z",
        "backup-20280615T240000Z",
        "backup-20280615T116000Z",
        "backup-20280615T110060Z",
        "backup-20280615 110000Z",
        "backup-20280615T110000",
        "backup-20280615T110000z",
        "backup-20280615T110000Z0",
        "backup-2028061+T110000Z",
        "backup-20280615T11000\u{e9}",
        ".backup-20280615T110000Z.part",
        "Backup-20280615T110000Z",
        "20280615T110000Z",
    ] {
        assert_eq!(set_time(name), None, "{name}");
    }
}

/// The line on the backup sets of a healthy vault with these sets and no other.
fn sets_line(names: &[&str], now: Option<u64>) -> (Outcome, String) {
    let vault = Vault::healthy();
    fs::remove_dir(vault.path(YOUNG)).unwrap();
    for name in names {
        fs::create_dir_all(vault.path("backup").join(name)).unwrap();
    }
    let line = inspect(&vault.0, vault.top(), &vault.ids(), now, SPARE).swap_remove(SETS);
    (line.outcome, line.text)
}

const NONE_YOUNG: &str = "there is no backup set younger than 48 hours; make a backup";

#[test]
fn a_set_is_young_for_less_than_48_hours() {
    assert_eq!(sets_line(&["backup-20280613T120001Z"], Some(NOW)).0, Pass);
    assert_eq!(sets_line(&["backup-20280615T120000Z"], Some(NOW)).0, Pass);
    assert_eq!(
        sets_line(&["backup-20280613T120000Z"], Some(NOW)),
        (Fail, NONE_YOUNG.into())
    );
    assert_eq!(
        sets_line(&["backup-20280615T120001Z"], Some(NOW)),
        (Fail, "the set's date is after this host's clock".into())
    );
    assert_eq!(
        sets_line(&["backup-20280615T110000Z"], None),
        (Fail, "this machine's clock is before 1970".into())
    );
}

/// The order of a listing is the file system's, so names are tried until it gives no young set first.
#[test]
fn the_newest_set_counts_not_the_first_that_is_listed() {
    let older_first = (0..60).any(|second| {
        let vault = Vault::healthy();
        fs::remove_dir(vault.path(YOUNG)).unwrap();
        let young = format!("backup-20280615T1100{second:02}Z");
        for name in ["backup-20280101T000000Z", &young, "backup-20280102T000000Z"] {
            fs::create_dir(vault.path("backup").join(name)).unwrap();
        }
        let first = fs::read_dir(vault.path("backup"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(vault.lines()[SETS].outcome, Pass, "{young}");
        first.file_name() != young.as_str()
    });
    assert!(older_first);
    // One in the future fails the line although another is young.
    assert_eq!(
        sets_line(
            &["backup-20280615T110000Z", "backup-20281231T000000Z"],
            Some(NOW)
        )
        .0,
        Fail
    );
}

#[test]
fn what_is_no_set_does_not_count() {
    for name in [
        ".backup-20280615T110000Z.part",
        "backup-2027",
        "backup-20281315T110000Z",
        "backup-20280615T240000Z",
    ] {
        assert_eq!(
            sets_line(&[name], Some(NOW)),
            (Fail, NONE_YOUNG.into()),
            "{name}"
        );
    }
    let vault = Vault::healthy();
    fs::remove_dir(vault.path(YOUNG)).unwrap();
    // `vault-core`'s own copy is no set of the vault's folder.
    fs::create_dir_all(vault.path("data/snapshots/backup-20280615T110000Z")).unwrap();
    assert_eq!(vault.lines()[SETS].text, NONE_YOUNG);
    fs::write(vault.path(YOUNG), "").unwrap();
    assert_eq!(vault.lines()[SETS].text, NONE_YOUNG);
    fs::remove_file(vault.path(YOUNG)).unwrap();
    symlink(vault.path("data"), vault.path(YOUNG)).unwrap();
    assert_eq!(vault.lines()[SETS].text, NONE_YOUNG);
    fs::remove_dir_all(vault.path("backup")).unwrap();
    assert_eq!(
        vault.lines()[SETS].text,
        "the directory backup is missing or cannot be read; run doctor as root"
    );
}

#[test]
fn an_unfinished_restore_fails_and_a_finished_one_is_only_said() {
    let closing = "; a restore has finished, and the next start of the vault ends every login";
    let vault = Vault::healthy();
    for mark in ["data/closing", "auth/closing"] {
        fs::write(vault.path(mark), "").unwrap();
        assert_eq!(
            vault.only(SETS),
            (
                Pass,
                format!("a backup set is younger than 48 hours{closing}")
            )
        );
        fs::remove_file(vault.path(mark)).unwrap();
    }
    fs::write(vault.path("data/restoring"), "").unwrap();
    vault.fails(SETS, "a restore did not finish; run the restore again");
    // The first cause that applies, and the sentence on a finished one after it.
    fs::write(vault.path("auth/closing"), "").unwrap();
    fs::create_dir(vault.path("backup/replaced-x")).unwrap();
    assert_eq!(
        inspect(&vault.0, vault.top(), &vault.ids(), None, SPARE)[SETS].text,
        format!("a restore did not finish; run the restore again{closing}")
    );
    fs::remove_file(vault.path("data/restoring")).unwrap();
    // A mark that leads nowhere is there too.
    symlink(vault.path("nothing"), vault.path("data/restoring")).unwrap();
    vault.fails(SETS, "a restore did not finish");
    // A mark that cannot be looked at may be there: here `data` is a file.
    fs::remove_dir_all(vault.path("data")).unwrap();
    fs::write(vault.path("data"), "").unwrap();
    assert!(
        vault.lines()[SETS]
            .text
            .starts_with("a restore did not finish")
    );
}

#[test]
fn what_a_restore_put_aside_is_counted_with_its_size() {
    let vault = Vault::healthy();
    let aside = vault.path("backup/replaced-x");
    fs::create_dir_all(aside.join("accounts")).unwrap();
    fs::write(vault.path("large"), vec![0; 5 << 20]).unwrap();
    symlink(vault.path("large"), aside.join("link")).unwrap();
    symlink(&vault.0, aside.join("folder")).unwrap();
    let text = |mib: &str| {
        format!(
            "1 folders that a restore put aside lie in backup, {mib} MiB; they may hold the only copy of \
             newer mail, so look before you remove them"
        )
    };
    assert_eq!(vault.only(SETS), (Fail, text("0")));
    fs::write(aside.join("one"), vec![0; 1 << 20]).unwrap();
    assert_eq!(vault.only(SETS), (Fail, text("1")));
    fs::write(aside.join("accounts/two"), "x").unwrap();
    assert_eq!(vault.only(SETS), (Fail, text("2")));
    fs::create_dir(vault.path("backup/replaced-y")).unwrap();
    assert!(vault.lines()[SETS].text.starts_with("2 folders"));
}

#[test]
fn the_walk_of_what_was_put_aside_stops_at_its_budget() {
    let more = |vault: &Vault| {
        let line = vault.only(SETS);
        assert_eq!(line.0, Fail);
        line.1.contains(", more than 0 MiB;")
    };
    let vault = Vault::healthy();
    let aside = vault.path("backup/replaced-x");
    fs::create_dir(&aside).unwrap();
    for at in 0..10_000 {
        fs::File::create(aside.join(at.to_string())).unwrap();
    }
    assert!(!more(&vault));
    fs::File::create(aside.join("last")).unwrap();
    assert!(more(&vault));

    let vault = Vault::healthy();
    let deepest = vault.path("backup/replaced-x/1/2/3/4/5/6/7/8");
    fs::create_dir_all(&deepest).unwrap();
    assert!(!more(&vault));
    fs::create_dir(deepest.join("9")).unwrap();
    assert!(more(&vault));

    // What cannot be listed was not counted either.
    let vault = Vault::healthy();
    fs::create_dir_all(vault.path("backup/replaced-x/closed")).unwrap();
    vault.mode("backup/replaced-x/closed", 0);
    let is_root = fs::metadata(&vault.0).unwrap().uid() == 0;
    let said = more(&vault);
    vault.mode("backup/replaced-x/closed", 0o700);
    assert_eq!(said, !is_root);
    // Nor what can be listed and not looked at.
    fs::write(vault.path("backup/replaced-x/closed/mail"), "").unwrap();
    vault.mode("backup/replaced-x/closed", 0o400);
    let said = more(&vault);
    vault.mode("backup/replaced-x/closed", 0o700);
    assert_eq!(said, !is_root);
}

#[test]
fn the_backup_lines_change_no_file() {
    let vault = Vault::healthy();
    fs::create_dir_all(vault.path("backup/replaced-x/accounts")).unwrap();
    fs::write(vault.path("backup/replaced-x/accounts/mail"), "x").unwrap();
    for mark in ["data/closing", "data/restoring"] {
        fs::write(vault.path(mark), "").unwrap();
    }
    let before = everything(&vault.0);
    vault.lines();
    assert_eq!(everything(&vault.0), before);
    fs::remove_file(vault.path("data/restoring")).unwrap();
    let after_removal = everything(&vault.0);
    vault.lines();
    assert_eq!(everything(&vault.0), after_removal);
    assert_ne!(before, after_removal);
}

#[test]
fn doctor_measures_the_disk_of_the_given_folder() {
    let vault = Vault::empty();
    let mut out = Vec::new();
    doctor(&vault.path("missing"), crate::web::not_checked(), &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("FAIL  space: the free space cannot be read\n"),
        "{text}"
    );
}

/// The name of a set made at `time`, in seconds since 1970 UTC.
fn set_name(time: u64) -> String {
    let (mut days, rest) = (time / 86_400, time % 86_400);
    let leap = |year: u64| {
        u64::from(year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)))
    };
    let mut year = 1970;
    while days >= 365 + leap(year) {
        days -= 365 + leap(year);
        year += 1;
    }
    let mut month = 1;
    for length in [31, 28 + leap(year), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] {
        if days < length {
            break;
        }
        days -= length;
        month += 1;
    }
    let name = format!(
        "backup-{year:04}{month:02}{:02}T{:02}{:02}{:02}Z",
        days + 1,
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    );
    assert_eq!(set_time(&name), Some(time), "{name}");
    name
}

/// A clock in `doctor` that is off by more than an hour, either way, changes one of these.
#[test]
fn doctor_judges_a_set_by_the_clock_of_the_machine() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let hour = 60 * 60;
    for (made, line) in [
        (
            now - 47 * hour,
            "PASS  backup: a backup set is younger than 48 hours\n".to_owned(),
        ),
        (now - 49 * hour, format!("FAIL  backup: {NONE_YOUNG}\n")),
        (
            now + hour,
            "FAIL  backup: the set's date is after this host's clock\n".to_owned(),
        ),
    ] {
        let vault = Vault::healthy();
        fs::remove_dir(vault.path(YOUNG)).unwrap();
        fs::create_dir(vault.path("backup").join(set_name(made))).unwrap();
        let mut out = Vec::new();
        doctor(&vault.0, crate::web::not_checked(), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(&line), "{line}: {text}");
    }
}

#[test]
fn the_clock_is_judged_before_the_folder_backup() {
    let vault = Vault::healthy();
    fs::remove_dir_all(vault.path("backup")).unwrap();
    let line = inspect(&vault.0, vault.top(), &vault.ids(), None, SPARE).swap_remove(SETS);
    assert_eq!(
        (line.outcome, line.text.as_str()),
        (Fail, "this machine's clock is before 1970")
    );
}

#[test]
fn a_file_or_a_link_named_replaced_fails_beside_a_young_set() {
    let vault = Vault::healthy();
    let aside = vault.path("backup/replaced-x");
    let words = "1 folders that a restore put aside";
    fs::write(&aside, "").unwrap();
    vault.fails(SETS, words);
    fs::remove_file(&aside).unwrap();
    for target in [vault.path("auth"), vault.path("nothing")] {
        symlink(target, &aside).unwrap();
        vault.fails(SETS, words);
        fs::remove_file(&aside).unwrap();
    }
}
