//! Every directory here is real, and so is each database that has to be whole.

use crate::report::Outcome::{self, Fail, NotCheckedYet, Pass};
use crate::vault_files::{doctor, inspect, strangers};
use inkfold_tenancy::system::SystemDb;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

const ANNA: &str = "accounts/a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1";
const BEN: &str = "accounts/b2b2b2b2-b2b2-b2b2-b2b2-b2b2b2b2b2b2";

const PASSING: &str = "\
PASS  system database: system.db can be read and holds no damaged id
PASS  login database: auth/auth.db is there; only its length was checked
PASS  account databases: each of the 2 accounts has its file; only the lengths were checked
PASS  blob directories: every directory can be read
PASS  rights of auth: only the owner may enter the directory auth; who that is was not checked
PASS  owners: system.db and all that is in accounts belong to the owner of the data directory
NOT CHECKED YET  backup: the vault makes no backups yet
NOT CHECKED YET  space: this version cannot measure the free space
NOT CHECKED  web address: no web name was given
NOT CHECKED  CAA: no web name was given
";

const SYSTEM: usize = 0;
const LOGIN: usize = 1;
const ACCOUNTS: usize = 2;
const BLOBS: usize = 3;
const RIGHTS: usize = 4;
const OWNERS: usize = 5;

/// A data directory of its own for one test, removed at the end.
struct Vault(PathBuf);

impl Vault {
    fn empty() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let exe = std::env::current_exe().unwrap();
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("{}-{next}", std::process::id());
        let path = exe.parent().unwrap().join("doctor-tests").join(name);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// Two accounts, one of them with mail, and nothing wrong.
    fn healthy() -> Self {
        let vault = Self::empty();
        for dir in ["auth", BEN] {
            fs::create_dir_all(vault.path(dir)).unwrap();
        }
        for dir in ["blobs/tmp", "blobs/0a/bc", "blobs/0a/bd", "blobs/ff/00"] {
            fs::create_dir_all(vault.path(ANNA).join(dir)).unwrap();
        }
        vault.mode("auth", 0o700);
        drop(SystemDb::create(&vault.path("system.db"), 5).unwrap());
        for file in ["auth/auth.db".into(), account_db(ANNA), account_db(BEN)] {
            drop(inkfold_tenancy::create_database(&vault.path(&file)).unwrap());
        }
        vault
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn mode(&self, name: &str, mode: u32) {
        fs::set_permissions(self.path(name), Permissions::from_mode(mode)).unwrap();
    }

    /// The report, which must be the passing one but for one line.
    fn only(&self, wrong: usize) -> (Outcome, String) {
        let mut lines = inspect(&self.0);
        let mut healthy = inspect(&Self::healthy().0);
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
        fs::remove_dir_all(&self.0).ok();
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
    let mut report = Vec::new();
    // Two checks cannot be made yet.
    assert_eq!(
        doctor(&vault.0, crate::web::not_checked(), &mut report).unwrap(),
        1
    );
    assert_eq!(String::from_utf8(report).unwrap(), PASSING);
    assert_eq!(everything(&vault.0), before);
}

#[test]
fn an_empty_or_missing_directory_fails_every_check_that_is_made() {
    let vault = Vault::empty();
    for dir in [vault.0.clone(), vault.path("missing")] {
        let outcomes: Vec<_> = inspect(&dir).iter().map(|line| line.outcome).collect();
        let later = NotCheckedYet;
        assert_eq!(outcomes, [Fail, Fail, Fail, Fail, Fail, Fail, later, later]);
    }
}

#[test]
fn a_database_that_is_missing_half_made_or_cut_off() {
    for (check, name) in [(SYSTEM, "system.db"), (LOGIN, "auth/auth.db")] {
        let vault = Vault::healthy();
        let file = vault.path(name);
        for length in [0, 99] {
            fs::write(&file, vec![0; length]).unwrap();
            vault.fails(
                check,
                &format!("{name} was never made whole: it holds nothing and may be removed if the vault is not running"),
            );
        }
        // An empty log holds nothing either.
        let log = vault.path(&format!("{name}-wal"));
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
    let file = vault.path("system.db");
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
        inkfold_tenancy::open_database(&vault.path("system.db"))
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
    fs::write(vault.path("system.db"), [7; 5000]).unwrap();
    vault.fails(SYSTEM, "system.db cannot be read");

    // A copy of a healthy database and its log, without the index.
    let vault = Vault::healthy();
    fs::write(vault.path("system.db-wal"), "x").unwrap();
    vault.fails(SYSTEM, "start the vault");
}

#[test]
fn accounts_without_a_usable_database_are_counted() {
    let vault = Vault::healthy();
    // What is no directory is no account.
    fs::write(vault.path("accounts/note"), "").unwrap();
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
    let lines = inspect(&vault.0);
    vault.mode(BEN, 0o700);
    assert!(lines[ACCOUNTS].text.starts_with("1 of 2 accounts"));
    assert!(lines[BLOBS].text.starts_with("1 directories"));

    vault.mode("accounts", 0);
    let lines = inspect(&vault.0);
    vault.mode("accounts", 0o700);
    for check in [ACCOUNTS, BLOBS] {
        assert!(lines[check].text.contains("the directory accounts"));
    }
}

#[test]
fn a_login_database_behind_a_closed_door_is_not_a_missing_one() {
    let vault = Vault::healthy();
    vault.mode("auth", 0);
    let is_root = fs::metadata(vault.path("auth/auth.db")).is_ok();
    let login = inspect(&vault.0).swap_remove(LOGIN);
    vault.mode("auth", 0o700);
    assert_eq!(login.outcome, if is_root { Pass } else { Fail });
    assert_eq!(login.text.contains("cannot be read"), !is_root);
}

#[test]
fn accounts_that_cannot_be_listed_fail_both_of_their_checks() {
    let vault = Vault::healthy();
    fs::remove_dir_all(vault.path("accounts")).unwrap();
    fs::write(vault.path("accounts"), "").unwrap();
    let lines = inspect(&vault.0);
    for check in [ACCOUNTS, BLOBS] {
        assert_eq!(lines[check].outcome, Fail);
        assert!(lines[check].text.contains("the directory accounts"));
    }
    fs::remove_file(vault.path("accounts")).unwrap();
    assert!(inspect(&vault.0)[OWNERS].text.contains("not every file"));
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
    assert_eq!(inspect(&vault.0)[RIGHTS].text, "auth is not a directory");
}

/// Only root can give a file away, so any other user asks for an owner that nothing here has.
#[test]
fn what_belongs_to_another_user_is_counted() {
    let vault = Vault::healthy();
    let owner = fs::metadata(&vault.0).unwrap().uid();
    assert_eq!(strangers(&vault.0, owner), Some(0));
    // `accounts`, two accounts with a database each, `blobs` with its six directories, and `system.db`.
    assert_eq!(strangers(&vault.0, owner + 1), Some(1 + 4 + 7 + 1));
    // The log and the index of `system.db` count; the login database and the snapshots do not.
    for name in ["system.db-wal", "system.db-shm", "snapshots", "closing"] {
        fs::write(vault.path(name), "").unwrap();
    }
    assert_eq!(strangers(&vault.0, owner + 1), Some(15));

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
        let owners = inspect(&vault.0).swap_remove(OWNERS);
        vault.mode(&closed, 0o700);
        assert_eq!(owners.outcome, if is_root { Pass } else { Fail });
        assert_eq!(owners.text.contains("not every file"), !is_root);
    }
}
