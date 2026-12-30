//! The start across all databases (card T32b2). Three or so accounts, the version 1 `system.db` of an old
//! install, and a list of four account migrations. A stopped process is not a power cut.

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use super::account::{FILES, TABLES, at_version_1};
use super::crash::{abort_at, child, stopped};
use super::*;
use crate::upgrade::{
    Found, Stands, Step, check, classify, free_name, set_name, set_time, upgrade_in_steps, writer,
};
use crate::{
    Error, UpgradeError, Upgraded, account_version, remove_old_sets, system::AccountId,
    system::SystemError, upgrade_all,
};

/// 2026-12-23T04:26:40Z, as `date -u` says.
const NOW: i64 = 1_798_000_000;
const SET: &str = "20261223T042640Z";
const DAY: i64 = 86_400;

const SYSTEM_1: &str = include_str!("../system/001.sql");

fn id(number: u8) -> AccountId {
    AccountId([number; 16])
}

/// As `account::text` writes the folder of account `number`.
fn folder(number: u8) -> String {
    let two = format!("{number:02x}");
    let part = |count: usize| two.repeat(count);
    format!(
        "{}-{}-{}-{}-{}",
        part(4),
        part(2),
        part(2),
        part(2),
        part(6)
    )
}

fn path_in(data: &Path, number: u8) -> PathBuf {
    data.join("accounts")
        .join(folder(number))
        .join("account.db")
}

/// A `/data` with an old `system.db`.
struct Data {
    dir: Dir,
}

impl Data {
    fn new() -> Self {
        let dir = Dir::new();
        fs::create_dir_all(dir.file("data")).unwrap();
        let data = Self { dir };
        let conn = create_database(&data.path().join("system.db")).unwrap();
        crate::migrate(&conn, "system", 5, &list(&[SYSTEM_1])).unwrap();
        data
    }

    /// Accounts 1, 2 and 3, each active and with a file of version 1.
    fn three() -> Self {
        let data = Self::new();
        for number in 1..=3 {
            data.account(number, "active");
            data.file(number);
        }
        data
    }

    fn path(&self) -> PathBuf {
        self.dir.file("data")
    }

    fn system(&self) -> Connection {
        open_database(&self.path().join("system.db")).unwrap()
    }

    fn account(&self, number: u8, state: &str) {
        self.system()
            .execute(
                "INSERT INTO account VALUES(?1, ?2, 'member', ?3, 0, 0, NULL, 0)",
                rusqlite::params![id(number).0, folder(number), state],
            )
            .unwrap();
    }

    fn database(&self, number: u8) -> PathBuf {
        path_in(&self.path(), number)
    }

    fn file(&self, number: u8) {
        let path = self.database(number);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        drop(at_version_1(&path));
    }

    fn run(&self, now: i64, hook: &mut dyn FnMut(Step<'_>)) -> Result<Upgraded, UpgradeError> {
        let data = self.path();
        let paths = |AccountId(id): &AccountId| path_in(&data, id[0]);
        upgrade_in_steps(&data, &paths, &list(&FILES), now, &mut |_, _| {}, hook)
    }

    fn start(&self, now: i64) -> Result<Upgraded, UpgradeError> {
        self.start_with(now, &FILES)
    }

    /// On its own thread, so that a start that never ends, as in a search for a free name, fails the test.
    fn start_with(&self, now: i64, files: &[&'static str]) -> Result<Upgraded, UpgradeError> {
        let (data, files) = (self.path(), list(files));
        let (send, answer) = mpsc::channel();
        thread::spawn(move || {
            let paths = |AccountId(id): &AccountId| path_in(&data, id[0]);
            let report = upgrade_all(&data, &paths, &files, now, &mut |_, _| {});
            send.send(report).ok();
        });
        answer
            .recv_timeout(Duration::from_secs(60))
            .expect("the start did not end, or panicked")
    }

    fn sets(&self) -> Vec<String> {
        let Ok(entries) = fs::read_dir(self.path().join("snapshots")) else {
            return Vec::new();
        };
        let mut names: Vec<_> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn set(&self, name: &str) -> PathBuf {
        self.path().join("snapshots").join(name)
    }

    fn folder_of_set(&self, name: &str) {
        fs::create_dir_all(self.set(name).join("inside")).unwrap();
    }

    fn version_of(&self, number: u8) -> u32 {
        account_version(&open_database(&self.database(number)).unwrap()).unwrap()
    }

    fn system_version(&self) -> i64 {
        self.system()
            .query_row("SELECT max(version) FROM migration", [], |row| row.get(0))
            .unwrap()
    }

    /// Every table and row of the four databases, the time of a migration left out.
    fn contents(&self) -> Vec<Vec<(String, Vec<Vec<Value>>)>> {
        let mut system = content(&self.system());
        system.retain(|(sql, _)| !sql.contains("TABLE migration"));
        let mut all = vec![system];
        all.extend((1..=3).map(|n| content(&open_database(&self.database(n)).unwrap())));
        all
    }
}

/// A folder with this mode until the value goes, also on a panic: a folder left locked cannot be deleted.
struct Mode<'a>(&'a Path);

impl<'a> Mode<'a> {
    fn new(folder: &'a Path, mode: u32) -> Self {
        fs::set_permissions(folder, fs::Permissions::from_mode(mode)).unwrap();
        Self(folder)
    }
}

impl Drop for Mode<'_> {
    fn drop(&mut self) {
        fs::set_permissions(self.0, fs::Permissions::from_mode(0o700)).ok();
    }
}

/// Whether a folder's mode stops this user. It does not stop root, and a test that needs it then says so and
/// ends.
fn modes_hold(dir: &Dir) -> bool {
    let folder = dir.file("probe");
    fs::create_dir(&folder).unwrap();
    let locked = Mode::new(&folder, 0o500);
    let held = fs::write(folder.join("file"), "").is_err();
    drop(locked);
    fs::remove_dir_all(&folder).unwrap();
    if !held {
        eprintln!("skipped: a folder's mode does not stop this user (root)");
    }
    held
}

/// The one set of `name` holds every database, whole and of the old version.
fn assert_old_set(data: &Data, name: &str) {
    let set = data.set(name);
    let system = open_database(&set.join("system.db")).unwrap();
    assert_intact(&system);
    let logged = count(&system, "migration");
    assert_eq!(logged, 1, "system.db in the set is not the old one");
    assert_eq!(count(&system, "account"), 3);
    for number in 1..=3 {
        let copy = open_database(&path_in(&set, number)).unwrap();
        assert_intact(&copy);
        assert_eq!(account_version(&copy), Ok(1), "account {number}");
        assert_eq!(tables(&copy), TABLES[0]);
        assert_eq!(count(&copy, "a"), 1);
    }
}

fn migrated(migrated: u32, unreadable: u32) -> Upgraded {
    Upgraded {
        migrated,
        unreadable,
    }
}

#[test]
fn an_old_install_is_copied_once_and_migrated() {
    let data = Data::three();
    let mut seen = Vec::new();
    let root = data.path();
    let paths = |AccountId(id): &AccountId| path_in(&root, id[0]);
    let report = upgrade_all(&root, &paths, &list(&FILES), NOW, &mut |done, all| {
        seen.push((done, all));
    });
    assert_eq!(report, Ok(migrated(4, 0)));
    assert_eq!(seen, [(0, 4), (1, 4), (2, 4), (3, 4), (4, 4)]);
    assert_eq!(data.sets(), [SET]);
    assert_old_set(&data, SET);
    assert_eq!(data.system_version(), 4);
    for number in 1..=3 {
        assert_eq!(data.version_of(number), 4);
    }

    // A second start changes nothing.
    let before = data.contents();
    assert_eq!(data.start(NOW + 1), Ok(migrated(0, 0)));
    assert_eq!(data.contents(), before);
    assert_eq!(data.sets(), [SET]);
}

#[test]
fn only_what_is_behind_is_migrated_and_a_data_directory_behind_a_link_works() {
    let data = Data::three();
    let conn = open_database(&data.database(2)).unwrap();
    crate::migrate_account(&conn, &list(&FILES)).unwrap();
    drop(conn);
    let link = data.dir.file("link");
    symlink(data.path(), &link).unwrap();
    let paths = |AccountId(id): &AccountId| path_in(&link, id[0]);
    let report = upgrade_all(&link, &paths, &list(&FILES), NOW, &mut |_, _| {});
    assert_eq!(report, Ok(migrated(3, 0)));
    assert_eq!(data.version_of(1), 4);
    // The set is of every database, also of one that is not behind.
    let copy = path_in(&data.set(SET), 2);
    assert_eq!(account_version(&open_database(&copy).unwrap()), Ok(4));
}

/// The set, the copies and every migration, and between the last migration and the last rename.
#[test]
fn a_crash_at_any_step_ends_as_an_unbroken_start_with_one_old_set() {
    if let Some((step, dir)) = child() {
        let data = dir.join("data");
        let paths = |AccountId(id): &AccountId| path_in(&data, id[0]);
        let mut abort = abort_at(step);
        upgrade_in_steps(
            &data,
            &paths,
            &list(&FILES),
            NOW,
            &mut |_, _| {},
            &mut |_| {
                abort();
            },
        )
        .unwrap();
        return;
    }
    let whole = Data::three();
    let mut steps = 0;
    whole.run(NOW, &mut |_| steps += 1).unwrap();
    // Cleared, made; four copies of five steps and one "copied"; ten folders and their entry synced; two
    // renames with a sync each, and the one of `data`; three migrations of four steps for `system.db`, and
    // three for each account.
    assert!(steps > 60, "{steps}");

    let test = "tests::upgrade::a_crash_at_any_step_ends_as_an_unbroken_start_with_one_old_set";
    for step in 0..steps {
        let data = Data::three();
        assert!(stopped(test, step, &data.dir), "step {step}");
        data.start(NOW)
            .unwrap_or_else(|error| panic!("step {step}: {error}"));
        assert_eq!(data.sets(), [SET], "step {step}");
        assert_old_set(&data, SET);
        assert_eq!(data.contents(), whole.contents(), "step {step}");
        assert_eq!(data.system_version(), 4, "step {step}");
    }
    let data = Data::three();
    assert!(!stopped(test, steps, &data.dir), "a step is not covered");
}

#[test]
fn a_migration_that_fails_for_the_second_account_leaves_one_set_after_ten_starts() {
    let data = Data::three();
    // Entry 2 makes the table `b`.
    open_database(&data.database(2))
        .unwrap()
        .execute_batch("CREATE TABLE b(y TEXT)")
        .unwrap();
    for start in 0..10 {
        let error = data.start(NOW + start).unwrap_err();
        assert!(
            matches!(
                error,
                UpgradeError::System(SystemError::Database(Error::Migration { version: 2, .. }))
            ),
            "{error}"
        );
    }
    assert_eq!(data.sets(), [format!("{SET}.open")]);
    let set = data.set(&format!("{SET}.open"));
    for number in 1..=3 {
        let copy = open_database(&path_in(&set, number)).unwrap();
        assert_eq!(account_version(&copy), Ok(1), "account {number}");
    }
}

/// 072, test 7: what an enrolment in the middle leaves is no fault.
#[test]
fn invited_and_deleted_accounts_without_a_finished_file_are_left_out_and_kept_as_they_are() {
    let data = Data::new();
    for (number, state) in [
        (1, "invited"),
        (2, "invited"),
        (3, "invited"),
        (4, "invited"),
    ] {
        data.account(number, state);
    }
    data.account(5, "deleted");
    data.file(1);
    for number in [2, 3] {
        fs::create_dir_all(data.database(number).parent().unwrap()).unwrap();
    }
    fs::write(data.database(2), "").unwrap();
    drop(create_database(&data.database(3)).unwrap());
    let unfinished = [2, 3].map(|n| fs::read(data.database(n)).unwrap());

    assert_eq!(data.start(NOW), Ok(migrated(2, 0)));
    assert_eq!(data.version_of(1), 4);
    assert_eq!(
        [2, 3].map(|n| fs::read(data.database(n)).unwrap()),
        unfinished
    );
    let accounts = data.set(SET).join("accounts");
    let copied: Vec<_> = fs::read_dir(accounts)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(copied, [folder(1)]);
}

#[test]
fn the_rows_of_the_table_of_what_a_file_means() {
    use Found::{LeftOut, Unreadable, Version};
    for state in [
        "invited",
        "active",
        "suspended",
        "offboarding",
        "deleted",
        "?",
    ] {
        let got = [
            Stands::Nothing,
            Stands::Short,
            Stands::NotCreated,
            Stands::Unreadable,
            Stands::Version(3),
        ]
        .map(|stands| classify(state, stands));
        let wanted = match state {
            "invited" => [LeftOut, LeftOut, LeftOut, Unreadable, Version(3)],
            "deleted" => [LeftOut, Unreadable, Unreadable, Unreadable, Version(3)],
            _ => [Unreadable, Unreadable, Unreadable, Unreadable, Version(3)],
        };
        assert_eq!(got, wanted, "{state}");
    }
}

type Spoil<'a> = (&'static str, Box<dyn Fn() + 'a>);

/// Every way in which the file of an active account cannot be read.
fn unreadable_ones(data: &Data) -> [Spoil<'_>; 6] {
    let path = data.database(2);
    let sql = move |sql: &'static str| {
        let path = data.database(2);
        move || open_database(&path).unwrap().execute_batch(sql).unwrap()
    };
    let remove = {
        let path = path.clone();
        move || fs::remove_file(&path).unwrap()
    };
    let text = {
        let path = path.clone();
        move || fs::write(&path, "x".repeat(500)).unwrap()
    };
    let short = {
        let path = path.clone();
        move || fs::write(&path, "x").unwrap()
    };
    let link = move || {
        let real = path.with_file_name("real.db");
        fs::rename(&path, &real).unwrap();
        symlink(real, &path).unwrap();
    };
    [
        ("missing", Box::new(remove)),
        ("no database", Box::new(text)),
        ("short", Box::new(short)),
        ("a link", Box::new(link)),
        (
            "version 0 and a table",
            Box::new(sql("PRAGMA user_version=0")),
        ),
        ("version -1", Box::new(sql("PRAGMA user_version=-1"))),
    ]
}

#[test]
fn an_unreadable_file_stops_an_upgrade_by_its_id_and_otherwise_is_only_counted() {
    for case in 0..6 {
        let data = Data::three();
        let (name, spoil) = &unreadable_ones(&data)[case];
        spoil();

        let error = data.start(NOW).unwrap_err();
        assert_eq!(error, UpgradeError::Unreadable(id(2)), "{name}");
        let message = "the database of account 02020202-0202-0202-0202-020202020202 cannot be read";
        assert_eq!(error.to_string(), message);
        assert_eq!(format!("{error:?}"), message);
        // Nothing was changed, and there is no set.
        assert_eq!(data.system_version(), 1, "{name}");
        assert_eq!(data.version_of(1), 1, "{name}");
        assert_eq!(data.sets(), [""; 0], "{name}");
    }
}

#[test]
fn an_unreadable_file_with_nothing_to_do_is_a_number() {
    let data = Data::three();
    data.start(NOW).unwrap();
    fs::remove_file(data.database(2)).unwrap();
    assert_eq!(data.start(NOW + 1), Ok(migrated(0, 1)));
}

#[test]
fn a_newer_database_stops_the_start_before_anything() {
    for system in [false, true] {
        let data = Data::three();
        if system {
            data.system()
                .execute_batch(
                    "INSERT INTO migration VALUES('system',2,0),('system',3,0),('system',4,0),\
                     ('system',5,0)",
                )
                .unwrap();
        } else {
            open_database(&data.database(3))
                .unwrap()
                .execute_batch("PRAGMA user_version=5")
                .unwrap();
        }
        let error = data.start(NOW).unwrap_err();
        assert_eq!(
            error,
            UpgradeError::System(SystemError::Database(Error::DatabaseNewer)),
            "{system}"
        );
        assert_eq!(data.version_of(1), 1);
        assert_eq!(data.sets(), [""; 0]);
    }
}

#[test]
fn a_version_whose_commit_stands_in_the_wal_only_is_read() {
    let data = Data::three();
    let other = open_database(&data.database(1)).unwrap();
    other.execute_batch("PRAGMA user_version=5").unwrap();
    assert!(
        fs::metadata(data.database(1).with_extension("db-wal"))
            .unwrap()
            .len()
            > 0
    );
    let error = data.start(NOW).unwrap_err();
    assert_eq!(
        error,
        UpgradeError::System(SystemError::Database(Error::DatabaseNewer))
    );
}

#[test]
fn a_system_database_that_is_missing_or_was_never_made_is_an_error_and_stays_so() {
    let data = Data::new();
    let path = data.path().join("system.db");
    for content in [None, Some("")] {
        fs::remove_file(&path).unwrap();
        for end in ["db-wal", "db-shm"] {
            fs::remove_file(path.with_extension(end)).ok();
        }
        if let Some(content) = content {
            fs::write(&path, content).unwrap();
        }
        let error = data.start(NOW).unwrap_err();
        assert_eq!(
            error,
            UpgradeError::System(SystemError::Database(Error::NoDatabase))
        );
        assert_eq!(fs::read(&path).ok(), content.map(Into::into));
        fs::write(&path, "").unwrap();
    }
    // A database of something else gets no tables of `system.db`.
    fs::remove_file(&path).unwrap();
    let conn = create_database(&path).unwrap();
    conn.execute_batch("CREATE TABLE t(x)").unwrap();
    drop(conn);
    assert!(data.start(NOW).is_err());
    assert_eq!(tables(&open_database(&path).unwrap()), ["t"]);
}

#[test]
fn a_path_that_is_not_below_data_is_refused() {
    let data = Data::three();
    let root = data.path();
    let elsewhere = data.dir.file("elsewhere.db");
    let up = |_: &AccountId| root.join("accounts").join("..").join("system.db");
    for paths in [
        &(|_: &AccountId| elsewhere.clone()) as &dyn Fn(&AccountId) -> PathBuf,
        &up,
    ] {
        let error = upgrade_all(&root, paths, &list(&FILES), NOW, &mut |_, _| {});
        assert_eq!(
            error,
            Err(UpgradeError::System(SystemError::Database(Error::Path)))
        );
    }
    let relative = upgrade_all(Path::new("data"), &up, &list(&FILES), NOW, &mut |_, _| {});
    assert_eq!(
        relative,
        Err(UpgradeError::System(SystemError::Database(Error::Path)))
    );
}

/// Fills the second page of the file, which holds rows and no schema, with rubbish.
fn damage(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    bytes[4096..8192].fill(0x5a);
    fs::write(path, bytes).unwrap();
}

#[test]
fn a_copy_that_is_damaged_stops_the_start_and_nothing_is_migrated() {
    for (nth, refusal) in [
        (0, UpgradeError::BadCopy(None)),
        (2, UpgradeError::BadCopy(Some(id(2)))),
    ] {
        let data = Data::three();
        let mut copies = 0;
        let error = data.run(NOW, &mut |step| {
            if let Step::Copied(path, _) = step {
                if copies == nth {
                    damage(path);
                }
                copies += 1;
            }
        });
        assert_eq!(error, Err(refusal), "{nth}");
        assert_eq!(data.system_version(), 1);
        assert_eq!(data.version_of(1), 1);
        assert_eq!(data.sets(), [format!("{SET}.partial")]);
        // The next start throws it away and makes a whole one.
        data.start(NOW).unwrap();
        assert_eq!(data.sets(), [SET]);
        assert_old_set(&data, SET);
    }
    assert_eq!(
        UpgradeError::BadCopy(Some(id(0xab))).to_string(),
        "the copy of the database of account abababab-abab-abab-abab-abababababab failed its check"
    );
    assert_eq!(
        UpgradeError::BadCopy(None).to_string(),
        "the copy of the system database failed its check"
    );
}

/// A copy that reads well and is of another version than the original had.
#[test]
fn a_copy_of_another_version_fails_its_check() {
    for (nth, refusal) in [
        (0, UpgradeError::BadCopy(None)),
        (1, UpgradeError::BadCopy(Some(id(1)))),
    ] {
        let data = Data::three();
        let mut copies = 0;
        let error = data.run(NOW, &mut |step| {
            if let Step::Copied(path, _) = step {
                if copies == nth {
                    let sql = if nth == 0 {
                        "INSERT INTO migration VALUES('system',2,0)"
                    } else {
                        "PRAGMA user_version=2"
                    };
                    Connection::open(path).unwrap().execute_batch(sql).unwrap();
                }
                copies += 1;
            }
        });
        assert_eq!(error, Err(refusal), "{nth}");
    }
}

#[test]
fn a_full_disk_in_a_migration_is_no_space() {
    let data = Data::new();
    data.account(1, "active");
    data.file(1);
    let full = "PRAGMA max_page_count=4; CREATE TABLE big(x); \
                INSERT INTO big VALUES(zeroblob(100000))";
    let root = data.path();
    let paths = |_: &AccountId| path_in(&root, 1);
    let error = upgrade_all(&root, &paths, &list(&[FILES[0], full]), NOW, &mut |_, _| {});
    assert_eq!(
        error,
        Err(UpgradeError::System(SystemError::Database(Error::NoSpace)))
    );
}

#[test]
fn every_folder_is_synced_before_the_set_gets_its_name() {
    let data = Data::three();
    let root = data.path().canonicalize().unwrap();
    let mut seen = Vec::new();
    data.run(NOW, &mut |step| match step {
        Step::Synced(path) => seen.push(("synced", path.to_owned())),
        Step::Named(path) => seen.push(("named", path.to_owned())),
        _ => {}
    })
    .unwrap();
    let snapshots = root.join("snapshots");
    let partial = snapshots.join(format!("{SET}.partial"));
    let open = snapshots.join(format!("{SET}.open"));
    let named = seen.iter().position(|(what, _)| *what == "named").unwrap();
    let before: Vec<_> = seen[..named].iter().map(|(_, path)| path).collect();
    let accounts = partial.join("accounts");
    for folder in [
        root.clone(),
        accounts.join(folder(1)),
        accounts.join(folder(2)),
        accounts.join(folder(3)),
        accounts.clone(),
        partial.clone(),
        snapshots.clone(),
    ] {
        assert!(before.contains(&&folder), "{folder:?} in {before:?}");
    }
    assert_eq!(before.len(), 7);
    // Each rename is followed by the sync of the folder that holds the name.
    assert_eq!(
        seen[named..],
        [
            ("named", open),
            ("synced", snapshots.clone()),
            ("named", snapshots.join(SET)),
            ("synced", snapshots),
        ]
    );
}

#[test]
fn a_name_that_is_taken_gets_a_suffix_and_an_unfinished_set_is_thrown_away() {
    let data = Data::three();
    data.folder_of_set(SET);
    data.folder_of_set(&format!("{SET}-1"));
    data.folder_of_set("other.partial");
    data.folder_of_set(&format!("{SET}.partial"));
    data.start(NOW).unwrap();
    let new = format!("{SET}-2");
    assert_eq!(
        data.sets(),
        [SET.to_owned(), format!("{SET}-1"), new.clone()]
    );
    assert_old_set(&data, &new);
}

#[test]
fn a_set_that_is_open_is_not_made_again_and_is_closed_by_the_start() {
    for behind in [true, false] {
        let data = Data::three();
        if !behind {
            data.start(NOW - DAY).unwrap();
            fs::remove_dir_all(data.path().join("snapshots")).unwrap();
        }
        data.folder_of_set("20200101T000000Z.open");
        data.start(NOW).unwrap();
        assert_eq!(data.sets(), [SET], "{behind}");
        assert_eq!(data.version_of(1), 4);
    }
}

#[test]
fn a_rename_that_fails_stops_the_start_and_the_next_one_goes_on() {
    let data = Data::three();
    data.start(NOW).unwrap();
    data.folder_of_set("20200101T000000Z.open");
    if !modes_hold(&data.dir) {
        return;
    }
    let snapshots = data.path().join("snapshots");
    let locked = Mode::new(&snapshots, 0o500);
    let error = data.start(NOW).unwrap_err();
    drop(locked);
    assert!(matches!(error, UpgradeError::Rename(_)), "{error}");
    assert!(
        error
            .to_string()
            .starts_with("a set of copies cannot be renamed: ")
    );
    assert!(data.set("20200101T000000Z.open").exists());
    data.start(NOW).unwrap();
    assert_eq!(data.sets(), [SET.to_owned(), format!("{SET}-1")]);
}

#[test]
fn a_name_is_the_time_in_utc_and_reads_back() {
    // Each as `date -u -r <seconds>` says.
    for (seconds, name) in [
        (0, "19700101T000000Z"),
        (NOW, SET),
        (951_782_399, "20000228T235959Z"),
        (951_782_400, "20000229T000000Z"),
        (4_107_542_399, "21000228T235959Z"),
        (4_107_542_400, "21000301T000000Z"),
        (1_704_067_199, "20231231T235959Z"),
        (-1, "19691231T235959Z"),
    ] {
        assert_eq!(set_name(seconds), name);
        assert_eq!(set_time(name), Some(seconds));
        assert_eq!(set_time(&format!("{name}-12")), Some(seconds));
    }
    for name in [
        "",
        "keep",
        "20261223",
        "20261223T042640",
        "20261223T042640Z.open",
        "20261223T042640Z.partial",
        "20261223T042640Z-0",
        "20261223T042640Z-01",
        "20261223T042640Z-",
        "20261223T042640Z-a",
        "20261223T042640Zx",
        "20261323T042640Z",
        "20260230T000000Z",
        "20261223T246000Z",
        "+0261223T042640Z",
        "20261223 042640Z",
    ] {
        assert_eq!(set_time(name), None, "{name}");
    }
}

#[test]
fn sets_of_35_days_are_deleted_and_nothing_else() {
    let data = Data::new();
    let old = |days: i64| set_name(NOW - days * DAY);
    let gone = [
        old(35),
        old(36),
        format!("{}-1", old(36)),
        format!("{}-2", old(400)),
    ];
    let kept = [
        set_name(NOW - 35 * DAY + 1),
        old(34),
        format!("{}-1", old(34)),
        old(0),
        format!("{}.open", old(36)),
        format!("{}.partial", old(36)),
        "keep".to_owned(),
    ];
    let future = [
        set_name(NOW + 1),
        format!("{}-1", set_name(NOW + 400 * DAY)),
    ];
    for name in gone.iter().chain(&kept).chain(&future) {
        data.folder_of_set(name);
    }
    // A file and a link with the name of an old set are not sets.
    let file = data.set(&old(50));
    fs::write(&file, "x").unwrap();
    let link = data.set(&old(51));
    symlink(data.set("keep"), &link).unwrap();

    assert_eq!(remove_old_sets(&data.path(), NOW), Ok(2));
    let mut left: Vec<String> = kept.into_iter().chain(future).collect();
    left.extend([old(50), old(51)]);
    left.sort();
    assert_eq!(data.sets(), left);
    assert!(data.set("keep").join("inside").exists());
}

#[test]
fn removing_old_sets_where_there_are_none_does_nothing() {
    let data = Data::new();
    assert_eq!(remove_old_sets(&data.path(), NOW), Ok(0));
    assert_eq!(remove_old_sets(Path::new("data"), NOW), Err(Error::Path));
}

/// 072, test 7: no room for the third copy. And what else the writing of a copy can answer.
#[test]
fn a_copy_that_cannot_be_written_stops_the_start_with_its_own_reason() {
    let disk = |error| UpgradeError::System(SystemError::Database(error));
    for (nth, answer, refusal) in [
        (2, Error::NoSpace, disk(Error::NoSpace)),
        // SQLITE_IOERR_WRITE and a failure of the file system: the disk, not the copy.
        (
            2,
            Error::Sqlite { code: 778 },
            disk(Error::Sqlite { code: 778 }),
        ),
        (
            0,
            Error::Io(std::io::ErrorKind::Other),
            disk(Error::Io(std::io::ErrorKind::Other)),
        ),
        // SQLITE_CORRUPT and SQLITE_NOTADB, also in their extended forms.
        (
            2,
            Error::Sqlite { code: 267 },
            UpgradeError::BadCopy(Some(id(2))),
        ),
        (0, Error::Sqlite { code: 26 }, UpgradeError::BadCopy(None)),
    ] {
        let data = Data::three();
        let mut copies = 0;
        let error = data.run(NOW, &mut |step| {
            if let Step::Copied(_, written) = step {
                if copies == nth {
                    *written = Err(answer);
                }
                copies += 1;
            }
        });
        assert_eq!(error, Err(refusal), "{answer}");
        assert_eq!(data.system_version(), 1);
        assert_eq!([1, 2, 3].map(|n| data.version_of(n)), [1, 1, 1]);
        assert_eq!(data.sets(), [format!("{SET}.partial")]);
        data.start(NOW).unwrap();
        assert_eq!(data.sets(), [SET]);
        assert_old_set(&data, SET);
    }
}

#[test]
fn a_damaged_original_makes_a_bad_copy_and_nothing_is_migrated() {
    let data = Data::three();
    damage(&data.database(2));
    let error = data.start(NOW);
    assert_eq!(error, Err(UpgradeError::BadCopy(Some(id(2)))));
    assert_eq!(data.system_version(), 1);
    assert_eq!(data.version_of(1), 1);
}

/// It names no file, so there is nothing to migrate or to serve, and it stops nothing.
#[test]
fn a_row_with_a_damaged_id_is_counted() {
    let data = Data::three();
    data.system()
        .execute(
            "INSERT INTO account VALUES(x'01', 'odd', 'member', 'active', 0, 0, NULL, 0)",
            [],
        )
        .unwrap();
    assert_eq!(data.start(NOW), Ok(migrated(4, 1)));
    assert_eq!(data.start(NOW + 1), Ok(migrated(0, 1)));
}

#[test]
fn a_faulty_list_is_refused_before_anything_changes() {
    let numbered = |versions: &[u32]| -> Vec<Migration<'static>> {
        versions
            .iter()
            .map(|&version| Migration {
                version,
                sql: "SELECT 1",
            })
            .collect()
    };
    let mut nul = list(&FILES);
    nul[3].sql = "SELECT 1\0";
    for faulty in [numbered(&[1, 3, 4, 5]), numbered(&[2]), nul] {
        let data = Data::three();
        let before = fs::read(data.path().join("system.db")).unwrap();
        let root = data.path();
        let paths = |AccountId(id): &AccountId| path_in(&root, id[0]);
        let error = upgrade_all(&root, &paths, &faulty, NOW, &mut |_, _| {});
        assert_eq!(
            error,
            Err(UpgradeError::System(SystemError::Database(
                Error::MigrationList
            )))
        );
        assert_eq!(fs::read(data.path().join("system.db")).unwrap(), before);
        assert_eq!(data.system_version(), 1);
        assert_eq!(data.sets(), [""; 0]);
    }
}

/// Deliverable 5: a link in the middle of the path, where the look at the file itself does not see it.
#[test]
fn a_file_behind_a_linked_folder_cannot_be_read() {
    let data = Data::three();
    let folder = data.database(2).parent().unwrap().to_owned();
    let real = data.dir.file("real");
    fs::rename(&folder, &real).unwrap();
    symlink(&real, &folder).unwrap();
    assert_eq!(data.start(NOW), Err(UpgradeError::Unreadable(id(2))));
}

/// "Shorter than 100 bytes" is unfinished (072, change 6, step 2): a file of 100 is not.
#[test]
fn a_file_of_100_bytes_is_not_an_unfinished_one() {
    let data = Data::three();
    data.account(4, "invited");
    fs::create_dir_all(data.database(4).parent().unwrap()).unwrap();
    fs::write(data.database(4), "x".repeat(100)).unwrap();
    assert_eq!(data.start(NOW), Err(UpgradeError::Unreadable(id(4))));
    fs::write(data.database(4), "x".repeat(99)).unwrap();
    assert_eq!(data.start(NOW), Ok(migrated(4, 0)));
    assert!(matches!(writer(&data.database(4)), Err(Error::NoDatabase)));
    fs::write(data.database(4), "x".repeat(100)).unwrap();
    assert!(!matches!(writer(&data.database(4)), Err(Error::NoDatabase)));
}

/// A path through a file fails, and not as "nothing there": that would leave a file out or take a name.
#[test]
fn a_failure_that_is_not_a_missing_file_is_not_taken_for_one() {
    let data = Data::new();
    data.account(1, "invited");
    let folder = data.database(1).parent().unwrap().to_owned();
    fs::create_dir_all(folder.parent().unwrap()).unwrap();
    fs::write(&folder, "x").unwrap();
    assert_eq!(data.start(NOW), Err(UpgradeError::Unreadable(id(1))));

    let io = Error::Io(std::io::ErrorKind::NotADirectory);
    assert_eq!(writer(&data.database(1)).err(), Some(io));
    assert_eq!(free_name(&folder, NOW), Err(io));
    assert_eq!(remove_old_sets(&folder, NOW), Err(io));

    // A `snapshots` that is a folder and cannot be listed is not one with no sets.
    let snapshots = data.path().join("snapshots");
    fs::create_dir(&snapshots).unwrap();
    if !modes_hold(&data.dir) {
        return;
    }
    let locked = Mode::new(&snapshots, 0o000);
    let listed = remove_old_sets(&data.path(), NOW);
    drop(locked);
    assert_eq!(listed, Err(Error::Io(std::io::ErrorKind::PermissionDenied)));
}

#[test]
fn a_snapshots_that_is_no_folder_of_its_own_is_refused_and_nothing_outside_is_touched() {
    for linked in [true, false] {
        let data = Data::three();
        let outside = data.dir.file("outside");
        let old = set_name(NOW - 36 * DAY);
        for name in ["other.partial", old.as_str()] {
            fs::create_dir_all(outside.join(name)).unwrap();
        }
        let snapshots = data.path().join("snapshots");
        if linked {
            symlink(&outside, &snapshots).unwrap();
        } else {
            fs::write(&snapshots, "x").unwrap();
        }
        let system = fs::read(data.path().join("system.db")).unwrap();
        let refusal = Error::Io(std::io::ErrorKind::NotADirectory);
        assert_eq!(
            data.start(NOW),
            Err(UpgradeError::System(SystemError::Database(refusal))),
            "{linked}"
        );
        assert_eq!(remove_old_sets(&data.path(), NOW), Err(refusal), "{linked}");
        let mut left: Vec<_> = fs::read_dir(&outside)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, [old.as_str(), "other.partial"], "{linked}");
        assert_eq!(fs::read(data.path().join("system.db")).unwrap(), system);
        assert_eq!([1, 2, 3].map(|n| data.version_of(n)), [1, 1, 1]);
    }
}

/// The card: a copy is opened for reading only. A file that only a reader opened shows no trace of it, so
/// the connection is asked to write.
#[test]
fn a_copy_is_checked_through_a_connection_that_cannot_write() {
    let data = Data::three();
    let copy = data.database(1);
    let cannot_write = |conn: &Connection| {
        assert!(conn.execute_batch("CREATE TABLE written(x)").is_err());
        Ok(1)
    };
    assert_eq!(check(&copy, cannot_write, 1), Ok(true));
}

/// A start that stops just before the closing rename, 36 days ago.
#[test]
fn a_set_that_was_never_closed_has_no_age_and_gets_one_at_its_closing() {
    let data = Data::three();
    let before = set_name(NOW - 36 * DAY);
    if !modes_hold(&data.dir) {
        return;
    }
    let snapshots = data.path().join("snapshots");
    let mut locked = None;
    let error = data.run(NOW - 36 * DAY, &mut |step| {
        if matches!(step, Step::Migrating) && locked.is_none() {
            locked = Some(Mode::new(&snapshots, 0o500));
        }
    });
    drop(locked);
    assert!(matches!(error, Err(UpgradeError::Rename(_))), "{error:?}");
    assert_eq!(remove_old_sets(&data.path(), NOW), Ok(0));
    assert_eq!(data.sets(), [format!("{before}.open")]);

    assert_eq!(data.start(NOW), Ok(migrated(0, 0)));
    for now in [NOW, NOW + 35 * DAY - 1] {
        assert_eq!(remove_old_sets(&data.path(), now), Ok(0));
        assert_old_set(&data, SET);
    }
    assert_eq!(remove_old_sets(&data.path(), NOW + 35 * DAY), Ok(0));
    assert_eq!(data.sets(), [""; 0]);
}

/// The folder that has the name already is empty: a rename onto it would replace it without a word.
#[test]
fn sets_closed_in_a_second_whose_name_is_taken_get_suffixes_and_overwrite_nothing() {
    let data = Data::three();
    data.start(NOW - DAY).unwrap();
    fs::remove_dir_all(data.path().join("snapshots")).unwrap();
    fs::create_dir_all(data.set(SET)).unwrap();
    for name in ["20200101T000000Z.open", "20200102T000000Z.open"] {
        fs::create_dir_all(data.set(name).join(name)).unwrap();
    }
    data.start(NOW).unwrap();
    let new = [format!("{SET}-1"), format!("{SET}-2")];
    assert_eq!(data.sets(), [SET, new[0].as_str(), new[1].as_str()]);
    assert_eq!(fs::read_dir(data.set(SET)).unwrap().count(), 0);
    let mut inside: Vec<_> = new
        .iter()
        .flat_map(|name| fs::read_dir(data.set(name)).unwrap())
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    inside.sort();
    assert_eq!(inside, ["20200101T000000Z.open", "20200102T000000Z.open"]);
}

/// Each upgrade has one migration more than the one before, and all have the same second.
#[test]
fn three_upgrades_in_one_second_keep_three_whole_sets_under_distinct_names() {
    let data = Data::three();
    let more = [
        FILES[0],
        FILES[1],
        FILES[2],
        FILES[3],
        "CREATE TABLE later(x)",
        "CREATE TABLE latest(x)",
    ];
    let names = [SET.to_owned(), format!("{SET}-1"), format!("{SET}-2")];
    assert_eq!(data.start(NOW), Ok(migrated(4, 0)));
    assert_eq!(data.start_with(NOW, &more[..5]), Ok(migrated(3, 0)));
    assert_eq!(data.sets(), names[..2]);
    assert_eq!(data.start_with(NOW, &more), Ok(migrated(3, 0)));
    assert_eq!(data.sets(), names);

    assert_old_set(&data, SET);
    for (name, version) in [(&names[1], 4), (&names[2], 5)] {
        let set = data.set(name);
        let system = open_database(&set.join("system.db")).unwrap();
        assert_intact(&system);
        assert_eq!(count(&system, "account"), 3, "{name}");
        for number in 1..=3 {
            let copy = open_database(&path_in(&set, number)).unwrap();
            assert_intact(&copy);
            assert_eq!(
                account_version(&copy),
                Ok(version),
                "{name}, account {number}"
            );
            assert_eq!(count(&copy, "b"), 2);
        }
    }
}
