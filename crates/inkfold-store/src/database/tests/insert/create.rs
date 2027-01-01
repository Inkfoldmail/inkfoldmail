//! *Create*, on real files and on both sources.

use std::os::unix::fs::{PermissionsExt, symlink};

use super::sweep::everything;
use super::*;

/// The steps of *create* where there is no database, in their order.
const CREATE: [Step; 13] = [
    Step::DropFile,
    Step::DropFile,
    Step::DropFile,
    Step::MakeFile,
    Step::StartLog,
    Step::SyncName,
    Step::Checkpoint,
    // Those of `make_tables_in_steps`.
    Step::Tables,
    Step::Tables,
    Step::Tables,
    Step::Tables,
    Step::Tables,
    Step::Tables,
];

fn add_mailbox(data: &Data) {
    data.sql("INSERT INTO mailbox(id,role,enc_name) VALUES(1,'inbox',x'')");
}

/// Everything about the database that *create* must not change where there is one.
fn rows(data: &Data) -> Vec<String> {
    let conn = data.connection();
    let (version, objects, intact) = state(&conn);
    let mut rows = vec![format!("{version} {objects} {intact}")];
    if version == 1 {
        rows.extend(content(&conn));
        rows.push(text(
            &conn,
            "SELECT concat_ws('|', limit_bytes, used_bytes) FROM quota",
        ));
        rows.push(text(&conn, "SELECT count(*) FROM email"));
    }
    rows
}

#[test]
fn an_account_is_made_once() {
    on_both(|_, source| {
        let data = Data::new();
        let mut store = data.on(source);
        let seen = hook(&mut store, |_, _| Ok(()));
        assert_eq!(store.create(ALICE, LIMIT), Created::Made);
        assert_eq!(take(&seen), CREATE);
        let mode = fs::metadata(data.file()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let contract = Connection::open_in_memory().unwrap();
        contract.execute_batch(TABLES).unwrap();
        assert_eq!(content(&data.connection()), content(&contract));
        assert_eq!(state(&data.connection()).0, 1);
        assert_eq!(rows(&data)[rows(&data).len() - 2], "1000|0");
        for store in [&store, &data.on(source)] {
            assert_eq!(store.create(ALICE, 7), Created::ExistsAlready);
        }
        add_mailbox(&data);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        let before = rows(&data);
        assert_eq!(store.create(ALICE, 7), Created::ExistsAlready);
        assert_eq!(rows(&data), before);
        assert_eq!(data.body(), b"body");
    });
}

#[test]
fn an_account_without_a_directory_is_not_made() {
    on_both(|_, source| {
        let data = Data::new();
        let directory = data.file().parent().unwrap().to_owned();
        fs::remove_dir(&directory).unwrap();
        let store = data.on(source);
        assert_eq!(store.create(ALICE, LIMIT), Created::NoSuchAccount);
        assert!(!directory.exists());
        // A link could lead into another account (INV-11).
        let bobs = database_path(&data.0, BOB).parent().unwrap().to_owned();
        fs::create_dir(&bobs).unwrap();
        symlink(&bobs, &directory).unwrap();
        assert_eq!(store.create(ALICE, LIMIT), Created::Failed);
        assert_eq!(fs::read_dir(&bobs).unwrap().count(), 0);
    });
}

/// Stops a process at every step, from each state that a crash or a loss can leave without a blob.
#[test]
fn create_finishes_what_a_crash_left() {
    if let Some(([source, last], data)) = given() {
        let mut store = data.on(source);
        let passed = AtomicUsize::new(0);
        hook(&mut store, move |_, _| {
            if passed.fetch_add(1, Ordering::Relaxed) == last {
                std::process::abort();
            }
            Ok(())
        });
        assert_eq!(store.create(ALICE, LIMIT), Created::Made);
        return;
    }
    let test = "create::create_finishes_what_a_crash_left";
    let (log, index) = old_log();
    on_both(|_, source| {
        for file in [None, Some(0), Some(99)] {
            for step in 0..=CREATE.len() {
                let data = Data::new();
                if let Some(length) = file {
                    fs::write(data.file(), vec![0; length]).unwrap();
                }
                fs::write(data.file().with_file_name("account.db-wal"), &log).unwrap();
                fs::write(data.file().with_file_name("account.db-shm"), &index).unwrap();
                let ended = child(test, &format!("{source}:{step}:{}", data.0.display()));
                if step == CREATE.len() {
                    assert!(ended.status.success(), "a step is not covered: {ended:?}");
                } else {
                    assert_eq!(ended.status.signal(), Some(SIGABRT), "{ended:?}");
                }
                let store = data.on(source);
                let expected = if step + 1 >= CREATE.len() {
                    Created::ExistsAlready
                } else {
                    Created::Made
                };
                assert_eq!(store.create(ALICE, LIMIT), expected, "step {step}");
                // Nothing of the old log is in it.
                assert_eq!(rows(&data).last().unwrap(), "0", "step {step}");
                assert_eq!(limit_of(&data), "1000", "step {step}");
                add_mailbox(&data);
                assert_eq!(
                    send(&store, 1, b"body"),
                    Inserted::Committed(PushHandles::default())
                );
                assert_eq!(data.check(true), 1, "step {step}");
            }
        }
    });
}

fn limit_of(data: &Data) -> String {
    text(&data.connection(), "SELECT limit_bytes FROM quota")
}

/// The log of an account with a message in it, and its index.
fn old_log() -> (Vec<u8>, Vec<u8>) {
    let data = account(5_000);
    let open = data.connection(); // or the last one would empty the log
    assert_eq!(
        send(&data.on(0), 1, b"old"),
        Inserted::Committed(PushHandles::default())
    );
    let read = |name| fs::read(data.file().with_file_name(name)).unwrap();
    let files = (read("account.db-wal"), read("account.db-shm"));
    assert!(files.0.len() > 32);
    drop(open);
    files
}

#[test]
fn create_never_replaces_an_account() {
    on_both(|data, source| {
        let sent =
            mail(1, b"body").send_as(&data.on(source), &mut &b"body"[..], &|| Some([0xcc; 16]));
        assert_eq!(sent, Inserted::Committed(PushHandles::default()));
        let directory = data.file().parent().unwrap().to_owned();
        let files = || everything(data, ALICE);
        // The version of another program, and the message is there.
        for version in [1, 2, 0, -1] {
            data.sql(&format!("PRAGMA user_version={version}"));
            let before = rows(data);
            let created = data.on(source).create(ALICE, 7);
            assert_eq!(created, Created::ExistsAlready, "{version}");
            assert_eq!(rows(data), before);
        }
        for log in ["account.db-wal", "account.db-shm"] {
            fs::remove_file(directory.join(log)).ok();
        }
        // No database, beside the blob. Then without the blob.
        for bytes in [&[b'x'; 8_192][..], &[0; 100]] {
            fs::write(data.file(), bytes).unwrap();
            let before = files();
            assert_eq!(data.on(source).create(ALICE, 7), Created::Failed);
            assert_eq!(files(), before);
        }
        // The file was lost, or came back short, with a log that may hold the rest.
        fs::write(directory.join("account.db-wal"), b"log").unwrap();
        for bytes in [None, Some(&b""[..]), Some(&[0; 99])] {
            fs::remove_file(data.file()).ok();
            if let Some(bytes) = bytes {
                fs::write(data.file(), bytes).unwrap();
            }
            let before = files();
            assert_eq!(data.on(source).create(ALICE, 7), Created::ExistsAlready);
            assert_eq!(files(), before);
        }
        // Or came back empty.
        fs::remove_file(directory.join("account.db-wal")).unwrap();
        fs::remove_file(data.file()).unwrap();
        data.empty();
        assert_eq!(data.on(source).create(ALICE, 7), Created::ExistsAlready);
        assert_eq!(state(&data.connection()), (0, 0, "ok".into()));

        // A blob in the wrong place counts too: it was somebody's mail.
        let blobs = AccountPaths::new(&data.0, ALICE).blobs;
        let name = &data.files().0[0];
        fs::create_dir_all(blobs.join("ff/ff")).unwrap();
        fs::copy(
            blobs.join(&name[..2]).join(&name[2..4]).join(name),
            blobs.join("ff/ff").join(name),
        )
        .unwrap();
        fs::remove_dir_all(blobs.join(&name[..2])).unwrap();
        assert_eq!(data.on(source).create(ALICE, 7), Created::ExistsAlready);
        // Without any blob it is a file that a crash left. Temporary files and other names do not count.
        fs::remove_dir_all(blobs.join("ff")).unwrap();
        fs::create_dir_all(blobs.join("aa/bb")).unwrap();
        fs::write(blobs.join("aa/bb/notes"), b"").unwrap();
        fs::write(blobs.join("aa/notes"), b"").unwrap();
        fs::write(blobs.join("tmp").join(name), b"half").unwrap();
        assert_eq!(data.on(source).create(ALICE, 7), Created::Made);
    });
}

/// The log goes first and the database last, so that an old log never stands beside a new file.
#[test]
fn what_is_left_of_a_short_file_is_removed_in_order() {
    on_both(|_, source| {
        let data = Data::new();
        let names = ["account.db-wal", "account.db-shm", "account.db"];
        let paths = names.map(|name| data.file().with_file_name(name));
        for path in &paths {
            fs::write(path, b"short").unwrap();
        }
        let mut store = data.on(source);
        let found = Arc::new(Mutex::new(Vec::new()));
        let looks = Arc::clone(&found);
        hook(&mut store, move |step, _| {
            if matches!(step, Step::DropFile | Step::MakeFile) {
                looks
                    .lock()
                    .unwrap()
                    .push(paths.each_ref().map(|path| path.exists()));
            }
            Ok(())
        });
        assert_eq!(store.create(ALICE, LIMIT), Created::Made);
        let expected = [
            [true, true, true],
            [false, true, true],
            [false, false, true],
            [false, false, false],
        ];
        assert_eq!(*found.lock().unwrap(), expected);
    });
}

/// The database may be on a disk that is not mounted.
#[test]
fn a_link_in_place_of_a_file_is_not_replaced() {
    on_both(|_, source| {
        let data = Data::new();
        symlink(data.0.join("elsewhere"), data.file()).unwrap();
        assert_eq!(data.on(source).create(ALICE, LIMIT), Created::Failed);
        assert!(fs::symlink_metadata(data.file()).unwrap().is_symlink());
        fs::remove_file(data.file()).unwrap();
        fs::create_dir(data.file()).unwrap();
        assert_eq!(data.on(source).create(ALICE, LIMIT), Created::Failed);
        fs::remove_dir(data.file()).unwrap();
        symlink(
            data.0.join("elsewhere"),
            AccountPaths::new(&data.0, ALICE).blobs,
        )
        .unwrap();
        assert_eq!(data.on(source).create(ALICE, LIMIT), Created::Failed);
        assert!(!data.file().exists());
    });
}

/// The directory cannot be opened when its sync is due. This shows that the sync is tried, not what it does.
#[test]
fn no_account_is_made_when_its_directory_cannot_be_synced() {
    on_both(|_, source| {
        let data = Data::new();
        let directory = data.file().parent().unwrap().to_owned();
        let mode =
            |mode| fs::set_permissions(&directory, fs::Permissions::from_mode(mode)).unwrap();
        let mut store = data.on(source);
        let closed = directory.clone();
        meanwhile(&mut store, Step::SyncName, move || {
            fs::set_permissions(&closed, fs::Permissions::from_mode(0o300)).unwrap();
        });
        let refused = store.create(ALICE, LIMIT);
        mode(0o700);
        assert_eq!(refused, Created::Failed);
        assert_eq!(store.create(ALICE, LIMIT), Created::Made);
    });
}

#[test]
fn no_file_is_made_beside_a_log_that_cannot_be_removed() {
    on_both(|_, source| {
        let data = Data::new();
        fs::create_dir(data.file().with_file_name("account.db-wal")).unwrap();
        assert_eq!(data.on(source).create(ALICE, LIMIT), Created::Failed);
        assert!(!data.file().exists());
    });
}

#[test]
fn a_failure_at_every_step_can_be_repeated() {
    on_both(|_, source| {
        for (step, times) in [
            (Step::DropFile, 3),
            (Step::MakeFile, 1),
            (Step::StartLog, 1),
            (Step::SyncName, 1),
            (Step::Checkpoint, 1),
        ] {
            for at in 0..times {
                for (error, expected) in [
                    (BROKEN, Created::Failed),
                    (StoreError::NoSpace, Created::NoSpace),
                    (StoreError::Busy, Created::Failed),
                ] {
                    let data = Data::new();
                    let mut store = data.on(source);
                    let passed = AtomicUsize::new(0);
                    hook(&mut store, move |now, _| {
                        if now == step && passed.fetch_add(1, Ordering::Relaxed) == at {
                            return Err(error);
                        }
                        Ok(())
                    });
                    assert_eq!(store.create(ALICE, LIMIT), expected, "{step:?}");
                    assert_eq!(store.create(ALICE, LIMIT), Created::Made, "{step:?}");
                }
            }
        }
        // A quota that cannot be: nothing is written, and a good one goes in.
        let data = Data::new();
        let store = data.on(source);
        assert_eq!(store.create(ALICE, -1), Created::Failed);
        assert_eq!(everything(&data, ALICE), []);
        assert_eq!(store.create(ALICE, 0), Created::Made);
        // The file of an account that counts as settled is lost, without any blob: the new one is settled anew.
        let data = Data::new();
        let mut store = data.on(0);
        store.settled().insert(ALICE);
        let seen = hook(&mut store, |_, _| Ok(()));
        assert_eq!(store.create(ALICE, LIMIT), Created::Made);
        assert_eq!(take(&seen), CREATE);
    });
}

/// Two at once would remove each other's file. Mail goes in as soon as there is a mailbox.
#[test]
fn an_insert_beside_create_loses_nothing() {
    on_both(|_, source| {
        for _ in 0..5 {
            let data = Data::new();
            let store = data.on(source);
            let made = AtomicUsize::new(0);
            let stored = AtomicUsize::new(0);
            thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        for _ in 0..5 {
                            match store.create(ALICE, 1_000_000) {
                                Created::Made => {
                                    made.fetch_add(1, Ordering::Relaxed);
                                    add_mailbox(&data);
                                }
                                Created::ExistsAlready => {}
                                // Only where an account has more than one writer: two checkpoints meet, and
                                // SQLite does not wait for the other. *Create* has no word for busy.
                                other => assert_eq!((other, source), (Created::Failed, 0)),
                            }
                        }
                    });
                }
                for id in 1..5 {
                    let (store, stored) = (&store, &stored);
                    scope.spawn(move || {
                        let start = Instant::now();
                        while send(store, id, b"body")
                            != Inserted::Committed(PushHandles::default())
                        {
                            assert!(start.elapsed() < Duration::from_secs(60));
                        }
                        stored.fetch_add(1, Ordering::Relaxed);
                    });
                }
            });
            assert_eq!(made.into_inner(), 1);
            assert_eq!(stored.into_inner(), 4);
            assert_eq!(data.check(true), 4);
            assert_eq!(store.create(ALICE, 7), Created::ExistsAlready);
        }
    });
}

/// Each of the four calls for one account leaves every file of another as it was.
#[test]
fn inv_11_no_call_reaches_another_account() {
    on_both(|data, source| {
        assert_eq!(
            send(&data.on(source), 1, b"for alice"),
            Inserted::Committed(PushHandles::default())
        );
        let before = everything(data, ALICE);
        fs::create_dir(database_path(&data.0, BOB).parent().unwrap()).unwrap();
        let store = data.on(source);
        assert_eq!(store.create(BOB, 1_000), Created::Made);
        let conn = open(&data.0, BOB, Access::Writer).unwrap();
        conn.execute_batch("INSERT INTO mailbox(id,role,enc_name) VALUES(1,'inbox',x'')")
            .unwrap();
        let to_bob = Mail {
            to: BOB,
            ..mail(1, b"for bob")
        };
        let sent = to_bob.send(&store, &mut &b"for bob"[..]);
        assert_eq!(sent, Inserted::Committed(PushHandles::default()));
        assert_eq!(store.set_limit(BOB, 500), LimitSet::Set);
        assert_eq!(store.sweep(BOB, later()), done(0));
        assert_eq!(text(&conn, "SELECT count(*) FROM email"), "1");
        assert_eq!(everything(data, ALICE), before);
    });
}
