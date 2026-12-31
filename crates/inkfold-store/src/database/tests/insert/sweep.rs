//! *Sweep*, on real files and on both sources. That every rule of it is needed is shown in fixed orders. The
//! last test kills whole processes at any moment.

use std::fs::OpenOptions;
use std::io::Write;
use std::process::Stdio;

use super::*;

/// The path of the only blob.
fn only_blob(data: &Data) -> PathBuf {
    let (blobs, _) = data.files();
    assert_eq!(blobs.len(), 1);
    let id = crate::names::blob_id(blobs[0].as_ref()).unwrap();
    AccountPaths::new(&data.0, ALICE).blob(id).file
}

/// Leaves blobs that no row names, as failed commits do.
fn leave_blobs(data: &Data, source: usize, ids: std::ops::Range<u8>) {
    for id in ids {
        let mut store = data.on(source);
        fail_at(&mut store, &[Step::Commit], BROKEN);
        assert_eq!(send(&store, id, b"body"), Inserted::CommitFailed);
    }
}

/// Gives the hook of a store the store itself.
fn knows_itself(
    mut store: AccountStore,
    at: Step,
    act: impl Fn(&AccountStore) + Send + Sync + 'static,
) -> Arc<AccountStore> {
    let itself: Arc<OnceLock<Arc<AccountStore>>> = Arc::default();
    let same = Arc::clone(&itself);
    meanwhile(&mut store, at, move || act(same.get().unwrap()));
    let store = Arc::new(store);
    itself.set(Arc::clone(&store)).ok().unwrap();
    store
}

#[test]
fn a_sweep_deletes_what_no_row_names() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(sweep(&store), done(0)); // no directory for the blobs yet
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        leave_blobs(data, source, 2..4);
        let paths = AccountPaths::new(&data.0, ALICE);
        fs::write(paths.blob(BlobId([5; 16])).tmp, b"half").unwrap();
        fs::write(paths.blobs.join("notes"), b"not ours").unwrap();
        let strange = |deleted| Sweeping::Done {
            deleted,
            strange: 1,
        };
        // All of it is too young.
        assert_eq!(store.sweep(ALICE, SystemTime::now()), strange(0));
        assert_eq!(sweep(&store), strange(3));
        assert_eq!(sweep(&store), strange(0));
        fs::remove_file(paths.blobs.join("notes")).unwrap();
        assert_eq!(data.check(true), 1);
        assert_eq!(data.files().1, 0);
        assert_eq!(data.body(), b"body");
    });
}

/// Without its rows every blob looks like a leftover.
#[test]
fn a_sweep_deletes_nothing_without_the_rows() {
    on_both(|data, source| {
        // First only a temporary file: no question about a blob is asked that could fail.
        let half = AccountPaths::new(&data.0, ALICE).blob(BlobId([5; 16])).tmp;
        fs::create_dir_all(half.parent().unwrap()).unwrap();
        fs::write(&half, b"half").unwrap();
        let mut store = data.on(source);
        fail_at(&mut store, &[Step::Checkpoint], BROKEN);
        assert_eq!(sweep(&store), Sweeping::Failed);
        assert!(half.exists());

        assert_eq!(
            send(&data.on(source), 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        let untouched = data.files();
        let refused = |store: AccountStore, expected| {
            assert_eq!(sweep(&store), expected);
            assert_eq!(data.files(), untouched, "{expected:?}");
        };
        for (version, expected) in [
            (0, Sweeping::NotMigrated),
            (-1, Sweeping::NotMigrated),
            (2, Sweeping::Failed),
        ] {
            data.sql(&format!("PRAGMA user_version={version}"));
            refused(data.on(source), expected);
        }
        data.sql("PRAGMA user_version=1");
        refused(
            data.spoiled(source, "PRAGMA synchronous=OFF"),
            Sweeping::Failed,
        );
        for error in [StoreError::NoSpace, BROKEN] {
            let mut store = data.on(source);
            fail_at(&mut store, &[Step::Checkpoint], error);
            refused(store, Sweeping::Failed);
        }
        // No row can name a temporary file, so it may go before the first question fails.
        data.sql("ALTER TABLE email RENAME TO lost");
        assert_eq!(sweep(&data.on(source)), Sweeping::Failed);
        assert_eq!(data.files().0, untouched.0);
        fs::write(&half, b"half").unwrap();
        for bytes in [&[b'x'; 8_192][..], &[0; 99], b""] {
            fs::write(data.file(), bytes).unwrap();
            let expected = if bytes.len() < 100 {
                Sweeping::NoSuchAccount
            } else {
                Sweeping::Failed
            };
            refused(data.on(source), expected);
        }
        // The file came back empty, and then it is gone.
        fs::remove_file(data.file()).unwrap();
        for log in ["account.db-wal", "account.db-shm"] {
            fs::remove_file(data.file().with_file_name(log)).ok();
        }
        data.empty();
        refused(data.on(source), Sweeping::NotMigrated);
        fs::remove_file(data.file()).unwrap();
        refused(data.on(source), Sweeping::NoSuchAccount);
        fs::remove_dir_all(data.file().parent().unwrap()).unwrap();
        assert_eq!(sweep(&data.on(source)), Sweeping::NoSuchAccount);
    });
}

/// The blob has its final name, and its row is not there yet.
#[test]
fn a_sweep_beside_an_insert_never_takes_its_body() {
    on_both(|data, source| {
        // The sweep comes first: the delivery finds no body, stores no row and is not acknowledged.
        for step in [Step::NameBlob, Step::Begin] {
            let mut store = data.on(source);
            let other = data.on(source);
            meanwhile(&mut store, step, move || {
                assert_eq!(sweep(&other), done(1));
            });
            assert_eq!(send(&store, 1, b"body"), Inserted::BlobGone, "{step:?}");
            assert_eq!(data.check(true), 0);
            assert_eq!(data.files().1, 0);
        }
        // The insert has the lock: the sweep cannot ask.
        for step in [Step::Begun, Step::FindBlob, Step::Commit] {
            let id = 1 + u8::try_from(data.check(true)).unwrap();
            let mut store = data.on(source);
            let other = data.hasty(source);
            sweep(&other);
            meanwhile(&mut store, step, move || {
                assert_eq!(sweep(&other), Sweeping::Busy);
            });
            assert_eq!(
                send(&store, id, b"body"),
                Inserted::Committed(PushHandles::default()),
                "{step:?}"
            );
            assert_eq!(data.check(true), usize::from(id));
        }
        // The commit has happened, and nobody was told yet.
        let mut store = data.on(source);
        let other = data.on(source);
        meanwhile(&mut store, Step::Committed, move || {
            assert_eq!(sweep(&other), done(0));
        });
        assert_eq!(
            send(&store, 4, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(data.check(true), 4);
    });
}

/// From the list of T16a. A blob keeps the time of its last byte when it gets its name, so no clock has to jump.
#[test]
fn an_old_temporary_file_a_fresh_commit_then_a_sweep() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let other = data.on(source);
        let paths = AccountPaths::new(&data.0, ALICE);
        hook(&mut store, move |step, _| {
            if step == Step::NameBlob {
                let file = fs::read_dir(&paths.tmp).unwrap().next().unwrap().unwrap();
                let file = OpenOptions::new().write(true).open(file.path()).unwrap();
                file.set_modified(SystemTime::now() - 2 * HOUR).unwrap();
            }
            if step == Step::Begin {
                assert_eq!(other.sweep(ALICE, SystemTime::now()), done(1));
            }
            Ok(())
        });
        assert_eq!(send(&store, 1, b"body"), Inserted::BlobGone);
        assert_eq!(data.check(true), 0);
    });
}

/// Otherwise a delivery could find its blob and commit between the answer and the deletion.
#[test]
fn a_sweep_asks_and_deletes_under_the_write_lock() {
    on_both(|data, source| {
        leave_blobs(data, source, 1..2);
        let blob = only_blob(data);
        let mut store = data.on(source);
        let path = data.0.clone();
        let found = Arc::new(Mutex::new(Vec::new()));
        let looks = Arc::clone(&found);
        drop(store.writer(ALICE).unwrap());
        hook(&mut store, move |step, _| {
            let other = open(&path, ALICE, Access::Writer).unwrap();
            other.execute_batch("PRAGMA busy_timeout=0").unwrap();
            let locked = other.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_err();
            looks.lock().unwrap().push((step, locked, blob.exists()));
            Ok(())
        });
        assert_eq!(sweep(&store), done(1));
        let expected = [
            (Step::Ask, false, true),
            (Step::Begin, false, true),
            (Step::Begun, true, true),
            (Step::DropBlob, true, true),
            (Step::RollBack, true, false),
        ];
        assert_eq!(*found.lock().unwrap(), expected);
    });
}

#[test]
fn a_delivery_goes_in_while_a_sweep_walks() {
    on_both(|data, source| {
        leave_blobs(data, source, 1..4);
        // Before each question neither the lock nor the writer is held.
        let mut store = data.on(source);
        let itself: Arc<OnceLock<Arc<AccountStore>>> = Arc::default();
        let same = Arc::clone(&itself);
        let sent = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&sent);
        hook(&mut store, move |step, conn| {
            if step == Step::Ask && conn.is_none() && count.load(Ordering::Relaxed) < 3 {
                let n = count.fetch_add(1, Ordering::Relaxed);
                let id = 1 + u8::try_from(n).unwrap();
                assert_eq!(
                    send(same.get().unwrap(), id, b"new"),
                    Inserted::Committed(PushHandles::default())
                );
            }
            Ok(())
        });
        let store = Arc::new(store);
        itself.set(Arc::clone(&store)).ok().unwrap();
        assert_eq!(sweep(&store), done(3));
        assert_eq!(sent.load(Ordering::Relaxed), 3);
        assert_eq!(data.check(true), 3);
    });
}

/// A commit fails after the first question. Its row may come back, so the next question must settle first.
#[test]
fn a_sweep_settles_again_when_a_commit_fails_meanwhile() {
    on_both(|data, source| {
        leave_blobs(data, source, 1..3);
        let store = data.hasty(source);
        drop(store.writer(ALICE).unwrap());
        let blockers = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&blockers);
        let path = data.0.clone();
        let store = knows_itself(store, Step::Ask, move |store| {
            store.unsettle(ALICE);
            let blocker = std::mem::ManuallyDrop::new(Data(path.clone())).blocker();
            kept.lock().unwrap().push(blocker);
        });
        assert_eq!(sweep(&store), Sweeping::Busy);
        assert_eq!(data.files().0.len(), 2, "nothing is deleted");
        blockers.lock().unwrap().clear();
        assert_eq!(sweep(&store), done(2));
    });
}

#[test]
fn a_sweep_stops_when_the_question_fails() {
    on_both(|data, source| {
        for step in [Step::Ask, Step::Begin, Step::Begun, Step::DropBlob] {
            leave_blobs(data, source, 1..4);
            let mut store = data.on(source);
            let passed = AtomicUsize::new(0);
            hook(&mut store, move |now, _| {
                if now == step && passed.fetch_add(1, Ordering::Relaxed) == 1 {
                    return Err(BROKEN);
                }
                Ok(())
            });
            assert_eq!(sweep(&store), Sweeping::Failed, "{step:?}");
            assert_eq!(data.files().0.len(), 2, "{step:?}");
            assert!(store.is_settled(ALICE));
            assert_eq!(sweep(&store), done(2), "{step:?}");
        }
        // A rollback that fails: the blob is gone, and the next call settles.
        leave_blobs(data, source, 1..3);
        let mut store = data.on(source);
        let seen = fail_at(&mut store, &[Step::RollBack], BROKEN);
        assert_eq!(sweep(&store), Sweeping::Failed);
        assert!(!store.is_settled(ALICE));
        take(&seen);
        assert_eq!(sweep(&store), done(1));
        assert_eq!(take(&seen)[0], Step::Checkpoint);
        assert_eq!(
            settled_when_given_back(data, source, &[Step::RollBack], |store| {
                leave_blobs(data, source, 1..2);
                sweep(store);
            }),
            [true, false]
        );
    });
}

/// Every file of an account, with its bytes.
pub(super) fn everything(data: &Data, a: AccountUuid) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    let mut open = vec![database_path(&data.0, a).parent().unwrap().to_owned()];
    while let Some(directory) = open.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                open.push(path);
            } else {
                let bytes = fs::read(&path).unwrap();
                files.push((path, bytes));
            }
        }
    }
    files.sort();
    files
}

#[test]
fn inv_11_a_sweep_reaches_only_its_own_account() {
    on_both(|data, source| {
        // The other account has the same leftovers, and no database: nothing there is named.
        leave_blobs(data, source, 1..3);
        let alice = AccountPaths::new(&data.0, ALICE);
        let bob = AccountPaths::new(&data.0, BOB);
        for name in data.files().0 {
            let id = crate::names::blob_id(name.as_ref()).unwrap();
            fs::create_dir_all(&bob.blob(id).second).unwrap();
            fs::copy(alice.blob(id).file, bob.blob(id).file).unwrap();
        }
        fs::create_dir(&bob.tmp).unwrap();
        fs::write(bob.blob(BlobId([5; 16])).tmp, b"half").unwrap();
        let before = everything(data, BOB);
        assert_eq!(before.len(), 3);
        assert_eq!(sweep(&data.on(source)), done(2));
        assert_eq!(everything(data, BOB), before);
    });
}

/// The body of message `n`: every one is another.
fn body_of(n: u32) -> Vec<u8> {
    n.to_be_bytes().repeat(1 + n as usize % 3_000)
}

fn delivery_id(n: u32) -> [u8; 16] {
    let mut id = [0xd0; 16];
    id[..4].copy_from_slice(&n.to_be_bytes());
    id
}

/// Four threads send mail, every message twice, two sweep and one changes the limit, while one step in about 60
/// fails. An acknowledged message is noted after its call has returned.
fn deliver_and_sweep(data: &Data, source: usize, first: u32) {
    let mut store = data.on(source);
    let passed = AtomicU32::new(first);
    hook(&mut store, move |_, _| {
        let n = passed.fetch_add(1, Ordering::Relaxed);
        if n.wrapping_mul(0x9e37_79b9) >> 16 < 1_100 {
            return Err(BROKEN);
        }
        Ok(())
    });
    let notes = data.0.join("acknowledged");
    let next = AtomicU32::new(first);
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let mut notes = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&notes)
                    .unwrap();
                loop {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    let body = body_of(n);
                    for _ in 0..2 {
                        let message = Mail {
                            id: delivery_id(n),
                            ..mail(0, &body)
                        };
                        let sent = message.send(&store, &mut &body[..]);
                        if matches!(sent, Inserted::Committed(_) | Inserted::StoredAlready) {
                            notes.write_all(&n.to_be_bytes()).unwrap();
                        }
                    }
                }
            });
        }
        for _ in 0..2 {
            scope.spawn(|| {
                loop {
                    sweep(&store);
                }
            });
        }
        scope.spawn(|| {
            loop {
                store.set_limit(ALICE, 1 << 40);
                store.set_limit(ALICE, 1 << 41);
            }
        });
    });
}

/// Killed when the test ends, also by a failed assertion.
struct Running(std::process::Child);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

/// A process is killed again and again, at any moment, with deliveries and sweeps running beside each other.
/// Whatever it acknowledged is there, with its own body. This shows nothing about a power cut.
#[test]
fn no_sweep_takes_the_body_of_a_message_when_processes_are_killed() {
    const ROUNDS: u32 = 8;
    let test = "sweep::no_sweep_takes_the_body_of_a_message_when_processes_are_killed";
    if let Some(([source, round], data)) = given() {
        deliver_and_sweep(&data, source, u32::try_from(round).unwrap() << 20);
        unreachable!();
    }
    on_both(|data, source| {
        assert_eq!(data.on(source).set_limit(ALICE, 1 << 40), LimitSet::Set);
        let notes = data.0.join("acknowledged");
        let mut before = 0;
        for round in 0..ROUNDS {
            let value = format!("{source}:{round}:{}", data.0.display());
            let mut command = command(test, &value);
            let mut process = Running(command.stdout(Stdio::null()).spawn().unwrap());
            // It has begun, and then a time that nobody chose.
            let start = Instant::now();
            while fs::metadata(&notes).map_or(0, |file| file.len()) == before {
                assert!(start.elapsed() < Duration::from_secs(60), "no mail goes in");
                assert_eq!(process.0.try_wait().unwrap(), None);
                thread::sleep(Duration::from_millis(1));
            }
            let clock = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
            let wait = Duration::from_micros(u64::from(clock.unwrap().subsec_nanos() % 300_000));
            thread::sleep(wait);
            process.0.kill().unwrap();
            assert_eq!(process.0.wait().unwrap().signal(), Some(9));

            let context = format!("source {source}, round {round}, after {wait:?}");
            let acknowledged = fs::read(&notes).unwrap();
            before = acknowledged.len() as u64;
            // A new process: this store has made no call yet.
            let store = data.on(source);
            for swept in [false, true] {
                if swept {
                    assert!(matches!(sweep(&store), Sweeping::Done { strange: 0, .. }));
                    assert_eq!(data.files().1, 0, "{context}");
                }
                data.check(swept);
                assert_acknowledged(data, &acknowledged, &context);
            }
        }
    });
}

/// Each noted message has its row, and its row the body that was sent.
fn assert_acknowledged(data: &Data, acknowledged: &[u8], context: &str) {
    let conn = data.connection();
    let sql = "SELECT count(*) FROM ingest_dedupe WHERE delivery_id=?1";
    let mut known = conn.prepare(sql).unwrap();
    let sql = "SELECT lower(hex(blob_id)) FROM email";
    let mut bodies = std::collections::HashSet::new();
    let mut statement = conn.prepare(sql).unwrap();
    for name in statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
    {
        let id = crate::names::blob_id(name.unwrap().as_ref()).unwrap();
        bodies.insert(fs::read(AccountPaths::new(&data.0, ALICE).blob(id).file).unwrap());
    }
    for n in acknowledged.as_chunks().0 {
        let n = u32::from_be_bytes(*n);
        let rows: i64 = known
            .query_row([&delivery_id(n)[..]], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1, "message {n} is lost: {context}");
        assert!(bodies.contains(&body_of(n)), "body {n} is lost: {context}");
    }
}
