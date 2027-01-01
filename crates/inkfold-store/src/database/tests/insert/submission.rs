//! Uploads and submissions (card T16c5), on real files and on both sources.

use super::super::super::submission::{
    NewSubmission, Submission, SubmissionRefused, SubmissionSet,
};
use super::*;

const MINUTE: Duration = Duration::from_mins(1);

/// Puts a file where the committed blob `[n; 16]` belongs, and returns its path.
fn blob_file(data: &Data, n: u8, bytes: &[u8]) -> PathBuf {
    let paths = AccountPaths::new(&data.0, ALICE).blob(BlobId([n; 16]));
    fs::create_dir_all(&paths.second).unwrap();
    fs::write(&paths.file, bytes).unwrap();
    paths.file
}

/// A row of `submission` with the id `[n; 16]` and, before its end, the blob `[n; 16]` of 4 bytes, with its charge.
fn submission(n: u8, state: &str) -> String {
    let hex = format!("{n:02x}").repeat(16);
    let (blob, size) = if ["held", "queued", "sending"].contains(&state) {
        (format!("x'{hex}'"), 4)
    } else {
        ("NULL".to_owned(), 0)
    };
    let failure = if state == "failed" {
        "'refused'"
    } else {
        "NULL"
    };
    format!(
        "INSERT INTO submission VALUES(x'{hex}',{blob},{size},zeroblob(32),1,1,NULL,'{state}',{failure},5,5);
         UPDATE quota SET used_bytes=used_bytes+{size};"
    )
}

#[test]
fn a_sweep_keeps_the_files_of_uploads_and_submissions() {
    on_both(|data, source| {
        let kept = [1, 2, 3, 4].map(|n| blob_file(data, n, b"body"));
        let leftover = blob_file(data, 5, b"body");
        data.sql(&format!(
            "INSERT INTO upload VALUES(x'{}',4,{})",
            "01".repeat(16),
            i64::MAX
        ));
        data.sql("UPDATE quota SET used_bytes=4");
        for (n, state) in [(2, "held"), (3, "queued"), (4, "sending")] {
            data.sql(&submission(n, state));
        }
        let store = data.on(source);
        assert_eq!(store.sweep(ALICE, SystemTime::now() + 59 * MINUTE), done(0));
        assert_eq!(store.sweep(ALICE, SystemTime::now() + 61 * MINUTE), done(1));
        assert!(!leftover.exists());
        assert!(kept.iter().all(|file| file.exists()));
    });
}

/// In seconds since 1970. It is in 2096, so that by the real clock no upload here has expired and no file is new.
const NOW: i64 = 4_000_000_000;
const DAY: i64 = 86_400;

fn at(seconds: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds.try_into().unwrap())
}

/// The submission `[n; 16]` of the upload `[n; 16]`, which nothing refuses.
pub(super) fn new(n: u8) -> NewSubmission {
    NewSubmission {
        id: [n; 16],
        blob: BlobId([n; 16]),
        key_id: [0xab; 32],
        key_is_valid: true,
        recipients: 2,
        hold_until: None,
    }
}

type Made = Result<&'static str, SubmissionRefused>;

/// What was created, and what the answer says of the cancelled ones. All at [`NOW`].
pub(super) fn set(
    store: &AccountStore,
    create: &[NewSubmission],
    cancel: &[u8],
) -> Result<(Vec<Made>, String), StoreError> {
    let cancel: Vec<_> = cancel.iter().map(|n| [*n; 16]).collect();
    let set = SubmissionSet {
        create,
        cancel: &cancel,
        now: at(NOW),
    };
    let done = store.set_submissions(ALICE, &set, |done| {
        Some((done.created.clone(), format!("{:?}", done.canceled)))
    });
    done.map(Option::unwrap)
}

fn create(store: &AccountStore, new: NewSubmission) -> Made {
    set(store, &[new], &[]).unwrap().0[0]
}

fn cancel(store: &AccountStore, n: u8) -> String {
    set(store, &[], &[n]).unwrap().1
}

/// Uploads `[n; 16]`, which lives for a day.
fn upload(store: &AccountStore, n: u8, mut body: &[u8]) -> Result<i64, StoreError> {
    let mut budget = Budget::new(1_000);
    store.add_upload(ALICE, BlobId([n; 16]), &mut body, &mut budget, NOW + DAY)
}

fn used(data: &Data) -> String {
    text(&data.connection(), "SELECT used_bytes FROM quota")
}

/// The rows of the two tables, in short.
fn rows(data: &Data) -> String {
    text(
        &data.connection(),
        "SELECT concat_ws(' ', (SELECT group_concat(concat_ws(':', substr(hex(blob_id),1,2), size, expires-4000000000), ' ')
                                FROM (SELECT * FROM upload ORDER BY blob_id)),
                          '/', (SELECT group_concat(concat_ws(':', substr(hex(id),1,2), state, size_bytes,
                                       iif(blob_id IS NULL,'-',substr(hex(blob_id),1,2))), ' ')
                                FROM (SELECT * FROM submission ORDER BY id)))",
    )
}

/// Whether the table takes a row that is `queued`, but for these values.
fn taken(conn: &Connection, changes: &[(&str, &str)]) -> bool {
    let usual = [
        ("id", "zeroblob(16)"),
        ("blob_id", "x'01'"),
        ("size_bytes", "4"),
        ("key_id", "zeroblob(32)"),
        ("edge_store", "NULL"),
        ("rcpt_count", "1"),
        ("hold_until", "NULL"),
        ("state", "'queued'"),
        ("failure", "NULL"),
        ("created", "5"),
        ("updated", "5"),
    ];
    let mut used = 0;
    let values = usual.map(|(name, usual)| {
        let change = changes.iter().find(|(changed, _)| *changed == name);
        used += usize::from(change.is_some());
        change.map_or(usual, |(_, value)| *value)
    });
    assert_eq!(used, changes.len());
    let sql = format!("INSERT INTO submission VALUES({})", values.join(","));
    let result = conn.execute(&sql, []).map_err(StoreError::from);
    conn.execute("DELETE FROM submission", []).unwrap();
    // The low byte is the primary code: a refusal is one of the table, and no mistake in the SQL.
    if let Err(why) = result {
        assert!(
            matches!(why, StoreError::Database(code) if code & 0xff == 19),
            "{why:?}"
        );
    }
    result.is_ok()
}

/// Each refused row has a neighbour that is taken and differs in one value only.
#[test]
fn the_table_of_submissions_refuses_what_the_contract_says() {
    let data = account(1_000);
    let conn = data.connection();
    let taken = |changes: &[(&str, &str)]| taken(&conn, changes);
    let none = [("blob_id", "NULL"), ("size_bytes", "0")];
    let with = |more: &[(&'static str, &'static str)]| [&none[..], more].concat();

    assert!(taken(&[]));
    for (name, good, bad) in [
        ("id", "randomblob(16)", "NULL"),
        ("id", "randomblob(16)", "x'01'"),
        ("id", "randomblob(16)", "zeroblob(17)"),
        ("size_bytes", "1", "-1"),
        ("size_bytes", "1", "0"),
        ("size_bytes", "1", "NULL"),
        ("key_id", "randomblob(32)", "zeroblob(31)"),
        ("key_id", "randomblob(32)", "zeroblob(33)"),
        ("key_id", "randomblob(32)", "NULL"),
        ("rcpt_count", "1", "0"),
        ("rcpt_count", "100", "101"),
        ("rcpt_count", "100", "-5"),
        ("rcpt_count", "100", "NULL"),
        ("state", "'held'", "'gone'"),
        ("state", "'held'", "NULL"),
        // Without a store of the edge, with a blob, and without a reason.
        ("state", "'held'", "'sending'"),
        ("state", "'held'", "'delivered'"),
        ("state", "'held'", "'canceled'"),
        ("state", "'held'", "'unknown'"),
        ("failure", "NULL", "'refused'"),
        ("created", "0", "NULL"),
        ("updated", "0", "NULL"),
    ] {
        assert!(taken(&[(name, good)]), "{name} {good}");
        assert!(!taken(&[(name, bad)]), "{name} {bad}");
    }
    // Without a blob: all but the two that wait, and with a size none.
    for state in ["'delivered'", "'canceled'", "'unknown'"] {
        assert!(taken(&with(&[("state", state)])), "{state}");
        assert!(!taken(&[("blob_id", "NULL"), ("state", state)]), "{state}");
    }
    for state in ["'held'", "'queued'"] {
        assert!(!taken(&with(&[("state", state)])), "{state}");
    }
    let sending = [("state", "'sending'"), ("edge_store", "1")];
    assert!(taken(&sending));
    assert!(taken(&with(&sending)));
    assert!(!taken(&with(&sending[..1])));
    for failure in ["'keyExpired'", "'refused'", "'undelivered'"] {
        assert!(taken(&with(&[("state", "'failed'"), ("failure", failure)])));
        assert!(!taken(&[("state", "'failed'"), ("failure", failure)]));
    }
    for failure in ["'other'", "NULL"] {
        assert!(!taken(&with(&[
            ("state", "'failed'"),
            ("failure", failure)
        ])));
    }
    // One blob is in one submission, and any number have none.
    data.sql(&submission(1, "queued"));
    let twice = submission(2, "queued").replacen(
        &format!("x'{}',4", "02".repeat(16)),
        &format!("x'{}',4", "01".repeat(16)),
        1,
    );
    assert!(conn.execute_batch(&twice).is_err());
    data.sql(&submission(3, "canceled"));
    data.sql(&submission(4, "canceled"));
}

#[test]
fn an_upload_is_stored_and_charged_and_a_sweep_keeps_it() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(upload(&store, 1, b"sealed"), Ok(6));
        assert_eq!(rows(data), "01:6:86400 /");
        assert_eq!(used(data), "6");
        let file = AccountPaths::new(&data.0, ALICE).blob(BlobId([1; 16])).file;
        assert_eq!(fs::read(&file).unwrap(), b"sealed");
        // Another one of this name changes nothing.
        assert_eq!(upload(&store, 1, b"other"), Err(StoreError::BlobExists));
        assert_eq!(fs::read(&file).unwrap(), b"sealed");
        let later = file_age(&file, 2 * HOUR);
        assert_eq!(store.sweep(ALICE, later), done(0));
        data.check(true);
        assert_eq!(data.files().1, 0);
    });
}

/// Makes a file so old that it is `age` old at [`NOW`], which it returns.
fn file_age(file: &Path, age: Duration) -> SystemTime {
    let open = fs::OpenOptions::new().write(true).open(file).unwrap();
    open.set_modified(at(NOW) - age).unwrap();
    at(NOW)
}

#[test]
fn an_upload_that_is_refused_leaves_nothing() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(store.set_limit(ALICE, 10), LimitSet::Set);
        assert_eq!(
            upload(&store, 1, b"12345678901"),
            Err(StoreError::OverQuota)
        );
        let small = &mut Budget::new(3);
        let large = store.add_upload(ALICE, BlobId([2; 16]), &mut &b"four"[..], small, NOW);
        assert_eq!(large, Err(StoreError::OverBudget));
        let broken = &mut (&b"half"[..]).chain(Breaks);
        let broken = store.add_upload(ALICE, BlobId([3; 16]), broken, &mut Budget::new(9), NOW);
        assert_eq!(broken, Err(StoreError::Reader(ErrorKind::ConnectionReset)));
        assert_eq!(data.files(), (vec![], 0));
        assert_eq!((rows(data), used(data)), ("/".into(), "0".into()));
        assert_eq!(upload(&store, 1, b"1234567890"), Ok(10));
        assert_eq!(used(data), "10");
    });
}

struct Breaks;

impl Read for Breaks {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(ErrorKind::ConnectionReset.into())
    }
}

#[test]
fn a_sweep_that_takes_the_file_of_an_upload_first_is_noticed() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let other = data.on(source);
        meanwhile(&mut store, Step::Begin, move || {
            assert_eq!(sweep(&other), done(1));
        });
        assert_eq!(upload(&store, 1, b"body"), Err(StoreError::NoSuchBlob));
        assert_eq!((rows(data), used(data)), ("/".into(), "0".into()));
    });
}

/// The row of an earlier commit may come back after a crash, so the checkpoint comes before the new row.
#[test]
fn an_upload_after_a_failed_commit_settles_first() {
    on_both(|data, source| {
        let mut store = data.hasty(source);
        assert_eq!(upload(&store, 1, b"body"), Ok(4));
        let seen = fail_at(&mut store, &[Step::Commit], BROKEN);
        assert_eq!(upload(&store, 2, b"body"), Err(StoreError::CommitFailed));
        assert_eq!(data.files().0.len(), 2, "the file stays");
        take(&seen);
        let blocker = data.blocker();
        assert_eq!(upload(&store, 3, b"body"), Err(StoreError::Busy));
        let busy = [
            Step::WriteBlob,
            Step::NameBlob,
            Step::Checkpoint,
            Step::DropBlob,
        ];
        assert_eq!(take(&seen), busy);
        assert_eq!(data.files().0.len(), 2);
        blocker.execute_batch("ROLLBACK").unwrap();
        assert_eq!(upload(&store, 3, b"body"), Ok(4));
        assert_eq!(take(&seen)[2..4], [Step::Checkpoint, Step::Begin]);
    });
}

/// It stays only while the account cannot be settled. Otherwise the store settles, asks for the row, and deletes it.
#[test]
fn a_failed_rollback_keeps_the_file_of_an_upload() {
    on_both(|data, source| {
        let mut store = data.on(source);
        assert_eq!(sweep(&store), done(0));
        assert!(store.is_settled(ALICE));
        // The account cannot be settled either, so nobody knows whether a row names the file.
        let steps = [Step::Charge, Step::RollBack, Step::Checkpoint];
        let seen = fail_at(&mut store, &steps, StoreError::NoSpace);
        // The first failure is the answer.
        assert_eq!(upload(&store, 1, b"body"), Err(StoreError::NoSpace));
        assert!(!take(&seen).contains(&Step::DropBlob));
        assert_eq!(data.files().0.len(), 1);
        assert!(!store.is_settled(ALICE));
        assert_eq!(rows(data), "/");
        assert_eq!(sweep(&store), done(1));

        // Here it can, and that comes before the file goes.
        let seen = fail_at(&mut store, &steps[..2], StoreError::NoSpace);
        assert_eq!(upload(&store, 2, b"body"), Err(StoreError::NoSpace));
        let seen = take(&seen);
        let at = |step| seen.iter().position(|one| *one == step).unwrap();
        assert!(at(Step::RollBack) < at(Step::Checkpoint));
        assert!(at(Step::Checkpoint) < at(Step::DropBlob));
        assert_eq!(data.files(), (vec![], 0));
        assert!(store.is_settled(ALICE));
    });
}

/// The body can take minutes, and the account has one writer.
#[test]
fn no_connection_is_held_while_an_upload_is_read() {
    struct Sends<'a>(&'a AccountStore, u8);

    impl Read for Sends<'_> {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.1 += 1;
            assert_eq!(
                send(self.0, self.1, b"mail"),
                Inserted::Committed(PushHandles::default())
            );
            Ok(0)
        }
    }

    on_both(|data, source| {
        let store = data.hasty(source);
        let body = &mut (&b"body"[..]).chain(Sends(&store, 0));
        let added = store.add_upload(ALICE, BlobId([1; 16]), body, &mut Budget::new(9), NOW);
        assert_eq!(added, Ok(4));
        assert_eq!(data.check(true), 1);
    });
}

/// Alice asks for what only Bob has.
#[test]
fn inv_11_what_another_account_uploads_and_sends_is_not_there() {
    on_both(|data, source| {
        let store = data.on(source);
        fs::create_dir_all(database_path(&data.0, BOB).parent().unwrap()).unwrap();
        assert_eq!(store.create(BOB, 1_000), Created::Made);
        for n in [1, 2] {
            let (blob, mut budget) = (BlobId([n; 16]), Budget::new(9));
            let added = store.add_upload(BOB, blob, &mut &b"bobs"[..], &mut budget, NOW + DAY);
            assert_eq!(added, Ok(4));
        }
        let bobs = SubmissionSet {
            create: &[new(1)],
            cancel: &[],
            now: at(NOW),
        };
        let sent = store.set_submissions(BOB, &bobs, |done| Some(done.created[0]));
        assert_eq!(sent, Ok(Some(Ok("queued"))));
        let before = super::sweep::everything(data, BOB);

        // Bob's upload, and the one that he has sent, as if nobody had them.
        for n in [1, 2, 3] {
            assert_eq!(create(&store, new(n)), Err(SubmissionRefused::NoSuchUpload));
            assert_eq!(cancel(&store, n), "[Err(NotFound)]");
        }
        let found = store.submissions(ALICE, &[[1; 16]]).ok().unwrap();
        assert_eq!(found.len(), 0);
        let found = store.open_submissions(ALICE, most(9)).ok().unwrap();
        assert_eq!(found.len(), 0);
        assert_eq!(store.sweep(ALICE, at(NOW + 2 * DAY)), done(0));
        assert!(
            before == super::sweep::everything(data, BOB),
            "another account changed"
        );
    });
}

#[test]
fn a_submission_takes_over_the_file_and_the_charge() {
    on_both(|data, source| {
        let store = data.on(source);
        for (n, hold, state) in [
            (1, None, "queued"),
            (2, Some(-5), "queued"),
            (3, Some(NOW), "queued"),
            (4, Some(NOW + 1), "held"),
            (5, Some(NOW + 7 * DAY), "held"),
        ] {
            assert_eq!(upload(&store, n, b"body"), Ok(4));
            let hold_until = hold;
            assert_eq!(
                create(
                    &store,
                    NewSubmission {
                        hold_until,
                        ..new(n)
                    }
                ),
                Ok(state)
            );
            let found = &store.submissions(ALICE, &[[n; 16]]).ok().unwrap()[0];
            assert_eq!(
                (found.id, found.recipients, found.hold_until),
                ([n; 16], 2, hold)
            );
            assert_eq!(
                (&*found.state, found.failure.as_deref(), found.updated),
                (state, None, NOW)
            );
        }
        assert_eq!(
            rows(data),
            "/ 01:queued:4:01 02:queued:4:02 03:queued:4:03 04:held:4:04 05:held:4:05"
        );
        assert_eq!(used(data), "20");
        let stored =
            "SELECT count(*) FROM submission WHERE created=4000000000 AND edge_store IS NULL
                      AND key_id=unhex(replace(hex(zeroblob(32)),'00','ab'))";
        assert_eq!(text(&data.connection(), stored), "5");
        // The end of the upload is not the end of the submission.
        assert_eq!(store.sweep(ALICE, at(NOW + 2 * DAY)), done(0));
        assert_eq!(data.files().0.len(), 5);
        data.check(true);
    });
}

#[test]
fn a_create_is_refused_for_the_first_reason() {
    use SubmissionRefused::{Exists, HoldTooLong, KeyNotValid, NoSuchUpload, TooMany};
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(upload(&store, 1, b"body"), Ok(4));
        let full = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1999)
             INSERT INTO submission SELECT randomblob(16),randomblob(16),1,zeroblob(32),NULL,1,NULL,
             iif(i%2,'held','queued'),NULL,5,5 FROM n";
        data.sql(full);
        for (n, state) in [
            (100, "sending"),
            (101, "canceled"),
            (102, "unknown"),
            (103, "delivered"),
            (104, "failed"),
        ] {
            data.sql(&submission(n, state));
        }
        // The 2,000th that waits: what is not waiting does not count.
        assert_eq!(create(&store, new(1)), Ok("queued"));
        let bad = || NewSubmission {
            hold_until: Some(NOW + 7 * DAY + 1),
            key_is_valid: false,
            ..new(9)
        };
        for id in [1, 100, 101, 102, 103, 104] {
            let known = NewSubmission {
                id: [id; 16],
                ..bad()
            };
            assert_eq!(create(&store, known), Err(Exists));
        }
        assert_eq!(create(&store, bad()), Err(TooMany));
        assert_eq!(cancel(&store, 1), "[Ok(())]");
        assert_eq!(create(&store, bad()), Err(HoldTooLong));
        let hold_until = Some(NOW + 7 * DAY);
        assert_eq!(
            create(
                &store,
                NewSubmission {
                    hold_until,
                    ..bad()
                }
            ),
            Err(KeyNotValid)
        );
        assert_eq!(create(&store, new(9)), Err(NoSuchUpload));
        // Two in one call, with room for one.
        for n in [10, 11] {
            assert_eq!(upload(&store, n, b"body"), Ok(4));
        }
        let both = set(&store, &[new(10), new(11)], &[]).unwrap().0;
        assert_eq!(both, [Ok("queued"), Err(TooMany)]);
    });
}

#[test]
fn only_an_upload_that_is_there_can_be_sent() {
    on_both(|data, source| {
        let store = data.on(source);
        let refused = |n| assert_eq!(create(&store, new(n)), Err(SubmissionRefused::NoSuchUpload));
        // Nobody's, an empty one, one that a message names, and one whose file is lost.
        refused(1);
        assert_eq!(upload(&store, 2, b""), Ok(0));
        refused(2);
        let mail = mail(3, b"body").send_as(&store, &mut &b"body"[..], &|| Some([3; 16]));
        assert_eq!(mail, Inserted::Committed(PushHandles::default()));
        refused(3);
        assert_eq!(upload(&store, 4, b"body"), Ok(4));
        fs::remove_file(AccountPaths::new(&data.0, ALICE).blob(BlobId([4; 16])).file).unwrap();
        refused(4);
        // At its last second, and at its end.
        for (n, expires) in [(5, NOW + 1), (6, NOW)] {
            let mut budget = Budget::new(9);
            let body = &mut &b"body"[..];
            assert_eq!(
                store.add_upload(ALICE, BlobId([n; 16]), body, &mut budget, expires),
                Ok(4)
            );
        }
        refused(6);
        assert_eq!(create(&store, new(5)), Ok("queued"));
        // Used.
        let again = NewSubmission {
            id: [7; 16],
            ..new(5)
        };
        assert_eq!(create(&store, again), Err(SubmissionRefused::NoSuchUpload));
        assert_eq!(rows(data), "02:0:86400 04:4:86400 06:4:0 / 05:queued:4:05");
    });
}

#[test]
fn a_cancel_gives_the_charge_back_once() {
    on_both(|data, source| {
        let store = data.on(source);
        for n in [1, 2, 9] {
            assert_eq!(upload(&store, n, b"body"), Ok(4));
        }
        let hold_until = Some(NOW + 1);
        let made = set(
            &store,
            &[
                new(1),
                NewSubmission {
                    hold_until,
                    ..new(2)
                },
            ],
            &[],
        );
        assert_eq!(made.unwrap().0, [Ok("queued"), Ok("held")]);
        data.sql("UPDATE submission SET created=created-9, updated=updated-9");
        assert_eq!(used(data), "12");
        assert_eq!(cancel(&store, 1), "[Ok(())]");
        assert_eq!(used(data), "8");
        assert_eq!(data.files().0.len(), 2);
        assert_eq!(cancel(&store, 2), "[Ok(())]");
        assert_eq!(used(data), "4");
        assert_eq!(rows(data), "09:4:86400 / 01:canceled:0:- 02:canceled:0:-");
        let times = "SELECT min(updated)-max(created) FROM submission";
        assert_eq!(text(&data.connection(), times), "9");
        // A second one succeeds and changes nothing.
        data.sql("UPDATE submission SET updated=7");
        assert_eq!(
            set(&store, &[], &[1, 1, 2]).unwrap().1,
            "[Ok(()), Ok(()), Ok(())]"
        );
        assert_eq!(
            text(&data.connection(), "SELECT max(updated) FROM submission"),
            "7"
        );
        assert_eq!(used(data), "4");
        data.check(true);
    });
}

#[test]
fn what_the_edge_may_have_cannot_be_cancelled() {
    on_both(|data, source| {
        let store = data.on(source);
        blob_file(data, 1, b"body");
        let states = ["sending", "unknown", "delivered", "failed"];
        for (n, state) in (1..).zip(states) {
            data.sql(&submission(n, state));
        }
        // Without its blob: the edge said that it has it.
        data.sql(&submission(5, "canceled").replace("'canceled'", "'sending'"));
        let before = (rows(data), used(data), data.files());
        for n in 1..=5 {
            assert_eq!(cancel(&store, n), "[Err(CannotUnsend)]", "{n}");
        }
        assert_eq!(cancel(&store, 6), "[Err(NotFound)]");
        assert_eq!((rows(data), used(data), data.files()), before);
    });
}

#[test]
fn a_set_does_the_good_entries_and_an_answer_can_stop_all() {
    on_both(|data, source| {
        let store = data.on(source);
        for n in [1, 2, 3] {
            assert_eq!(upload(&store, n, b"body"), Ok(4));
        }
        assert_eq!(create(&store, new(1)), Ok("queued"));
        let before = (rows(data), used(data), data.files());
        let entries = SubmissionSet {
            create: &[new(2), new(8), new(3)],
            cancel: &[[1; 16], [8; 16], [3; 16]],
            now: at(NOW),
        };
        let stopped = store.set_submissions(ALICE, &entries, |done| {
            assert_eq!(done.created.len() + done.canceled.len(), 6);
            None::<()>
        });
        assert_eq!(stopped, Ok(None));
        assert!(store.is_settled(ALICE));
        assert_eq!((rows(data), used(data), data.files()), before);

        let done = set(&store, entries.create, &[1, 8, 3]).unwrap();
        assert_eq!(
            done.0,
            [
                Ok("queued"),
                Err(SubmissionRefused::NoSuchUpload),
                Ok("queued")
            ]
        );
        assert_eq!(done.1, "[Ok(()), Err(NotFound), Ok(())]");
        assert_eq!(
            rows(data),
            "/ 01:canceled:0:- 02:queued:4:02 03:canceled:0:-"
        );
        assert_eq!(used(data), "4");
        data.check(true);
        // Neither the log nor a state hears of it.
        let log =
            "(SELECT count(*) FROM changelog) || (SELECT group_concat(last_change) FROM state)";
        assert_eq!(text(&data.connection(), log), "22,0");
    });
}

/// A value that the table refuses is no refusal of the entry: nothing of the call stays.
#[test]
fn a_failure_ends_the_whole_set() {
    on_both(|data, source| {
        let store = data.on(source);
        for n in [1, 2] {
            assert_eq!(upload(&store, n, b"body"), Ok(4));
        }
        let before = (rows(data), used(data), data.files());
        for recipients in [0, 101] {
            let bad = NewSubmission {
                recipients,
                ..new(2)
            };
            let failed = set(&store, &[new(1), bad], &[]);
            assert!(matches!(failed, Err(StoreError::Database(_))));
            assert_eq!((rows(data), used(data), data.files()), before);
        }
    });
}

/// One of each: an upload, a submission of it, and its cancel.
fn whole_life(store: &AccountStore) -> Result<(), StoreError> {
    upload(store, 1, b"body")?;
    set(store, &[new(1)], &[])?;
    set(store, &[], &[1])?;
    Ok(())
}

#[test]
fn a_failure_at_every_step_changes_nothing_or_all() {
    on_both(|_, source| {
        let data = account(1_000);
        let mut store = data.on(source);
        let seen = hook(&mut store, |_, _| Ok(()));
        whole_life(&store).unwrap();
        let steps = take(&seen).len();
        assert!(steps > 25);
        for fail in 0..steps {
            let data = account(1_000);
            let mut store = data.on(source);
            let passed = AtomicUsize::new(0);
            let seen = hook(&mut store, move |_, _| {
                match passed.fetch_add(1, Ordering::Relaxed) {
                    n if n == fail => Err(BROKEN),
                    _ => Ok(()),
                }
            });
            let failed = whole_life(&store).err();
            let last = take(&seen);
            let context = format!("step {fail}, {last:?}");
            data.check(false);
            // The last call deletes a file after its commit, and that may fail.
            if let Some(why) = failed {
                let sent = matches!(last.last(), Some(Step::Commit | Step::Committed));
                let settled = last[..fail].contains(&Step::Checkpoint);
                assert_eq!(why == StoreError::CommitFailed, sent, "{context}");
                assert_eq!(store.is_settled(ALICE), !sent && settled, "{context}");
                if !sent {
                    data.check(true);
                }
            }
            assert!(
                matches!(sweep(&store), Sweeping::Done { strange: 0, .. }),
                "{context}"
            );
            data.check(true);
        }
    });
}

/// So nobody can commit between a look at a row and its change.
#[test]
fn each_change_holds_the_write_lock_from_its_start() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let path = data.0.clone();
        let found = Arc::new(Mutex::new(Vec::new()));
        let looks = Arc::clone(&found);
        hook(&mut store, move |step, _| {
            let other = open(&path, ALICE, Access::Writer).unwrap();
            other.execute_batch("PRAGMA busy_timeout=0").unwrap();
            let locked = other.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_err();
            looks.lock().unwrap().push((step, locked));
            Ok(())
        });
        whole_life(&store).unwrap();
        assert_eq!(upload(&store, 2, b"body"), Ok(4));
        assert_eq!(sweep(&store), done(0)); // by the real clock it has not expired
        assert_eq!(store.sweep(ALICE, at(NOW + 2 * DAY)), done(1));
        let mut inside = false;
        for (step, locked) in found.lock().unwrap().iter() {
            inside |= *step == Step::Begun;
            inside &= *step != Step::Committed;
            assert_eq!(*locked, inside, "{step:?}");
            inside &= *step != Step::RollBack;
        }
    });
}

/// Stops a process at every step. This shows nothing about a power cut.
#[test]
fn a_crash_at_every_step_leaves_the_charge_right() {
    if let Some(([source, last], data)) = given() {
        let mut store = data.on(source);
        let passed = AtomicUsize::new(0);
        hook(&mut store, move |_, _| {
            if passed.fetch_add(1, Ordering::Relaxed) == last {
                std::process::abort();
            }
            Ok(())
        });
        whole_life(&store).unwrap();
        return;
    }
    let test = "submission::a_crash_at_every_step_leaves_the_charge_right";
    on_both(|_, source| {
        for step in 0.. {
            let data = account(1_000);
            let ended = child(test, &format!("{source}:{step}:{}", data.0.display()));
            data.check(false);
            // No file of a row is missing, and the charge is right, before anything is repaired.
            let store = data.on(source);
            let swept = sweep(&store);
            assert!(
                matches!(swept, Sweeping::Done { strange: 0, .. }),
                "step {step}: {swept:?}"
            );
            data.check(true);
            if ended.status.success() {
                assert!(step > 25);
                assert!(String::from_utf8_lossy(&ended.stdout).contains("1 passed"));
                assert_eq!(rows(&data), "/ 01:canceled:0:-");
                break;
            }
            assert_eq!(ended.status.signal(), Some(SIGABRT), "{ended:?}");
        }
    });
}

/// The row can come back after a crash, and then it needs its file.
#[test]
fn a_cancel_whose_commit_fails_keeps_the_file() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(upload(&store, 1, b"body"), Ok(4));
        assert_eq!(create(&store, new(1)), Ok("queued"));
        for step in [Step::Commit, Step::Committed] {
            let mut store = data.on(source);
            drop(store.writer(ALICE).unwrap());
            let seen = fail_at(&mut store, &[step], BROKEN);
            assert_eq!(set(&store, &[], &[1]), Err(StoreError::CommitFailed));
            assert!(!store.is_settled(ALICE));
            assert!(!take(&seen).contains(&Step::DropBlob));
            assert_eq!(data.files().0.len(), 1);
        }
        assert_eq!(rows(data), "/ 01:canceled:0:-");
        assert_eq!(sweep(&store), done(1));
    });
}

#[test]
fn a_cancel_that_the_answer_stops_asks_for_no_file() {
    on_both(|data, source| {
        let mut store = data.on(source);
        assert_eq!(upload(&store, 1, b"body"), Ok(4));
        assert_eq!(create(&store, new(1)), Ok("queued"));
        let seen = fail_at(&mut store, &[], BROKEN);
        let cancel = SubmissionSet {
            create: &[],
            cancel: &[[1; 16]],
            now: at(NOW),
        };
        let stopped = store.set_submissions(ALICE, &cancel, |_| None::<()>);
        assert_eq!(stopped, Ok(None));
        assert!(!take(&seen).contains(&Step::Ask));
        assert_eq!(data.files().0.len(), 1);
    });
}

/// No call gives a blob a second row. If one ever does, the file is not this cancel's to delete.
#[test]
fn a_cancel_keeps_a_file_that_another_row_names() {
    on_both(|data, source| {
        let mut store = data.on(source);
        assert_eq!(upload(&store, 1, b"body"), Ok(4));
        assert_eq!(create(&store, new(1)), Ok("queued"));
        let other = Mutex::new(data.connection());
        meanwhile(&mut store, Step::Committed, move || {
            let named = "INSERT INTO upload SELECT id, 4, 4000086400 FROM submission;
                         UPDATE quota SET used_bytes=used_bytes+4";
            other.lock().unwrap().execute_batch(named).unwrap();
        });
        assert_eq!(cancel(&store, 1), "[Ok(())]");
        assert_eq!(rows(data), "01:4:86400 / 01:canceled:0:-");
        data.check(true);
    });
}

#[test]
fn an_expired_upload_loses_its_row_its_charge_and_its_file() {
    on_both(|data, source| {
        let store = data.on(source);
        for (n, expires) in [(1, NOW - 1), (2, NOW), (3, NOW + 1)] {
            let (mut budget, blob) = (Budget::new(9), BlobId([n; 16]));
            let body = &mut &b"12345"[..];
            assert_eq!(
                store.add_upload(ALICE, blob, body, &mut budget, expires),
                Ok(5)
            );
            file_age(&AccountPaths::new(&data.0, ALICE).blob(blob).file, 2 * HOUR);
        }
        assert_eq!(
            send(&store, 1, b"mail"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(store.sweep(ALICE, at(NOW)), done(2));
        assert_eq!(rows(data), "03:5:1 /");
        data.check(true);
        assert_eq!(store.sweep(ALICE, at(NOW)), done(0));
    });
}

#[test]
fn an_upload_that_expires_right_now_is_taken_away() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(upload(&store, 1, b"body"), Ok(4));
        assert_eq!(store.sweep(ALICE, at(NOW + DAY - 1)), done(0));
        assert_eq!(store.sweep(ALICE, at(NOW + DAY)), done(1));
        assert_eq!((rows(data), used(data)), ("/".into(), "0".into()));
    });
}

/// The charge of the expired upload cannot be given back, and the rest of the sweep goes on.
#[test]
fn a_charge_that_is_too_low_stops_no_sweep() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(upload(&store, 1, b"body"), Ok(4));
        data.sql("UPDATE quota SET used_bytes=3");
        for _ in 0..2 {
            let leftover = blob_file(data, 5, b"left");
            let damaged = Sweeping::Damaged {
                deleted: 1,
                strange: 0,
                lost: 0,
                wrong_charge: true,
            };
            assert_eq!(store.sweep(ALICE, at(NOW + DAY)), damaged);
            assert!(!leftover.exists());
            assert_eq!(rows(data), "01:4:86400 /");
            assert_eq!((used(data).as_str(), data.files().0.len()), ("3", 1));
        }
        // Once the charge is right again, the upload goes.
        data.sql("UPDATE quota SET used_bytes=4");
        assert_eq!(store.sweep(ALICE, at(NOW + DAY)), done(1));
        assert_eq!((rows(data), used(data)), ("/".into(), "0".into()));
    });
}

/// A submission is made of the upload after the sweep has seen that something expired.
#[test]
fn an_upload_that_is_sent_meanwhile_is_not_taken_away() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let other = data.on(source);
        for n in [1, 2] {
            assert_eq!(upload(&store, n, b"body"), Ok(4));
        }
        meanwhile(&mut store, Step::Begin, move || {
            assert_eq!(create(&other, new(1)), Ok("queued"));
        });
        assert_eq!(store.sweep(ALICE, at(NOW + 2 * DAY)), done(1));
        assert_eq!(rows(data), "/ 01:queued:4:01");
        data.check(true);
    });
}

#[test]
fn a_failed_end_of_an_upload_deletes_nothing() {
    on_both(|data, source| {
        for step in [
            Step::Begin,
            Step::Begun,
            Step::Upload,
            Step::Charge,
            Step::Commit,
        ] {
            let mut store = data.on(source);
            upload(&store, 1, b"body").ok();
            fail_at(&mut store, &[step], BROKEN);
            assert_eq!(
                store.sweep(ALICE, at(NOW + 2 * DAY)),
                Sweeping::Failed,
                "{step:?}"
            );
            assert_eq!(rows(data), "01:4:86400 /", "{step:?}");
            data.check(true);
        }
    });
}

#[test]
fn a_sweep_tells_of_lost_files_and_a_wrong_charge() {
    on_both(|data, source| {
        let store = data.on(source);
        for n in [1, 2, 3] {
            assert_eq!(upload(&store, n, b"body"), Ok(4));
        }
        assert_eq!(create(&store, new(2)), Ok("queued"));
        let mail = mail(3, b"body").send_as(&store, &mut &b"body"[..], &|| Some([4; 16]));
        assert_eq!(mail, Inserted::Committed(PushHandles::default()));
        assert_eq!(cancel(&store, 9), "[Err(NotFound)]");
        assert_eq!(store.sweep(ALICE, at(NOW)), done(0));
        let damaged = |lost, wrong_charge| Sweeping::Damaged {
            deleted: 0,
            strange: 0,
            lost,
            wrong_charge,
        };
        for (change, wrong) in [("+1", true), ("-2", true), ("+1", false)] {
            data.sql(&format!("UPDATE quota SET used_bytes=used_bytes{change}"));
            let expected = if wrong { damaged(0, true) } else { done(0) };
            assert_eq!(store.sweep(ALICE, at(NOW)), expected, "{change}");
        }
        for (lost, n) in (1..).zip([1, 2, 4]) {
            fs::remove_file(AccountPaths::new(&data.0, ALICE).blob(BlobId([n; 16])).file).unwrap();
            assert_eq!(store.sweep(ALICE, at(NOW)), damaged(lost, false));
        }
    });
}

/// A cancel commits without the row, and then deletes the file.
#[test]
fn a_file_whose_row_went_meanwhile_is_not_lost() {
    on_both(|data, source| {
        let mut store = data.on(source);
        assert_eq!(upload(&store, 1, b"body"), Ok(4));
        fs::remove_file(AccountPaths::new(&data.0, ALICE).blob(BlobId([1; 16])).file).unwrap();
        let other = Mutex::new(data.connection());
        meanwhile(&mut store, Step::Ask, move || {
            let gone = "DELETE FROM upload; UPDATE quota SET used_bytes=0";
            other.lock().unwrap().execute_batch(gone).unwrap();
        });
        assert_eq!(store.sweep(ALICE, at(NOW)), done(0));
    });
}

#[test]
fn the_lists_have_what_was_asked_for() {
    on_both(|data, source| {
        let store = data.on(source);
        let states = [
            "held",
            "queued",
            "sending",
            "delivered",
            "failed",
            "canceled",
            "unknown",
        ];
        for (n, state) in (1..).zip(states) {
            blob_file(data, n, b"body");
            data.sql(&submission(n, state));
            data.sql(&format!(
                "UPDATE submission SET updated={} WHERE state='{state}'",
                100 - i64::from(n)
            ));
        }
        let ids = |list: Result<Vec<Submission>, StoreError>| {
            let list = list.ok().unwrap();
            list.iter().map(|row| row.id[0]).collect::<Vec<_>>()
        };
        assert_eq!(
            ids(store.submissions(ALICE, &[[5; 16], [9; 16], [2; 16]])),
            [5, 2]
        );
        assert_eq!(ids(store.submissions(ALICE, &[])), [0; 0]);
        let failed = &store.submissions(ALICE, &[[5; 16]]).ok().unwrap()[0];
        assert_eq!(
            (&*failed.state, failed.failure.as_deref()),
            ("failed", Some("refused"))
        );
        assert_eq!(ids(store.open_submissions(ALICE, most(9))), [1, 2, 3, 7]);
        assert_eq!(ids(store.open_submissions(ALICE, most(2))), [1, 2]);
        data.sql("UPDATE submission SET updated=200 WHERE state='unknown'");
        assert_eq!(ids(store.open_submissions(ALICE, most(2))), [1, 7]);
    });
}

#[test]
fn of_many_at_once_one_sends_and_one_cancels() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(upload(&store, 1, b"body"), Ok(4));
        assert_eq!(upload(&store, 9, b"stays"), Ok(5));
        let made = thread::scope(|scope| {
            let threads: Vec<_> = (1..=6)
                .map(|id| {
                    let store = &store;
                    scope.spawn(move || {
                        create(
                            store,
                            NewSubmission {
                                id: [id; 16],
                                ..new(1)
                            },
                        )
                        .is_ok()
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|one| one.join().unwrap())
                .filter(|made| *made)
                .count()
        });
        assert_eq!(made, 1);
        thread::scope(|scope| {
            for _ in 0..6 {
                scope.spawn(|| set(&store, &[], &[1, 2, 3, 4, 5, 6]).unwrap());
            }
        });
        assert_eq!(used(data), "5");
        data.check(true);
    });
}

/// Like the calls in `insert.rs`: for each its answer while the checkpoint is busy, its answer when it goes
/// through, and how many steps it makes after the checkpoint.
pub(super) fn calls() -> [(Call, &'static str, &'static str, usize); 3] {
    [
        (
            |store| format!("{:?}", set(store, &[], &[1]).map(|done| done.1)),
            "Err(Busy)",
            "Ok(\"[Err(NotFound)]\")",
            7,
        ),
        (
            |store| format!("{:?}", store.submissions(ALICE, &[]).map(|list| list.len())),
            "Err(Busy)",
            "Ok(0)",
            0,
        ),
        (
            |store| {
                format!(
                    "{:?}",
                    store
                        .open_submissions(ALICE, most(1))
                        .map(|list| list.len())
                )
            },
            "Err(Busy)",
            "Ok(0)",
            0,
        ),
    ]
}
