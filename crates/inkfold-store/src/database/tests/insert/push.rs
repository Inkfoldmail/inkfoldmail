//! The push handles (SCR-077, decisions 3(a), 4 and 5).

use std::fmt::Write as _;

use super::*;
use crate::{AuthContext, MessageStore, PushChanged, PushHandle};

/// A handle as a marker: 32 bytes that stand nowhere else.
const SECRET: [u8; 32] = *b"xyzzy-push-handle-of-32-bytes-!!";
/// Each row, as it lies in the file.
type Stored = Vec<(Vec<u8>, i64, Vec<u8>, i64)>;

fn put(data: &Data, device: u8, form: u8, handle: &[u8]) {
    let sql = "INSERT INTO push_handle VALUES(?1, ?2, ?3, 1)";
    let values = rusqlite::params![[device; 16], form, handle];
    data.connection().execute(sql, values).unwrap();
}

fn rows(data: &Data) -> Stored {
    let conn = data.connection();
    let sql = "SELECT device_id, form, handle, created FROM push_handle ORDER BY device_id";
    let mut statement = conn.prepare(sql).unwrap();
    let rows = statement.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    });
    rows.unwrap().map(Result::unwrap).collect()
}

/// The first byte of each device, and its handle.
fn opened(handles: PushHandles) -> Vec<(u8, [u8; 32])> {
    let list = PushHandles::open(handles).into_iter();
    list.map(|(device, handle)| {
        assert_eq!(device, [device[0]; 16]);
        (device[0], *handle.bytes())
    })
    .collect()
}

fn committed(result: Inserted) -> Vec<(u8, [u8; 32])> {
    let Inserted::Committed(handles) = result else {
        panic!("{result:?}");
    };
    opened(handles)
}

#[test]
fn committed_to_the_inbox_gives_the_handles() {
    for count in [0, 1, 16, 17] {
        on_both(|data, source| {
            // Written from the last to the first: the order is that of the devices.
            for device in (1..=count).rev() {
                put(data, device, 0, &[device + 100; 32]);
            }
            let mut store = data.on(source);
            // Gone as soon as the message is on the disk: the list is that of the insert's own transaction.
            let file = data.file();
            meanwhile(&mut store, Step::Committed, move || {
                let conn = Connection::open(&file).unwrap();
                conn.execute_batch("DELETE FROM push_handle").unwrap();
            });
            let given = committed(send(&store, 1, b"body"));
            let expected = 1..=count.min(16);
            let expected: Vec<_> = expected.map(|n| (n, [n + 100; 32])).collect();
            assert_eq!(given, expected);
            assert_eq!(rows(data), []);
        });
    }
}

#[test]
fn the_list_is_read_in_the_transaction_of_the_insert() {
    on_both(|data, source| {
        let mut store = data.on(source);
        // A row that only the insert's own transaction can see.
        hook(&mut store, |step, conn| {
            if step == Step::Remember {
                let sql = "INSERT INTO push_handle VALUES(?1, 0, ?2, 1)";
                let values = rusqlite::params![[1u8; 16], SECRET];
                conn.unwrap().execute(sql, values).unwrap();
            }
            Ok(())
        });
        assert_eq!(committed(send(&store, 1, b"body")), [(1, SECRET)]);
    });
}

#[test]
fn the_limit_counts_rows_of_another_form() {
    on_both(|data, source| {
        for device in 1..=17 {
            put(data, device, u8::from(device == 2), &[device; 32]);
        }
        let store = data.on(source);
        let expected = (1..=16).filter(|device| *device != 2);
        let expected: Vec<_> = expected.map(|n| (n, [n; 32])).collect();
        assert_eq!(committed(send(&store, 1, b"body")), expected);
    });
}

#[test]
fn the_table_refuses_a_device_id_of_another_length() {
    let data = account(1_000);
    for length in [15, 17] {
        let sql = "INSERT INTO push_handle VALUES(?1, 0, zeroblob(32), 1)";
        let error = data.connection().execute(sql, [vec![1u8; length]]);
        let code = error.err().and_then(|error| error.sqlite_error_code());
        assert_eq!(
            code,
            Some(rusqlite::ErrorCode::ConstraintViolation),
            "{length}"
        );
    }
}

#[test]
fn nothing_else_gives_a_handle() {
    on_both(|data, source| {
        put(data, 1, 0, &SECRET);
        let store = data.on(source);
        let junk = Mail {
            role: Role::Junk,
            ..mail(1, b"body")
        };
        assert_eq!(committed(junk.send(&store, &mut &b"body"[..])), []);
        assert_eq!(committed(send(&store, 2, b"body")), [(1, SECRET)]);
        // Each other result is a name and nothing more.
        assert_eq!(send(&store, 2, b"body"), Inserted::StoredAlready);
    });
}

/// A wake that is lost must not refuse mail.
#[test]
fn a_failed_read_of_the_handles_stores_the_message() {
    for spoil in [
        "DROP TABLE push_handle",
        // 16 characters of text pass the length check, and are no device id.
        "INSERT INTO push_handle VALUES('xxxxxxxxxxxxxxxx', 0, zeroblob(32), 1)",
    ] {
        on_both(|data, source| {
            // A good row, which the list must not hold alone.
            put(data, 1, 0, &SECRET);
            data.sql(spoil);
            let store = data.on(source);
            assert_eq!(committed(send(&store, 1, b"body")), []);
            assert_eq!(data.check(true), 1);
        });
    }
}

#[test]
fn inv_11_the_handles_of_one_account_only() {
    on_both(|data, source| {
        let store = data.on(source);
        let paths = database_path(&data.0, BOB);
        fs::create_dir_all(paths.parent().unwrap()).unwrap();
        assert_eq!(store.create(BOB, 1_000), Created::Made);
        store.add_mailbox(BOB, Role::Inbox, b"x").unwrap();
        for (a, byte) in [(ALICE, 0xa1), (BOB, 0xb0)] {
            let handle = PushHandle::new(&[byte; 32]);
            let set = store.set_push_handle(a, [1; 16], &handle, 1, &[[1; 16]]);
            assert_eq!(set, Ok(()));
        }
        assert_eq!(committed(send(&store, 1, b"body")), [(1, [0xa1; 32])]);
        let to_bob = Mail {
            to: BOB,
            ..mail(2, b"body")
        };
        assert_eq!(
            committed(to_bob.send(&store, &mut &b"body"[..])),
            [(1, [0xb0; 32])]
        );
        let found = store.push_handle(BOB, [1; 16]).ok().flatten().unwrap();
        assert_eq!(found.bytes(), &[0xb0; 32]);
        assert_eq!(store.delete_push_handle(BOB, [1; 16]), Ok(()));
        assert_eq!(rows(data).len(), 1);
        let alice_before = rows(data);
        let bobs =
            store.change_push_handle(BOB, [1; 16], None, true, &[], |done| Some(done.destroyed));
        assert_eq!(bobs, Ok(Some(false)));
        assert_eq!(rows(data), alice_before);
    });
}

#[test]
fn another_form_or_length_is_no_handle() {
    on_both(|data, source| {
        put(data, 1, 1, &SECRET);
        put(data, 2, 0, &SECRET[..31]);
        put(data, 3, 0, &[7; 33]);
        put(data, 4, 0, &SECRET);
        put(data, 6, 255, &SECRET);
        data.sql(
            "INSERT INTO push_handle VALUES(x'05050505050505050505050505050505', 0,
             'a text of thirty-two characters!', 1)",
        );
        let store = data.on(source);
        for device in 1..=6 {
            let found = store.push_handle(ALICE, [device; 16]).ok().unwrap();
            let found = found.map(|handle| *handle.bytes());
            assert_eq!(found, (device == 4).then_some(SECRET), "device {device}");
        }
        assert_eq!(committed(send(&store, 1, b"body")), [(4, SECRET)]);
    });
}

/// Three devices, of which the second has a row of another form.
fn three_rows(data: &Data) -> Stored {
    put(data, 1, 0, &[1; 32]);
    put(data, 2, 3, &[2; 40]);
    put(data, 3, 0, &[3; 32]);
    rows(data)
}

fn replace(store: &AccountStore, standing: &[u8]) -> Result<(), StoreError> {
    let standing: Vec<_> = standing.iter().map(|device| [*device; 16]).collect();
    store.set_push_handle(ALICE, [2; 16], &PushHandle::new(&SECRET), 77, &standing)
}

/// What [`replace`] leaves of [`three_rows`] with the devices 1 and 2 standing.
fn replaced() -> Stored {
    vec![
        (vec![1; 16], 0, vec![1; 32], 1),
        (vec![2; 16], 0, SECRET.to_vec(), 77),
    ]
}

/// The state and the length of the log, of every type.
fn history(data: &Data) -> (i64, i64) {
    let conn = data.connection();
    let sql = "SELECT (SELECT sum(last_change) FROM state), (SELECT count(*) FROM changelog)";
    conn.query_row(sql, [], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
}

#[test]
fn set_replaces_and_clears() {
    if let Some(([source, at], data)) = given::<2>() {
        let mut store = data.on(source);
        let at = [Step::Commit, Step::Committed][at];
        meanwhile(&mut store, at, || std::process::abort());
        replace(&store, &[1, 2]).ok();
        return;
    }
    on_both(|data, source| {
        let before = three_rows(data);
        let history_before = history(data);
        let mut store = data.on(source);
        drop(store.writer(ALICE).unwrap());

        let file = everything_of(data);
        assert_eq!(replace(&store, &[1, 3]), Err(StoreError::NoSuchDevice));
        assert_eq!(everything_of(data), file);

        // Fails when the rows are written and not committed: none of it stays.
        fail_at(&mut store, &[Step::Answer], BROKEN);
        assert_eq!(replace(&store, &[1, 2]), Err(BROKEN));
        assert_eq!(rows(data), before);

        store.hook = None;
        assert_eq!(replace(&store, &[1, 2]), Ok(()));
        assert_eq!(replace(&store, &[1, 2]), Ok(()));
        assert_eq!(rows(data), replaced());

        for device in [2, 2, 9] {
            assert_eq!(store.delete_push_handle(ALICE, [device; 16]), Ok(()));
        }
        assert_eq!(rows(data), replaced()[..1]);
        assert_eq!(history(data), history_before);
    });
    for source in 0..2 {
        for at in 0..2 {
            let data = account(1_000);
            let before = three_rows(&data);
            let value = format!("{source}:{at}:{}", data.0.display());
            let child = child("push::set_replaces_and_clears", &value);
            assert!(!child.status.success());
            let expected = if at == 0 { before } else { replaced() };
            assert_eq!(rows(&data), expected, "{source} {at}");
        }
    }
}

fn create_and_destroy<T>(
    store: &AccountStore,
    answer: impl FnOnce(PushChanged) -> Option<T>,
) -> Result<Option<T>, StoreError> {
    let handle = PushHandle::new(&SECRET);
    store.change_push_handle(
        ALICE,
        [2; 16],
        Some((&handle, 77)),
        true,
        &[[1; 16], [2; 16]],
        answer,
    )
}

#[test]
fn push_change_rolls_back_on_error_or_no_answer() {
    on_both(|data, source| {
        let before = three_rows(data);
        let history_before = history(data);
        let mut store = data.on(source);
        fail_at(&mut store, &[Step::Answer], BROKEN);
        assert_eq!(create_and_destroy(&store, |_| Some(())), Err(BROKEN));
        assert_eq!(rows(data), before);
        assert_eq!(history(data), history_before);

        let decline = |done: PushChanged| {
            assert!(done.destroyed);
            None::<()>
        };
        assert_eq!(create_and_destroy(&store, decline), Ok(None));
        assert_eq!(rows(data), before);
        assert_eq!(history(data), history_before);
    });
}

#[test]
fn push_change_is_whole_across_process_exit() {
    if let Some(([source, at], data)) = given::<2>() {
        let mut store = data.on(source);
        meanwhile(&mut store, [Step::Commit, Step::Committed][at], || {
            std::process::abort();
        });
        create_and_destroy(&store, |_| Some(())).unwrap();
        return;
    }
    for source in 0..2 {
        for at in 0..2 {
            let data = account(1_000);
            let before = three_rows(&data);
            let history_before = history(&data);
            let child = child(
                "push::push_change_is_whole_across_process_exit",
                &format!("{source}:{at}:{}", data.0.display()),
            );
            assert!(!child.status.success());
            let expected = if at == 0 { &before[..] } else { &before[..1] };
            assert_eq!(rows(&data), expected, "{source} {at}");
            assert_eq!(history(&data), history_before);
        }
    }
}

#[test]
fn push_change_destroys_the_new_handle_in_one_transaction() {
    for old_handle in [true, false] {
        on_both(|data, source| {
            put(data, 1, 0, &[1; 32]);
            let kept = rows(data);
            if old_handle {
                put(data, 2, 0, &[2; 32]);
            }
            put(data, 3, 0, &[3; 32]);
            let history_before = history(data);
            let mut store = data.on(source);
            let seen = hook(&mut store, |_, _| Ok(()));
            let found = create_and_destroy(&store, |done| Some(done.destroyed));
            assert_eq!(found, Ok(Some(true)), "old handle: {old_handle}");
            assert_eq!(rows(data), kept);
            assert_eq!(history(data), history_before);
            assert_eq!(
                take(&seen).iter().filter(|&&at| at == Step::Begin).count(),
                1
            );
        });
    }
}

#[test]
fn push_change_can_create_or_destroy_or_do_neither() {
    on_both(|data, source| {
        three_rows(data);
        let history_before = history(data);
        let mut store = data.on(source);
        let seen = hook(&mut store, |_, _| Ok(()));
        let auth = AuthContext::made_by_vault_core(ALICE);
        let account = Arc::new(store).account(ALICE, &auth).unwrap();
        let device = [2; 16];
        let handle = PushHandle::new(&SECRET);
        let standing = &[[1; 16], device];
        let answer = |done: PushChanged| Some(done.destroyed);
        let created =
            account.change_push_handle(device, Some((&handle, 77)), false, standing, answer);
        assert_eq!(created, Ok(Some(false)));
        assert_eq!(rows(data), replaced());
        assert_eq!(history(data), history_before);

        drop(take(&seen));
        assert_eq!(
            account.change_push_handle(device, None, false, &[], answer),
            Ok(Some(false))
        );
        assert_eq!(
            take(&seen),
            [
                Step::Begin,
                Step::Begun,
                Step::Answer,
                Step::Commit,
                Step::Committed
            ]
        );
        assert_eq!(rows(data), replaced());
        assert_eq!(history(data), history_before);

        put(data, 3, 0, &[3; 32]);
        let mut remaining = rows(data);
        remaining.remove(1);
        for destroyed in [true, false] {
            let result = account.change_push_handle(device, None, true, standing, answer);
            assert_eq!(result, Ok(Some(destroyed)));
            assert_eq!(rows(data), remaining);
            assert_eq!(history(data), history_before);
        }
    });
}

#[test]
fn push_change_removes_rows_without_a_usable_handle() {
    on_both(|data, source| {
        put(data, 1, 1, &SECRET);
        put(data, 2, 0, &SECRET[..31]);
        let history_before = history(data);
        let before = rows(data);
        let store = data.on(source);
        for device in [1u8, 2] {
            let found = store.change_push_handle(ALICE, [device; 16], None, true, &[], |done| {
                Some(done.destroyed)
            });
            assert_eq!(found, Ok(Some(false)));
            assert_eq!(rows(data), before[usize::from(device)..]);
            assert_eq!(history(data), history_before);
        }
    });
}

#[test]
fn push_change_checks_standing_before_the_transaction() {
    on_both(|data, source| {
        three_rows(data);
        let mut store = data.on(source);
        let file = everything_of(data);
        let history_before = history(data);
        let seen = hook(&mut store, |_, _| Ok(()));
        let handle = PushHandle::new(&SECRET);
        for destroy in [false, true] {
            let found = store.change_push_handle(
                ALICE,
                [2; 16],
                Some((&handle, 77)),
                destroy,
                &[[1; 16]],
                |_| Some(()),
            );
            assert_eq!(found, Err(StoreError::NoSuchDevice));
            assert_eq!(everything_of(data), file);
            assert_eq!(history(data), history_before);
            assert!(take(&seen).is_empty());
        }
    });
}

fn everything_of(data: &Data) -> Vec<(PathBuf, Vec<u8>)> {
    super::sweep::everything(data, ALICE)
}

#[test]
fn reading_writes_nothing() {
    on_both(|data, source| {
        three_rows(data);
        let store = data.on(source);
        // The first use of an account empties its log.
        drop(store.writer(ALICE).unwrap());
        let before = fs::read(data.file()).unwrap();
        for device in [1, 2, 9] {
            store.push_handle(ALICE, [device; 16]).ok().unwrap();
        }
        assert_eq!(fs::read(data.file()).unwrap(), before);
    });
}

/// `check-layers` and the two examples at [`PushHandles`] say who opens a list. The store writes no log line.
#[test]
fn inv_7_a_handle_is_in_no_error_and_no_debug_text() {
    on_both(|data, source| {
        put(data, 1, 0, &SECRET);
        let mut store = data.on(source);
        let inserted = send(&store, 1, b"body");
        let mut said = format!("{inserted:?}");
        assert_eq!(said, "Committed");

        fail_at(&mut store, &[Step::Answer, Step::Commit], BROKEN);
        for standing in [[1; 16], [2; 16], [2; 16]] {
            let handle = PushHandle::new(&SECRET);
            let error = store.set_push_handle(ALICE, [2; 16], &handle, 1, &[standing]);
            let error = error.err().unwrap();
            write!(said, " {error:?} {error}").unwrap();
        }
        let text = String::from_utf8_lossy(&SECRET);
        for form in [format!("{SECRET:?}"), text.into_owned()] {
            assert!(!said.contains(&form), "{said}");
        }
    });
}

/// The list is compared by device and by handle.
#[test]
fn two_lists_are_the_same_when_devices_and_handles_are() {
    on_both(|data, source| {
        let store = data.on(source);
        let mut last = [1; 32];
        last[31] = 2;
        let rows = [
            (1, [1; 32]),
            (1, [1; 32]),
            (1, [2; 32]),
            (2, [1; 32]),
            (1, last),
        ];
        let mut given = Vec::new();
        for (id, (device, handle)) in (1..).zip(rows) {
            data.sql("DELETE FROM push_handle");
            put(data, device, 0, &handle);
            given.push(send(&store, id, b"body"));
        }
        assert_eq!(given[0], given[1]);
        assert_ne!(given[0], given[2]);
        assert_ne!(given[0], given[3]);
        assert_ne!(given[0], given[4]);
        assert_ne!(given[0], Inserted::Committed(PushHandles::default()));
    });
}
