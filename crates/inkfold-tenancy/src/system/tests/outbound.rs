use super::*;

const ONE: [u8; 16] = *b"canary-4711-one.";
const TWO: [u8; 16] = [0x22; 16];
const MAX: u64 = i64::MAX as u64;

/// The row as a tuple, which a failed assertion can show. `EdgeStore` has no `Debug`.
type Row = (u64, [u8; 16], u64, bool);

fn tuple(store: EdgeStore) -> Row {
    (store.seq, store.name, store.accepted, store.went_back)
}

fn row(db: &SystemDb) -> Option<Row> {
    db.edge_store().unwrap().map(tuple)
}

fn name(db: &SystemDb, name: [u8; 16], accepted: u64) -> (Row, StoreNamed) {
    let (store, named) = db.name_edge_store(name, accepted).unwrap();
    assert_eq!(Some(tuple(store)), row(db));
    (tuple(store), named)
}

/// Every row of the table as it is stored.
fn stored(db: &SystemDb) -> Vec<[Value; 4]> {
    let conn = lock(&db.writer);
    let mut statement = conn
        .prepare("SELECT * FROM outbound_store ORDER BY seq")
        .unwrap();
    statement
        .query_map([], |row| {
            Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn keys(db: &SystemDb) -> i64 {
    lock(&db.writer)
        .query_row("SELECT count(*) FROM submission_key", [], |row| row.get(0))
        .unwrap()
}

fn reopen(db: SystemDb, dir: &Dir) -> SystemDb {
    drop(db);
    SystemDb::open(&dir.file()).unwrap()
}

#[test]
fn went_back_is_the_same_after_close_and_open() {
    let dir = Dir::new();
    let db = dir.with_devices();
    assert_eq!(row(&db), None);
    assert_eq!(
        name(&db, ONE, 300),
        ((1, ONE, 300, false), StoreNamed::First)
    );
    let db = reopen(db, &dir);
    assert_eq!(row(&db), Some((1, ONE, 300, false)));
    assert_eq!(
        name(&db, ONE, 299),
        ((1, ONE, 300, true), StoreNamed::WentBack)
    );
    let db = reopen(db, &dir);
    assert_eq!(row(&db), Some((1, ONE, 300, true)));
}

#[test]
fn seq_never_goes_down_and_never_starts_again() {
    let dir = Dir::new();
    let db = dir.with_devices();
    assert_eq!(name(&db, ONE, 5), ((1, ONE, 5, false), StoreNamed::First));
    assert_eq!(name(&db, ONE, 4), ((1, ONE, 5, true), StoreNamed::WentBack));
    assert_eq!(name(&db, TWO, 2), ((2, TWO, 2, false), StoreNamed::Another));
    assert_eq!(name(&db, ONE, 9), ((3, ONE, 9, false), StoreNamed::Another));
}

#[test]
fn the_table_never_has_two_rows() {
    let dir = Dir::new();
    let db = dir.with_devices();
    for (store, accepted) in [(ONE, 3), (ONE, 2), (TWO, 1), (TWO, 1), (ONE, 7)] {
        name(&db, store, accepted);
        db.edge_store_accepted(8).unwrap();
        assert_eq!(stored(&db).len(), 1);
    }
    damage(
        &db,
        "INSERT INTO outbound_store(store, accepted, went_back) VALUES(zeroblob(16), 1, 0)",
    );
    assert_damaged(&db);
}

/// The read and the next `OutStore` refuse the table, and nothing is written.
fn assert_damaged(db: &SystemDb) {
    db.add_submission_key(b"key").unwrap();
    let before = (stored(db), keys(db));
    assert_eq!(db.edge_store().err(), Some(SystemError::DamagedRow));
    for store in [ONE, TWO] {
        let failed = db.name_edge_store(store, 9).err();
        assert_eq!(failed, Some(SystemError::DamagedRow));
        assert_eq!((stored(db), keys(db)), before);
    }
}

#[test]
fn a_column_of_a_wrong_type_or_value_is_a_damaged_row() {
    for damaged in [
        "store = 'sixteen-letters.'",
        "store = zeroblob(15)",
        "accepted = 'many'",
        "accepted = 1.5",
        "accepted = -1",
        "went_back = 2",
        "went_back = 'no'",
        "seq = -1",
        "seq = 0",
    ] {
        let dir = Dir::new();
        let db = dir.with_devices();
        name(&db, ONE, 5);
        damage(&db, &format!("UPDATE outbound_store SET {damaged}"));
        assert_damaged(&db);
    }
}

#[test]
fn went_back_stays_and_accepted_is_the_highest() {
    let dir = Dir::new();
    let db = dir.with_devices();
    name(&db, ONE, 10);
    assert_eq!(name(&db, ONE, 10), ((1, ONE, 10, false), StoreNamed::Same));
    assert_eq!(name(&db, ONE, 11), ((1, ONE, 11, false), StoreNamed::Same));
    for (accepted, highest) in [(8, 11), (11, 11), (12, 12)] {
        let after = ((1, ONE, highest, true), StoreNamed::WentBack);
        assert_eq!(name(&db, ONE, accepted), after);
    }
}

#[test]
fn only_another_store_deletes_the_keys() {
    let dir = Dir::new();
    let db = dir.with_devices();
    db.add_submission_key(b"key").unwrap();
    name(&db, ONE, 5);
    assert_eq!(keys(&db), 1);
    name(&db, ONE, 6);
    name(&db, ONE, 4);
    db.edge_store_accepted(7).unwrap();
    assert_eq!(keys(&db), 1);
    db.add_submission_key(b"other").unwrap();
    name(&db, TWO, 1);
    assert_eq!(keys(&db), 0);
}

#[test]
fn an_accepted_raises_the_number_and_makes_no_row() {
    let dir = Dir::new();
    let db = dir.with_devices();
    db.edge_store_accepted(9).unwrap();
    assert_eq!(stored(&db).len(), 0);
    name(&db, ONE, 5);
    db.edge_store_accepted(3).unwrap();
    assert_eq!(row(&db), Some((1, ONE, 5, false)));
    db.edge_store_accepted(9).unwrap();
    assert_eq!(row(&db), Some((1, ONE, 9, false)));
}

#[test]
fn an_accepted_leaves_went_back_alone() {
    let dir = Dir::new();
    let db = dir.with_devices();
    name(&db, ONE, 5);
    name(&db, ONE, 4);
    db.edge_store_accepted(3).unwrap();
    db.edge_store_accepted(12).unwrap();
    assert_eq!(row(&db), Some((1, ONE, 12, true)));
}

#[test]
fn a_name_that_differs_in_one_byte_is_another_store() {
    for at in [0, 15] {
        let dir = Dir::new();
        let db = dir.with_devices();
        let mut other = ONE;
        other[at] ^= 1;
        name(&db, ONE, 5);
        assert_eq!(
            name(&db, other, 5),
            ((2, other, 5, false), StoreNamed::Another)
        );
    }
}

#[test]
fn an_accepted_writes_nothing_to_a_damaged_table() {
    for damage_it in [
        "UPDATE outbound_store SET accepted = -1",
        "UPDATE outbound_store SET accepted = 'many'",
        "INSERT INTO outbound_store(store, accepted, went_back) VALUES(zeroblob(16), 1, 0)",
    ] {
        let dir = Dir::new();
        let db = dir.with_devices();
        name(&db, ONE, 5);
        damage(&db, damage_it);
        let before = stored(&db);
        assert_eq!(db.edge_store_accepted(9), Err(SystemError::DamagedRow));
        assert_eq!(stored(&db), before, "{damage_it}");
    }
}

#[test]
fn a_number_above_i64_max_is_refused() {
    let dir = Dir::new();
    let db = dir.with_devices();
    db.add_submission_key(b"key").unwrap();
    for over in [MAX + 1, u64::MAX] {
        let failed = db.name_edge_store(ONE, over).err();
        assert_eq!(failed, Some(SystemError::OutOfRange));
    }
    assert_eq!(row(&db), None);
    name(&db, ONE, 5);
    for over in [MAX + 1, u64::MAX] {
        assert_eq!(db.edge_store_accepted(over), Err(SystemError::OutOfRange));
        for store in [ONE, TWO] {
            let failed = db.name_edge_store(store, over).err();
            assert_eq!(failed, Some(SystemError::OutOfRange));
        }
    }
    assert_eq!((row(&db), keys(&db)), (Some((1, ONE, 5, false)), 1));
    db.edge_store_accepted(MAX).unwrap();
    assert_eq!(row(&db), Some((1, ONE, MAX, false)));
    assert_eq!(
        name(&db, TWO, MAX),
        ((2, TWO, MAX, false), StoreNamed::Another)
    );
}

/// Stops a process inside the `OutStore` of another store. This proves nothing about a power cut.
#[test]
fn a_crash_names_another_store_and_deletes_the_keys_or_does_neither() {
    const SIGABRT: i32 = 6;
    if let Ok(value) = std::env::var(CHILD) {
        let (step, dir) = value.split_once(':').unwrap();
        let mut left: usize = step.parse().unwrap();
        let db = SystemDb::open(&PathBuf::from(dir).join("system.db")).unwrap();
        db.name_edge_store_in_steps(TWO, 1, &mut || {
            if left == 0 {
                std::process::abort();
            }
            left -= 1;
        })
        .unwrap();
        return;
    }
    // In the transaction, after the change, after the delete, after the commit; the last child comes to its end.
    for (step, is_named) in [false, false, false, true, true].into_iter().enumerate() {
        let dir = Dir::new();
        let db = dir.with_devices();
        name(&db, ONE, 5);
        db.add_submission_key(b"key").unwrap();
        drop(db);
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "system::tests::outbound::a_crash_names_another_store_and_deletes_the_keys_or_does_neither",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD, format!("{step}:{}", dir.0.to_str().unwrap()))
            .output()
            .unwrap();
        if step == 4 {
            assert!(child.status.success(), "{child:?}");
            assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        } else {
            assert_eq!(child.status.signal(), Some(SIGABRT), "{child:?}");
        }
        let db = SystemDb::open(&dir.file()).unwrap();
        let expected = if is_named {
            (Some((2, TWO, 1, false)), 0)
        } else {
            (Some((1, ONE, 5, false)), 1)
        };
        assert_eq!((row(&db), keys(&db)), expected, "step {step}");
    }
}

/// Does not compile if `EdgeStore` gets `Debug`: the two impls make the call ambiguous.
trait NoDebug<A> {
    fn holds() {}
}
impl<T> NoDebug<()> for T {}
impl<T: std::fmt::Debug> NoDebug<u8> for T {}

#[test]
fn inv_7_the_store_s_name_is_in_no_error() {
    <EdgeStore as NoDebug<_>>::holds();
    let dir = Dir::new();
    let db = dir.with_devices();
    name(&db, ONE, 5);
    let out_of_range = db.name_edge_store(ONE, u64::MAX).err().unwrap();
    lock(&db.writer)
        .execute_batch(
            "CREATE TRIGGER breaks BEFORE UPDATE ON outbound_store \
             BEGIN SELECT RAISE(ABORT, 'canary-4711'); END",
        )
        .unwrap();
    let failed = db.name_edge_store(ONE, 6).err().unwrap();
    lock(&db.writer)
        .execute_batch("DROP TRIGGER breaks")
        .unwrap();
    damage(&db, "UPDATE outbound_store SET accepted='canary-4711'");
    let damaged = db.edge_store().err().unwrap();
    for error in [out_of_range, failed, damaged] {
        let shown = format!("{error} {error:?}");
        // The second is how a derived `Debug` would show the bytes.
        assert!(!shown.contains("canary"), "{shown}");
        assert!(!shown.contains("99, 97, 110"), "{shown}");
        assert_ne!(error.to_string(), "");
    }
}
