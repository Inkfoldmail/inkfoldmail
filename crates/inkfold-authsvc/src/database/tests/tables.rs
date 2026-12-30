//! What the tables refuse, and how the statements find their rows.

use super::*;

const X32: &str = "x'abababababababababababababababababababababababababababababababab'";
const ID: &str = "x'0202020202020202020202020202020202020202'";

/// Good rows first, so that every wrong one is wrong for its own reason.
fn with_rows() -> (Dir, AuthDb) {
    let (dir, mut db) = new_database();
    let first = tokens_without_login(&mut db, PHONE, NOW).unwrap();
    pair(db.refresh(PHONE, &hash(&first.refresh_token), NOW));
    (dir, db)
}

/// SCR-062, test 1, gives the number of its wrong rows and not the rows. These are ours.
#[test]
#[allow(clippy::too_many_lines, reason = "a list")]
fn the_tables_refuse_every_wrong_row() {
    let (_dir, db) = with_rows();
    let conn = &db.conn;
    let phone = "x'02020202020202020202020202020202'";
    let laptop = "x'03030303030303030303030303030303'";
    let nobody = "x'09090909090909090909090909090909'";
    let short = "x'ab'";
    let text16 = "'0123456789abcdef'";
    let text32 = "'0123456789abcdef0123456789abcdef'";
    let jkt = "'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k'";
    let record = "zeroblob(192)";

    let credential = |id: &str, record: &str| format!("credential VALUES({id}, {record})");
    let device =
        |id: &str, account: &str, key: &str| format!("device_key VALUES({id}, {account}, {key})");
    let recovery = |key: &str, account: &str, device: &str, body: &str| {
        format!("recovery_key VALUES({key}, {account}, {device}, {body})")
    };
    let refresh = |hash: &str, id: &str, state: &str, spent: &str, end: &str| {
        format!("refresh_token VALUES({hash}, {id}, {state}, {spent}, {end})")
    };
    let access = |hash: &str, id: &str, pair: &str, jkt: &str, origin: &str, end: &str| {
        format!("access_token VALUES({hash}, {id}, {pair}, {jkt}, {origin}, {end})")
    };
    let good = [
        credential(nobody, record),
        credential(laptop, record),
        credential(phone, record),
        recovery(X32, nobody, "NULL", "NULL"),
        recovery("zeroblob(32)", laptop, nobody, X32),
        device(nobody, nobody, X32),
        refresh(X32, laptop, "'newest'", "NULL", "9"),
        refresh("zeroblob(32)", laptop, "'replaced'", "NULL", "9"),
        refresh("randomblob(32)", laptop, "'spent'", "5", "9"),
        refresh("randomblob(32)", laptop, "'spent'", "5", "9"),
        access(X32, laptop, X32, jkt, "'login'", "9"),
        access("zeroblob(32)", laptop, X32, jkt, "'refresh'", "9"),
    ];
    let new = "randomblob(32)";
    let id = "randomblob(16)";
    let wrong = [
        credential(short, record),
        credential("NULL", record),
        credential(text16, record),
        credential(nobody, record),
        credential(id, "zeroblob(191)"),
        credential(id, "zeroblob(193)"),
        credential(id, "NULL"),
        credential(id, "printf('%192d', 1)"),
        // `phone` has a record and no recovery key, so each is wrong for its own reason.
        recovery(short, phone, "NULL", "NULL"),
        recovery("NULL", phone, "NULL", "NULL"),
        recovery(text32, phone, "NULL", "NULL"),
        recovery(X32, phone, "NULL", "NULL"),
        recovery(new, nobody, "NULL", "NULL"),
        recovery(new, id, "NULL", "NULL"),
        recovery(new, "NULL", "NULL", "NULL"),
        recovery(new, phone, short, X32),
        recovery(new, phone, nobody, short),
        recovery(new, phone, nobody, "NULL"),
        recovery(new, phone, "NULL", X32),
        device(short, nobody, X32),
        device(ID, nobody, X32),
        device("NULL", nobody, X32),
        device(text16, nobody, X32),
        device("1234567890123456", nobody, X32),
        device(phone, nobody, X32),
        device(id, short, X32),
        device(id, "NULL", X32),
        device(id, text16, X32),
        device(id, nobody, short),
        device(id, nobody, "NULL"),
        device(id, nobody, text32),
        refresh(short, phone, "'spent'", "5", "9"),
        refresh("NULL", phone, "'spent'", "5", "9"),
        refresh(text32, phone, "'spent'", "5", "9"),
        refresh(X32, laptop, "'spent'", "5", "9"),
        refresh(new, id, "'spent'", "5", "9"),
        refresh(new, "NULL", "'spent'", "5", "9"),
        refresh(new, phone, "'used'", "NULL", "9"),
        refresh(new, phone, "NULL", "NULL", "9"),
        refresh(new, phone, "'spent'", "NULL", "9"),
        refresh(new, phone, "'spent'", "'never'", "9"),
        refresh(new, phone, "'spent'", "5", "NULL"),
        refresh(new, phone, "'spent'", "5", "'never'"),
        // The device has both already.
        refresh(new, phone, "'newest'", "NULL", "9"),
        refresh(new, phone, "'replaced'", "NULL", "9"),
        // The device has neither, so only the time is wrong.
        refresh(
            new,
            "x'04040404040404040404040404040404'",
            "'newest'",
            "5",
            "9",
        ),
        refresh(
            new,
            "x'04040404040404040404040404040404'",
            "'replaced'",
            "5",
            "9",
        ),
        access(short, phone, X32, jkt, "'login'", "9"),
        access("NULL", phone, X32, jkt, "'login'", "9"),
        access(text32, phone, X32, jkt, "'login'", "9"),
        access(X32, phone, X32, jkt, "'login'", "9"),
        access(new, id, X32, jkt, "'login'", "9"),
        access(new, "NULL", X32, jkt, "'login'", "9"),
        access(new, phone, short, jkt, "'login'", "9"),
        access(new, phone, "NULL", jkt, "'login'", "9"),
        access(new, phone, text32, jkt, "'login'", "9"),
        access(new, phone, X32, "'short'", "'login'", "9"),
        access(new, phone, X32, "NULL", "'login'", "9"),
        access(new, phone, X32, "zeroblob(43)", "'login'", "9"),
        access(new, phone, X32, jkt, "'password'", "9"),
        access(new, phone, X32, jkt, "NULL", "9"),
        access(new, phone, X32, jkt, "'login'", "NULL"),
        access(new, phone, X32, jkt, "'login'", "'never'"),
        access(new, phone, X32, jkt, "'login'", "9.5"),
    ];
    for row in good {
        let sql = format!("INSERT INTO {row}");
        assert_eq!(conn.execute(&sql, []), Ok(1), "{row}");
    }
    let before = content(conn);
    println!("{} wrong rows", wrong.len());
    for row in wrong {
        let sql = format!("INSERT INTO {row}");
        let error = conn.execute(&sql, []).expect_err(&row);
        // Refused by a rule of the table, and not because the SQL is wrong.
        let code = error.sqlite_error_code();
        assert_eq!(
            code,
            Some(rusqlite::ErrorCode::ConstraintViolation),
            "{row}"
        );
    }
    assert_eq!(content(conn), before);
}

fn plan(conn: &Connection, sql: &str) -> String {
    let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
    // The plan does not depend on the values.
    let values = vec![0; statement.parameter_count()];
    let values = rusqlite::params_from_iter(values);
    let rows = statement
        .query_map(values, |row| row.get::<_, String>(3))
        .unwrap();
    rows.map(Result::unwrap).collect::<Vec<_>>().join("; ")
}

#[test]
fn no_statement_of_an_event_reads_the_whole_of_a_token_table() {
    let (_dir, db) = with_rows();
    let by_token = "SEARCH main.refresh_token USING PRIMARY KEY (device_id=? AND sha256=?)";
    let by_device = "SEARCH main.refresh_token USING PRIMARY KEY (device_id=?)";
    let plans = [
        (
            sql::LIVE_REFRESH,
            "SEARCH main.refresh_token USING INDEX refresh_live (device_id=?)",
        ),
        (sql::SPENT, by_token),
        (sql::SPEND, by_token),
        (sql::REPLACE, by_token),
        (sql::ADD_REFRESH, ""),
        (sql::END_REFRESH, by_token),
        (sql::FORGET_REFRESH, by_device),
        (
            sql::FORGET_REFRESH_OF_ACCOUNT,
            "SEARCH main.refresh_token USING PRIMARY KEY (device_id=?); LIST SUBQUERY 1; \
             SCAN main.device_key",
        ),
        (sql::FORGET_EXPIRED_REFRESH, by_device),
        (sql::FORGET_ALL_EXPIRED_REFRESH, "SCAN main.refresh_token"),
    ];
    for (statement, expected) in plans {
        assert_eq!(plan(&db.conn, statement), expected, "{statement}");
    }
    // The list has every statement on the table.
    let all = include_str!("../sql.rs")
        .matches("main.refresh_token")
        .count();
    assert_eq!(all, plans.len());
    let product = include_str!("../../database.rs");
    assert_eq!(product.matches("FROM main.").count(), 0);

    for statement in [
        sql::HOLDER,
        sql::LIVE_ACCESS,
        sql::END_ACCESS,
        sql::END_LOGIN_ORIGIN,
        sql::FORGET_ACCESS_OF_ACCOUNT,
        sql::FORGET_EXPIRED_ACCESS,
    ] {
        let plan = plan(&db.conn, statement);
        assert!(
            !plan.contains("SCAN main.access_token"),
            "{statement}: {plan}"
        );
    }
}

/// OP-23: what 2,880 *spent* tokens cost the device that has them, and how large they are. Run it with
/// `cargo test --release -p inkfold-authsvc -- --ignored --nocapture a_device_with_2880`.
#[test]
#[ignore = "a measurement"]
fn a_device_with_2880_spent_tokens() {
    for many in [0, 2880] {
        let (dir, mut db) = new_database();
        let fill = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1) \
                    INSERT INTO refresh_token(sha256, device_id, state, spent, expires) \
                    SELECT randomblob(32), ?2, 'spent', ?3, ?3+2592000 FROM n WHERE ?1>0";
        let now = NOW.cast_signed();
        db.conn.execute(fill, params![many, PHONE.0, now]).unwrap();
        let first = {
            // A login would forget the rows, so the tokens come by a refresh of a row made by hand.
            let sql = "INSERT INTO refresh_token(sha256, device_id, state, expires) \
                       VALUES(?1, ?2, 'newest', ?3)";
            let row = params![hash("first").0, PHONE.0, now + 2_592_000];
            db.conn.execute(sql, row).unwrap();
            pair(db.refresh(PHONE, &hash("first"), NOW))
        };
        let mut last = first;
        let mut times = [const { Vec::new() }; 4];
        for _ in 0..200 {
            let mut now = NOW;
            let mut measure = |place: usize, event: &mut dyn FnMut()| {
                let start = std::time::Instant::now();
                event();
                times[place].push(start.elapsed());
            };
            let sent = hash(&last.refresh_token);
            measure(0, &mut || last = pair(db.refresh(PHONE, &sent, now)));
            let sent = hash(&last.access_token);
            measure(1, &mut || {
                assert!(db.find_access(&sent, now).unwrap().is_some());
            });
            measure(2, &mut || assert_eq!(db.use_access(&sent, now), Ok(Ok(()))));
            now += 1;
            measure(3, &mut || assert_eq!(db.use_access(&sent, now), Ok(Ok(()))));
            // Under the limit of 32.
            db.conn.execute("DELETE FROM access_token", []).unwrap();
        }
        let start = std::time::Instant::now();
        tokens_without_login(&mut db, PHONE, NOW).unwrap();
        let login = start.elapsed();
        db.conn.execute(fill, params![2880, PHONE.0, now]).unwrap();
        let checkpoint = "PRAGMA wal_checkpoint(TRUNCATE)";
        db.conn.query_row(checkpoint, [], |_| Ok(())).unwrap();
        let bytes = fs::metadata(dir.file()).unwrap().len();
        let [refresh, find, first_use, later_use] = times.map(|mut times| {
            times.sort();
            times[times.len() / 2]
        });
        println!(
            "{many} spent rows: refresh {refresh:?}, find_access {find:?}, first use {first_use:?}, \
             later use {later_use:?}, a login that ends them {login:?}; a file with 2880: {bytes} bytes"
        );
    }
}
