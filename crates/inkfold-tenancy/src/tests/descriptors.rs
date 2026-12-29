//! The ceiling on open files, and the memory of an open account. Both count for the whole process, so each
//! runs as a process of its own.

use std::time::Duration;

use super::*;
use crate::{AccountDbPool, Error, Lease};

const CHILD: &str = "TENANCY_ALONE";
const ACCOUNTS: usize = 128;

/// The open descriptors of this process. Reading the directory takes one more, the same each time.
fn open_files() -> usize {
    let directory = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    fs::read_dir(directory).unwrap().count()
}

/// Runs `test` again with a limit of 8,192 open files, whatever the shell of the developer allows.
fn run_with_enough_files(test: &str) {
    let child = Command::new("sh")
        .args(["-c", "ulimit -n 8192 && exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(only(test))
        .env(CHILD, "1")
        .output()
        .unwrap();
    let output = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && output.contains("1 passed"),
        "the limit on open files could not be raised to 8,192, or the test failed:\n{output}\n{}",
        String::from_utf8_lossy(&child.stderr)
    );
    print!("{output}");
}

fn pool(dir: &Dir) -> AccountDbPool<usize> {
    for key in 0..=ACCOUNTS {
        dir.database(&key.to_string());
    }
    let home = dir.0.clone();
    AccountDbPool::new(
        8192,
        move |key: &usize| home.join(key.to_string()),
        Duration::default,
    )
    .unwrap()
}

/// The writer and both readers of an account, each in the middle of a transaction.
fn all_three(pool: &AccountDbPool<usize>, key: usize) -> [Lease<'_, usize>; 3] {
    let writer = pool.writer(&key, Duration::ZERO).unwrap();
    writer
        .execute_batch("BEGIN IMMEDIATE; INSERT INTO t VALUES(1)")
        .unwrap();
    let readers = [(); 2].map(|()| {
        let reader = pool.reader(&key, Duration::ZERO).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        assert_eq!(count(&reader, "t"), 0);
        reader
    });
    let [first, second] = readers;
    [writer, first, second]
}

#[test]
fn open_files_stay_under_the_ceiling() {
    if std::env::var_os(CHILD).is_none() {
        return run_with_enough_files("tests::descriptors::open_files_stay_under_the_ceiling");
    }
    let dir = Dir::new();
    let pool = pool(&dir);
    let before = open_files();
    let mut leases = vec![all_three(&pool, 0)];
    let one = open_files() - before;
    println!("descriptors for one account: {one}");
    assert!((3..=9).contains(&one), "{one}");

    leases.extend((1..ACCOUNTS).map(|key| all_three(&pool, key)));
    let all = open_files() - before;
    println!("descriptors for {ACCOUNTS} accounts: {all}");
    assert!(all <= 1152, "{all}");

    let refused = pool.writer(&ACCOUNTS, Duration::ZERO);
    assert_eq!(refused.unwrap_err(), Error::Busy);
    assert_eq!(open_files() - before, all);

    leases.swap_remove(5);
    leases.push(all_three(&pool, ACCOUNTS));
    assert_eq!(open_files() - before, all);

    drop(leases);
    drop(pool);
    assert_eq!(open_files(), before);
}

/// Not a check: it prints what card T32 asks for (deliverable 8), and nextest reports it as skipped.
#[test]
#[ignore = "a measurement; run it in a release build with --ignored --nocapture"]
fn memory_of_open_accounts() {
    if std::env::var_os(CHILD).is_none() {
        let test = "tests::descriptors::memory_of_open_accounts";
        let child = Command::new("sh")
            .args(["-c", "ulimit -n 8192 && exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args(only(test))
            .arg("--ignored")
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        print!("{}", String::from_utf8_lossy(&child.stdout));
        return;
    }
    let dir = Dir::new();
    let pool = pool(&dir);
    for key in 0..ACCOUNTS {
        // 8 MB of rows, more than three page caches hold.
        let conn = open_database(&dir.file(&key.to_string())).unwrap();
        conn.execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<8000)
             INSERT INTO t SELECT randomblob(1000) FROM n",
        )
        .unwrap();
    }
    let kilobytes = || -> f64 {
        let ps = Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .unwrap();
        String::from_utf8(ps.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    let accounts = 128.0;
    let before = kilobytes();
    let leases: Vec<_> = (0..ACCOUNTS)
        .map(|key| {
            let writer = pool.writer(&key, Duration::ZERO).unwrap();
            let readers = [(); 2].map(|()| pool.reader(&key, Duration::ZERO).unwrap());
            (writer, readers)
        })
        .collect();
    println!(
        "kB for each account, just opened: {:.0}",
        (kilobytes() - before) / accounts
    );
    // Only the measurement sets it: B5.5 gives no value (OP-10).
    let cache = std::env::var("TENANCY_CACHE_SIZE").ok();
    let mut reading = Duration::ZERO;
    for (writer, readers) in &leases {
        for conn in [writer, &readers[0], &readers[1]] {
            if let Some(size) = &cache {
                conn.execute_batch(&format!("PRAGMA cache_size={size}"))
                    .unwrap();
            }
            let started = std::time::Instant::now();
            conn.query_row("SELECT sum(length(x)) FROM t", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap();
            reading += started.elapsed();
            let sum = "SELECT sum(length(hex(x))) FROM t";
            conn.query_row(sum, [], |row| row.get::<_, i64>(0)).unwrap();
        }
    }
    println!(
        "kB for each account, after reading 8 MB on each connection: {:.0}",
        (kilobytes() - before) / accounts
    );

    println!("reading 8 MB on one connection: {:?}", reading / 384);

    let started = std::time::Instant::now();
    drop(leases);
    let each = started.elapsed() / 384;
    println!("ending a lease: {each:?}");
}
