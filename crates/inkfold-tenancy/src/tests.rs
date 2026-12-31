//! Every database here is a real file below `target`. No test sleeps: the pool's clock is the test's.

mod account;
mod copy;
mod crash;
mod descriptors;
mod error;
mod migrate;
mod open;
mod pool;
mod upgrade;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

use rusqlite::Connection;
use rusqlite::types::Value;

use crate::{Migration, create_database, open_database};

/// Word for word from spec B5.5.
const MIGRATION_TABLE: &str = "CREATE TABLE migration(db TEXT, version INTEGER, applied INTEGER, \
                               PRIMARY KEY(db,version)) WITHOUT ROWID;";

/// The migrations of the tests. Each has more than one statement, and the last changes rows of the second.
const FILES: [&str; 3] = [
    "CREATE TABLE migration(db TEXT, version INTEGER, applied INTEGER, PRIMARY KEY(db,version)) \
     WITHOUT ROWID; CREATE TABLE a(x INTEGER PRIMARY KEY);",
    "CREATE TABLE b(y TEXT); INSERT INTO b VALUES('one'),('two'); INSERT INTO a VALUES(7);",
    "ALTER TABLE b ADD COLUMN z INTEGER; UPDATE b SET z=1; CREATE TABLE c(w BLOB); DROP TABLE a;",
];

/// The tables of the test after each number of migrations.
const TABLES: [&[&str]; 4] = [
    &[],
    &["a", "migration"],
    &["a", "b", "migration"],
    &["b", "c", "migration"],
];

fn list<'a>(files: &[&'a str]) -> Vec<Migration<'a>> {
    (1..)
        .zip(files)
        .map(|(version, sql)| Migration { version, sql })
        .collect()
}

/// A directory of its own for one test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let exe = std::env::current_exe().unwrap();
        let name = format!(
            "{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = exe.parent().unwrap().join("tenancy-tests").join(name);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// A database with one table, `t(x)`, closed again.
    fn database(&self, name: &str) -> PathBuf {
        let path = self.file(name);
        let conn = create_database(&path).unwrap();
        conn.execute_batch("CREATE TABLE t(x)").unwrap();
        path
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn tables(conn: &Connection) -> Vec<String> {
    let mut statement = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
        .unwrap();
    let names = statement.query_map([], |row| row.get(0)).unwrap();
    names.map(Result::unwrap).collect()
}

/// The SQL of every table with all its rows: equal for two databases with the same content.
fn content(conn: &Connection) -> Vec<(String, Vec<Vec<Value>>)> {
    let read = |table: &String| {
        let sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name=?1",
                [table],
                |row| row.get(0),
            )
            .unwrap();
        let mut statement = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let columns = statement.column_count();
        let rows = statement
            .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
            .unwrap();
        (sql, rows.map(Result::unwrap).collect())
    };
    tables(conn).iter().map(read).collect()
}

fn count(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn assert_intact(conn: &Connection) {
    let answer: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(answer, "ok");
}

/// The arguments that make the test binary run one test of this crate, and nothing else.
fn only(test: &str) -> [&str; 3] {
    [test, "--exact", "--nocapture"]
}

/// Runs one test of this binary again as a process of its own, with a variable that tells it so.
fn run_again(test: &str, variable: &str, value: &str) -> Output {
    Command::new(std::env::current_exe().unwrap())
        .args(only(test))
        .env(variable, value)
        .output()
        .unwrap()
}
