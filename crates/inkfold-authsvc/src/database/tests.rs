//! Task card T22b5. Every database here is a real file below `target`, opened by the calls that the product uses.

mod client;
mod close;
mod crash;
mod enrolment;
mod events;
mod files;
#[allow(clippy::duplicate_mod, reason = "the tests of T22b3 run here again")]
mod model_on_disk;
#[allow(clippy::duplicate_mod, reason = "the tests of T22b3 run here again")]
mod rules_on_disk;
mod tables;
mod together;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

const NOW: u64 = 1_798_502_400;
const DAY: u64 = 86_400;
/// The starting values of T22b3.
const RULES: Rules = Rules {
    access_seconds: 900,
    refresh_seconds: 30 * DAY,
    late_seconds: 120,
    max_access: 32,
};

const ACCOUNT: AccountId = AccountId([1; 16]);
const PHONE: DeviceId = DeviceId([2; 16]);
const LAPTOP: DeviceId = DeviceId([3; 16]);
/// Of another account.
const STRANGER: DeviceId = DeviceId([4; 16]);
const OTHER_ACCOUNT: AccountId = AccountId([5; 16]);
/// The public key of RFC 8037, A.1, and its thumbprint, A.3.
const KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const JKT: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

/// A directory of its own for one test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let exe = std::env::current_exe().unwrap();
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("{}-{next}", std::process::id());
        let path = exe.parent().unwrap().join("authsvc-tests").join(name);
        // What a killed run with the same process id left.
        fs::remove_dir_all(&path).ok();
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self) -> PathBuf {
        self.0.join("auth.db")
    }

    fn open(&self) -> AuthDb {
        AuthDb::open(&self.file(), RULES, NOW).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

/// A database with the two devices of an account and one of another. Nobody has a record.
fn new_database() -> (Dir, AuthDb) {
    let dir = Dir::new();
    AuthDb::create(&dir.file(), NOW).unwrap();
    let mut db = dir.open();
    for (device, account) in [
        (PHONE, ACCOUNT),
        (LAPTOP, ACCOUNT),
        (STRANGER, OTHER_ACCOUNT),
    ] {
        let key = DeviceKey {
            account,
            pubkey: KEY,
        };
        db.add_device(device, &key).unwrap();
    }
    (dir, db)
}

/// Stores the tokens of a login without the login, where OPAQUE is not what the test is about.
fn tokens_without_login(db: &mut AuthDb, device: DeviceId, now: u64) -> Result<Pair, Error> {
    let rules = db.rules;
    let write = db.begin()?;
    let (key, old) = state(&write.transaction, device, now)?.unwrap();
    let step = old.clone().login(&thumbprint(&key.pubkey)?, now, &rules)?;
    write.store(&old, now, step)
}

/// Card T28d, D-1: the sandbox of `vault-auth` has no place for a temporary file, so each connection keeps them in
/// memory. That process opens two, both with [`AuthDb::open`].
#[test]
fn each_connection_keeps_its_temporary_files_in_memory() {
    let dir = Dir::new();
    AuthDb::create(&dir.file(), NOW).unwrap();
    for db in [dir.open(), dir.open()] {
        let kept: i64 = db
            .conn
            .pragma_query_value(None, "temp_store", |row| row.get(0))
            .unwrap();
        assert_eq!(kept, 2);
    }
}

fn hash(token: &str) -> TokenHash {
    TokenHash::of(token)
}

fn pair(answer: Result<RefreshAnswer, Error>) -> Pair {
    match answer {
        Ok(RefreshAnswer::Pair(pair)) => pair,
        Ok(other) => panic!("no pair: {}", name(&other)),
        Err(error) => panic!("no pair: {error}"),
    }
}

fn name(answer: &RefreshAnswer) -> &'static str {
    match answer {
        RefreshAnswer::Pair(_) => "pair",
        RefreshAnswer::TooOften { .. } => "too often",
        RefreshAnswer::Unknown => "unknown",
        RefreshAnswer::LateCopy => "late copy",
        RefreshAnswer::Reused => "reused",
    }
}

fn count(conn: &Connection, table: &str) -> i64 {
    let sql = format!("SELECT count(*) FROM {table}");
    conn.query_row(&sql, [], |row| row.get(0)).unwrap()
}

/// Every row of every table, as text.
fn content(conn: &Connection) -> Vec<String> {
    let mut all = Vec::new();
    for table in [
        "credential",
        "recovery_key",
        "device_key",
        "refresh_token",
        "access_token",
    ] {
        let mut statement = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let columns = statement.column_count();
        let mut rows = statement.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let values: Vec<_> = (0..columns).map(|at| row.get_ref(at).unwrap()).collect();
            all.push(format!("{table} {values:?}"));
        }
    }
    all
}
