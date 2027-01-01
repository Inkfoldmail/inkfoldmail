//! What the writer of the Directory reads (SCR-003, part a, tests 6 and 7; SCR-088, test 9).

use std::process::Command;

use inkfold_signed::directory::{
    Answer, BUDGET, Contents, Current, Decision, decide, read, row_key, write,
};
use inkfold_signed::ed25519::SigningKey;

use super::*;

const NOW: i64 = 1_000;
/// The public halves of two Directory keys.
const SIGNER: [u8; 32] = [0x33; 32];
const OTHER: [u8; 32] = [0x44; 32];
const DOMAINS: [&str; 2] = ["example.org", "example.net"];

/// `init` with `example.org` (1) and `example.net` (2), both `pending`, and the owner `owner@example.org`.
fn founded(dir: &Dir) -> SystemDb {
    let init = Founding::create(&dir.file(), 5).unwrap();
    let made = init.found(&dir_key(), &names(&DOMAINS), &founder(), NOW);
    assert_eq!(made, Ok(Ok(NOW + 100)));
    init.0
}

fn run(db: &SystemDb, sql: &str) {
    lock(&db.writer).execute_batch(sql).unwrap();
}

/// An account with an address, put there by hand. `n` makes it its own.
fn put(db: &SystemDb, n: u8, login: &str, kind: &str, state: &str, filter: bool) {
    let (local, domain) = login.split_once('@').unwrap();
    let hmac = row_key(&DIR_KEY, &DOMAINS, local.as_bytes(), domain.as_bytes()).unwrap();
    let number: i64 = if domain == "example.org" { 1 } else { 2 };
    let conn = lock(&db.writer);
    conn.execute(
        "INSERT INTO account VALUES(?1, ?2, 'member', 'suspended', 1, 1, NULL, 1)",
        ([n; 16], login),
    )
    .unwrap();
    conn.execute(
        "INSERT INTO address VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        (
            hmac,
            number,
            [n; 16],
            kind,
            state,
            filter.then_some([0_u8; 32]),
        ),
    )
    .unwrap();
}

fn activate(db: &SystemDb, domain: i64) {
    run(
        db,
        &format!("UPDATE domain SET state='active' WHERE id={domain}"),
    );
}

fn routing(db: &SystemDb) -> Routing {
    match Routes::new(db).read().unwrap() {
        Routed::Issue(routing) => routing,
        Routed::Nothing => panic!("nothing to issue"),
        Routed::Unfit => panic!("unfit"),
    }
}

/// What the edge makes of it.
fn current(routing: &Routing) -> Current {
    let install = [9; 16];
    let domains: Vec<&str> = routing.domains.iter().map(String::as_str).collect();
    let key = SigningKey::from_seed(&[7; 32]);
    let contents = Contents {
        version: 1_000,
        expires_at: 2_000,
        domains: &domains,
        rows: &routing.rows,
        dir_key: &routing.dir_key,
        install_id: &install,
    };
    let bytes = write(&contents, &key).unwrap();
    let mut budget = BUDGET;
    let directory = read(&key.public_half(), bytes, &mut budget).unwrap();
    let now = Duration::from_secs(1_000);
    match decide(directory, None, &install, now).unwrap() {
        Decision::Take(current) => current,
        Decision::Same => panic!("there was none"),
    }
}

fn find(current: &Current, address: &str) -> Answer {
    let (local, domain) = address.split_once('@').unwrap();
    current.find(
        local.as_bytes(),
        domain.as_bytes(),
        Duration::from_secs(1_000),
    )
}

#[test]
fn the_directory_holds_the_addresses_of_the_active_domains() {
    let dir = Dir::new();
    let db = founded(&dir);
    put(&db, 0x20, "ben@example.net", "primary", "active", false);
    put(&db, 0x21, "gone@example.org", "alias", "killed", false);
    put(&db, 0x22, "also@example.org", "alias", "active", false);
    assert!(matches!(Routes::new(&db).read(), Ok(Routed::Nothing)));

    activate(&db, 1);
    let first = routing(&db);
    assert_eq!(first.domains, ["example.org"]);
    assert_eq!((first.rows.len(), first.last_version), (2, 0));
    assert_eq!(first.signer, None);
    assert_eq!(*first.dir_key, DIR_KEY);
    let edge = current(&first);
    assert!(find(&edge, "owner@example.org") == Answer::Account([0x01; 16]));
    assert!(find(&edge, "also@example.org") == Answer::Account([0x22; 16]));
    assert!(find(&edge, "gone@example.org") == Answer::Unknown);
    assert!(find(&edge, "ben@example.net") == Answer::Unknown);

    activate(&db, 2);
    let edge = current(&routing(&db));
    assert!(find(&edge, "ben@example.net") == Answer::Account([0x20; 16]));

    // An active domain and no address in one.
    run(&db, "UPDATE address SET state='killed'");
    assert!(matches!(Routes::new(&db).read(), Ok(Routed::Nothing)));
}

/// SCR-088, decision 3 and test 9. `Unfit` comes before `Nothing`.
#[test]
fn a_filter_or_a_catch_all_means_that_nothing_is_issued() {
    for domain in DOMAINS {
        for (kind, filter) in [("alias", true), ("catchall", false), ("primary", true)] {
            for active in [false, true] {
                let dir = Dir::new();
                let db = founded(&dir);
                if active {
                    activate(&db, 1);
                }
                put(&db, 0x20, &format!("x@{domain}"), kind, "active", filter);
                let read = Routes::new(&db).read();
                assert!(
                    matches!(read, Ok(Routed::Unfit)),
                    "{domain} {kind} {active}"
                );
                run(
                    &db,
                    "UPDATE address SET state='killed' WHERE account_uuid=x'20202020202020202020202020202020'",
                );
                if active {
                    assert_eq!(routing(&db).rows.len(), 1);
                }
            }
        }
    }
}

#[test]
fn the_version_only_rises_and_stays() {
    let dir = Dir::new();
    let db = founded(&dir);
    let routes = Routes::new(&db);
    assert_eq!(routes.raise(7, &SIGNER), Ok(true));
    for not_higher in [7, 6, 0, u64::MAX, 1 << 63] {
        assert_eq!(routes.raise(not_higher, &SIGNER), Ok(false), "{not_higher}");
    }
    drop(db);
    let db = SystemDb::open(&dir.file()).unwrap();
    activate(&db, 1);
    assert_eq!(routing(&db).last_version, 7);
    assert_eq!(routing(&db).signer, Some(SIGNER));
    assert_eq!(
        Routes::new(&db).raise(i64::MAX.unsigned_abs(), &SIGNER),
        Ok(true)
    );
}

/// SCR-122: `last_version` counts for one Directory key.
#[test]
fn another_signer_starts_the_version_again() {
    let dir = Dir::new();
    let db = founded(&dir);
    activate(&db, 1);
    let routes = Routes::new(&db);
    let stored = || {
        let routing = routing(&db);
        (routing.last_version, routing.signer)
    };
    assert_eq!(routes.raise(9, &SIGNER), Ok(true));
    assert_eq!(routes.raise(7, &OTHER), Ok(true));
    assert_eq!(stored(), (7, Some(OTHER)));
    assert_eq!(routes.raise(7, &SIGNER), Ok(true));
    assert_eq!(stored(), (7, Some(SIGNER)));
    assert_eq!(routes.raise(0, &OTHER), Ok(true));
    assert_eq!(stored(), (0, Some(OTHER)));
    for too_large in [1 << 63, u64::MAX] {
        assert_eq!(routes.raise(too_large, &SIGNER), Ok(false), "{too_large}");
    }
    assert_eq!(stored(), (0, Some(OTHER)));
}

/// SCR-122: "another" is a comparison of all the bytes.
#[test]
fn a_signer_that_differs_in_one_byte_is_another_signer() {
    let dir = Dir::new();
    let db = founded(&dir);
    activate(&db, 1);
    let routes = Routes::new(&db);
    let stored = || {
        let routing = routing(&db);
        (routing.last_version, routing.signer)
    };
    for byte in [31, 0] {
        let mut near = SIGNER;
        near[byte] ^= 1;
        assert_eq!(routes.raise(9, &SIGNER), Ok(true));
        assert_eq!(routes.raise(8, &near), Ok(true), "byte {byte}");
        assert_eq!(stored(), (8, Some(near)), "byte {byte}");
    }
}

/// From an empty signer, any version is taken, 0 too.
#[test]
fn the_first_raise_sets_the_signer() {
    let dir = Dir::new();
    let db = founded(&dir);
    activate(&db, 1);
    assert_eq!(Routes::new(&db).raise(0, &SIGNER), Ok(true));
    assert_eq!(routing(&db).signer, Some(SIGNER));
}

/// The schema refuses it; the reader does not trust that.
#[test]
fn a_signer_of_another_length_is_a_damaged_row() {
    for length in [1, 31, 33] {
        let dir = Dir::new();
        let db = founded(&dir);
        activate(&db, 1);
        damage(
            &db,
            &format!("UPDATE directory SET signer=zeroblob({length})"),
        );
        let read = Routes::new(&db).read().err();
        assert_eq!(read, Some(SystemError::DamagedRow), "{length}");
    }
}

#[test]
fn without_the_key_nothing_is_read_or_raised() {
    let dir = Dir::new();
    let db = founded(&dir);
    run(&db, "DELETE FROM directory");
    let routes = Routes::new(&db);
    assert_eq!(routes.read().err(), Some(SystemError::NoDirectory));
    assert_eq!(routes.raise(7, &SIGNER), Err(SystemError::NoDirectory));
    assert_eq!(
        routes.raise(u64::MAX, &SIGNER),
        Err(SystemError::NoDirectory)
    );
    let rows: i64 = lock(&db.writer)
        .query_row("SELECT count(*) FROM directory", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

/// A stopped process is not a power cut.
#[test]
fn a_stop_before_the_commit_leaves_the_old_version() {
    const RAISER: &str = "SYSTEM_RAISE_CRASH";
    if let Ok(value) = std::env::var(RAISER) {
        let (step, dir) = value.split_once(':').unwrap();
        let mut left: usize = step.parse().unwrap();
        let db = SystemDb::open(&PathBuf::from(dir).join("system.db")).unwrap();
        let raised = Routes::new(&db).raise_in_steps(7, &SIGNER, &mut || {
            if left == 0 {
                std::process::abort();
            }
            left -= 1;
        });
        assert_eq!(raised, Ok(true));
        return;
    }
    // After the begin, after the update, after the commit; the last child ends.
    let (old, new) = ((0, None), (7, Some(SIGNER)));
    for (step, expected) in [old, old, new, new].into_iter().enumerate() {
        let dir = Dir::new();
        let db = founded(&dir);
        activate(&db, 1);
        drop(db);
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "system::tests::routes::a_stop_before_the_commit_leaves_the_old_version",
                "--exact",
            ])
            .env(RAISER, format!("{step}:{}", dir.0.to_str().unwrap()))
            .output()
            .unwrap();
        assert_eq!(child.status.success(), step == 3, "step {step}: {child:?}");
        let db = SystemDb::open(&dir.file()).unwrap();
        let routing = routing(&db);
        assert_eq!(
            (routing.last_version, routing.signer),
            expected,
            "step {step}"
        );
    }
}
