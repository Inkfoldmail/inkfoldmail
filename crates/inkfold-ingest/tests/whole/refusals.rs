//! Tests 3 to 7 of the card: what the vault refuses, and what goes through behind it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use inkfold_evp::{AuditHead, EdgeToVault, SubmissionKey};
use inkfold_store::{AccountUuid, database_path};

use crate::child::Running;
use crate::edge::{Edge, Record, Said, written};
use crate::vault::{Dir, FULL, create, open, tree};

const A: [u8; 16] = [0xa0; 16];
const B: [u8; 16] = [0xb0; 16];
const UNKNOWN: [u8; 16] = [0xc0; 16];
const ROOM: i64 = 1 << 40;

fn vault(accounts: &[([u8; 16], i64)]) -> Dir {
    let dir = Dir::new();
    let store = open(&dir);
    for &(account, limit) in accounts {
        create(&dir, &store, account, limit);
    }
    dir
}

fn records(account: [u8; 16], numbers: std::ops::RangeInclusive<u32>) -> Vec<Record> {
    numbers
        .map(|number| Record::new(number, account, 70_000))
        .collect()
}

/// How often each record was refused, and with which code.
fn nacks(answers: &[Said]) -> BTreeMap<(u32, u16), usize> {
    let mut nacks = BTreeMap::new();
    for said in answers {
        if let Said::Nack(number, code) = said {
            *nacks.entry((*number, *code)).or_default() += 1;
        }
    }
    nacks
}

fn set(numbers: std::ops::RangeInclusive<u32>) -> BTreeSet<u32> {
    numbers.collect()
}

#[test]
fn a_full_disk_refuses_with_1_keeps_the_link_and_stores_all_after() {
    let dir = vault(&[(A, ROOM)]);
    fs::write(dir.0.join(FULL), b"").unwrap();
    let mut vault = Running::start(&dir);
    let mut edge = Edge::new(records(A, 1..=6));
    let mut link = edge.connect(vault.port);

    // Three rounds of refusals on one link.
    let refused = edge.until(&mut link, "18 refusals", |_, answers| answers.len() >= 18);
    assert!(edge.acked.is_empty());
    assert!(
        nacks(&refused).keys().all(|&(_, code)| code == 1),
        "{refused:?}"
    );

    // The other frames pass.
    let head = EdgeToVault::AuditHead(AuditHead {
        seq: 1,
        hash: [2; 32],
    });
    let key = EdgeToVault::SubmissionKey(SubmissionKey { signed: b"signed" });
    for frame in [head, key, EdgeToVault::Ping] {
        link.say(&written(&frame)).unwrap();
    }
    edge.until(&mut link, "a Pong", |_, answers| {
        answers.contains(&Said::Pong)
    });
    assert_eq!(
        vault.hear("GOT audit "),
        format!("1 {:?}", [2; 32]),
        "the port's audit head"
    );
    assert_eq!(vault.hear("GOT key "), "signed");

    fs::remove_file(dir.0.join(FULL)).unwrap();
    // `until` panics if the link ends.
    edge.until(&mut link, "6 Acks", |edge, _| edge.acked.len() == 6);
    vault.kill();
    edge.check(&dir, &set(1..=6));
}

#[test]
fn an_unknown_account_is_refused_with_3_and_holds_up_no_other_mail() {
    let dir = vault(&[(A, ROOM)]);
    let vault = Running::start(&dir);
    let mut list = records(UNKNOWN, 1..=4);
    list.extend(records(A, 5..=12));
    let mut edge = Edge::new(list);
    let mut link = edge.connect(vault.port);
    let answers = edge.until(&mut link, "8 Acks", |edge, _| edge.acked.len() == 8);
    let nacks = nacks(&answers);
    assert_eq!(
        nacks.keys().copied().collect::<Vec<_>>(),
        [(1, 3), (2, 3), (3, 3), (4, 3)]
    );
    assert_eq!(edge.acked, set(5..=12));
    vault.kill();
    let unknown = database_path(&dir.data(), AccountUuid(UNKNOWN));
    assert!(!unknown.parent().unwrap().exists());
    let accounts = fs::read_dir(dir.data().join("accounts")).unwrap().count();
    assert_eq!(accounts, 1, "something was made for the unknown account");
    edge.check(&dir, &set(5..=12));
}

#[test]
fn a_full_quota_is_refused_with_2_until_the_limit_is_raised() {
    let dir = vault(&[(A, 10), (B, ROOM)]);
    let mut vault = Running::start(&dir);
    let mut list = records(A, 1..=4);
    list.extend(records(B, 5..=8));
    let mut edge = Edge::new(list);
    let mut link = edge.connect(vault.port);
    let answers = edge.until(&mut link, "4 Acks", |edge, _| edge.acked.len() == 4);
    assert_eq!(edge.acked, set(5..=8));
    assert_eq!(
        nacks(&answers).keys().copied().collect::<Vec<_>>(),
        [(1, 2), (2, 2), (3, 2), (4, 2)]
    );

    vault.raise(A, ROOM);
    edge.until(&mut link, "8 Acks", |edge, _| edge.acked.len() == 8);
    vault.kill();
    edge.check(&dir, &set(1..=8));
}

/// Test 6: what is known of devices lies in `system.db`, and ingest neither asks nor writes it.
#[test]
fn the_answers_are_the_same_beside_a_system_db_that_is_no_database() {
    let run = |system: Option<&[u8]>| {
        let dir = vault(&[(A, ROOM), (B, 10)]);
        if let Some(bytes) = system {
            fs::write(dir.data().join("system.db"), bytes).unwrap();
        }
        let vault = Running::start(&dir);
        let mut list = records(A, 1..=2);
        list.extend(records(B, 3..=3));
        list.extend(records(UNKNOWN, 4..=4));
        list.extend(records(A, 5..=5));
        list[4].inner_account = B;
        let mut edge = Edge::new(list);
        let mut link = edge.connect(vault.port);
        let answers = edge.until(
            &mut link,
            "2 Acks and 3 refused records",
            |edge, answers| edge.acked.len() == 2 && nacks(answers).len() == 3,
        );
        vault.kill();
        edge.check(&dir.copy(), &set(1..=2));
        let first: BTreeSet<_> = nacks(&answers).into_keys().collect();
        let after = fs::read(dir.data().join("system.db")).ok();
        assert_eq!(after.as_deref(), system, "system.db was touched");
        (edge.acked.clone(), first)
    };
    let without = run(None);
    assert_eq!(without.1, BTreeSet::from([(3, 2), (4, 3), (5, 6)]));
    assert_eq!(run(Some(b"these bytes are no database")), without);
}

#[test]
fn a_record_with_another_account_inside_is_refused_with_6_and_changes_no_file() {
    let dir = vault(&[(A, ROOM), (B, ROOM)]);
    let vault = Running::start(&dir);
    let mut list = records(A, 1..=1);
    list[0].inner_account = B;
    let mut edge = Edge::new(list);
    let mut link = edge.connect(vault.port);
    let before = tree(&dir.data());
    let answers = edge.until(&mut link, "3 refusals", |_, answers| answers.len() >= 3);
    assert_eq!(answers[..3], [Said::Nack(1, 6); 3]);
    assert!(tree(&dir.data()) == before, "a file changed");
    vault.kill();
    assert!(tree(&dir.data()) == before, "a file changed");
}
