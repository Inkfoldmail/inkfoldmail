//! Tests 1 and 2 of the card: the process is killed, and `Ack`s and links are lost.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::time::{Duration, Instant, SystemTime};

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};

use crate::child::Running;
use crate::edge::{Edge, Record, Said};
use crate::vault::{Dir, create, open};

const ROOM: i64 = 1 << 40;
/// Four accounts, and sizes from nothing to several pieces.
const SIZES: [usize; 8] = [0, 1, 700, 4_096, 65_500, 65_536, 131_100, 200_000];

fn account(number: u32) -> [u8; 16] {
    [0xa0 + u8::try_from(number % 4).unwrap(); 16]
}

fn records(count: u32) -> Vec<Record> {
    (1..=count)
        .map(|number| {
            let size = SIZES[usize::try_from(number).unwrap() % 7 + usize::from(number % 23 == 0)];
            let mut record = Record::new(number, account(number), size);
            record.previews = if number % 5 == 0 { 90_000 } else { 0 };
            record
        })
        .collect()
}

fn vault() -> Dir {
    let dir = Dir::new();
    let store = open(&dir);
    for number in 0..4 {
        create(&dir, &store, account(number), ROOM);
    }
    dir
}

/// A number that nobody chose, below `below`.
fn chance(below: u64) -> u64 {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    u64::from(now.unwrap().subsec_nanos()) % below
}

/// The vault gets `SIGKILL` again and again while 200 records go in. After each, a new store finds every record that
/// was acknowledged; at the end it finds all, and each once.
#[test]
fn nfr_no_acknowledged_mail_is_lost_when_the_vault_is_killed() {
    let dir = vault();
    let mut edge = Edge::new(records(200));
    let started = Instant::now();
    let (mut kills, mut in_work) = (0, 0);
    while edge.acked.len() < 200 {
        assert!(started.elapsed() < Duration::from_secs(300), "no progress");
        let vault = Running::start(&dir);
        let mut link = edge.connect(vault.port);
        // Every eighth life is long, so that the large ones get through.
        let life = Duration::from_micros(chance(if kills % 8 == 7 { 2_000_000 } else { 250_000 }));
        // And after some `Ack`s, so that a fast machine gets as many kills.
        let most = 200.min(edge.acked.len() + 1 + usize::try_from(chance(20)).unwrap());
        let born = Instant::now();
        while born.elapsed() < life && edge.acked.len() < most {
            let sent = edge.send(&mut link, &mut || born.elapsed() < life);
            let Ok(said) = sent.and_then(|()| edge.hear(&mut link)) else {
                break;
            };
            for said in said {
                assert!(matches!(said, Said::Ack(_)), "{said:?} after {kills} kills");
                edge.apply(said);
            }
        }
        in_work += usize::from(edge.unanswered() > 0);
        vault.kill();
        // What was on the wire at the kill is not read: the edge sends those records again.
        edge.lost();
        kills += 1;
        edge.check(&dir.copy(), &edge.acked);
    }
    println!("{kills} kills, {in_work} with records unanswered");
    assert!(
        kills >= 5 && in_work >= 3,
        "{kills} kills, {in_work} in work"
    );
    edge.check(&dir, &(1..=200).collect::<BTreeSet<_>>());
}

/// The edge throws away some `Ack`s and cuts links, where the choices say so. Each record is stored once.
#[test]
fn fr_2_lost_acks_and_cut_links_store_each_record_once() {
    let dir = vault();
    let vault_runs = Running::start(&dir);
    // `run` takes a `Fn`.
    let all = RefCell::new(BTreeSet::new());
    let next = Cell::new(1);
    let (cuts, lost_acks) = (Cell::new(0), Cell::new(0));
    let mut runner = TestRunner::new(Config {
        cases: 12,
        failure_persistence: None,
        ..Config::default()
    });
    // Below 3 of 10 an `Ack` is thrown away or a frame is where the link is cut; past the end all goes well.
    let choices = vec(0_u8..10, 0..60);
    runner
        .run(&choices, |choices| {
            let list: Vec<Record> =
                records(next.get() + 11).split_off(usize::try_from(next.get() - 1).unwrap());
            next.set(next.get() + 12);
            let numbers: BTreeSet<u32> = list.iter().map(|record| record.number).collect();
            let mut edge = Edge::new(list);
            let mut choices = choices.into_iter();
            let mut bad = move |limit| choices.next().is_some_and(|choice| choice < limit);
            let mut link = edge.connect(vault_runs.port);
            let mut thrown = BTreeSet::new();
            let started = Instant::now();
            while edge.acked.len() < 12 {
                assert!(started.elapsed() < Duration::from_secs(60), "no progress");
                let sent = edge.send(&mut link, &mut || !bad(1));
                let said = sent.and_then(|()| edge.hear(&mut link));
                let cut = said.is_err();
                for said in said.into_iter().flatten() {
                    match said {
                        Said::Ack(number) if bad(5) => {
                            thrown.insert(number);
                            lost_acks.set(lost_acks.get() + 1);
                        }
                        // A copy of a record that the cut link still has in work may be told to come again.
                        Said::Ack(_) | Said::Nack(_, 5) => edge.apply(said),
                        said => prop_assert!(false, "{said:?}"),
                    }
                }
                // Only an end of the link brings a record back whose `Ack` was thrown away.
                if cut || (!thrown.is_empty() && edge.unanswered() == thrown.len()) {
                    thrown.clear();
                    cuts.set(cuts.get() + 1);
                    drop(link);
                    edge.lost();
                    link = edge.connect(vault_runs.port);
                }
            }
            all.borrow_mut().extend(numbers);
            // The accounts hold the records of the cases before, too.
            Edge::new(records(next.get() - 1)).check(&dir.copy(), &all.borrow());
            Ok(())
        })
        .unwrap();
    vault_runs.kill();
    println!(
        "{} links cut, {} `Ack`s thrown away",
        cuts.get(),
        lost_acks.get()
    );
    assert!(cuts.get() > 0 && lost_acks.get() > 0, "nothing was lost");
    let edge = Edge::new(records(next.get() - 1));
    edge.check(&dir, &all.into_inner());
}
