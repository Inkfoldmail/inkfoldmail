//! Test 8 of the card: what the vault's process holds with four of the largest records. It is measured and printed,
//! not bounded: no text gives a bound for a process.

use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use inkfold_evp::{LARGEST_PKESK_AND_ENVELOPE, LARGEST_RECORD};

use crate::child::Running;
use crate::edge::{Edge, PKESK, Record};
use crate::vault::{Dir, create, open};

/// The resident size of a process in KiB.
fn resident(process: u32) -> u64 {
    let ps = Command::new("ps")
        .args(["-o", "rss=", "-p", &process.to_string()])
        .output()
        .unwrap();
    String::from_utf8(ps.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn inv_5_four_of_the_largest_records_are_stored_and_the_memory_is_printed() {
    let dir = Dir::new();
    let store = open(&dir);
    let accounts = [[0xa0; 16], [0xa1; 16], [0xa2; 16], [0xa3; 16]];
    for account in accounts {
        create(&dir, &store, account, 1 << 40);
    }
    drop(store);
    // The largest `pkesk` and `envelope` together, and the largest record.
    let head = usize::try_from(LARGEST_PKESK_AND_ENVELOPE).unwrap();
    let whole = usize::try_from(LARGEST_RECORD).unwrap();
    let list = accounts.iter().zip(1..).map(|(&account, number)| {
        let mut record = Record::new(number, account, whole - head);
        record.envelope = vec![0x33; head - PKESK.len()];
        record
    });
    let mut edge = Edge::new(list.collect());
    let vault = Running::start(&dir);
    let mut link = edge.connect(vault.port);
    let process = vault.process.id();
    let idle = resident(process);
    let (peak, done) = (AtomicU64::new(idle), AtomicBool::new(false));
    thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                peak.fetch_max(resident(process), Ordering::Relaxed);
                thread::sleep(Duration::from_millis(2));
            }
        });
        // 300 MB in a debug build on a busy machine.
        edge.within = Duration::from_secs(240);
        edge.until(&mut link, "4 Acks", |edge, _| edge.acked.len() == 4);
        done.store(true, Ordering::Relaxed);
    });
    let peak = peak.load(Ordering::Relaxed);
    println!(
        "resident: {idle} KiB with the link up, {peak} KiB at most with four records of {whole} bytes"
    );
    vault.kill();
    edge.check(&dir, &(1..=4).collect());
}
