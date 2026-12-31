//! What the nonce and `jti` caches of a full vault cost in resident memory (card T22b7; SCR-091, "Owed
//! before real mail").
//!
//! It asserts that each fill of a `jti` is stored, that every cache is then full, that the first, the middle
//! and the last know a `jti` they stored, that there is one state for each account, and that the two nonces
//! of an account differ. **It holds no bound in bytes** (the CTO's ruling): it prints the figures. Run it
//! alone, so that the process holds nothing of another test.

#![cfg(target_os = "linux")]

use inkfold_wire::AccountId;

use super::{Limits, Refusal, ReplayCache};
use crate::proofs::{Proofs, Settings};

/// B1.3: the budget is for this many.
const ACCOUNTS: u8 = 250;
/// 16 registered devices (SCR-071) and 4 sessions that forget (SCR-082): what SCR-091's table counts.
const DEVICES_AND_SESSIONS: usize = 20;
/// The starting value of [`Settings::max_entries`] (OP-20).
const ENTRIES: usize = 1024;

/// A field of `/proc/self/status`, in KiB.
fn kib(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|value| value.trim().strip_suffix(" kB"))
        .and_then(|value| value.parse().ok())
        .unwrap()
}

fn print(what: &str, before: u64) {
    let cost = kib("VmRSS").saturating_sub(before);
    let (mib, tenth) = (cost / 1024, cost % 1024 * 10 / 1024);
    println!("{what}: {mib}.{tenth} MiB ({cost} KiB)");
}

/// One cache with `ENTRIES` different `jti`s, each of them stored.
fn full(limits: Limits, number: usize) -> ReplayCache {
    let mut cache = ReplayCache::new(ENTRIES, limits);
    for entry in 0..ENTRIES {
        assert_eq!(cache.remember(&format!("{number}-{entry}")), Ok(()));
    }
    cache
}

#[test]
#[ignore = "needs about 700 MB of memory"]
fn full_proof_caches_cost_this_much() {
    let limits = Limits::new(60, 60, 64).unwrap();
    let accounts = usize::from(ACCOUNTS);
    // 21 for each account: the last one is for callers without a device (T22b6; a proposed reading).
    let total = accounts * (DEVICES_AND_SESSIONS + 1);
    let mut caches = Vec::with_capacity(total);

    let start = kib("VmRSS");
    caches.extend((0..accounts * DEVICES_AND_SESSIONS).map(|number| full(limits, number)));
    print(
        &format!(
            "jti caches of {ENTRIES} entries, {DEVICES_AND_SESSIONS} for each account ({})",
            caches.len()
        ),
        start,
    );
    caches.extend((caches.len()..total).map(|number| full(limits, number)));
    print(
        &format!(
            "jti caches of {ENTRIES} entries, {} for each account ({})",
            DEVICES_AND_SESSIONS + 1,
            caches.len()
        ),
        start,
    );

    let before_states = kib("VmRSS");
    let proofs = Proofs::new(Settings {
        max_entries: ENTRIES,
        limits,
        nonce_seconds: 300,
    });
    for account in 0..ACCOUNTS {
        let state = proofs.account(AccountId([account; 16]));
        // The second is after the period, so the account holds two.
        let [first, second] = [0, 301].map(|now| state.nonce(now).unwrap());
        assert_ne!(first.as_str(), second.as_str());
    }
    print(
        &format!("{accounts} account states with two nonces each"),
        before_states,
    );
    print("all of the above", start);
    println!("swapped out: {} KiB", kib("VmSwap"));

    assert_eq!(proofs.states(), accounts);
    for (index, cache) in caches.iter_mut().enumerate() {
        let refused = cache.remember("one more");
        assert_eq!(refused, Err(Refusal::CacheFull), "cache {index}");
    }
    for index in [0, total / 2, total - 1] {
        let refused = caches[index].remember(&format!("{index}-0"));
        assert_eq!(refused, Err(Refusal::Replay), "cache {index}");
    }
}
