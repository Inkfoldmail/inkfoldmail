//! A cache for each device, and one for the callers without a device (card T22b6, SCR-091, part 2).

use super::*;

const LIMITS: [Entry; 2] = [WithToken, WithoutToken];

/// The phone's cache is made; the laptop and the callers without a device are `None` of one.
const LATER: [Option<DeviceId>; 2] = [Some(LAPTOP), None];

fn cached(account: &AccountProofs) -> (Vec<DeviceId>, bool) {
    account.cached()
}

fn ask_for(
    id: Option<DeviceId>,
    account: &AccountProofs,
    entry: Entry,
    proof: &str,
    now: u64,
) -> Result<u64, Refusal> {
    ask_on(id, device(), account, entry, proof, now)
}

#[test]
fn inv_4_the_same_jti_of_two_devices_passes_and_of_one_is_replay() {
    for (one, other) in LIMITS
        .into_iter()
        .flat_map(|one| LIMITS.map(|other| (one, other)))
    {
        let account = proofs(9).account(ALICE);
        let nonce = account.nonce(1000).unwrap();
        for (id, entry) in [(PHONE, one), (LAPTOP, other)] {
            let proof = proof(entry, "a", 1000, &nonce);
            assert_eq!(ask_for(Some(id), &account, entry, &proof, 1000), Ok(1000));
        }
        for (id, entry) in [(PHONE, one), (PHONE, other), (LAPTOP, one), (LAPTOP, other)] {
            let proof = proof(entry, "a", 1000, &nonce);
            assert_eq!(
                ask_for(Some(id), &account, entry, &proof, 1000),
                Err(Replay)
            );
        }
    }
}

#[test]
fn the_time_and_the_nonces_are_the_accounts_for_every_cache() {
    for later in LATER {
        let account = proofs(9).account(ALICE);
        let nonce = account.nonce(1000).unwrap();
        let phones = proof(WithoutToken, "a", 1100, &nonce);
        assert_eq!(
            ask_for(Some(PHONE), &account, WithoutToken, &phones, 1100),
            Ok(1100)
        );
        // A first request after the nonce was made, judged with the time that the phone's request brought.
        let next = proof(WithoutToken, "b", 1100, &nonce);
        assert_eq!(
            ask_for(later, &account, WithoutToken, &next, 1000),
            Ok(1100)
        );
    }
}

#[test]
fn inv_4_after_a_restart_no_old_proof_passes_with_a_cache_before_or_without() {
    for (later, used) in LATER
        .into_iter()
        .flat_map(|later| [(later, false), (later, true)])
    {
        let before = proofs(9).account(ALICE);
        let nonce = before.nonce(1000).unwrap();
        let phones = proof(WithoutToken, "a", 1000, &nonce);
        assert_eq!(
            ask_for(Some(PHONE), &before, WithoutToken, &phones, 1000),
            Ok(1000)
        );
        let late = proof(WithoutToken, "b", 1000, &nonce);
        if used {
            assert_eq!(ask_for(later, &before, WithoutToken, &late, 1000), Ok(1000));
        }

        let after = proofs(9).account(ALICE);
        for (id, old) in [(Some(PHONE), &phones), (later, &late)] {
            assert_eq!(
                ask_for(id, &after, WithoutToken, old, 1001),
                Err(FreshNonce)
            );
            let _present = after.nonce(1001).unwrap();
            assert_eq!(
                ask_for(id, &after, WithoutToken, old, 1001),
                Err(FreshNonce)
            );
        }
    }
}

#[test]
fn inv_4_no_cache_for_a_stranger_and_a_dropped_one_stays_refused() {
    // Full and not.
    for max_entries in [1, 9] {
        let proofs = proofs(max_entries);
        proofs.forget_device(PHONE);
        assert_eq!(proofs.states(), 0);

        let account = proofs.account(ALICE);
        let nonce = account.nonce(1000).unwrap();
        let used = proof(WithToken, "a", 1000, &nonce);
        for (standing, why) in [
            (Standing::Unknown, UnknownDevice),
            (Standing::Revoked, RevokedDevice),
        ] {
            for id in [Some(PHONE), None] {
                let refused = ask_on(id, standing, &account, WithoutToken, &used, 1000);
                assert_eq!(refused, Err(why));
            }
            assert_eq!(cached(&account), (vec![], false));
        }

        assert_eq!(
            ask_for(Some(PHONE), &account, WithToken, &used, 1000),
            Ok(1000)
        );
        assert_eq!(
            ask_for(Some(LAPTOP), &account, WithToken, &used, 1000),
            Ok(1000)
        );
        let bobs = proofs.account(BOB);
        let bobs_nonce = bobs.nonce(1000).unwrap();
        let bobs_proof = proof(WithToken, "a", 1000, &bobs_nonce);
        assert_eq!(
            ask_for(Some(PHONE), &bobs, WithToken, &bobs_proof, 1000),
            Ok(1000)
        );

        proofs.forget_device(DeviceId([9; 16]));
        assert_eq!(cached(&account), (vec![PHONE, LAPTOP], false));
        assert_eq!(proofs.states(), 2);

        // Revoked, then dropped, wherever a cache of it is.
        proofs.forget_device(PHONE);
        assert_eq!(cached(&account), (vec![LAPTOP], false));
        assert_eq!(cached(&bobs), (vec![], false));
        let revoked = ask_as(Standing::Revoked, &account, WithToken, &used, 1000);
        assert_eq!(revoked, Err(RevokedDevice));
        assert_eq!(cached(&account), (vec![LAPTOP], false));
        let laptops = ask_for(Some(LAPTOP), &account, WithToken, &used, 1000);
        assert_eq!(laptops, Err(Replay));
        assert_eq!(account.nonce(1000).unwrap().as_str(), nonce.as_str());
    }
}

#[test]
fn forget_device_waits_for_a_busy_account_without_holding_up_the_others() {
    let proofs = Arc::new(proofs(9));
    let alice = proofs.account(ALICE);
    let _bob = proofs.account(BOB);
    let busy = alice.lock();
    let all = Arc::clone(&proofs);
    let forgets = thread::spawn(move || all.forget_device(PHONE));
    // Time for it to reach the busy account. Too little hides a fault, and fails nothing.
    thread::sleep(Duration::from_millis(200));
    let (answer, answers) = channel();
    let all = Arc::clone(&proofs);
    let bobs = thread::spawn(move || answer.send(all.account(BOB).time(2)).unwrap());
    assert_eq!(answers.recv_timeout(Duration::from_secs(20)), Ok(2));
    assert!(!forgets.is_finished());
    drop(busy);
    forgets.join().unwrap();
    bobs.join().unwrap();
}
