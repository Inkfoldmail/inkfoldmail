//! The time given out, and what a full cache does.

use super::*;

/// An account that has seen 1000 and then 1005, by accepted proofs.
fn seen_1005() -> (Arc<AccountProofs>, Nonce) {
    let account = proofs(9).account(ALICE);
    let nonce = account.nonce(1000).unwrap();
    for (jti, now) in [("a", 1000), ("b", 1005)] {
        let proof = proof(WithToken, jti, now, &nonce);
        assert_eq!(ask(&account, WithToken, &proof, now), Ok(now));
    }
    (account, nonce)
}

#[test]
fn inv_4_the_time_given_out_never_runs_back() {
    for entry in [WithToken, WithoutToken] {
        let (account, nonce) = seen_1005();
        assert_eq!(account.time(880), 1005);
        let late = proof(entry, "c", 1005, &nonce);
        assert_eq!(ask(&account, entry, &late, 880), Ok(1005));
        // Judged with 1005 and not with 880, and its entry counts from there.
        let old = proof(entry, "d", 944, &nonce);
        assert_eq!(ask(&account, entry, &old, 880), Err(TooOld));
        let ahead = proof(entry, "e", 1065, &nonce);
        assert_eq!(ask(&account, entry, &ahead, 880), Ok(1005));
        assert_eq!(ask(&account, entry, &ahead, 1125), Err(Replay));
        assert_eq!(ask(&account, entry, &ahead, 1126), Err(TooOld));
        assert_eq!(account.time(2000), 2000);
    }
}

#[test]
fn every_call_raises_the_time_for_the_next_one() {
    type Call = fn(&AccountProofs);
    let calls: [Call; 4] = [
        |account| assert_eq!(account.time(1005), 1005),
        |account| drop(account.nonce(1005).unwrap()),
        // Refused before the proof is read, so it gives no time. The time counts all the same.
        |account| {
            let refused = ask_as(Standing::Revoked, account, WithToken, "", 1005);
            assert_eq!(refused, Err(RevokedDevice));
        },
        |account| assert_eq!(ask(account, WithoutToken, "", 1005), Err(CompactForm)),
    ];
    for call in calls {
        let account = proofs(9).account(ALICE);
        let nonce = account.nonce(1000).unwrap();
        call(&account);
        assert_eq!(account.time(880), 1005);
        let proof = proof(WithToken, "a", 1005, &nonce);
        assert_eq!(ask(&account, WithToken, &proof, 880), Ok(1005));
    }
}

#[test]
fn two_accounts_do_not_share_their_time() {
    let proofs = proofs(9);
    assert_eq!(proofs.account(ALICE).time(1005), 1005);
    assert_eq!(proofs.account(BOB).time(880), 880);
    assert_eq!(proofs.account(ALICE).time(880), 1005);
}

#[test]
fn a_clock_that_jumps_ahead_refuses_until_the_time_has_caught_up() {
    let account = proofs(9).account(ALICE);
    let too_old = account.nonce(1000).unwrap();
    assert_eq!(account.time(5000), 5000);
    assert!(!serves(&account, "a", &too_old, 5000));
    let nonce = account.nonce(1001).unwrap();
    let ask = |jti, iat| {
        ask(
            &account,
            WithToken,
            &proof(WithToken, jti, iat, &nonce),
            iat,
        )
    };
    assert_eq!(ask("a", 1001), Err(TooOld));
    assert_eq!(ask("a", 4939), Err(TooOld));
    assert_eq!(ask("a", 4940), Ok(5000));
}

#[test]
fn a_full_cache_has_room_after_120_seconds_with_the_same_nonce() {
    let account = proofs(2).account(ALICE);
    let nonce = account.nonce(1000).unwrap();
    let ask = |jti, now| {
        ask(
            &account,
            WithToken,
            &proof(WithToken, jti, now, &nonce),
            now,
        )
    };
    assert_eq!(ask("a", 1000), Ok(1000));
    assert_eq!(ask("b", 1001), Ok(1001));
    assert_eq!(ask("c", 1001), Err(CacheFull));
    // The nonce that the client is given is the same one, and it frees nothing.
    assert_eq!(account.nonce(1120).unwrap().as_str(), nonce.as_str());
    assert_eq!(ask("c", 1120), Err(CacheFull));
    assert_eq!(ask("c", 1121), Ok(1121));
    // Only the oldest has gone.
    assert_eq!(ask("d", 1121), Err(CacheFull));
}

#[test]
fn inv_4_a_new_nonce_frees_nothing_in_a_full_cache() {
    let account = proofs(1).account(ALICE);
    let first = account.nonce(1000).unwrap();
    let used = proof(WithToken, "a", 1360, &first);
    assert_eq!(ask(&account, WithToken, &used, 1300), Ok(1300));
    let second = account.nonce(1301).unwrap();
    let next = proof(WithToken, "b", 1301, &second);
    assert_eq!(ask(&account, WithToken, &next, 1301), Err(CacheFull));
    assert_eq!(ask(&account, WithToken, &used, 1301), Err(Replay));
}
