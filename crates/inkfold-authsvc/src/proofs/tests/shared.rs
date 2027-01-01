//! Many requests at once, many accounts, and strangers.

use super::*;

#[test]
fn inv_4_of_many_requests_with_one_proof_exactly_one_is_accepted() {
    let proofs = proofs(1024);
    let nonce = proofs.account(ALICE).nonce(1000).unwrap();
    for round in 0..100 {
        let proof = proof(WithToken, &format!("{round}"), 1000, &nonce);
        let start = Barrier::new(4);
        let mut answers = thread::scope(|scope| {
            let request = || {
                // Each looks the account up by itself, as requests do.
                start.wait();
                ask(&proofs.account(ALICE), WithToken, &proof, 1000)
            };
            [(); 4]
                .map(|()| scope.spawn(request))
                .map(|request| request.join().unwrap())
        });
        answers.sort_by_key(Result::is_err);
        assert_eq!(answers, [Ok(1000), Err(Replay), Err(Replay), Err(Replay)]);
    }
}

#[test]
fn many_first_requests_of_one_account_get_one_state() {
    for _ in 0..50 {
        let proofs = proofs(9);
        let start = Barrier::new(4);
        let nonces = thread::scope(|scope| {
            let request = || {
                start.wait();
                proofs.account(ALICE).nonce(1000).unwrap()
            };
            [(); 4]
                .map(|()| scope.spawn(request))
                .map(|request| request.join().unwrap())
        });
        assert!(nonces.iter().all(|n| n.as_str() == nonces[0].as_str()));
    }
}

#[test]
fn inv_4_a_panic_in_one_call_neither_locks_the_account_nor_forgets_a_proof() {
    let account = proofs(9).account(ALICE);
    let nonce = account.nonce(1000).unwrap();
    let used = proof(WithToken, "a", 1000, &nonce);
    assert_eq!(ask(&account, WithToken, &used, 1000), Ok(1000));

    let broken = Arc::clone(&account);
    let call = thread::spawn(move || {
        let _never = broken
            .lock()
            .judge::<()>(Some(PHONE), device(), 1005, |_, _| {
                panic!("on purpose, under the lock")
            });
    });
    assert!(call.join().is_err());
    assert!(account.0.is_poisoned());

    assert_eq!(ask(&account, WithToken, &used, 1005), Err(Replay));
    assert!(serves(&account, "b", &nonce, 1005));
    assert_eq!(account.time(880), 1005);
}

#[test]
fn a_busy_account_holds_up_no_other() {
    let proofs = Arc::new(proofs(9));
    let alice = proofs.account(ALICE);
    let busy = alice.lock();
    let (answer, answers) = channel();
    let (all, waiting) = (Arc::clone(&proofs), answer.clone());
    // Waits for the busy account.
    let alices = thread::spawn(move || waiting.send(all.account(ALICE).time(1)).unwrap());
    let all = Arc::clone(&proofs);
    let bobs = thread::spawn(move || answer.send(all.account(BOB).time(2)).unwrap());
    assert_eq!(answers.recv_timeout(Duration::from_secs(20)), Ok(2));
    drop(busy);
    assert_eq!(answers.recv_timeout(Duration::from_secs(20)), Ok(1));
    alices.join().unwrap();
    bobs.join().unwrap();
}

#[test]
fn a_sender_without_the_key_leaves_nothing_in_the_cache() {
    let account = proofs(1).account(ALICE);
    let nonce = account.nonce(1000).unwrap();
    for number in 0..100 {
        for entry in [WithToken, WithoutToken] {
            // Even with the right nonce.
            let jti = format!("{number}");
            let bad = signed(entry, &strange_key(), &jti, 1000, Some(nonce.as_str()));
            assert_eq!(ask(&account, entry, &bad, 1000), Err(Signature));
            assert_eq!(ask(&account, entry, "no proof", 1000), Err(CompactForm));
        }
    }
    // The one place is free, and the nonce still serves.
    assert!(serves(&account, "0", &nonce, 1000));
}

#[test]
fn the_vault_holds_one_state_for_each_account_and_no_more_entries_than_allowed() {
    let proofs = proofs(3);
    for turn in 0..2 {
        for number in 0..250 {
            let account = proofs.account(AccountId([number; 16]));
            let nonce = account.nonce(1000).unwrap();
            for jti in if turn == 0 { 0..3 } else { 3..4 } {
                let served = proof(WithToken, &format!("{jti}"), 1000, &nonce);
                let answer = ask(&account, WithToken, &served, 1000);
                // The second turn finds each device's cache as the first left it: full.
                let expected = if turn == 0 { Ok(1000) } else { Err(CacheFull) };
                assert_eq!(answer, expected, "{number} {jti}");
            }
        }
        assert_eq!(proofs.map().len(), 250);
    }
}
