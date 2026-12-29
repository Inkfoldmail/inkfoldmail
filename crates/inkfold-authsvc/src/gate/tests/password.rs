//! Password changes.

use super::fixture::Asked::{PasswordFinish, PasswordStart, UseAccess};
use super::fixture::*;
use super::login::{Change, NEW, OLD};
use super::*;

const NEEDED: Option<No> = Some((Refusal::PasswordLoginNeeded, true));

/// A vault with a password and a phone that has just logged in with it.
fn logged_in() -> (Vault, Pair) {
    let vault = Vault::with_password();
    let pair = vault.log_in_with(OLD, NOW);
    vault.log();
    (vault, pair)
}

fn caller(vault: &Vault, pair: &Pair, now: u64) -> Caller {
    good(vault.request(&pair.access_token, Purpose::NewPassword, now))
}

#[test]
fn after_a_change_the_new_password_works_and_no_token_counts_as_from_a_login() {
    let (vault, pair) = logged_in();
    vault.set_password(&pair.access_token, NEW, NOW);
    assert_eq!(vault.uses(&pair.access_token, NOW), None);
    let again = vault.request(&pair.access_token, Purpose::NewPassword, NOW);
    assert_eq!(refusal(again), NEEDED);
    vault.state().monotonic = 20;
    let pair = vault.log_in_with(NEW, NOW);
    assert_eq!(caller(&vault, &pair, NOW).origin(), Origin::Login);
}

#[test]
fn both_halves_get_the_time_of_the_second_step() {
    let (vault, pair) = logged_in();
    let start = caller(&vault, &pair, NOW + 5);
    let finish = caller(&vault, &pair, NOW + 6);
    // The time of the account has gone on since.
    assert_eq!(vault.gate.proofs.account(ALICE).time(NOW + 20), NOW + 20);
    vault.log();
    let _response = good(run(vault
        .gate
        .password_start(start, &Change::new(NEW).request)));
    // An odd first byte is never a valid ristretto255 point.
    let malformed = run(vault.gate.password_finish(finish, &[1; 192]));
    assert_eq!(refusal(malformed), Some((Refusal::Malformed, true)));
    let asked = [
        (PasswordStart, Some(NOW + 5)),
        (PasswordFinish, Some(NOW + 6)),
    ];
    assert_eq!(vault.log_with_times(), asked);
}

#[test]
fn a_second_start_waits_and_the_token_stays_good() {
    let (vault, pair) = logged_in();
    let start = |request: &[u8; 32]| {
        let caller = caller(&vault, &pair, NOW);
        refusal(run(vault.gate.password_start(caller, request)))
    };
    // A malformed one does not count.
    assert_eq!(start(&[1; 32]), Some((Refusal::Malformed, true)));
    assert_eq!(start(&Change::new(NEW).request), None);
    let wait = Some((Refusal::Wait(1), true));
    assert_eq!(start(&Change::new(NEW).request), wait);
    assert_eq!(vault.uses(&pair.access_token, NOW), None);
}

#[test]
fn inv_4_another_devices_change_ends_this_one() {
    // Before the last byte of the body, and between the second step and the work.
    for before_step_2 in [true, false] {
        let (vault, pair) = logged_in();
        let change = Change::new(NEW);
        let started = vault
            .gate
            .password_start(caller(&vault, &pair, NOW), &change.request);
        let response = good(run(started)).value;
        let upload = change.upload(&response);

        let token = &pair.access_token;
        let proof = vault.proof(Some(token), "/auth/password/finish", NOW);
        let step = good(vault.step_1(token, &proof, Purpose::NewPassword, NOW));
        let others: &[u8] = &[9; 192];
        let done = if before_step_2 {
            vault.state().change_record(others);
            refusal(vault.step_2(step, NOW))
        } else {
            let caller = good(vault.step_2(step, NOW));
            vault.state().change_record(others);
            refusal(run(vault.gate.password_finish(caller, &upload)))
        };
        assert_eq!(done, NEEDED);
        assert_eq!(vault.state().record.as_deref(), Some(others));
    }
}

#[test]
fn a_token_that_ends_before_the_work_changes_no_password() {
    let (vault, pair) = logged_in();
    let record = vault.state().record.clone();
    let (one, two) = (caller(&vault, &pair, NOW), caller(&vault, &pair, NOW));
    let token = TokenHash::of(&pair.access_token);
    vault.state().log_out(&token, NOW).unwrap();
    let invalid = Some((Refusal::InvalidToken, true));
    let started = run(vault.gate.password_start(one, &Change::new(NEW).request));
    assert_eq!(refusal(started), invalid);
    let finished = run(vault.gate.password_finish(two, &[1; 192]));
    assert_eq!(refusal(finished), invalid);
    assert_eq!(vault.state().record, record);
}

#[test]
fn a_token_from_a_refresh_is_refused_after_the_proof_and_is_no_use() {
    let (vault, pair) = logged_in();
    let newest = good(vault.refresh(&pair.refresh_token, NOW));
    let mut proof = vault.proof(Some(&newest.access_token), "/jmap", NOW);
    let send = |proof: &Proof| {
        refusal(vault.step_1(&newest.access_token, proof, Purpose::NewPassword, NOW))
    };
    proof.key = key_of(LAPTOP);
    assert_eq!(send(&proof), Some((Refusal::BadProof, false)));
    proof.key = key_of(PHONE);
    assert_eq!(send(&proof), NEEDED);
    assert!(!vault.log().contains(&UseAccess));
}

#[test]
fn inv_4_a_token_from_a_refresh_changes_no_password_whatever_the_caller_and_the_store_forget() {
    let (vault, pair) = logged_in();
    let newest = good(vault.refresh(&pair.refresh_token, NOW));
    let record = vault.state().record.clone();
    vault.state().forgets_the_origin = true;
    let caller = || good(vault.request(&newest.access_token, Purpose::Any, NOW));
    let (one, two) = (caller(), caller());
    vault.log();
    let started = run(vault.gate.password_start(one, &Change::new(NEW).request));
    assert_eq!(refusal(started), NEEDED);
    let upload = record.clone().unwrap().try_into().unwrap();
    assert_eq!(
        refusal(run(vault.gate.password_finish(two, &upload))),
        NEEDED
    );
    assert_eq!(vault.log(), []);
    assert_eq!(vault.state().record, record);
}
