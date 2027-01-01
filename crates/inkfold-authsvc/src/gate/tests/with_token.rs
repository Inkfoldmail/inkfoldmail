//! Requests with an access token: the two steps, what is a use, and row 15a.

use super::fixture::Asked::{FindAccess, LogOut, UseAccess};
use super::fixture::*;
use super::*;

const INVALID: Option<No> = Some((Refusal::InvalidToken, true));

/// The phone after a login and a refresh: the first pair, and the newest one, which nobody has used.
fn refreshed() -> (Vault, Pair, Pair) {
    let (vault, first) = Vault::logged_in();
    let newest = good(vault.refresh(&first.refresh_token, NOW));
    vault.log();
    (vault, first, newest)
}

fn first_step(vault: &Vault, token: &str, now: u64) -> FirstStep {
    let proof = vault.proof(Some(token), "/jmap", now);
    good(vault.step_1(token, &proof, Purpose::Any, now))
}

#[test]
fn a_good_request_gives_its_caller() {
    let (vault, pair) = Vault::logged_in();
    let caller = good(vault.request(&pair.access_token, Purpose::Any, NOW + 5));
    assert!(caller.account() == ALICE && caller.device() == PHONE);
    assert_eq!(
        (caller.role(), caller.origin()),
        (Role::Admin, Origin::Login)
    );
    let once = [(FindAccess, Some(NOW + 5)), (Asked::Device, None)];
    assert_eq!(vault.log_with_times(), [once, once].concat());
    assert_eq!(caller.key(), key_of(PHONE).verifying_key().to_bytes());

    // The text that `door::Caller` takes is never empty and never `install`.
    let text = String::from_utf8(inkfold_wire::write(&caller.account()).unwrap()).unwrap();
    assert_eq!(text, r#""01010101-0101-0101-0101-010101010101""#);
}

#[test]
fn a_first_step_names_the_account_and_a_token_from_a_refresh_says_so() {
    let (vault, _, newest) = refreshed();
    let step = first_step(&vault, &newest.access_token, NOW);
    assert_eq!(step.account(), ALICE);
    let caller = good(vault.request(&newest.access_token, Purpose::Any, NOW));
    assert_eq!(caller.origin(), Origin::Refresh);
}

#[test]
fn a_text_that_is_no_access_token_is_refused() {
    let (vault, pair) = Vault::logged_in();
    let invalid = Some((Refusal::InvalidToken, false));
    let longer = format!("{}A", *pair.access_token);
    for text in ["", &pair.access_token[1..], &longer] {
        assert_eq!(refusal(run(vault.gate.token(text, NOW))), invalid);
        assert_eq!(vault.log(), []);
    }
    let refresh = run(vault.gate.token(&pair.refresh_token, NOW));
    assert_eq!(refusal(refresh), invalid);
    assert_eq!(vault.log(), [FindAccess]);
}

#[test]
fn inv_4_a_replayed_request_is_refused_and_changes_nothing() {
    let (vault, _, newest) = refreshed();
    let token = &newest.access_token;
    let proof = vault.proof(Some(token), "/jmap", NOW);
    let first = good(vault.step_1(token, &proof, Purpose::Any, NOW));
    let _caller = good(vault.step_2(first, NOW));
    let stored = vault.stored();
    vault.log();
    let again = vault.step_1(token, &proof, Purpose::Any, NOW);
    assert_eq!(refusal(again), Some((Refusal::BadProof, false)));
    assert_eq!(vault.log(), [FindAccess, Asked::Device]);
    assert_eq!(vault.stored(), stored);
}

#[test]
fn inv_11_the_two_stores_must_name_one_account() {
    let (vault, pair) = Vault::logged_in();
    let step = first_step(&vault, &pair.access_token, NOW);
    let caller = good(vault.request(&pair.access_token, Purpose::Any, NOW));
    let proof = vault.proof(Some(&pair.access_token), "/jmap", NOW);
    vault.state().device(PHONE).account = BOB;
    let fault = |nonce| Some((Refusal::OurFault, nonce));
    let first = vault.step_1(&pair.access_token, &proof, Purpose::Any, NOW);
    assert_eq!(refusal(first), fault(false));
    assert_eq!(refusal(vault.step_2(step, NOW)), fault(true));
    assert_eq!(
        refusal(run(vault.gate.still_allowed(caller, NOW))),
        fault(true)
    );
    assert_eq!(vault.gate.proofs.account(BOB).time(0), 0);
}

#[test]
fn an_unknown_device_makes_no_proof_state() {
    let (vault, pair) = Vault::logged_in();
    vault.state().devices.clear();
    // Not with `Vault::proof`, which asks for a nonce and so makes the state.
    let gate = &vault.gate;
    let bad = Some((Refusal::BadProof, false));
    let token = good(run(gate.token(&pair.access_token, NOW)));
    let first = run(gate.first_step(token, b"", "POST", "", Purpose::Any, NOW));
    assert_eq!(refusal(first), bad);

    let url = url("/auth");
    let signed = signed("", &url);
    let refreshed = run(gate.refresh(PHONE, &pair.refresh_token, &signed, NOW));
    assert_eq!(refusal(refreshed), bad);
    for device in [PHONE, STRANGE] {
        let started = run(gate.login_start(device, &[0; 96], &signed, NOW));
        assert_eq!(refusal(started), bad);
        let finished = run(gate.login_finish(device, &[0; 64], &signed, NOW));
        assert_eq!(refusal(finished), bad);
    }
    assert_eq!(gate.proofs.states(), 0);
}

// SCR-064, test 7b.
#[test]
fn a_token_that_expires_while_the_body_arrives_is_refused() {
    for (end, answer) in [(899, None), (900, INVALID), (1000, INVALID)] {
        let (vault, pair) = Vault::logged_in();
        let step = first_step(&vault, &pair.access_token, NOW + 700);
        vault.log();
        assert_eq!(refusal(vault.step_2(step, NOW + end)), answer);
        assert_eq!(vault.log_with_times()[0], (FindAccess, Some(NOW + end)));
    }
}

#[test]
fn a_token_that_ends_while_the_body_arrives_is_refused_and_the_jti_stays_used() {
    type End = fn(&mut State, &TokenHash);
    let ends: [End; 2] = [
        |state, token| state.log_out(token, NOW).unwrap(),
        |state, _| drop(state.log_in(PHONE, NOW)),
    ];
    for end in ends {
        let (vault, pair) = Vault::logged_in();
        let proof = vault.proof(Some(&pair.access_token), "/jmap", NOW);
        let step = good(vault.step_1(&pair.access_token, &proof, Purpose::Any, NOW));
        end(&mut vault.state(), &TokenHash::of(&pair.access_token));
        assert_eq!(refusal(vault.step_2(step, NOW)), INVALID);

        let new = vault.state().log_in(PHONE, NOW).access_token;
        let mut replay = vault.proof(Some(&new), "/jmap", NOW);
        replay.jti = proof.jti;
        let replayed = vault.step_1(&new, &replay, Purpose::Any, NOW);
        assert_eq!(refusal(replayed), Some((Refusal::BadProof, false)));
    }
}

#[test]
fn inv_4_a_clock_set_back_wakes_no_dead_token() {
    let (vault, pair) = Vault::logged_in();
    let step = first_step(&vault, &pair.access_token, NOW);
    let caller = good(vault.request(&pair.access_token, Purpose::Any, NOW));
    // Another request of the account has seen this time.
    assert_eq!(vault.gate.proofs.account(ALICE).time(NOW + 900), NOW + 900);
    // By the clock the token lives, so row 6 finds it. By the account's time it does not.
    let proof = vault.proof(Some(&pair.access_token), "/jmap", NOW + 900);
    let first = vault.step_1(&pair.access_token, &proof, Purpose::Any, NOW);
    assert_eq!(refusal(first), INVALID);
    assert_eq!(refusal(vault.step_2(step, NOW)), INVALID);
    assert_eq!(refusal(run(vault.gate.still_allowed(caller, NOW))), INVALID);
}

#[test]
fn only_the_first_use_of_a_pair_is_stored_and_only_if_it_changes_something() {
    let (vault, first, newest) = refreshed();
    let replaced = TokenHash::of(&first.refresh_token).0;
    // An older pair's token: it works, and nothing becomes spent.
    assert_eq!(vault.uses(&first.access_token, NOW + 1), None);
    assert!(!vault.log().contains(&UseAccess));
    assert_eq!(vault.stored()[1], [replaced]);

    assert_eq!(vault.uses(&newest.access_token, NOW + 2), None);
    let last = vault.log_with_times().pop();
    assert_eq!(last, Some((UseAccess, Some(NOW + 2))));
    assert_eq!(vault.stored()[1..3], [vec![], vec![replaced]]);
    assert_eq!(vault.uses(&newest.access_token, NOW + 3), None);
    assert!(!vault.log().contains(&UseAccess));
}

#[test]
fn a_request_that_is_not_let_in_is_no_use() {
    type Try = fn(&Vault, &str);
    let tries: [(&str, Try); 5] = [
        ("a proof that fails", |vault, token| {
            let mut proof = vault.proof(Some(token), "/jmap", NOW);
            proof.key = key_of(LAPTOP);
            assert!(vault.step_1(token, &proof, Purpose::Any, NOW).is_err());
        }),
        ("another body", |vault, token| {
            let step = first_step(vault, token, NOW);
            assert!(run(vault.gate.second_step(step, &[0; 32], NOW)).is_err());
        }),
        ("suspended before", |vault, token| {
            vault.state().set_state(AccountState::Suspended);
            assert_eq!(vault.uses(token, NOW), Some((Refusal::Suspended, true)));
        }),
        ("suspended while the body arrives", |vault, token| {
            let step = first_step(vault, token, NOW);
            vault.state().set_state(AccountState::Suspended);
            let answer = refusal(vault.step_2(step, NOW));
            assert_eq!(answer, Some((Refusal::Suspended, true)));
        }),
        ("only the first step", |vault, token| {
            drop(first_step(vault, token, NOW));
        }),
    ];
    for (name, attempt) in tries {
        let (vault, first, newest) = refreshed();
        let stored = vault.stored();
        attempt(&vault, &newest.access_token);
        assert_eq!(vault.stored(), stored, "{name}");
        assert!(!vault.log().contains(&UseAccess), "{name}");
        // When the account is active again, its tokens work, the *replaced* one too.
        vault.state().set_state(AccountState::Active);
        assert_eq!(vault.uses(&first.access_token, NOW), None, "{name}");
        good(vault.refresh(&first.refresh_token, NOW));
    }
}

#[test]
fn row_15a_looks_everything_up_again_and_stores_nothing() {
    type Change = fn(&mut State, &TokenHash);
    const ALL: &[Asked] = &[FindAccess, Asked::Device];
    let changes: [(Change, Option<No>, &[Asked]); 7] = [
        (|_, _| {}, None, ALL),
        (
            |state, token| state.log_out(token, NOW).unwrap(),
            INVALID,
            &[FindAccess],
        ),
        (
            |state, _| drop(state.log_in(PHONE, NOW)),
            INVALID,
            &[FindAccess],
        ),
        (
            |state, _| state.device(PHONE).revoked = true,
            Some((Refusal::Revoked, true)),
            ALL,
        ),
        (
            |state, _| state.devices.clear(),
            Some((Refusal::BadProof, true)),
            ALL,
        ),
        (
            |state, _| state.set_state(AccountState::Suspended),
            Some((Refusal::Suspended, true)),
            ALL,
        ),
        (
            |state, _| state.set_state(AccountState::Deleted),
            Some((Refusal::Forbidden, true)),
            ALL,
        ),
    ];
    for (at, (change, answer, asked)) in changes.into_iter().enumerate() {
        let (vault, _, newest) = refreshed();
        let caller = good(vault.request(&newest.access_token, Purpose::Any, NOW));
        change(&mut vault.state(), &TokenHash::of(&newest.access_token));
        vault.log();
        let again = run(vault.gate.still_allowed(caller, NOW + 7));
        assert_eq!(refusal(again), answer, "{at}");
        assert_eq!(vault.log(), asked, "{at}");
    }
}

#[test]
fn row_15a_gives_the_caller_as_it_is_now() {
    let (vault, pair) = Vault::logged_in();
    let caller = good(vault.request(&pair.access_token, Purpose::Any, NOW));
    vault.state().device(PHONE).role = Role::Member;
    vault.state().change_record(b"another record");
    vault.log();
    let caller = good(run(vault.gate.still_allowed(caller, NOW + 7))).value;
    assert_eq!(
        (caller.role(), caller.origin()),
        (Role::Member, Origin::Refresh)
    );
    assert!(caller.account() == ALICE && caller.device() == PHONE);
    assert_eq!(vault.log_with_times()[0], (FindAccess, Some(NOW + 7)));
}

#[test]
fn a_logout_ends_every_token_with_the_time_of_the_second_step() {
    let (vault, first, newest) = refreshed();
    let caller = good(vault.request(&newest.access_token, Purpose::Any, NOW + 9));
    // The time of the account has gone on since.
    assert_eq!(vault.gate.proofs.account(ALICE).time(NOW + 20), NOW + 20);
    vault.log();
    let _done = good(run(vault.gate.log_out(caller)));
    assert_eq!(vault.log_with_times(), [(LogOut, Some(NOW + 9))]);
    // Only the *spent* one stays, and it is a late copy for 120 s.
    let [newest_one, replaced, spent, access] = vault.stored();
    assert!(newest_one.is_empty() && replaced.is_empty() && access.is_empty());
    assert_eq!(spent, [sha256(first.refresh_token.as_bytes())]);
    let late = Some((Refusal::InvalidToken, true));
    assert_eq!(refusal(vault.refresh(&first.refresh_token, NOW + 20)), late);

    // Two at once: the token has ended by then.
    let pair = vault.state().log_in(PHONE, NOW + 20);
    let caller = good(vault.request(&pair.access_token, Purpose::Any, NOW + 20));
    let token = TokenHash::of(&pair.access_token);
    vault.state().log_out(&token, NOW + 20).unwrap();
    assert_eq!(refusal(run(vault.gate.log_out(caller))), INVALID);
}

// SCR-064, decision 4: the fault of a connection that is used again with an unread answer.
#[test]
fn inv_11_no_answer_about_another_token_changes_who_the_caller_is() {
    for other in [BOBS, LAPTOP] {
        let (vault, pair) = Vault::logged_in();
        let step = first_step(&vault, &pair.access_token, NOW);
        let caller = good(vault.request(&pair.access_token, Purpose::Any, NOW));
        let others = vault.state().log_in(other, NOW).access_token;
        vault.state().mixes_up = Some(TokenHash::of(&others));
        // The proof was signed with another key than that device has.
        let bad = Some((Refusal::BadProof, true));
        assert_eq!(refusal(vault.step_2(step, NOW)), bad);
        let fault = Some((Refusal::OurFault, true));
        assert_eq!(refusal(run(vault.gate.still_allowed(caller, NOW))), fault);
    }
}

// Two devices may have one public key: nothing in `auth.sql` forbids it. Then the proof holds for both.
#[test]
fn inv_11_a_key_that_two_accounts_share_does_not_change_who_the_caller_is() {
    let (vault, pair) = Vault::logged_in();
    let step = first_step(&vault, &pair.access_token, NOW);
    vault.state().device(BOBS).key = key_of(PHONE).verifying_key().to_bytes();
    let bobs = vault.state().log_in(BOBS, NOW).access_token;
    vault.state().mixes_up = Some(TokenHash::of(&bobs));
    let answer = no(vault.step_2(step, NOW)).map(|caller| caller.account());
    assert!(
        answer == Err((Refusal::OurFault, true)),
        "Bob is the caller: {}",
        answer == Ok(BOB)
    );
}

#[test]
fn inv_4_a_store_that_ignores_the_time_wakes_no_dead_token() {
    for (end, answer) in [(899, None), (900, INVALID)] {
        let (vault, pair) = Vault::logged_in();
        vault.state().ignores_the_time = true;
        let step = first_step(&vault, &pair.access_token, NOW);
        let caller = good(vault.step_2(first_step(&vault, &pair.access_token, NOW), NOW));
        assert_eq!(refusal(vault.step_2(step, NOW + end)), answer);
        assert_eq!(
            refusal(run(vault.gate.still_allowed(caller, NOW + end))),
            answer
        );
    }
}

#[test]
fn inv_4_a_token_of_an_older_key_is_refused_with_the_new_one() {
    let (vault, pair) = Vault::logged_in();
    let mut proof = vault.proof(Some(&pair.access_token), "/jmap", NOW);
    proof.key = key_of(STRANGE);
    proof.named = key_of(STRANGE);
    vault.state().device(PHONE).key = key_of(STRANGE).verifying_key().to_bytes();
    let first = vault.step_1(&pair.access_token, &proof, Purpose::Any, NOW);
    assert_eq!(refusal(first), Some((Refusal::BadProof, false)));
}

#[test]
fn inv_11_a_device_that_changed_its_account_gives_no_caller() {
    let (vault, pair) = Vault::logged_in();
    let caller = good(vault.request(&pair.access_token, Purpose::Any, NOW));
    vault.state().move_device(PHONE, BOB);
    let again = run(vault.gate.still_allowed(caller, NOW));
    assert_eq!(refusal(again), Some((Refusal::OurFault, true)));
}

#[test]
fn a_caller_knows_the_end_of_its_token() {
    let (vault, pair) = Vault::logged_in();
    let proof = vault.proof(Some(&pair.access_token), "/jmap", NOW + 1);
    let token = good(run(vault.gate.token(&pair.access_token, NOW + 1)));
    assert_eq!(token.ends(), NOW + 900);
    let (text, url) = (proof.text(), url(proof.path));
    let step = vault
        .gate
        .first_step(token, text.as_bytes(), "POST", &url, Purpose::Any, NOW + 1);
    let caller = good(vault.step_2(good(run(step)).value, NOW + 5));
    assert_eq!(caller.ends(), NOW + 900);
    // Another end is stored by the time the gate looks again.
    let later = vault.state().log_in(PHONE, NOW + 6).access_token;
    vault.state().mixes_up = Some(TokenHash::of(&later));
    let again = good(run(vault.gate.still_allowed(caller, NOW + 7))).value;
    assert_eq!(again.ends(), NOW + 906);
}
