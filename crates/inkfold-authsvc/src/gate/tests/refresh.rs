//! Refreshes: lost answers, late copies and stolen tokens, through the gate.

use super::fixture::Asked::{FindRefresh, UseAccess};
use super::fixture::*;
use super::*;

const INVALID: Option<No> = Some((Refusal::InvalidToken, true));
const REUSED: Option<No> = Some((Refusal::Reused, true));
/// Refused before the proof.
const NEVER: Option<No> = Some((Refusal::InvalidToken, false));
const BAD: Option<No> = Some((Refusal::BadProof, false));

/// R1 was refreshed and the new pair used at [`NOW`], so R1 is *spent* since then.
fn spent() -> (Vault, Pair) {
    let (vault, first) = Vault::logged_in();
    let second = good(vault.refresh(&first.refresh_token, NOW));
    assert_eq!(vault.uses(&second.access_token, NOW), None);
    (vault, first)
}

#[test]
fn inv_4_a_lost_answer_is_harmless() {
    let (vault, first) = Vault::logged_in();
    let lost = good(vault.refresh(&first.refresh_token, NOW));
    let second = good(vault.refresh(&first.refresh_token, NOW + 5));
    assert_eq!(
        refusal(run(vault.gate.token(&lost.access_token, NOW + 5))),
        NEVER
    );
    assert_eq!(refusal(vault.refresh(&lost.refresh_token, NOW + 5)), NEVER);
    assert_eq!(vault.uses(&second.access_token, NOW + 5), None);
}

#[test]
fn a_refresh_is_judged_with_the_time_of_its_proof() {
    let (vault, first) = Vault::logged_in();
    // The account has seen a later time than the clock says.
    assert_eq!(vault.gate.proofs.account(ALICE).time(NOW + 30), NOW + 30);
    good(vault.refresh(&first.refresh_token, NOW));
    let asked = [
        (FindRefresh, Some(NOW)),
        (Asked::Device, None),
        (Asked::Refresh, Some(NOW + 30)),
    ];
    assert_eq!(vault.log_with_times(), asked);
}

#[test]
fn inv_4_a_replayed_refresh_is_refused() {
    let (vault, first) = Vault::logged_in();
    let proof = vault.proof(None, "/auth/refresh", NOW);
    let send = || vault.send_refresh(PHONE, &first.refresh_token, &proof, NOW);
    good(send());
    let stored = vault.stored();
    assert_eq!(refusal(send()), BAD);
    assert_eq!(vault.stored(), stored);
}

#[test]
fn inv_4_a_late_copy_of_an_honest_refresh_revokes_nobody() {
    for (late, answer) in [(0, INVALID), (120, INVALID), (121, REUSED)] {
        let (vault, first) = spent();
        let stored = vault.stored();
        let copy = vault.refresh(&first.refresh_token, NOW + late);
        assert_eq!(refusal(copy), answer, "{late}");
        assert_eq!(vault.stored(), stored);
    }
}

#[test]
fn inv_4_a_stolen_token_without_the_device_key_does_nothing() {
    for later in [0, 60, 121] {
        let (vault, first) = spent();
        let now = NOW + later;
        let laptops = vault.state().log_in(LAPTOP, now).refresh_token;
        let stored = vault.stored();
        vault.log();
        let right = vault.proof(None, "/auth/refresh", now);
        let mut strange = right.clone();
        strange.key = key_of(STRANGE);
        strange.named = key_of(STRANGE);
        let mut forged = right.clone();
        forged.key = key_of(STRANGE);
        let mut other_url = right;
        other_url.path = "/auth/login/start";
        for proof in [strange, forged, other_url] {
            let sent = vault.send_refresh(PHONE, &first.refresh_token, &proof, now);
            assert_eq!(refusal(sent), BAD);
        }
        let url = url("/auth/refresh");
        let none = Signed {
            proof: None,
            ..signed("", &url)
        };
        let sent = run(vault.gate.refresh(PHONE, &first.refresh_token, &none, now));
        assert_eq!(refusal(sent), BAD);

        // Another device of the member has a good key, and neither may send the other's token.
        let proof = vault.proof_of(LAPTOP, None, "/auth/refresh", now);
        let sent = vault.send_refresh(LAPTOP, &first.refresh_token, &proof, now);
        assert_eq!(refusal(sent), NEVER);
        assert_eq!(refusal(vault.refresh(&laptops, now)), NEVER);

        assert!(!vault.log().contains(&Asked::Refresh));
        assert_eq!(vault.stored(), stored);
    }
}

#[test]
fn a_text_that_is_no_refresh_token_is_refused() {
    let (vault, pair) = Vault::logged_in();
    let longer = format!("{}A", *pair.refresh_token);
    for text in ["", &pair.refresh_token[1..], &longer] {
        assert_eq!(refusal(vault.refresh(text, NOW)), NEVER);
        assert_eq!(vault.log(), []);
    }
    assert_eq!(refusal(vault.refresh(&pair.access_token, NOW)), NEVER);
    assert_eq!(vault.log(), [FindRefresh]);
}

#[test]
fn a_thief_with_the_device_key_who_comes_second_is_noticed() {
    for by_access in [true, false] {
        let (vault, first) = Vault::logged_in();
        let second = good(vault.refresh(&first.refresh_token, NOW));
        if by_access {
            assert_eq!(vault.uses(&second.access_token, NOW), None);
        } else {
            good(vault.refresh(&second.refresh_token, NOW));
        }
        let stolen = |later| refusal(vault.refresh(&first.refresh_token, NOW + later));
        assert_eq!(stolen(120), INVALID);
        assert_eq!(stolen(121), REUSED);
        // A verdict and not a deed: until the caller has revoked, the next try gets it again.
        assert_eq!(stolen(122), REUSED);
        vault.state().device(PHONE).revoked = true;
        assert_eq!(stolen(123), Some((Refusal::Revoked, false)));
    }
}

#[test]
fn a_thief_with_the_device_key_who_comes_first_is_noticed() {
    let (vault, first) = Vault::logged_in();
    let devices = good(vault.refresh(&first.refresh_token, NOW));
    let thiefs = good(vault.refresh(&first.refresh_token, NOW));
    assert_eq!(vault.uses(&thiefs.access_token, NOW), None);
    assert_eq!(
        refusal(run(vault.gate.token(&devices.access_token, NOW))),
        NEVER
    );
    assert_eq!(refusal(vault.refresh(&devices.refresh_token, NOW)), NEVER);
    let kept = |later| refusal(vault.refresh(&first.refresh_token, NOW + later));
    assert_eq!(kept(120), INVALID);
    assert_eq!(kept(121), REUSED);
}

// SCR-064, test 7a.
#[test]
fn inv_4_a_clock_set_back_makes_no_late_copy_a_reuse() {
    let (vault, first) = Vault::logged_in();
    assert_eq!(vault.uses(&first.access_token, NOW), None);
    // Two copies of a refresh; one is slow.
    let slow = vault.proof(None, "/auth/refresh", NOW + 5);
    let second = good(vault.refresh(&first.refresh_token, NOW + 5));
    // The clock is 130 s back while the new pair is used for the first time.
    let proof = vault.proof(Some(&second.access_token), "/jmap", NOW + 5);
    let back = NOW + 10 - 130;
    let step = good(vault.step_1(&second.access_token, &proof, Purpose::Any, back));
    let _caller = good(vault.step_2(step, back));
    let last = vault.log_with_times().pop();
    assert_eq!(last, Some((UseAccess, Some(NOW + 5))));
    let copy = vault.send_refresh(PHONE, &first.refresh_token, &slow, NOW + 20);
    assert_eq!(refusal(copy), INVALID);
}

#[test]
fn of_two_events_at_once_the_stored_state_decides() {
    type Other = fn(&mut State, &Pair);
    let cases: [(&str, Other, Option<No>); 4] = [
        (
            "the same refresh",
            |state, pair| {
                let token = TokenHash::of(&pair.refresh_token);
                let refreshed = state.refresh(PHONE, &token, NOW);
                assert!(matches!(refreshed, Refreshed::Pair(_)));
            },
            None,
        ),
        (
            "the same refresh, and its pair is used",
            |state, pair| spend(state, pair, NOW),
            INVALID,
        ),
        // It cannot be so long ago in truth. The answer is that of the stored state all the same.
        (
            "the same, long ago",
            |state, pair| spend(state, pair, NOW - 121),
            REUSED,
        ),
        (
            "a login",
            |state, _| drop(state.log_in(PHONE, NOW)),
            INVALID,
        ),
    ];
    for (name, other, answer) in cases {
        let (vault, first) = Vault::logged_in();
        let token = first.refresh_token.clone();
        let change = move |state: &mut State| other(state, &first);
        vault.state().before = Some((Asked::Refresh, Box::new(change)));
        assert_eq!(refusal(vault.refresh(&token, NOW)), answer, "{name}");
        assert_eq!(vault.stored()[0].len(), 1, "{name}");
    }
}

fn spend(state: &mut State, pair: &Pair, now: u64) {
    let token = TokenHash::of(&pair.refresh_token);
    let Refreshed::Pair(next) = state.refresh(PHONE, &token, now) else {
        panic!("no pair")
    };
    let access = TokenHash::of(&next.access_token);
    state.use_access(&access, now).unwrap();
}

#[test]
fn a_refresh_that_must_wait_is_a_use() {
    let (vault, mut pair) = Vault::logged_in();
    for _ in 1..RULES.max_access {
        pair = good(vault.refresh(&pair.refresh_token, NOW));
    }
    let [newest, replaced, spent, _] = vault.stored();
    let send = |now| refusal(vault.refresh(&pair.refresh_token, now));
    assert_eq!(send(NOW), Some((Refusal::Wait(900), true)));
    let after = vault.stored();
    assert_eq!((&after[0], &after[1]), (&newest, &vec![]));
    assert_eq!(after[2], [spent, replaced].concat());
    assert_eq!(send(NOW + 899), Some((Refusal::Wait(1), true)));
    assert_eq!(send(NOW + 900), None);
}

#[test]
fn a_suspension_ends_no_token_and_hides_no_reuse() {
    let (vault, first) = spent();
    let stored = vault.stored();
    vault.state().set_state(AccountState::Suspended);
    let sent = |later| refusal(vault.refresh(&first.refresh_token, NOW + later));
    assert_eq!(sent(120), INVALID);
    assert_eq!(sent(121), REUSED);
    assert_eq!(vault.stored(), stored);

    let (vault, first) = Vault::logged_in();
    vault.state().set_state(AccountState::Suspended);
    let sent = || refusal(vault.refresh(&first.refresh_token, NOW));
    assert_eq!(sent(), Some((Refusal::Suspended, true)));
    vault.state().set_state(AccountState::Active);
    assert_eq!(sent(), None);
}

#[test]
fn a_body_that_is_not_the_signed_one_changes_nothing_and_uses_the_jti() {
    let (vault, first) = Vault::logged_in();
    let mut proof = vault.proof(None, "/auth/refresh", NOW);
    proof.body = b"another".to_vec();
    let stored = vault.stored();
    let send = |proof: &Proof| refusal(vault.send_refresh(PHONE, &first.refresh_token, proof, NOW));
    assert_eq!(send(&proof), Some((Refusal::BadProof, true)));
    assert_eq!(vault.stored(), stored);
    proof.body = BODY.to_vec();
    assert_eq!(send(&proof), BAD);
}

// The clock is behind the account's time in both.
#[test]
fn inv_4_an_expired_spent_token_revokes_nobody_while_the_clock_is_behind() {
    let (vault, first) = spent();
    let end = NOW + RULES.refresh_seconds;
    let stored = vault.stored();
    let proof = vault.proof(None, "/auth/refresh", end + 10);
    let sent = vault.send_refresh(PHONE, &first.refresh_token, &proof, end - 10);
    assert_eq!(refusal(sent), INVALID);
    assert_eq!(vault.stored(), stored);
}

#[test]
fn a_reuse_is_noticed_while_the_clock_is_behind() {
    for state in [AccountState::Active, AccountState::Suspended] {
        let (vault, first) = spent();
        vault.state().set_state(state);
        let proof = vault.proof(None, "/auth/refresh", NOW + 200);
        let sent = vault.send_refresh(PHONE, &first.refresh_token, &proof, NOW + 100);
        assert_eq!(refusal(sent), REUSED);
    }
}

#[test]
fn inv_4_a_spent_token_never_gives_a_pair_to_a_suspended_account() {
    type Event = fn(&mut State, &Pair, u64);
    // What can come between the find and the refresh.
    let events: [Event; 6] = [
        |_, _, _| {},
        |state, _, now| drop(state.log_in(PHONE, now)),
        |state, newest, now| {
            drop(state.refresh(PHONE, &TokenHash::of(&newest.refresh_token), now));
        },
        |state, newest, now| spend(state, newest, now),
        |state, newest, now| {
            state
                .log_out(&TokenHash::of(&newest.access_token), now)
                .unwrap();
        },
        |state, _, _| state.change_record(b"another record"),
    ];
    let end = RULES.refresh_seconds;
    for event in events {
        for (clock, time) in [(0, 0), (0, 121), (121, 121), (0, end), (end - 1, end + 9)] {
            let (vault, first) = Vault::logged_in();
            let newest = good(vault.refresh(&first.refresh_token, NOW));
            assert_eq!(vault.uses(&newest.access_token, NOW), None);
            vault.state().set_state(AccountState::Suspended);
            let proof = vault.proof(None, "/auth/refresh", NOW + time);
            let change = move |state: &mut State| event(state, &newest, NOW);
            vault.state().before = Some((Asked::Refresh, Box::new(change)));
            let sent = vault.send_refresh(PHONE, &first.refresh_token, &proof, NOW + clock);
            let answer = refusal(sent);
            assert!(answer == INVALID || answer == REUSED, "{answer:?}");
            assert!(vault.state().before.is_none());
        }
    }
}

/// The thief's order of SCR-091: refresh, use, logout. The device comes back 121 s later.
#[test]
fn inv_4_a_theft_before_a_logout_is_still_reused() {
    for (late, answer) in [(120, INVALID), (121, REUSED)] {
        let (vault, first) = Vault::logged_in();
        let thiefs = good(vault.refresh(&first.refresh_token, NOW));
        let caller = good(vault.request(&thiefs.access_token, Purpose::Any, NOW));
        let _done = good(run(vault.gate.log_out(caller)));
        let sent = vault.refresh(&first.refresh_token, NOW + late);
        assert_eq!(refusal(sent), answer, "{late}");
    }
}

/// The gate's row 14 spends the replaced token first; the logout spends it itself all the same
/// (`tokens::tests::rules`).
#[test]
fn inv_4_a_logout_alone_spends_the_replaced_token() {
    let (vault, first) = Vault::logged_in();
    let second = good(vault.refresh(&first.refresh_token, NOW));
    let caller = good(vault.request(&second.access_token, Purpose::Any, NOW));
    let _done = good(run(vault.gate.log_out(caller)));
    let [newest, replaced, spent, access] = vault.stored();
    assert!(newest.is_empty() && replaced.is_empty() && access.is_empty());
    assert_eq!(spent, [sha256(first.refresh_token.as_bytes())]);
}
