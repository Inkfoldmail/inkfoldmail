//! What holds for every call: failures of the stores, the closed lists, and what can be printed.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::marker::PhantomData;

use super::fixture::Asked::{
    FindAccess, FindRefresh, LogOut, LoginFinish, LoginStart, PasswordFinish, PasswordStart,
    UseAccess,
};
use super::fixture::*;
use super::*;

/// One call of the gate, made ready to run up to a question that fails.
#[derive(Clone, Copy, Debug)]
enum Run {
    Token,
    FirstStep,
    SecondStep,
    StillAllowed,
    LogOut,
    PasswordStart,
    PasswordFinish,
    Refresh,
    LoginStart,
    LoginFinish,
}

fn fail(call: Run, asked: Asked, failure: Failure) -> Option<No> {
    let (vault, first) = Vault::logged_in();
    // A pair that nobody has used, so that its use is stored.
    let newest = good(vault.refresh(&first.refresh_token, NOW));
    // A new password needs a token from a login.
    let access = match call {
        Run::PasswordStart | Run::PasswordFinish => &first.access_token,
        _ => &newest.access_token,
    };
    let gate = &vault.gate;
    let proof = vault.proof(Some(access), "/jmap", NOW);
    let break_it = || vault.state().fails = Some((asked, failure));
    let caller = || {
        let caller = good(vault.request(access, Purpose::Any, NOW));
        break_it();
        caller
    };
    let path = match call {
        Run::Refresh => "/auth/refresh",
        Run::LoginStart => "/auth/login/start",
        _ => "/auth/login/finish",
    };
    let (text, url) = (vault.proof(None, path, NOW).text(), url(path));
    let signed = signed(&text, &url);
    match call {
        Run::Token | Run::FirstStep => {
            break_it();
            refusal(vault.step_1(access, &proof, Purpose::Any, NOW))
        }
        Run::SecondStep => {
            let step = good(vault.step_1(access, &proof, Purpose::Any, NOW));
            break_it();
            refusal(vault.step_2(step, NOW))
        }
        Run::StillAllowed => refusal(run(gate.still_allowed(caller(), NOW))),
        Run::LogOut => refusal(run(gate.log_out(caller()))),
        Run::PasswordStart => refusal(run(gate.password_start(caller(), &[0; 32]))),
        Run::PasswordFinish => refusal(run(gate.password_finish(caller(), &[0; 192]))),
        Run::Refresh => {
            break_it();
            refusal(run(gate.refresh(
                PHONE,
                &newest.refresh_token,
                &signed,
                NOW,
            )))
        }
        Run::LoginStart => {
            break_it();
            refusal(run(gate.login_start(PHONE, &[0; 96], &signed, NOW)))
        }
        Run::LoginFinish => {
            break_it();
            refusal(run(gate.login_finish(PHONE, &[0; 64], &signed, NOW)))
        }
    }
}

#[test]
fn inv_4_a_store_that_fails_lets_nobody_in() {
    // Every question of every call, and whether step 1 had passed by then, so that the answer has a nonce.
    let questions = [
        (Run::Token, FindAccess, false),
        (Run::FirstStep, Asked::Device, false),
        (Run::SecondStep, FindAccess, true),
        (Run::SecondStep, Asked::Device, true),
        (Run::SecondStep, UseAccess, true),
        (Run::StillAllowed, FindAccess, true),
        (Run::StillAllowed, Asked::Device, true),
        (Run::LogOut, LogOut, true),
        (Run::PasswordStart, PasswordStart, true),
        (Run::PasswordFinish, PasswordFinish, true),
        (Run::Refresh, FindRefresh, false),
        (Run::Refresh, Asked::Device, false),
        (Run::Refresh, Asked::Refresh, true),
        (Run::LoginStart, Asked::Device, false),
        (Run::LoginStart, LoginStart, true),
        (Run::LoginFinish, Asked::Device, false),
        (Run::LoginFinish, LoginFinish, true),
    ];
    for (call, asked, nonce) in questions {
        for (failure, answer) in [
            (Failure::Away, Refusal::Away),
            (Failure::OurFault, Refusal::OurFault),
        ] {
            let refused = fail(call, asked, failure);
            assert_eq!(refused, Some((answer, nonce)), "{call:?} {asked:?}");
        }
    }
}

/// The answer of SCR-060, decision 3, to each refusal. No wildcard: a new one must be given its answer here.
fn answer(refusal: Refusal) -> (u16, &'static str) {
    match refusal {
        Refusal::InvalidToken => (401, "invalid_token"),
        Refusal::BadProof => (401, "invalid_dpop_proof"),
        Refusal::FreshNonce => (401, "use_dpop_nonce"),
        Refusal::Revoked => (403, "deviceRevoked"),
        Refusal::Reused => (403, "deviceRevoked, once the revocation is stored"),
        Refusal::Suspended => (403, "accountSuspended"),
        Refusal::Forbidden => (403, "forbidden"),
        Refusal::PasswordLoginNeeded => (403, "passwordLoginNeeded"),
        Refusal::LoginFailed => (403, "loginFailed"),
        Refusal::Malformed => (400, "notRequest"),
        Refusal::Wait(_) => (429, "rateLimit"),
        Refusal::Away => (503, "serverUnavailable"),
        Refusal::OurFault => (500, "serverFail"),
    }
}

#[test]
fn every_refusal_has_an_answer_of_its_own() {
    let all = [
        Refusal::InvalidToken,
        Refusal::BadProof,
        Refusal::FreshNonce,
        Refusal::Revoked,
        Refusal::Reused,
        Refusal::Suspended,
        Refusal::Forbidden,
        Refusal::PasswordLoginNeeded,
        Refusal::LoginFailed,
        Refusal::Malformed,
        Refusal::Wait(1),
        Refusal::Away,
        Refusal::OurFault,
    ];
    let answers: BTreeSet<_> = all.into_iter().map(answer).collect();
    assert_eq!(answers.len(), all.len());
}

#[test]
fn each_refusal_of_a_proof_has_its_class() {
    use dpop::Refusal as Proof;
    let bad = [
        Proof::UnknownDevice,
        Proof::TooLarge,
        Proof::CompactForm,
        Proof::HeaderJson,
        Proof::HeaderShape,
        Proof::Type,
        Proof::Algorithm,
        Proof::KeyForm,
        Proof::OtherKey,
        Proof::TokenKey,
        Proof::Signature,
        Proof::ClaimsJson,
        Proof::ClaimsShape,
        Proof::Method,
        Proof::Url,
        Proof::TokenHash,
        Proof::TooOld,
        Proof::TooFarAhead,
        Proof::Jti,
        Proof::Replay,
        Proof::Body,
    ];
    for refusal in bad {
        assert_eq!(Refusal::from(refusal), Refusal::BadProof, "{refusal:?}");
    }
    assert_eq!(Refusal::from(Proof::RevokedDevice), Refusal::Revoked);
    assert_eq!(Refusal::from(Proof::FreshNonce), Refusal::FreshNonce);
    assert_eq!(Refusal::from(Proof::CacheFull), Refusal::FreshNonce);
}

#[test]
fn a_proof_without_a_token_may_have_12_items() {
    let vault = Vault::new();
    let account = vault.gate.proofs.account(ALICE);
    let standing = Standing::Registered(key_of(PHONE).verifying_key().to_bytes());
    let url = url("/auth/refresh");
    let request = RequestWithoutToken {
        method: "POST",
        url: &url,
    };
    let too_large = dpop::Error::Refused(dpop::Refusal::TooLarge);
    // `ath` would be the thirteenth.
    for (ath, answer) in [(None, None), (Some("token"), Some(too_large))] {
        let proof = vault.proof(ath, "/auth/refresh", NOW).text();
        let mut budget = WITHOUT_TOKEN;
        let checked =
            account.check_without_token(proof.as_bytes(), &mut budget, standing, &request, NOW);
        assert_eq!(checked.err(), answer);
    }
}

#[test]
fn a_full_cache_asks_for_a_fresh_nonce() {
    let (mut vault, pair) = Vault::logged_in();
    let settings = Settings {
        max_entries: 0,
        limits: dpop::Limits::new(60, 60, 64).unwrap(),
        nonce_seconds: 300,
    };
    vault.gate = Gate::new(vault.store.clone(), vault.store.clone(), settings);
    let fresh = Some((Refusal::FreshNonce, true));
    assert_eq!(vault.uses(&pair.access_token, NOW), fresh);
    assert_eq!(refusal(vault.refresh(&pair.refresh_token, NOW)), fresh);
}

#[test]
fn the_nonce_of_a_refusal_lets_the_client_in() {
    let (vault, pair) = Vault::logged_in();
    let mut proof = vault.proof(Some(&pair.access_token), "/jmap", NOW);
    proof.nonce = None;
    let first = vault.step_1(&pair.access_token, &proof, Purpose::Any, NOW);
    let nonce = first.err().and_then(|refused| refused.nonce).unwrap();
    proof.nonce = Some(nonce.as_str().to_owned());
    let _step = good(vault.step_1(&pair.access_token, &proof, Purpose::Any, NOW));
}

/// Picks `true` for a type with `Debug`, and falls back to the trait's `false` for one without.
struct Probe<T>(PhantomData<T>);

impl<T: Debug> Probe<T> {
    const HAS_DEBUG: bool = true;
}

trait WithoutDebug {
    const HAS_DEBUG: bool = false;
}

impl<T> WithoutDebug for Probe<T> {}

#[test]
fn inv_7_nothing_that_holds_a_hash_an_id_or_a_nonce_can_be_printed() {
    let printable = [
        Probe::<Token>::HAS_DEBUG,
        Probe::<FirstStep>::HAS_DEBUG,
        Probe::<Caller>::HAS_DEBUG,
        Probe::<Access>::HAS_DEBUG,
        Probe::<Device>::HAS_DEBUG,
        Probe::<Refused>::HAS_DEBUG,
        Probe::<Answer<()>>::HAS_DEBUG,
        Probe::<Signed<'_>>::HAS_DEBUG,
        Probe::<Gate<Store, Store>>::HAS_DEBUG,
        !Probe::<Refusal>::HAS_DEBUG,
    ];
    assert_eq!(printable, [false; 10]);
}
