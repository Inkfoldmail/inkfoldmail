//! The rows of the tables: each by itself, and each with every later one that can occur together with it. The
//! earlier one gives the answer, and nothing behind it is asked or changed.

use super::Refusal::{
    BadProof, Forbidden, FreshNonce, InvalidToken, Malformed, OurFault, PasswordLoginNeeded,
    Reused, Revoked, Wait,
};
use super::fixture::Asked::{FindAccess, FindRefresh, LoginFinish, LoginStart, UseAccess};
use super::fixture::*;
use super::*;

/// One request before it is sent.
struct Sent {
    vault: Vault,
    token: String,
    proof: Proof,
    has_proof: bool,
    purpose: Purpose,
    /// For row 14: what the first step gave, and the body that arrives.
    step: Option<FirstStep>,
    body: &'static [u8],
}

struct Row {
    name: &'static str,
    spoil: fn(&mut Sent),
    answer: No,
    asked: &'static [Asked],
}

fn row(name: &'static str, spoil: fn(&mut Sent), answer: No, asked: &'static [Asked]) -> Row {
    Row {
        name,
        spoil,
        answer,
        asked,
    }
}

/// Runs each row alone and before each later one. Rows of one group exclude each other.
fn in_order(groups: &[Vec<Row>], make: fn() -> Sent, send: fn(&mut Sent) -> Option<No>) {
    let check = |first: &Row, later: Option<&Row>| {
        let mut sent = make();
        // The later one first: some rows spoil what an earlier one replaces.
        if let Some(later) = later {
            (later.spoil)(&mut sent);
        }
        (first.spoil)(&mut sent);
        let stored = sent.vault.stored();
        sent.vault.log();
        let name = format!("{} before {:?}", first.name, later.map(|row| row.name));
        assert_eq!(send(&mut sent), Some(first.answer), "{name}");
        assert_eq!(sent.vault.log(), first.asked, "{name}");
        // A row that lets the last question through is the answer to it.
        if !matches!(first.asked.last(), Some(UseAccess | Asked::Refresh)) {
            assert_eq!(sent.vault.stored(), stored, "{name}");
        }
    };
    for (at, group) in groups.iter().enumerate() {
        for first in group {
            check(first, None);
            for later in groups[at + 1..].iter().flatten() {
                check(first, Some(later));
            }
        }
    }
}

fn revoke(sent: &mut Sent) {
    sent.vault.state().device(PHONE).revoked = true;
}

fn unknown_device(sent: &mut Sent) {
    sent.vault.state().devices.remove(&PHONE);
}

fn damaged_key(sent: &mut Sent) {
    // The neutral point: it is weak.
    let mut weak = [0; 32];
    weak[0] = 1;
    // Without a device there is no key to damage.
    if let Some(device) = sent.vault.state().devices.get_mut(&PHONE) {
        device.key = weak;
    }
}

fn wrong_signature(sent: &mut Sent) {
    sent.proof.key = key_of(LAPTOP);
}

fn no_nonce(sent: &mut Sent) {
    sent.proof.nonce = None;
}

fn state(sent: &Sent, state: AccountState) {
    if let Some(device) = sent.vault.state().devices.get_mut(&PHONE) {
        device.state = state;
    }
}

fn proof_rows(asked: &'static [Asked]) -> Vec<Row> {
    vec![
        row("a revoked device", revoke, (Revoked, false), asked),
        row(
            "an unknown device",
            unknown_device,
            (BadProof, false),
            asked,
        ),
        row("a damaged key", damaged_key, (OurFault, false), asked),
        row(
            "a wrong signature",
            wrong_signature,
            (BadProof, false),
            asked,
        ),
        row("no nonce", no_nonce, (FreshNonce, true), asked),
    ]
}

fn state_rows(asked: &'static [Asked]) -> Vec<Row> {
    use AccountState::{Deleted, Invited, Offboarding};
    vec![
        row(
            "suspended",
            |s| state(s, AccountState::Suspended),
            (Refusal::Suspended, true),
            asked,
        ),
        row("invited", |s| state(s, Invited), (Forbidden, true), asked),
        row(
            "offboarding",
            |s| state(s, Offboarding),
            (Forbidden, true),
            asked,
        ),
        row("deleted", |s| state(s, Deleted), (Forbidden, true), asked),
    ]
}

/// A pair from a refresh whose *replaced* token is still there: its use would be the first.
fn with_token() -> Sent {
    let (vault, first) = Vault::logged_in();
    let pair = good(vault.refresh(&first.refresh_token, NOW));
    let proof = vault.proof(Some(&pair.access_token), "/jmap", NOW);
    Sent {
        vault,
        token: pair.access_token.to_string(),
        proof,
        has_proof: true,
        purpose: Purpose::Any,
        step: None,
        body: BODY,
    }
}

#[test]
fn rows_6_8_and_9_in_order() {
    const FOUND: &[Asked] = &[FindAccess, Asked::Device];
    let rows = [
        vec![row(
            "an unknown token",
            |s| s.token = "x".repeat(43),
            (InvalidToken, false),
            &[FindAccess],
        )],
        vec![row(
            "the device of another account",
            |s| {
                if let Some(device) = s.vault.state().devices.get_mut(&PHONE) {
                    device.account = BOB;
                }
            },
            (OurFault, false),
            FOUND,
        )],
        proof_rows(FOUND),
        vec![row(
            "the token has ended by the account's time",
            |s| {
                let _later = s.vault.gate.proofs.account(ALICE).time(NOW + 900);
                s.proof.iat = NOW + 900;
            },
            (InvalidToken, true),
            FOUND,
        )],
        state_rows(FOUND),
        vec![row(
            "a token from a refresh",
            |s| s.purpose = Purpose::NewPassword,
            (PasswordLoginNeeded, true),
            FOUND,
        )],
    ];
    in_order(&rows, with_token, |s| {
        refusal(s.vault.step_1(&s.token, &s.proof, s.purpose, NOW))
    });
}

#[test]
fn row_14_in_order() {
    const FOUND: &[Asked] = &[FindAccess, Asked::Device];
    let rows = [
        vec![row(
            "a logout",
            |s| {
                let token = TokenHash::of(&s.token);
                s.vault.state().log_out(&token, NOW).unwrap();
            },
            (InvalidToken, true),
            &[FindAccess],
        )],
        vec![
            row("a revoked device", revoke, (Revoked, true), FOUND),
            row("an unknown device", unknown_device, (BadProof, true), FOUND),
            row("another key", damaged_key, (BadProof, true), FOUND),
            row("another body", |s| s.body = b"[]", (BadProof, true), FOUND),
        ],
        state_rows(FOUND),
        vec![row(
            "the token ends before its use is stored",
            |s| {
                let change = |state: &mut State| drop(state.log_in(PHONE, NOW));
                s.vault.state().before = Some((UseAccess, Box::new(change)));
            },
            (InvalidToken, true),
            &[FindAccess, Asked::Device, UseAccess],
        )],
    ];
    in_order(&rows, step_1_passed, |s| {
        let step = s.step.take().unwrap();
        refusal(run(s.vault.gate.second_step(step, &sha256(s.body), NOW)))
    });
}

/// What a row spoils then happens while the body arrives.
fn step_1_passed() -> Sent {
    let mut sent = with_token();
    let step = sent
        .vault
        .step_1(&sent.token, &sent.proof, Purpose::Any, NOW);
    sent.step = Some(good(step));
    sent
}

fn no_proof() -> Row {
    row("no proof", |s| s.has_proof = false, (BadProof, false), &[])
}

/// A device with 32 live access tokens and the newest refresh token.
fn refresh() -> Sent {
    let (vault, mut pair) = Vault::logged_in();
    for _ in 1..RULES.max_access {
        pair = good(vault.refresh(&pair.refresh_token, NOW));
    }
    let proof = vault.proof(None, "/auth/refresh", NOW);
    Sent {
        token: pair.refresh_token.to_string(),
        proof,
        has_proof: true,
        purpose: Purpose::Any,
        step: None,
        body: BODY,
        vault,
    }
}

/// The token of a row is *spent* since `ago` seconds.
fn spend(sent: &mut Sent, ago: u64) {
    let mut state = sent.vault.state();
    // A new login, so that there is room for more access tokens.
    let one = state.log_in(PHONE, NOW - ago);
    let Refreshed::Pair(two) = state.refresh(PHONE, &TokenHash::of(&one.refresh_token), NOW - ago)
    else {
        panic!("no pair")
    };
    let access = TokenHash::of(&two.access_token);
    state.use_access(&access, NOW - ago).unwrap();
    sent.token = one.refresh_token.to_string();
}

#[test]
fn a_refresh_in_order() {
    const FOUND: &[Asked] = &[FindRefresh, Asked::Device];
    let rows = [
        vec![row(
            "an unknown token",
            |s| s.token = "x".repeat(43),
            (InvalidToken, false),
            &[FindRefresh],
        )],
        vec![Row {
            asked: &[FindRefresh],
            ..no_proof()
        }],
        proof_rows(FOUND),
        vec![
            row(
                "a late copy",
                |s| spend(s, 120),
                (InvalidToken, true),
                FOUND,
            ),
            row("a reuse", |s| spend(s, 121), (Reused, true), FOUND),
        ],
        state_rows(FOUND),
        vec![row(
            "too many live access tokens",
            |_| {},
            (Wait(900), true),
            &[FindRefresh, Asked::Device, Asked::Refresh],
        )],
    ];
    in_order(&rows, refresh, |s| {
        let (text, url) = (s.proof.text(), url("/auth/refresh"));
        let signed = Signed {
            proof: s.has_proof.then_some(text.as_bytes()),
            ..signed(&text, &url)
        };
        refusal(run(s.vault.gate.refresh(PHONE, &s.token, &signed, NOW)))
    });
}

/// The rows of a proof at a login: only a fresh nonce is told apart, and only to who has the key.
fn login_rows(malformed: Vec<Row>) -> Vec<Vec<Row>> {
    const FOUND: &[Asked] = &[Asked::Device];
    let mut proof = proof_rows(FOUND);
    for row in &mut proof {
        if row.answer != (FreshNonce, true) {
            row.answer = (BadProof, false);
        }
    }
    vec![vec![no_proof()], proof, state_rows(FOUND), malformed]
}

fn login(path: &'static str) -> Sent {
    let vault = Vault::new();
    let proof = vault.proof(None, path, NOW);
    Sent {
        vault,
        token: String::new(),
        proof,
        has_proof: true,
        purpose: Purpose::Any,
        step: None,
        body: BODY,
    }
}

#[test]
fn a_login_start_in_order() {
    let malformed = row(
        "a malformed KE1",
        |_| {},
        (Malformed, true),
        &[Asked::Device, LoginStart],
    );
    in_order(
        &login_rows(vec![malformed]),
        || login("/auth/login/start"),
        |s| {
            let (text, url) = (s.proof.text(), url("/auth/login/start"));
            let signed = Signed {
                proof: s.has_proof.then_some(text.as_bytes()),
                ..signed(&text, &url)
            };
            // An odd first byte is never a valid ristretto255 point.
            refusal(run(s.vault.gate.login_start(PHONE, &[1; 96], &signed, NOW)))
        },
    );
}

#[test]
fn a_login_finish_in_order() {
    let failed = row(
        "no open login",
        |_| {},
        (Refusal::LoginFailed, true),
        &[Asked::Device, LoginFinish],
    );
    in_order(
        &login_rows(vec![failed]),
        || login("/auth/login/finish"),
        |s| {
            let (text, url) = (s.proof.text(), url("/auth/login/finish"));
            let signed = Signed {
                proof: s.has_proof.then_some(text.as_bytes()),
                ..signed(&text, &url)
            };
            refusal(run(s
                .vault
                .gate
                .login_finish(PHONE, &[7; 64], &signed, NOW)))
        },
    );
}
