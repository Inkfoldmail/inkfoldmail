//! The proof of login and refresh: SCR-045's without `ath` (SCR-060, decision 5; card T22b1).

use std::any::TypeId;

use proptest::prelude::*;

use super::fixture::*;
use super::*;
use crate::dpop::{
    AcceptedWithoutToken, CheckedWithoutToken, RequestWithoutToken, check_without_token,
};

const REFRESH: &str = "https://vault.example.org/auth/refresh";
const LOGIN_START: &str = "https://vault.example.org/auth/login/start";

// The worked refresh of SCR-060, byte for byte. Its script does not use this crate's libraries.
const REFRESH_BODY: &[u8] =
    br#"{"deviceId":"0f0e0d0c0b0a09080706050403020100","refresh_token":"example-refresh-token-1"}"#;
const REFRESH_CLAIMS: &str = r#"{"jti":"AAECAwQFBgcICQoL","htm":"POST","htu":"https://vault.example.org/auth/refresh","iat":1798502400,"nonce":"example-nonce-1","bh":"SmDuvdSh331D5x2pwOCkej3FLCQ4uZCvQ33UI5edx3A"}"#;
const REFRESH_SIGNATURE: &str =
    "7eDwrRVwL3wTFxpKZvyr_uZddniUKr82SS6qJ8sBqJKcIUo13DBmJSukVHEaeGelEHE0OJVlrbTQsIPamRySAQ";

/// What a good proof takes: its 486 characters, the header's 118 bytes and the claims' 180; 3 + 3 + 6 members.
const EXACT: Budget = Budget {
    bytes: 784,
    items: 12,
    depth: 2,
};

/// SCR-045's lines of step 1 without 11 (`TokenKey`) and 17 (`TokenHash`).
const LINES: [Refusal; 21] = [
    RevokedDevice,
    UnknownDevice,
    TooLarge,
    CompactForm,
    HeaderJson,
    HeaderShape,
    Type,
    Algorithm,
    KeyForm,
    OtherKey,
    Refusal::Signature,
    ClaimsJson,
    ClaimsShape,
    Method,
    Url,
    TooOld,
    TooFarAhead,
    Jti,
    FreshNonce,
    Replay,
    CacheFull,
];

/// The worked refresh. The token of the [`Case`] is not used here.
fn good() -> Case {
    let mut case = Case::good();
    case.claims.retain(|(name, _)| *name != "ath");
    set(&mut case.claims, "htu", text(REFRESH));
    set(
        &mut case.claims,
        "bh",
        text(&base64url(&sha256(REFRESH_BODY))),
    );
    case.url = REFRESH;
    case
}

fn spoiled(lines: &[Refusal]) -> Case {
    let mut case = good();
    for &line in lines {
        spoil(&mut case, line);
    }
    case
}

fn step_1_of_text(
    case: &Case,
    proof: &[u8],
    budget: &mut Budget,
    cache: &mut ReplayCache,
) -> Result<CheckedWithoutToken, Error> {
    let request = RequestWithoutToken {
        method: "POST",
        url: case.url,
    };
    let freshness = Freshness {
        now: case.now,
        nonces: &case.nonces,
    };
    check_without_token(proof, budget, case.device, &request, &freshness, cache)
}

fn step_1(case: &Case, cache: &mut ReplayCache) -> Result<CheckedWithoutToken, Error> {
    step_1_of_text(
        case,
        case.proof().as_bytes(),
        &mut case.budget.clone(),
        cache,
    )
}

fn why(result: Result<CheckedWithoutToken, Error>) -> Option<Refusal> {
    refusal(result.map(|checked| checked.0))
}

/// Why step 1 refuses this case, with a cache of its own.
fn refused(case: &Case) -> Option<Refusal> {
    why(step_1(case, &mut case.cache()))
}

#[test]
fn the_worked_refresh_of_scr_060_is_accepted_byte_for_byte() {
    let case = good();
    assert_eq!(REFRESH_BODY.len(), 89);
    assert_eq!((HEADER.len(), REFRESH_CLAIMS.len()), (118, 180));
    assert_eq!(
        (case.header().as_str(), object(&case.claims).as_str()),
        (HEADER, REFRESH_CLAIMS)
    );
    let input = parts(HEADER, REFRESH_CLAIMS);
    let hash = [
        0xcec7_68a0_4683_5afb_463c_02a7_b933_7499_u128,
        0xf647_e9ab_6593_3a61_bddf_c854_2505_8494,
    ];
    assert_eq!(
        sha256(input.as_bytes()),
        hash.map(u128::to_be_bytes).concat()[..]
    );
    let proof = format!("{input}.{REFRESH_SIGNATURE}");
    assert_eq!(proof.len(), 486);
    assert_eq!(case.proof(), proof);

    let budget = &mut case.budget.clone();
    let checked = step_1_of_text(&case, proof.as_bytes(), budget, &mut case.cache()).unwrap();
    let accepted: Result<AcceptedWithoutToken, _> =
        checked.finish(case.device, &sha256(REFRESH_BODY));
    assert_eq!(accepted.err(), None);
}

#[test]
fn inv_4_a_proof_of_the_other_kind_is_refused_at_both_entries() {
    // One request, so that nothing but `ath` tells the two apart.
    let with = Case::good();
    let mut without = Case::good();
    without.claims.retain(|(name, _)| *name != "ath");

    assert_eq!(with.refusal(), None);
    assert_eq!(refused(&without), None);
    assert_eq!(without.refusal(), Some(ClaimsShape));
    assert_eq!(refused(&with), Some(ClaimsShape));
}

#[test]
fn inv_4_ath_is_refused_whatever_its_value() {
    let hash = text(&base64url(&sha256(b"example-refresh-token-1")));
    for value in [hash.as_str(), "\"\"", "null", "0", "[]", "{}"] {
        let mut case = good();
        case.claims.push(("ath", value.into()));
        assert_eq!(refused(&case), Some(ClaimsShape), "{value}");
        // It is named before any line behind it.
        spoil(&mut case, Method);
        assert_eq!(refused(&case), Some(ClaimsShape), "{value}");
    }
    // Under an escaped name, and twice.
    for names in [&["\\u0061th"][..], &["ath", "ath"]] {
        let mut case = good();
        for name in names {
            case.claims.push((name, hash.clone()));
        }
        case.budget.items = 32;
        assert!(refused(&case).is_some(), "{names:?}");
    }
    // 13 items are enough to say so, and 12 are not.
    let mut case = good();
    case.claims.push(("ath", hash));
    for (items, line) in [(13, ClaimsShape), (12, TooLarge)] {
        case.budget.items = items;
        assert_eq!(refused(&case), Some(line), "{items}");
    }
}

#[test]
fn inv_4_a_replayed_proof_is_refused_at_either_entry() {
    let refresh = good();
    let request = Case::good();
    // Both have the same `jti`.
    let at_refresh = |cache: &mut ReplayCache| why(step_1(&refresh, cache));
    let at_request = |cache: &mut ReplayCache| refusal(request.check(cache));
    let ask = |with_token, cache: &mut ReplayCache| {
        if with_token {
            at_request(cache)
        } else {
            at_refresh(cache)
        }
    };
    for (first, second) in [(false, false), (false, true), (true, false)] {
        let mut case = good();
        case.room = 2;
        let mut cache = case.cache();
        assert_eq!(ask(first, &mut cache), None);
        assert_eq!(ask(second, &mut cache), Some(Replay), "{first} {second}");
    }
}

#[test]
fn inv_4_both_entries_share_one_clock_and_one_room() {
    // A refused call here moves the time that `check` sees.
    let request = Case::good();
    let mut cache = request.cache();
    let mut later = spoiled(&[RevokedDevice]);
    later.now = NOW + 61;
    assert_eq!(why(step_1(&later, &mut cache)), Some(RevokedDevice));
    assert_eq!(refusal(request.check(&mut cache)), Some(TooOld));

    // An entry made here takes the room that `check` has.
    let mut cache = request.cache();
    assert_eq!(why(step_1(&good(), &mut cache)), None);
    let other = Case::at("another", NOW, NOW);
    assert_eq!(refusal(other.check(&mut cache)), Some(CacheFull));
}

#[test]
fn inv_4_a_proof_for_refresh_is_none_for_login() {
    let mut case = good();
    case.url = LOGIN_START;
    assert_eq!(refused(&case), Some(Url));
}

#[test]
fn inv_4_step_2_wants_the_body_and_the_device_as_it_is_then() {
    let case = good();
    let body = sha256(REFRESH_BODY);
    let other_body = sha256(b"another body");
    for (device, body, line) in [
        (case.device, body, None),
        (case.device, other_body, Some(Body)),
        (Standing::Revoked, body, Some(RevokedDevice)),
        (Standing::Unknown, body, Some(UnknownDevice)),
        (registered(&other_key()), body, Some(UnknownDevice)),
        // The device comes before the body.
        (Standing::Revoked, other_body, Some(RevokedDevice)),
        (registered(&other_key()), other_body, Some(UnknownDevice)),
    ] {
        let mut cache = case.cache();
        let checked = step_1(&case, &mut cache).unwrap();
        assert_eq!(checked.finish(device, &body).err(), line);
        // The `jti` stays used, whatever step 2 says.
        assert_eq!(why(step_1(&case, &mut cache)), Some(Replay));
    }
}

#[test]
fn inv_4_each_line_of_the_table_is_refused_with_its_reason() {
    assert_eq!(refused(&good()), None);
    for line in LINES {
        assert_eq!(refused(&spoiled(&[line])), Some(line));
    }
}

#[test]
fn inv_4_of_two_faults_the_earlier_line_is_named() {
    // One standing, one time, or two faults inside one read of JSON.
    let apart = [
        [RevokedDevice, UnknownDevice],
        [HeaderJson, HeaderShape],
        [ClaimsJson, ClaimsShape],
        [TooOld, TooFarAhead],
    ];
    let mut pairs = 0;
    for pair in LINES
        .windows(2)
        .filter(|pair| !apart.iter().any(|two| two == pair))
    {
        assert_eq!(refused(&spoiled(pair)), Some(pair[0]), "{pair:?}");
        pairs += 1;
    }
    assert_eq!(pairs, 16);
    // The neighbours of the pairs that cannot be.
    for pair in [
        [RevokedDevice, TooLarge],
        [CompactForm, HeaderShape],
        [HeaderJson, Type],
        [Refusal::Signature, ClaimsShape],
        [ClaimsJson, Method],
        [Url, TooFarAhead],
        [TooOld, Jti],
    ] {
        assert_eq!(refused(&spoiled(&pair)), Some(pair[0]), "{pair:?}");
    }
}

#[test]
fn inv_4_each_claim_is_there_once_and_of_its_type() {
    for at in 0..good().claims.len() {
        let (name, value) = good().claims[at].clone();
        let absent = if name == "nonce" {
            FreshNonce
        } else {
            ClaimsShape
        };

        let mut case = good();
        case.claims.remove(at);
        assert_eq!(refused(&case), Some(absent), "{name} left out");

        let mut case = good();
        case.claims.push((name, value));
        assert_eq!(refused(&case), Some(ClaimsJson), "{name} twice");

        for (value, line) in [("null", absent), ("true", ClaimsShape), ("[]", ClaimsShape)] {
            let mut case = good();
            case.claims[at].1 = value.into();
            assert_eq!(refused(&case), Some(line), "{name} as {value}");
        }
    }
    // The claims as an array, with and without a place for `ath`.
    for claims in [&good().claims, &Case::good().claims] {
        let case = good();
        let proof = case.proof_of(HEADER, &array(claims));
        let result = step_1_of_text(
            &case,
            proof.as_bytes(),
            &mut case.budget.clone(),
            &mut case.cache(),
        );
        assert_eq!(why(result), Some(ClaimsShape));
    }
}

#[test]
fn a_stored_key_that_cannot_be_used_is_no_refusal() {
    // It is found behind the standing and before the proof is looked at, as at `check`.
    let mut case = spoiled(&[TooLarge]);
    case.device = Standing::Registered([0; 32]);
    let error = step_1(&case, &mut case.cache()).err();
    assert_eq!(error, Some(Error::UnusableStoredKey));
}

#[test]
fn inv_5_the_budget_covers_the_whole_proof() {
    let run = |mut budget: Budget| {
        let case = good();
        let proof = case.proof();
        let result = step_1_of_text(&case, proof.as_bytes(), &mut budget, &mut case.cache());
        (why(result), budget)
    };
    let spent = Budget {
        bytes: 0,
        items: 0,
        depth: 2,
    };
    assert_eq!(run(EXACT), (None, spent));
    for less in [
        Budget {
            bytes: 783,
            ..EXACT
        },
        Budget { items: 11, ..EXACT },
        Budget { depth: 1, ..EXACT },
    ] {
        assert_eq!(run(less).0, Some(TooLarge), "{less:?}");
    }
}

#[test]
fn inv_7_no_refusal_carries_text_of_the_proof() {
    const MARKER: &str = "MARKER";
    for name in ["jti", "htm", "htu", "nonce", "bh", "extra"] {
        for line in LINES {
            let mut case = good();
            if name == "extra" {
                case.claims.push((MARKER, text(MARKER)));
            } else {
                set(&mut case.claims, name, text(MARKER));
            }
            spoil(&mut case, line);
            if name == "jti" && line == Replay {
                case.used = vec![MARKER];
            }
            let error = step_1(&case, &mut case.cache()).err().unwrap();
            let shown = format!("{error} {error:?}");
            assert!(!shown.contains(MARKER), "{shown}");
        }
    }
    // `bh` is looked at in step 2.
    let mut case = good();
    set(&mut case.claims, "bh", text(MARKER));
    let checked = step_1(&case, &mut case.cache()).unwrap();
    let error = checked.finish(case.device, &sha256(REFRESH_BODY)).err();
    assert_eq!(error, Some(Body));
    assert!(!format!("{Body} {Body:?}").contains(MARKER));
}

#[test]
fn inv_4_the_results_of_the_two_entries_are_types_of_their_own() {
    assert_ne!(TypeId::of::<Checked>(), TypeId::of::<CheckedWithoutToken>());
    assert_ne!(
        TypeId::of::<Accepted>(),
        TypeId::of::<AcceptedWithoutToken>()
    );
}

proptest! {
    #[test]
    fn inv_4_no_claims_pass_both_entries(
        picks in prop::collection::vec((0..9_usize, 0..3_usize), 0..9),
    ) {
        // Members of a good proof and of `ath`, in any order and number, all signed.
        let names = ["jti", "htm", "htu", "iat", "nonce", "bh", "ath", "ath", "ath"];
        let mut case = Case::good();
        let whole = case.claims.clone();
        case.claims.retain(|(name, _)| *name != "ath");
        for (at, place) in picks {
            let member = whole.iter().find(|m| m.0 == names[at]).unwrap();
            let value = [member.1.as_str(), "null", "\"\""][place];
            if case.claims.iter().any(|m| m.0 == member.0) {
                set(&mut case.claims, member.0, value);
            } else {
                case.claims.insert(at.min(case.claims.len()), (member.0, value.into()));
            }
        }
        let has_ath = case.claims.iter().any(|m| m.0 == "ath");
        let (with, without) = (case.refusal(), refused(&case));
        prop_assert!(with.is_some() || without.is_some());
        if has_ath {
            prop_assert_eq!(without, Some(ClaimsShape));
        } else {
            prop_assert_eq!(with, Some(ClaimsShape));
        }
    }
}
