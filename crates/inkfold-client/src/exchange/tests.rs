use std::collections::BTreeSet;
use std::future::ready;
use std::pin::pin;

use ed25519_dalek::hazmat::{ExpandedSecretKey, raw_sign};
use ed25519_dalek::{Sha512, SigningKey};
use inkfold_wire::LimitName;

use super::*;
use crate::memory::{MemoryKey, MemoryStore};
use crate::platform::{Hold, NoSignature, Store};
use crate::testing::{
    BASE, DATE, DeviceClock, NOW, Next, OddKey, Seen, TOKEN, Vault, challenge as says, date_of,
    poll, published_key, response, run,
};

const BODY: &[u8] = br#"{"using":[],"methodCalls":[]}"#;

fn api() -> Call<'static> {
    Call {
        method: Method::Post,
        path: "/jmap",
        token: Some(TOKEN),
        body: Some(("application/json", BODY)),
        after_lost_answer: false,
    }
}

/// A vault and a device whose clocks are right.
fn vault() -> Vault {
    Vault::new(DeviceClock::at(NOW), published_key().public())
}

type Device<'v> = Exchange<&'v Vault, MemoryKey, DeviceClock>;

fn device(vault: &Vault, clock: DeviceClock) -> Device<'_> {
    Exchange::new(BASE.into(), vault, published_key(), clock)
}

fn send(device: &Device<'_>, call: &Call<'_>) -> Outcome {
    run(device.send(call)).unwrap()
}

fn give(status: u16, fields: &[(&str, &str)], body: &[u8]) -> Next {
    let fields = fields.iter();
    let fields = fields.map(|(name, value)| ((*name).to_owned(), (*value).to_owned()));
    Next::Give(response(status, fields.collect(), body))
}

fn refuse(error: &str) -> Next {
    Next::Give(response(401, vec![says(error)], b""))
}

/// The one refusal of a vault that answers so.
fn refusal(status: u16, fields: &[(&str, &str)], body: &[u8]) -> Refusal {
    let vault = vault();
    vault.plans([give(status, fields, body)]);
    let outcome = send(&device(&vault, DeviceClock::at(NOW)), &api());
    assert_eq!(vault.seen.borrow().len(), 1);
    match outcome {
        Outcome::Refused(refusal) => refusal,
        other => panic!("{other:?}"),
    }
}

fn is_ok(outcome: &Outcome) -> bool {
    matches!(outcome, Outcome::Answer(answer) if answer.status == 200)
}

#[test]
fn the_server_accepts_every_kind_of_call() {
    let vault = vault();
    let device = device(&vault, DeviceClock::at(NOW));
    let session = Call {
        method: Method::Get,
        path: "/.well-known/jmap",
        body: None,
        ..api()
    };
    let refresh = Call {
        path: "/auth/refresh",
        token: None,
        ..api()
    };
    let without_both = Call {
        body: None,
        ..refresh
    };
    for call in [api(), session, refresh, without_both] {
        assert!(is_ok(&send(&device, &call)), "{}", call.path);
        let seen = vault.seen.borrow();
        let last = seen.last().unwrap();
        assert_eq!(last.url, format!("{BASE}{}", call.path));
        assert_eq!(last.body.as_deref(), call.body.map(|(_, bytes)| bytes));
        assert_eq!(last.field("Content-Type"), call.body.map(|(kind, _)| kind));
        let token = call.token.map(|_| "DPoP example-access-token-1");
        assert_eq!(last.field("Authorization"), token);
        assert_eq!(last.claims().contains("\"ath\""), call.token.is_some());
    }
    // The nonce was missing once, and then never again.
    assert_eq!(vault.seen.borrow().len(), 5);
}

/// Signs as a platform may: another signature each time.
struct RandomKey(MemoryKey, [u8; 32]);

impl DeviceKey for RandomKey {
    fn public(&self) -> [u8; 32] {
        self.0.public()
    }

    fn sign(&self, message: &[u8]) -> impl Future<Output = Result<Vec<u8>, NoSignature>> {
        let mut key = ExpandedSecretKey::from(&self.1);
        getrandom::fill(&mut key.hash_prefix).unwrap();
        let public = SigningKey::from_bytes(&self.1).verifying_key();
        let signature = raw_sign::<Sha512>(&key, message, &public);
        ready(Ok(signature.to_bytes().to_vec()))
    }
}

#[test]
fn the_first_nonce_is_asked_for_and_then_kept() {
    let vault = vault();
    let clock = DeviceClock::at(NOW);
    let device = device(&vault, clock.clone());
    assert!(is_ok(&send(&device, &api())));
    // An old one costs one more request, and any answer brings the next one.
    vault.nonce.replace("example-nonce-2".into());
    assert!(is_ok(&send(&device, &api())));
    vault.plans([give(403, &[("dpop-nonce", "example-nonce-3")], b"")]);
    send(&device, &api());
    vault.nonce.replace("example-nonce-3".into());
    assert!(is_ok(&send(&device, &api())));

    let seen = vault.seen.borrow();
    let nonces: Vec<Option<char>> = seen
        .iter()
        .map(|seen| {
            let claims = seen.claims();
            let (_, rest) = claims.split_once("example-nonce-")?;
            rest.chars().next()
        })
        .collect();
    let expected = [None, Some('1'), Some('1'), Some('2'), Some('2'), Some('3')];
    assert_eq!(nonces, expected);
    assert!(!seen[0].claims().contains("nonce"));
    assert_eq!(*clock.waits.borrow(), [0; 0]);
}

#[test]
fn a_nonce_refused_again_and_again_makes_the_client_wait() {
    for (refusals, waits) in [
        (1, &[][..]),
        (2, &[5]),
        (3, &[5, 10]),
        (8, &[5, 10, 20, 40, 80, 120, 120]),
    ] {
        let vault = vault();
        let clock = DeviceClock::at(NOW);
        let device = device(&vault, clock.clone());
        vault.plans((0..refusals).map(|_| refuse("use_dpop_nonce")));
        vault.plans([give(204, &[], b"")]);
        let outcome = send(&device, &api());
        assert!(matches!(outcome, Outcome::Answer(answer) if answer.status == 204));
        assert_eq!(*clock.waits.borrow(), waits);
        assert_eq!(vault.seen.borrow().len(), refusals + 1);
        // The next call starts anew.
        vault.plans([refuse("use_dpop_nonce"), give(204, &[], b"")]);
        send(&device, &api());
        assert_eq!(*clock.waits.borrow(), waits);
    }
}

#[test]
fn a_clock_that_is_wrong_is_corrected_once() {
    for wrong in [NOW + 3600, NOW - 3600] {
        let vault = vault();
        let device = device(&vault, DeviceClock::at(wrong));
        assert!(is_ok(&send(&device, &api())));
        // Refused for the clock, then for the nonce.
        assert_eq!(vault.seen.borrow().len(), 3);
        // The offset is kept.
        assert!(is_ok(&send(&device, &api())));
        assert_eq!(vault.seen.borrow().len(), 4);
    }
}

#[test]
fn a_proof_refused_again_is_a_fault() {
    let vault = vault();
    let clock = DeviceClock::at(NOW);
    let device = device(&vault, clock.clone());
    let wrong = || {
        let fields = vec![says("invalid_dpop_proof"), ("Date".into(), DATE.into())];
        Next::Give(response(401, fields, b""))
    };
    vault.plans([wrong(), wrong()]);
    let expected = Refusal {
        status: 401,
        name: Name::InvalidProof,
        retry_after: None,
    };
    let outcome = send(&device, &api());
    assert!(matches!(outcome, Outcome::Refused(refusal) if refusal == expected));
    assert_eq!(vault.seen.borrow().len(), 2);

    // Without a `Date` there is nothing to correct.
    vault.plans([refuse("invalid_dpop_proof")]);
    let outcome = send(&device, &api());
    assert!(matches!(outcome, Outcome::Refused(refusal) if refusal == expected));
    assert_eq!(vault.seen.borrow().len(), 3);

    // Between two refused nonces it ends the row.
    vault.plans([refuse("use_dpop_nonce"), wrong(), refuse("use_dpop_nonce")]);
    vault.plans([give(204, &[], b"")]);
    send(&device, &api());
    assert_eq!(*clock.waits.borrow(), [0; 0]);
}

#[test]
fn a_refused_proof_after_a_lost_answer_is_not_known() {
    let vault = vault();
    let device = device(&vault, DeviceClock::at(NOW));
    let again = Call {
        after_lost_answer: true,
        ..api()
    };
    let fields = vec![says("invalid_dpop_proof"), ("Date".into(), DATE.into())];
    vault.plans([Next::Give(response(401, fields, b""))]);
    assert!(matches!(send(&device, &again), Outcome::NotKnown));
    assert_eq!(vault.seen.borrow().len(), 1);
    // Everything else is as for any call.
    assert!(is_ok(&send(&device, &again)));
}

#[test]
fn a_platform_key_that_signs_differently_each_time_is_accepted() {
    let seed = [7; 32];
    let key = || RandomKey(MemoryKey::from_seed(&seed), seed);
    assert_ne!(run(key().sign(b"a")), run(key().sign(b"a")));
    let vault = Vault::new(DeviceClock::at(NOW), key().public());
    let device = Exchange::new(BASE.into(), &vault, key(), DeviceClock::at(NOW));
    for _ in 0..3 {
        assert!(is_ok(&run(device.send(&api())).unwrap()));
    }
}

#[test]
fn what_is_not_known_is_never_sent_again() {
    let big = vec![b' '; MAX_ANSWER + 1];
    let long = vec![b' '; 8193];
    for next in [
        Next::NoAnswer,
        give(
            500,
            &[],
            br#"{"type":"urn:ietf:params:jmap:error:serverFail","status":500}"#,
        ),
        give(200, &[], &big),
        give(403, &[], &long),
    ] {
        let vault = vault();
        vault.plans([next]);
        let device = device(&vault, DeviceClock::at(NOW));
        assert!(matches!(send(&device, &api()), Outcome::NotKnown));
        assert_eq!(vault.seen.borrow().len(), 1);
    }
}

#[test]
fn an_answer_and_a_refusal_may_be_as_long_as_the_limit() {
    let vault = vault();
    let body = vec![b' '; MAX_ANSWER];
    vault.plans([give(200, &[("DATE", DATE)], &body)]);
    let outcome = send(&device(&vault, DeviceClock::at(NOW)), &api());
    let Outcome::Answer(answer) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!((answer.status, answer.date), (200, Some(NOW)));
    assert!(*answer.body == body);
    assert_eq!(refusal(403, &[], &[b' '; 8192]).name, Name::None);
}

#[test]
fn an_invalid_token_comes_with_its_date() {
    let vault = vault();
    let fields = vec![says("invalid_token"), ("Date".into(), date_of(NOW + 1))];
    vault.plans([
        Next::Give(response(401, fields, b"")),
        refuse("invalid_token"),
    ]);
    let device = device(&vault, DeviceClock::at(NOW));
    let outcome = send(&device, &api());
    assert!(matches!(outcome, Outcome::InvalidToken { date: Some(date) } if date == NOW + 1));
    let outcome = send(&device, &api());
    assert!(matches!(outcome, Outcome::InvalidToken { date: None }));
    assert_eq!(vault.seen.borrow().len(), 2);
}

#[test]
fn www_authenticate_is_read_by_its_exact_forms() {
    const FIELD: &str = "WWW-Authenticate";
    let none = [(FIELD, r#"DPoP algs="EdDSA""#)];
    assert_eq!(refusal(401, &none, b"").name, Name::NoCredentials);
    for odd in [
        &[][..],
        &[(FIELD, r#"DPoP error="invalid_token",algs="EdDSA""#)],
        &[(FIELD, r#"dpop algs="EdDSA""#)],
        &[(FIELD, r#"DPoP error="new", algs="EdDSA""#)],
        // Two fields.
        &[
            none[0],
            (FIELD, r#"DPoP error="use_dpop_nonce", algs="EdDSA""#),
        ],
    ] {
        assert_eq!(refusal(401, odd, b"").name, Name::None);
    }
    // It counts in a `401` only.
    let new_nonce = [(FIELD, r#"DPoP error="use_dpop_nonce", algs="EdDSA""#)];
    assert_eq!(refusal(400, &new_nonce, b"").status, 400);
}

#[test]
fn a_refusal_has_its_status_its_name_and_its_wait() {
    let only = |name| Name::Problem(ProblemKind::Only(name));
    for (status, body, name) in [
        (
            403,
            r#"{"type":"urn:x-inkfoldmail:error:deviceRevoked","status":403}"#,
            only(ProblemName::DeviceRevoked),
        ),
        (
            400,
            r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxCallsInRequest"}"#,
            Name::Problem(ProblemKind::Limit(LimitName::MaxCallsInRequest)),
        ),
        // Members that this version does not know.
        (
            503,
            r#"{"type":"urn:ietf:params:jmap:error:serverUnavailable","status":503,"limit":"x","new":{"a":[1]}}"#,
            only(ProblemName::ServerUnavailable),
        ),
        // A known member in another form.
        (
            403,
            r#"{"type":"urn:x-inkfoldmail:error:deviceRevoked","status":"403","limit":[7]}"#,
            only(ProblemName::DeviceRevoked),
        ),
        // Names that it does not know.
        (
            418,
            r#"{"type":"urn:x-inkfoldmail:error:new"}"#,
            only(ProblemName::ServerFail),
        ),
        (
            400,
            r#"{"type":"urn:ietf:params:jmap:error:limit","limit":"new"}"#,
            only(ProblemName::ServerFail),
        ),
        // No name.
        (405, "", Name::None),
        (404, "<html>", Name::None),
        (404, r#"{"status":404}"#, Name::None),
        // Neither a redirect nor another success is followed or taken for an answer.
        (302, "", Name::None),
        (201, "", Name::None),
    ] {
        let expected = Refusal {
            status,
            name,
            retry_after: None,
        };
        assert_eq!(refusal(status, &[], body.as_bytes()), expected, "{body}");
    }
    for (text, expected) in [
        ("900", Some(900)),
        ("+9", None),
        ("", None),
        (DATE, None),
        ("99999999999999999999", None),
    ] {
        let found = refusal(429, &[("Retry-After", text)], b"").retry_after;
        assert_eq!(found, expected, "{text}");
    }
}

#[test]
fn no_two_requests_have_the_same_jti() {
    let vault = vault();
    let device = device(&vault, DeviceClock::at(NOW + 3600));
    vault.plans((0..4).map(|_| refuse("use_dpop_nonce")));
    for _ in 0..50 {
        assert!(is_ok(&send(&device, &api())));
    }
    let seen = vault.seen.borrow();
    let different: BTreeSet<String> = seen.iter().map(Seen::jti).collect();
    assert_eq!(different.len(), seen.len());
    assert!(different.iter().all(|jti| jti.len() == 22));
}

#[test]
fn a_dropped_call_changes_nothing_in_the_store() {
    let vault = vault();
    let device = device(&vault, DeviceClock::at(NOW));
    let store = MemoryStore::default();
    run(run(store.hold()).unwrap().replace(b"before")).unwrap();
    vault.plans([Next::Hang]);
    {
        let task = pin!(async {
            let mut hold = store.hold().await.unwrap();
            device.send(&api()).await.unwrap();
            hold.replace(b"after").await.unwrap();
        });
        assert!(poll(task).is_pending());
    }
    assert_eq!(vault.seen.borrow().len(), 1);
    assert_eq!(run(store.read()).unwrap().unwrap().as_slice(), b"before");
    // The hold went with the task, and the exchange still works.
    assert!(run(store.hold()).is_ok());
    assert!(is_ok(&send(&device, &api())));
}

#[test]
fn a_key_that_does_not_sign_sends_nothing() {
    let vault = vault();
    let key = OddKey(Err(NoSignature));
    let device = Exchange::new(BASE.into(), &vault, key, DeviceClock::at(NOW));
    let outcome = run(device.send(&api()));
    assert!(matches!(outcome, Err(NotSent::NoSignature)));
    assert!(vault.seen.borrow().is_empty());
}

#[test]
fn inv_7_no_debug_text_shows_a_value() {
    let secret = || Zeroizing::new("marker".to_owned());
    let request = Request {
        method: Method::Get,
        url: "marker",
        fields: vec![("DPoP", secret())],
        body: Some(b"marker"),
    };
    assert_eq!(format!("{request:?}"), "Request(GET, ..)");
    let fields = vec![("DPoP-Nonce".to_owned(), "marker".to_owned())];
    let answered = response(200, fields, b"marker");
    assert_eq!(format!("{answered:?}"), "Response(200, ..)");
    let vault = vault();
    vault.plans([Next::Give(answered)]);
    let outcome = send(&device(&vault, DeviceClock::at(NOW)), &api());
    assert_eq!(format!("{outcome:?}"), "Answer(Answer(200, ..))");
}

#[test]
fn a_401_counts_by_its_challenge_however_long_its_body_is() {
    let long = vec![b' '; 8193];
    let vault = vault();
    let device = device(&vault, DeviceClock::at(NOW));
    let refuse = |error| Next::Give(response(401, vec![says(error)], &long));
    vault.plans([refuse("use_dpop_nonce"), refuse("invalid_token")]);
    let outcome = send(&device, &api());
    assert!(matches!(outcome, Outcome::InvalidToken { date: None }));
    assert_eq!(vault.seen.borrow().len(), 2);
    assert_eq!(refusal(401, &[], &long).name, Name::None);
}

#[test]
fn an_address_with_a_query_or_a_fragment_is_not_sent() {
    let vault = vault();
    let plain = device(&vault, DeviceClock::at(NOW));
    for path in ["/jmap?a=b", "/jmap?", "/jmap#a"] {
        let call = Call { path, ..api() };
        let outcome = run(plain.send(&call));
        assert!(matches!(outcome, Err(NotSent::Query)), "{path}");
    }
    for mark in ['?', '#'] {
        let base = format!("{BASE}{mark}");
        let odd = Exchange::new(base, &vault, published_key(), DeviceClock::at(NOW));
        let outcome = run(odd.send(&api()));
        assert!(matches!(outcome, Err(NotSent::Query)), "{mark}");
    }
    assert!(vault.seen.borrow().is_empty());
}

#[test]
fn a_field_that_is_there_twice_does_not_count() {
    let twice = [("Retry-After", "5"), ("retry-after", "5")];
    assert_eq!(refusal(429, &twice, b"").retry_after, None);

    let vault = vault();
    let device = device(&vault, DeviceClock::at(NOW));
    vault.plans([give(204, &[("Date", DATE), ("date", DATE)], b"")]);
    let outcome = send(&device, &api());
    assert!(matches!(outcome, Outcome::Answer(answer) if answer.date.is_none()));

    let one = ("DPoP-Nonce", "example-nonce-7");
    vault.plans([give(204, &[one], b"")]);
    let two = [
        ("DPoP-Nonce", "example-nonce-8"),
        ("DPoP-Nonce", "example-nonce-9"),
    ];
    vault.plans([give(204, &two, b""), give(204, &[], b"")]);
    for _ in 0..3 {
        send(&device, &api());
    }
    // The last nonce that came alone is still the one in use.
    let seen = vault.seen.borrow();
    assert!(seen.last().unwrap().claims().contains("example-nonce-7"));
}

#[test]
fn a_new_nonce_is_used_also_after_a_lost_answer() {
    let vault = vault();
    let device = device(&vault, DeviceClock::at(NOW));
    let again = Call {
        after_lost_answer: true,
        ..api()
    };
    vault.plans([refuse("use_dpop_nonce"), give(204, &[], b"")]);
    let outcome = send(&device, &again);
    assert!(matches!(outcome, Outcome::Answer(answer) if answer.status == 204));
    assert_eq!(vault.seen.borrow().len(), 2);
}
