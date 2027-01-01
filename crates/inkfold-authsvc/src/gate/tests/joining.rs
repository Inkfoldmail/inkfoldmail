//! Card T37d: callers without a device (SCR-070, tests 3 and 4, as far as they are the gate's).

use std::any::TypeId;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use proptest::collection::vec;
use proptest::prelude::*;

use super::fixture::*;
use super::*;
use crate::dpop::key_to_look_up;
use crate::gate::joining::{
    FirstStep, Found, Head, Invite, Joiner, JoiningGate, Keys, Kind, Link, Place, Recovery,
    signed as is_signed,
};

const BASE: &str = "https://vault.example.org";
const HOME: &str = "192.0.2.1";
const BAD: Option<No> = Some((Refusal::BadProof, false));

const INVITE_CALLS: [&str; 2] = ["/enrol/password/start", "/enrol/account"];
const LINK_CALLS: [&str; 2] = ["/link/device", "/link/collect"];
const RECOVERY_CALLS: [&str; 4] = [
    "/enrol/activate",
    "/recovery/wrap",
    "/recovery/password/start",
    "/recovery/device",
];
const PLACES: [Place; 3] = [Place::Invites, Place::OpenLinks, Place::RecoveryKeys];

fn key(name: &str) -> SigningKey {
    SigningKey::from_bytes(&sha256(name.as_bytes()))
}

/// The one key of each place.
fn key_in(place: Place) -> SigningKey {
    key(match place {
        Place::Invites => "invite",
        Place::OpenLinks => "link",
        Place::RecoveryKeys => "recovery",
    })
}

fn public(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

struct Row {
    place: Place,
    asked_with: [u8; 32],
    stored: [u8; 32],
    account: AccountId,
    /// The first second in which it is over.
    end: u64,
}

type Change = Box<dyn FnOnce() + Send>;

/// The three stores in memory.
struct Stored {
    rows: Mutex<Vec<Row>>,
    asked: Mutex<Vec<(Place, u64)>>,
    fails: Mutex<Option<Failure>>,
}

impl Keys for Arc<Stored> {
    async fn find(&self, place: Place, key: &[u8; 32], now: u64) -> Result<Option<Found>, Failure> {
        std::future::ready(()).await;
        self.asked.lock().unwrap().push((place, now));
        if let Some(failure) = *self.fails.lock().unwrap() {
            return Err(failure);
        }
        let rows = self.rows.lock().unwrap();
        let mut rows = rows.iter();
        let row = rows.find(|row| row.place == place && row.asked_with == *key && now < row.end);
        Ok(row.map(|row| Found {
            account: row.account,
            key: row.stored,
        }))
    }
}

struct Door {
    vault: Vault,
    stored: Arc<Stored>,
    joining: Arc<JoiningGate<Arc<Stored>>>,
    start: Instant,
}

impl Door {
    /// An invite, a link and a recovery key, all of Alice, that end 100 s from [`NOW`].
    fn new() -> Self {
        let row = |place| Row {
            place,
            asked_with: public(&key_in(place)),
            stored: public(&key_in(place)),
            account: ALICE,
            end: NOW + 100,
        };
        let stored = Arc::new(Stored {
            rows: Mutex::new(PLACES.map(row).into()),
            asked: Mutex::default(),
            fails: Mutex::default(),
        });
        Self {
            vault: Vault::new(),
            joining: Arc::new(JoiningGate::new(Arc::clone(&stored))),
            stored,
            start: Instant::now(),
        }
    }

    fn proof(&self, key: &SigningKey, path: &'static str) -> Proof {
        Proof {
            key: key.clone(),
            named: key.clone(),
            ..self.vault.proof(None, path, NOW)
        }
    }

    fn after(&self, seconds: u64) -> Instant {
        self.start + Duration::from_secs(seconds)
    }

    fn head<K: Kind>(
        &self,
        proof: Option<&str>,
        path: &str,
        address: &str,
        now: u64,
        at: Instant,
    ) -> Result<Answer<FirstStep<K>>, Refused> {
        let head = Head {
            proof: proof.map(str::as_bytes),
            method: "POST",
            base: BASE,
            path,
            address: address.parse().unwrap(),
        };
        run(self.joining.first_step(&self.vault.gate, &head, now, at))
    }

    fn first<K: Kind>(&self, proof: &Proof) -> Result<FirstStep<K>, Refused> {
        let text = proof.text();
        let step = self.head(Some(&text), proof.path, HOME, NOW, self.start);
        step.map(|answer| answer.value)
    }

    fn second<K: Kind>(&self, step: FirstStep<K>, now: u64) -> Result<Joiner<K>, Refused> {
        let answer = run(self.joining.second_step(step, &sha256(BODY), now));
        answer.map(|answer| answer.value)
    }

    fn whole<K: Kind>(&self, proof: &Proof) -> Result<Joiner<K>, Refused> {
        self.second(self.first(proof)?, NOW)
    }

    /// One wrong try: a key that nobody knows.
    fn wrong(&self, address: &str, at: Instant) -> Option<No> {
        let text = self.proof(&key("stranger"), "/link/collect").text();
        refusal(self.head::<Link>(Some(&text), "/link/collect", address, NOW, at))
    }

    /// The first step of an honest request.
    fn honest(&self, address: &str, at: Instant) -> Option<No> {
        let text = self.proof(&key("link"), "/link/collect").text();
        refusal(self.head::<Link>(Some(&text), "/link/collect", address, NOW, at))
    }

    fn asked(&self) -> Vec<(Place, u64)> {
        std::mem::take(&mut self.stored.asked.lock().unwrap())
    }

    fn change(&self, change: impl FnOnce(&mut Vec<Row>)) {
        change(&mut self.stored.rows.lock().unwrap());
    }
}

/// Every key at every call of one kind.
fn each_key_at<K: Kind>(place: Place, calls: &[&'static str]) {
    for path in calls {
        for signer in PLACES {
            let door = Door::new();
            let proof = door.proof(&key_in(signer), path);
            if signer == place {
                let step = good(door.first::<K>(&proof));
                assert_eq!(step.account(), ALICE);
                let joiner = good(door.second(step, NOW + 1));
                assert_eq!(joiner.account(), ALICE);
                assert_eq!(*joiner.key(), public(&key_in(place)));
                assert_eq!(joiner.time(), NOW + 1);
                assert_eq!(door.asked(), [(place, NOW), (place, NOW + 1)]);
            } else {
                assert_eq!(refusal(door.first::<K>(&proof)), BAD, "{signer:?} {path}");
                assert_eq!(door.asked(), [(place, NOW)]);
            }
        }
        // A device's key opens none of them.
        let door = Door::new();
        let proof = door.proof(&key_of(PHONE), path);
        assert_eq!(refusal(door.first::<K>(&proof)), BAD, "a device at {path}");
    }
}

#[test]
fn inv_4_each_kind_of_key_opens_its_own_calls_and_no_other() {
    each_key_at::<Invite>(Place::Invites, &INVITE_CALLS);
    each_key_at::<Link>(Place::OpenLinks, &LINK_CALLS);
    each_key_at::<Recovery>(Place::RecoveryKeys, &RECOVERY_CALLS);
}

fn refuses_other_paths<K: Kind>(place: Place, own: &[&str]) {
    let others = [
        "/jmap",
        "/auth/login/start",
        "/auth/refresh",
        "/link/create",
        "/link/approve",
        "/link/login/start",
        "/recovery/password/finish",
        "/enrol/account/",
        "/enrol/account?x",
        "/Enrol/account",
        "",
    ];
    let known = [&INVITE_CALLS[..], &LINK_CALLS, &RECOVERY_CALLS].concat();
    let not_own = known.into_iter().filter(|path| !own.contains(path));
    for path in not_own.chain(others) {
        let door = Door::new();
        let text = door.proof(&key_in(place), path).text();
        let refused = refusal(door.head::<K>(Some(&text), path, HOME, NOW, door.start));
        assert_eq!(refused, Some((Refusal::OurFault, false)), "{path}");
        assert_eq!(door.asked(), [], "{path}");
    }
}

#[test]
fn inv_4_a_kind_is_refused_at_a_path_that_is_not_its_own_before_anything_is_asked() {
    refuses_other_paths::<Invite>(Place::Invites, &INVITE_CALLS);
    refuses_other_paths::<Link>(Place::OpenLinks, &LINK_CALLS);
    refuses_other_paths::<Recovery>(Place::RecoveryKeys, &RECOVERY_CALLS);
}

#[test]
fn inv_4_these_keys_open_no_call_of_a_device() {
    for place in PLACES {
        let (vault, pair) = Vault::logged_in();
        let with = |proof: Proof| Proof {
            key: key_in(place),
            named: key_in(place),
            ..proof
        };
        let access = &pair.access_token;
        let proof = with(vault.proof(Some(access), "/jmap", NOW));
        let step = vault.step_1(access, &proof, Purpose::Any, NOW);
        assert_eq!(refusal(step), BAD);
        let proof = with(vault.proof(None, "/auth/refresh", NOW));
        let refreshed = vault.send_refresh(PHONE, &pair.refresh_token, &proof, NOW);
        assert_eq!(refusal(refreshed), BAD);
        let text = with(vault.proof(None, "/auth/login/start", NOW)).text();
        let url = url("/auth/login/start");
        let started = run(vault
            .gate
            .login_start(PHONE, &[7; 96], &signed(&text, &url), NOW));
        assert_eq!(refusal(started), BAD);
    }
}

/// `holds` finds one way for a type that does not become a [`Caller`], and two for one that does, which does not
/// compile. The examples at [`Joiner`] say the same, but nextest does not run them.
trait NoCaller<Way> {
    fn holds() {}
}
impl<T> NoCaller<()> for T {}
impl<T: Into<Caller>> NoCaller<u8> for T {}

/// The same for a copy.
trait NoCopy<Way> {
    fn holds() {}
}
impl<T> NoCopy<()> for T {}
impl<T: Clone> NoCopy<u8> for T {}

#[test]
fn inv_4_no_result_becomes_a_caller_or_is_used_twice() {
    <Joiner<Invite> as NoCaller<_>>::holds();
    <Joiner<Link> as NoCaller<_>>::holds();
    <Joiner<Recovery> as NoCaller<_>>::holds();
    <Joiner<Invite> as NoCopy<_>>::holds();
    <Joiner<Link> as NoCopy<_>>::holds();
    <Joiner<Recovery> as NoCopy<_>>::holds();
}

#[test]
fn inv_4_the_three_results_and_the_caller_are_four_types() {
    let types = [
        TypeId::of::<Joiner<Invite>>(),
        TypeId::of::<Joiner<Link>>(),
        TypeId::of::<Joiner<Recovery>>(),
        TypeId::of::<Caller>(),
    ];
    for (at, one) in types.iter().enumerate() {
        assert!(!types[at + 1..].contains(one));
    }
}

#[test]
fn inv_4_an_unknown_key_and_a_wrong_signature_are_answered_as_an_unknown_device() {
    let door = Door::new();
    let strange = door.vault.proof_of(STRANGE, None, "/auth/login/start", NOW);
    let (text, url) = (strange.text(), url("/auth/login/start"));
    let signed = signed(&text, &url);
    let login = run(door.vault.gate.login_start(STRANGE, &[7; 96], &signed, NOW));
    let device = login.err().unwrap();
    let path = "/enrol/account";
    let unknown = door.proof(&key("stranger"), path);
    let forged = Proof {
        key: key("stranger"),
        ..door.proof(&key("invite"), path)
    };
    // A point of small order, which must not show that it is stored.
    door.change(|rows| {
        rows[0].asked_with = public(&key("damaged"));
        rows[0].stored = [0; 32];
        let again = Row {
            asked_with: public(&key("invite")),
            stored: public(&key("invite")),
            ..rows[0]
        };
        rows.push(again);
    });
    let damaged = door.proof(&key("damaged"), path);
    for (proof, is_damaged) in [(unknown, false), (forged, false), (damaged, true)] {
        let refused = door.first::<Invite>(&proof).err().unwrap();
        assert_eq!(refused.why, device.why);
        assert!(refused.nonce.is_none() && device.nonce.is_none());
        assert_eq!(refused.damaged_key, is_damaged);
    }
    // It counts like the others too, or the count would show it.
    for _ in 3..30 {
        let again = door.proof(&key("damaged"), path);
        assert_eq!(refusal(door.first::<Invite>(&again)), BAD);
    }
    let waits = Some((Refusal::Wait(900), false));
    assert_eq!(door.wrong(HOME, door.start), waits);
    let refused = door
        .first::<Invite>(&door.proof(&key("damaged"), path))
        .err();
    let refused = refused.unwrap();
    assert!(refused.damaged_key && refused.why == Refusal::Wait(900));
}

#[test]
fn inv_4_a_request_with_another_method_than_its_proof_is_refused_and_is_no_wrong_try() {
    for method in ["GET", "PUT", "post"] {
        let door = Door::new();
        for _ in 0..30 {
            let text = door.proof(&key("invite"), "/enrol/account").text();
            let head = Head {
                proof: Some(text.as_bytes()),
                method,
                base: BASE,
                path: "/enrol/account",
                address: HOME.parse().unwrap(),
            };
            let step =
                door.joining
                    .first_step::<Invite, _, _>(&door.vault.gate, &head, NOW, door.start);
            assert_eq!(refusal(run(step)), BAD, "{method}");
        }
        assert_eq!(door.wrong(HOME, door.start), BAD);
    }
}

#[test]
fn the_second_step_is_judged_with_the_time_of_the_account_when_the_clock_goes_back() {
    for (end, refused) in [
        (NOW + 51, None),
        (NOW + 50, Some((Refusal::BadProof, true))),
    ] {
        let door = Door::new();
        door.change(|rows| rows[0].end = end);
        let step = good(door.first::<Invite>(&door.proof(&key("invite"), "/enrol/account")));
        let account = door.vault.gate.proofs.account(ALICE);
        assert_eq!(account.time(NOW + 50), NOW + 50);
        door.asked();
        match no(door.second(step, NOW)) {
            Ok(joiner) => assert_eq!((joiner.time(), None), (NOW + 50, refused)),
            Err(no) => assert_eq!(Some(no), refused),
        }
        assert_eq!(door.asked(), [(Place::Invites, NOW + 50)]);
    }
}

#[test]
fn inv_4_the_signature_is_checked_with_the_stored_key_and_not_with_the_headers() {
    let door = Door::new();
    door.change(|rows| rows[0].stored = public(&key("another")));
    let proof = door.proof(&key("invite"), "/enrol/account");
    assert_eq!(refusal(door.first::<Invite>(&proof)), BAD);
}

#[test]
fn a_key_is_good_until_the_second_in_which_it_ends_at_both_steps() {
    for (end, first, second) in [
        (NOW, BAD, None),
        (NOW + 1, None, Some((Refusal::BadProof, true))),
        (NOW + 2, None, None),
    ] {
        let door = Door::new();
        door.change(|rows| rows[0].end = end);
        let proof = door.proof(&key("invite"), "/enrol/account");
        match no(door.first::<Invite>(&proof)) {
            Ok(step) => {
                assert_eq!(first, None);
                assert_eq!(refusal(door.second(step, NOW + 1)), second);
            }
            Err(no) => assert_eq!(Some(no), first),
        }
    }
}

#[test]
fn a_key_that_changes_between_the_steps_is_refused() {
    type Spoil = fn(&mut Row);
    let spoils: [(Spoil, Refusal); 2] = [
        (|row| row.stored = [9; 32], Refusal::BadProof),
        (|row| row.account = BOB, Refusal::OurFault),
    ];
    for (spoil, why) in spoils {
        let door = Door::new();
        let proof = door.proof(&key("invite"), "/enrol/account");
        let step = good(door.first::<Invite>(&proof));
        door.change(|rows| spoil(&mut rows[0]));
        assert_eq!(refusal(door.second(step, NOW)), Some((why, true)));
    }
}

#[test]
fn inv_4_the_proof_is_for_this_body_this_call_and_one_time() {
    let door = Door::new();
    let good_one = door.proof(&key("invite"), "/enrol/account");
    let other_body = Proof {
        body: b"{ }".to_vec(),
        ..door.proof(&key("invite"), "/enrol/account")
    };
    let step = good(door.first::<Invite>(&other_body));
    let refused = refusal(door.second(step, NOW));
    assert_eq!(refused, Some((Refusal::BadProof, true)));

    let _joiner = good(door.whole::<Invite>(&good_one));
    assert_eq!(refusal(door.first::<Invite>(&good_one)), BAD);

    let text = door.proof(&key("invite"), "/enrol/password/start").text();
    let moved = door.head::<Invite>(Some(&text), "/enrol/account", HOME, NOW, door.start);
    assert_eq!(refusal(moved), BAD);

    let with_token = Proof {
        ath: Some("token".to_owned()),
        ..door.proof(&key("invite"), "/enrol/account")
    };
    assert_eq!(refusal(door.first::<Invite>(&with_token)), BAD);
}

#[test]
fn nonces_and_used_ids_are_those_of_the_account() {
    let door = Door::new();
    let login = door.vault.proof(None, "/auth/refresh", NOW);
    let pair = door.vault.state().log_in(PHONE, NOW);
    good(
        door.vault
            .send_refresh(PHONE, &pair.refresh_token, &login, NOW),
    );
    let same_id = Proof {
        jti: login.jti,
        ..door.proof(&key("recovery"), "/recovery/wrap")
    };
    // The caches are apart (SCR-091): the id of the device's proof is new to a joiner, once.
    let _step = good(door.first::<Recovery>(&same_id));
    assert_eq!(refusal(door.first::<Recovery>(&same_id)), BAD);

    let strange_nonce = Proof {
        nonce: Some(door.vault.nonce(BOB, NOW)),
        ..door.proof(&key("recovery"), "/recovery/wrap")
    };
    let refused = door.first::<Recovery>(&strange_nonce).err().unwrap();
    assert_eq!(refused.why, Refusal::FreshNonce);
    let nonce = refused.nonce.unwrap().as_str().to_owned();
    assert_eq!(nonce, door.vault.nonce(ALICE, NOW));
}

#[test]
fn a_store_that_fails_lets_nobody_in_and_counts_nothing() {
    for (failure, why) in [
        (Failure::Away, Refusal::Away),
        (Failure::OurFault, Refusal::OurFault),
    ] {
        let door = Door::new();
        let step = good(door.first::<Link>(&door.proof(&key("link"), "/link/device")));
        *door.stored.fails.lock().unwrap() = Some(failure);
        assert_eq!(refusal(door.second(step, NOW)), Some((why, true)));
        for _ in 0..31 {
            assert_eq!(door.wrong(HOME, door.start), Some((why, false)));
        }
        *door.stored.fails.lock().unwrap() = None;
        assert_eq!(door.honest(HOME, door.start), None);
    }
}

#[test]
fn the_31st_wrong_try_of_an_address_in_an_hour_waits_and_a_good_request_passes() {
    let door = Door::new();
    for second in 0..30 {
        assert_eq!(door.wrong(HOME, door.after(second)), BAD);
    }
    let waits = |seconds| Some((Refusal::Wait(seconds), false));
    assert_eq!(door.wrong(HOME, door.after(30)), waits(900));
    // What cannot be right asks no store.
    door.asked();
    let nothing = door.head::<Link>(None, "/link/collect", HOME, NOW, door.after(30));
    assert_eq!(refusal(nothing), waits(900));
    assert_eq!(door.asked(), []);
    // The good key is never refused for the count.
    let proof = door.proof(&key("link"), "/link/collect");
    let step = door.head::<Link>(Some(&proof.text()), proof.path, HOME, NOW, door.after(30));
    let _joiner = good(door.second(good(step).value, NOW));
    assert_eq!(door.wrong("192.0.2.2", door.after(30)), BAD);

    // The oldest ends after an hour, and with it one place.
    assert_eq!(door.wrong(HOME, door.after(2700)), waits(900));
    assert_eq!(door.wrong(HOME, door.after(2701)), waits(899));
    let at = |micros| door.start + Duration::from_micros(micros);
    assert_eq!(door.wrong(HOME, at(3_598_500_000)), waits(2));
    assert_eq!(door.wrong(HOME, at(3_599_999_000)), waits(1));
    // Less than a millisecond is left, and never a wait of 0.
    assert_eq!(door.wrong(HOME, at(3_599_999_500)), waits(1));
    assert_eq!(door.wrong(HOME, door.after(3600)), BAD);
    assert_eq!(door.wrong(HOME, door.after(3600)), waits(1));
}

#[test]
fn what_a_stored_key_has_signed_is_no_wrong_try_however_it_is_refused() {
    type Spoil = fn(&mut Proof);
    let fresh = Some(Refusal::FreshNonce);
    let bad = Some(Refusal::BadProof);
    // The line of SCR-045 that each is refused for. `TokenHash` cannot come about without a token, and `Body` belongs to the
    // second step; `Replay` and `CacheFull` need more than one request.
    let signed: [(&str, Spoil, Option<Refusal>); 10] = [
        ("good", |_| {}, None),
        ("TooLarge", |proof| proof.jti = "j".repeat(2000), bad),
        ("ClaimsJson", |proof| proof.jti = "\"".to_owned(), bad),
        (
            "ClaimsShape",
            |proof| (proof.ath, proof.nonce) = (Some("token".to_owned()), None),
            bad,
        ),
        ("Url", |proof| proof.path = "/link/device", bad),
        ("TooOld", |proof| proof.iat = NOW - 61, bad),
        ("TooFarAhead", |proof| proof.iat = NOW + 61, bad),
        ("Jti", |proof| proof.jti = "j".repeat(65), bad),
        ("FreshNonce", |proof| proof.nonce = None, fresh),
        (
            "another nonce",
            |proof| proof.nonce = Some("n".to_owned()),
            fresh,
        ),
    ];
    for (name, spoil, why) in signed {
        let door = Door::new();
        for _ in 0..30 {
            let mut proof = door.proof(&key("link"), "/link/collect");
            spoil(&mut proof);
            let text = proof.text();
            let step = door.head::<Link>(Some(&text), "/link/collect", HOME, NOW, door.start);
            assert_eq!(refusal(step).map(|no| no.0), why, "{name}");
        }
        assert_eq!(door.wrong(HOME, door.start), BAD, "{name}");
    }

    // Replay.
    let door = Door::new();
    let proof = door.proof(&key("link"), "/link/collect");
    let _step = good(door.first::<Link>(&proof));
    for _ in 0..30 {
        assert_eq!(refusal(door.first::<Link>(&proof)), BAD);
    }
    assert_eq!(door.wrong(HOME, door.start), BAD);

    // CacheFull.
    let mut door = Door::new();
    let settings = Settings {
        max_entries: 1,
        limits: dpop::Limits::new(60, 60, 64).unwrap(),
        nonce_seconds: 300,
    };
    door.vault.gate = Gate::new(door.vault.store.clone(), door.vault.store.clone(), settings);
    assert_eq!(door.honest(HOME, door.start), None);
    for _ in 0..30 {
        assert_eq!(
            door.honest(HOME, door.start),
            Some((Refusal::FreshNonce, true))
        );
    }
    assert_eq!(door.wrong(HOME, door.start), BAD);

    // Body.
    let door = Door::new();
    for _ in 0..30 {
        let proof = Proof {
            body: b"{ }".to_vec(),
            ..door.proof(&key("link"), "/link/collect")
        };
        let step = good(door.first::<Link>(&proof));
        assert_eq!(
            refusal(door.second(step, NOW)),
            Some((Refusal::BadProof, true))
        );
    }
    assert_eq!(door.wrong(HOME, door.start), BAD);
}

// `TokenHash` and `Body` cannot come about at the first step, so this is asked directly.
#[test]
fn every_line_of_the_check_is_on_its_side_of_the_signature() {
    use dpop::Refusal as Line;
    let before = [
        Line::RevokedDevice,
        Line::UnknownDevice,
        Line::CompactForm,
        Line::HeaderJson,
        Line::HeaderShape,
        Line::Type,
        Line::Algorithm,
        Line::KeyForm,
        Line::OtherKey,
        Line::TokenKey,
        Line::Signature,
    ];
    let after = [
        Line::TooLarge,
        Line::ClaimsJson,
        Line::ClaimsShape,
        Line::Method,
        Line::Url,
        Line::TokenHash,
        Line::TooOld,
        Line::TooFarAhead,
        Line::Jti,
        Line::FreshNonce,
        Line::Replay,
        Line::CacheFull,
        Line::Body,
    ];
    assert!(!is_signed(dpop::Error::UnusableStoredKey));
    assert!(before.iter().all(|&line| !is_signed(line.into())));
    assert!(after.iter().all(|&line| is_signed(line.into())));
}

#[test]
fn what_no_stored_key_has_signed_is_a_wrong_try() {
    type Text = fn(String) -> Option<String>;
    let good_text = |door: &Door| door.proof(&key("link"), "/link/collect").text();
    let unsigned: [(&str, Text, usize); 5] = [
        ("no proof", |_| None, 0),
        ("no JWS", |_| Some("x".to_owned()), 0),
        ("too large", |text| Some(text + &"A".repeat(4096)), 0),
        ("a part too many", |text| Some(text + ".AA"), 0),
        (
            "another signature",
            |text| Some(format!("{}.{}", text.rsplit_once('.')?.0, "A".repeat(86))),
            30,
        ),
    ];
    for (name, spoil, asked) in unsigned {
        let door = Door::new();
        for _ in 0..30 {
            let text = spoil(good_text(&door));
            let step = door.head::<Link>(text.as_deref(), "/link/collect", HOME, NOW, door.start);
            assert_eq!(refusal(step), BAD, "{name}");
        }
        assert_eq!(door.asked().len(), asked, "{name}");
        let waits = Some((Refusal::Wait(900), false));
        assert_eq!(door.wrong(HOME, door.start), waits, "{name}");
    }
}

#[test]
fn an_address_is_an_ipv4_address_or_an_ipv6_network() {
    let same = [
        ("192.0.2.1", "::ffff:192.0.2.1"),
        ("2001:db8:0:1::1", "2001:db8:0:1:ffff:ffff:ffff:ffff"),
    ];
    let others = [
        ("192.0.2.1", "192.0.2.2"),
        ("::ffff:192.0.2.1", "::ffff:192.0.2.2"),
        ("2001:db8:0:1::1", "2001:db8:0:2::1"),
    ];
    for (one, other, shared) in same
        .map(|(one, other)| (one, other, true))
        .into_iter()
        .chain(others.map(|(one, other)| (one, other, false)))
    {
        let door = Door::new();
        for _ in 0..30 {
            assert_eq!(door.wrong(one, door.start), BAD);
        }
        let heard = if shared {
            Some((Refusal::Wait(900), false))
        } else {
            BAD
        };
        assert_eq!(door.wrong(other, door.start), heard, "{one} {other}");
    }
}

/// A store that is slow, so that other requests of the same address are counted meanwhile.
struct Slow(Arc<Mutex<Option<Change>>>);

impl Keys for Slow {
    async fn find(&self, _: Place, _: &[u8; 32], _: u64) -> Result<Option<Found>, Failure> {
        std::future::ready(()).await;
        let change = self.0.lock().unwrap().take();
        if let Some(change) = change {
            change();
        }
        Ok(None)
    }
}

/// One wrong try of [`HOME`].
fn slow_try(joining: &JoiningGate<Slow>, start: Instant) -> Option<No> {
    let vault = Vault::new();
    let stranger = Proof {
        named: key("stranger"),
        ..vault.proof(None, "/link/collect", NOW)
    };
    let text = stranger.text();
    let head = Head {
        proof: Some(text.as_bytes()),
        method: "POST",
        base: BASE,
        path: "/link/collect",
        address: HOME.parse().unwrap(),
    };
    refusal(run(joining.first_step::<Link, _, _>(
        &vault.gate,
        &head,
        NOW,
        start,
    )))
}

#[test]
fn requests_at_the_same_time_get_no_more_than_30_tries() {
    let start = Instant::now();
    let next: Arc<Mutex<Option<Change>>> = Arc::default();
    let joining = Arc::new(JoiningGate::new(Slow(Arc::clone(&next))));
    for _ in 0..29 {
        assert_eq!(slow_try(&joining, start), BAD);
    }
    // Another one uses up the last try while the key of this one is looked up.
    let inner = Arc::clone(&joining);
    let change: Change = Box::new(move || assert_eq!(slow_try(&inner, start), BAD));
    *next.lock().unwrap() = Some(change);
    let waits = Some((Refusal::Wait(900), false));
    assert_eq!(slow_try(&joining, start), waits);
    assert!(next.lock().unwrap().is_none());
}

#[test]
fn a_full_count_tells_a_new_address_nothing_and_stops_no_good_request() {
    let door = Door::new();
    let address = |at: u32| IpAddr::from((0x0a00_0000 + at).to_be_bytes()).to_string();
    for at in 0..1024 {
        assert_eq!(door.wrong(&address(at), door.start), BAD);
    }
    let waits = Some((Refusal::Wait(900), false));
    assert_eq!(door.wrong(HOME, door.start), waits);
    assert_eq!(door.honest(HOME, door.start), None);
    // One that is counted already goes on.
    assert_eq!(door.wrong(&address(0), door.after(1)), BAD);
    // After an hour there is room.
    assert_eq!(door.wrong(HOME, door.after(3600)), BAD);
}

#[test]
fn the_key_of_the_header_is_read_within_a_budget() {
    let vault = Vault::new();
    let text = vault.proof(None, "/link/device", NOW).text();
    let read = |text: &str, mut budget: Budget| key_to_look_up(text.as_bytes(), &mut budget);
    // The proof, and the 118 bytes and 6 members of the header of SCR-045's example.
    let exact = Budget {
        bytes: text.len() + 118,
        items: 6,
        depth: 2,
    };
    let own = Some(public(&key_of(PHONE)));
    assert_eq!(read(&text, exact), own);
    let bytes = exact.bytes - 1;
    assert_eq!(read(&text, Budget { bytes, ..exact }), None);
    assert_eq!(read(&text, Budget { items: 5, ..exact }), None);
    assert_eq!(read(&text, Budget { depth: 1, ..exact }), None);
    // Shorter than the proof itself.
    assert_eq!(read(&text, Budget { bytes: 1, ..exact }), None);
    for bad in ["", "..", "e30.e30.AA", &text[1..]] {
        assert_eq!(read(bad, WITHOUT_TOKEN), None, "{bad}");
    }
}

fn encoded(bytes: Vec<u8>) -> String {
    let json = inkfold_wire::write(&inkfold_wire::Bytes(bytes)).unwrap();
    String::from_utf8(json)
        .unwrap()
        .trim_matches('"')
        .to_owned()
}

proptest! {
    #[test]
    fn inv_5_a_readable_header_gives_a_key_of_32_bytes_and_none_of_another_length(
        x in vec(any::<u8>(), 0..80),
    ) {
        let good = Vault::new().proof(None, "/link/device", NOW).text();
        let rest = good.split_once('.').unwrap().1;
        let key: Vec<u8> = x.iter().copied().chain([7; 32]).take(32).collect();
        for x in [&x[..], &key, &key[..31], &[]] {
            let header = format!(
                r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{}"}}}}"#,
                encoded(x.to_vec())
            );
            let proof = format!("{}.{rest}", encoded(header.into_bytes()));
            let named = key_to_look_up(proof.as_bytes(), &mut { WITHOUT_TOKEN });
            prop_assert_eq!(named, <[u8; 32]>::try_from(x).ok());
        }
    }

    #[test]
    fn inv_5_any_bytes_give_a_key_within_the_budget_or_none(
        bytes in vec(any::<u8>(), 0..600),
        edits in vec((any::<prop::sample::Index>(), any::<u8>()), 0..3),
        header in vec(any::<u8>(), 0..99),
        (most, items, depth) in (0..1500_usize, 0..14_usize, 0..4_usize),
    ) {
        let vault = Vault::new();
        let good = vault.proof(None, "/link/device", NOW).text();
        let mut edited = good.clone().into_bytes();
        for (at, byte) in edits {
            let at = at.index(edited.len());
            edited[at] = byte;
        }
        // Any bytes as the header, in the form that the reader decodes.
        let rest = good.split_once('.').unwrap().1;
        let framed = format!("{}.{rest}", encoded(header)).into_bytes();
        let own = public(&key_of(PHONE));
        for proof in [bytes, edited, framed] {
            let given = Budget { bytes: most, items, depth };
            let mut left = given;
            let named = key_to_look_up(&proof, &mut left);
            prop_assert!(left.bytes <= given.bytes && left.items <= given.items);
            prop_assert!(named.is_none() || left.bytes + proof.len() < given.bytes);

            // Whatever gets past the header of the check has named the stored key here.
            let request = dpop::RequestWithoutToken { method: "POST", url: BASE };
            let proofs = vault.gate.proofs.account(ALICE);
            let stored = Standing::Registered(own);
            let checked = proofs
                .check_without_token(None, &proof, &mut { WITHOUT_TOKEN }, stored, &request, NOW);
            // The url is another one, so a good proof gets that far.
            let refused = checked.err();
            if matches!(refused, Some(dpop::Error::Refused(
                dpop::Refusal::Signature | dpop::Refusal::ClaimsJson | dpop::Refusal::Url
            ))) {
                prop_assert_eq!(key_to_look_up(&proof, &mut { WITHOUT_TOKEN }), Some(own));
            }
        }
    }
}

#[test]
fn inv_4_callers_without_a_device_have_one_cache_apart() {
    let mut door = Door::new();
    let settings = Settings {
        max_entries: 1,
        limits: dpop::Limits::new(60, 60, 64).unwrap(),
        nonce_seconds: 300,
    };
    door.vault.gate = Gate::new(door.vault.store.clone(), door.vault.store.clone(), settings);
    let full = Some((Refusal::FreshNonce, true));
    let link = door.proof(&key("link"), "/link/collect");
    let _link = good(door.first::<Link>(&link));
    // The id of one joining key is used for the other: they share the cache.
    let same_id = Proof {
        jti: link.jti.clone(),
        ..door.proof(&key("invite"), "/enrol/account")
    };
    assert_eq!(refusal(door.first::<Invite>(&same_id)), BAD);
    for (signer, path) in [("recovery", "/recovery/wrap"), ("invite", "/enrol/account")] {
        let proof = door.proof(&key(signer), path);
        let refused = match signer {
            "recovery" => refusal(door.first::<Recovery>(&proof)),
            _ => refusal(door.first::<Invite>(&proof)),
        };
        assert_eq!(refused, full, "{signer}");
    }
    // A registered device passes, and its own full cache does not stop a joiner.
    let pair = door.vault.state().log_in(PHONE, NOW);
    good(door.vault.refresh(&pair.refresh_token, NOW));
    assert_eq!(refusal(door.vault.refresh(&pair.refresh_token, NOW)), full);
    door.vault.gate.forget_device(PHONE);
    // The drop of a device leaves the joiners' cache as full as it was.
    let recovery = door.proof(&key("recovery"), "/recovery/wrap");
    assert_eq!(refusal(door.first::<Recovery>(&recovery)), full);

    let mut door = Door::new();
    door.vault.gate = Gate::new(door.vault.store.clone(), door.vault.store.clone(), settings);
    let pair = door.vault.state().log_in(PHONE, NOW);
    good(door.vault.refresh(&pair.refresh_token, NOW));
    assert_eq!(refusal(door.vault.refresh(&pair.refresh_token, NOW)), full);
    let _joiner = good(door.whole::<Link>(&door.proof(&key("link"), "/link/collect")));
}
