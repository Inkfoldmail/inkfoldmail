//! Card T37d: callers without a device (SCR-070, tests 3 and 4, as far as they are the gate's).

use std::any::TypeId;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;

use super::fixture::*;
use super::*;
use crate::dpop::key_to_look_up;
use crate::gate::joining::{
    FirstStep, Found, Head, Invite, Joiner, JoiningGate, Keys, Kind, Link, Place, Recovery,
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
    assert_eq!(door.honest(HOME, door.start), waits);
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
fn the_31st_wrong_try_of_an_address_in_an_hour_waits_and_asks_nothing() {
    let door = Door::new();
    for second in 0..30 {
        assert_eq!(door.wrong(HOME, door.after(second)), BAD);
    }
    door.asked();
    let waits = |seconds| Some((Refusal::Wait(seconds), false));
    assert_eq!(door.wrong(HOME, door.after(30)), waits(900));
    // The good key too, so the wait tells nothing of the key.
    assert_eq!(door.honest(HOME, door.after(30)), waits(900));
    assert_eq!(door.asked(), []);
    assert_eq!(door.honest("192.0.2.2", door.after(30)), None);

    // The oldest ends after an hour, and with it one place.
    assert_eq!(door.honest(HOME, door.after(2700)), waits(900));
    assert_eq!(door.honest(HOME, door.after(2701)), waits(899));
    let sooner = door.start + Duration::from_millis(3_598_500);
    assert_eq!(door.honest(HOME, sooner), waits(2));
    let almost = door.start + Duration::from_millis(3_599_999);
    assert_eq!(door.honest(HOME, almost), waits(1));
    assert_eq!(door.honest(HOME, door.after(3600)), None);
    assert_eq!(door.wrong(HOME, door.after(3600)), BAD);
    assert_eq!(door.wrong(HOME, door.after(3600)), waits(1));
}

#[test]
fn what_is_signed_with_a_stored_key_is_no_wrong_try_and_everything_else_is() {
    type Spoil = fn(&mut Proof);
    type Text = fn(String) -> Option<String>;
    let signed: [(Spoil, Option<Refusal>); 4] = [
        (|_| {}, None),
        (|proof| proof.nonce = None, Some(Refusal::FreshNonce)),
        (|proof| proof.iat = 0, Some(Refusal::BadProof)),
        (|proof| proof.path = "/link/device", Some(Refusal::BadProof)),
    ];
    for (spoil, why) in signed {
        let door = Door::new();
        for _ in 0..31 {
            let mut proof = door.proof(&key("link"), "/link/collect");
            spoil(&mut proof);
            let text = proof.text();
            let step = door.head::<Link>(Some(&text), "/link/collect", HOME, NOW, door.start);
            assert_eq!(refusal(step).map(|no| no.0), why);
        }
        assert_eq!(door.honest(HOME, door.start), None);
    }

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
        assert_eq!(door.honest(HOME, door.start), waits, "{name}");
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
        let waits = shared.then_some((Refusal::Wait(900), false));
        assert_eq!(door.honest(other, door.start), waits, "{one} {other}");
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
