//! Task card T22d1: the open login, the password change and the backoff, against a real OPAQUE client.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::fs;
use std::marker::PhantomData;
use std::path::Path;

use inkfold_wire::{AccountId, DeviceId};
use opaque_ke::argon2::Argon2;
use opaque_ke::errors::ProtocolError;
use opaque_ke::ksf::{Identity, Ksf};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    Ristretto255, TripleDh,
};
use proptest::prelude::*;
use rand_core::OsRng;
use sha2::Sha512;

use super::{Confirmed, LoggedIn, Logins, Open, Record, Refusal, Started, password_finish};
use crate::opaque::{LoginState, ServerSetup, key_stretching};

/// The client's side of the suite, as in the tests of `opaque`.
struct Client<K>(PhantomData<K>);

impl<K: Ksf + 'static> CipherSuite for Client<K> {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = K;
}

const ACCOUNT: AccountId = AccountId([1; 16]);
const PHONE: DeviceId = DeviceId([2; 16]);
const LAPTOP: DeviceId = DeviceId([3; 16]);
const PASSWORD: &[u8] = b"throwaway-1";
const NEW_PASSWORD: &[u8] = b"throwaway-2";
const MADE_UP_KE3: [u8; 64] = [7; 64];
/// An odd first byte is never a valid ristretto255 point.
const MALFORMED: u8 = 1;
/// After 10 starts and more the wait is 900 s, so this is always free.
const LATER: u64 = 1_000;

/// The client's half of a login: KE1 goes out, KE2 comes in, KE3 or a refusal comes out.
struct Attempt<K: Ksf + 'static> {
    client: ClientLogin<Client<K>>,
    password: &'static [u8],
    ke1: [u8; 96],
}

impl<K: Ksf + 'static> Attempt<K> {
    fn new(password: &'static [u8]) -> Self {
        let started = ClientLogin::<Client<K>>::start(&mut OsRng, password).unwrap();
        Self {
            client: started.state,
            password,
            ke1: started.message.serialize()[..].try_into().unwrap(),
        }
    }

    fn ke3(self, ke2: &[u8], stretching: Option<&K>) -> Result<[u8; 64], ProtocolError> {
        let settings = ClientLoginFinishParameters::new(
            Some(b"inkfoldmail/opaque/v1"),
            Identifiers::default(),
            stretching,
        );
        let ke2 = CredentialResponse::deserialize(ke2)?;
        let done = self
            .client
            .finish(&mut OsRng, self.password, ke2, settings)?;
        Ok(done.message.serialize()[..].try_into().unwrap())
    }
}

/// The client's half of a password change: the request, then the upload.
struct Change<K: Ksf + 'static> {
    client: ClientRegistration<Client<K>>,
    password: &'static [u8],
    request: [u8; 32],
}

impl<K: Ksf + 'static> Change<K> {
    fn new(password: &'static [u8]) -> Self {
        let started = ClientRegistration::<Client<K>>::start(&mut OsRng, password).unwrap();
        Self {
            client: started.state,
            password,
            request: started.message.serialize()[..].try_into().unwrap(),
        }
    }

    fn upload(self, response: &[u8], stretching: Option<&K>) -> [u8; 192] {
        let settings = ClientRegistrationFinishParameters::new(Identifiers::default(), stretching);
        let response = RegistrationResponse::deserialize(response).unwrap();
        let done = self
            .client
            .finish(&mut OsRng, self.password, response, settings)
            .unwrap();
        done.message.serialize()[..].try_into().unwrap()
    }
}

type Fast = Attempt<Identity>;
type FastChange = Change<Identity>;

/// One account and the caller's side: the stored record, and what the caller does with a finished login.
struct Vault {
    setup: ServerSetup,
    record: Option<Vec<u8>>,
    logins: Logins,
}

impl Vault {
    fn new() -> Self {
        let mut vault = Self {
            setup: ServerSetup::generate().unwrap(),
            record: None,
            logins: Logins::new(60),
        };
        let change = FastChange::new(PASSWORD);
        let response = vault
            .setup
            .registration_start(&ACCOUNT.0, &change.request)
            .unwrap();
        vault.store(&change.upload(&response, None));
        vault
    }

    fn store(&mut self, upload: &[u8; 192]) {
        self.record = Some(password_finish(upload).unwrap().as_bytes().to_vec());
    }

    fn start(&mut self, device: DeviceId, ke1: &[u8; 96], now: u64) -> Result<Started, Refusal> {
        let record = self.record.as_deref();
        self.logins
            .login_start(&self.setup, ACCOUNT, device, record, ke1, now)
    }

    /// A start with a KE1 of its own, for the backoff.
    fn guess(&mut self, device: DeviceId, now: u64) -> Result<(), Refusal> {
        self.start(device, &Fast::new(b"guess").ke1, now)
            .map(|_| ())
    }

    fn password_start(
        &mut self,
        device: DeviceId,
        request: &[u8; 32],
        now: u64,
    ) -> Result<[u8; 64], Refusal> {
        self.logins
            .password_start(&self.setup, ACCOUNT, device, request, now)
    }

    fn password_guess(&mut self, device: DeviceId, now: u64) -> Result<(), Refusal> {
        let request = FastChange::new(b"guess").request;
        self.password_start(device, &request, now).map(|_| ())
    }

    /// Starts a login with a password and gives its KE3.
    fn open(&mut self, device: DeviceId, password: &'static [u8], now: u64) -> [u8; 64] {
        let attempt = Fast::new(password);
        let ke2 = self.start(device, &attempt.ke1, now).unwrap().ke2;
        attempt.ke3(&ke2, None).unwrap()
    }

    /// What the caller must do: confirm the record, store tokens, and only then report it.
    fn finish(&mut self, device: DeviceId, ke3: &[u8; 64], now: u64) -> Result<(), Refusal> {
        let login = self.logins.login_finish(device, ke3, now)?;
        assert_eq!(login.account(), ACCOUNT);
        let login = login.confirm(self.record.as_deref())?;
        assert!(login.account() == ACCOUNT && login.device() == device);
        self.logins.tokens_stored(login);
        Ok(())
    }

    fn change_password(&mut self, device: DeviceId, now: u64) {
        let change = FastChange::new(NEW_PASSWORD);
        let response = self.password_start(device, &change.request, now).unwrap();
        self.store(&change.upload(&response, None));
    }
}

fn confirmed(record: Option<&[u8]>, login: LoggedIn) -> Confirmed {
    let Ok(confirmed) = login.confirm(record) else {
        panic!("the record is still the stored one")
    };
    confirmed
}

const FAILED: Result<(), Refusal> = Err(Refusal::LoginFailed);

fn wait(seconds: u64) -> Result<(), Refusal> {
    Err(Refusal::Wait(seconds))
}

// --- The open login ---

#[test]
fn a_login_with_the_products_settings_finishes_once() {
    let stretching = key_stretching().unwrap();
    let mut vault = Vault::new();
    let change = Change::<Argon2<'static>>::new(PASSWORD);
    let response = vault.password_start(PHONE, &change.request, 0).unwrap();
    vault.store(&change.upload(&response, Some(&stretching)));

    let attempt = Attempt::<Argon2<'static>>::new(PASSWORD);
    let started = vault.start(PHONE, &attempt.ke1, 1).unwrap();
    assert!(!started.damaged_record);
    let ke3 = attempt.ke3(&started.ke2, Some(&stretching)).unwrap();
    assert_eq!(vault.finish(PHONE, &ke3, 2), Ok(()));
    assert_eq!(vault.finish(PHONE, &ke3, 2), FAILED);
}

#[test]
fn a_finish_without_a_start_fails() {
    assert_eq!(Vault::new().finish(PHONE, &MADE_UP_KE3, 0), FAILED);
}

#[test]
fn an_open_login_lasts_60_seconds() {
    for (age, result) in [(60, Ok(())), (61, FAILED)] {
        let mut vault = Vault::new();
        let ke3 = vault.open(PHONE, PASSWORD, 5);
        assert_eq!(vault.finish(PHONE, &ke3, 5 + age), result, "{age} s");
    }
}

#[test]
fn an_old_login_is_wiped_at_the_next_call_of_any_device() {
    let mut vault = Vault::new();
    for later_call in [
        Vault::guess as fn(&mut Vault, DeviceId, u64) -> _,
        Vault::password_guess,
        |vault, device, now| vault.finish(device, &MADE_UP_KE3, now),
    ] {
        vault.logins = Logins::new(60);
        vault.open(PHONE, PASSWORD, 0);
        later_call(&mut vault, LAPTOP, 60).ok();
        assert!(vault.logins.devices[&PHONE].open.is_some());
        later_call(&mut vault, LAPTOP, 61).ok();
        assert!(vault.logins.devices[&PHONE].open.is_none());
        // The wait does not go with it.
        assert_eq!(vault.logins.devices[&PHONE].starts, 1);
    }
}

#[test]
fn a_second_start_replaces_the_first() {
    let mut vault = Vault::new();
    let first = vault.open(PHONE, PASSWORD, 0);
    let second = vault.open(PHONE, PASSWORD, 1);
    assert_eq!(vault.finish(PHONE, &first, 1), FAILED);
    // The wrong KE3 has used the open login up.
    assert_eq!(vault.finish(PHONE, &second, 1), FAILED);

    let _replaced = vault.open(PHONE, PASSWORD, LATER);
    let last = vault.open(PHONE, PASSWORD, 2 * LATER);
    assert_eq!(vault.finish(PHONE, &last, 2 * LATER), Ok(()));
}

#[test]
fn a_ke3_is_good_for_its_own_device_only() {
    let mut vault = Vault::new();
    let phone = vault.open(PHONE, PASSWORD, 0);
    let laptop = vault.open(LAPTOP, PASSWORD, 0);
    assert_eq!(vault.finish(LAPTOP, &phone, 0), FAILED);
    assert_eq!(vault.finish(LAPTOP, &laptop, 0), FAILED);
    assert_eq!(vault.finish(PHONE, &phone, 0), Ok(()));
}

#[test]
fn a_start_that_is_refused_leaves_the_open_login_alone() {
    let mut vault = Vault::new();
    let ke3 = vault.open(PHONE, PASSWORD, 0);
    assert_eq!(vault.guess(PHONE, 0), wait(1));
    let malformed = vault.start(PHONE, &[MALFORMED; 96], 1).err();
    assert_eq!(malformed, Some(Refusal::Malformed));
    assert_eq!(vault.finish(PHONE, &ke3, 1), Ok(()));
}

#[test]
fn a_password_start_leaves_the_open_login_of_its_device_alone() {
    let mut vault = Vault::new();
    let ke3 = vault.open(PHONE, PASSWORD, 0);
    assert_eq!(vault.password_guess(PHONE, 1), Ok(()));
    assert_eq!(vault.finish(PHONE, &ke3, 1), Ok(()));
}

#[test]
fn a_start_that_is_refused_drops_the_old_logins_too() {
    let mut vault = Vault::new();
    vault.open(LAPTOP, PASSWORD, 0);
    // The phone's third start at 60 s makes it wait 4 s.
    for now in [0, 1, 60] {
        assert_eq!(vault.guess(PHONE, now), Ok(()));
    }
    assert!(vault.logins.devices[&LAPTOP].open.is_some());
    assert_eq!(vault.guess(PHONE, 61), wait(3));
    assert!(vault.logins.devices[&LAPTOP].open.is_none());
}

// --- What a client may notice ---

/// The four accounts that a client must not tell apart: the stored record, and whether the caller hears that
/// it is damaged.
fn accounts_that_fail(good: &[u8]) -> Vec<(&'static str, Option<Vec<u8>>, bool)> {
    let mut changed = good.to_vec();
    changed[100] ^= 1;
    vec![
        ("a wrong password", Some(good.to_vec()), false),
        ("no record", None, false),
        ("zeros", Some(vec![0; 192]), true),
        ("cut short", Some(good[..191].to_vec()), true),
        ("too long", Some([good, &[0]].concat()), true),
        ("empty", Some(Vec::new()), true),
        // It still decodes, so nobody hears of it.
        ("a changed byte", Some(changed), false),
    ]
}

#[test]
fn no_record_a_damaged_one_and_a_wrong_password_look_alike() {
    let mut vault = Vault::new();
    let good = vault.record.clone().unwrap();
    for (name, record, damaged) in accounts_that_fail(&good) {
        vault.record = record;
        vault.logins = Logins::new(60);
        for (now, next_wait) in [(0, 1), (1, 2), (3, 4), (7, 8)] {
            let malformed = vault.start(PHONE, &[MALFORMED; 96], now).err();
            assert_eq!(malformed, Some(Refusal::Malformed), "{name}");

            // The type gives KE2 its one length.
            let attempt = Fast::new(b"wrong");
            let started = vault.start(PHONE, &attempt.ke1, now).unwrap();
            assert_eq!(started.damaged_record, damaged, "{name}");
            let client = attempt.ke3(&started.ke2, None).err();
            assert_eq!(client, Some(ProtocolError::InvalidLoginError), "{name}");
            assert_eq!(vault.finish(PHONE, &MADE_UP_KE3, now), FAILED, "{name}");
            assert_eq!(vault.guess(PHONE, now), wait(next_wait), "{name}");
        }
    }
}

/// The first 32 bytes of KE2 come from the password function and the account id alone (RFC 9807), so a
/// damaged record or a missing one must not change them.
#[test]
fn the_user_id_is_the_16_bytes_of_the_account() {
    let mut vault = Vault::new();
    let ke1 = Fast::new(PASSWORD).ke1;
    let expected = vault.setup.login_start(&[1; 16], None, &ke1).unwrap().1;
    let good = vault.record.clone().unwrap();
    for (name, record, _) in accounts_that_fail(&good) {
        vault.record = record;
        vault.logins = Logins::new(60);
        let ke2 = vault.start(PHONE, &ke1, 0).unwrap().ke2;
        assert_eq!(ke2[..32], expected[..32], "{name}");
    }
}

// --- The backoff ---

/// Times worked out by hand from "1 s × 2ⁿ, capped at 15 minutes": the first start is free, then 1, 2, 4 …
/// 512, 900 and 900 s.
const FREE_AT: [u64; 14] = [
    0, 1, 3, 7, 15, 31, 63, 127, 255, 511, 1_023, 1_923, 2_823, 3_723,
];

type Guess = fn(&mut Vault, DeviceId, u64) -> Result<(), Refusal>;

#[test]
fn each_step_of_the_backoff_from_both_sides() {
    let mixed: [Guess; 3] = [Vault::guess, Vault::password_guess, Vault::password_guess];
    for guesses in [
        [Vault::guess as Guess; 3],
        [Vault::password_guess as Guess; 3],
        mixed,
    ] {
        let mut vault = Vault::new();
        for (index, window) in FREE_AT.windows(2).enumerate() {
            let [now, next] = window else { unreachable!() };
            assert_eq!(guesses[index % 3](&mut vault, PHONE, *now), Ok(()));
            // Two refused ones of each kind: a start inside the wait neither counts nor lengthens it.
            for refused in [Vault::guess as Guess, Vault::password_guess] {
                assert_eq!(refused(&mut vault, PHONE, *now), wait(next - now));
                assert_eq!(refused(&mut vault, PHONE, next - 1), wait(1));
            }
        }
    }
}

#[test]
fn the_wait_never_grows_past_15_minutes() {
    let mut vault = Vault::new();
    let mut now = 0;
    // Past 32 and 64, where a shift would overflow.
    for start in 1..=70 {
        assert_eq!(vault.guess(PHONE, now), Ok(()));
        if start >= 11 {
            assert_eq!(vault.guess(PHONE, now), wait(900));
        }
        now += 900;
    }
    vault.logins.devices.get_mut(&PHONE).unwrap().starts = u32::MAX;
    assert_eq!(vault.guess(PHONE, now), Ok(()));
    assert_eq!(vault.guess(PHONE, now), wait(900));
    assert_eq!(vault.guess(PHONE, now + 900), Ok(()));
    // A time that runs back is a mistake of the caller. No answer says more than 900 s, but the wait ends only
    // when the clock has caught up.
    assert_eq!(vault.guess(PHONE, 0), wait(900));
}

#[test]
fn a_malformed_start_does_not_count_and_does_not_skip_the_wait() {
    let mut vault = Vault::new();
    let malformed = |vault: &mut Vault, now| {
        [
            vault.start(PHONE, &[MALFORMED; 96], now).err(),
            vault.password_start(PHONE, &[MALFORMED; 32], now).err(),
        ]
    };
    assert_eq!(malformed(&mut vault, 0), [Some(Refusal::Malformed); 2]);
    // Nothing is kept for a device that never started.
    assert!(vault.logins.devices.is_empty());
    assert_eq!(vault.guess(PHONE, 0), Ok(()));
    assert_eq!(malformed(&mut vault, 0), [Some(Refusal::Wait(1)); 2]);
    assert_eq!(malformed(&mut vault, 1), [Some(Refusal::Malformed); 2]);
    assert_eq!(vault.guess(PHONE, 1), Ok(()));
    assert_eq!(vault.guess(PHONE, 1), wait(2));
}

#[test]
fn a_finished_login_sets_the_count_back_once_its_tokens_are_stored() {
    let mut vault = Vault::new();
    for now in [0, 1, 3] {
        assert_eq!(vault.guess(PHONE, now), Ok(()));
    }
    let ke3 = vault.open(PHONE, PASSWORD, 7);
    let login = vault.logins.login_finish(PHONE, &ke3, 7);
    let Ok(login) = login else {
        panic!("the login is good")
    };
    // The tokens are not stored yet.
    assert_eq!(vault.guess(PHONE, 7), wait(8));
    vault
        .logins
        .tokens_stored(confirmed(vault.record.as_deref(), login));
    assert_eq!(vault.password_guess(PHONE, 7), Ok(()));
    assert_eq!(vault.password_guess(PHONE, 7), wait(1));
}

#[test]
fn a_start_between_a_finish_and_its_tokens_stays_open() {
    let mut vault = Vault::new();
    let ke3 = vault.open(PHONE, PASSWORD, 0);
    let Ok(login) = vault.logins.login_finish(PHONE, &ke3, 0) else {
        panic!("the login is good")
    };
    let second = vault.open(PHONE, PASSWORD, 1);
    vault
        .logins
        .tokens_stored(confirmed(vault.record.as_deref(), login));
    assert_eq!(vault.finish(PHONE, &second, 1), Ok(()));
}

/// The CTO's ruling of 2026-12-29: a thief with one device cannot make the member's other devices wait.
#[test]
fn two_devices_of_one_account_share_nothing() {
    let mut vault = Vault::new();
    for now in &FREE_AT[..11] {
        assert_eq!(vault.guess(PHONE, *now), Ok(()));
    }
    assert_eq!(vault.guess(PHONE, 1_023), wait(900));
    let ke3 = vault.open(LAPTOP, PASSWORD, 1_023);
    assert_eq!(vault.password_guess(LAPTOP, 1_023), wait(1));
    // The success sets its own device back and no other.
    assert_eq!(vault.finish(LAPTOP, &ke3, 1_023), Ok(()));
    assert_eq!(vault.password_guess(LAPTOP, 1_023), Ok(()));
    assert_eq!(vault.guess(PHONE, 1_023), wait(900));
}

#[test]
fn a_finish_that_fails_does_not_set_the_count_back() {
    let mut vault = Vault::new();
    for (now, next_wait) in [(0, 1), (1, 2), (3, 4)] {
        vault.open(PHONE, PASSWORD, now);
        // A wrong KE3, then no open login.
        assert_eq!(vault.finish(PHONE, &MADE_UP_KE3, now), FAILED);
        assert_eq!(vault.finish(PHONE, &MADE_UP_KE3, now), FAILED);
        assert_eq!(vault.guess(PHONE, now), wait(next_wait));
    }
}

#[test]
fn a_device_that_is_gone_leaves_nothing_behind() {
    let mut vault = Vault::new();
    let phone = vault.open(PHONE, PASSWORD, 0);
    let laptop = vault.open(LAPTOP, PASSWORD, 0);
    let Ok(login) = vault.logins.login_finish(PHONE, &phone, 0) else {
        panic!("the login is good")
    };
    vault.logins.forget(PHONE);
    // A login that was being stored meanwhile does not bring the entry back.
    vault
        .logins
        .tokens_stored(confirmed(vault.record.as_deref(), login));
    assert!(vault.logins.devices.keys().eq(&[LAPTOP]));
    assert_eq!(vault.finish(LAPTOP, &laptop, 0), Ok(()));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Any mix of starts at any times, against the table of times: a start is answered exactly when the wait
    /// after the last answered one is over, whichever kind either was.
    #[test]
    fn no_order_of_starts_skips_the_backoff(
        steps in prop::collection::vec((0..2_u8, any::<bool>(), 0..4_u64, 0..600_u64), 1..40),
    ) {
        let waits: Vec<u64> = FREE_AT.windows(2).map(|pair| pair[1] - pair[0]).collect();
        let mut vault = Vault::new();
        let mut now = 0;
        let mut answered = [(0_usize, 0_u64); 2];
        for (who, password, small, large) in steps {
            now += if small == 0 { large } else { small };
            let who = usize::from(who);
            let guess: Guess = if password { Vault::password_guess } else { Vault::guess };
            let (count, last) = answered[who];
            let free_at = count.checked_sub(1).map_or(0, |at| last + waits[at.min(waits.len() - 1)]);
            let result = guess(&mut vault, [PHONE, LAPTOP][who], now);
            if now >= free_at {
                prop_assert_eq!(result, Ok(()));
                answered[who] = (count + 1, now);
            } else {
                prop_assert_eq!(result, wait(free_at - now));
            }
        }
    }
}

// --- The budget of the account (SCR-103) ---

const OTHER_ACCOUNT: AccountId = AccountId([9; 16]);

impl Vault {
    fn register(&mut self, account: AccountId, now: u64) -> Result<(), Refusal> {
        let request = FastChange::new(b"guess").request;
        self.logins
            .register_start(&self.setup, account, &request, now)
            .map(|_| ())
    }

    /// Exactly this many starts are left to the account. It has none afterwards.
    #[track_caller]
    fn has_left(&mut self, account: AccountId, tries: usize, now: u64) {
        for _ in 0..tries {
            assert_eq!(self.register(account, now), Ok(()));
        }
        assert_eq!(self.register(account, now), wait(450));
    }
}

#[test]
fn every_kind_of_start_and_every_device_takes_from_one_budget() {
    let mut vault = Vault::new();
    vault.guess(PHONE, 0).unwrap();
    vault.password_guess(LAPTOP, 0).unwrap();
    vault.has_left(ACCOUNT, 20, 0);
    vault.has_left(OTHER_ACCOUNT, 22, 0);
    assert_eq!(vault.guess(DeviceId([4; 16]), 0), wait(450));
}

#[test]
fn one_try_comes_back_every_450_s_and_never_more_than_22() {
    let mut vault = Vault::new();
    vault.has_left(ACCOUNT, 22, 0);
    assert_eq!(vault.register(ACCOUNT, 449), wait(1));
    vault.has_left(ACCOUNT, 1, 450);
    // Half a try is not lost: it began at 450 s.
    vault.has_left(ACCOUNT, 2, 450 + 900);
    let full = 1_350 + 9_900;
    vault.has_left(ACCOUNT, 22, full);
    vault.has_left(ACCOUNT, 21, full + 9_899 - 449);
    vault.has_left(ACCOUNT, 22, full + 1_000_000);
}

/// SCR-103, section 3: 213 on the first day and 192 on each later one.
#[test]
fn an_account_has_213_tries_on_its_first_day_and_192_on_each_later_one() {
    let mut vault = Vault::new();
    let mut now = 0;
    let days = [1, 2, 3].map(|day| {
        let mut tries = 0;
        while now < day * 86_400 {
            match vault.register(ACCOUNT, now) {
                Ok(()) if tries < 300 => tries += 1,
                Err(Refusal::Wait(seconds)) => now += seconds,
                other => panic!("{other:?}"),
            }
        }
        tries
    });
    assert_eq!(days, [213, 192, 192]);
}

#[test]
fn neither_a_login_nor_a_new_password_nor_a_device_that_is_gone_gives_a_try_back() {
    let mut vault = Vault::new();
    let ke3 = vault.open(PHONE, PASSWORD, 0);
    assert_eq!(vault.finish(PHONE, &ke3, 0), Ok(()));
    vault.change_password(PHONE, 0);
    vault.logins.forget(PHONE);
    vault.has_left(ACCOUNT, 20, 0);
}

#[test]
fn a_start_that_is_refused_takes_no_try() {
    let mut vault = Vault::new();
    vault.guess(PHONE, 0).unwrap();
    for _ in 0..30 {
        assert_eq!(vault.guess(PHONE, 0), wait(1));
        assert_eq!(vault.password_guess(PHONE, 0), wait(1));
        let malformed = [
            vault.start(LAPTOP, &[MALFORMED; 96], 0).err(),
            vault.password_start(LAPTOP, &[MALFORMED; 32], 0).err(),
            vault
                .logins
                .register_start(&vault.setup, ACCOUNT, &[MALFORMED; 32], 0)
                .err(),
        ];
        assert_eq!(malformed, [Some(Refusal::Malformed); 3]);
    }
    vault.has_left(ACCOUNT, 21, 0);
    // Nor does one that finds the budget empty make the wait longer.
    assert_eq!(vault.register(ACCOUNT, 449), wait(1));
    // Nothing is kept for an account that never got an answer.
    let malformed = &[MALFORMED; 32];
    let setup = &vault.setup;
    let refused = vault
        .logins
        .register_start(setup, OTHER_ACCOUNT, malformed, 0);
    assert_eq!(refused, Err(Refusal::Malformed));
    assert!(vault.logins.budgets.keys().eq(&[ACCOUNT]));
}

#[test]
fn if_both_limits_refuse_the_longer_time_is_answered() {
    let mut vault = Vault::new();
    vault.guess(PHONE, 0).unwrap();
    vault.has_left(ACCOUNT, 21, 0);
    assert_eq!(vault.guess(PHONE, 0), wait(450));

    let mut vault = Vault::new();
    for now in &FREE_AT[..11] {
        vault.guess(PHONE, *now).unwrap();
    }
    // Two of the eleven are back, and the next one comes at 1,350 s.
    for _ in 0..13 {
        assert_eq!(vault.register(ACCOUNT, 1_023), Ok(()));
    }
    assert_eq!(vault.register(ACCOUNT, 1_023), wait(327));
    assert_eq!(vault.guess(PHONE, 1_023), wait(900));
}

#[test]
fn a_clock_that_runs_back_never_makes_the_budget_say_more_than_450_s() {
    let mut vault = Vault::new();
    vault.has_left(ACCOUNT, 22, 100_000);
    assert_eq!(vault.register(ACCOUNT, 0), wait(450));
}

/// The ruling of 2026-12-29 still holds: the member's other device is not kept out.
#[test]
fn one_device_that_tries_for_seven_days_keeps_no_other_device_from_logging_in() {
    let mut vault = Vault::new();
    let mut thief = 0;
    for hour in 1..=7 * 24 {
        let now = hour * 3_600;
        while thief <= now {
            match vault.guess(PHONE, thief) {
                Ok(()) => {}
                Err(Refusal::Wait(seconds)) => thief += seconds,
                other => panic!("{other:?}"),
            }
        }
        let ke3 = vault.open(LAPTOP, PASSWORD, now);
        assert_eq!(vault.finish(LAPTOP, &ke3, now), Ok(()), "hour {hour}");
    }
}

// --- The two maps ---

fn number(number: usize) -> [u8; 16] {
    (u128::MAX - number as u128).to_be_bytes()
}

fn seen(last_start: u64) -> super::Device {
    super::Device {
        starts: 1,
        last_start,
        open: None,
    }
}

#[test]
fn a_device_is_forgotten_9900_s_after_its_last_start_and_a_budget_when_it_is_full() {
    let mut vault = Vault::new();
    vault.open(PHONE, PASSWORD, 0);
    vault.guess(PHONE, 1).unwrap();
    // A login that succeeds leaves the entry, and does not make it live longer.
    let ke3 = vault.open(LAPTOP, PASSWORD, 1);
    vault.finish(LAPTOP, &ke3, 2).unwrap();
    let budgets = |vault: &Vault| vault.logins.budgets.len();

    // Three tries are missing, the first since 0 s.
    vault.register(OTHER_ACCOUNT, 1_349).unwrap();
    assert_eq!(budgets(&vault), 2);
    vault.register(OTHER_ACCOUNT, 1_350).unwrap();
    assert_eq!(budgets(&vault), 1);

    vault.register(OTHER_ACCOUNT, 9_900).unwrap();
    assert!(vault.logins.remembers(PHONE) && vault.logins.remembers(LAPTOP));
    assert_eq!(vault.logins.devices[&PHONE].starts, 2);
    vault.register(OTHER_ACCOUNT, 9_901).unwrap();
    assert!(vault.logins.devices.is_empty());
    // Its count is gone with it.
    vault.guess(PHONE, 9_901).unwrap();
    assert_eq!(vault.guess(PHONE, 9_901), wait(1));
}

#[test]
fn at_the_ceiling_a_new_device_waits_for_the_next_entry_that_goes() {
    let mut vault = Vault::new();
    vault.logins.devices.insert(PHONE, seen(100));
    let others = (1..16_384).map(|n| (DeviceId(number(n)), seen(200)));
    vault.logins.devices.extend(others);
    assert_eq!(vault.guess(LAPTOP, 300), Err(Refusal::Full(900)));
    assert_eq!(vault.password_guess(LAPTOP, 9_990), Err(Refusal::Full(10)));
    assert_eq!(vault.guess(LAPTOP, 9_999), Err(Refusal::Full(1)));
    assert_eq!(vault.logins.devices.len(), 16_384);
    // One without a device needs no entry here, and one with an entry is served, with its count.
    assert_eq!(vault.register(ACCOUNT, 9_999), Ok(()));
    let known = DeviceId(number(1));
    assert_eq!(vault.guess(known, 9_999), Ok(()));
    assert_eq!(vault.guess(known, 9_999), wait(2));

    assert_eq!(vault.guess(LAPTOP, 10_000), Ok(()));
    assert_eq!(vault.guess(PHONE, 10_000), Err(Refusal::Full(100)));
}

#[test]
fn at_the_ceiling_a_new_account_waits_for_the_next_budget_that_is_full() {
    let mut vault = Vault::new();
    vault.logins.budgets.insert(OTHER_ACCOUNT, 1_000);
    let others = (1..4_096).map(|n| (AccountId(number(n)), 1_100));
    vault.logins.budgets.extend(others);
    assert_eq!(vault.guess(PHONE, 0), Err(Refusal::Full(900)));
    assert_eq!(vault.register(ACCOUNT, 999), Err(Refusal::Full(1)));
    assert_eq!(vault.register(OTHER_ACCOUNT, 100), Ok(()));
    assert_eq!(vault.logins.budgets.len(), 4_096);
    // Nothing is kept for a device whose start was refused.
    assert!(vault.logins.devices.is_empty());
    assert_eq!(vault.register(ACCOUNT, 1_100), Ok(()));
}

/// The wait would be there without the ceiling too, so it is a member's wait. The longer time is answered.
#[test]
fn a_wait_beside_a_full_map_is_a_wait() {
    for (next_goes, answered) in [(500, 500), (3, 8)] {
        let mut vault = Vault::new();
        let four_starts = super::Device {
            starts: 4,
            ..seen(0)
        };
        vault.logins.devices.insert(PHONE, four_starts);
        let others = (0..4_096).map(|n| (AccountId(number(n)), next_goes));
        vault.logins.budgets.extend(others);
        assert_eq!(vault.guess(PHONE, 0), wait(answered));
    }
    // Two full maps: there is room when the later one has some.
    let mut vault = Vault::new();
    let devices = (0..16_384).map(|n| (DeviceId(number(n)), seen(0)));
    vault.logins.devices.extend(devices);
    let budgets = (0..4_096).map(|n| (AccountId(number(n)), 9_900));
    vault.logins.budgets.extend(budgets);
    assert_eq!(vault.guess(PHONE, 9_800), Err(Refusal::Full(100)));
}

/// `plan/status/T22d7.md` chooses the ceilings from these. On a 64-bit machine, without what the maps and the
/// allocator add.
#[cfg(target_pointer_width = "64")]
#[test]
fn the_bytes_of_an_entry_are_those_of_the_status_file() {
    let device = size_of::<(DeviceId, super::Device)>();
    assert_eq!((device, size_of::<Open>()), (40, 192));
    assert_eq!(size_of::<(AccountId, u64)>(), 24);
}

/// Every line of the product that names a call which evaluates the password function, by crate and file. **If this fails,
/// somebody evaluates it at a new place.** That has to go through `Logins::evaluate`, which counts (SCR-103); then
/// change the number here. `login_start` is also the name of rules and questions that do not evaluate, and they are counted too.
#[test]
fn nothing_in_the_product_evaluates_the_password_function_without_the_count() {
    fn read(crates: &Path, directory: &Path, found: &mut BTreeMap<(String, &'static str), usize>) {
        const NAMES: [&str; 5] = [
            "registration_start",
            "login_start",
            "opaque_ke",
            "ServerLogin::start",
            "ServerRegistration::<Suite>::start",
        ];
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            // The tests lie in `tests.rs` and `tests/`.
            if path.file_stem().unwrap() == "tests" {
                continue;
            }
            if path.is_dir() {
                read(crates, &path, found);
            } else if path.extension().is_some_and(|end| end == "rs") {
                let text = fs::read_to_string(&path).unwrap();
                let code = text.lines().filter(|line| !line.trim().starts_with("//"));
                for line in code {
                    for name in NAMES.iter().filter(|name| line.contains(**name)) {
                        let file = path.strip_prefix(crates).unwrap().to_str().unwrap();
                        *found.entry((file.into(), *name)).or_default() += 1;
                    }
                }
            }
        }
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(crates).unwrap() {
        let source = entry.unwrap().path().join("src");
        if source.is_dir() {
            read(crates, &source, &mut found);
        }
    }
    let found: Vec<_> = found
        .iter()
        .map(|((file, name), lines)| (file.as_str(), *name, *lines))
        .collect();
    assert_eq!(
        found,
        [
            // What `vault-core` asks over the socket.
            ("inkfold-authsvc/src/gate.rs", "login_start", 3),
            // The rule, and three calls inside `evaluate`, of which one evaluates.
            ("inkfold-authsvc/src/login.rs", "login_start", 4),
            // One call inside `evaluate`.
            ("inkfold-authsvc/src/login.rs", "registration_start", 1),
            // The two functions, and nothing else that reaches the library.
            ("inkfold-authsvc/src/opaque.rs", "ServerLogin::start", 1),
            (
                "inkfold-authsvc/src/opaque.rs",
                "ServerRegistration::<Suite>::start",
                1
            ),
            ("inkfold-authsvc/src/opaque.rs", "login_start", 1),
            ("inkfold-authsvc/src/opaque.rs", "opaque_ke", 5),
            ("inkfold-authsvc/src/opaque.rs", "registration_start", 1),
            // The client half. It takes the library's client types and calls nothing of the server's.
            ("inkfold-client/src/opaque.rs", "opaque_ke", 3),
            // The question, and what asks the budget for it. Neither evaluates by itself.
            ("vault-auth/src/answers.rs", "login_start", 3),
            ("vault-auth/src/guesses.rs", "login_start", 2),
            // Card T22d4d: the trait method and its call, its implementation, and the call of the gate, which asks
            // `vault-auth`. None evaluates.
            ("vault-core/src/callers/open.rs", "login_start", 2),
            ("vault-core/src/http/open.rs", "login_start", 1),
            ("vault-core/src/http/serve.rs", "login_start", 1),
            // The client of vault-auth: it sends the question and evaluates nothing.
            ("vault-core/src/logins.rs", "login_start", 1),
        ]
    );
}

// --- The password change ---

#[test]
fn after_a_change_the_new_password_works_and_the_old_one_does_not() {
    let mut vault = Vault::new();
    let old_record = vault.record.clone();
    let ke3 = vault.open(PHONE, PASSWORD, 0);
    assert_eq!(vault.finish(PHONE, &ke3, 0), Ok(()));
    // The first start after a finished login is free, so an honest change does not wait.
    vault.change_password(PHONE, 0);
    assert_ne!(vault.record, old_record);
    // The change was one start, and finishing it does not set the count back.
    assert_eq!(vault.guess(PHONE, 0), wait(1));

    let attempt = Fast::new(PASSWORD);
    let ke2 = vault.start(PHONE, &attempt.ke1, 1).unwrap().ke2;
    let client = attempt.ke3(&ke2, None).err();
    assert_eq!(client, Some(ProtocolError::InvalidLoginError));
    let ke3 = vault.open(PHONE, NEW_PASSWORD, 3);
    assert_eq!(vault.finish(PHONE, &ke3, 3), Ok(()));
}

#[test]
fn a_change_ends_a_login_that_another_device_had_open() {
    let mut vault = Vault::new();
    let ke3 = vault.open(LAPTOP, PASSWORD, 0);
    vault.change_password(PHONE, 0);
    assert_eq!(vault.finish(LAPTOP, &ke3, 0), FAILED);
    assert_eq!(vault.guess(LAPTOP, 0), wait(1));
}

/// The start has read the old record, the change is stored, and only then does the start get its turn.
#[test]
fn a_start_that_crosses_a_change_fails() {
    let mut vault = Vault::new();
    let old_record = vault.record.clone();
    vault.change_password(PHONE, 0);
    let new_record = std::mem::replace(&mut vault.record, old_record);
    let ke3 = vault.open(LAPTOP, PASSWORD, 0);
    vault.record = new_record;
    assert_eq!(vault.finish(LAPTOP, &ke3, 0), FAILED);
    assert_eq!(vault.guess(LAPTOP, 0), wait(1));
}

#[test]
fn a_login_ends_when_the_record_is_gone() {
    let mut vault = Vault::new();
    let ke3 = vault.open(PHONE, PASSWORD, 0);
    vault.record = None;
    assert_eq!(vault.finish(PHONE, &ke3, 0), FAILED);
}

#[test]
fn an_upload_needs_no_start_and_must_be_well_formed() {
    let mut vault = Vault::new();
    let change = FastChange::new(NEW_PASSWORD);
    let response = vault.password_start(PHONE, &change.request, 0).unwrap();
    let upload = change.upload(&response, None);
    // A restart between the two halves.
    vault.logins = Logins::new(60);
    vault.store(&upload);
    let ke3 = vault.open(PHONE, NEW_PASSWORD, 0);
    assert_eq!(vault.finish(PHONE, &ke3, 0), Ok(()));
    let malformed = password_finish(&[MALFORMED; 192]).err();
    assert_eq!(malformed, Some(Refusal::Malformed));
}

// --- Secrets ---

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
fn inv_7_nothing_that_holds_a_login_or_a_record_can_be_printed() {
    let printable = [
        Probe::<Logins>::HAS_DEBUG,
        Probe::<super::Device>::HAS_DEBUG,
        Probe::<Open>::HAS_DEBUG,
        Probe::<LoginState>::HAS_DEBUG,
        Probe::<Started>::HAS_DEBUG,
        Probe::<LoggedIn>::HAS_DEBUG,
        Probe::<Confirmed>::HAS_DEBUG,
        Probe::<Record>::HAS_DEBUG,
        Probe::<ServerSetup>::HAS_DEBUG,
        Probe::<Refusal>::HAS_DEBUG,
    ];
    let mut expected = [false; 10];
    expected[9] = true;
    assert_eq!(printable, expected);
}
