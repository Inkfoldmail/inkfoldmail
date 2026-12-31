//! The two stores in memory with a log of every question, and a client that signs.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::pin::pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use ed25519_dalek::{Signer, SigningKey};
use inkfold_wire::{Bytes, write};
use sha2::{Digest, Sha256};

use super::*;
use crate::login::{self, Logins};
use crate::opaque::ServerSetup;
use crate::tokens::{self, Rules, SpentChange, SpentToken, Step};

pub const NOW: u64 = 1_798_502_400;
pub const ALICE: AccountId = AccountId([1; 16]);
pub const BOB: AccountId = AccountId([2; 16]);
pub const PHONE: DeviceId = DeviceId([3; 16]);
pub const LAPTOP: DeviceId = DeviceId([4; 16]);
pub const BOBS: DeviceId = DeviceId([5; 16]);
pub const STRANGE: DeviceId = DeviceId([6; 16]);
pub const BODY: &[u8] = b"{}";
pub const RULES: Rules = Rules {
    access_seconds: 900,
    refresh_seconds: 30 * 86_400,
    late_seconds: 120,
    max_access: 32,
};

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn base64url(bytes: &[u8]) -> String {
    let json = String::from_utf8(write(&Bytes(bytes.to_vec())).unwrap()).unwrap();
    json.trim_matches('"').to_owned()
}

/// The published test key of RFC 8037, A.1, for the phone, and keys made from it for the others.
pub fn key_of(device: DeviceId) -> SigningKey {
    let seed = [
        0x9d61_b19d_effd_5a60_ba84_4af4_92ec_2cc4_u128,
        0x4449_c569_7b32_6919_703b_ac03_1cae_7f60,
    ];
    let seed: [u8; 32] = seed.map(u128::to_be_bytes).concat().try_into().unwrap();
    if device == PHONE {
        return SigningKey::from_bytes(&seed);
    }
    SigningKey::from_bytes(&sha256(&[&seed[..], &device.0].concat()))
}

fn x_of(key: &SigningKey) -> String {
    base64url(key.verifying_key().as_bytes())
}

/// Every question that the gate can ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    Device,
    FindAccess,
    FindRefresh,
    UseAccess,
    Refresh,
    LogOut,
    LoginStart,
    LoginFinish,
    PasswordStart,
    PasswordFinish,
}

type Change = Box<dyn FnOnce(&mut State) + Send>;

pub struct State {
    pub devices: BTreeMap<DeviceId, Device>,
    tokens: BTreeMap<DeviceId, (tokens::Tokens, Vec<SpentToken>)>,
    setup: ServerSetup,
    pub record: Option<Vec<u8>>,
    logins: Logins,
    /// The clock of `vault-auth` for waits and open logins.
    pub monotonic: u64,
    /// What was asked, and with which time.
    pub log: Vec<(Asked, Option<u64>)>,
    /// This question fails.
    pub fails: Option<(Asked, Failure)>,
    /// Happens just before this question is answered.
    pub before: Option<(Asked, Change)>,
    /// Leaves out the comparison of the record, to show that the tests notice.
    pub forgets_the_record: bool,
    /// Lets any live token change the password.
    pub forgets_the_origin: bool,
    /// Finds access tokens that have expired.
    pub ignores_the_time: bool,
    /// Finds this access token whatever was asked for, as after an answer that was left unread.
    pub mixes_up: Option<TokenHash>,
}

type Numbers = Vec<[u8; 32]>;

impl State {
    pub fn device(&mut self, id: DeviceId) -> &mut Device {
        self.devices.get_mut(&id).unwrap()
    }

    pub fn set_state(&mut self, state: AccountState) {
        self.device(PHONE).state = state;
        self.device(LAPTOP).state = state;
    }

    /// The device of a live access token.
    fn owner(&self, token: &TokenHash, now: u64) -> Option<DeviceId> {
        let mut devices = self.tokens.iter();
        let owner = devices.find(|(_, (tokens, _))| tokens.access(token, now).is_some());
        owner.map(|(device, _)| *device)
    }

    /// The gate says whose each question is that changes something: `vault-auth` is asked at most two at a time
    /// for one account.
    fn is_for_device(&self, account: AccountId, device: DeviceId) {
        if let Some((tokens, _)) = self.tokens.get(&device) {
            assert!(tokens.account == account, "asked for another account");
        }
    }

    fn is_for_token(&self, account: AccountId, token: &TokenHash, now: u64) {
        if let Some(device) = self.owner(token, now) {
            self.is_for_device(account, device);
        }
    }

    fn keep<T>(&mut self, device: DeviceId, step: Step<T>) -> T {
        let stored = self.tokens.get_mut(&device).unwrap();
        let answer = step.store(|tokens, spent| {
            stored.0 = tokens;
            match spent {
                SpentChange::Keep => {}
                SpentChange::Add(token) => stored.1.push(token),
                SpentChange::ForgetAll => stored.1.clear(),
            }
            Ok::<_, Infallible>(())
        });
        answer.unwrap()
    }

    /// The tokens of a finished login.
    pub fn log_in(&mut self, device: DeviceId, now: u64) -> Pair {
        let tokens = self.tokens[&device].0.clone();
        let jkt = {
            let x = base64url(&self.devices[&device].key);
            let key = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
            base64url(&sha256(key.as_bytes()))
        };
        let step = tokens.login(&jkt, now, &RULES).unwrap();
        self.keep(device, step)
    }

    fn spent(&self, device: DeviceId, token: &TokenHash) -> Option<SpentToken> {
        let mut spent = self.tokens[&device].1.iter();
        spent.find(|spent| spent.sha256.0 == token.0).copied()
    }

    pub fn refresh(&mut self, device: DeviceId, token: &TokenHash, now: u64) -> Refreshed {
        let spent = self.spent(device, token);
        let (tokens, _) = self.tokens[&device].clone();
        let jkt = tokens
            .access
            .first()
            .map_or(String::new(), |access| access.jkt.clone());
        let step = tokens
            .refresh(token, spent.as_ref(), &jkt, now, &RULES)
            .unwrap();
        self.keep(device, step)
    }

    pub fn use_access(&mut self, token: &TokenHash, now: u64) -> Result<(), InvalidToken> {
        let device = self.owner(token, now).ok_or(InvalidToken)?;
        let step = self.tokens[&device].0.clone().use_access(token, now);
        self.keep(device, step)
    }

    pub fn log_out(&mut self, token: &TokenHash, now: u64) -> Result<(), InvalidToken> {
        let device = self.owner(token, now).ok_or(InvalidToken)?;
        let step = self.tokens[&device].0.clone().logout(token, now);
        self.keep(device, step)
    }

    /// A finished password change of the member.
    pub fn change_record(&mut self, record: &[u8]) {
        self.record = Some(record.to_vec());
        for (tokens, _) in self.tokens.values_mut() {
            *tokens = tokens.clone().password_changed();
        }
    }

    /// Every hash that is stored for a device: newest, replaced, spent, access.
    pub fn stored(&self, device: DeviceId) -> [Numbers; 4] {
        let (tokens, spent) = &self.tokens[&device];
        let one = |token: &Option<tokens::RefreshToken>| token.iter().map(|t| t.sha256.0).collect();
        [
            one(&tokens.newest),
            one(&tokens.replaced),
            spent.iter().map(|token| token.sha256.0).collect(),
            tokens.access.iter().map(|token| token.sha256.0).collect(),
        ]
    }

    /// Both stores now say that the device is this account's.
    pub fn move_device(&mut self, device: DeviceId, account: AccountId) {
        self.device(device).account = account;
        self.tokens.get_mut(&device).unwrap().0.account = account;
    }

    /// `vault-auth` does not know the device any more.
    pub fn forget_tokens(&mut self, device: DeviceId) {
        self.tokens.remove(&device);
    }

    fn device_from_login(&self, token: &TokenHash, now: u64) -> Result<DeviceId, PasswordRefusal> {
        let device = self
            .owner(token, now)
            .ok_or(PasswordRefusal::InvalidToken)?;
        let access = self.tokens[&device].0.access(token, now);
        match access.unwrap().origin {
            Origin::Login => Ok(device),
            Origin::Refresh if self.forgets_the_origin => Ok(device),
            Origin::Refresh => Err(PasswordRefusal::NotFromLogin),
        }
    }
}

#[derive(Clone)]
pub struct Store(Arc<Mutex<State>>);

impl Store {
    pub fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    async fn asked(&self, what: Asked, now: Option<u64>) -> Result<MutexGuard<'_, State>, Failure> {
        std::future::ready(()).await;
        let mut state = self.state();
        state.log.push((what, now));
        if let Some((_, change)) = state.before.take_if(|(when, _)| *when == what) {
            change(&mut state);
        }
        match state.fails {
            Some((when, failure)) if when == what => Err(failure),
            _ => Ok(state),
        }
    }
}

impl Devices for Store {
    async fn device(&self, id: DeviceId) -> Result<Option<Device>, Failure> {
        let state = self.asked(Asked::Device, None).await?;
        Ok(state.devices.get(&id).map(|device| Device { ..*device }))
    }
}

impl Tokens for Store {
    async fn find_access(&self, token: &TokenHash, now: u64) -> Result<Option<Access>, Failure> {
        let state = self.asked(Asked::FindAccess, Some(now)).await?;
        let now = if state.ignores_the_time { 0 } else { now };
        let token = state.mixes_up.as_ref().unwrap_or(token);
        Ok(state.owner(token, now).map(|device| {
            let tokens = &state.tokens[&device].0;
            let access = tokens.access(token, now).unwrap();
            let newest = tokens.newest.map(|newest| newest.sha256.0);
            Access {
                account: tokens.account,
                device,
                jkt: access.jkt.clone(),
                end: access.end,
                origin: access.origin,
                first_use: tokens.replaced.is_some() && newest == Some(access.pair.0),
            }
        }))
    }

    async fn find_refresh(
        &self,
        device: DeviceId,
        token: &TokenHash,
        now: u64,
    ) -> Result<Judgment, Failure> {
        let state = self.asked(Asked::FindRefresh, Some(now)).await?;
        let Some((tokens, _)) = state.tokens.get(&device) else {
            return Ok(Judgment::Unknown);
        };
        let spent = state.spent(device, token);
        Ok(tokens.judge(token, spent.as_ref(), now, &RULES))
    }

    async fn use_access(
        &self,
        account: AccountId,
        token: &TokenHash,
        now: u64,
    ) -> Result<Result<(), InvalidToken>, Failure> {
        let mut state = self.asked(Asked::UseAccess, Some(now)).await?;
        state.is_for_token(account, token, now);
        Ok(state.use_access(token, now))
    }

    async fn refresh(
        &self,
        account: AccountId,
        device: DeviceId,
        token: &TokenHash,
        now: u64,
    ) -> Result<Refreshed, Failure> {
        let mut state = self.asked(Asked::Refresh, Some(now)).await?;
        state.is_for_device(account, device);
        Ok(state.refresh(device, token, now))
    }

    async fn log_out(
        &self,
        account: AccountId,
        token: &TokenHash,
        now: u64,
    ) -> Result<Result<(), InvalidToken>, Failure> {
        let mut state = self.asked(Asked::LogOut, Some(now)).await?;
        state.is_for_token(account, token, now);
        Ok(state.log_out(token, now))
    }

    async fn login_start(
        &self,
        account: AccountId,
        device: DeviceId,
        ke1: &[u8; KE1_LEN],
    ) -> Result<Result<[u8; KE2_LEN], LoginStartRefusal>, Failure> {
        let mut state = self.asked(Asked::LoginStart, None).await?;
        state.is_for_device(account, device);
        let State {
            tokens,
            setup,
            record,
            logins,
            monotonic,
            ..
        } = &mut *state;
        let Some((stored, _)) = tokens.get(&device) else {
            return Ok(Err(LoginStartRefusal::UnknownDevice));
        };
        let record = record.as_deref();
        match logins.login_start(setup, stored.account, device, record, ke1, *monotonic) {
            Ok(started) => Ok(Ok(started.ke2)),
            Err(login::Refusal::Wait(seconds)) => Ok(Err(LoginStartRefusal::Wait(seconds))),
            Err(login::Refusal::Malformed) => Ok(Err(LoginStartRefusal::Malformed)),
            Err(_) => Err(Failure::OurFault),
        }
    }

    async fn login_finish(
        &self,
        account: AccountId,
        device: DeviceId,
        ke3: &[u8; KE3_LEN],
        now: u64,
    ) -> Result<Result<Pair, LoginFailed>, Failure> {
        let mut state = self.asked(Asked::LoginFinish, Some(now)).await?;
        state.is_for_device(account, device);
        let monotonic = state.monotonic;
        let Ok(login) = state.logins.login_finish(device, ke3, monotonic) else {
            return Ok(Err(LoginFailed));
        };
        if !state.forgets_the_record {
            let Ok(confirmed) = login.confirm(state.record.as_deref()) else {
                return Ok(Err(LoginFailed));
            };
            state.logins.tokens_stored(confirmed);
        }
        Ok(Ok(state.log_in(device, now)))
    }

    async fn password_start(
        &self,
        account: AccountId,
        token: &TokenHash,
        request: &[u8; REGISTRATION_REQUEST_LEN],
        now: u64,
    ) -> Result<Result<[u8; REGISTRATION_RESPONSE_LEN], PasswordRefusal>, Failure> {
        let mut state = self.asked(Asked::PasswordStart, Some(now)).await?;
        state.is_for_token(account, token, now);
        let device = match state.device_from_login(token, now) {
            Ok(device) => device,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let State {
            setup,
            logins,
            monotonic,
            ..
        } = &mut *state;
        match logins.password_start(setup, ALICE, device, request, *monotonic) {
            Ok(response) => Ok(Ok(response)),
            Err(login::Refusal::Wait(seconds)) => Ok(Err(PasswordRefusal::Wait(seconds))),
            Err(login::Refusal::Malformed) => Ok(Err(PasswordRefusal::Malformed)),
            Err(_) => Err(Failure::OurFault),
        }
    }

    async fn password_finish(
        &self,
        account: AccountId,
        token: &TokenHash,
        upload: &[u8; RECORD_LEN],
        now: u64,
    ) -> Result<Result<(), PasswordRefusal>, Failure> {
        let mut state = self.asked(Asked::PasswordFinish, Some(now)).await?;
        state.is_for_token(account, token, now);
        if let Err(refusal) = state.device_from_login(token, now) {
            return Ok(Err(refusal));
        }
        let Ok(record) = login::password_finish(upload) else {
            return Ok(Err(PasswordRefusal::Malformed));
        };
        state.change_record(record.as_bytes());
        Ok(Ok(()))
    }
}

/// The fakes answer at once, so one poll is enough. The bound holds for every future of the gate that a test
/// runs: `vault-core` runs them in tasks.
pub fn run<F: Future + Send>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a fake waits"),
    }
}

/// A refusal, and whether it has a nonce.
pub type No = (Refusal, bool);

pub fn no<T>(result: Result<T, Refused>) -> Result<T, No> {
    result.map_err(|refused| (refused.why, refused.nonce.is_some()))
}

pub fn refusal<T>(result: Result<T, Refused>) -> Option<No> {
    no(result).err()
}

/// What a client signs. Each has a `jti` of its own.
#[derive(Clone)]
pub struct Proof {
    pub key: SigningKey,
    /// The key that the header names.
    pub named: SigningKey,
    pub jti: String,
    pub path: &'static str,
    pub iat: u64,
    /// The access token.
    pub ath: Option<String>,
    pub nonce: Option<String>,
    pub body: Vec<u8>,
}

impl Proof {
    pub fn text(&self) -> String {
        let x = x_of(&self.named);
        let header = format!(
            r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}}}"#
        );
        let member = |name: &str, value: &Option<String>| {
            let text = value
                .as_ref()
                .map(|value| format!(r#""{name}":"{value}","#));
            text.unwrap_or_default()
        };
        let ath = self
            .ath
            .as_ref()
            .map(|ath| base64url(&sha256(ath.as_bytes())));
        let claims = format!(
            r#"{{"jti":"{}","htm":"POST","htu":"{}","iat":{},{}{}"bh":"{}"}}"#,
            self.jti,
            url(self.path),
            self.iat,
            member("ath", &ath),
            member("nonce", &self.nonce),
            base64url(&sha256(&self.body)),
        );
        let input = [header, claims]
            .map(|part| base64url(part.as_bytes()))
            .join(".");
        let signature = base64url(&self.key.sign(input.as_bytes()).to_bytes());
        format!("{input}.{signature}")
    }
}

pub fn url(path: &str) -> String {
    format!("https://vault.example.org{path}")
}

pub struct Vault {
    pub store: Store,
    pub gate: Gate<Store, Store>,
}

impl Vault {
    /// Two devices of Alice and one of Bob, all registered, without a token and without a record.
    pub fn new() -> Self {
        let accounts = [(PHONE, ALICE), (LAPTOP, ALICE), (BOBS, BOB)];
        let device = |(id, account)| {
            let device = Device {
                account,
                key: key_of(id).verifying_key().to_bytes(),
                revoked: false,
                state: AccountState::Active,
                role: Role::Admin,
            };
            (id, device)
        };
        let tokens = |(id, account)| (id, (tokens::Tokens::new(account, id), Vec::new()));
        let store = Store(Arc::new(Mutex::new(State {
            devices: accounts.into_iter().map(device).collect(),
            tokens: accounts.into_iter().map(tokens).collect(),
            setup: ServerSetup::generate().unwrap(),
            record: None,
            logins: Logins::new(60),
            monotonic: 0,
            log: Vec::new(),
            fails: None,
            before: None,
            forgets_the_record: false,
            forgets_the_origin: false,
            ignores_the_time: false,
            mixes_up: None,
        })));
        let settings = Settings {
            max_entries: 1024,
            limits: dpop::Limits::new(60, 60, 64).unwrap(),
            nonce_seconds: 300,
        };
        let gate = Gate::new(store.clone(), store.clone(), settings);
        Self { store, gate }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.store.state()
    }

    /// A vault in which the phone has logged in at [`NOW`].
    pub fn logged_in() -> (Self, Pair) {
        let vault = Self::new();
        let pair = vault.state().log_in(PHONE, NOW);
        (vault, pair)
    }

    /// As a client has it that got an answer at `now`.
    pub fn nonce(&self, account: AccountId, now: u64) -> String {
        let nonce = self.gate.proofs.account(account).nonce(now).unwrap();
        nonce.as_str().to_owned()
    }

    /// A good proof of the phone, for an access token or without one.
    pub fn proof(&self, access: Option<&str>, path: &'static str, now: u64) -> Proof {
        self.proof_of(PHONE, access, path, now)
    }

    pub fn proof_of(
        &self,
        device: DeviceId,
        access: Option<&str>,
        path: &'static str,
        now: u64,
    ) -> Proof {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let account = if device == BOBS { BOB } else { ALICE };
        Proof {
            key: key_of(device),
            named: key_of(device),
            jti: format!("jti-{}", COUNT.fetch_add(1, Ordering::Relaxed)),
            path,
            iat: now,
            ath: access.map(str::to_owned),
            nonce: Some(self.nonce(account, now)),
            body: BODY.to_vec(),
        }
    }

    /// Rows 6 to 9.
    pub fn step_1(
        &self,
        access: &str,
        proof: &Proof,
        purpose: Purpose,
        now: u64,
    ) -> Result<FirstStep, Refused> {
        let token = run(self.gate.token(access, now))?;
        let text = proof.text();
        let url = url(proof.path);
        let step = self
            .gate
            .first_step(token, text.as_bytes(), "POST", &url, purpose, now);
        run(step).map(|answer| answer.value)
    }

    pub fn step_2(&self, step: FirstStep, now: u64) -> Result<Caller, Refused> {
        run(self.gate.second_step(step, &sha256(BODY), now)).map(|answer| answer.value)
    }

    /// A whole request with an access token and a good proof of the phone.
    pub fn request(&self, access: &str, purpose: Purpose, now: u64) -> Result<Caller, Refused> {
        let proof = self.proof(Some(access), "/jmap", now);
        self.step_2(self.step_1(access, &proof, purpose, now)?, now)
    }

    pub fn uses(&self, access: &str, now: u64) -> Option<No> {
        refusal(self.request(access, Purpose::Any, now))
    }

    pub fn send_refresh(
        &self,
        device: DeviceId,
        token: &str,
        proof: &Proof,
        now: u64,
    ) -> Result<Pair, Refused> {
        let text = proof.text();
        let url = url("/auth/refresh");
        let signed = signed(&text, &url);
        run(self.gate.refresh(device, token, &signed, now)).map(|answer| answer.value)
    }

    /// A refresh of the phone with a good proof.
    pub fn refresh(&self, token: &str, now: u64) -> Result<Pair, Refused> {
        let proof = self.proof(None, "/auth/refresh", now);
        self.send_refresh(PHONE, token, &proof, now)
    }

    /// The questions since the last call.
    pub fn log(&self) -> Vec<Asked> {
        self.log_with_times()
            .into_iter()
            .map(|(asked, _)| asked)
            .collect()
    }

    pub fn log_with_times(&self) -> Vec<(Asked, Option<u64>)> {
        std::mem::take(&mut self.state().log)
    }

    pub fn stored(&self) -> [Numbers; 4] {
        self.state().stored(PHONE)
    }
}

pub fn signed<'a>(proof: &'a str, url: &'a str) -> Signed<'a> {
    Signed {
        proof: Some(proof.as_bytes()),
        method: "POST",
        url,
        body_sha256: sha256(BODY),
    }
}

/// For results without `Debug`.
pub fn good<T>(result: Result<T, Refused>) -> T {
    match no(result) {
        Ok(value) => value,
        Err(no) => panic!("refused: {no:?}"),
    }
}
