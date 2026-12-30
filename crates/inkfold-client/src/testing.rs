//! For the tests: futures polled by hand, a clock, keys, and a vault whose proofs are checked by the server's own code.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::ready;
use std::pin::pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use inkfold_authsvc::dpop::{
    self, Error, Freshness, Limits, Refusal, ReplayCache, RequestWithoutToken, Standing,
};
use inkfold_testkit::FakeClock;
use inkfold_wire::{Budget, FixedBytes};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::memory::MemoryKey;
use crate::platform::{Clock, DeviceKey, NoAnswer, NoSignature, Request, Response, Transport};

/// 2026-12-29 00:00:00 UTC.
pub(crate) const NOW: u64 = 1_798_502_400;
pub(crate) const DATE: &str = "Tue, 29 Dec 2026 00:00:00 GMT";
pub(crate) const BASE: &str = "https://vault.example.org";
pub(crate) const TOKEN: &str = "example-access-token-1";

/// Polls once.
pub(crate) fn poll<F: Future>(future: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// For a future that never waits for something outside.
pub(crate) fn run<F: Future>(future: F) -> F::Output {
    match poll(pin!(future)) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the future waits"),
    }
}

/// The published test key of RFC 8037, A.1.
pub(crate) fn published_key() -> MemoryKey {
    let seed = [
        0x9d61_b19d_effd_5a60_ba84_4af4_92ec_2cc4_u128,
        0x4449_c569_7b32_6919_703b_ac03_1cae_7f60,
    ];
    let seed: [u8; 32] = seed.map(u128::to_be_bytes).concat().try_into().unwrap();
    MemoryKey::from_seed(&seed)
}

/// The clock of the device. Waiting moves it and is written down.
#[derive(Clone, Default)]
pub(crate) struct DeviceClock {
    pub fake: FakeClock,
    pub waits: Rc<RefCell<Vec<u64>>>,
}

impl DeviceClock {
    pub(crate) fn at(seconds: u64) -> Self {
        let clock = Self::default();
        clock.fake.advance(Duration::from_secs(seconds));
        clock
    }
}

impl Clock for DeviceClock {
    fn now(&self) -> u64 {
        self.fake.now().as_secs()
    }

    fn wait(&self, time: Duration) -> impl Future<Output = ()> {
        self.waits.borrow_mut().push(time.as_secs());
        self.fake.advance(time);
        ready(())
    }
}

/// A key that signs as its field says.
pub(crate) struct OddKey(pub Result<Vec<u8>, NoSignature>);

impl DeviceKey for OddKey {
    fn public(&self) -> [u8; 32] {
        published_key().public()
    }

    fn sign(&self, _: &[u8]) -> impl Future<Output = Result<Vec<u8>, NoSignature>> {
        ready(self.0.clone())
    }
}

/// What the vault does with the next request.
pub(crate) enum Next {
    Give(Response),
    NoAnswer,
    /// Never answers.
    Hang,
}

/// One request as it came.
pub(crate) struct Seen {
    pub fields: Vec<(String, String)>,
    pub url: String,
    pub body: Option<Vec<u8>>,
}

impl Seen {
    pub(crate) fn field(&self, name: &str) -> Option<&str> {
        let mut found = self.fields.iter().filter(|(known, _)| known == name);
        let value = found.next().map(|(_, value)| value.as_str());
        assert!(found.next().is_none(), "{name} was sent twice");
        value
    }

    /// The claims of its proof, as text.
    pub(crate) fn claims(&self) -> String {
        let part = self.field("DPoP").unwrap().split('.').nth(1).unwrap();
        let mut budget = Budget {
            bytes: 4096,
            items: 0,
            depth: 0,
        };
        let bytes = inkfold_wire::Bytes::from_text(part, &mut budget).unwrap();
        String::from_utf8(bytes.0).unwrap()
    }

    pub(crate) fn jti(&self) -> String {
        let claims = self.claims();
        let (_, rest) = claims.split_once("\"jti\":\"").unwrap();
        rest.split_once('"').unwrap().0.to_owned()
    }
}

/// Answers what is planned, and after that checks the proof as the server does. It accepts [`TOKEN`] and the call
/// without a token.
pub(crate) struct Vault {
    pub plan: RefCell<VecDeque<Next>>,
    pub seen: RefCell<Vec<Seen>>,
    pub nonce: RefCell<String>,
    /// The vault's clock.
    pub clock: DeviceClock,
    pub key: [u8; 32],
    /// Why the last proof was refused.
    pub refused: Cell<Option<Refusal>>,
    cache: RefCell<ReplayCache>,
}

impl Vault {
    pub(crate) fn new(clock: DeviceClock, key: [u8; 32]) -> Self {
        let limits = Limits::new(60, 60, 64).unwrap();
        Self {
            plan: RefCell::default(),
            seen: RefCell::default(),
            nonce: RefCell::new("example-nonce-1".into()),
            clock,
            key,
            refused: Cell::default(),
            cache: RefCell::new(ReplayCache::new(1000, limits)),
        }
    }

    pub(crate) fn plans(&self, next: impl IntoIterator<Item = Next>) {
        self.plan.borrow_mut().extend(next);
    }

    fn check(&self, seen: &Seen, method: &str) -> Result<(), Refusal> {
        let nonce = self.nonce.borrow();
        let freshness = Freshness {
            now: self.clock.now(),
            nonces: &[nonce.as_str()],
        };
        let cache = &mut self.cache.borrow_mut();
        let device = Standing::Registered(self.key);
        let body = sha256(seen.body.as_deref().unwrap_or_default());
        let proof = seen.field("DPoP").unwrap().as_bytes();
        let mut budget = Budget {
            bytes: 4096,
            items: 13,
            depth: 2,
        };
        let refusal = |error| match error {
            Error::Refused(refusal) => refusal,
            Error::UnusableStoredKey => panic!("the test's key cannot be used"),
        };
        if let Some(token) = seen.field("Authorization") {
            let x = FixedBytes(self.key).to_text();
            let jwk = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
            let request = dpop::Request {
                method,
                url: &seen.url,
                token_sha256: sha256(token.strip_prefix("DPoP ").unwrap().as_bytes()),
                token_jkt: &FixedBytes(sha256(jwk.as_bytes())).to_text(),
            };
            let checked = dpop::check(proof, &mut budget, device, &request, &freshness, cache);
            let _accepted = checked.map_err(refusal)?.finish(device, &body)?;
        } else {
            let request = RequestWithoutToken {
                method,
                url: &seen.url,
            };
            let checked =
                dpop::check_without_token(proof, &mut budget, device, &request, &freshness, cache);
            let _accepted = checked.map_err(refusal)?.finish(device, &body)?;
        }
        Ok(())
    }
}

impl Transport for &Vault {
    async fn send(&self, request: Request<'_>) -> Result<Response, NoAnswer> {
        let seen = Seen {
            fields: request
                .fields
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.to_string()))
                .collect(),
            url: request.url.to_owned(),
            body: request.body.map(<[u8]>::to_vec),
        };
        let next = self.plan.borrow_mut().pop_front();
        let answer = match next {
            Some(Next::Give(response)) => Ok(response),
            Some(Next::NoAnswer) => Err(NoAnswer),
            Some(Next::Hang) => {
                self.seen.borrow_mut().push(seen);
                return std::future::pending().await;
            }
            None => {
                let checked = self.check(&seen, request.method.as_str());
                self.refused.set(checked.err());
                let nonce = ("DPoP-Nonce".to_owned(), self.nonce.borrow().clone());
                let date = ("Date".to_owned(), date_of(self.clock.now()));
                Ok(match checked {
                    Ok(()) => response(200, vec![nonce, date], b"{}"),
                    Err(Refusal::FreshNonce | Refusal::CacheFull) => {
                        response(401, vec![challenge("use_dpop_nonce"), nonce, date], b"")
                    }
                    Err(_) => response(401, vec![challenge("invalid_dpop_proof"), date], b""),
                })
            }
        };
        self.seen.borrow_mut().push(seen);
        answer
    }
}

pub(crate) fn response(status: u16, fields: Vec<(String, String)>, body: &[u8]) -> Response {
    Response {
        status,
        fields,
        body: Zeroizing::new(body.to_vec()),
    }
}

pub(crate) fn challenge(error: &str) -> (String, String) {
    let value = format!("DPoP error=\"{error}\", algs=\"EdDSA\"");
    ("WWW-Authenticate".into(), value)
}

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The field `Date`, found by walking over the days, so by another way than the reader's.
pub(crate) fn date_of(seconds: u64) -> String {
    const NAMES: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const WEEK: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let (mut year, mut month, mut day) = (1970, 0, 1);
    for _ in 0..seconds / 86_400 {
        day += 1;
        let february = if year % 400 == 0 || (year % 4 == 0 && year % 100 != 0) {
            29
        } else {
            28
        };
        if day > [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month] {
            (day, month) = (1, month + 1);
        }
        if month == 12 {
            (month, year) = (0, year + 1);
        }
    }
    let weekday = WEEK[usize::try_from(seconds / 86_400 % 7).unwrap()];
    let (hour, minute, second) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    let name = NAMES[month];
    format!("{weekday}, {day:02} {name} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}
