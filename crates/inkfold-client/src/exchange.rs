//! One call: a signed request, the repeats that a new nonce and a wrong clock ask for and no other, and a typed
//! outcome (SCR-060, decisions 3 and 4).

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use inkfold_wire::{Budget, Problem, ProblemKind, ProblemName, read, write};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::date;
use crate::platform::{
    Clock, DeviceKey, MAX_ANSWER, Method, NoAnswer, Request, Response, Transport,
};
use crate::proof::{self, Claims, NotSent};

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

/// For the body of a refusal. An unknown member of any form is passed over, so there is room for a few.
const REFUSAL: Budget = Budget {
    bytes: 8192,
    items: 64,
    depth: 8,
};

/// Before the repeat that follows the second *`use_dpop_nonce`* in a row. Each further one doubles it.
const FIRST_WAIT: Duration = Duration::from_secs(5);
/// The life of an entry in the server's cache of proofs (spec B5.7).
const LONGEST_WAIT: Duration = Duration::from_secs(120);

/// What to send. No `Debug`: it has the token (INV-7).
pub struct Call<'a> {
    pub method: Method,
    /// With the first `/` and without a query, spelled as the server has it.
    pub path: &'a str,
    /// The access token. `None` for login and refresh, whose proof is for the device alone.
    pub token: Option<&'a str>,
    /// The `Content-Type` and the bytes.
    pub body: Option<(&'a str, &'a [u8])>,
    /// The call may change something, and it was sent before and its answer was lost. A refused proof then does not
    /// show that nothing was done, so it is [`Outcome::NotKnown`] and nothing is signed again.
    pub after_lost_answer: bool,
}

/// What became of a call.
#[derive(Debug)]
pub enum Outcome {
    /// Done: `200` or `204`.
    Answer(Answer),
    /// Not done.
    Refused(Refusal),
    /// Not done: the token is unknown, ended or expired.
    InvalidToken {
        /// The `Date` of the answer, in seconds since 1970.
        date: Option<u64>,
    },
    /// There was no answer that says whether anything changed: none at all, `500`, or one above the limit.
    NotKnown,
}

pub struct Answer {
    pub status: u16,
    /// The `Date` of the answer, in seconds since 1970.
    pub date: Option<u64>,
    pub body: Zeroizing<Vec<u8>>,
}

/// The status and no value (INV-7).
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Answer({}, ..)", self.status)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub name: Name,
    /// `Retry-After`, in seconds.
    pub retry_after: Option<u64>,
}

/// The name of a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Name {
    /// The server saw no usable `Authorization` field.
    NoCredentials,
    /// The proof was refused, and correcting the clock did not help or was not possible: a fault.
    InvalidProof,
    /// The name in the body. One that this version does not know is `ServerFail`.
    Problem(ProblemKind),
    /// The answer has no name that can be read.
    None,
}

/// Sends calls for one device to one server. It keeps the last nonce and one clock offset, and no token.
pub struct Exchange<T, K, C> {
    base: String,
    transport: T,
    key: K,
    clock: C,
    learned: Mutex<Learned>,
}

#[derive(Default)]
struct Learned {
    nonce: Option<String>,
    /// The server's time less ours, in seconds.
    offset: i64,
}

/// A `401` by its `WWW-Authenticate`.
enum Challenge {
    NoCredentials,
    InvalidToken,
    InvalidProof,
    UseNonce,
    Unknown,
}

impl<T: Transport, K: DeviceKey, C: Clock> Exchange<T, K, C> {
    /// `base` is the base address as the invite gives it: `https://`, the host, and no `/` at the end.
    #[must_use]
    pub fn new(base: String, transport: T, key: K, clock: C) -> Self {
        Self {
            base,
            transport,
            key,
            clock,
            learned: Mutex::default(),
        }
    }

    /// Sends a call. While the server asks for a new nonce again and again, this waits and repeats without an end:
    /// the caller gives up by dropping it.
    ///
    /// # Errors
    ///
    /// [`NotSent`] if no proof could be made, or if the address has a `?` or a `#`. The call has changed nothing.
    pub async fn send(&self, call: &Call<'_>) -> Result<Outcome, NotSent> {
        let url = format!("{}{}", self.base, call.path);
        // The proof does not cover them, so whoever could change the request could change them.
        if url.contains(['?', '#']) {
            return Err(NotSent::Query);
        }
        let mut wait = None;
        let mut clock_corrected = false;
        loop {
            let Ok(response) = self.once(call, &url).await? else {
                return Ok(Outcome::NotKnown);
            };
            let date = field(&response, "date").and_then(date::seconds);
            let name = match response.status {
                500 => return Ok(Outcome::NotKnown),
                200 | 204 if response.body.len() <= MAX_ANSWER => {
                    return Ok(Outcome::Answer(Answer {
                        status: response.status,
                        date,
                        body: response.body,
                    }));
                }
                // By its field alone, whatever its body is: a call that needs a new proof was not done.
                401 => match challenge(&response) {
                    Challenge::UseNonce => {
                        if let Some(time) = wait {
                            self.clock.wait(time).await;
                        }
                        wait = Some(wait.map_or(FIRST_WAIT, |time| (time * 2).min(LONGEST_WAIT)));
                        continue;
                    }
                    Challenge::InvalidProof if call.after_lost_answer => {
                        return Ok(Outcome::NotKnown);
                    }
                    Challenge::InvalidProof => {
                        if let Some(date) = date
                            && !clock_corrected
                        {
                            let ours = self.clock.now();
                            self.learned().offset = date.wrapping_sub(ours).cast_signed();
                            clock_corrected = true;
                            wait = None;
                            continue;
                        }
                        Name::InvalidProof
                    }
                    Challenge::InvalidToken => return Ok(Outcome::InvalidToken { date }),
                    Challenge::NoCredentials => Name::NoCredentials,
                    Challenge::Unknown => Name::None,
                },
                200 | 204 => return Ok(Outcome::NotKnown),
                _ if response.body.len() > REFUSAL.bytes => return Ok(Outcome::NotKnown),
                _ => problem(&response.body),
            };
            return Ok(Outcome::Refused(Refusal {
                status: response.status,
                name,
                retry_after: field(&response, "retry-after").and_then(whole_seconds),
            }));
        }
    }

    /// One request with a proof of its own.
    async fn once(
        &self,
        call: &Call<'_>,
        url: &str,
    ) -> Result<Result<Response, NoAnswer>, NotSent> {
        let (nonce, offset) = {
            let learned = self.learned();
            (learned.nonce.clone(), learned.offset)
        };
        let claims = Claims {
            method: call.method,
            url,
            now: self.clock.now().saturating_add_signed(offset),
            token: call.token,
            nonce: nonce.as_deref(),
            body: call.body.map_or(&[], |(_, bytes)| bytes),
        };
        let proof = proof::make(&self.key, &claims).await?;
        let mut fields = vec![("DPoP", proof)];
        if let Some(token) = call.token {
            fields.push(("Authorization", Zeroizing::new(["DPoP ", token].concat())));
        }
        if let Some((kind, _)) = call.body {
            fields.push(("Content-Type", Zeroizing::new(kind.to_owned())));
        }
        let request = Request {
            method: call.method,
            url,
            fields,
            body: call.body.map(|(_, bytes)| bytes),
        };
        let response = self.transport.send(request).await;
        if let Ok(response) = &response
            && let Some(nonce) = field(response, "dpop-nonce")
        {
            self.learned().nonce = Some(nonce.to_owned());
        }
        Ok(response)
    }

    /// Never held over an `await`.
    fn learned(&self) -> MutexGuard<'_, Learned> {
        self.learned.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The value of a field that is there exactly once. `name` is in lower case.
fn field<'r>(response: &'r Response, name: &str) -> Option<&'r str> {
    let mut found = response
        .fields
        .iter()
        .filter(|(known, _)| known.eq_ignore_ascii_case(name));
    let (_, value) = found.next()?;
    found.next().is_none().then_some(value)
}

/// The four values of SCR-060, decision 4, byte for byte.
fn challenge(response: &Response) -> Challenge {
    match field(response, "www-authenticate") {
        Some(r#"DPoP algs="EdDSA""#) => Challenge::NoCredentials,
        Some(r#"DPoP error="invalid_token", algs="EdDSA""#) => Challenge::InvalidToken,
        Some(r#"DPoP error="invalid_dpop_proof", algs="EdDSA""#) => Challenge::InvalidProof,
        Some(r#"DPoP error="use_dpop_nonce", algs="EdDSA""#) => Challenge::UseNonce,
        _ => Challenge::Unknown,
    }
}

/// Digits only: `parse` would take a `+`.
fn whole_seconds(text: &str) -> Option<u64> {
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    digits.then(|| text.parse().ok())?
}

/// The member of a problem that names it. **All others are passed over** (SCR-060, decision 3), which is why this is
/// not [`Problem`] itself.
#[derive(Deserialize)]
struct SeenKind {
    #[serde(rename = "type")]
    kind: String,
}

/// Read apart from the name, so that a `limit` of another form does not lose the name.
#[derive(Deserialize)]
struct SeenLimit {
    limit: String,
}

/// Both for the strict reader of [`Problem`], which knows the names.
#[derive(Serialize)]
struct Known<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<&'a str>,
}

fn problem(body: &[u8]) -> Name {
    let mut budget = REFUSAL;
    let Ok(SeenKind { kind }) = read(body, &mut budget) else {
        return Name::None;
    };
    let mut budget = REFUSAL;
    let limit = read(body, &mut budget).ok();
    let limit = limit.map(|seen: SeenLimit| seen.limit);
    let named = |limit| {
        let known = Known {
            kind: &kind,
            // Any number that `Problem` takes: the caller has the real one.
            status: 400,
            limit,
        };
        let json = write(&known).ok()?;
        let mut budget = REFUSAL;
        let problem: Problem = read(&json, &mut budget).ok()?;
        Some(problem.kind)
    };
    let kind = named(limit.as_deref()).or_else(|| named(None));
    Name::Problem(kind.unwrap_or(ProblemKind::Only(ProblemName::ServerFail)))
}
