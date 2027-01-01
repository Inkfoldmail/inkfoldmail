//! The check of a caller over the gate, logout and the new password (card T22d4c; SCR-060, decisions 3 to 5; SCR-064,
//! decision 4). The deadline of each call is the server's: [`Checks`] is dropped where it waits.
//!
//! **After the gate's second step the device's key is compared with the member's own database** (SCR-062, "What narrows
//! it, ruled"), so no account file is opened before a proof has held. Nothing here logs.

use std::future::ready;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use hyper::body::Bytes;
use inkfold_authsvc::gate::joining::JoiningGate;
use inkfold_authsvc::gate::{self, Gate, Purpose};
use inkfold_authsvc::{dpop, proofs};
use inkfold_jmap::Role;
use inkfold_obs::{Counter, MetricRefused, Registry, metric};
use inkfold_store::{AccountStore, StoreError};
use inkfold_tenancy::system::SystemDb;
use inkfold_wire::{
    AccountId, Budget, DeviceId, Error, FixedBytes, PasswordFinish, RegistrationStart,
    RegistrationStartAnswer, read, write,
};
use tokio::task::spawn_blocking;
use zeroize::{Zeroize, Zeroizing};

use crate::devices::Devices;
use crate::enrol::Enrolment;
use crate::http::answer::{Answer, Nonce, Refusal};
use crate::http::api::Member;
use crate::http::serve::{Caller, Checks, Ended, FirstStep, Looked, Told};
use crate::logins::Logins;
use crate::ports;
use crate::upload_store::device_key;

pub(crate) use joining::Enrolling;

mod joining;
mod open;
#[cfg(test)]
pub(crate) mod tests;

/// The settings of the proofs (card T22b2).
const ENTRIES: usize = 1_024;
const PROOF_AGE: u64 = 60;
const PROOF_AHEAD: u64 = 60;
const JTI: usize = 64;
const NONCE_SECONDS: u64 = 300;

/// The budget of the two bodies of a password change (D4-7), beside the 4,096 bytes of row 12.
const BODY: Budget = Budget {
    bytes: 4_096,
    items: 8,
    depth: 1,
};

/// The [`Checks`] of the vault. One for the process: the gate holds the nonces and the used `jti`s.
///
/// `C` is the clock, in whole seconds since 1970. It is read just before each call of the gate that takes a time.
pub(crate) struct Callers<C> {
    gate: Gate<Logins, Devices>,
    #[cfg(test)]
    completion: std::sync::Mutex<Option<Arc<crate::http::api::completion::Observer<gate::Caller>>>>,
    /// A handle on the gate's devices, for the revocation after a reused refresh token.
    devices: Devices,
    store: Arc<AccountStore>,
    /// Whether the vault serves accounts now.
    serving: Arc<AtomicBool>,
    clock: C,
    /// Without a label (INV-7).
    damaged_key: Counter<0>,
    other_key: Counter<0>,
    /// One for the process, because it counts the wrong tries.
    joining: JoiningGate<joining::Stored>,
    enrolment: Enrolment,
    /// The signed descriptor, as it was when this was made.
    descriptor: Option<Bytes>,
}

impl<C: Fn() -> u64 + Send + Sync + 'static> Callers<C> {
    /// `None` if a counter is there already or the proofs' settings are refused.
    pub(crate) fn new(
        db: Arc<SystemDb>,
        logins: Logins,
        store: Arc<AccountStore>,
        serving: Arc<AtomicBool>,
        clock: C,
        registry: &Registry,
        enrolling: Enrolling,
    ) -> Option<Self> {
        let devices = Devices::new(Arc::clone(&db), logins.clone(), registry).ok()?;
        let settings = proofs::Settings {
            max_entries: ENTRIES,
            limits: dpop::Limits::new(PROOF_AGE, PROOF_AHEAD, JTI)?,
            nonce_seconds: NONCE_SECONDS,
        };
        let (damaged_key, other_key) = counters(registry).ok()?;
        let descriptor = joining::descriptor(&enrolling.data);
        let joining = JoiningGate::new(joining::Stored::new(Arc::clone(&db), logins.clone()));
        let enrolment = Enrolment::new(
            db,
            logins.clone(),
            Arc::clone(&store),
            enrolling.data,
            enrolling.edge,
            enrolling.locks,
        );
        Some(Self {
            joining,
            enrolment,
            descriptor,
            gate: Gate::new(logins, devices.clone(), settings),
            #[cfg(test)]
            completion: std::sync::Mutex::default(),
            devices,
            store,
            serving,
            clock,
            damaged_key,
            other_key,
        })
    }

    /// What a refusal of the gate ends the request with. A damaged key is counted and never told.
    fn refused(&self, refused: &gate::Refused) -> Ended {
        if refused.damaged_key {
            self.damaged_key.add([], 1);
        }
        ended(refused.why)
    }

    /// The same for a logout and a password change, which can be told to wait.
    fn told(&self, refused: &gate::Refused) -> Told {
        let ended = self.refused(refused);
        let refusal = match refused.why {
            gate::Refusal::Wait(seconds) => Refusal::Wait(seconds),
            gate::Refusal::Malformed => Refusal::NotRequest,
            gate::Refusal::InvalidToken
            | gate::Refusal::BadProof
            | gate::Refusal::FreshNonce
            | gate::Refusal::Revoked
            | gate::Refusal::Suspended
            | gate::Refusal::Forbidden
            | gate::Refusal::PasswordLoginNeeded
            | gate::Refusal::Away
            | gate::Refusal::OurFault
            | gate::Refusal::Reused
            | gate::Refusal::LoginFailed => ended.into(),
        };
        let nonce = refused.nonce.as_ref().and_then(nonce);
        (Answer::Refused(refusal), nonce)
    }

    /// The key that `vault-auth` named is the one that the member's own database has for this device. Another one, or no
    /// such device, is a fault of ours: `system.db` is written last, so an enrolment that stopped half-way does not get
    /// here (SCR-070, decision 7).
    async fn own_key(&self, caller: gate::Caller) -> Result<gate::Caller, Ended> {
        let store = Arc::clone(&self.store);
        let account = ports::AccountId(caller.account().0);
        let device = caller.device().0;
        match spawn_blocking(move || device_key(&store, account, device)).await {
            Ok(Ok(Some(key))) if key == caller.key() => Ok(caller),
            Ok(Ok(_)) => Err(self.another_key()),
            Ok(Err(StoreError::Busy)) => Err(Ended::Away),
            Ok(Err(_)) | Err(_) => Err(Ended::Fault),
        }
    }

    fn another_key(&self) -> Ended {
        self.other_key.add([], 1);
        Ended::Fault
    }
}

fn counters(registry: &Registry) -> Result<(Counter<0>, Counter<0>), MetricRefused> {
    let damaged = registry.counter(metric!(
        "inkfoldmail_vault_core_damaged_key_total",
        "Requests of a device whose stored key is unusable."
    ))?;
    let other = registry.counter(metric!(
        "inkfoldmail_vault_core_other_key_total",
        "Requests whose key is not the one in the member's own database."
    ))?;
    Ok((damaged, other))
}

/// One for each refusal of the gate, without a wildcard. A reuse, a failed login, a wait and a malformed message cannot
/// come out of a step with a token.
fn ended(why: gate::Refusal) -> Ended {
    match why {
        gate::Refusal::InvalidToken => Ended::TokenNotValid,
        gate::Refusal::BadProof => Ended::NotValid,
        gate::Refusal::FreshNonce => Ended::WantsNonce,
        gate::Refusal::Revoked => Ended::Revoked,
        gate::Refusal::Suspended => Ended::Suspended,
        gate::Refusal::Forbidden => Ended::NotActive,
        gate::Refusal::PasswordLoginNeeded => Ended::PasswordLoginNeeded,
        gate::Refusal::Away => Ended::Away,
        gate::Refusal::OurFault
        | gate::Refusal::Reused
        | gate::Refusal::LoginFailed
        | gate::Refusal::Malformed
        | gate::Refusal::Wait(_) => Ended::Fault,
    }
}

/// The text of a nonce of the gate is base64url, so it always fits its field.
fn nonce(from: &proofs::Nonce) -> Option<Nonce> {
    Nonce::new(from.as_str())
}

/// Not JSON is `notJSON`; any other fault of a body is `notRequest`.
fn not_read(error: Error) -> Told {
    let refusal = match error {
        Error::Malformed | Error::DuplicateKey => Refusal::NotJson,
        Error::BytesSpent
        | Error::ItemsSpent
        | Error::DepthSpent
        | Error::WrongShape
        | Error::Unwritable => Refusal::NotRequest,
    };
    (Answer::Refused(refusal), None)
}

impl<C: Fn() -> u64 + Send + Sync + 'static> Checks for Callers<C> {
    type Token = gate::Token;
    type Step = gate::FirstStep;
    type Accepted = gate::Caller;

    fn serving(&self) -> impl Future<Output = bool> + Send {
        ready(self.serving.load(Ordering::SeqCst))
    }

    async fn token(&self, text: &str) -> Result<Option<gate::Token>, Ended> {
        match self.gate.token(text, (self.clock)()).await {
            Ok(token) => Ok(Some(token)),
            Err(refused) => match self.refused(&refused) {
                Ended::TokenNotValid => Ok(None),
                other => Err(other),
            },
        }
    }

    async fn first_step(
        &self,
        token: gate::Token,
        proof: &str,
        method: &str,
        url: &str,
        purpose: Purpose,
    ) -> FirstStep<gate::FirstStep> {
        let ends = token.ends();
        let proof = proof.as_bytes();
        let now = (self.clock)();
        let step = self
            .gate
            .first_step(token, proof, method, url, purpose, now);
        match step.await {
            Ok(answer) => match nonce(&answer.nonce) {
                Some(nonce) => {
                    let left = ends.saturating_sub((self.clock)());
                    let caller = Caller {
                        account: answer.value.account().to_text(),
                        lives: Duration::from_secs(left),
                        step: answer.value,
                    };
                    FirstStep::Passed(caller, nonce)
                }
                None => FirstStep::Refused(Ended::Fault, None),
            },
            Err(refused) => {
                let nonce = refused.nonce.as_ref().and_then(nonce);
                FirstStep::Refused(self.refused(&refused), nonce)
            }
        }
    }

    async fn second_step(
        &self,
        caller: Caller<gate::FirstStep>,
        sha256: [u8; 32],
    ) -> Looked<gate::Caller> {
        let now = (self.clock)();
        match self.gate.second_step(caller.step, &sha256, now).await {
            Ok(answer) => (self.own_key(answer.value).await, nonce(&answer.nonce)),
            Err(refused) => {
                let nonce = refused.nonce.as_ref().and_then(nonce);
                (Err(self.refused(&refused)), nonce)
            }
        }
    }

    /// Reads no account: a key is written once (SCR-081), so the new one must be the one that was compared.
    async fn still_allowed(&self, caller: gate::Caller) -> Looked<gate::Caller> {
        let compared = caller.key();
        match self.gate.still_allowed(caller, (self.clock)()).await {
            Ok(answer) if answer.value.key() == compared => {
                (Ok(answer.value), nonce(&answer.nonce))
            }
            Ok(answer) => (Err(self.another_key()), nonce(&answer.nonce)),
            Err(refused) => {
                let nonce = refused.nonce.as_ref().and_then(nonce);
                (Err(self.refused(&refused)), nonce)
            }
        }
    }

    async fn log_out(&self, caller: gate::Caller) -> Told {
        #[cfg(test)]
        let (account, device) = (caller.account(), caller.device());
        match self.gate.log_out(caller).await {
            Ok(answer) => {
                #[cfg(test)]
                if let Some(observer) = self.completion.lock().unwrap().as_ref() {
                    observer.invalidate(account, device);
                }
                (Answer::Nothing, nonce(&answer.nonce))
            }
            Err(refused) => self.told(&refused),
        }
    }

    async fn password_start(&self, caller: gate::Caller, body: Vec<u8>) -> Told {
        let request = match read::<RegistrationStart>(&body, &mut { BODY }) {
            Ok(request) => request.registration_request.0,
            Err(error) => return not_read(error),
        };
        match self.gate.password_start(caller, &request).await {
            Ok(answer) => {
                let response = RegistrationStartAnswer {
                    registration_response: FixedBytes(answer.value),
                };
                let written = write(&response);
                let done = written.map_or(Answer::Refused(Refusal::Fault), Answer::Done);
                (done, nonce(&answer.nonce))
            }
            Err(refused) => self.told(&refused),
        }
    }

    /// The bytes of the record are wiped; what `serde` held on the way to them is not (`inkfold_wire`, `login.rs`).
    async fn password_finish(&self, caller: gate::Caller, body: Zeroizing<Vec<u8>>) -> Told {
        let mut request = match read::<PasswordFinish>(&body, &mut { BODY }) {
            Ok(request) => request,
            Err(error) => return not_read(error),
        };
        let upload = Zeroizing::new(request.registration_upload.0);
        request.registration_upload.0.zeroize();
        match self.gate.password_finish(caller, &upload).await {
            Ok(answer) => (Answer::Nothing, nonce(&answer.nonce)),
            Err(refused) => self.told(&refused),
        }
    }
}

impl Member for gate::Caller {
    fn account(&self) -> AccountId {
        gate::Caller::account(self)
    }

    fn role(&self) -> Role {
        match gate::Caller::role(self) {
            gate::Role::Owner => Role::Owner,
            gate::Role::Admin => Role::Admin,
            gate::Role::Member => Role::Member,
        }
    }

    fn device(&self) -> DeviceId {
        gate::Caller::device(self)
    }

    #[cfg(test)]
    fn is_login_origin(&self) -> bool {
        self.origin() == inkfold_authsvc::tokens::Origin::Login
    }
}
