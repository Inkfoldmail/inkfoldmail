//! The gate for callers without a device over the process's one `Gate`, the three places their keys are in, and the
//! answers of an enrolment as bytes (card T37e2; SCR-070, decisions 5 to 7). Also the signed descriptor, read once.
//! Nothing here logs but the one constant line about the descriptor.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use hyper::body::Bytes;
use inkfold_authsvc::gate::Failure;
use inkfold_authsvc::gate::joining::{
    FirstStep, Found, Head, Invite, Joiner, Keys, Kind, Place, Recovery,
};
use inkfold_obs::warn;
use inkfold_tenancy::system::SystemDb;
use inkfold_wire::{AccountId, FixedBytes, RegistrationStartAnswer, write};
use rustix::fs::{Mode, OFlags};
use tokio::task::spawn_blocking;
use zeroize::Zeroizing;

use super::{Callers, nonce};
use crate::account_locks::AccountLocks;
use crate::enrol::{Edge, Refused};
use crate::http::answer::{Answer, Nonce, Refusal};
use crate::http::path::EnrolCall;
use crate::http::serve::{Begun, Joins, Run, Told};
use crate::logins::Logins;
use crate::ports;

/// The file of the signed descriptor, directly in the vault's data folder; card T44e1 writes it.
const DESCRIPTOR: &str = "install-descriptor";
/// SCR-070: a reader refuses more.
const MOST_DESCRIPTOR: u64 = 1_024;

/// What the enrolment needs beyond what the checks have.
pub(crate) struct Enrolling {
    /// The vault's data folder.
    pub data: PathBuf,
    pub edge: Arc<dyn Edge>,
    pub locks: Arc<AccountLocks>,
}

/// The stored bytes, unread and unchecked. `None` for no file, a longer one, or one that is no plain file.
pub(super) fn descriptor(data: &Path) -> Option<Bytes> {
    let read = || {
        // No link is followed, and a pipe does not hold the start up.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = File::from(rustix::fs::open(data.join(DESCRIPTOR), flags, Mode::empty()).ok()?);
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(MOST_DESCRIPTOR + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        (u64::try_from(bytes.len()).ok()? <= MOST_DESCRIPTOR).then(|| Bytes::from(bytes))
    };
    let found = read();
    if found.is_none() {
        warn!("no signed descriptor is served");
    }
    found
}

/// Invites in `system.db`, recovery keys in `auth.db`. Links are card T37f's.
pub(super) struct Stored {
    db: Arc<SystemDb>,
    logins: Logins,
}

impl Stored {
    pub(super) fn new(db: Arc<SystemDb>, logins: Logins) -> Self {
        Self { db, logins }
    }
}

impl Keys for Stored {
    /// One query for a key that is there and for one that is not. A store that fails is a failure, never `None`.
    async fn find(&self, place: Place, key: &[u8; 32], now: u64) -> Result<Option<Found>, Failure> {
        let key = *key;
        let account = match place {
            Place::Invites => {
                let now = i64::try_from(now).map_err(|_| Failure::OurFault)?;
                let db = Arc::clone(&self.db);
                let invite = spawn_blocking(move || db.invite(&key, now))
                    .await
                    .map_err(|_| Failure::OurFault)?
                    .map_err(|_| Failure::OurFault)?;
                invite.map(|invite| invite.account.0)
            }
            Place::RecoveryKeys => {
                let found = self.logins.find_recovery(key).await?;
                found.map(|recovery| recovery.account.0)
            }
            Place::OpenLinks => None,
        };
        Ok(account.map(|account| Found {
            account: AccountId(account),
            key,
        }))
    }
}

/// The first step of the call, which has the kind of its key in its type.
pub(crate) enum Step {
    Start(FirstStep<Invite>),
    Account(FirstStep<Invite>),
    Activate(FirstStep<Recovery>),
}

impl<C: Fn() -> u64 + Send + Sync + 'static> Callers<C> {
    async fn first<K: Kind>(
        &self,
        head: Head<'_>,
        step: fn(FirstStep<K>) -> Step,
    ) -> Result<Begun<Step>, Told> {
        let (now, at) = ((self.clock)(), Instant::now());
        match self
            .joining
            .first_step::<K, _, _>(&self.gate, &head, now, at)
            .await
        {
            Ok(answer) => Ok(Begun {
                account: ports::AccountId(answer.value.account().0),
                nonce: nonce(&answer.nonce),
                step: step(answer.value),
            }),
            Err(refused) => Err(self.told(&refused)),
        }
    }

    async fn second<K: Kind>(
        &self,
        step: FirstStep<K>,
        sha256: &[u8; 32],
    ) -> (Result<Joiner<K>, Answer>, Option<Nonce>) {
        let now = (self.clock)();
        match self.joining.second_step(step, sha256, now).await {
            Ok(answer) => (Ok(answer.value), nonce(&answer.nonce)),
            Err(refused) => {
                let (answer, nonce) = self.told(&refused);
                (Err(answer), nonce)
            }
        }
    }
}

impl<C: Fn() -> u64 + Send + Sync + 'static> Joins for Callers<C> {
    type Joining = Step;

    async fn before_body(&self, call: EnrolCall, head: Head<'_>) -> Result<Begun<Step>, Told> {
        match call {
            EnrolCall::PasswordStart => self.first(head, Step::Start).await,
            EnrolCall::Account => self.first(head, Step::Account).await,
            EnrolCall::Activate => self.first(head, Step::Activate).await,
        }
    }

    async fn after_body(
        &self,
        step: Step,
        body: Zeroizing<Vec<u8>>,
        sha256: [u8; 32],
    ) -> (Result<Run, Answer>, Option<Nonce>) {
        let enrolment = self.enrolment.clone();
        match step {
            Step::Start(step) => {
                let (joiner, nonce) = self.second(step, &sha256).await;
                let run = joiner.map(|joiner| -> Run {
                    Box::pin(async move {
                        match enrolment.password_start(joiner, body).await {
                            Ok(response) => registration(response),
                            Err(refused) => refusal(refused),
                        }
                    })
                });
                (run, nonce)
            }
            Step::Account(step) => {
                let (joiner, nonce) = self.second(step, &sha256).await;
                let run = joiner.map(|joiner| -> Run {
                    Box::pin(async move { done(enrolment.account(joiner, body).await) })
                });
                (run, nonce)
            }
            Step::Activate(step) => {
                let (joiner, nonce) = self.second(step, &sha256).await;
                let run = joiner.map(|joiner| -> Run {
                    Box::pin(async move { done(enrolment.activate(joiner, body).await) })
                });
                (run, nonce)
            }
        }
    }

    fn descriptor(&self) -> Option<Bytes> {
        self.descriptor.clone()
    }
}

fn registration(response: [u8; 64]) -> Answer {
    let response = RegistrationStartAnswer {
        registration_response: FixedBytes(response),
    };
    write(&response).map_or(Answer::Refused(Refusal::Fault), Answer::Done)
}

fn done(called: Result<(), Refused>) -> Answer {
    called.map_or_else(refusal, |()| Answer::Nothing)
}

/// Every outcome of the enrolment has one answer, and no wildcard arm.
fn refusal(refused: Refused) -> Answer {
    Answer::Refused(match refused {
        Refused::NotJson => Refusal::NotJson,
        Refused::NotRequest => Refusal::NotRequest,
        Refused::UnknownKey => Refusal::ProofNotValid,
        Refused::InviteUsed => Refusal::InviteUsed,
        Refused::DeviceExists => Refusal::DeviceExists,
        Refused::Forbidden => Refusal::Forbidden,
        Refused::AccountSuspended => Refusal::Suspended,
        Refused::EdgeUnreachable => Refusal::EdgeUnreachable,
        Refused::Wait(seconds) => Refusal::Wait(seconds),
        Refused::Unavailable => Refusal::NotServing,
        Refused::Failed => Refusal::Fault,
    })
}

#[cfg(test)]
mod tests;
