//! The three calls of an enrolment (card T37e, part A; SCR-070, decisions 6 and 7), each a function of a caller
//! without a device and the bytes of its body. No path and no listener: card T37e2 has them.
//!
//! **The account is the one of the [`Joiner`], never a value of a body** (INV-4, INV-11). No type here has a `Debug`
//! that holds an id, a key or a body (INV-7). Not reviewed by a cryptographer.

use std::path::PathBuf;
use std::sync::Arc;

use inkfold_authsvc::gate::Failure;
use inkfold_authsvc::gate::joining::{Invite, Joiner, Recovery};
use inkfold_evp as evp;
use inkfold_signed::ed25519::{self, SIGNATURE_LEN};
use inkfold_signed::fields;
use inkfold_signed::labels::ENROLMENT_BINDING;
use inkfold_store::AccountStore;
use inkfold_tenancy::system::{self as tenancy, JoinRefusal, Joining, SystemDb};
use inkfold_wire::{
    AccountId, DeviceId, ENROL_ACCOUNT_BODY, Empty, EnrolAccount, Error, RegistrationStart,
    SMALL_BODY,
};
use sha2::{Digest, Sha256};
use tokio::task::spawn_blocking;
use zeroize::Zeroizing;

use crate::account_locks::AccountLocks;
use crate::logins::{Logins, RegisterRefusal};

mod store;
#[cfg(test)]
mod tests;

/// Is the edge's authority known? (SCR-070, decision 7.)
pub(crate) trait Edge: Send + Sync {
    fn authority_known(&self) -> bool;
}

/// The unavailable-authority answer used outside SCR-195's private test-install exception.
pub(crate) struct NoEdge;

impl Edge for NoEdge {
    fn authority_known(&self) -> bool {
        false
    }
}

/// Why a call did nothing more. Which answer each has is card T37e2's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// `400` `notJSON`.
    NotJson,
    /// `400` `notRequest`.
    NotRequest,
    /// `401`, as for a key that nobody has.
    UnknownKey,
    /// `403` `x:inviteUsed`.
    InviteUsed,
    /// `403` `x:deviceExists`.
    DeviceExists,
    /// `403` `forbidden`.
    Forbidden,
    /// `403` `x:accountSuspended`.
    AccountSuspended,
    /// `503` `x:edgeUnreachable`.
    EdgeUnreachable,
    /// `429` `rateLimit`, with the seconds.
    Wait(u64),
    /// `503` `serverUnavailable`.
    Unavailable,
    /// `500`.
    Failed,
}

/// The places between the writes of `/enrol/account`, for the crash test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Login,
    Folder,
    Database,
    Keys,
    Device,
}

#[derive(Clone)]
pub(crate) struct Enrolment {
    db: Arc<SystemDb>,
    logins: Logins,
    store: Arc<AccountStore>,
    /// The vault's `/data`, under which the store has the accounts.
    data: PathBuf,
    edge: Arc<dyn Edge>,
    locks: Arc<AccountLocks>,
    step: Arc<dyn Fn(Step) + Send + Sync>,
}

impl Enrolment {
    pub(crate) fn new(
        db: Arc<SystemDb>,
        logins: Logins,
        store: Arc<AccountStore>,
        data: PathBuf,
        edge: Arc<dyn Edge>,
        locks: Arc<AccountLocks>,
    ) -> Self {
        Self {
            db,
            logins,
            store,
            data,
            edge,
            locks,
            step: Arc::new(|_| {}),
        }
    }

    /// `POST /enrol/password/start`. Refused as soon as the account has a record, which `vault-auth` says: the
    /// password function is then not started.
    pub(crate) async fn password_start(
        &self,
        joiner: Joiner<Invite>,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<[u8; 64], Refused> {
        let start: RegistrationStart =
            inkfold_wire::read(&body, &mut { SMALL_BODY }).map_err(shape)?;
        let account = joiner.account();
        let _lock = self.locks.lock(account).await;
        self.edge_known()?;
        let request = &start.registration_request.0;
        let answer = self.logins.register_start(account, request, true).await;
        answer.map_err(failed)?.map_err(refused)
    }

    /// `POST /enrol/account`: the login in `auth.db`, the keys in the account's database, then the device in
    /// `system.db`. Each takes the same content again as done, so the same body finishes what a crash left.
    pub(crate) async fn account(
        &self,
        joiner: Joiner<Invite>,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<(), Refused> {
        let hash: [u8; 32] = Sha256::digest(body.as_slice()).into();
        let request: EnrolAccount =
            inkfold_wire::read(&body, &mut { ENROL_ACCOUNT_BODY }).map_err(shape)?;
        drop(body);
        let account = joiner.account();
        let now = seconds(joiner.time())?;
        let device = DeviceId(request.device_id.0);
        let lock = self.locks.lock(account).await;

        let (db, key) = (Arc::clone(&self.db), *joiner.key());
        let invite = blocking(move || db.invite(&key, now).map_err(|_| Refused::Failed)).await?;
        if invite.is_some_and(|found| found.account.0 != account.0) {
            return Err(Refused::UnknownKey);
        }
        // An honest repeat gets `204` whatever the member has changed since: nothing is compared.
        match invite.ok_or(Refused::UnknownKey)?.used_by {
            Some(used_by) if used_by == hash => return Ok(()),
            Some(_) => return Err(Refused::InviteUsed),
            None => {}
        }
        self.edge_known()?;
        self.free(device, account).await?;
        let aik_pub = binding(&request.enrolment_binding.0, joiner.key(), account)?;

        let upload = blocks(&request.registration_upload.0);
        let first = evp::Enrol {
            account: evp::Uuid(account.0),
            device: evp::Uuid(device.0),
            pubkey: request.device_public_key.0,
            upload,
            recovery: request.recovery_public_key.0,
        };
        let stored = self.logins.enrol(first).await;
        stored.map_err(failed)?.map_err(refused)?;

        let this = self.clone();
        let time = joiner.time();
        // The lock goes with the writes, so that a caller that goes away does not free it in the middle of them.
        blocking(move || {
            let _lock = lock;
            (this.step)(Step::Login);
            store::write(&this, account, &request, time)?;
            let third = Joining::new(&this.db, tenancy::AccountId(account.0))
                .first_device(tenancy::DeviceId(device.0), &aik_pub, &hash, now)
                .map_err(|_| Refused::Failed)?;
            (this.step)(Step::Device);
            third.map_err(not_joined)
        })
        .await
    }

    /// `POST /enrol/activate`, with the recovery identity: `invited` becomes `active`, once the invite is used.
    pub(crate) async fn activate(
        &self,
        joiner: Joiner<Recovery>,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<(), Refused> {
        let _empty: Empty = inkfold_wire::read(&body, &mut { SMALL_BODY }).map_err(shape)?;
        let account = joiner.account();
        let now = seconds(joiner.time())?;
        let lock = self.locks.lock(account).await;
        self.edge_known()?;
        let db = Arc::clone(&self.db);
        blocking(move || {
            let _lock = lock;
            let activated = Joining::new(&db, tenancy::AccountId(account.0)).activate(now);
            match activated.map_err(|_| Refused::Failed)? {
                Ok(()) => Ok(()),
                Err(JoinRefusal::Forbidden) => Err(Refused::Forbidden),
                Err(JoinRefusal::Suspended) => Err(Refused::AccountSuspended),
                Err(
                    JoinRefusal::Shape
                    | JoinRefusal::NoInvite
                    | JoinRefusal::InviteUsed
                    | JoinRefusal::DeviceExists
                    | JoinRefusal::TooManyDevices,
                ) => Err(Refused::Failed),
            }
        })
        .await
    }

    fn edge_known(&self) -> Result<(), Refused> {
        if self.edge.authority_known() {
            Ok(())
        } else {
            Err(Refused::EdgeUnreachable)
        }
    }

    /// Refuses a device id that another account has, in either store. One of this account is a repeat.
    async fn free(&self, device: DeviceId, account: AccountId) -> Result<(), Refused> {
        let db = Arc::clone(&self.db);
        let id = tenancy::DeviceId(device.0);
        let indexed = blocking(move || db.device(id).map_err(|_| Refused::Failed)).await?;
        let known = self.logins.find_device(device).await.map_err(failed)?;
        let other = indexed.is_some_and(|found| found.account.0 != account.0)
            || known.is_some_and(|(of, _)| of != account);
        if other {
            return Err(Refused::DeviceExists);
        }
        Ok(())
    }
}

/// The account's public identity key, out of a binding that the invite's key has signed for this account (OP-5).
/// What `install_id` and `recovery_pub` say is not looked at.
fn binding(object: &[u8; 244], invite: &[u8; 32], account: AccountId) -> Result<[u8; 32], Refused> {
    let not_request = |_| Refused::NotRequest;
    let (signed, signature) = object
        .split_last_chunk::<SIGNATURE_LEN>()
        .ok_or(Refused::NotRequest)?;
    ed25519::verify(ENROLMENT_BINDING, invite, signed, signature)
        .map_err(|_| Refused::NotRequest)?;
    let mut budget = fields::Budget {
        bytes: object.len(),
        fields: 5,
    };
    let [install, uuid, aik_pub, recovery, created] =
        fields::read::<5>(ENROLMENT_BINDING, signed, &mut budget).map_err(not_request)?;
    // Not their content, but their form: what is stored is never changed again (SCR-081).
    install.array::<16>().map_err(not_request)?;
    recovery.array::<32>().map_err(not_request)?;
    created.u64().map_err(not_request)?;
    if *uuid.array::<16>().map_err(not_request)? != account.0 {
        return Err(Refused::NotRequest);
    }
    aik_pub.array().copied().map_err(not_request)
}

/// What the strict reader's refusal of a body is answered with (SCR-101, "Order of refusals").
fn shape(error: Error) -> Refused {
    match error {
        Error::Malformed => Refused::NotJson,
        _ => Refused::NotRequest,
    }
}

/// The upload as the frame takes it, wiped when the frame is dropped. The decoded body is wiped by nothing (OP-12).
fn blocks(upload: &[u8; 192]) -> Zeroizing<[[u8; 32]; 6]> {
    let mut blocks = Zeroizing::new([[0; 32]; 6]);
    blocks.as_flattened_mut().copy_from_slice(upload);
    blocks
}

/// `system.db` takes its times as `i64`.
fn seconds(time: u64) -> Result<i64, Refused> {
    i64::try_from(time).map_err(|_| Refused::Failed)
}

fn failed(failure: Failure) -> Refused {
    match failure {
        Failure::Away => Refused::Unavailable,
        Failure::OurFault => Refused::Failed,
    }
}

fn refused(refusal: RegisterRefusal) -> Refused {
    match refusal {
        RegisterRefusal::AlreadyStored => Refused::InviteUsed,
        RegisterRefusal::Malformed => Refused::NotRequest,
        RegisterRefusal::Wait(seconds) => Refused::Wait(seconds),
    }
}

fn not_joined(refusal: JoinRefusal) -> Refused {
    match refusal {
        // It ran out or was withdrawn after the first write.
        JoinRefusal::NoInvite => Refused::UnknownKey,
        JoinRefusal::InviteUsed => Refused::InviteUsed,
        JoinRefusal::DeviceExists => Refused::DeviceExists,
        JoinRefusal::Shape
        | JoinRefusal::TooManyDevices
        | JoinRefusal::Suspended
        | JoinRefusal::Forbidden => Refused::Failed,
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Refused> + Send + 'static,
) -> Result<T, Refused> {
    spawn_blocking(work).await.map_err(|_| Refused::Failed)?
}
