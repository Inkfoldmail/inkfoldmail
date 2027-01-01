//! The second write of an enrolment: the account's folder, its database and its first keys. **The one file of the
//! enrolment that opens an account** (INV-11).

use std::fs::{DirBuilder, File};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use inkfold_store::{
    AccountUuid, AuthContext, CreateAccount, Created, FirstKeys, Joined, MessageStore, NewDevice,
    StoreError, database_path,
};
use inkfold_tenancy::system::{self as tenancy, Joining};
use inkfold_wire::{AccountId, EnrolAccount};

use super::{Enrolment, Refused, Step};

/// `account` is the one of the `Joiner`, and `time` its time: this function is called by
/// [`Enrolment::account`] only, after the first write.
pub(super) fn write(
    enrolment: &Enrolment,
    account: AccountId,
    request: &EnrolAccount,
    time: u64,
) -> Result<(), Refused> {
    let id = AccountUuid(account.0);
    let quota = Joining::new(&enrolment.db, tenancy::AccountId(account.0))
        .quota()
        .map_err(|_| Refused::Failed)?
        .ok_or(Refused::Failed)?;

    folder(&database_path(&enrolment.data, id)).map_err(|_| Refused::Failed)?;
    (enrolment.step)(Step::Folder);
    match CreateAccount::made_by_vault_core(Arc::clone(&enrolment.store)).create(id, quota) {
        // It may be the half-made one of an attempt before this: *enrol* then goes on, or fails.
        Created::Made | Created::ExistsAlready => {}
        Created::NoSuchAccount | Created::NoSpace | Created::Failed => return Err(Refused::Failed),
    }
    (enrolment.step)(Step::Database);

    let auth = AuthContext::made_by_vault_core(id);
    let handle = enrolment.store.account(id, &auth).map_err(not_stored)?;
    let keys = FirstKeys {
        device: NewDevice {
            id: request.device_id.0,
            pubkey: request.device_public_key.0,
        },
        signed_device_list: &request.signed_device_list.0,
        wrapped_arks: &request.wrapped_arks.0,
        wrapped_openpgp: request.wrapped_openpgp.get(),
        wrapped_mek: &request.wrapped_mek.0,
        wrapped_thread_hmac: &request.wrapped_thread_hmac.0,
        wrapped_aik: &request.wrapped_aik.0,
        enrolment_binding: &request.enrolment_binding.0,
    };
    let at = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(time))
        .ok_or(Refused::Failed)?;
    match handle.enrol(&keys, at).map_err(not_stored)? {
        Joined::Done => {}
        // Another body got this far before: the same device and record, other wraps.
        Joined::Different => return Err(Refused::InviteUsed),
        Joined::ListChanged => return Err(Refused::Failed),
    }
    (enrolment.step)(Step::Keys);
    Ok(())
}

/// Makes the folder of the database, mode 0700, and puts it and its place on the disk. The store does not (T16, R7).
fn folder(database: &Path) -> io::Result<()> {
    let folder = database.parent().ok_or(io::ErrorKind::InvalidInput)?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)?;
    // Always, also if it was there: a crash may have come between the making and the sync.
    for directory in folder.ancestors().take(3) {
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

pub(super) fn not_stored(error: StoreError) -> Refused {
    match error {
        StoreError::Busy => Refused::Unavailable,
        _ => Refused::Failed,
    }
}
