//! The push handles of an account: what the relay needs to wake a device (SCR-077, decisions 3(a), 4 and 5).
//! A handle is no item of the account: it has no change id and no log (SCR-061, section 11). It is not
//! encrypted at rest until O-31 is answered.

use std::cell::Cell;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::AccountStore;
use super::read::all;
use super::upload::NO_TYPE;
use crate::{AccountUuid, PushChanged, StoreError};

/// The most handles that an insert gives.
const MOST: u32 = 16;

/// The handle of one device: 32 bytes, wiped when dropped. Without `Debug` (INV-7).
pub struct PushHandle(Zeroizing<[u8; 32]>);

// Compiles only while the field is a wiped type.
const _: fn(PushHandle) -> Zeroizing<[u8; 32]> = |handle| handle.0;

impl PushHandle {
    #[must_use]
    pub fn new(bytes: &[u8; 32]) -> Self {
        let mut own = Zeroizing::new([0; 32]);
        own.copy_from_slice(bytes);
        Self(own)
    }

    /// For the request to the relay.
    #[must_use]
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for PushHandle {
    fn eq(&self, other: &Self) -> bool {
        self.bytes().ct_eq(other.bytes()).into()
    }
}

impl Eq for PushHandle {}

/// The handles of one account, each with its device. Only [`PushHandles::open`] shows anything of them.
///
/// The two examples below fail for their own reason only, as this shows, which compiles:
///
/// ```
/// use inkfold_store::{PushHandle, PushHandles};
/// fn open(handles: PushHandles) -> Vec<([u8; 16], PushHandle)> { PushHandles::open(handles) }
/// ```
///
/// ```compile_fail,E0277
/// use inkfold_store::PushHandles;
/// fn show(handles: PushHandles) -> String { format!("{handles:?}") }
/// ```
///
/// ```compile_fail,E0616
/// use inkfold_store::{PushHandle, PushHandles};
/// fn open(handles: PushHandles) -> Vec<([u8; 16], PushHandle)> { handles.0 }
/// ```
#[derive(Default, PartialEq, Eq)]
pub struct PushHandles(Vec<([u8; 16], PushHandle)>);

impl PushHandles {
    #[must_use]
    pub fn open(handles: Self) -> Vec<([u8; 16], PushHandle)> {
        handles.0
    }
}

/// Who gets the handles of a committed message. `vault-core` is the one holder in the product.
pub trait PushSink: Send + Sync {
    /// Called once for a committed message, after the commit. Must not block and cannot fail.
    fn committed(&self, account: AccountUuid, handles: PushHandles);
}

/// The handle of a row whose columns `at` and `at + 1` are `form` and `handle`. A row of another form, or
/// whose handle is not 32 bytes, has none.
fn read(row: &Row<'_>, at: usize) -> rusqlite::Result<Option<PushHandle>> {
    let form: i64 = row.get(at)?;
    // Borrowed from `SQLite`: no owned buffer is made of the bytes on the way.
    let ValueRef::Blob(bytes) = row.get_ref(at + 1)? else {
        return Ok(None);
    };
    Ok(<&[u8; 32]>::try_from(bytes)
        .ok()
        .filter(|_| form == 0)
        .map(PushHandle::new))
}

/// For *insert a delivery*, inside its transaction.
pub(super) fn of_a_new_message(conn: &Connection) -> Result<PushHandles, StoreError> {
    // At its full size at once: the list does not move its handles to grow. A move can still leave a copy.
    let mut list = Vec::with_capacity(MOST as usize);
    let sql = "SELECT device_id, form, handle FROM push_handle ORDER BY device_id LIMIT ?1";
    let mut statement = conn.prepare(sql)?;
    let mut rows = statement.query([MOST])?;
    while let Some(row) = rows.next()? {
        if let Some(handle) = read(row, 1)? {
            list.push((row.get(0)?, handle));
        }
    }
    Ok(PushHandles(list))
}

impl AccountStore {
    pub(crate) fn push_handle(
        &self,
        a: AccountUuid,
        device: [u8; 16],
    ) -> Result<Option<PushHandle>, StoreError> {
        let lease = self.reader(a)?;
        find(&lease.0, device)
    }

    pub(crate) fn set_push_handle(
        &self,
        a: AccountUuid,
        device: [u8; 16],
        handle: &PushHandle,
        now: i64,
        standing: &[[u8; 16]],
    ) -> Result<(), StoreError> {
        self.change_push_handle(
            a,
            device,
            Some((handle, now)),
            false,
            standing,
            |_| Some(()),
        )?;
        Ok(())
    }

    pub(crate) fn change_push_handle<T>(
        &self,
        a: AccountUuid,
        device: [u8; 16],
        create: Option<(&PushHandle, i64)>,
        destroy: bool,
        standing: &[[u8; 16]],
        answer: impl FnOnce(PushChanged) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        if create.is_some() && !standing.contains(&device) {
            return Err(StoreError::NoSuchDevice);
        }
        let destroyed = Cell::new(false);
        let entries = |transaction: &mut Transaction<'_>, _: &mut _| {
            if let Some((handle, now)) = create {
                write(transaction, device, handle, now, standing)?;
            }
            if destroy {
                destroyed.set(find(transaction, device)?.is_some());
                forget(transaction, device)?;
            }
            Ok(())
        };
        self.set::<(), T>(a, NO_TYPE, None, entries, |_| {
            answer(PushChanged {
                destroyed: destroyed.get(),
            })
        })
    }

    pub(crate) fn delete_push_handle(
        &self,
        a: AccountUuid,
        device: [u8; 16],
    ) -> Result<(), StoreError> {
        let entries =
            |transaction: &mut rusqlite::Transaction<'_>, _: &mut _| forget(transaction, device);
        self.set::<(), ()>(a, NO_TYPE, None, entries, |_| Some(()))?;
        Ok(())
    }
}

fn find(conn: &Connection, device: [u8; 16]) -> Result<Option<PushHandle>, StoreError> {
    let sql = "SELECT form, handle FROM push_handle WHERE device_id = ?1";
    let found = conn.query_row(sql, [device], |row| read(row, 0));
    Ok(found.optional()?.flatten())
}

fn write(
    conn: &Connection,
    device: [u8; 16],
    handle: &PushHandle,
    now: i64,
    standing: &[[u8; 16]],
) -> Result<(), StoreError> {
    let sql = "SELECT device_id FROM push_handle";
    for row in all(conn, sql, [], |row| row.get::<_, [u8; 16]>(0))? {
        if !standing.contains(&row) {
            forget(conn, row)?;
        }
    }
    let sql = "INSERT OR REPLACE INTO push_handle(device_id, form, handle, created)
               VALUES(?1, 0, ?2, ?3)";
    conn.execute(sql, params![device, handle.bytes(), now])?;
    Ok(())
}

fn forget(conn: &Connection, device: [u8; 16]) -> Result<(), StoreError> {
    conn.execute("DELETE FROM push_handle WHERE device_id = ?1", [device])?;
    Ok(())
}
