//! The keys of a member and the devices (SCR-081, changes 1 and 2).
//!
//! These types have no state and no log, and nothing here is charged to the quota.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::time::SystemTime;

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::insert::Role;
use super::mailbox::{check_name, exists, role_taken};
use super::read::all;
use super::set::{Edit, SetDone};
use super::upload::NO_TYPE;
use super::{AccountStore, Step, seconds};
use crate::{AccountUuid, StoreError};

/// The lengths of a `KeyBundle` and of a signed device list (SCR-081, change 1).
const SIGNED: RangeInclusive<usize> = 1..=16_384;
/// The lengths of the wrapped `OpenPGP` key (SCR-081, change 1).
const WRAPPED_OPENPGP: RangeInclusive<usize> = 97..=65_632;

/// A device to add.
// No `Debug` for what holds data of an account, here and below (INV-7).
#[derive(Clone, Copy)]
pub struct NewDevice {
    pub id: [u8; 16],
    pub pubkey: [u8; 32],
}

/// What an enrolment stores: the first device, and all keys but the `KeyBundle`.
#[derive(Clone, Copy)]
pub struct FirstKeys<'a> {
    pub device: NewDevice,
    /// 1 to 16,384 bytes.
    pub signed_device_list: &'a [u8],
    pub wrapped_arks: &'a [u8; 213],
    /// 97 to 65,632 bytes.
    pub wrapped_openpgp: &'a [u8],
    pub wrapped_mek: &'a [u8; 126],
    pub wrapped_thread_hmac: &'a [u8; 132],
    pub wrapped_aik: &'a [u8; 124],
    pub enrolment_binding: &'a [u8; 244],
}

/// What became of a device that was to join the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Joined {
    /// It is stored now, or was already.
    Done,
    /// Something else is stored. Nothing was changed.
    Different,
    /// The caller's check refused the stored device list. Nothing was changed. An enrolment never says this.
    ListChanged,
}

/// What is stored of the keys of an account.
pub struct Keys {
    /// `None` until it is set for the first time.
    pub key_bundle: Option<Vec<u8>>,
    pub signed_device_list: Vec<u8>,
    pub wrapped_arks: [u8; 213],
    pub wrapped_openpgp: Vec<u8>,
    pub wrapped_mek: [u8; 126],
    pub wrapped_thread_hmac: [u8; 132],
    pub wrapped_aik: [u8; 124],
    pub enrolment_binding: [u8; 244],
}

/// What a change of the keys finds.
pub struct KeysNow {
    pub keys: Keys,
    /// Whether the account has both an `inbox` and a `junk`, which the first `KeyBundle` needs.
    pub has_inbox_and_junk: bool,
}

/// `None` leaves a key as it is. No key can be cleared, and the four other wraps and the binding are written by the
/// enrolment only.
#[derive(Clone, Copy, Default)]
pub struct KeysPatch<'a> {
    /// 1 to 16,384 bytes.
    pub key_bundle: Option<&'a [u8]>,
    /// 1 to 16,384 bytes.
    pub signed_device_list: Option<&'a [u8]>,
    /// 97 to 65,632 bytes. The caller makes sure that the token came from a login: the store knows no token.
    pub wrapped_openpgp: Option<&'a [u8]>,
}

/// A device as the account knows it. Whether it is revoked stands in `system.db` only.
pub struct Device {
    pub id: [u8; 16],
    pub pubkey: [u8; 32],
    pub name_enc: Option<Vec<u8>>,
    /// Whole seconds since 1970.
    pub created: i64,
    pub cert_der: Option<Vec<u8>>,
}

impl AccountStore {
    pub(crate) fn enrol(
        &self,
        a: AccountUuid,
        first: &FirstKeys<'_>,
        at: SystemTime,
    ) -> Result<Joined, StoreError> {
        check_length(&SIGNED, Some(first.signed_device_list))?;
        check_length(&WRAPPED_OPENPGP, Some(first.wrapped_openpgp))?;
        self.join(a, |conn| {
            let empty = "SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM keyset) AND NOT EXISTS(SELECT 1 FROM device)";
            if exists(conn, empty, [])? {
                self.insert_keys(conn, first)?;
                self.insert_device(conn, &first.device, at)?;
                return Ok(Joined::Done);
            }
            // Ciphertexts, public keys and signatures, and no secrets: a plain comparison will do.
            let sql = "SELECT 1 FROM keyset, device WHERE signed_device_list = ?1 AND wrapped_arks = ?2
                           AND wrapped_openpgp = ?3 AND wrapped_mek = ?4 AND wrapped_thread_hmac = ?5
                           AND wrapped_aik = ?6 AND enrolment_binding = ?7
                           AND device.id = ?8 AND pubkey = ?9";
            let values = params![
                first.signed_device_list,
                first.wrapped_arks,
                first.wrapped_openpgp,
                first.wrapped_mek,
                first.wrapped_thread_hmac,
                first.wrapped_aik,
                first.enrolment_binding,
                first.device.id,
                first.device.pubkey,
            ];
            Ok(if exists(conn, sql, values)? {
                Joined::Done
            } else {
                Joined::Different
            })
        })
    }

    /// `check` runs under the write lock and must not call the store.
    pub(crate) fn add_device(
        &self,
        a: AccountUuid,
        device: &NewDevice,
        list: &[u8],
        at: SystemTime,
        check: impl FnOnce(&[u8]) -> bool,
    ) -> Result<Joined, StoreError> {
        check_length(&SIGNED, Some(list))?;
        self.join(a, |conn| {
            let sql = "SELECT signed_device_list FROM keyset";
            let stored = conn.query_row(sql, [], |row| row.get(0)).optional()?;
            let stored: Vec<u8> = stored.ok_or(StoreError::NotEnrolled)?;
            let sql = "SELECT pubkey FROM device WHERE id = ?1";
            let known = conn.query_row(sql, [device.id], |row| row.get(0));
            let known: Option<[u8; 32]> = known.optional()?;
            if known.is_some_and(|pubkey| pubkey != device.pubkey) {
                return Ok(Joined::Different);
            }
            if stored != list && !check(&stored) {
                return Ok(Joined::ListChanged);
            }
            if known.is_none() {
                self.insert_device(conn, device, at)?;
            }
            if stored != list {
                self.step(Step::Keys, Some(conn))?;
                conn.execute("UPDATE keyset SET signed_device_list = ?1", [list])?;
            }
            Ok(Joined::Done)
        })
    }

    pub(crate) fn keys(&self, a: AccountUuid) -> Result<Keys, StoreError> {
        read_keys(&self.reader(a)?.0)
    }

    /// `check` runs under the write lock and must not call the store.
    pub(crate) fn set_keys<T>(
        &self,
        a: AccountUuid,
        patch: &KeysPatch<'_>,
        check: impl FnOnce(&KeysNow) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        check_length(&SIGNED, patch.key_bundle)?;
        check_length(&SIGNED, patch.signed_device_list)?;
        check_length(&WRAPPED_OPENPGP, patch.wrapped_openpgp)?;
        self.change(a, |conn| {
            let now = KeysNow {
                keys: read_keys(conn)?,
                has_inbox_and_junk: role_taken(conn, Role::Inbox.name())?
                    && role_taken(conn, Role::Junk.name())?,
            };
            let Some(answer) = check(&now) else {
                return Ok(None);
            };
            self.step(Step::Keys, Some(conn))?;
            let sql = "UPDATE keyset SET key_bundle = coalesce(?1, key_bundle),
                           signed_device_list = coalesce(?2, signed_device_list),
                           wrapped_openpgp = coalesce(?3, wrapped_openpgp)";
            let values = params![
                patch.key_bundle,
                patch.signed_device_list,
                patch.wrapped_openpgp
            ];
            conn.execute(sql, values)?;
            Ok(Some(answer))
        })
    }

    pub(crate) fn devices(&self, a: AccountUuid) -> Result<Vec<Device>, StoreError> {
        let sql = "SELECT id, pubkey, name_enc, created, cert_der FROM device ORDER BY id";
        // An id that is not a blob of 16 bytes is an error, and not a shorter list.
        all(&self.reader(a)?.0, sql, [], |row| {
            Ok(Device {
                id: row.get(0)?,
                pubkey: row.get(1)?,
                name_enc: row.get(2)?,
                created: row.get(3)?,
                cert_der: row.get(4)?,
            })
        })
    }

    pub(crate) fn rename_device(
        &self,
        a: AccountUuid,
        id: [u8; 16],
        name_enc: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        name_enc.map_or(Ok(()), check_name)?;
        self.change(a, |conn| {
            if self.write_device_name(conn, id, name_enc)? {
                Ok(Some(()))
            } else {
                Err(StoreError::NoSuchDevice)
            }
        })?;
        Ok(())
    }

    pub(crate) fn rename_devices<T>(
        &self,
        a: AccountUuid,
        patches: &BTreeMap<[u8; 16], Edit<&[u8]>>,
        answer: impl FnOnce(&[Result<(), StoreError>]) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        for patch in patches.values() {
            if let Edit::Set(name) = patch {
                check_name(name)?;
            }
        }
        let entries = |transaction: &mut Transaction<'_>, done: &mut SetDone<StoreError>| {
            for (&id, &patch) in patches {
                let outcome = self.entry(transaction, |conn| {
                    let found = match patch {
                        Edit::Keep => exists(conn, "SELECT 1 FROM device WHERE id=?1", [id])?,
                        Edit::Clear => self.write_device_name(conn, id, None)?,
                        Edit::Set(name) => self.write_device_name(conn, id, Some(name))?,
                    };
                    Ok(found.then_some(()).ok_or(StoreError::NoSuchDevice))
                })?;
                done.updated.push(outcome);
            }
            Ok(())
        };
        self.set(a, NO_TYPE, None, entries, |done| answer(&done.updated))
    }

    fn write_device_name(
        &self,
        conn: &Connection,
        id: [u8; 16],
        name: Option<&[u8]>,
    ) -> Result<bool, StoreError> {
        self.step(Step::Device, Some(conn))?;
        let sql = "UPDATE device SET name_enc = ?2 WHERE id = ?1";
        Ok(conn.execute(sql, params![id, name])? != 0)
    }

    /// Commits what `run` wrote if it is done, and takes back everything if it is not.
    fn join(
        &self,
        a: AccountUuid,
        run: impl FnOnce(&Connection) -> Result<Joined, StoreError>,
    ) -> Result<Joined, StoreError> {
        let mut refused = Joined::Different;
        let done = self.change(a, |conn| {
            let joined = run(conn)?;
            if joined == Joined::Done {
                return Ok(Some(joined));
            }
            refused = joined;
            Ok(None)
        })?;
        Ok(done.unwrap_or(refused))
    }

    /// One write transaction for something that has no state. `None` from `run` rolls back.
    fn change<T>(
        &self,
        a: AccountUuid,
        run: impl FnOnce(&Connection) -> Result<Option<T>, StoreError>,
    ) -> Result<Option<T>, StoreError> {
        let answer = Cell::new(None);
        let entries = |transaction: &mut Transaction<'_>, _: &mut SetDone<()>| {
            answer.set(run(transaction)?);
            Ok(())
        };
        self.set(a, NO_TYPE, None, entries, |_| answer.take())
    }

    fn insert_keys(&self, conn: &Connection, first: &FirstKeys<'_>) -> Result<(), StoreError> {
        self.step(Step::Keys, Some(conn))?;
        let sql = "INSERT INTO keyset(id, signed_device_list, wrapped_arks, wrapped_openpgp, wrapped_mek,
                       wrapped_thread_hmac, wrapped_aik, enrolment_binding) VALUES(1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)";
        let values = params![
            first.signed_device_list,
            first.wrapped_arks,
            first.wrapped_openpgp,
            first.wrapped_mek,
            first.wrapped_thread_hmac,
            first.wrapped_aik,
            first.enrolment_binding,
        ];
        conn.execute(sql, values)?;
        Ok(())
    }

    fn insert_device(
        &self,
        conn: &Connection,
        device: &NewDevice,
        at: SystemTime,
    ) -> Result<(), StoreError> {
        self.step(Step::Device, Some(conn))?;
        let sql = "INSERT INTO device(id, pubkey, created) VALUES(?1, ?2, ?3)";
        conn.execute(sql, params![device.id, device.pubkey, seconds(at)])?;
        Ok(())
    }
}

fn read_keys(conn: &Connection) -> Result<Keys, StoreError> {
    let sql = "SELECT key_bundle, signed_device_list, wrapped_arks, wrapped_openpgp, wrapped_mek, wrapped_thread_hmac,
                   wrapped_aik, enrolment_binding FROM keyset";
    let found = conn.query_row(sql, [], |row| {
        Ok(Keys {
            key_bundle: row.get(0)?,
            signed_device_list: row.get(1)?,
            wrapped_arks: row.get(2)?,
            wrapped_openpgp: row.get(3)?,
            wrapped_mek: row.get(4)?,
            wrapped_thread_hmac: row.get(5)?,
            wrapped_aik: row.get(6)?,
            enrolment_binding: row.get(7)?,
        })
    });
    found.optional()?.ok_or(StoreError::NotEnrolled)
}

fn check_length(allowed: &RangeInclusive<usize>, bytes: Option<&[u8]>) -> Result<(), StoreError> {
    if bytes.is_none_or(|bytes| allowed.contains(&bytes.len())) {
        Ok(())
    } else {
        Err(StoreError::KeyLength)
    }
}
