//! The labels that a member gives to the own aliases (SCR-081, change 3).

use std::collections::BTreeMap;

use rusqlite::{Transaction, params};

use super::email::check_count;
use super::mailbox::LONGEST_NAME;
use super::read::all;
use super::set::SetDone;
use super::upload::NO_TYPE;
use super::{AccountStore, Step};
use crate::{AccountUuid, StoreError};

/// The label of an alias. An alias without one is not in the table.
// No `Debug` for what holds data of an account (INV-7).
pub struct AliasLabel {
    /// `address.hmac_addr` of `system.db`.
    pub id: [u8; 32],
    pub enc_label: Vec<u8>,
}

impl AccountStore {
    pub(crate) fn alias_labels(&self, a: AccountUuid) -> Result<Vec<AliasLabel>, StoreError> {
        let sql = "SELECT hmac_addr, enc_label FROM alias_meta ORDER BY hmac_addr";
        all(&self.reader(a)?.0, sql, [], |row| {
            Ok(AliasLabel {
                id: row.get(0)?,
                enc_label: row.get(1)?,
            })
        })
    }

    /// `before_commit` runs under the write lock and must not call the store.
    pub(crate) fn set_alias_labels<T>(
        &self,
        a: AccountUuid,
        labels: &BTreeMap<[u8; 32], Option<&[u8]>>,
        before_commit: impl FnOnce() -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        check_count(labels.len())?;
        let mut lengths = labels.values().flatten().map(|label| label.len());
        if !lengths.all(|length| (1..=LONGEST_NAME).contains(&length)) {
            return Err(StoreError::LabelLength);
        }
        let entries = |transaction: &mut Transaction<'_>, _: &mut SetDone<()>| {
            for (id, label) in labels {
                self.step(Step::Label, Some(transaction))?;
                if let Some(label) = label {
                    let sql = "INSERT INTO alias_meta(hmac_addr, enc_label) VALUES(?1, ?2)
                               ON CONFLICT(hmac_addr) DO UPDATE SET enc_label = excluded.enc_label";
                    transaction.execute(sql, params![id, label])?;
                } else {
                    transaction.execute("DELETE FROM alias_meta WHERE hmac_addr = ?1", [id])?;
                }
            }
            Ok(())
        };
        self.set(a, NO_TYPE, None, entries, |_| before_commit())
    }
}
