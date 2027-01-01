//! Reading, listing and changing mail (SCR-061, sections 3 and 4).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use rusqlite::{Connection, OptionalExtension, Row, ToSql, Transaction, params};

use super::limit::give_back;
use super::mailbox::{exists, is_mailbox};
use super::read::{ItemType, MAILBOXES, all, begin, rows, stored};
use super::set::{Edit, Op, SetDone, last_change};
use super::{AccountStore, Step};
use crate::{AccountUuid, BlobId, StoreError};

/// The most ids, hints or entries of one call (SCR-061, 1.3 and 1.5), and the most keys of each kind in one patch.
const MOST: usize = 256;
/// The most bytes of a keyword: the store's own number. Working reading, for the CTO; an SCR sentence is owed. The five
/// that SCR-061 allows are far shorter.
const LONGEST_KEYWORD: usize = 255;
/// A row without `pkesk` is no message to a client (SCR-061, section 3). [`AccountStore::query`] does not look:
/// it goes by the links.
const SERVED: &str = "pkesk IS NOT NULL";

/// What is stored of a message beside its body and its charge.
// No `Debug` for what holds data of an account (INV-7).
pub struct Email {
    pub id: i64,
    pub blob_id: BlobId,
    /// `None` if it was not asked for.
    pub pkesk: Option<Vec<u8>>,
    /// `None` if it was not asked for.
    pub envelope: Option<Vec<u8>>,
    /// As it came, also if it says something else than the other fields.
    pub routing: Vec<u8>,
    pub edge_sig: Vec<u8>,
    pub seal_epoch: u32,
    /// Whole hours since 1970.
    pub received_hour: u32,
    pub size_bucket: u8,
    pub thread_hint: Option<[u8; 32]>,
    /// By id. At least one.
    pub mailboxes: Vec<i64>,
    pub keywords: Vec<String>,
}

/// The messages that were found, and the state of their type, read in one transaction.
pub struct Emails {
    pub state: i64,
    /// By id.
    pub list: Vec<Email>,
}

/// What a message must have to be listed: all that is not `None`.
#[derive(Clone, Copy, Default)]
pub struct Filter<'a> {
    /// One that does not exist finds nothing.
    pub mailbox: Option<i64>,
    /// Any text. One that no message has finds nothing.
    pub has_keyword: Option<&'a str>,
    /// Any text, as above. One that no message has leaves nothing out.
    pub not_keyword: Option<&'a str>,
    /// `received_hour` is this or later.
    pub from_hour: Option<i64>,
    /// `received_hour` is earlier than this.
    pub before_hour: Option<i64>,
}

/// One page of a list, and the state that it belongs to.
pub struct Listed {
    pub state: i64,
    pub ids: Vec<i64>,
    /// How many there are on all pages, if that was asked for.
    pub total: Option<i64>,
}

/// The messages with one hint.
pub struct Thread {
    pub hint: [u8; 32],
    /// Oldest hour first, then by id.
    pub emails: Vec<i64>,
}

/// Keys that are not named stay as they are. `true` sets a key and `false` takes it away. Taking away what is not
/// there is no error.
pub struct EmailPatch<'a> {
    /// At most 256, each of 1 to 255 bytes. The 255 is the store's own number: a working reading, for the CTO; an SCR
    /// sentence is owed. The store does not check which are allowed.
    pub keywords: BTreeMap<&'a str, bool>,
    /// At most 256, by id.
    pub mailboxes: BTreeMap<i64, bool>,
    /// Any 32 bytes.
    pub thread_hint: Edit<[u8; 32]>,
}

/// One call of `EncryptedEmail/set`.
///
/// `update` and `destroy` have at most 256 entries together. The store checks that, and what [`EmailPatch`] gives
/// as numbers.
///
/// Left to the caller:
/// - which keywords are allowed, five by SCR-061, section 3. The store does not bound how many a message collects
///   over several calls;
/// - that an id stands once in `update` and once in `destroy`. A second one in `update` is done, or refused, and
///   answered again; a second one in `destroy` is [`EmailRefused::NotFound`], because the first destroyed it.
pub struct EmailSet<'a> {
    /// The call is refused if the account is in another state.
    pub if_in_state: Option<i64>,
    pub update: &'a [(i64, EmailPatch<'a>)],
    /// For good, at once, from every mailbox: the row with its links and keywords, then the body file, and the room
    /// comes back.
    ///
    /// The call does not fail if one of these cannot be done after the commit. A file that stayed is taken by a
    /// sweep once it is an hour old. The old `pkesk` and envelope stay in the files of the account until a
    /// checkpoint empties its log. That is tried at once; while another reader holds the log it is owed, every
    /// read and write of the account answers busy (deliveries too), and it is tried again at the next use. Each
    /// attempt waits the whole busy timeout inside the member's call. For an
    /// account that is never used again there is no bound, if the process ends before the checkpoint or its close
    /// while idle is blocked too.
    ///
    /// A backup made before the destroy holds the whole message until it is removed; the vault does not run that
    /// removal yet, so the UI must not name 35 days (SCR-006, amendment 2). Free blocks of the disk and snapshots
    /// of the file system are never reached.
    pub destroy: &'a [i64],
}

/// Why an entry was not done: the first that holds, in the order of SCR-061, 3.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmailRefused {
    NotFound,
    /// The same call asks to destroy it.
    WillDestroy,
    /// A mailbox to be set does not exist, or the message would be in none.
    BadMailboxes,
}

impl AccountStore {
    pub(crate) fn emails(
        &self,
        a: AccountUuid,
        ids: &BTreeSet<i64>,
        pkesk: bool,
        envelope: bool,
        most: u64,
    ) -> Result<Emails, StoreError> {
        check_count(ids.len())?;
        let lease = self.reader(a)?;
        let transaction = begin(&lease)?;
        let state = last_change(&transaction, ItemType::EncryptedEmail)?;
        self.step(Step::Ask, Some(&transaction))?;
        if ids.len() > 1 && written_length(&transaction, ids, pkesk, envelope)? > most {
            return Err(StoreError::TooLarge);
        }
        let list = read_emails(&transaction, ids, pkesk, envelope)?;
        transaction.finish()?;
        Ok(Emails { state, list })
    }

    pub(crate) fn query(
        &self,
        a: AccountUuid,
        filter: &Filter<'_>,
        ascending: bool,
        position: u64,
        limit: usize,
        total: bool,
    ) -> Result<Listed, StoreError> {
        // A negative limit would be none at all.
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let position = i64::try_from(position).unwrap_or(i64::MAX);
        let mut values = filter.values();
        let lease = self.reader(a)?;
        let transaction = begin(&lease)?;
        let state = last_change(&transaction, ItemType::EncryptedEmail)?;
        self.step(Step::Ask, Some(&transaction))?;
        let total = if total {
            let sql = filter.total();
            Some(transaction.query_row(&sql, &values[..], |row| row.get(0))?)
        } else {
            None
        };
        let ids = if limit == 0 {
            Vec::new()
        } else {
            values.push((":limit", &limit));
            values.push((":position", &position));
            all(&transaction, &filter.list(ascending), &values[..], |row| {
                row.get(0)
            })?
        };
        transaction.finish()?;
        Ok(Listed { state, ids, total })
    }

    pub(crate) fn threads(
        &self,
        a: AccountUuid,
        hints: &BTreeSet<[u8; 32]>,
        most: NonZeroUsize,
    ) -> Result<Vec<Thread>, StoreError> {
        check_count(hints.len())?;
        let most = i64::try_from(most.get()).unwrap_or(i64::MAX);
        let lease = self.reader(a)?;
        let transaction = begin(&lease)?;
        let sql = format!(
            "SELECT id FROM email WHERE thread_hint = ?1 AND {SERVED}
             ORDER BY received_hour DESC, id DESC LIMIT ?2"
        );
        let mut statement = transaction.prepare(&sql)?;
        let mut threads = Vec::new();
        for hint in hints {
            self.step(Step::Ask, Some(&transaction))?;
            let mut emails = rows(&mut statement, params![hint, most], |row| row.get(0))?;
            emails.reverse();
            if !emails.is_empty() {
                threads.push(Thread {
                    hint: *hint,
                    emails,
                });
            }
        }
        drop(statement);
        transaction.finish()?;
        Ok(threads)
    }

    /// `answer` runs under the write lock and must not call the store.
    pub(crate) fn set_emails<T>(
        &self,
        a: AccountUuid,
        set: &EmailSet<'_>,
        answer: impl FnOnce(&SetDone<EmailRefused>) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        check_count(set.update.len().saturating_add(set.destroy.len()))?;
        for (_, patch) in set.update {
            if patch.keywords.len().max(patch.mailboxes.len()) > MOST {
                return Err(StoreError::TooManyKeys);
            }
        }
        let mut keywords = set
            .update
            .iter()
            .flat_map(|(_, patch)| patch.keywords.keys());
        if !keywords.all(|keyword| (1..=LONGEST_KEYWORD).contains(&keyword.len())) {
            return Err(StoreError::KeywordLength);
        }
        let mut blobs = Vec::new();
        let entries = |transaction: &mut Transaction<'_>, done: &mut SetDone<EmailRefused>| {
            for (id, patch) in set.update {
                let will_destroy = set.destroy.contains(id);
                let updated = self.entry(transaction, |conn| {
                    self.update_email(conn, *id, patch, will_destroy)
                })?;
                done.updated.push(updated);
            }
            for id in set.destroy {
                let destroyed = self.entry(transaction, |conn| self.destroy_email(conn, *id))?;
                done.destroyed.push(destroyed.map(|blob| blobs.push(blob)));
            }
            Ok(())
        };
        let done = self.set(
            a,
            ItemType::EncryptedEmail,
            set.if_in_state,
            entries,
            answer,
        )?;
        // `Some` only after the commit.
        if done.is_some() && !blobs.is_empty() {
            self.shred(a, &blobs);
        }
        Ok(done)
    }

    /// The row goes, with its links and keywords by the cascade. The file goes after the commit.
    fn destroy_email(
        &self,
        conn: &Connection,
        id: i64,
    ) -> Result<Result<BlobId, EmailRefused>, StoreError> {
        let sql = format!("SELECT blob_id, size_bytes FROM email WHERE id = ?1 AND {SERVED}");
        let row = |row: &Row<'_>| Ok((BlobId(row.get(0)?), row.get(1)?));
        let Some((blob, size)) = conn.query_row(&sql, [id], row).optional()? else {
            return Ok(Err(EmailRefused::NotFound));
        };
        conn.execute("DELETE FROM email WHERE id = ?1", [id])?;
        self.step(Step::Email, Some(conn))?;
        give_back(conn, size)?;
        self.step(Step::Charge, Some(conn))?;
        let change = self.next_change(conn, ItemType::EncryptedEmail)?;
        self.log(conn, ItemType::EncryptedEmail, change, id, Op::Destroyed)?;
        Ok(Ok(blob))
    }

    /// What is left of a destroy that is committed. Nothing here fails the call.
    ///
    /// The files go first: [`drop_unnamed`](Self::drop_unnamed) settles the account before it deletes, so a
    /// checkpoint that a reader blocks would keep every file.
    fn shred(&self, a: AccountUuid, blobs: &[BlobId]) {
        for blob in blobs {
            // A sweep takes a file that stays.
            self.drop_unnamed(a, *blob).ok();
        }
        // Unsettled also if there is no writer now: the next use then checkpoints.
        let lease = self.checked_writer(a);
        self.unsettle(a);
        if let Ok(lease) = lease {
            self.settle(a, &lease.0).ok();
        }
    }

    /// Writes before it knows whether the entry is refused: [`entry`](Self::entry) takes that back.
    fn update_email(
        &self,
        conn: &Connection,
        id: i64,
        patch: &EmailPatch<'_>,
        will_destroy: bool,
    ) -> Result<Result<(), EmailRefused>, StoreError> {
        if !is_email(conn, id)? {
            return Ok(Err(EmailRefused::NotFound));
        }
        if will_destroy {
            return Ok(Err(EmailRefused::WillDestroy));
        }
        let mut changed = 0;
        for (keyword, set) in &patch.keywords {
            let sql = if *set {
                "INSERT INTO email_keyword(email_id, keyword) VALUES(?1, ?2) ON CONFLICT DO NOTHING"
            } else {
                "DELETE FROM email_keyword WHERE email_id = ?1 AND keyword = ?2"
            };
            changed += conn.execute(sql, params![id, keyword])?;
        }
        self.step(Step::Link, Some(conn))?;
        for (mailbox, set) in &patch.mailboxes {
            // Asked first: the foreign key would be an error of the database, which ends the whole call.
            if *set && !is_mailbox(conn, *mailbox)? {
                return Ok(Err(EmailRefused::BadMailboxes));
            }
            let sql = if *set {
                "INSERT INTO email_mailbox(email_id, mailbox_id) VALUES(?1, ?2) ON CONFLICT DO NOTHING"
            } else {
                "DELETE FROM email_mailbox WHERE email_id = ?1 AND mailbox_id = ?2"
            };
            changed += conn.execute(sql, [id, *mailbox])?;
        }
        if !exists(conn, MAILBOXES, [id])? {
            return Ok(Err(EmailRefused::BadMailboxes));
        }
        self.step(Step::Email, Some(conn))?;
        let hint = match &patch.thread_hint {
            Edit::Keep => None,
            Edit::Clear => Some(None),
            Edit::Set(hint) => Some(Some(hint)),
        };
        if let Some(hint) = hint {
            let sql = "UPDATE email SET thread_hint = ?2 WHERE id = ?1 AND thread_hint IS NOT ?2";
            changed += conn.execute(sql, params![id, hint])?;
        }
        if changed > 0 {
            let change = self.next_change(conn, ItemType::EncryptedEmail)?;
            self.log(conn, ItemType::EncryptedEmail, change, id, Op::Updated)?;
        }
        Ok(Ok(()))
    }
}

/// The two statements of a list. They read `email` through its index `email_hour` only, never a row of it.
impl Filter<'_> {
    pub(super) fn list(&self, ascending: bool) -> String {
        let order = if ascending { "ASC" } else { "DESC" };
        format!(
            "SELECT e.id {} ORDER BY e.received_hour {order}, e.id {order} LIMIT :limit OFFSET :position",
            self.mail()
        )
    }

    pub(super) fn total(&self) -> String {
        if self.mailbox.is_some() && self.from_hour.is_none() && self.before_hour.is_none() {
            // `email` has nothing to add.
            let keywords = self.keywords("l.email_id");
            format!("SELECT count(*) FROM email_mailbox l WHERE l.mailbox_id = :mailbox{keywords}")
        } else {
            format!("SELECT count(*) {}", self.mail())
        }
    }

    fn mail(&self) -> String {
        let mailbox = self.mailbox.map_or("", |_| " AND l.mailbox_id = :mailbox");
        let from = self
            .from_hour
            .map_or("", |_| " AND e.received_hour >= :from");
        let before = self
            .before_hour
            .map_or("", |_| " AND e.received_hour < :before");
        let keywords = self.keywords("e.id");
        format!(
            "FROM email e WHERE EXISTS(SELECT 1 FROM email_mailbox l WHERE l.email_id = e.id{mailbox}){from}{before}{keywords}"
        )
    }

    /// `email` is the column with the id of the message.
    fn keywords(&self, email: &'static str) -> String {
        let one = |not, name| {
            format!(
                " AND {not}EXISTS(SELECT 1 FROM email_keyword k WHERE k.email_id = {email} AND k.keyword = {name})"
            )
        };
        let has = self.has_keyword.map(|_| one("", ":has"));
        let not = self.not_keyword.map(|_| one("NOT ", ":not"));
        [has, not].into_iter().flatten().collect()
    }

    /// The values that both statements have.
    pub(super) fn values(&self) -> Vec<(&'static str, &dyn ToSql)> {
        let mut values: Vec<(&'static str, &dyn ToSql)> = Vec::new();
        if let Some(mailbox) = &self.mailbox {
            values.push((":mailbox", mailbox));
        }
        if let Some(keyword) = &self.has_keyword {
            values.push((":has", keyword));
        }
        if let Some(keyword) = &self.not_keyword {
            values.push((":not", keyword));
        }
        if let Some(hour) = &self.from_hour {
            values.push((":from", hour));
        }
        if let Some(hour) = &self.before_hour {
            values.push((":before", hour));
        }
        values
    }
}

/// How many characters of base64url the fields asked for take (SCR-061, 3.2). It reads no value.
fn written_length(
    conn: &Connection,
    ids: &BTreeSet<i64>,
    pkesk: bool,
    envelope: bool,
) -> Result<u64, StoreError> {
    let sql = format!(
        "SELECT iif(?2, (4 * length(pkesk) + 2) / 3, 0) + iif(?3, (4 * length(envelope) + 2) / 3, 0)
         FROM email WHERE id = ?1 AND {SERVED}"
    );
    let mut statement = conn.prepare(&sql)?;
    let mut sum = 0_u64;
    for id in ids {
        let values = params![id, pkesk, envelope];
        let length: Option<i64> = statement.query_row(values, |row| row.get(0)).optional()?;
        sum = sum.saturating_add(length.unwrap_or(0).unsigned_abs());
    }
    Ok(sum)
}

fn read_emails(
    conn: &Connection,
    ids: &BTreeSet<i64>,
    pkesk: bool,
    envelope: bool,
) -> Result<Vec<Email>, StoreError> {
    // The first eight are those of `stored`.
    let sql = format!(
        "SELECT iif(?2, pkesk, NULL), iif(?3, envelope, x''), routing, edge_sig, seal_epoch, received_hour,
             size_bucket, size_bytes, blob_id, thread_hint
         FROM email WHERE id = ?1 AND {SERVED}"
    );
    let mut email = conn.prepare(&sql)?;
    let mut mailboxes = conn.prepare(MAILBOXES)?;
    let mut keywords =
        conn.prepare("SELECT keyword FROM email_keyword WHERE email_id = ?1 ORDER BY keyword")?;
    let mut list = Vec::new();
    for id in ids {
        let values = params![id, pkesk, envelope];
        let read = |row: &Row<'_>| Ok((stored(row)?, row.get(8)?, row.get(9)?));
        let Some((message, blob_id, thread_hint)) = email.query_row(values, read).optional()?
        else {
            continue;
        };
        list.push(Email {
            id: *id,
            blob_id: BlobId(blob_id),
            pkesk: message.pkesk,
            envelope: envelope.then_some(message.envelope),
            routing: message.routing,
            edge_sig: message.edge_sig,
            seal_epoch: message.seal_epoch,
            received_hour: message.received_hour,
            size_bucket: message.size_bucket,
            thread_hint,
            mailboxes: rows(&mut mailboxes, [id], |row| row.get(0))?,
            keywords: rows(&mut keywords, [id], |row| row.get(0))?,
        });
    }
    Ok(list)
}

fn is_email(conn: &Connection, id: i64) -> Result<bool, StoreError> {
    let sql = format!("SELECT 1 FROM email WHERE id = ?1 AND {SERVED}");
    exists(conn, &sql, [id])
}

pub(super) fn check_count(count: usize) -> Result<(), StoreError> {
    if count <= MOST {
        Ok(())
    } else {
        Err(StoreError::TooLarge)
    }
}
