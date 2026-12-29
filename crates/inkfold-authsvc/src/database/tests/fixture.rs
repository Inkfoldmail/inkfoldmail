//! `Store` of T22b3's tests with a file under it: the same calls and fields, answered by [`AuthDb`]. Its fields
//! `tokens` and `spent` show what the file holds after the last event.

use std::cell::RefCell;
use std::ops::{Deref, DerefMut};

use super::memory;
pub use super::memory::*;
use super::*;
use crate::database::tests::{Dir, JKT, PHONE, new_database, tokens_without_login};
use crate::database::{AuthDb, Error, RefreshAnswer, state};

thread_local! {
    /// Files that no store uses now: making one costs more than a whole history.
    static FREE: RefCell<Vec<(Dir, AuthDb)>> = const { RefCell::new(Vec::new()) };
}

pub struct Store {
    memory: memory::Store,
    /// None once a time came that the file cannot hold: see [`Store::on_file`].
    file: RefCell<Option<(Dir, AuthDb)>>,
}

impl Deref for Store {
    type Target = memory::Store;

    fn deref(&self) -> &memory::Store {
        &self.memory
    }
}

impl DerefMut for Store {
    fn deref_mut(&mut self) -> &mut memory::Store {
        &mut self.memory
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            FREE.with_borrow_mut(|free| free.push(file));
        }
    }
}

impl Store {
    pub fn new() -> Self {
        let file = FREE.with_borrow_mut(Vec::pop).unwrap_or_else(|| {
            let (dir, db) = new_database();
            let synchronous = super::SYNCHRONOUS;
            db.conn
                .pragma_update(None, "synchronous", synchronous)
                .unwrap();
            (dir, db)
        });
        let clean = "DELETE FROM refresh_token; DELETE FROM access_token;";
        file.1.conn.execute_batch(clean).unwrap();
        Self {
            memory: memory::Store::new(),
            file: RefCell::new(Some(file)),
        }
    }

    pub fn logged_in() -> (Self, Pair) {
        let mut store = Self::new();
        let pair = store.login();
        (store, pair)
    }

    /// Runs `event` on the file, with the time and the rules of now. None if a time did not fit into the file:
    /// the test goes on in memory then.
    fn on_file<T>(&self, event: impl FnOnce(&mut AuthDb, u64) -> Result<T, Error>) -> Option<T> {
        let mut file = self.file.borrow_mut();
        let (now, rules) = (self.memory.now, self.memory.rules);
        let (_, db) = file.as_mut()?;
        db.rules = rules;
        match event(db, now) {
            Ok(answer) => Some(answer),
            Err(Error::Time) => {
                let ends = [rules.access_seconds, rules.refresh_seconds];
                let ends = ends.map(|life| i64::try_from(now.saturating_add(life)));
                assert!(ends.iter().any(Result::is_err));
                *file = None;
                None
            }
            Err(error) => panic!("{error}"),
        }
    }

    /// Takes over what the file holds. *Spent* tokens are only added, because the model counts them: a login, a
    /// logout and [`Self::prune`] take them away.
    fn load(&mut self) {
        let read = self.on_file(|db, now| {
            let (_, mut tokens) = state(&db.conn, PHONE, now)?.unwrap();
            for token in &mut tokens.access {
                token.jkt = match token.jkt.as_str() {
                    JKT => "key-1".into(),
                    other => other.trim_end_matches('.').into(),
                };
            }
            Ok((tokens, spent(db, now)))
        });
        let Some((mut tokens, spent)) = read else {
            return;
        };
        // The file gives them by their hash. T22b3's tests want them in the order in which they were made.
        let old = &self.memory.tokens.access;
        let place = |token: &AccessToken| {
            let mut old = old.iter();
            let same = |old: &AccessToken| old.sha256.0 == token.sha256.0;
            old.position(same).unwrap_or(usize::MAX)
        };
        tokens.access.sort_by_key(place);
        self.memory.tokens = tokens;
        for token in spent {
            let mut known = self.memory.spent.iter();
            if !known.any(|other| other.sha256.0 == token.sha256.0) {
                self.memory.spent.push(token);
            }
        }
    }

    /// Stores a step of the test itself. Its key has a name of its own, filled up to 43 characters.
    pub fn keep<T>(&mut self, step: Step<T>) -> T {
        let answer = self.on_file(|db, now| {
            let write = db.begin()?;
            let (_, old) = state(&write.transaction, PHONE, now)?.unwrap();
            step.store(|mut new, spent| {
                for token in &mut new.access {
                    token.jkt = format!("{:.<43}", token.jkt);
                }
                write.write_refresh(&old, &new, &spent)?;
                write.write_access(&old, &new)?;
                write.commit()
            })
        });
        self.load();
        answer.unwrap()
    }

    pub fn prune(&mut self) {
        self.on_file(AuthDb::forget_expired);
        self.memory.prune();
    }

    /// The transaction of a login without its OPAQUE, which would cost most of the time.
    pub fn login(&mut self) -> Pair {
        let pair = self.on_file(|db, now| tokens_without_login(db, PHONE, now));
        let Some(pair) = pair else {
            return self.memory.login();
        };
        self.memory.spent.clear();
        self.load();
        pair
    }

    pub fn judge(&self, token: &str) -> Judgment {
        self.on_file(|db, now| db.find_refresh(PHONE, &TokenHash::of(token), now))
            .unwrap_or_else(|| self.memory.judge(token))
    }

    pub fn answer(&mut self, token: &str) -> Refreshed {
        let answer = self.on_file(|db, now| db.refresh(PHONE, &TokenHash::of(token), now));
        let Some(answer) = answer else {
            return self.memory.answer(token);
        };
        self.load();
        match answer {
            RefreshAnswer::Pair(pair) => Refreshed::Pair(pair),
            RefreshAnswer::TooOften { wait } => Refreshed::TooOften { wait },
            RefreshAnswer::Unknown | RefreshAnswer::LateCopy => Refreshed::InvalidToken,
            RefreshAnswer::Reused => Refreshed::Reused,
        }
    }

    pub fn refresh(&mut self, token: &str) -> Pair {
        match self.answer(token) {
            Refreshed::Pair(pair) => pair,
            other => panic!("no pair: {:?}", kind(&other)),
        }
    }

    pub fn kind(&mut self, token: &str) -> Kind {
        kind(&self.answer(token))
    }

    pub fn uses(&mut self, token: &str) -> bool {
        let used = self.on_file(|db, now| db.use_access(&TokenHash::of(token), now));
        let Some(used) = used else {
            return self.memory.uses(token);
        };
        self.load();
        used.is_ok()
    }

    pub fn logout(&mut self, token: &str) -> bool {
        let ended = self.on_file(|db, now| db.log_out(&TokenHash::of(token), now));
        let Some(ended) = ended else {
            return self.memory.logout(token);
        };
        if ended.is_ok() {
            self.memory.spent.clear();
        }
        self.load();
        ended.is_ok()
    }

    /// The part of a password change that touches the tokens.
    pub fn change_password(&mut self) {
        self.on_file(|db, _| {
            let write = db.begin()?;
            let account = self.memory.tokens.account.0;
            write.run(crate::database::sql::END_LOGIN_ORIGIN, [account])?;
            write.commit()
        });
        self.memory.change_password();
        self.load();
    }

    pub fn origin(&self, token: &str) -> Option<Origin> {
        let found = self.on_file(|db, now| db.find_access(&TokenHash::of(token), now));
        match found {
            Some(found) => found.map(|access| access.origin),
            None => self.memory.origin(token),
        }
    }

    /// What the file holds and has not expired: any event may delete the rest.
    pub fn stored(&self) -> Stored {
        let read = self.on_file(|db, now| {
            let mut read = memory::Store::new();
            (_, read.tokens) = state(&db.conn, PHONE, now)?.unwrap();
            read.spent = all_spent(db, now);
            Ok(read)
        });
        read.map_or_else(|| self.memory.stored(), |read| read.stored())
    }

    pub fn unchanged(&mut self, token: &str) -> Kind {
        let before = self.stored();
        let kind = self.kind(token);
        assert_eq!(self.stored(), before);
        kind
    }
}

/// The tokens that became *spent* at `now`.
fn spent(db: &AuthDb, now: u64) -> Vec<SpentToken> {
    read_spent(db, "spent=?1", now)
}

fn all_spent(db: &AuthDb, now: u64) -> Vec<SpentToken> {
    read_spent(db, "expires>?1", now)
}

fn read_spent(db: &AuthDb, which: &str, now: u64) -> Vec<SpentToken> {
    let sql =
        format!("SELECT sha256, spent, expires FROM refresh_token WHERE state='spent' AND {which}");
    let mut statement = db.conn.prepare(&sql).unwrap();
    let rows = statement.query_map([now.cast_signed()], |row| {
        Ok(SpentToken {
            sha256: TokenHash(row.get(0)?),
            since: row.get(1).map(i64::cast_unsigned)?,
            end: row.get(2).map(i64::cast_unsigned)?,
        })
    });
    rows.unwrap().map(Result::unwrap).collect()
}
