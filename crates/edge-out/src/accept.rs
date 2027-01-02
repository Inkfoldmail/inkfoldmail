//! What `edge-out` answers to a frame of the vault (card T24c1, SCR-005 sections 3, 4 and 6, SCR-126).
//!
//! The calls block, on the store and on the ports. There is no clock, no thread, no socket and no log line here: the
//! caller reads the time, in seconds since 1970 UTC, and says the answers in the order in which they are returned.
//!
//! No type here has a `Debug` or a `Display` (INV-7).

use std::collections::BTreeMap;

use inkfold_evp::{OutCode, OutDone, OutStatus, OutStore, Submit, Uuid, VaultToEdge};
use inkfold_mta::queue::End;
use inkfold_mta::store::{self, Answer, Error, Id, Line, Parcel, ParcelWriter, Store};

#[cfg(test)]
mod tests;

/// The seconds of `Later` for rows 3 and 4 (SCR-005, section 4).
pub const LATER: u64 = 600;
/// A key with less than this many seconds left takes nothing (row 2).
pub const KEY_LEFT: u64 = 3_600;
/// At most this many final codes that `finals` said wait for an `OutDone` (section 6).
pub const WAITING: usize = 64;
/// A final code that waits is said again after this many seconds (section 6).
pub const AGAIN: u64 = 3_600;

/// Row 2. The end of the key with this id, or `None` if no kept key has it.
pub trait Keys {
    fn ends(&self, key_id: &[u8; 32]) -> Option<u64>;
}

/// Row 4, the limits by the day and the minute (T42). `Some(seconds)`: not now.
pub trait Daily {
    fn wait(&self, account: &[u8; 16], now: u64) -> Option<u64>;
}

/// Rows 6 to 8: opening and the checks, on the whole body as the disk gives it back (T24e).
pub trait Checks {
    fn judge(&self, submit: &store::Submit, parcel: Parcel<'_>, now: u64) -> Judged;
}

/// What the checks say about a whole body.
pub enum Judged {
    Refused(Refusal),
    /// It cannot be judged now: the disk cannot be read, or a key program is away. Nothing is kept.
    Later,
    /// The signed hold time, which is after `now`.
    NotYet(u64),
    Fits {
        recipients: u8,
    },
}

/// A code from 16 to 31; no other can be made.
#[derive(Clone, Copy)]
pub struct Refusal(u8);

impl Refusal {
    /// The message cannot be opened or read, or is too large.
    pub const UNREADABLE: Self = Self(16);

    pub fn new(code: u8) -> Option<Self> {
        (16..=31).contains(&code).then_some(Self(code))
    }
}

/// No key is kept: every `Submit` of an unknown id is `KeyExpired`.
pub struct NoKeys;

impl Keys for NoKeys {
    fn ends(&self, _: &[u8; 32]) -> Option<u64> {
        None
    }
}

/// Every body is `Refused(16)`.
pub struct NoChecks;

impl Checks for NoChecks {
    fn judge(&self, _: &store::Submit, _: Parcel<'_>, _: u64) -> Judged {
        Judged::Refused(Refusal::UNREADABLE)
    }
}

/// What one frame gives.
pub struct Handled {
    pub say: Vec<OutStatus>,
    /// A message was accepted by this frame: for the attempts.
    pub accepted: Option<Taken>,
}

/// What `commit` was given and gave: all that `Queue::new` and the ages need.
pub struct Taken {
    pub id: Id,
    pub number: u64,
    pub recipients: u8,
    pub key_ends: u64,
    pub accepted: u64,
}

pub enum Fault {
    /// The store has stopped. Say what this holds, then drop the store and open it again, or exit.
    Stopped(Vec<OutStatus>),
    /// A frame that `edge-spool` must not pass on. Close the connection.
    Pipe,
}

/// The body that is being taken.
struct Open<'s> {
    submit: store::Submit,
    key_ends: u64,
    writer: ParcelWriter<'s>,
    left: usize,
}

/// Takes and answers submissions over one connection at a time.
pub struct Taker<'s> {
    store: &'s Store,
    keys: &'s dyn Keys,
    daily: &'s dyn Daily,
    checks: &'s dyn Checks,
    open: Option<Open<'s>>,
    /// The final codes that were said on this connection and have no `OutDone`, with the time of the last saying.
    waiting: BTreeMap<Id, u64>,
}

impl<'s> Taker<'s> {
    pub fn new(
        store: &'s Store,
        keys: &'s dyn Keys,
        daily: &'s dyn Daily,
        checks: &'s dyn Checks,
    ) -> Self {
        Self {
            store,
            keys,
            daily,
            checks,
            open: None,
            waiting: BTreeMap::new(),
        }
    }

    /// A new connection: the open body is dropped, and no final code counts as said. Gives the first frame.
    ///
    /// # Errors
    ///
    /// [`Fault::Stopped`].
    pub fn connected(&mut self) -> Result<OutStore, Fault> {
        self.open = None;
        self.waiting.clear();
        let accepted = self
            .store
            .highest()
            .map_err(|_| Fault::Stopped(Vec::new()))?;
        Ok(OutStore {
            store: self.store.name(),
            accepted,
        })
    }

    /// One frame, in the order read. Blocks on the disk and on the ports.
    ///
    /// # Errors
    ///
    /// See [`Fault`].
    pub fn handle(&mut self, frame: &VaultToEdge<'_>, now: u64) -> Result<Handled, Fault> {
        match frame {
            VaultToEdge::Submit(submit) => self.submit(submit, now),
            VaultToEdge::SubmitPiece(piece) => self.piece(piece.bytes, now),
            VaultToEdge::SubmitStop => {
                self.open = None;
                Ok(nothing())
            }
            VaultToEdge::OutDone(done) => self.out_done(done),
            VaultToEdge::Welcome(_)
            | VaultToEdge::Ack(_)
            | VaultToEdge::Nack(_)
            | VaultToEdge::Directory(_)
            | VaultToEdge::DeviceList(_)
            | VaultToEdge::KeyBundle(_)
            | VaultToEdge::Pong => Err(Fault::Pipe),
        }
    }

    /// The final codes that are due now: first those to say again, then new ones while fewer than [`WAITING`] wait.
    ///
    /// # Errors
    ///
    /// [`Fault::Stopped`].
    pub fn finals(&mut self, now: u64) -> Result<Vec<OutStatus>, Fault> {
        let (mut say, mut fresh) = (Vec::new(), Vec::new());
        let room = WAITING.saturating_sub(self.waiting.len());
        let ended = self
            .store
            .unconfirmed()
            .map_err(|_| Fault::Stopped(Vec::new()))?;
        for item in ended {
            let Ok((id, end)) = item else {
                return Err(Fault::Stopped(say));
            };
            match self.waiting.get_mut(&id) {
                Some(said) if now.saturating_sub(*said) >= AGAIN => {
                    *said = now;
                    say.push(status(id, last_code(end)));
                }
                None if fresh.len() < room => fresh.push((id, end)),
                Some(_) | None => {}
            }
        }
        for (id, end) in fresh {
            self.waiting.insert(id, now);
            say.push(status(id, last_code(end)));
        }
        Ok(say)
    }

    /// Rows 0 to 5.
    fn submit(&mut self, frame: &Submit, now: u64) -> Result<Handled, Fault> {
        self.open = None;
        let id = Id {
            submission: frame.submission_id,
            account: frame.account.0,
        };
        let code = match self.store.answer(&id) {
            Err(_) => return Err(Fault::Stopped(vec![status(id, OutCode::Later(LATER))])),
            Ok(Answer::Accepted(number)) => OutCode::Accepted(number),
            Ok(Answer::Final(end)) => {
                // Only `finals` adds to the list: a confirmed code is `Final` too and would never leave it.
                if let Some(said) = self.waiting.get_mut(&id) {
                    *said = now;
                }
                last_code(end)
            }
            Ok(Answer::Unknown) => self.unknown(id, frame, now),
        };
        self.said(status(id, code))
    }

    /// Rows 2 to 5, for an id that the journal does not have.
    fn unknown(&mut self, id: Id, frame: &Submit, now: u64) -> OutCode {
        let Some(key_ends) = self
            .keys
            .ends(&frame.key_id)
            .filter(|ends| ends.saturating_sub(now) >= KEY_LEFT)
        else {
            return OutCode::KeyExpired;
        };
        if let Some(seconds) = self.daily.wait(&id.account, now) {
            return OutCode::Later(seconds);
        }
        let submit = store::Submit {
            id,
            key_id: frame.key_id,
            size: frame.size,
        };
        // Rows 3 and 4: no room, and every other failure, are `Later`.
        let (Ok(writer), Ok(left)) = (self.store.begin(&submit), usize::try_from(frame.size))
        else {
            return OutCode::Later(LATER);
        };
        self.open = Some(Open {
            submit,
            key_ends,
            writer,
            left,
        });
        OutCode::Send(frame.ask)
    }

    /// The next bytes of the open body; with the last of them rows 6 to 9.
    fn piece(&mut self, bytes: &[u8], now: u64) -> Result<Handled, Fault> {
        let Some(Open {
            submit,
            key_ends,
            writer,
            left,
        }) = self.open.take()
        else {
            return Ok(nothing());
        };
        let writer = match writer.write(bytes) {
            Ok(writer) => writer,
            Err(Error::BadSubmission) => return Err(Fault::Pipe),
            // The disk failed (SCR-097, section 3, step 1). The body is gone.
            Err(_) => return self.said(status(submit.id, OutCode::Later(LATER))),
        };
        // `write` took them, so they are not more than what was left.
        let left = left.saturating_sub(bytes.len());
        if left > 0 {
            self.open = Some(Open {
                submit,
                key_ends,
                writer,
                left,
            });
            return Ok(nothing());
        }
        let later = status(submit.id, OutCode::Later(LATER));
        let Ok(unaccepted) = writer.finish() else {
            return self.said(later);
        };
        let Ok(parcel) = unaccepted.parcel() else {
            drop(unaccepted);
            return self.said(later);
        };
        let code = match self.checks.judge(&submit, parcel, now) {
            Judged::Refused(Refusal(code)) => OutCode::Refused(code),
            Judged::Later => OutCode::Later(LATER),
            Judged::NotYet(hold) => OutCode::NotYet(hold.saturating_sub(now)),
            Judged::Fits { recipients } => {
                let Ok(number) = unaccepted.commit(recipients, key_ends, now) else {
                    return self.said(later);
                };
                // Only here is there an `Accepted` to say.
                return Ok(Handled {
                    say: vec![status(submit.id, OutCode::Accepted(number))],
                    accepted: Some(Taken {
                        id: submit.id,
                        number,
                        recipients,
                        key_ends,
                        accepted: now,
                    }),
                });
            }
        };
        // Dropped first: its removal can stop the store.
        drop(unaccepted);
        self.said(status(submit.id, code))
    }

    /// Section 6: the vault has stored the final code.
    fn out_done(&mut self, done: &OutDone) -> Result<Handled, Fault> {
        let OutDone {
            submission_id,
            account: Uuid(account),
        } = *done;
        let id = Id {
            submission: submission_id,
            account,
        };
        match self.store.append(&id, &Line::OutDone) {
            Ok(_) => {
                self.waiting.remove(&id);
                Ok(nothing())
            }
            // An unknown id, one that has not ended, or a second `OutDone`.
            Err(Error::NotFound | Error::BadLine) => Ok(nothing()),
            Err(_) => Err(Fault::Stopped(Vec::new())),
        }
    }

    fn said(&self, status: OutStatus) -> Result<Handled, Fault> {
        self.still_running(Handled {
            say: vec![status],
            accepted: None,
        })
    }

    /// A failed call, or a body that could not be removed, can have stopped the store.
    fn still_running(&self, handled: Handled) -> Result<Handled, Fault> {
        match self.store.highest() {
            Ok(_) => Ok(handled),
            Err(_) => Err(Fault::Stopped(handled.say)),
        }
    }
}

fn nothing() -> Handled {
    Handled {
        say: Vec::new(),
        accepted: None,
    }
}

fn status(id: Id, code: OutCode) -> OutStatus {
    OutStatus {
        submission_id: id.submission,
        account: Uuid(id.account),
        code,
    }
}

fn last_code(end: End) -> OutCode {
    match end {
        End::Delivered => OutCode::Delivered,
        End::Undelivered => OutCode::Undelivered,
        End::Lost => OutCode::Lost,
    }
}
