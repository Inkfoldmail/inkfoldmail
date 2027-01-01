//! The sender (card T25c3; SCR-005, sections 3, 4 and 6 to 8): one for the process, on a thread of its own. It alone
//! calls the queue, `system.db`, [`Talk`] and [`row`](super::row). Of an account it has the four calls without a user
//! and nothing else. **A `Submit` goes out only after the commit of its row, and a reply only after the commit of the
//! status.** An account or submission id, a size and a path are in no line.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use inkfold_ingest::OutSaidCode;
use inkfold_obs::warn;
use inkfold_store::{AccountUuid, Begin, OutboundRow, OutboundState, Settle, StoreError};
use inkfold_tenancy::system::{AccountState, EdgeStore, StoreNamed, SystemError};
use inkfold_wire::{AccountId, SubmissionId};

use super::link_end::{Frame, Handle, Item};
use super::ports::{Kept, KeyEnds, Queue, System};
use super::row::{self, Due, Failure, Gate, Heard, Reply, Row, State, Status, Store};
use super::talk::{Do, Talk};

#[cfg(test)]
mod tests;

/// From the start of one round over all accounts to the next (OP-2: a starting value).
const PERIOD: Duration = Duration::from_mins(15);
/// The longest sleep: a timer of the system stands while the host sleeps, so the clocks are read again.
const NAP: Duration = Duration::from_secs(1);
/// The `OutDone`s that wait. The edge repeats one that is dropped (OP-7).
const DONES: usize = 128;
/// One line of each message in this time.
const LINE_EVERY: Duration = Duration::from_mins(1);
/// After so many looks of the send pass and the woken accounts the round has one (a judgment, as `PERIOD` is).
const ROUND_AFTER: u8 = 8;

/// The messages of the lines.
#[derive(Clone, Copy)]
enum Line {
    AnotherStore,
    WentBack,
    NumberNotKept,
    NotWritten,
    KeyRefused,
    KeyEnded,
    KeyFull,
    KeyUnreadable,
    TooOften,
    NotListed,
    Summary,
}

/// What the summary line says. Numbers only.
#[derive(Default)]
struct Counts {
    dropped: u64,
    audit_heads: u64,
    busy: u64,
    failed: u64,
    rows_left: u64,
    no_such_row: u64,
    contradictions: u64,
    keys_dropped: u64,
    keys_unreadable: u64,
}

impl Counts {
    /// Audit heads come in ordinary running: they are in the line, and are no reason for one.
    fn any(&self) -> bool {
        [
            self.dropped,
            self.busy,
            self.failed,
            self.rows_left,
            self.no_such_row,
            self.contradictions,
            self.keys_dropped,
            self.keys_unreadable,
        ] != [0; 8]
    }
}

/// Why the look at one account ended early.
enum Trouble {
    Store(StoreError),
    System,
}

impl From<StoreError> for Trouble {
    fn from(why: StoreError) -> Self {
        Self::Store(why)
    }
}

impl From<SystemError> for Trouble {
    fn from(_: SystemError) -> Self {
        Self::System
    }
}

/// The body of the open submission.
struct Body {
    account: AccountId,
    id: SubmissionId,
    /// The bytes not yet read.
    left: u32,
    reader: Option<Box<dyn Read + Send>>,
}

/// Which of the send pass and the woken accounts had the last look.
enum Turn {
    Pass,
    Woken,
}

/// The one sender. No `Debug`.
pub struct Sender<Q, S, K> {
    queue: Q,
    system: S,
    keys: K,
    wall: fn() -> SystemTime,
    clock: fn() -> Duration,
    restored: bool,
    handle: Handle,
    talk: Talk,
    /// The link that `talk` knows.
    link: Option<u64>,
    /// The link whose `OutStore` is written.
    heard_on: Option<u64>,
    dones: VecDeque<(AccountId, SubmissionId)>,
    /// There is one from a `Submit` until the step in which its submission is over.
    body: Option<Body>,
    /// Seconds since 1970, which never go back (OP-4).
    now: u64,
    /// When `talk` changes without news.
    alarm: Option<u64>,
    /// The accounts whose last `due` was not empty, each with its earliest hold time to come.
    waiting: BTreeMap<AccountId, Option<u64>>,
    woken: BTreeSet<AccountId>,
    /// The send pass, and whether one more is owed.
    pass: VecDeque<AccountId>,
    pass_due: bool,
    went_last: Turn,
    /// The looks of the pass and the woken accounts since the round's last, made while the round had an account or was
    /// owed. It is 0 whenever the round has nothing, as only a look of the round empties it.
    others: u8,
    /// The full round, whether one more is owed, and when the last one began.
    round: VecDeque<AccountId>,
    round_due: bool,
    round_began: Option<Duration>,
    counts: Counts,
    said: [Option<Duration>; Line::Summary as usize + 1],
}

impl<Q: Queue, S: System, K: KeyEnds> Sender<Q, S, K> {
    pub fn new(
        queue: Q,
        system: S,
        keys: K,
        wall: fn() -> SystemTime,
        clock: fn() -> Duration,
        restored: bool,
    ) -> (Self, Handle) {
        let handle = Handle::default();
        let sender = Self {
            queue,
            system,
            keys,
            wall,
            clock,
            restored,
            handle: handle.clone(),
            talk: Talk::new(),
            link: None,
            heard_on: None,
            dones: VecDeque::new(),
            body: None,
            now: 0,
            alarm: None,
            waiting: BTreeMap::new(),
            woken: BTreeSet::new(),
            pass: VecDeque::new(),
            pass_due: false,
            went_last: Turn::Woken,
            others: 0,
            round: VecDeque::new(),
            round_due: true,
            round_began: None,
            counts: Counts::default(),
            said: [None; Line::Summary as usize + 1],
        };
        (sender, handle)
    }

    pub fn run(mut self) -> ! {
        loop {
            if !self.step() {
                self.handle.wait(NAP);
            }
        }
    }

    /// One unit of work: what is in the inbox, the next frame, and one account. `true`: there is more to do now.
    pub fn step(&mut self) -> bool {
        let wall = (self.wall)().duration_since(UNIX_EPOCH);
        self.now = self.now.max(wall.map_or(0, |since| since.as_secs()));
        let batch = self.handle.take();
        self.counts.audit_heads += batch.dropped.audit_heads;
        self.counts.dropped += batch.dropped.frames;
        if batch.dropped.too_often > 0 {
            self.say(Line::TooOften);
        }
        if self.restored {
            // A restored vault does not send (SCR-078, R4): nothing is looked at, answered or written.
            self.counts.dropped += batch.items.len() as u64;
            self.summary();
            return false;
        }
        if batch.live != self.link {
            self.link = batch.live;
            self.nothing_on_the_link();
            self.dones.clear();
        }
        self.woken.extend(batch.woken);
        for item in batch.items {
            match item {
                Item::Store {
                    link,
                    name,
                    accepted,
                } => self.out_store(link, name, accepted),
                Item::Status { id, account, code } if self.heard() => {
                    self.status(account, id, code);
                }
                Item::Status { .. } => self.counts.dropped += 1,
                Item::Key(signed) => self.key(&signed),
                Item::Written { was_do } => {
                    self.handle.free();
                    if was_do {
                        self.talk.wrote(self.now);
                    }
                }
            }
        }
        self.timers();
        self.fill();
        self.look();
        self.alarm = self.talk.wake_at(self.now);
        self.drop_the_closed();
        self.summary();
        self.has_more()
    }

    /// An `OutStore` of the link that is up is written.
    fn heard(&self) -> bool {
        self.link.is_some() && self.heard_on == self.link
    }

    fn nothing_on_the_link(&mut self) {
        self.talk.link_lost();
        self.heard_on = None;
        self.body = None;
    }

    fn timers(&mut self) {
        if self.alarm.is_some_and(|at| at <= self.now) {
            self.pass_due = true;
        }
        for hold in self.waiting.values_mut() {
            if hold.is_some_and(|at| at <= self.now) {
                *hold = None;
                self.pass_due = true;
            }
        }
        let clock = (self.clock)();
        let since = |began| clock.saturating_sub(began);
        if self.round_began.is_some_and(|began| since(began) >= PERIOD) {
            self.round_due = true;
        }
        // Before the look: the send pass goes first, and no round takes the turn of another account.
        self.drop_the_closed();
    }

    /// A submission that is over: its reader goes, and a send pass starts.
    fn drop_the_closed(&mut self) {
        if self.body.is_some() && !self.talk.is_open(self.now) {
            self.body = None;
            self.pass_due = true;
        }
    }

    /// A `Submit` could go now, as far as the link's writing and the conversation go.
    fn can_try(&mut self) -> bool {
        self.handle.slot_is_free() && !self.talk.is_open(self.now)
    }

    fn has_more(&mut self) -> bool {
        let done = self.link.is_some() && !self.dones.is_empty() && self.handle.slot_is_free();
        let pass = (self.pass_due || !self.pass.is_empty()) && self.can_try();
        self.handle.has_news()
            || !self.woken.is_empty()
            || !self.round.is_empty()
            || self.round_due
            || done
            || pass
    }

    fn time(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.now)
    }

    fn out_store(&mut self, link: u64, name: [u8; 16], accepted: u64) {
        let live = self.link == Some(link);
        match self.system.name_edge_store(name, accepted) {
            Ok((_, named)) => {
                match named {
                    StoreNamed::Another => {
                        self.say(Line::AnotherStore);
                    }
                    StoreNamed::WentBack => {
                        self.say(Line::WentBack);
                    }
                    StoreNamed::First | StoreNamed::Same => {}
                }
                if live {
                    self.talk.store_heard();
                    self.heard_on = self.link;
                    self.body = None;
                    self.round_due = true;
                    self.pass_due = true;
                }
            }
            Err(why) => {
                self.say(if matches!(why, SystemError::OutOfRange) {
                    Line::NumberNotKept
                } else {
                    Line::NotWritten
                });
                // Nothing is sent on a link whose store is not written down.
                if live {
                    self.nothing_on_the_link();
                }
            }
        }
    }

    fn key(&mut self, signed: &[u8]) {
        let (kept, unreadable) = self.keys.keep(signed, self.now);
        self.keys_unreadable(unreadable);
        let line = match kept {
            Kept::Added | Kept::Known => return,
            Kept::NotWritten => {
                self.say(Line::NotWritten);
                return;
            }
            Kept::Refused => Line::KeyRefused,
            Kept::Ended => Line::KeyEnded,
            Kept::Full => Line::KeyFull,
        };
        self.counts.keys_dropped += 1;
        self.say(line);
    }

    fn keys_unreadable(&mut self, unreadable: usize) {
        if unreadable > 0 {
            self.counts.keys_unreadable += unreadable as u64;
            self.say(Line::KeyUnreadable);
        }
    }

    /// The edge's store as `row` has it. `Err`: it cannot be read.
    fn store(system: &S) -> Result<Option<Store>, SystemError> {
        let store = system.edge_store()?;
        Ok(store.map(
            |EdgeStore {
                 seq,
                 name,
                 accepted,
                 went_back,
             }| Store {
                seq,
                name,
                accepted,
                went_back,
            },
        ))
    }

    /// One `OutStatus`, from the row to the reply in one go.
    fn status(&mut self, account: AccountId, id: SubmissionId, code: OutSaidCode) {
        // The number is the store's, whatever the row is.
        if let OutSaidCode::Accepted(number) = code
            && self.system.edge_store_accepted(number).is_err()
        {
            self.say(Line::NumberNotKept);
            return;
        }
        let Ok(ids) = self.system.account_ids() else {
            self.say(Line::NotListed);
            return;
        };
        // An id of the edge's choosing opens and makes no database.
        let listed = ids.contains(&account);
        let now = self.now;
        let status = match code {
            OutSaidCode::Send(ask) => {
                let asked = self.talk.in_time(account, id, ask, now);
                let state = self.system.account_state(account);
                if state.is_err() {
                    self.counts.failed += 1;
                    return;
                }
                // Suspended after its `Submit`: nothing is written, and a `SubmitStop` frees the link for the others.
                if asked && listed && !matches!(state, Ok(Some(AccountState::Active))) {
                    let (status, stop) = (Status::Send { in_time: true }, Some(Reply::SubmitStop));
                    self.talk.judged(account, id, status, stop, None, now);
                    return;
                }
                Status::Send { in_time: asked }
            }
            OutSaidCode::Later(seconds) => Status::Later(seconds),
            OutSaidCode::NotYet(seconds) => Status::NotYet(seconds),
            OutSaidCode::Accepted(number) => Status::Accepted(number),
            OutSaidCode::Delivered => Status::Delivered,
            OutSaidCode::Undelivered => Status::Undelivered,
            OutSaidCode::KeyExpired => Status::KeyExpired,
            OutSaidCode::Lost => Status::Lost,
            OutSaidCode::Refused => Status::Refused,
        };
        let Ok(Some(store)) = Self::store(&self.system) else {
            self.counts.failed += 1;
            return;
        };
        let without_row = || row::hear(None, status, now, &store);
        let heard = if listed {
            match self.settle(account, id, status) {
                Ok(Some(heard)) => heard,
                Ok(None) => return,
                Err(StoreError::NoSuchAccount) => without_row(),
                Err(why) => return self.account_failed(&why),
            }
        } else {
            without_row()
        };
        self.talk
            .judged(account, id, status, heard.reply, heard.wait, now);
        if heard.reply == Some(Reply::OutDone) {
            if self.dones.len() < DONES {
                self.dones.push_back((account, id));
            } else {
                self.counts.dropped += 1;
            }
        }
        match heard.tell {
            Some(row::Tell::NoSuchRow) => self.counts.no_such_row += 1,
            Some(row::Tell::Contradiction) => self.counts.contradictions += 1,
            None => {}
        }
    }

    /// Writes what the status changes. `None`: the row or the store could not be read, so nothing follows.
    fn settle(
        &mut self,
        account: AccountId,
        id: SubmissionId,
        status: Status,
    ) -> Result<Option<Heard>, StoreError> {
        let (now, time) = (self.now, self.time());
        let system = &self.system;
        let mut heard = None;
        let mut rows_left = 0;
        // `decide` runs while the account is locked: it reads `system.db`, on its reader, and calls no store.
        self.queue
            .settle(AccountUuid(account.0), id.0, time, |found| {
                let store = Self::store(system).ok().flatten()?;
                let row = match found {
                    None => None,
                    Some(found) => {
                        let Some((row, _)) = row_of(found) else {
                            rows_left += 1;
                            return None;
                        };
                        Some(row)
                    }
                };
                let judged = row::hear(row, status, now, &store);
                heard = Some(judged);
                settle_for(row?, judged.row?)
            })?;
        self.counts.rows_left += rows_left;
        if heard.is_none() && rows_left == 0 {
            self.counts.failed += 1;
        }
        Ok(heard)
    }

    fn account_failed(&mut self, why: &StoreError) {
        if matches!(why, StoreError::Busy) {
            self.counts.busy += 1;
        } else {
            self.counts.failed += 1;
        }
    }

    /// Puts the next frame into the empty slot: an `OutDone`, else what the conversation says.
    fn fill(&mut self) {
        let Some(link) = self.link else {
            return;
        };
        while self.handle.slot_is_free() {
            if let Some((account, id)) = self.dones.pop_front() {
                self.handle.fill(link, Frame::Done { id, account });
                return;
            }
            match self.talk.next_do(self.now) {
                None => return,
                Some(Do::Stop) => return self.handle.fill(link, Frame::Stop),
                Some(Do::Piece { len }) => match self.piece(len) {
                    Some(bytes) => return self.handle.fill(link, Frame::Piece(bytes)),
                    // A `Stop` follows.
                    None => self.talk.read_failed(self.now),
                },
            }
        }
    }

    /// The next `len` bytes of the open body. `None` if the file does not give exactly the row's size.
    fn piece(&mut self, len: u32) -> Option<Vec<u8>> {
        let body = self.body.as_mut()?;
        if body.reader.is_none() {
            match self.queue.read(AccountUuid(body.account.0), body.id.0) {
                Ok(reader) => body.reader = Some(reader),
                Err(why) => {
                    self.account_failed(&why);
                    return None;
                }
            }
        }
        let reader = body.reader.as_mut()?;
        let mut bytes = vec![0; usize::try_from(len).ok()?];
        let mut read = reader.read_exact(&mut bytes).is_ok();
        body.left = body.left.checked_sub(len)?;
        // Before the last piece goes: the file has no more.
        if read && body.left == 0 {
            read = matches!(reader.read(&mut [0]), Ok(0));
        }
        if !read {
            self.counts.failed += 1;
        }
        read.then_some(bytes)
    }

    /// Looks at one account: of the send pass or a woken one, else the next of the round. When a `Submit` could go for
    /// the pass and an account is woken too, they take turns, so that neither keeps the other waiting. After
    /// [`ROUND_AFTER`] such looks the round has one, whatever else waits.
    fn look(&mut self) {
        let by_count = self.others >= ROUND_AFTER;
        let mut pass_can = false;
        if self.can_try() {
            if self.pass.is_empty() && std::mem::take(&mut self.pass_due) {
                // Behind the account of the last `Submit`, then from the start.
                let last = self.talk.last();
                let ids = self.waiting.keys().copied();
                let (before, behind): (Vec<_>, Vec<_>) = ids.partition(|id| Some(*id) <= last);
                self.pass = behind.into_iter().chain(before).collect();
            }
            pass_can = !self.pass.is_empty();
        }
        if !by_count {
            let round_waits = !self.round.is_empty() || self.round_due;
            if pass_can
                && (self.woken.is_empty() || matches!(self.went_last, Turn::Woken))
                && let Some(account) = self.pass.pop_front()
            {
                self.went_last = Turn::Pass;
                self.others += u8::from(round_waits);
                return self.account(account, true);
            }
            if let Some(account) = self.woken.pop_first() {
                // While a pass is owed or under way, a woken account sends in its turn of the pass and not now.
                let may_send = !self.pass_due && self.pass.is_empty();
                self.went_last = Turn::Woken;
                self.others += u8::from(round_waits);
                return self.account(account, may_send);
            }
        }
        self.others = 0;
        if self.round.is_empty() && std::mem::take(&mut self.round_due) {
            self.round_began = Some((self.clock)());
            let (swept, unreadable) = self.keys.sweep(self.now);
            self.keys_unreadable(unreadable);
            if swept.is_err() {
                self.say(Line::NotWritten);
            }
            match self.system.account_ids() {
                Ok(ids) => self.round = ids.into(),
                Err(_) => {
                    self.say(Line::NotListed);
                }
            }
        }
        if let Some(account) = self.round.pop_front() {
            // A look that the round has by its count is out of turn: it sends nothing.
            self.account(account, !by_count);
        }
    }

    /// One account's error stops no other; it is looked at again in the next round.
    fn account(&mut self, account: AccountId, may_send: bool) {
        if let Err(why) = self.try_account(account, may_send) {
            self.waiting.remove(&account);
            match why {
                Trouble::Store(why) => self.account_failed(&why),
                Trouble::System => self.counts.failed += 1,
            }
        }
    }

    /// `may_send: false` does all but the `Submit`, and owes a send pass in its place.
    fn try_account(&mut self, account: AccountId, may_send: bool) -> Result<(), Trouble> {
        let Some(state) = self.system.account_state(account)? else {
            self.waiting.remove(&account);
            self.talk.keep_only(account, &[]);
            return Ok(());
        };
        let uuid = AccountUuid(account.0);
        let rows = self.queue.due(uuid)?;
        let ids: Vec<_> = rows.iter().map(|row| SubmissionId(row.id)).collect();
        self.talk.keep_only(account, &ids);
        if rows.is_empty() {
            self.waiting.remove(&account);
            return Ok(());
        }
        // After the rows: see the head of `row.rs`.
        let store = Self::store(&self.system)?;
        let (now, time) = (self.now, self.time());
        let mut hold = None;
        for found in &rows {
            let Some((row, _)) = row_of(found) else {
                self.counts.rows_left += 1;
                continue;
            };
            match (row.state, row.at(now, store.as_ref()).state) {
                (State::Sending, State::Unknown) => {
                    self.queue.settle(uuid, found.id, time, |found| {
                        let (row, _) = row_of(found?)?;
                        let unknown = row.at(now, store.as_ref()).state == State::Unknown;
                        (row.state == State::Sending && unknown).then_some(Settle::Unknown)
                    })?;
                }
                (State::Held, State::Queued) => {
                    self.queue.begin(uuid, found.id, Begin::Queued, time)?;
                }
                (State::Held, _) => {
                    hold = hold.into_iter().chain(row.hold_until).min();
                }
                _ => {}
            }
        }
        self.waiting.insert(account, hold);
        let (Some(link), Some(store), AccountState::Active) = (self.link, store, state) else {
            return Ok(());
        };
        if !self.heard() {
            return Ok(());
        }
        if !may_send {
            self.pass_due = true;
            return Ok(());
        }
        if !self.can_try() {
            // The slot is taken by a frame on its way: another pass when it is free.
            self.pass_due |= !self.talk.is_open(now);
            return Ok(());
        }
        self.submit(link, account, &rows, &store)
    }

    /// At most one `Submit` for this account, after the commit of its row.
    fn submit(
        &mut self,
        link: u64,
        account: AccountId,
        rows: &[OutboundRow],
        store: &Store,
    ) -> Result<(), Trouble> {
        let (uuid, now, time) = (AccountUuid(account.0), self.now, self.time());
        let account_from = self.talk.account_from(account);
        let mut due = Vec::new();
        let mut frames = BTreeMap::new();
        for found in rows {
            let Some((row, size)) = row_of(found) else {
                continue;
            };
            // Not read is not ended: nothing is written and nothing sent.
            let Ok(key_end) = self.keys.end(found.key_id) else {
                continue;
            };
            let gate = Gate {
                store: Some(store),
                link: true,
                active: true,
                account_from,
                open: false,
                key_end,
            };
            let (after, goes) = row.begin(now, &gate);
            let id = SubmissionId(found.id);
            if after.state == State::Failed(Failure::KeyExpired) {
                self.queue.begin(uuid, id.0, Begin::KeyExpired, time)?;
            } else if goes && self.talk.may_go(account, id, now) {
                due.push(Due { account, id, row });
                frames.insert(id, (found.key_id, size));
            }
        }
        let Some(next) = row::next(due, self.talk.last()) else {
            return Ok(());
        };
        let Some(&(key_id, size)) = frames.get(&next.id) else {
            return Ok(());
        };
        // One that is `sending` already is asked again as it is: `begin` would answer `false`.
        if next.row.state != State::Sending {
            let edge_store = i64::try_from(store.seq).map_err(|_| Trouble::System)?;
            let step = Begin::Sending { edge_store };
            if !self.queue.begin(uuid, next.id.0, step, time)? {
                // A cancel won: another row may be ready.
                self.pass_due = true;
                return Ok(());
            }
        }
        let ask = self.talk.submitted(account, next.id, size, now);
        let frame = Frame::Submit {
            id: next.id,
            account,
            key_id,
            size,
            ask,
        };
        self.handle.fill(link, frame);
        self.body = Some(Body {
            account,
            id: next.id,
            left: size,
            reader: None,
        });
        self.pass.clear();
        Ok(())
    }

    /// One line a minute for a message.
    fn say(&mut self, line: Line) -> bool {
        let now = (self.clock)();
        let last = &mut self.said[line as usize];
        if last.is_some_and(|at| now.saturating_sub(at) < LINE_EVERY) {
            return false;
        }
        *last = Some(now);
        match line {
            Line::AnotherStore => warn!("the edge has another store"),
            Line::WentBack => warn!("the edge's store went back"),
            Line::NumberNotKept => warn!("the store's number cannot be kept"),
            Line::NotWritten => warn!("the store cannot be written"),
            Line::KeyRefused => warn!("the submission key record was refused"),
            Line::KeyEnded => warn!("the submission key has ended"),
            Line::KeyFull => warn!("the submission key store is full"),
            Line::KeyUnreadable => warn!("a kept submission key record is unreadable"),
            Line::TooOften => warn!("the edge connects too often"),
            Line::NotListed => warn!("the accounts cannot be listed"),
            Line::Summary => warn!(
                "the sender left something",
                statuses_dropped = self.counts.dropped,
                audit_heads = self.counts.audit_heads,
                accounts_busy = self.counts.busy,
                accounts_failed = self.counts.failed,
                rows_left = self.counts.rows_left,
                no_such_row = self.counts.no_such_row,
                contradictions = self.counts.contradictions,
                submission_keys_dropped = self.counts.keys_dropped,
                submission_keys_unreadable = self.counts.keys_unreadable
            ),
        }
        true
    }

    fn summary(&mut self) {
        if self.counts.any() && self.say(Line::Summary) {
            self.counts = Counts::default();
        }
    }
}

/// The row as the rules have it, and its size. `None`: it has a number that cannot be.
fn row_of(found: &OutboundRow) -> Option<(Row, u32)> {
    let size = u32::try_from(found.size).ok()?;
    let number = |value: Option<i64>| value.map(u64::try_from).transpose().ok();
    let state = match found.state {
        OutboundState::Held => State::Held,
        OutboundState::Queued => State::Queued,
        OutboundState::Sending => State::Sending,
        OutboundState::Delivered => State::Delivered,
        // The reason is not given, and no rule asks for it.
        OutboundState::Failed => State::Failed(Failure::Undelivered),
        OutboundState::Canceled => State::Canceled,
        OutboundState::Unknown => State::Unknown,
    };
    let row = Row {
        state,
        blob: size > 0,
        store: number(found.edge_store)?,
        created: u64::try_from(found.created).ok()?,
        hold_until: number(found.hold_until)?,
    };
    Some((row, size))
}

/// What *settle* writes to get from `row` to `heard`.
fn settle_for(row: Row, heard: Row) -> Option<Settle> {
    if heard == row {
        return None;
    }
    match heard.state {
        State::Delivered => Some(Settle::Delivered),
        State::Failed(Failure::Undelivered) => Some(Settle::Undelivered),
        State::Failed(Failure::KeyExpired) => Some(Settle::KeyExpired),
        State::Failed(Failure::Refused) => Some(Settle::Refused),
        State::Unknown if row.state != State::Unknown => Some(Settle::Unknown),
        State::Sending if row.blob && !heard.blob => Some(Settle::Relayed),
        _ => None,
    }
}
