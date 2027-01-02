//! On the real queue and the real `system.db`, in a temporary directory, with a fake edge that speaks the frames of
//! SCR-005, sections 3 and 4. No socket and no sleep: the clocks are passed in and `step` is called by hand.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use inkfold_evp::AuditHead;
use inkfold_ingest::{OutSaid, Own, OwnFrame, OwnLink, Port};
use inkfold_store::{
    AccountStore, AuthContext, BlobId, Budget, CreateAccount, Created, MessageStore, NewSubmission,
    OutboundQueue, SubmissionSet, database_path,
};
use inkfold_tenancy::open_database;
use inkfold_tenancy::system::SystemDb;
use sha2::{Digest, Sha256};

use super::super::keys::{
    MOST_KEPT, SubmissionKeys,
    tests::{KEPT, good, keys},
};
use super::super::link_end::LinkEnd;
use super::*;
use crate::databases::PoolDatabases;

/// In seconds since 1970. It is in 2096, so no upload here expires by the real clock.
const NOW: u64 = 4_000_000_000;
const STORE: [u8; 16] = [0x57; 16];
const OTHER: [u8; 16] = [0x58; 16];
const DAY: u64 = 86_400;

thread_local! {
    static WALL: Cell<u64> = const { Cell::new(NOW) };
    static CLOCK: Cell<u64> = const { Cell::new(0) };
}

fn wall() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(WALL.get())
}

fn clock() -> Duration {
    Duration::from_secs(CLOCK.get())
}

/// Both clocks go on.
fn pass(seconds: u64) {
    WALL.set(WALL.get() + seconds);
    CLOCK.set(CLOCK.get() + seconds);
}

fn account(n: u8) -> AccountId {
    AccountId([n; 16])
}

fn sid(n: u16) -> SubmissionId {
    let mut id = [0; 16];
    id[..2].copy_from_slice(&n.to_be_bytes());
    SubmissionId(id)
}

/// What a test makes go wrong, and what the sender did.
#[derive(Default)]
struct Hooks {
    calls: Mutex<Vec<String>>,
    commit_fails: AtomicBool,
    /// `edge_store` fails after this many good calls.
    edge_store_fails_after: Mutex<Option<usize>>,
    /// `read` gives these bytes and not the file's.
    body: Mutex<Option<Vec<u8>>>,
    keys_fail: AtomicBool,
    ids_fail: AtomicBool,
    state_fails: AtomicBool,
    /// Runs once, before the call: what somebody else does in between.
    before_due: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    before_begin: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    key_end: Mutex<Option<u64>>,
}

impl Hooks {
    fn call(&self, what: &str) {
        self.calls.lock().unwrap().push(what.to_owned());
    }

    fn run(once: &Mutex<Option<Box<dyn FnOnce() + Send>>>) {
        let once = once.lock().unwrap().take();
        if let Some(once) = once {
            once();
        }
    }

    fn count(&self, what: &str) -> usize {
        let calls = self.calls.lock().unwrap();
        calls.iter().filter(|call| *call == what).count()
    }
}

struct TestQueue {
    inner: OutboundQueue,
    hooks: Arc<Hooks>,
}

impl Queue for TestQueue {
    fn due(&self, a: AccountUuid) -> Result<Vec<OutboundRow>, StoreError> {
        self.hooks.call(&format!("due {}", a.0[0]));
        Hooks::run(&self.hooks.before_due);
        Queue::due(&self.inner, a)
    }

    fn begin(
        &self,
        a: AccountUuid,
        id: [u8; 16],
        step: Begin,
        now: SystemTime,
    ) -> Result<bool, StoreError> {
        let what = match step {
            Begin::Queued => "begin queued",
            Begin::Sending { .. } => "begin sending",
            Begin::KeyExpired => "begin expired",
        };
        self.hooks.call(what);
        Hooks::run(&self.hooks.before_begin);
        Queue::begin(&self.inner, a, id, step, now)
    }

    fn read(&self, a: AccountUuid, id: [u8; 16]) -> Result<Box<dyn Read + Send>, StoreError> {
        if let Some(body) = self.hooks.body.lock().unwrap().clone() {
            return Ok(Box::new(std::io::Cursor::new(body)));
        }
        Queue::read(&self.inner, a, id)
    }

    fn settle(
        &self,
        a: AccountUuid,
        id: [u8; 16],
        now: SystemTime,
        decide: impl FnOnce(Option<&OutboundRow>) -> Option<Settle>,
    ) -> Result<bool, StoreError> {
        self.hooks.call("settle");
        if self.hooks.commit_fails.load(SeqCst) {
            Queue::settle(&self.inner, a, id, now, |row| {
                decide(row);
                None
            })?;
            return Err(StoreError::CommitFailed);
        }
        Queue::settle(&self.inner, a, id, now, decide)
    }
}

struct TestSystem {
    inner: Arc<SystemDb>,
    hooks: Arc<Hooks>,
}

impl System for TestSystem {
    fn account_ids(&self) -> Result<Vec<AccountId>, SystemError> {
        self.hooks.call("account_ids");
        if self.hooks.ids_fail.load(SeqCst) {
            return Err(SystemError::DamagedRow);
        }
        System::account_ids(&self.inner)
    }

    fn account_state(&self, account: AccountId) -> Result<Option<AccountState>, SystemError> {
        if self.hooks.state_fails.load(SeqCst) {
            return Err(SystemError::DamagedRow);
        }
        System::account_state(&self.inner, account)
    }

    fn edge_store(&self) -> Result<Option<EdgeStore>, SystemError> {
        let mut fails = self.hooks.edge_store_fails_after.lock().unwrap();
        match *fails {
            Some(0) => {
                *fails = None;
                return Err(SystemError::DamagedRow);
            }
            Some(left) => *fails = Some(left - 1),
            None => {}
        }
        System::edge_store(&self.inner)
    }

    fn name_edge_store(
        &self,
        name: [u8; 16],
        accepted: u64,
    ) -> Result<(EdgeStore, StoreNamed), SystemError> {
        self.hooks.call(&format!("name {accepted}"));
        System::name_edge_store(&self.inner, name, accepted)
    }

    fn edge_store_accepted(&self, accepted: u64) -> Result<(), SystemError> {
        System::edge_store_accepted(&self.inner, accepted)
    }
}

struct Keys {
    inner: SubmissionKeys,
    hooks: Arc<Hooks>,
}

impl KeyEnds for Keys {
    fn end(&self, _: [u8; 32]) -> Result<Option<u64>, ()> {
        if self.hooks.keys_fail.load(SeqCst) {
            return Err(());
        }
        Ok(*self.hooks.key_end.lock().unwrap())
    }

    fn keep(&self, signed: &[u8], now: u64) -> (Kept, usize) {
        let (kept, unreadable) = self.inner.keep(signed, now);
        if kept == Kept::Added {
            self.hooks.call("add key");
        }
        (kept, unreadable)
    }

    fn sweep(&self, now: u64) -> (Result<(), ()>, usize) {
        self.inner.sweep(now)
    }
}

type TestSender = Sender<TestQueue, TestSystem, Keys>;

struct Vault {
    dir: PathBuf,
    store: Arc<AccountStore>,
    system: Arc<SystemDb>,
    hooks: Arc<Hooks>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).ok();
    }
}

impl Vault {
    /// With these accounts, each listed and with a database.
    fn new(accounts: &[u8]) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        WALL.set(NOW);
        CLOCK.set(0);
        let name = format!(
            "inkfold-sender-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, SeqCst)
        );
        let dir = env::temp_dir().join(name);
        fs::remove_dir_all(&dir).ok();
        fs::create_dir(&dir).unwrap();
        // The way to the account databases that the product takes.
        let databases = PoolDatabases::open(8_192, &dir, clock).unwrap();
        let store = AccountStore::new(&dir, databases).unwrap();
        let system = Arc::new(SystemDb::create(&dir.join("system.db"), 1_800_000_000).unwrap());
        let hooks = Arc::new(Hooks::default());
        *hooks.key_end.lock().unwrap() = Some(u64::MAX);
        let vault = Self {
            dir,
            store,
            system,
            hooks,
        };
        for n in accounts {
            vault.list(*n);
            vault.make_database(*n);
        }
        vault
    }

    fn sql(&self, sql: &str) {
        let system = open_database(&self.dir.join("system.db")).unwrap();
        system.execute_batch(sql).unwrap();
    }

    fn list(&self, n: u8) {
        let id = format!("{n:02x}").repeat(16);
        self.sql(&format!(
            "INSERT INTO account VALUES(x'{id}', 'u{n}', 'member', 'active', 1, 1, NULL, 1)"
        ));
    }

    fn set_state(&self, n: u8, state: &str) {
        let id = format!("{n:02x}").repeat(16);
        self.sql(&format!(
            "UPDATE account SET state = '{state}' WHERE uuid = x'{id}'"
        ));
    }

    fn path(&self, n: u8) -> PathBuf {
        database_path(&self.dir, AccountUuid([n; 16]))
    }

    fn make_database(&self, n: u8) {
        fs::create_dir_all(self.path(n).parent().unwrap()).unwrap();
        let create = CreateAccount::made_by_vault_core(Arc::clone(&self.store));
        assert_eq!(create.create(AccountUuid([n; 16]), 1 << 30), Created::Made);
    }

    fn submit_body(&self, a: u8, n: u16, mut body: &[u8], hold: Option<u64>) {
        let auth = AuthContext::made_by_vault_core(AccountUuid([a; 16]));
        let handle = self
            .store
            .account(AccountUuid([a; 16]), &auth)
            .ok()
            .unwrap();
        let blob = BlobId(sid(n).0);
        let mut budget = Budget::new(1 << 20);
        handle
            .add_upload(blob, &mut body, &mut budget, i64::MAX)
            .unwrap();
        let new = NewSubmission {
            id: sid(n).0,
            blob,
            key_id: [a; 32],
            key_is_valid: true,
            recipients: 1,
            hold_until: hold.map(|hold| i64::try_from(hold).unwrap()),
        };
        let set = SubmissionSet {
            create: &[new],
            cancel: &[],
            now: wall(),
        };
        let done = handle.set_submissions(&set, |done| Some(done.created[0].is_ok()));
        assert_eq!(done, Ok(Some(true)));
    }

    fn submit(&self, a: u8, n: u16) {
        self.submit_body(a, n, b"sealed", None);
    }

    fn cancel(&self, a: u8, n: u16) -> bool {
        cancel(&self.store, a, n)
    }

    fn state(&self, a: u8, n: u16) -> String {
        let id = format!("{:032x}", u128::from_be_bytes(sid(n).0));
        let sql = format!(
            "SELECT concat_ws(' ', state, failure, iif(blob_id IS NULL, 'gone', NULL)) FROM submission
             WHERE id = x'{id}'"
        );
        let database = open_database(&self.path(a)).unwrap();
        database.query_row(&sql, [], |row| row.get(0)).unwrap()
    }

    /// A new process: a new sender over the same files.
    fn sender(&self) -> (TestSender, Handle) {
        self.sender_restored(false)
    }

    fn sender_restored(&self, restored: bool) -> (TestSender, Handle) {
        let queue = TestQueue {
            inner: OutboundQueue::made_by_vault_core(Arc::clone(&self.store)),
            hooks: Arc::clone(&self.hooks),
        };
        let system = TestSystem {
            inner: Arc::clone(&self.system),
            hooks: Arc::clone(&self.hooks),
        };
        let keys = Keys {
            inner: keys(Arc::clone(&self.system)),
            hooks: Arc::clone(&self.hooks),
        };
        Sender::new(queue, system, keys, wall, clock, restored)
    }
}

fn cancel(store: &Arc<AccountStore>, a: u8, n: u16) -> bool {
    let auth = AuthContext::made_by_vault_core(AccountUuid([a; 16]));
    let handle = store.account(AccountUuid([a; 16]), &auth).ok().unwrap();
    let set = SubmissionSet {
        create: &[],
        cancel: &[sid(n).0],
        now: wall(),
    };
    let done = handle.set_submissions(&set, |done| Some(done.canceled[0].is_ok()));
    done.unwrap().unwrap()
}

fn poll<T>(future: impl Future<Output = T>) -> Option<T> {
    let mut context = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut context) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

type Key = (AccountId, SubmissionId);

/// The edge: its store with the journal, and one link to the vault.
struct Edge {
    name: [u8; 16],
    number: u64,
    /// Accepted, with its number, and what its end is (`None` for one not yet told to end).
    journal: BTreeMap<Key, u64>,
    /// How often each was given to the receiving server.
    copies: BTreeMap<Key, u32>,
    /// Every `Submit` that came.
    asked: Vec<Key>,
    pieces: usize,
    stops: usize,
    confirmed: BTreeSet<Key>,
    open: Option<(Key, u32, Vec<u8>)>,
    bodies: Vec<Vec<u8>>,
    out: VecDeque<OutSaid>,
    /// What it says after `Accepted`, or nothing.
    ends: Option<OutSaidCode>,
    /// What it answers to the next `Submit` instead of `Send`.
    instead: VecDeque<OutSaidCode>,
    link: Option<LinkEnd>,
}

impl Edge {
    fn new() -> Self {
        Self {
            name: STORE,
            number: 0,
            journal: BTreeMap::new(),
            copies: BTreeMap::new(),
            asked: Vec::new(),
            pieces: 0,
            stops: 0,
            confirmed: BTreeSet::new(),
            open: None,
            bodies: Vec::new(),
            out: VecDeque::new(),
            ends: Some(OutSaidCode::Delivered),
            instead: VecDeque::new(),
            link: None,
        }
    }

    fn status(&mut self, key: Key, code: OutSaidCode) {
        self.out.push_back(OutSaid::Status {
            account: key.0,
            id: key.1,
            code,
        });
    }

    fn out_store(&mut self) {
        self.out.push_back(OutSaid::Store {
            store: self.name,
            accepted: self.number,
        });
    }

    /// A new link: what was on its way is lost. It says its store, then every end without an `OutDone`.
    fn connect(&mut self, handle: &Handle) {
        self.disconnect();
        self.link = Some(handle.start(0));
        self.out_store();
        let open: Vec<Key> = self
            .journal
            .keys()
            .filter(|key| !self.confirmed.contains(key))
            .copied()
            .collect();
        if let Some(end) = self.ends {
            for key in open {
                self.status(key, end);
            }
        }
    }

    fn disconnect(&mut self) {
        self.link = None;
        self.out.clear();
        self.open = None;
    }

    /// Takes the frame that waits, if there is one.
    fn pull(&mut self) -> Option<OwnFrame> {
        let link = self.link.as_ref()?;
        poll(link.ready())?;
        let frame = poll(link.ask())??;
        link.written();
        Some(frame)
    }

    /// What the frame does at the edge.
    fn take(&mut self, frame: OwnFrame) {
        match frame {
            OwnFrame::Submit {
                id,
                account,
                size,
                ask,
                ..
            } => {
                let key = (account, id);
                self.asked.push(key);
                if let Some(&number) = self.journal.get(&key) {
                    self.status(key, OutSaidCode::Accepted(number));
                    if let Some(end) = self.ends {
                        self.status(key, end);
                    }
                } else if let Some(code) = self.instead.pop_front() {
                    self.status(key, code);
                } else {
                    self.open = Some((key, size, Vec::new()));
                    self.status(key, OutSaidCode::Send(ask));
                }
            }
            OwnFrame::Piece(bytes) => {
                self.pieces += 1;
                let Some((key, size, mut body)) = self.open.take() else {
                    return;
                };
                body.extend(bytes);
                if body.len() < usize::try_from(size).unwrap() {
                    self.open = Some((key, size, body));
                    return;
                }
                self.number += 1;
                self.journal.insert(key, self.number);
                *self.copies.entry(key).or_default() += 1;
                self.bodies.push(body);
                self.status(key, OutSaidCode::Accepted(self.number));
                if let Some(end) = self.ends {
                    self.status(key, end);
                }
            }
            OwnFrame::Stop => {
                self.stops += 1;
                self.open = None;
            }
            OwnFrame::Done { id, account } => {
                self.confirmed.insert((account, id));
            }
            OwnFrame::DevicePair { .. } | OwnFrame::KeyBundle(_) | OwnFrame::Directory(_) => {
                panic!("not the sender's")
            }
        }
    }

    /// Says the next thing.
    fn push(&mut self) -> bool {
        let Some(link) = &self.link else {
            return false;
        };
        let Some(said) = self.out.pop_front() else {
            return false;
        };
        assert!(link.heard(said), "the sender ended the link");
        true
    }

    /// One move of each side. `false`: all is quiet.
    fn turn(&mut self, sender: &mut TestSender) -> bool {
        let more = sender.step();
        let pulled = self.pull().map(|frame| self.take(frame)).is_some();
        let pushed = self.push();
        more || pulled || pushed
    }

    fn run(&mut self, sender: &mut TestSender) {
        for _ in 0..20_000 {
            if !self.turn(sender) {
                return;
            }
        }
        panic!("never quiet");
    }

    fn sent(&self, a: u8, n: u16) -> u32 {
        self.copies.get(&(account(a), sid(n))).copied().unwrap_or(0)
    }
}

/// A vault with one account, a sender and a connected edge.
fn up(accounts: &[u8]) -> (Vault, TestSender, Handle, Edge) {
    let vault = Vault::new(accounts);
    let (sender, handle) = vault.sender();
    let mut edge = Edge::new();
    edge.connect(&handle);
    (vault, sender, handle, edge)
}

#[test]
fn a_message_goes_out_once_and_its_end_is_confirmed() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    let body: Vec<u8> = (0..70_000_u32).map(|n| n.to_be_bytes()[3]).collect();
    vault.submit_body(1, 1, &body, None);
    edge.run(&mut sender);
    assert_eq!((edge.sent(1, 1), edge.pieces), (1, 2));
    assert_eq!(edge.bodies, [body]);
    assert_eq!(vault.state(1, 1), "delivered gone");
    assert!(edge.confirmed.contains(&(account(1), sid(1))));
}

/// SCR-005 test 2, rows V1 to V6: the vault stops after each move in turn, and a new one goes on.
#[test]
fn v1_to_v6_a_vault_that_stops_after_any_move_sends_one_copy() {
    for crash in 0.. {
        let (vault, mut sender, _, mut edge) = up(&[1]);
        vault.submit(1, 1);
        let mut moves = 0;
        let mut quiet = false;
        while moves < crash && !quiet {
            quiet = !edge.turn(&mut sender);
            moves += 1;
        }
        drop(sender);
        let (mut sender, handle) = vault.sender();
        edge.connect(&handle);
        edge.run(&mut sender);
        assert_eq!(edge.sent(1, 1), 1, "crash after {crash}");
        assert_eq!(vault.state(1, 1), "delivered gone", "crash after {crash}");
        if quiet {
            assert!(crash > 5);
            return;
        }
    }
}

/// Row V7: the link is down for days, the edge goes on by itself, and new ones wait.
#[test]
fn v7_a_link_down_for_days_sends_nothing_twice() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.ends = None;
    vault.submit(1, 1);
    edge.run(&mut sender);
    edge.disconnect();
    vault.submit(1, 2);
    pass(3 * DAY);
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 2), "queued");
    edge.ends = Some(OutSaidCode::Delivered);
    edge.connect(&handle);
    edge.run(&mut sender);
    assert_eq!((edge.sent(1, 1), edge.sent(1, 2)), (1, 1));
    assert_eq!(vault.state(1, 1), "delivered gone");
    assert_eq!(vault.state(1, 2), "delivered gone");
}

/// Rows S1 to S3.
#[test]
fn s1_to_s3_a_lost_or_put_back_store_is_never_asked_to_send_again() {
    // S1: the store is lost.
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.ends = None;
    vault.submit(1, 1);
    edge.run(&mut sender);
    edge.journal.clear();
    edge.name = OTHER;
    edge.number = 0;
    edge.connect(&handle);
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "unknown gone");
    assert_eq!(edge.sent(1, 1), 1);
    // S2: the disk is put back: a lower number.
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.ends = None;
    vault.submit(1, 1);
    edge.run(&mut sender);
    edge.journal.clear();
    edge.number = 0;
    edge.connect(&handle);
    vault.submit(1, 2);
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "unknown gone");
    assert_eq!(vault.state(1, 2), "queued");
    assert_eq!((edge.sent(1, 1), edge.sent(1, 2)), (1, 0));
    // S3: the journal is damaged.
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.ends = Some(OutSaidCode::Lost);
    vault.submit(1, 1);
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "unknown gone");
    assert!(edge.confirmed.contains(&(account(1), sid(1))));
}

/// Test 7 with the order of M1: the new `OutStore` and the repeated `Submit` cross.
#[test]
fn a_new_store_s_key_expired_or_refused_leaves_an_old_row_unknown() {
    for code in [OutSaidCode::KeyExpired, OutSaidCode::Refused] {
        let (vault, mut sender, _, mut edge) = up(&[1]);
        edge.ends = None;
        vault.submit(1, 1);
        // The row is `sending`, and nothing that the edge says arrives.
        until_asked(&mut edge, &mut sender);
        assert_eq!(vault.state(1, 1), "sending");
        edge.out.clear();
        edge.name = OTHER;
        edge.journal.clear();
        edge.out_store();
        edge.status((account(1), sid(1)), code);
        edge.run(&mut sender);
        assert_eq!(vault.state(1, 1), "unknown gone");
        assert_eq!(edge.asked.len(), 1);
    }
}

/// SCR-096 test 6: 300 heard, `OutStore` 299, the vault starts again, `OutStore` 301.
#[test]
fn a_store_that_went_back_stays_so_after_a_restart_until_another_appears() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.ends = None;
    edge.number = 299;
    vault.submit(1, 1);
    edge.run(&mut sender);
    assert_eq!(edge.number, 300);
    edge.journal.clear();
    edge.number = 299;
    edge.connect(&handle);
    vault.submit(1, 2);
    handle.woken(account(1));
    edge.run(&mut sender);
    drop(sender);
    let (mut sender, handle) = vault.sender();
    edge.number = 301;
    edge.connect(&handle);
    edge.run(&mut sender);
    assert_eq!(edge.asked.len(), 1);
    assert_eq!(vault.state(1, 1), "unknown gone");
    assert_eq!(vault.state(1, 2), "queued");
    edge.name = OTHER;
    edge.number = 0;
    edge.ends = Some(OutSaidCode::Delivered);
    edge.connect(&handle);
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 2), "delivered gone");
    assert_eq!(edge.asked, [(account(1), sid(1)), (account(1), sid(2))]);
}

/// SCR-096 test 7.
#[test]
fn a_row_of_21_days_is_not_asked_and_its_delivered_still_ends_it() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.ends = None;
    vault.submit(1, 1);
    edge.run(&mut sender);
    edge.disconnect();
    sender.step();
    pass(21 * DAY);
    edge.connect(&handle);
    edge.run(&mut sender);
    assert_eq!(edge.asked.len(), 1);
    assert_eq!(vault.state(1, 1), "unknown gone");
    edge.status((account(1), sid(1)), OutSaidCode::Delivered);
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "delivered gone");
}

/// Test 5.
#[test]
fn inv_11_the_same_id_under_two_accounts_is_two_submissions() {
    let (vault, mut sender, _, mut edge) = up(&[1, 2]);
    edge.ends = None;
    vault.submit(1, 1);
    vault.submit(2, 1);
    edge.run(&mut sender);
    // The second goes only after the first is over.
    edge.status((account(1), sid(1)), OutSaidCode::Delivered);
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "delivered gone");
    assert_eq!(vault.state(2, 1), "sending gone");
}

/// Test 8: the member's cancel on a second thread beside the step to `sending`.
#[test]
fn a_cancel_and_the_step_to_sending_never_both_win() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.run(&mut sender);
    let mut outcomes = BTreeSet::new();
    for n in 1..80 {
        vault.submit(1, n);
        handle.woken(account(1));
        let store = Arc::clone(&vault.store);
        let now = WALL.get();
        let other = std::thread::spawn(move || {
            WALL.set(now);
            cancel(&store, 1, n)
        });
        // Now one side begins, now the other.
        if n % 2 == 0 {
            std::thread::yield_now();
        }
        edge.run(&mut sender);
        let canceled = other.join().unwrap();
        let asked = edge.asked.contains(&(account(1), sid(n)));
        assert_ne!(canceled, asked, "{n}");
        outcomes.insert(canceled);
    }
    assert!(!outcomes.is_empty());
}

/// Test 9: a hold that the edge does not see as over, and `Later` for the account.
#[test]
fn not_yet_and_later_hold_and_the_next_can_be_cancelled() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.instead = [OutSaidCode::NotYet(30)].into();
    vault.submit(1, 1);
    edge.run(&mut sender);
    assert_eq!(edge.asked.len(), 1);
    pass(29);
    edge.run(&mut sender);
    assert_eq!(edge.asked.len(), 1);
    pass(1);
    edge.run(&mut sender);
    assert_eq!((edge.asked.len(), edge.sent(1, 1)), (2, 1));

    edge.instead = [OutSaidCode::Later(600)].into();
    vault.submit(1, 2);
    vault.submit(1, 3);
    pass(901);
    edge.run(&mut sender);
    assert_eq!(edge.asked.len(), 3);
    assert_eq!(vault.state(1, 3), "queued");
    assert!(vault.cancel(1, 3));
}

/// Test 11.
#[test]
fn a_suspended_account_sends_nothing_until_the_lift() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    vault.set_state(1, "suspended");
    vault.submit(1, 1);
    vault.submit_body(1, 2, b"held", Some(NOW + 5));
    edge.run(&mut sender);
    pass(6);
    edge.run(&mut sender);
    assert_eq!(edge.asked, []);
    assert_eq!(vault.state(1, 1), "queued");
    assert_eq!(vault.state(1, 2), "queued");
    vault.set_state(1, "active");
    pass(901);
    edge.run(&mut sender);
    assert_eq!((edge.sent(1, 1), edge.sent(1, 2)), (1, 1));
}

/// Test 14: nothing is asked on a link before its `OutStore`.
#[test]
fn no_row_is_asked_before_the_out_store_of_a_link() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    vault.submit(1, 1);
    // The row is `sending` with its bytes: the edge has read the `Submit` and no more.
    until_asked(&mut edge, &mut sender);
    for _ in 0..2 {
        edge.connect(&handle);
        // The link is up, and its `OutStore` is held back.
        let first = edge.out.drain(..).collect::<Vec<_>>();
        handle.woken(account(1));
        let before = edge.asked.len();
        for _ in 0..10 {
            sender.step();
            assert!(edge.pull().is_none());
        }
        edge.out.extend(first);
        until_asked(&mut edge, &mut sender);
        assert_eq!(edge.asked.len(), before + 1);
    }
    assert_eq!(vault.hooks.count("begin sending"), 1);
}

/// Moves both sides until one more `Submit` has reached the edge. Its answer stays on the way.
fn until_asked(edge: &mut Edge, sender: &mut TestSender) {
    let before = edge.asked.len();
    for _ in 0..1000 {
        edge.push();
        sender.step();
        if let Some(frame) = edge.pull() {
            edge.take(frame);
        }
        if edge.asked.len() > before {
            return;
        }
    }
    panic!("no `Submit`");
}

/// A status that comes before the `OutStore` of its link is dropped.
#[test]
fn a_status_before_the_out_store_of_its_link_is_dropped() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.ends = None;
    vault.submit(1, 1);
    edge.run(&mut sender);
    edge.connect(&handle);
    edge.out.clear();
    edge.status((account(1), sid(1)), OutSaidCode::Delivered);
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "sending gone");
}

/// Test 16.
#[test]
fn two_thousand_final_codes_for_unknown_ids_do_not_stop_a_send() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.run(&mut sender);
    let mut most = 0;
    for chunk in 0..21_u16 {
        let count = if chunk == 20 { 1 } else { 100 };
        for n in 0..count {
            edge.status(
                (account(1), sid(1000 + chunk * 100 + n)),
                OutSaidCode::Delivered,
            );
        }
        while edge.push() {}
        sender.step();
        most = most.max(sender.dones.len());
        edge.run(&mut sender);
    }
    assert_eq!(edge.confirmed.len(), 2001);
    assert!(most <= DONES);
    vault.submit(1, 1);
    pass(901);
    edge.run(&mut sender);
    assert_eq!(edge.sent(1, 1), 1);
}

/// The bound on the `OutDone`s: a link that does not write them does not make the queue grow.
#[test]
fn at_most_128_out_dones_wait() {
    let (_vault, mut sender, _, mut edge) = up(&[1]);
    edge.run(&mut sender);
    hold_the_summary(&mut sender);
    // The slot is taken by the first, and no frame is written from here on.
    for round in 0..3_u16 {
        for n in 0..100 {
            edge.status((account(1), sid(round * 100 + n)), OutSaidCode::Delivered);
        }
        while edge.push() {}
        sender.step();
    }
    assert_eq!(sender.dones.len(), DONES);
    // Of 300 one is in the slot and 128 wait.
    assert_eq!(sender.counts.dropped, 171);
}

#[test]
fn a_sending_row_is_submitted_again_by_a_new_sender() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    vault.submit(1, 1);
    // The edge never took it: the row is `sending` with its bytes.
    until_asked(&mut edge, &mut sender);
    assert_eq!(vault.state(1, 1), "sending");
    drop(sender);
    let (mut sender, handle) = vault.sender();
    edge.connect(&handle);
    edge.run(&mut sender);
    assert_eq!((edge.asked.len(), edge.sent(1, 1)), (2, 1));
    assert_eq!(vault.hooks.count("begin sending"), 1);
}

#[test]
fn a_row_made_with_no_wake_is_sent_after_one_period_and_not_before() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.run(&mut sender);
    vault.submit(1, 1);
    pass(899);
    edge.run(&mut sender);
    assert_eq!(edge.asked, []);
    pass(1);
    edge.run(&mut sender);
    assert_eq!(edge.sent(1, 1), 1);
}

#[test]
fn a_held_row_is_sent_at_its_time_with_no_news() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    vault.submit_body(1, 1, b"later", Some(NOW + 60));
    edge.run(&mut sender);
    pass(59);
    edge.run(&mut sender);
    assert_eq!(edge.asked, []);
    assert_eq!(vault.state(1, 1), "held");
    pass(1);
    edge.run(&mut sender);
    assert_eq!(edge.sent(1, 1), 1);
}

#[test]
fn a_backoff_that_ends_sends_with_no_news() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.instead = [OutSaidCode::NotYet(5)].into();
    vault.submit(1, 1);
    edge.run(&mut sender);
    pass(5);
    edge.run(&mut sender);
    assert_eq!(edge.sent(1, 1), 1);
}

#[test]
fn a_woken_account_is_sent_without_a_round() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.run(&mut sender);
    let rounds = vault.hooks.count("account_ids");
    vault.submit(1, 1);
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(edge.sent(1, 1), 1);
    // Only the three statuses of the message listed the accounts.
    assert_eq!(vault.hooks.count("account_ids"), rounds + 3);
}

#[test]
fn a_wake_while_a_round_runs_is_looked_at_next() {
    let (vault, mut sender, handle, mut edge) = up(&[1, 2, 3, 4]);
    vault.submit(4, 1);
    // The `OutStore` is handled and the round has begun with account 1.
    edge.push();
    sender.step();
    vault.hooks.calls.lock().unwrap().clear();
    handle.woken(account(4));
    sender.step();
    assert_eq!(vault.hooks.count("due 4"), 1);
    assert_eq!(vault.hooks.count("due 2"), 0);
    edge.run(&mut sender);
    assert_eq!(edge.sent(4, 1), 1);
}

/// A trigger during a round makes one more round after it; it never starts the running one again.
#[test]
fn a_trigger_during_a_round_makes_one_more_round() {
    let (vault, mut sender, handle, mut edge) = up(&[1, 2, 3]);
    edge.push();
    sender.step();
    edge.connect(&handle);
    edge.run(&mut sender);
    let dues = |n: u8| vault.hooks.count(&format!("due {n}"));
    assert_eq!((dues(1), dues(2), dues(3)), (2, 2, 2));
}

/// Each new store on a link: the statuses that arrived are judged against it, one by one.
#[test]
fn three_out_stores_are_handled_one_by_one_and_the_lower_is_seen() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    for number in [300, 299, 301] {
        edge.number = number;
        edge.out_store();
    }
    edge.out.pop_front();
    while edge.push() {}
    edge.run(&mut sender);
    let named: Vec<String> = vault.hooks.calls.lock().unwrap().clone();
    let named: Vec<&String> = named
        .iter()
        .filter(|call| call.starts_with("name"))
        .collect();
    assert_eq!(named, ["name 300", "name 299", "name 301"]);
    assert!(vault.system.edge_store().unwrap().unwrap().went_back);
}

/// Deliverable 3: the `OutStore` of a dead link is written, and nothing else of that link counts.
#[test]
fn a_dead_link_writes_its_out_store_and_sends_nothing() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.ends = None;
    vault.submit(1, 1);
    edge.run(&mut sender);
    edge.number = 900;
    edge.connect(&handle);
    edge.status((account(1), sid(1)), OutSaidCode::Delivered);
    while edge.push() {}
    handle.submission_key(&good(1, NOW));
    edge.disconnect();
    let asked = edge.asked.len();
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(vault.system.edge_store().unwrap().unwrap().accepted, 900);
    assert_eq!(vault.system.newest_submission_key().unwrap(), None);
    assert_eq!(vault.state(1, 1), "sending gone");
    assert_eq!(edge.asked.len(), asked);
}

/// The `OutStore` of a dead link does not stand for the `OutStore` of the live one.
#[test]
fn a_dead_link_s_out_store_is_not_the_live_link_s() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    vault.submit(1, 1);
    edge.push();
    edge.connect(&handle);
    edge.out.clear();
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(edge.asked, []);
}

#[test]
fn a_new_store_s_key_behind_it_is_kept() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    handle.submission_key(&good(1, NOW));
    edge.run(&mut sender);
    edge.name = OTHER;
    edge.out_store();
    edge.push();
    let new = good(2, NOW);
    handle.submission_key(&new);
    edge.run(&mut sender);
    assert_eq!(
        vault.system.newest_submission_key().unwrap(),
        Some(new.clone())
    );
    // The same key again adds no row.
    handle.submission_key(&new);
    edge.run(&mut sender);
    assert_eq!(vault.hooks.count("add key"), 2);
}

#[test]
fn a_round_sweeps_ended_keys_without_a_frame() {
    let (vault, mut sender, _, mut edge) = up(&[]);
    let ended = good(1, NOW - KEPT + PERIOD.as_secs());
    let live = good(2, NOW);
    vault.system.add_submission_key(&ended).unwrap();
    vault.system.add_submission_key(&live).unwrap();
    edge.run(&mut sender);
    assert_eq!(
        vault.system.submission_keys().unwrap(),
        [live.clone(), ended]
    );

    pass(PERIOD.as_secs() - 1);
    edge.run(&mut sender);
    assert_eq!(vault.system.submission_keys().unwrap().len(), 2);
    pass(1);
    edge.run(&mut sender);
    assert_eq!(vault.system.submission_keys().unwrap(), [live]);
}

/// `ask` without `written` offers the same frame again, and the conversation is not asked in between.
#[test]
fn an_ask_without_written_is_offered_again_and_nothing_is_lost() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    let body = vec![7; 70_000];
    vault.submit_body(1, 1, &body, None);
    while edge.pieces == 0 {
        sender.step();
        let link = edge.link.as_ref().unwrap();
        if poll(link.ready()).is_some() {
            let first = poll(link.ask()).unwrap().unwrap();
            sender.step();
            let again = poll(link.ask()).unwrap().unwrap();
            assert_eq!(size_of_frame(&first), size_of_frame(&again));
            link.written();
            assert!(poll(link.ask()).unwrap().is_none());
            assert!(poll(link.ready()).is_none());
            edge.take(again);
        }
        edge.push();
    }
    edge.run(&mut sender);
    assert_eq!(edge.bodies, [body]);
    assert_eq!((edge.asked.len(), edge.stops), (1, 0));
}

fn size_of_frame(frame: &OwnFrame) -> (u8, usize) {
    match frame {
        OwnFrame::Submit { .. } => (1, 0),
        OwnFrame::Piece(bytes) => (2, bytes.len()),
        OwnFrame::Stop => (3, 0),
        OwnFrame::Done { .. } => (4, 0),
        OwnFrame::DevicePair { .. } | OwnFrame::KeyBundle(_) | OwnFrame::Directory(_) => (5, 0),
    }
}

#[test]
fn inv_11_a_status_with_a_foreign_account_opens_no_database() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    // Listed, and with no database file; and not listed at all.
    vault.list(2);
    fs::create_dir_all(vault.path(2).parent().unwrap()).unwrap();
    edge.run(&mut sender);
    for n in [2, 9] {
        edge.status((account(n), sid(1)), OutSaidCode::Delivered);
    }
    edge.run(&mut sender);
    assert!(!vault.path(2).exists());
    assert!(!vault.path(9).parent().unwrap().exists());
    // The end is confirmed all the same.
    assert_eq!(
        edge.confirmed,
        [(account(2), sid(1)), (account(9), sid(1))].into()
    );
    // Only the listed one was asked of the queue.
    assert_eq!(vault.hooks.count("settle"), 1);
}

#[test]
fn inv_11_one_account_s_error_does_not_stop_the_next() {
    let (vault, mut sender, _, mut edge) = up(&[1, 2, 3]);
    vault.submit(2, 1);
    vault.submit(3, 1);
    fs::write(vault.path(1), vec![0xff; 8192]).unwrap();
    let held = open_database(&vault.path(2)).unwrap();
    held.execute_batch("BEGIN IMMEDIATE").unwrap();
    edge.run(&mut sender);
    assert_eq!((edge.sent(2, 1), edge.sent(3, 1)), (0, 1));
    held.execute_batch("ROLLBACK").unwrap();
    // Not at once, but at the next round.
    edge.run(&mut sender);
    assert_eq!(edge.sent(2, 1), 0);
    pass(901);
    edge.run(&mut sender);
    assert_eq!(edge.sent(2, 1), 1);
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn statuses_are_served_while_a_round_over_250_accounts_runs() {
    let accounts: Vec<u8> = (1..=250).collect();
    let (vault, mut sender, _, mut edge) = up(&[1]);
    // Nothing is written for a row here, so 250 accounts cost no commit: the keys cannot be read.
    vault.hooks.keys_fail.store(true, SeqCst);
    // One account is made as the product makes it, and the other 249 are copies of its files.
    vault.submit(1, 1);
    for n in &accounts[1..] {
        vault.list(*n);
        copy(
            vault.path(1).parent().unwrap(),
            vault.path(*n).parent().unwrap(),
        );
    }
    edge.push();
    sender.step();
    // A status that comes now is answered at the next step, not after the round.
    edge.status((account(9), sid(99)), OutSaidCode::Delivered);
    for _ in 0..4 {
        edge.turn(&mut sender);
    }
    assert!(edge.confirmed.contains(&(account(9), sid(99))));
    assert!(!sender.round.is_empty());
    edge.run(&mut sender);
    for n in &accounts {
        assert!(vault.hooks.count(&format!("due {n}")) > 0, "{n}");
    }
}

/// Every step serves the inbox and looks at one account: neither waits for the other to run out.
#[test]
fn statuses_that_keep_coming_do_not_stall_the_round() {
    let (vault, mut sender, _, mut edge) = up(&[1, 2, 3]);
    edge.push();
    for n in 0..3 {
        edge.status((account(1), sid(n)), OutSaidCode::Delivered);
        edge.push();
        sender.step();
    }
    for n in 1..=3 {
        assert_eq!(vault.hooks.count(&format!("due {n}")), 1, "{n}");
    }
}

/// A round that is still running does not jump the queue of the send pass.
#[test]
fn the_accounts_take_turns_while_a_round_runs() {
    let accounts: Vec<u8> = (1..=8).collect();
    let (vault, mut sender, _, mut edge) = up(&accounts);
    for n in &accounts {
        vault.submit(*n, 1);
    }
    edge.run(&mut sender);
    let order: Vec<u8> = edge.asked.iter().map(|key| key.0.0[0]).collect();
    assert_eq!(order, accounts);
}

/// The next send pass starts behind the account of the last `Submit`.
#[test]
fn the_accounts_take_turns() {
    let (vault, mut sender, _, mut edge) = up(&[1, 2]);
    for a in [1, 2] {
        vault.submit(a, 1);
        vault.submit(a, 2);
    }
    // Both accounts are known before anything may go.
    let store: Vec<_> = edge.out.drain(..).collect();
    edge.run(&mut sender);
    edge.out.extend(store);
    edge.run(&mut sender);
    let order: Vec<u8> = edge.asked.iter().map(|key| key.0.0[0]).collect();
    assert_eq!(order, [1, 2, 1, 2]);
}

#[test]
fn a_commit_that_fails_in_settle_gives_no_reply() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    vault.hooks.commit_fails.store(true, SeqCst);
    vault.submit(1, 1);
    edge.run(&mut sender);
    assert_eq!(edge.sent(1, 1), 0);
    assert!(edge.confirmed.is_empty());
    // And a final code alone.
    edge.status((account(1), sid(5)), OutSaidCode::Delivered);
    edge.run(&mut sender);
    assert!(edge.confirmed.is_empty());
}

#[test]
fn a_held_writer_of_system_db_does_not_stop_settle() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.ends = None;
    vault.submit(1, 1);
    edge.run(&mut sender);
    let held = open_database(&vault.dir.join("system.db")).unwrap();
    held.execute_batch("BEGIN IMMEDIATE").unwrap();
    edge.status((account(1), sid(1)), OutSaidCode::Delivered);
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "delivered gone");
    assert!(edge.confirmed.contains(&(account(1), sid(1))));
}

#[test]
fn a_busy_read_ends_settle_with_no_reply() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.ends = None;
    vault.submit(1, 1);
    edge.run(&mut sender);
    // The read before `settle` is good, and the one inside it is not.
    *vault.hooks.edge_store_fails_after.lock().unwrap() = Some(1);
    edge.status((account(1), sid(1)), OutSaidCode::Delivered);
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "sending gone");
    assert!(edge.confirmed.is_empty());
    edge.status((account(1), sid(1)), OutSaidCode::Delivered);
    edge.run(&mut sender);
    assert!(edge.confirmed.contains(&(account(1), sid(1))));
}

#[test]
fn a_key_that_cannot_be_read_fails_no_row_and_sends_nothing() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    vault.hooks.keys_fail.store(true, SeqCst);
    vault.submit(1, 1);
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "queued");
    assert_eq!(edge.asked, []);
    vault.hooks.keys_fail.store(false, SeqCst);
    *vault.hooks.key_end.lock().unwrap() = None;
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "failed keyExpired gone");
    assert_eq!(edge.asked, []);
}

#[test]
fn a_body_shorter_or_longer_than_the_row_is_not_sent_whole() {
    for body in [&b"seale"[..], b"sealed!"] {
        let (vault, mut sender, _, mut edge) = up(&[1]);
        *vault.hooks.body.lock().unwrap() = Some(body.to_vec());
        vault.submit(1, 1);
        edge.run(&mut sender);
        assert_eq!((edge.sent(1, 1), edge.pieces, edge.stops), (0, 0, 1));
        // The backoff, and then the file is good.
        *vault.hooks.body.lock().unwrap() = None;
        pass(5);
        edge.run(&mut sender);
        assert_eq!(edge.sent(1, 1), 1);
    }
}

#[test]
fn a_wall_clock_set_back_ends_no_wait_early() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.instead = [OutSaidCode::NotYet(100)].into();
    vault.submit(1, 1);
    edge.run(&mut sender);
    WALL.set(NOW - 3600);
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(edge.asked.len(), 1);
    // The time does not go on until the wall clock has passed where it was.
    WALL.set(NOW + 99);
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(edge.asked.len(), 1);
    WALL.set(NOW + 100);
    edge.run(&mut sender);
    assert_eq!(edge.sent(1, 1), 1);
}

#[test]
fn restored_sends_and_answers_and_writes_nothing() {
    let vault = Vault::new(&[1]);
    vault.submit(1, 1);
    let (mut sender, handle) = vault.sender_restored(true);
    let mut edge = Edge::new();
    edge.connect(&handle);
    handle.submission_key(b"key");
    handle.woken(account(1));
    edge.status((account(1), sid(9)), OutSaidCode::Delivered);
    edge.run(&mut sender);
    assert!(edge.asked.is_empty() && edge.confirmed.is_empty());
    assert_eq!(vault.hooks.calls.lock().unwrap().len(), 0);
    assert!(vault.system.edge_store().unwrap().is_none());
    assert_eq!(vault.state(1, 1), "queued");
}

#[test]
fn run_sends_what_it_is_woken_for() {
    let vault = Vault::new(&[1]);
    let (sender, handle) = vault.sender();
    let mut edge = Edge::new();
    edge.connect(&handle);
    edge.push();
    vault.submit(1, 1);
    std::thread::spawn(move || sender.run());
    handle.woken(account(1));
    let until = Instant::now() + Duration::from_secs(20);
    while edge.asked.is_empty() {
        assert!(Instant::now() < until, "nothing was offered");
        match edge.pull() {
            Some(frame) => edge.take(frame),
            None => std::thread::yield_now(),
        }
    }
}

/// The row first, the store after it (see the head of `row.rs`).
#[test]
fn a_row_of_a_store_that_came_after_the_rows_is_not_unknown() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.ends = None;
    edge.run(&mut sender);
    vault.submit(1, 1);
    let system = Arc::clone(&vault.system);
    let queue = OutboundQueue::made_by_vault_core(Arc::clone(&vault.store));
    *vault.hooks.before_due.lock().unwrap() = Some(Box::new(move || {
        system.name_edge_store(OTHER, 0).unwrap();
        let step = Begin::Sending { edge_store: 2 };
        let a = AccountUuid([1; 16]);
        assert_eq!(
            queue.begin(a, sid(1).0, step, UNIX_EPOCH + Duration::from_secs(NOW)),
            Ok(true)
        );
    }));
    pass(901);
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "sending gone");
}

/// The `Submit` goes out only after `begin` said `true`: here the member cancels just before it.
#[test]
fn a_row_cancelled_before_begin_is_not_submitted() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    vault.submit(1, 1);
    let store = Arc::clone(&vault.store);
    *vault.hooks.before_begin.lock().unwrap() = Some(Box::new(move || {
        WALL.set(NOW);
        assert!(cancel(&store, 1, 1));
    }));
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "canceled gone");
    assert_eq!(edge.asked, []);
}

/// The waits of a submission that is no longer due are dropped, also when nothing is due.
#[test]
fn a_wait_of_a_row_that_is_gone_is_dropped() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.instead = [OutSaidCode::NotYet(86_400)].into();
    vault.submit(1, 1);
    edge.run(&mut sender);
    assert!(sender.talk.wake_at(sender.now).is_some());
    // Another store: the row becomes `unknown`, and then the account has nothing due.
    edge.name = OTHER;
    edge.connect(&handle);
    edge.run(&mut sender);
    assert_eq!(vault.state(1, 1), "unknown gone");
    pass(901);
    edge.run(&mut sender);
    assert_eq!(sender.talk.wake_at(sender.now), None);
}

/// OP-10: an account that is suspended between the `Submit` and the `Send` gets no piece. It gets a `SubmitStop`, so
/// that the others do not wait for the 120 s.
#[test]
fn an_account_suspended_after_the_submit_gets_no_piece() {
    let (vault, mut sender, handle, mut edge) = up(&[1, 2]);
    vault.submit(1, 1);
    until_asked(&mut edge, &mut sender);
    vault.submit(2, 1);
    handle.woken(account(2));
    vault.set_state(1, "suspended");
    edge.run(&mut sender);
    // The one piece is the other account's, which goes at once.
    assert_eq!((edge.sent(1, 1), edge.sent(2, 1)), (0, 1));
    assert_eq!((edge.pieces, edge.stops), (1, 1));
    // Nor later.
    pass(120);
    edge.run(&mut sender);
    assert_eq!((edge.pieces, edge.stops, edge.asked.len()), (1, 1, 2));
}

/// A number that cannot be kept: nothing is written, and nothing is sent on that link, also if an earlier
/// `OutStore` of it was good.
#[test]
fn an_out_store_that_cannot_be_written_stops_the_sending() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.run(&mut sender);
    edge.number = u64::MAX;
    edge.out_store();
    edge.run(&mut sender);
    vault.submit(1, 1);
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(edge.asked, []);
    assert_eq!(vault.system.edge_store().unwrap().unwrap().accepted, 0);
}

/// The number of an `Accepted` is kept, whatever the row is.
#[test]
fn the_number_of_an_accepted_is_kept_also_without_a_row() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.run(&mut sender);
    edge.status((account(9), sid(1)), OutSaidCode::Accepted(500));
    edge.run(&mut sender);
    assert_eq!(vault.system.edge_store().unwrap().unwrap().accepted, 500);
}

#[test]
fn a_row_with_a_number_that_cannot_be_is_left_and_the_others_go() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    vault.submit(1, 1);
    vault.submit(1, 2);
    let database = open_database(&vault.path(1)).unwrap();
    let id = format!("{:032x}", u128::from_be_bytes(sid(1).0));
    database
        .execute_batch(&format!(
            "PRAGMA ignore_check_constraints=ON; UPDATE submission SET created = -1 WHERE id = x'{id}'"
        ))
        .unwrap();
    edge.run(&mut sender);
    assert_eq!((edge.sent(1, 1), edge.sent(1, 2)), (0, 1));
    assert_eq!(vault.state(1, 1), "queued");
}

/// A list that cannot be read ends the round, and the next one reads it again. A status waits for its repeat.
#[test]
fn accounts_that_cannot_be_listed_end_the_round() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    vault.hooks.ids_fail.store(true, SeqCst);
    vault.submit(1, 1);
    edge.run(&mut sender);
    assert_eq!(edge.asked, []);
    edge.status((account(1), sid(9)), OutSaidCode::Delivered);
    edge.run(&mut sender);
    assert!(edge.confirmed.is_empty());
    vault.hooks.ids_fail.store(false, SeqCst);
    pass(901);
    edge.run(&mut sender);
    assert_eq!(edge.sent(1, 1), 1);
}

const CHILD: &str = "INKFOLD_T25C3_CHILD";

/// Every line, from a process of its own: the sink is taken once for each.
#[test]
fn inv_7_no_line_names_an_account_an_id_a_size_or_a_path() {
    let (_, module) = module_path!().split_once("::").unwrap();
    let test = format!("{module}::the_process_whose_lines_are_read");
    let child = Command::new(env::current_exe().unwrap())
        .args([&test, "--exact", "--nocapture"])
        .env(CHILD, "yes")
        .output()
        .unwrap();
    let output = String::from_utf8([child.stdout, child.stderr].concat()).unwrap();
    assert!(child.status.success(), "{output}");
    for (line, times) in [
        ("another store", 1),
        ("went back", 1),
        ("cannot be kept", 1),
        ("cannot be written", 1),
        ("connects too often", 1),
        ("cannot be listed", 0),
        ("left something", 2),
    ] {
        assert_eq!(output.matches(line).count(), times, "{line}: {output}");
    }
    assert!(output.contains("no_such_row=\"1\""), "{output}");
    for secret in ["abababab", "[171", "inkfold-sender", "77777"] {
        assert!(!output.contains(secret), "{secret}: {output}");
    }
}

#[test]
fn the_process_whose_lines_are_read() {
    if env::var_os(CHILD).is_none() {
        return;
    }
    inkfold_obs::log_to("vault-core", std::io::stderr()).unwrap();
    let (vault, mut sender, handle, mut edge) = up(&[0xab]);
    let body = vec![b'x'; 77_777];
    vault.submit_body(0xab, 0xabab, &body, None);
    edge.run(&mut sender);
    // A final code for an id that the account has not, another store twice within a minute, and a lower number.
    edge.status((account(0xab), sid(0xabac)), OutSaidCode::Delivered);
    for (name, number) in [(OTHER, 5), (STORE, 5), (STORE, 4)] {
        edge.name = name;
        edge.number = number;
        edge.out_store();
    }
    edge.run(&mut sender);
    // A number that cannot be kept, and a ninth `OutStore`.
    edge.number = u64::MAX;
    edge.out_store();
    edge.run(&mut sender);
    let link = edge.link.as_ref().unwrap();
    let store = || OutSaid::Store {
        store: STORE,
        accepted: 1,
    };
    assert!((0..8).all(|_| link.heard(store())));
    assert!(!link.heard(store()));
    edge.run(&mut sender);
    // A key that cannot be written.
    vault.sql("DROP TABLE submission_key");
    handle.submission_key(&good(1, NOW));
    edge.run(&mut sender);
    // The next summary comes a minute later.
    pass(61);
    edge.status((account(0xab), sid(0xabad)), OutSaidCode::Delivered);
    edge.run(&mut sender);
}

const BAD_KEY: &[u8] = b"not-a-key-record-canary";

#[test]
fn inv_7_submission_key_lines_are_constant_and_rate_limited() {
    let (_, module) = module_path!().split_once("::").unwrap();
    let test = format!("{module}::the_process_whose_key_lines_are_read");
    let child = Command::new(env::current_exe().unwrap())
        .args([&test, "--exact", "--nocapture"])
        .env(CHILD, "yes")
        .output()
        .unwrap();
    let output = String::from_utf8([child.stdout, child.stderr].concat()).unwrap();
    assert!(child.status.success(), "{output}");
    for line in [
        "the submission key record was refused",
        "the submission key has ended",
        "the submission key store is full",
        "a kept submission key record is unreadable",
    ] {
        assert_eq!(output.matches(line).count(), 1, "{line}: {output}");
    }
    let summaries: Vec<_> = output
        .lines()
        .filter(|line| line.contains("the sender left something"))
        .collect();
    assert_eq!(summaries.len(), 3, "{output}");
    for (line, (dropped, unreadable)) in summaries.into_iter().zip([(6, 0), (3, 3), (0, 1)]) {
        assert!(
            line.contains(&format!(r#"submission_keys_dropped="{dropped}""#)),
            "{line}"
        );
        assert!(
            line.contains(&format!(r#"submission_keys_unreadable="{unreadable}""#)),
            "{line}"
        );
    }
    let id = Sha256::digest([7; 1_216]);
    for data in [
        String::from_utf8_lossy(BAD_KEY).into_owned(),
        format!("{BAD_KEY:?}"),
        format!("{:032x}", u128::from_be_bytes(id[..16].try_into().unwrap())),
        format!("{:?}", &id[..]),
        format!("{:?}", good(7, NOW)),
    ] {
        assert!(!output.contains(&data), "{output}");
    }
}

#[test]
fn the_process_whose_key_lines_are_read() {
    if env::var_os(CHILD).is_none() {
        return;
    }
    inkfold_obs::log_to("vault-core", std::io::stderr()).unwrap();
    let (vault, mut sender, handle, mut edge) = up(&[]);
    edge.run(&mut sender);
    counting(&mut sender);
    let ended = good(7, NOW - KEPT);
    for _ in 0..3 {
        handle.submission_key(BAD_KEY);
        edge.run(&mut sender);
        handle.submission_key(&ended);
        edge.run(&mut sender);
    }
    assert_eq!(
        vault.system.submission_keys().unwrap(),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(sender.counts.keys_dropped, 6);
    sender.said[Line::Summary as usize] = None;
    sender.summary();

    let cap = u8::try_from(MOST_KEPT).unwrap();
    let live = good(7, NOW);
    handle.submission_key(&live);
    edge.run(&mut sender);
    assert_eq!(vault.system.submission_keys().unwrap(), [live]);
    vault.system.add_submission_key(BAD_KEY).unwrap();
    for key in 2..cap {
        vault.system.add_submission_key(&good(key, NOW)).unwrap();
    }
    let before = vault.system.submission_keys().unwrap();
    assert_eq!(before.len(), MOST_KEPT);
    for _ in 0..3 {
        handle.submission_key(&good(cap, NOW));
        edge.run(&mut sender);
    }
    assert_eq!(sender.counts.keys_dropped, 3);
    assert_eq!(sender.counts.keys_unreadable, 3);
    sender.said[Line::Summary as usize] = None;
    sender.summary();
    sender.said[Line::Summary as usize] = None;
    sender.round_due = true;
    edge.run(&mut sender);
    assert_eq!(sender.counts.keys_unreadable, 0);
    assert_eq!(vault.system.submission_keys().unwrap(), before);
}

/// M1: of two ready rows the member cancels the first just before `begin`.
#[test]
fn a_cancel_that_wins_lets_the_next_ready_row_go_at_once() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.run(&mut sender);
    vault.submit(1, 1);
    vault.submit(1, 2);
    let store = Arc::clone(&vault.store);
    *vault.hooks.before_begin.lock().unwrap() =
        Some(Box::new(move || assert!(cancel(&store, 1, 1))));
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!((edge.sent(1, 1), edge.sent(1, 2)), (0, 1));
}

/// An `OutDone` that is not yet written fills the slot while the account is looked at.
#[test]
fn a_look_that_finds_the_slot_taken_owes_one_more_pass() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.run(&mut sender);
    edge.status((account(9), sid(1)), OutSaidCode::Delivered);
    edge.push();
    sender.step();
    vault.submit(1, 1);
    handle.woken(account(1));
    sender.step();
    edge.run(&mut sender);
    assert_eq!(edge.sent(1, 1), 1);
}

#[test]
fn an_owed_out_done_goes_before_the_next_piece() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    vault.submit_body(1, 1, &vec![7; 70_000], None);
    until_asked(&mut edge, &mut sender);
    // The `Send`: the first piece is in the slot, and not written while the final code comes.
    edge.push();
    sender.step();
    edge.status((account(9), sid(1)), OutSaidCode::Delivered);
    edge.push();
    sender.step();
    let first = edge.pull().unwrap();
    assert_eq!(size_of_frame(&first), (2, 65_536));
    edge.take(first);
    sender.step();
    assert_eq!(size_of_frame(&edge.pull().unwrap()), (4, 0));
}

#[test]
fn an_account_that_is_gone_is_forgotten_with_its_waits() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.instead = [OutSaidCode::NotYet(86_400)].into();
    vault.submit(1, 1);
    edge.run(&mut sender);
    assert!(sender.talk.wake_at(sender.now).is_some());
    vault.sql("DELETE FROM account");
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(sender.talk.wake_at(sender.now), None);
    assert!(sender.waiting.is_empty());
}

/// OP-4: a wait that begins while the wall clock is behind is counted from the last time used.
#[test]
fn a_wait_that_begins_after_the_clock_went_back_is_not_ended_by_the_old_time() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.run(&mut sender);
    WALL.set(NOW - 3600);
    edge.instead = [OutSaidCode::NotYet(100)].into();
    vault.submit(1, 1);
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(edge.asked.len(), 1);
    WALL.set(NOW - 3500);
    handle.woken(account(1));
    edge.run(&mut sender);
    assert_eq!(edge.asked.len(), 1);
}

#[test]
fn the_out_dones_that_wait_are_dropped_with_their_link() {
    let (_vault, mut sender, handle, mut edge) = up(&[1]);
    edge.run(&mut sender);
    for n in 1..=3 {
        edge.status((account(9), sid(n)), OutSaidCode::Delivered);
        edge.push();
    }
    sender.step();
    assert!(!sender.dones.is_empty());
    edge.connect(&handle);
    edge.run(&mut sender);
    assert!(edge.confirmed.is_empty());
}

/// The summary line is not written within a minute of the last one, so the counts stay to be read.
fn hold_the_summary(sender: &mut TestSender) {
    sender.said[Line::Summary as usize] = Some(clock());
}

const HEAD: AuditHead = AuditHead {
    seq: 1,
    hash: [1; 32],
};

#[test]
fn what_is_dropped_is_counted() {
    let vault = Vault::new(&[1]);
    let (mut sender, handle) = vault.sender();
    hold_the_summary(&mut sender);
    let mut edge = Edge::new();
    edge.connect(&handle);
    edge.out.clear();
    handle.audit_head(HEAD);
    handle.audit_head(HEAD);
    // One before the `OutStore` of its link.
    edge.status((account(9), sid(0)), OutSaidCode::Delivered);
    edge.push();
    sender.step();
    assert_eq!((sender.counts.dropped, sender.counts.audit_heads), (1, 2));
    // And two over the bound.
    edge.out_store();
    for n in 1..=130 {
        edge.status((account(9), sid(n)), OutSaidCode::Delivered);
    }
    while edge.push() {}
    sender.step();
    assert_eq!(sender.counts.dropped, 3);
}

#[test]
fn a_restored_vault_counts_what_it_drops() {
    let vault = Vault::new(&[1]);
    let (mut sender, handle) = vault.sender_restored(true);
    hold_the_summary(&mut sender);
    let mut edge = Edge::new();
    edge.connect(&handle);
    for n in 0..2 {
        edge.status((account(1), sid(n)), OutSaidCode::Delivered);
    }
    while edge.push() {}
    sender.step();
    assert_eq!(sender.counts.dropped, 3);
}

#[test]
fn a_send_whose_account_cannot_be_read_is_counted() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    hold_the_summary(&mut sender);
    vault.submit(1, 1);
    until_asked(&mut edge, &mut sender);
    vault.hooks.state_fails.store(true, SeqCst);
    edge.push();
    sender.step();
    assert_eq!(sender.counts.failed, 1);
}

/// `step` answers `true` for a second wake that waits.
#[test]
fn a_second_woken_account_is_more_to_do() {
    let (_vault, mut sender, handle, mut edge) = up(&[1, 2]);
    edge.run(&mut sender);
    handle.woken(account(1));
    handle.woken(account(2));
    assert!(sender.step());
    assert!(!sender.step());
}

/// And for a send pass that has accounts left, with nothing else to do.
#[test]
fn a_send_pass_under_way_is_more_to_do() {
    let (vault, mut sender, _, mut edge) = up(&[1, 2]);
    vault.hooks.keys_fail.store(true, SeqCst);
    vault.submit_body(1, 1, b"held", Some(NOW + 60));
    vault.submit(2, 1);
    edge.run(&mut sender);
    pass(60);
    assert!(sender.step());
    assert!(!sender.step());
}

/// A round over 30 accounts: `run` that slept a second after each would not reach the last one in time.
#[test]
fn run_does_not_sleep_while_there_is_more_to_do() {
    let accounts: Vec<u8> = (1..=30).collect();
    let vault = Vault::new(&accounts);
    let (sender, handle) = vault.sender();
    let mut edge = Edge::new();
    edge.connect(&handle);
    edge.push();
    vault.submit(30, 1);
    std::thread::spawn(move || sender.run());
    let until = Instant::now() + Duration::from_secs(20);
    while edge.asked.is_empty() {
        assert!(Instant::now() < until, "nothing was offered");
        match edge.pull() {
            Some(frame) => edge.take(frame),
            None => std::thread::yield_now(),
        }
    }
}

/// Audit heads are no news: alone they write no line, and they are in the line that something else writes.
#[test]
fn audit_heads_alone_write_no_line() {
    let (_, module) = module_path!().split_once("::").unwrap();
    let test = format!("{module}::the_process_of_the_audit_heads");
    let child = Command::new(env::current_exe().unwrap())
        .args([&test, "--exact", "--nocapture"])
        .env(CHILD, "yes")
        .output()
        .unwrap();
    let output = String::from_utf8([child.stdout, child.stderr].concat()).unwrap();
    assert!(child.status.success(), "{output}");
    assert_eq!(output.matches("left something").count(), 1, "{output}");
    assert!(output.contains("audit_heads=\"2\""), "{output}");
}

#[test]
fn the_process_of_the_audit_heads() {
    if env::var_os(CHILD).is_none() {
        return;
    }
    inkfold_obs::log_to("vault-core", std::io::stderr()).unwrap();
    let (_vault, mut sender, handle, mut edge) = up(&[1]);
    handle.audit_head(HEAD);
    handle.audit_head(HEAD);
    edge.run(&mut sender);
    pass(61);
    edge.run(&mut sender);
    // A status before the `OutStore` of its link is dropped.
    edge.connect(&handle);
    edge.out.clear();
    edge.status((account(1), sid(1)), OutSaidCode::Delivered);
    edge.run(&mut sender);
}

/// An account that starts to wait while a submission is open has its turn in front of those behind it.
#[test]
fn a_submit_ends_the_send_pass_that_was_under_way() {
    let (vault, mut sender, handle, mut edge) = up(&[1, 2, 3]);
    vault.submit(1, 1);
    vault.submit(3, 1);
    // Both accounts are known before anything may go.
    let store: Vec<_> = edge.out.drain(..).collect();
    edge.run(&mut sender);
    edge.out.extend(store);
    until_asked(&mut edge, &mut sender);
    vault.submit(2, 1);
    handle.woken(account(2));
    edge.run(&mut sender);
    let order: Vec<u8> = edge.asked.iter().map(|key| key.0.0[0]).collect();
    assert_eq!(order, [1, 2, 3]);
}

/// F1: a woken account does not send out of turn, also when a wake of it comes before every step.
#[test]
fn a_wake_before_every_step_takes_no_turn() {
    let (vault, mut sender, handle, mut edge) = up(&[1, 2]);
    edge.run(&mut sender);
    for n in 1..=3 {
        vault.submit(1, n);
    }
    vault.submit(2, 1);
    pass(901);
    sender.step();
    sender.step();
    for _ in 0..300 {
        handle.woken(account(1));
        edge.turn(&mut sender);
    }
    let order: Vec<u8> = edge.asked.iter().map(|key| key.0.0[0]).collect();
    assert_eq!(order, [1, 2, 1, 1]);
}

/// Looks once at each of the accounts 1, 2 and 3 that the round has now, then wakes account 1 before each of 600 turns:
/// the accounts of the `Submit`s, in order.
fn under_wakes(sender: &mut TestSender, handle: &Handle, edge: &mut Edge) -> Vec<u8> {
    for _ in 0..3 {
        sender.step();
    }
    for _ in 0..600 {
        handle.woken(account(1));
        edge.turn(sender);
    }
    edge.asked.iter().map(|key| key.0.0[0]).collect()
}

/// Accounts 1, 2 and 3 with so many ready rows, after the first round and with a new round owed.
fn three(rows: [u16; 3]) -> (Vault, TestSender, Handle, Edge) {
    let (vault, mut sender, handle, mut edge) = up(&[1, 2, 3]);
    edge.run(&mut sender);
    for (a, rows) in (1..).zip(rows) {
        for n in 1..=rows {
            vault.submit(a, n);
        }
    }
    pass(901);
    (vault, sender, handle, edge)
}

/// The turns are turns of submissions: each account that has one due sends one, then the next.
#[test]
fn woken_and_pass_looks_give_three_accounts_their_turns() {
    let (_vault, mut sender, handle, mut edge) = three([3, 2, 2]);
    assert_eq!(
        under_wakes(&mut sender, &handle, &mut edge),
        [1, 2, 3, 1, 2, 3, 1]
    );
}

/// A woken look sends nothing while a pass is owed, so an account that cannot send, in front of the next one, gives the
/// woken account no turn twice. No final code follows the `Accepted`: the slot is free for the woken look.
#[test]
fn a_woken_account_does_not_pass_one_that_waits_behind_a_blocked_one() {
    for held in [false, true] {
        let (vault, mut sender, handle, mut edge) = three([5, 0, 1]);
        edge.ends = None;
        if held {
            vault.submit_body(2, 1, b"held", Some(NOW + 901 + 3600));
        } else {
            vault.submit(2, 1);
            vault.set_state(2, "suspended");
        }
        assert_eq!(
            under_wakes(&mut sender, &handle, &mut edge),
            [1, 3, 1, 1, 1, 1],
            "held: {held}"
        );
    }
}

/// One wake, before each step in turn, also the step in which another account's submission closes.
#[test]
fn one_wake_at_any_step_takes_no_turn() {
    for at in 0..60 {
        let (_vault, mut sender, handle, mut edge) = three([3, 1, 1]);
        edge.ends = None;
        for _ in 0..3 {
            sender.step();
        }
        for step in 0..120 {
            if step == at {
                handle.woken(account(1));
            }
            edge.turn(&mut sender);
        }
        let order: Vec<u8> = edge.asked.iter().map(|key| key.0.0[0]).collect();
        assert_eq!(order, [1, 2, 3, 1, 1], "a wake before step {at}");
    }
}

/// When nothing went before, the pass goes first.
#[test]
fn the_first_turn_is_the_send_pass_s() {
    let vault = Vault::new(&[1, 2]);
    vault.submit(1, 1);
    vault.submit(2, 1);
    let (mut sender, handle) = vault.sender();
    let mut edge = Edge::new();
    edge.connect(&handle);
    // The round makes both known while the `OutStore` is on its way.
    sender.step();
    sender.step();
    vault.hooks.calls.lock().unwrap().clear();
    edge.push();
    handle.woken(account(2));
    sender.step();
    assert_eq!(
        (vault.hooks.count("due 1"), vault.hooks.count("due 2")),
        (1, 0)
    );
}

/// A look of the pass counts as one also while the pass has more accounts: the woken account does not wait for its end.
#[test]
fn a_woken_account_does_not_wait_for_a_whole_pass() {
    let (vault, mut sender, handle, mut edge) = up(&[1, 2, 3]);
    for a in [1, 3] {
        vault.set_state(a, "suspended");
        for n in 1..=100 {
            vault.submit_body(a, n, b"held", Some(NOW + u64::from(n)));
        }
    }
    edge.run(&mut sender);
    let dues = || vault.hooks.count("due 2");
    for _ in 0..20 {
        handle.woken(account(2));
        let before = dues();
        for _ in 0..2 {
            pass(1);
            sender.step();
        }
        assert!(dues() > before);
    }
}

/// No send pass is looked at while a submission is open: those looks are the round's and the woken accounts'.
#[test]
fn an_open_submission_leaves_the_pass_owed() {
    let (vault, mut sender, _, mut edge) = up(&[1, 2]);
    vault.submit(1, 1);
    vault.submit_body(2, 1, b"held", Some(NOW + 5));
    until_asked(&mut edge, &mut sender);
    sender.step();
    sender.step();
    vault.hooks.calls.lock().unwrap().clear();
    pass(5);
    sender.step();
    sender.step();
    assert_eq!(
        (vault.hooks.count("due 1"), vault.hooks.count("due 2")),
        (0, 0)
    );
}

/// A row that nobody wakes goes under a wake before every step. The round has one look in nine, so its third account is
/// looked at in step 27, and the pass that this look owes sends in step 28.
#[test]
fn a_row_with_no_wake_goes_within_28_steps_under_a_wake_before_every_step() {
    let (vault, mut sender, handle, mut edge) = up(&[1, 2, 3]);
    edge.run(&mut sender);
    vault.submit(3, 1);
    pass(901);
    for _ in 0..28 {
        handle.woken(account(1));
        edge.turn(&mut sender);
    }
    assert_eq!(edge.asked, [(account(3), sid(1))]);
}

/// And under the pass alone: a suspended account has a hold that ends before every step, so a pass is owed each time.
#[test]
fn a_row_with_no_wake_goes_while_holds_keep_ending() {
    let (vault, mut sender, _, mut edge) = up(&[1, 2]);
    vault.set_state(1, "suspended");
    for n in 1..=100 {
        vault.submit_body(1, n, b"held", Some(NOW + 900 + u64::from(n)));
    }
    edge.run(&mut sender);
    vault.submit(2, 1);
    pass(900);
    for _ in 0..28 {
        pass(1);
        edge.turn(&mut sender);
    }
    assert_eq!(edge.asked, [(account(2), sid(1))]);
}

/// The count starts again at each look of the round, also the last one of a round.
#[test]
fn the_round_has_every_ninth_look_and_the_count_starts_again() {
    let vault = Vault::new(&[1, 2, 3]);
    let (mut sender, handle) = vault.sender();
    // Account 9 is not listed, so each `due` is a look of the round.
    let mut rounds_looks = |steps: usize| -> Vec<usize> {
        let dues = || (1..=3).map(|n| vault.hooks.count(&format!("due {n}")));
        (1..=steps)
            .filter(|_| {
                let before: usize = dues().sum();
                handle.woken(account(9));
                sender.step();
                dues().sum::<usize>() > before
            })
            .collect()
    };
    assert_eq!(rounds_looks(50), [9, 18, 27]);
    pass(901);
    assert_eq!(rounds_looks(10), [9]);
}

/// The look that the round has by its count sends nothing: the account sends in its turn of the pass.
#[test]
fn the_round_s_counted_look_sends_nothing() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    vault.submit(1, 1);
    edge.push();
    for _ in 0..8 {
        handle.woken(account(9));
        sender.step();
    }
    assert_eq!(vault.hooks.count("due 1"), 0);
    handle.woken(account(9));
    sender.step();
    assert_eq!(vault.hooks.count("due 1"), 1);
    assert_eq!(vault.hooks.count("begin sending"), 0);
    sender.step();
    assert_eq!(vault.hooks.count("begin sending"), 1);
}

/// One row of the current store, answered at its `Submit` with this code: how the row reads afterwards.
fn answered(code: OutSaidCode) -> String {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.instead = [code].into();
    vault.submit(1, 1);
    edge.run(&mut sender);
    vault.state(1, 1)
}

#[test]
fn an_undelivered_row_is_written_as_failed() {
    assert_eq!(
        answered(OutSaidCode::Undelivered),
        "failed undelivered gone"
    );
}

#[test]
fn a_row_whose_key_the_edge_finds_expired_is_written_as_failed() {
    assert_eq!(answered(OutSaidCode::KeyExpired), "failed keyExpired gone");
}

#[test]
fn a_refused_row_is_written_as_failed() {
    assert_eq!(answered(OutSaidCode::Refused), "failed refused gone");
}

/// A quiet sender whose counts start at nothing and stay to be read.
fn counting(sender: &mut TestSender) {
    hold_the_summary(sender);
    sender.counts = Counts::default();
}

#[test]
fn a_status_with_no_store_to_judge_it_by_is_counted() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.run(&mut sender);
    counting(&mut sender);
    *vault.hooks.edge_store_fails_after.lock().unwrap() = Some(0);
    edge.status((account(1), sid(1)), OutSaidCode::Delivered);
    edge.push();
    sender.step();
    assert_eq!(sender.counts.failed, 1);
}

#[test]
fn a_contradiction_is_counted() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    counting(&mut sender);
    // Accepted, and then said to be of an expired key.
    edge.ends = Some(OutSaidCode::KeyExpired);
    vault.submit(1, 1);
    edge.run(&mut sender);
    assert_eq!(sender.counts.contradictions, 1);
}

/// `created` is made a number that cannot be.
fn spoil(vault: &Vault, a: u8, n: u16) {
    let database = open_database(&vault.path(a)).unwrap();
    let id = format!("{:032x}", u128::from_be_bytes(sid(n).0));
    database
        .execute_batch(&format!(
            "PRAGMA ignore_check_constraints=ON; UPDATE submission SET created = -1 WHERE id = x'{id}'"
        ))
        .unwrap();
}

#[test]
fn a_row_that_cannot_be_is_counted_in_a_look_and_in_a_status() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.run(&mut sender);
    vault.submit(1, 1);
    spoil(&vault, 1, 1);
    counting(&mut sender);
    handle.woken(account(1));
    sender.step();
    assert_eq!((sender.counts.rows_left, sender.counts.failed), (1, 0));
    counting(&mut sender);
    edge.status((account(1), sid(1)), OutSaidCode::Delivered);
    edge.push();
    sender.step();
    // Left, and not failed as well.
    assert_eq!((sender.counts.rows_left, sender.counts.failed), (1, 0));
}

#[test]
fn a_status_whose_store_cannot_be_read_in_settle_is_counted() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    edge.run(&mut sender);
    counting(&mut sender);
    *vault.hooks.edge_store_fails_after.lock().unwrap() = Some(1);
    edge.status((account(1), sid(1)), OutSaidCode::Delivered);
    edge.push();
    sender.step();
    assert_eq!(sender.counts.failed, 1);
}

/// One look at account 1 by a new sender with no link: what it counts as busy and as failed.
fn one_look(vault: &Vault) -> (u64, u64) {
    let (mut sender, handle) = vault.sender();
    hold_the_summary(&mut sender);
    handle.woken(account(1));
    sender.step();
    (sender.counts.busy, sender.counts.failed)
}

#[test]
fn an_account_whose_state_cannot_be_read_is_counted() {
    let vault = Vault::new(&[1]);
    vault.hooks.state_fails.store(true, SeqCst);
    assert_eq!(one_look(&vault), (0, 1));
}

#[test]
fn an_account_with_no_database_is_counted_as_failed() {
    let vault = Vault::new(&[]);
    vault.list(1);
    assert_eq!(one_look(&vault), (0, 1));
}

#[test]
fn a_busy_account_is_counted_as_busy() {
    let (vault, mut sender, handle, mut edge) = up(&[1]);
    edge.run(&mut sender);
    vault.submit(1, 1);
    counting(&mut sender);
    let held = open_database(&vault.path(1)).unwrap();
    held.execute_batch("BEGIN IMMEDIATE").unwrap();
    handle.woken(account(1));
    sender.step();
    assert_eq!((sender.counts.busy, sender.counts.failed), (1, 0));
}

#[test]
fn a_body_that_does_not_fit_its_row_is_counted() {
    let (vault, mut sender, _, mut edge) = up(&[1]);
    counting(&mut sender);
    vault.submit(1, 1);
    *vault.hooks.body.lock().unwrap() = Some(b"seale".to_vec());
    edge.run(&mut sender);
    assert_eq!(sender.counts.failed, 1);
}

/// One line a minute: at the minute itself the next one is written.
#[test]
fn a_line_is_written_again_after_exactly_a_minute() {
    let (_vault, mut sender, _, _) = up(&[1]);
    assert!(sender.say(Line::WentBack));
    pass(59);
    assert!(!sender.say(Line::WentBack));
    pass(1);
    assert!(sender.say(Line::WentBack));
}

/// A pass is owed at every step: a suspended account has a hold that ends each second. A wake is still looked at.
#[test]
fn a_woken_account_is_looked_at_while_holds_keep_ending() {
    let (vault, mut sender, handle, mut edge) = up(&[1, 2]);
    vault.set_state(1, "suspended");
    for n in 1..=100 {
        vault.submit_body(1, n, b"held", Some(NOW + u64::from(n)));
    }
    edge.run(&mut sender);
    let dues = |n: u8| vault.hooks.count(&format!("due {n}"));
    let first = dues(1);
    for _ in 0..20 {
        handle.woken(account(2));
        let before = dues(2);
        for _ in 0..2 {
            pass(1);
            sender.step();
        }
        assert!(dues(2) > before);
    }
    // And the pass has its looks beside them.
    assert!(dues(1) >= first + 20);
}

/// The round has its look when neither a pass nor a wake is there.
#[test]
fn the_round_looks_when_no_pass_and_no_wake_waits() {
    let vault = Vault::new(&[1, 2]);
    let (mut sender, handle) = vault.sender();
    let dues = |n: u8| vault.hooks.count(&format!("due {n}"));
    handle.woken(account(2));
    sender.step();
    assert_eq!((dues(1), dues(2)), (0, 1));
    sender.step();
    sender.step();
    assert_eq!((dues(1), dues(2)), (1, 2));
}

/// Of the two constants the one in the `impl` for the type wins, where its bound holds.
#[test]
fn inv_7_nothing_of_the_sender_has_a_debug_text() {
    use core::fmt::Debug;
    use core::marker::PhantomData;

    struct Shown<T>(PhantomData<T>);
    impl<T: Debug> Shown<T> {
        const DEBUG: bool = true;
    }
    trait Otherwise {
        const DEBUG: bool = false;
    }
    impl<T> Otherwise for Shown<T> {}
    assert_eq!(
        [
            Shown::<TestSender>::DEBUG,
            Shown::<Handle>::DEBUG,
            Shown::<LinkEnd>::DEBUG,
            Shown::<Body>::DEBUG,
            Shown::<Frame>::DEBUG,
            Shown::<Item>::DEBUG,
        ],
        [false; 6]
    );
    assert_eq!([Shown::<u8>::DEBUG], [true]);
}
