use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fmt::{Debug, Display};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use inkfold_evp::{Ack, Directory, KeyBundle, Nack, OutDone, SubmitPiece, Welcome};
use inkfold_mta::queue::{Fact, Outcome, Report};
use inkfold_mta::store::{Limits, create};

use super::*;

const NOW: u64 = 1_798_761_600;
const SIZE: u32 = 6;
const LIMITS: Limits = Limits {
    parcel_bytes: 10_000,
    account_parcel_bytes: 10_000,
    account_journals: 100,
    journal_bytes: 1_000_000,
    entries: 600,
    lines: 100,
};

/// A new store in a temporary directory, which is removed at the end.
struct Root(PathBuf);

impl Root {
    fn new(test: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("inkfold-t24c1-{}-{test}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir(&root).unwrap();
        create(&root, [7; 16]).unwrap();
        Self(root)
    }

    fn open(&self) -> Store {
        self.open_with(LIMITS)
    }

    fn open_with(&self, limits: Limits) -> Store {
        Store::open(&self.0, limits, NOW).unwrap().0
    }

    fn files(&self, dir: &str) -> usize {
        fs::read_dir(self.0.join(dir)).unwrap().count()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

/// The key id names the key: `[1; 32]` ends a day after `NOW`, any other is the one in `other`.
struct FakeKeys {
    other: Option<u64>,
}

impl Keys for FakeKeys {
    fn ends(&self, key_id: &[u8; 32]) -> Option<u64> {
        if *key_id == [1; 32] {
            Some(NOW + 86_400)
        } else {
            self.other
        }
    }
}

#[derive(Default)]
struct FakeDaily {
    wait: Cell<Option<u64>>,
    asked: RefCell<Vec<([u8; 16], u64)>>,
}

impl Daily for FakeDaily {
    fn wait(&self, account: &[u8; 16], now: u64) -> Option<u64> {
        self.asked.borrow_mut().push((*account, now));
        self.wait.get()
    }
}

#[derive(Clone, Copy)]
enum Verdict {
    Fits(u8),
    Refused(u8),
    Later,
    /// `NotYet` while the time is before this one, then `Fits`.
    Hold(u64),
}

struct FakeChecks {
    verdict: Cell<Verdict>,
    /// The bytes of each body that was judged.
    judged: RefCell<Vec<Vec<u8>>>,
}

impl Default for FakeChecks {
    fn default() -> Self {
        Self {
            verdict: Cell::new(Verdict::Fits(2)),
            judged: RefCell::default(),
        }
    }
}

impl Checks for FakeChecks {
    fn judge(&self, _: &store::Submit, mut parcel: Parcel<'_>, now: u64) -> Judged {
        let mut bytes = Vec::new();
        let mut piece = [0; 4];
        loop {
            let read = parcel.read(&mut piece).unwrap();
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&piece[..read]);
        }
        self.judged.borrow_mut().push(bytes);
        match self.verdict.get() {
            Verdict::Fits(recipients) => Judged::Fits { recipients },
            Verdict::Refused(code) => Judged::Refused(Refusal::new(code).unwrap()),
            Verdict::Later => Judged::Later,
            Verdict::Hold(hold) if now < hold => Judged::NotYet(hold),
            Verdict::Hold(_) => Judged::Fits { recipients: 1 },
        }
    }
}

#[derive(Default)]
struct Ports {
    daily: FakeDaily,
    checks: FakeChecks,
}

const KEYS: FakeKeys = FakeKeys { other: None };

fn taker<'s>(store: &'s Store, ports: &'s Ports) -> Taker<'s> {
    Taker::new(store, &KEYS, &ports.daily, &ports.checks)
}

/// Submission number `n` of account `account`.
fn id(n: u8) -> Id {
    Id {
        submission: [n; 16],
        account: [0xa5; 16],
    }
}

fn submit_of(id: Id, ask: u64, key: u8) -> VaultToEdge<'static> {
    VaultToEdge::Submit(Submit {
        submission_id: id.submission,
        account: Uuid(id.account),
        key_id: [key; 32],
        size: SIZE,
        ask,
    })
}

fn submit(n: u8) -> VaultToEdge<'static> {
    submit_of(id(n), 1, 1)
}

fn piece(bytes: &[u8]) -> VaultToEdge<'_> {
    VaultToEdge::SubmitPiece(SubmitPiece { bytes })
}

fn done(n: u8) -> VaultToEdge<'static> {
    VaultToEdge::OutDone(OutDone {
        submission_id: id(n).submission,
        account: Uuid(id(n).account),
    })
}

/// A code as a value that can be compared and shown.
#[derive(Debug, PartialEq)]
enum Code {
    Send(u64),
    Later(u64),
    NotYet(u64),
    Accepted(u64),
    Delivered,
    Undelivered,
    KeyExpired,
    Lost,
    Refused(u8),
}

fn seen(say: &[OutStatus]) -> Vec<(u8, Code)> {
    say.iter()
        .map(|status| {
            let code = match status.code {
                OutCode::Send(ask) => Code::Send(ask),
                OutCode::Later(seconds) => Code::Later(seconds),
                OutCode::NotYet(seconds) => Code::NotYet(seconds),
                OutCode::Accepted(number) => Code::Accepted(number),
                OutCode::Delivered => Code::Delivered,
                OutCode::Undelivered => Code::Undelivered,
                OutCode::KeyExpired => Code::KeyExpired,
                OutCode::Lost => Code::Lost,
                OutCode::Refused(code) => Code::Refused(code),
            };
            (status.submission_id[0], code)
        })
        .collect()
}

fn handled(taker: &mut Taker<'_>, frame: &VaultToEdge<'_>) -> Handled {
    handled_at(taker, frame, NOW)
}

fn handled_at(taker: &mut Taker<'_>, frame: &VaultToEdge<'_>, now: u64) -> Handled {
    let Ok(handled) = taker.handle(frame, now) else {
        panic!("a fault");
    };
    handled
}

fn say(taker: &mut Taker<'_>, frame: &VaultToEdge<'_>) -> Vec<(u8, Code)> {
    seen(&handled(taker, frame).say)
}

/// `Submit` and the whole body; gives the answer to the body.
fn take(taker: &mut Taker<'_>, n: u8) -> Vec<(u8, Code)> {
    assert_eq!(say(taker, &submit(n)), [(n, Code::Send(1))]);
    say(taker, &piece(b"sealed"))
}

fn finals(taker: &mut Taker<'_>, now: u64) -> Vec<(u8, Code)> {
    let Ok(say) = taker.finals(now) else {
        panic!("a fault");
    };
    seen(&say)
}

/// What the process that sends will write for a message with two recipients.
fn end(store: &Store, id: Id, end: End) {
    let result = match end {
        End::Delivered => Some(Outcome::Delivered(250)),
        End::Undelivered => Some(Outcome::Failed(Some(550))),
        End::Lost => None,
    };
    let mut facts = Vec::new();
    if let Some(result) = result {
        facts.push(Fact::Attempted {
            ended: Duration::from_secs(1),
            results: vec![(0, result), (1, result)],
        });
    }
    if end == End::Undelivered {
        let report = Report::Bounce(vec![0, 1]);
        facts.push(Fact::Reserved {
            id: [3; 16],
            report,
        });
        facts.push(Fact::Stored([3; 16]));
    }
    facts.push(Fact::Ended(end));
    for fact in facts {
        store.append(&id, &Line::Fact(fact)).unwrap();
    }
}

/// A failed append stops the store: the journal of an accepted submission is gone.
fn stop(root: &Root, store: &Store, id: Id) {
    for entry in fs::read_dir(root.0.join("ready")).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    assert!(store.append(&id, &Line::BeforeDot(vec![0])).is_err());
    assert!(store.highest().is_err());
}

/// The said codes of a `Fault::Stopped`.
fn stopped<T>(result: Result<T, Fault>) -> Vec<(u8, Code)> {
    match result {
        Err(Fault::Stopped(say)) => seen(&say),
        Err(Fault::Pipe) => panic!("a fault of the pipe"),
        Ok(_) => panic!("no fault"),
    }
}

fn is_pipe(result: &Result<Handled, Fault>) -> bool {
    matches!(result, Err(Fault::Pipe))
}

#[test]
fn row_1_an_id_in_the_journal_is_answered_from_it() {
    let (root, ports) = (Root::new("row1"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    for (n, how, code) in [
        (1, End::Delivered, Code::Delivered),
        (2, End::Undelivered, Code::Undelivered),
        (3, End::Lost, Code::Lost),
    ] {
        assert_eq!(take(&mut taker, n), [(n, Code::Accepted(n.into()))]);
        assert_eq!(say(&mut taker, &submit(n)), [(n, Code::Accepted(n.into()))]);
        end(&store, id(n), how);
        assert_eq!(say(&mut taker, &submit(n)), [(n, code)]);
    }
}

#[test]
fn row_2_no_kept_key_is_key_expired() {
    let (root, ports) = (Root::new("row2"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    assert_eq!(
        say(&mut taker, &submit_of(id(1), 1, 2)),
        [(1, Code::KeyExpired)]
    );
    assert_eq!(root.files("tmp"), 0);
}

#[test]
fn a_key_with_3599_s_left_is_expired_and_with_3600_s_is_not() {
    let (root, ports) = (Root::new("hour"), Ports::default());
    let store = root.open();
    for (left, code) in [(3_599, Code::KeyExpired), (3_600, Code::Send(1))] {
        let keys = FakeKeys {
            other: Some(NOW + left),
        };
        let mut taker = Taker::new(&store, &keys, &ports.daily, &ports.checks);
        assert_eq!(say(&mut taker, &submit_of(id(1), 1, 2)), [(1, code)]);
    }
    // A key that ended before now.
    let keys = FakeKeys {
        other: Some(NOW - 1),
    };
    let mut taker = Taker::new(&store, &keys, &ports.daily, &ports.checks);
    assert_eq!(
        say(&mut taker, &submit_of(id(1), 1, 2)),
        [(1, Code::KeyExpired)]
    );
}

#[test]
fn row_3_a_store_that_cannot_begin_is_later() {
    let (root, ports) = (Root::new("row3"), Ports::default());
    let store = root.open();
    // Another body is being taken: `begin` says `Busy`.
    let mut other = taker(&store, &ports);
    assert_eq!(say(&mut other, &submit(1)), [(1, Code::Send(1))]);
    let mut second = taker(&store, &ports);
    assert_eq!(say(&mut second, &submit(2)), [(2, Code::Later(600))]);
}

#[test]
fn row_4_a_limit_is_later_and_no_file_is_made() {
    let (root, ports) = (Root::new("row4"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    ports.daily.wait.set(Some(17));
    assert_eq!(say(&mut taker, &submit(1)), [(1, Code::Later(17))]);
    assert_eq!(root.files("tmp"), 0);
    assert_eq!(*ports.daily.asked.borrow(), [([0xa5; 16], NOW)]);
}

#[test]
fn the_daily_wait_is_said_as_it_is_and_a_full_store_is_600() {
    let (root, ports) = (Root::new("waits"), Ports::default());
    let store = root.open_with(Limits {
        parcel_bytes: 5,
        ..LIMITS
    });
    let mut taker = taker(&store, &ports);
    assert_eq!(say(&mut taker, &submit(1)), [(1, Code::Later(600))]);
    ports.daily.wait.set(Some(40_000));
    assert_eq!(say(&mut taker, &submit(1)), [(1, Code::Later(40_000))]);
}

#[test]
fn row_5_none_of_these_is_send_and_the_body_is_open() {
    let (root, ports) = (Root::new("row5"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    assert_eq!(say(&mut taker, &submit(1)), [(1, Code::Send(1))]);
    assert_eq!(root.files("tmp"), 1);
    assert_eq!(say(&mut taker, &piece(b"sea")), []);
    assert_eq!(say(&mut taker, &piece(b"led")), [(1, Code::Accepted(1))]);
    assert_eq!(*ports.checks.judged.borrow(), [b"sealed".to_vec()]);
}

#[test]
fn row_6_a_body_that_cannot_be_read_is_refused_16() {
    refused("row6", 16);
}

#[test]
fn row_7_a_check_that_fails_is_refused_with_its_code() {
    refused("row7a", 17);
    refused("row7b", 31);
}

fn refused(test: &str, code: u8) {
    let (root, ports) = (Root::new(test), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    ports.checks.verdict.set(Verdict::Refused(code));
    assert_eq!(take(&mut taker, 1), [(1, Code::Refused(code))]);
    assert!(
        store
            .answer(&id(1))
            .is_ok_and(|answer| answer == Answer::Unknown)
    );
    assert_eq!((root.files("tmp"), root.files("ready")), (0, 0));
}

#[test]
fn a_refusal_has_a_code_from_16_to_31() {
    for code in 0..=u8::MAX {
        assert_eq!(Refusal::new(code).is_some(), (16..=31).contains(&code));
    }
}

#[test]
fn row_8_a_hold_is_not_yet_with_the_seconds_left() {
    let (root, ports) = (Root::new("row8"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    ports.checks.verdict.set(Verdict::Hold(NOW + 90));
    assert_eq!(take(&mut taker, 1), [(1, Code::NotYet(90))]);
    assert_eq!((root.files("tmp"), root.files("ready")), (0, 0));
}

#[test]
fn row_9_a_body_that_fits_is_stored_and_accepted() {
    let (root, ports) = (Root::new("row9"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    assert_eq!(take(&mut taker, 1), [(1, Code::Accepted(1))]);
    assert_eq!((root.files("tmp"), root.files("ready")), (0, 2));
}

#[test]
fn the_journal_answers_before_the_key() {
    let (root, ports) = (Root::new("journal-first"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    take(&mut taker, 1);
    // Key 2 is kept by nobody.
    let ended_key = |n| submit_of(id(n), 1, 2);
    assert_eq!(say(&mut taker, &ended_key(1)), [(1, Code::Accepted(1))]);
    end(&store, id(1), End::Delivered);
    assert_eq!(say(&mut taker, &ended_key(1)), [(1, Code::Delivered)]);
    assert_eq!(say(&mut taker, &ended_key(2)), [(2, Code::KeyExpired)]);
}

#[test]
fn the_key_goes_before_the_store_and_the_limits() {
    let (root, ports) = (Root::new("key-first"), Ports::default());
    let store = root.open_with(Limits {
        parcel_bytes: 5,
        ..LIMITS
    });
    let mut taker = taker(&store, &ports);
    ports.daily.wait.set(Some(17));
    assert_eq!(
        say(&mut taker, &submit_of(id(1), 1, 2)),
        [(1, Code::KeyExpired)]
    );
    ports.daily.wait.set(None);
    assert_eq!(
        say(&mut taker, &submit_of(id(1), 1, 2)),
        [(1, Code::KeyExpired)]
    );
}

#[test]
fn a_stopped_store_is_later_and_never_key_expired() {
    let (root, ports) = (Root::new("stopped"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    take(&mut taker, 1);
    stop(&root, &store, id(1));
    for key in [1, 2] {
        let result = taker.handle(&submit_of(id(1), 1, key), NOW);
        assert_eq!(stopped(result), [(1, Code::Later(600))]);
        let result = taker.handle(&submit_of(id(9), 1, key), NOW);
        assert_eq!(stopped(result), [(9, Code::Later(600))]);
    }
    assert_eq!(stopped(taker.finals(NOW)), []);
    assert_eq!(stopped(taker.handle(&done(1), NOW)), []);
    assert_eq!(stopped(taker.connected()), []);
}

#[test]
fn a_store_that_stops_while_a_body_is_open_says_later_for_it() {
    let (root, ports) = (Root::new("stopped-piece"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    take(&mut taker, 1);
    say(&mut taker, &submit(2));
    stop(&root, &store, id(1));
    assert_eq!(
        stopped(taker.handle(&piece(b"sea"), NOW)),
        [(2, Code::Later(600))]
    );
}

#[test]
fn send_echoes_the_ask() {
    let (root, ports) = (Root::new("ask"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    for ask in [1, u64::MAX, 5] {
        assert_eq!(
            say(&mut taker, &submit_of(id(1), ask, 1)),
            [(1, Code::Send(ask))]
        );
    }
}

#[test]
fn the_same_id_under_two_accounts_is_two_submissions() {
    let (root, ports) = (Root::new("accounts"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    take(&mut taker, 1);
    let other = Id {
        account: [0x5a; 16],
        ..id(1)
    };
    let handled_ = handled(&mut taker, &submit_of(other, 1, 1));
    assert_eq!(seen(&handled_.say), [(1, Code::Send(1))]);
    assert!(handled_.say[0].account == Uuid(other.account));
    assert_eq!(say(&mut taker, &piece(b"sealed")), [(1, Code::Accepted(2))]);
}

#[test]
fn a_new_store_knows_no_old_id() {
    let (old, new, ports) = (Root::new("old"), Root::new("new-dir"), Ports::default());
    let store = old.open();
    let mut first = taker(&store, &ports);
    take(&mut first, 1);

    fs::remove_dir_all(&new.0).unwrap();
    fs::create_dir(&new.0).unwrap();
    create(&new.0, [8; 16]).unwrap();
    let second = new.open();
    let mut taker = Taker::new(&second, &NoKeys, &ports.daily, &ports.checks);
    let Ok(hello) = taker.connected() else {
        panic!("a fault");
    };
    assert_eq!((hello.store, hello.accepted), ([8; 16], 0));
    assert_eq!(say(&mut taker, &submit(1)), [(1, Code::KeyExpired)]);
}

#[test]
fn accepted_carries_what_commit_was_given() {
    let (root, ports) = (Root::new("taken"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    ports.checks.verdict.set(Verdict::Fits(7));
    say(&mut taker, &submit(1));
    let handled = handled_at(&mut taker, &piece(b"sealed"), NOW + 5);
    assert_eq!(seen(&handled.say), [(1, Code::Accepted(1))]);
    let Some(message) = handled.accepted else {
        panic!("nothing taken");
    };
    assert_eq!(message.id, id(1));
    assert_eq!(
        (
            message.number,
            message.recipients,
            message.key_ends,
            message.accepted
        ),
        (1, 7, NOW + 86_400, NOW + 5)
    );
    assert!(
        store
            .accepted()
            .is_ok_and(|all| all == [(NOW + 5, id(1).account, 7)])
    );
}

/// Looks at the store while the body is judged, and can put a file in the way of the parcel.
struct Looks<'s> {
    store: &'s Store,
    in_the_way: Option<&'s Root>,
    saw: Cell<Option<Answer>>,
}

impl Checks for Looks<'_> {
    fn judge(&self, submit: &store::Submit, _: Parcel<'_>, _: u64) -> Judged {
        self.saw.set(self.store.answer(&submit.id).ok());
        if let Some(root) = self.in_the_way {
            for entry in fs::read_dir(root.0.join("tmp")).unwrap() {
                let name = entry.unwrap().file_name();
                fs::write(root.0.join("ready").join(name), b"in the way").unwrap();
            }
        }
        Judged::Fits { recipients: 1 }
    }
}

#[test]
fn accepted_is_said_only_after_commit_returned() {
    let (root, ports) = (Root::new("only-after"), Ports::default());
    let store = root.open();
    let looks = Looks {
        store: &store,
        in_the_way: None,
        saw: Cell::new(None),
    };
    let mut taker = Taker::new(&store, &KEYS, &ports.daily, &looks);
    assert_eq!(take(&mut taker, 1), [(1, Code::Accepted(1))]);
    assert_eq!(looks.saw.get(), Some(Answer::Unknown));

    // `commit` refuses no recipient at all.
    let mut taker = self::taker(&store, &ports);
    ports.checks.verdict.set(Verdict::Fits(0));
    say(&mut taker, &submit(2));
    let handled = handled(&mut taker, &piece(b"sealed"));
    assert_eq!(seen(&handled.say), [(2, Code::Later(600))]);
    assert!(handled.accepted.is_none());
    assert!(
        store
            .answer(&id(2))
            .is_ok_and(|answer| answer == Answer::Unknown)
    );
    assert_eq!(root.files("tmp"), 0);
}

#[test]
fn a_commit_that_stops_the_store_is_later_and_stopped() {
    let (root, ports) = (Root::new("commit-stops"), Ports::default());
    let store = root.open();
    let looks = Looks {
        store: &store,
        in_the_way: Some(&root),
        saw: Cell::new(None),
    };
    let mut taker = Taker::new(&store, &KEYS, &ports.daily, &looks);
    say(&mut taker, &submit(1));
    assert_eq!(
        stopped(taker.handle(&piece(b"sealed"), NOW)),
        [(1, Code::Later(600))]
    );
}

#[test]
fn a_repeat_of_an_accepted_submit_gets_the_same_number_and_no_send() {
    let (root, ports) = (Root::new("repeat"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    take(&mut taker, 1);
    take(&mut taker, 2);
    assert_eq!(
        say(&mut taker, &submit_of(id(1), 9, 1)),
        [(1, Code::Accepted(1))]
    );
    // Its pieces, which may be under way, are dropped.
    assert_eq!(say(&mut taker, &piece(b"sealed")), []);
    assert_eq!(ports.checks.judged.borrow().len(), 2);
}

#[test]
fn a_refusal_leaves_no_trace() {
    let (root, ports) = (Root::new("no-trace"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    for verdict in [Verdict::Refused(20), Verdict::Hold(NOW + 9)] {
        ports.checks.verdict.set(verdict);
        for _ in 0..2 {
            take(&mut taker, 1);
        }
    }
    say(&mut taker, &submit(1));
    say(&mut taker, &VaultToEdge::SubmitStop);
    assert!(
        store
            .answer(&id(1))
            .is_ok_and(|answer| answer == Answer::Unknown)
    );
    assert_eq!((root.files("tmp"), root.files("ready")), (0, 0));
    assert_eq!(ports.checks.judged.borrow().len(), 4);
}

#[test]
fn a_hold_one_second_ahead_is_not_yet_1_and_is_taken_once_later() {
    let (root, ports) = (Root::new("hold"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    ports.checks.verdict.set(Verdict::Hold(NOW + 1));
    assert_eq!(take(&mut taker, 1), [(1, Code::NotYet(1))]);
    say(&mut taker, &submit(1));
    let later = handled_at(&mut taker, &piece(b"sealed"), NOW + 1);
    assert_eq!(seen(&later.say), [(1, Code::Accepted(1))]);
    assert_eq!(say(&mut taker, &submit(1)), [(1, Code::Accepted(1))]);
}

#[test]
fn a_new_submit_drops_the_open_body() {
    let (root, ports) = (Root::new("new-submit"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    say(&mut taker, &submit(1));
    say(&mut taker, &piece(b"one"));
    assert_eq!(say(&mut taker, &submit(2)), [(2, Code::Send(1))]);
    assert_eq!(say(&mut taker, &piece(b"second")), [(2, Code::Accepted(1))]);
    assert_eq!(*ports.checks.judged.borrow(), [b"second".to_vec()]);
    // Row 4 drops it too: the pieces that follow are of no submission.
    say(&mut taker, &submit(3));
    ports.daily.wait.set(Some(1));
    say(&mut taker, &submit(4));
    assert_eq!(say(&mut taker, &piece(b"sealed")), []);
    assert_eq!(root.files("tmp"), 0);
}

#[test]
fn a_stop_drops_it_and_says_nothing() {
    let (root, ports) = (Root::new("stop-frame"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    say(&mut taker, &submit(1));
    say(&mut taker, &piece(b"sea"));
    assert_eq!(say(&mut taker, &VaultToEdge::SubmitStop), []);
    assert_eq!(root.files("tmp"), 0);
    assert_eq!(say(&mut taker, &piece(b"led")), []);
}

#[test]
fn pieces_without_an_open_body_are_dropped_and_the_next_submit_works() {
    let (root, ports) = (Root::new("no-body"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    assert_eq!(say(&mut taker, &piece(b"stray")), []);
    assert_eq!(say(&mut taker, &VaultToEdge::SubmitStop), []);
    assert_eq!(take(&mut taker, 1), [(1, Code::Accepted(1))]);
    assert_eq!(say(&mut taker, &piece(b"more than was due")), []);
}

#[test]
fn a_piece_too_many_is_a_fault_of_the_pipe() {
    let (root, ports) = (Root::new("too-many"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    say(&mut taker, &submit(1));
    say(&mut taker, &piece(b"sea"));
    assert!(is_pipe(&taker.handle(&piece(b"led!"), NOW)));
    assert_eq!(root.files("tmp"), 0);
    assert!(ports.checks.judged.borrow().is_empty());
}

#[test]
fn a_frame_that_the_spool_does_not_pass_is_a_fault_of_the_pipe() {
    let (root, ports) = (Root::new("other-frame"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    let account = Uuid([1; 16]);
    let delivery_id = [2; 16];
    let nack = Nack {
        delivery_id,
        account,
        retry_after_s: 1,
        code: 1,
    };
    for frame in [
        VaultToEdge::Pong,
        VaultToEdge::Welcome(Welcome { proto: 1 }),
        VaultToEdge::Ack(Ack {
            delivery_id,
            account,
        }),
        VaultToEdge::Nack(nack),
        VaultToEdge::Directory(Directory { signed: b"" }),
        VaultToEdge::DeviceList(inkfold_evp::DeviceList { signed: &[0; 247] }),
        VaultToEdge::KeyBundle(KeyBundle { signed: b"" }),
    ] {
        assert!(is_pipe(&taker.handle(&frame, NOW)));
    }
}

#[test]
fn stopped_after_each_frame() {
    let (root, ports) = (Root::new("after-each"), Ports::default());
    let frames = [submit(1), piece(b"sea"), piece(b"led")];
    for stop_after in 1..=frames.len() {
        {
            let store = root.open();
            let mut taker = taker(&store, &ports);
            for frame in &frames[..stop_after] {
                say(&mut taker, frame);
            }
        }
        let store = root.open();
        let expected = if stop_after < frames.len() {
            Answer::Unknown
        } else {
            Answer::Accepted(1)
        };
        assert!(store.answer(&id(1)).is_ok_and(|answer| answer == expected));
        assert_eq!(root.files("tmp"), 0);
    }
    let store = root.open();
    let mut taker = taker(&store, &ports);
    assert_eq!(say(&mut taker, &submit(1)), [(1, Code::Accepted(1))]);
}

#[test]
fn a_new_connection_says_one_fresh_out_store_and_then_every_code_without_an_out_done() {
    let (root, ports) = (Root::new("connected"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    let hello = |taker: &mut Taker<'_>| {
        let Ok(hello) = taker.connected() else {
            panic!("a fault");
        };
        (hello.store, hello.accepted)
    };
    assert_eq!(hello(&mut taker), ([7; 16], 0));
    for n in 1..=3 {
        take(&mut taker, n);
    }
    end(&store, id(1), End::Delivered);
    end(&store, id(2), End::Lost);
    let both = [(1, Code::Delivered), (2, Code::Lost)];
    assert_eq!(finals(&mut taker, NOW), both);
    assert_eq!(finals(&mut taker, NOW), []);
    say(&mut taker, &submit(4));
    assert_eq!(hello(&mut taker), ([7; 16], 3));
    assert_eq!(root.files("tmp"), 0);
    assert_eq!(finals(&mut taker, NOW), both);
}

#[test]
fn the_out_store_is_not_below_an_accepted_said_before() {
    let (root, ports) = (Root::new("not-below"), Ports::default());
    {
        let store = root.open();
        let mut taker = taker(&store, &ports);
        take(&mut taker, 1);
        assert_eq!(take(&mut taker, 2), [(2, Code::Accepted(2))]);
        assert!(taker.connected().is_ok_and(|hello| hello.accepted == 2));
    }
    let store = root.open();
    let mut taker = taker(&store, &ports);
    assert!(taker.connected().is_ok_and(|hello| hello.accepted == 2));
}

/// `count` submissions, all ended.
fn ended(store: &Store, taker: &mut Taker<'_>, count: u8) {
    for n in 1..=count {
        take(taker, n);
        end(store, id(n), End::Delivered);
    }
}

fn numbers(say: &[(u8, Code)]) -> BTreeSet<u8> {
    say.iter().map(|(n, _)| *n).collect()
}

#[test]
fn the_65th_code_waits_for_an_out_done() {
    let (root, ports) = (Root::new("sixty-five"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    ended(&store, &mut taker, 66);
    let first = finals(&mut taker, NOW);
    assert_eq!(numbers(&first), (1..=64).collect());
    assert_eq!(first.len(), 64);
    assert_eq!(finals(&mut taker, NOW), []);
    // A code that row 1 says is said, but takes no place beyond the 64.
    assert_eq!(say(&mut taker, &submit(66)), [(66, Code::Delivered)]);
    say(&mut taker, &done(3));
    assert_eq!(finals(&mut taker, NOW), [(65, Code::Delivered)]);
    say(&mut taker, &done(4));
    assert_eq!(finals(&mut taker, NOW), [(66, Code::Delivered)]);
    // Said again: the 64 that wait, and no more.
    assert_eq!(finals(&mut taker, NOW + AGAIN).len(), 64);
}

#[test]
fn a_code_is_said_again_at_3600_s_and_not_at_3599() {
    let (root, ports) = (Root::new("again"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    ended(&store, &mut taker, 1);
    let one = [(1, Code::Delivered)];
    assert_eq!(finals(&mut taker, NOW), one);
    assert_eq!(finals(&mut taker, NOW + 3_599), []);
    assert_eq!(finals(&mut taker, NOW + 3_600), one);
    assert_eq!(finals(&mut taker, NOW + 7_199), []);
    assert_eq!(finals(&mut taker, NOW + 7_200), one);
    // Row 1 says it too, and the hour counts from then.
    assert_eq!(
        seen(&handled_at(&mut taker, &submit(1), NOW + 8_000).say),
        one
    );
    assert_eq!(finals(&mut taker, NOW + 11_599), []);
    assert_eq!(finals(&mut taker, NOW + 11_600), one);
}

#[test]
fn a_repeat_of_a_confirmed_submit_takes_no_place_among_the_64() {
    let (root, ports) = (Root::new("confirmed-repeat"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    ended(&store, &mut taker, 65);
    for n in 1..=64 {
        say(&mut taker, &done(n));
        assert_eq!(say(&mut taker, &submit(n)), [(n, Code::Delivered)]);
    }
    assert_eq!(finals(&mut taker, NOW), [(65, Code::Delivered)]);
}

#[test]
fn after_its_out_done_a_code_is_never_said_again() {
    let (root, ports) = (Root::new("out-done"), Ports::default());
    {
        let store = root.open();
        let mut taker = taker(&store, &ports);
        ended(&store, &mut taker, 1);
        assert_eq!(finals(&mut taker, NOW).len(), 1);
        assert_eq!(say(&mut taker, &done(1)), []);
        assert_eq!(finals(&mut taker, NOW + AGAIN), []);
        assert!(taker.connected().is_ok());
        assert_eq!(finals(&mut taker, NOW + AGAIN), []);
    }
    let store = root.open();
    let mut taker = taker(&store, &ports);
    assert_eq!(finals(&mut taker, NOW + AGAIN), []);
}

#[test]
fn an_out_done_for_an_unknown_id_changes_nothing() {
    let (root, ports) = (Root::new("unknown-done"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    assert_eq!(say(&mut taker, &done(9)), []);
    // One that has not ended.
    take(&mut taker, 1);
    assert_eq!(say(&mut taker, &done(1)), []);
    end(&store, id(1), End::Delivered);
    assert_eq!(finals(&mut taker, NOW), [(1, Code::Delivered)]);
}

#[test]
fn a_second_out_done_changes_nothing() {
    let (root, ports) = (Root::new("second-done"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    ended(&store, &mut taker, 1);
    assert_eq!(say(&mut taker, &done(1)), []);
    assert_eq!(say(&mut taker, &done(1)), []);
    assert_eq!(say(&mut taker, &submit(1)), [(1, Code::Delivered)]);
}

#[test]
fn no_keys_expires_everything() {
    let (root, ports) = (Root::new("no-keys"), Ports::default());
    let store = root.open();
    let mut taker = Taker::new(&store, &NoKeys, &ports.daily, &ports.checks);
    assert!(NoKeys.ends(&[1; 32]).is_none());
    for key in [0, 1, u8::MAX] {
        assert_eq!(
            say(&mut taker, &submit_of(id(1), 1, key)),
            [(1, Code::KeyExpired)]
        );
    }
}

#[test]
fn no_checks_refuses_everything_with_16() {
    let (root, ports) = (Root::new("no-checks"), Ports::default());
    let store = root.open();
    let mut taker = Taker::new(&store, &KEYS, &ports.daily, &NoChecks);
    assert_eq!(take(&mut taker, 1), [(1, Code::Refused(16))]);
    assert_eq!((root.files("tmp"), root.files("ready")), (0, 0));
}

/// Builds only while `$type` has neither trait: with one, the trait below is there twice and the name is ambiguous.
macro_rules! has_no_text {
    ($($type:ty),*) => {$({
        trait Text<A> {
            fn none() {}
        }
        impl<T: ?Sized> Text<()> for T {}
        struct Shows;
        impl<T: ?Sized + Debug> Text<Shows> for T {}
        struct Says;
        impl<T: ?Sized + Display> Text<Says> for T {}
        <$type as Text<_>>::none();
    })*};
}

#[test]
fn inv_7_no_text_of_this_module_has_an_id() {
    has_no_text!(
        Judged,
        Refusal,
        NoKeys,
        NoChecks,
        Handled,
        Taken,
        Fault,
        Open<'static>,
        Taker<'static>
    );
}

#[test]
fn the_head_has_the_key_id_and_the_size_of_the_frame() {
    let (root, ports) = (Root::new("head"), Ports::default());
    {
        let store = root.open();
        take(&mut taker(&store, &ports), 1);
    }
    let (_, found) = Store::open(&root.0, LIMITS, NOW).unwrap();
    assert_eq!(found.waiting[0].head.key_id, [1; 32]);
    assert_eq!(found.waiting[0].head.size, SIZE);
}

/// Keeps the `Submit` that it was given.
struct Sees(Cell<Option<store::Submit>>);

impl Checks for Sees {
    fn judge(&self, submit: &store::Submit, _: Parcel<'_>, _: u64) -> Judged {
        self.0.set(Some(*submit));
        Judged::Refused(Refusal::UNREADABLE)
    }
}

#[test]
fn judge_gets_the_submit_of_the_frame() {
    let (root, ports) = (Root::new("sees"), Ports::default());
    let store = root.open();
    let sees = Sees(Cell::new(None));
    take(&mut Taker::new(&store, &KEYS, &ports.daily, &sees), 1);
    let want = store::Submit {
        id: id(1),
        key_id: [1; 32],
        size: SIZE,
    };
    assert!(sees.0.get() == Some(want));
}

#[test]
fn a_repeat_is_said_before_a_new_code() {
    let (root, ports) = (Root::new("order"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    take(&mut taker, 1);
    take(&mut taker, 2);
    end(&store, id(2), End::Delivered);
    assert_eq!(finals(&mut taker, NOW), [(2, Code::Delivered)]);
    end(&store, id(1), End::Lost);
    let both = [(2, Code::Delivered), (1, Code::Lost)];
    assert_eq!(finals(&mut taker, NOW + AGAIN), both);
}

#[test]
fn a_parcel_that_cannot_be_read_back_is_later() {
    let (root, ports) = (Root::new("parcel"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    say(&mut taker, &submit(1));
    say(&mut taker, &piece(b"sea"));
    for entry in fs::read_dir(root.0.join("tmp")).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    assert_eq!(say(&mut taker, &piece(b"led")), [(1, Code::Later(600))]);
    assert!(ports.checks.judged.borrow().is_empty());
    assert_eq!(say(&mut taker, &submit(1)), [(1, Code::Send(1))]);
}

/// Breaks the rule of `NotYet`: its hold is `self.0` seconds before now.
struct Early(u64);

impl Checks for Early {
    fn judge(&self, _: &store::Submit, _: Parcel<'_>, now: u64) -> Judged {
        Judged::NotYet(now - self.0)
    }
}

#[test]
fn a_hold_at_or_before_now_is_not_yet_0() {
    let (root, ports) = (Root::new("early"), Ports::default());
    let store = root.open();
    for before in [0, 1] {
        let early = Early(before);
        let mut taker = Taker::new(&store, &KEYS, &ports.daily, &early);
        assert_eq!(take(&mut taker, 1), [(1, Code::NotYet(0))]);
    }
}

#[test]
fn a_last_piece_of_one_byte_ends_the_body() {
    let (root, ports) = (Root::new("one-byte"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    say(&mut taker, &submit(1));
    assert_eq!(say(&mut taker, &piece(b"seale")), []);
    assert_eq!(say(&mut taker, &piece(b"d")), [(1, Code::Accepted(1))]);
}

#[test]
fn a_body_that_cannot_be_judged_now_is_later_and_leaves_no_trace() {
    let (root, ports) = (Root::new("judge-later"), Ports::default());
    let store = root.open();
    let mut taker = taker(&store, &ports);
    ports.checks.verdict.set(Verdict::Later);
    for _ in 0..2 {
        assert_eq!(take(&mut taker, 1), [(1, Code::Later(600))]);
        assert!(
            store
                .answer(&id(1))
                .is_ok_and(|answer| answer == Answer::Unknown)
        );
        assert_eq!((root.files("tmp"), root.files("ready")), (0, 0));
    }
    assert_eq!(ports.checks.judged.borrow().len(), 2);
}
