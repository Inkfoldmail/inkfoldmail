//! *Insert a delivery*, on real files and on both sources.

use std::io::{self, ErrorKind, Read};
use std::num::NonZeroUsize;
use std::process::Output;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use proptest::prelude::*;

use super::super::Step;
use super::super::create::Created;
use super::super::email::{EmailPatch, EmailRefused, EmailSet, Emails, Filter};
use super::super::insert::{Delivery, Inserted, LARGEST_PKESK_AND_ENVELOPE, Role};
use super::super::limit::LimitSet;
use super::super::mailbox::{MailboxPatch, MailboxRefused, MailboxSet, Mailboxes, NewMailbox};
use super::super::read::ItemType;
use super::super::set::{Edit, SetDone};
use super::super::sweep::Sweeping;
use super::*;
use crate::blobs::model::{ModelDisk, Trouble};
use crate::blobs::{BlobStore, FsBlobStore};
use crate::names::AccountPaths;
use crate::{BlobId, Budget, PushHandles};

#[path = "insert/blob.rs"]
mod blob;
mod create;
// The path because `check-layers` looks for a module of a file in `tests/` beside that file, and would take this
// one for product code.
#[path = "insert/doors.rs"]
mod doors;
#[path = "insert/email.rs"]
mod email;
#[path = "insert/keys.rs"]
mod keys;
mod limit;
#[path = "insert/mailbox.rs"]
mod mailbox;
#[path = "insert/outbound.rs"]
mod outbound;
#[path = "insert/push.rs"]
mod push;
mod submission;
mod sweep;

const HOUR: Duration = Duration::from_hours(1);
const MARKER: &str = "xyzzy-marker";
/// 12 + 21 + 39 bytes.
const SMALL: usize = 72;
const PKESK: &[u8] = b"xyzzy-marker";
const ENVELOPE: &[u8] = b"xyzzy-marker-envelope";
const ROUTING: &[u8] = b"xyzzy-marker-routing-of-39-bytes-------";
/// An error that no step of its own gives.
const BROKEN: StoreError = StoreError::Database(10);

/// What `quota.used_bytes` has to be: mail, uploads and submissions.
const CHARGED: &str = "(SELECT coalesce(sum(size_bytes),0) FROM email)
    + (SELECT coalesce(sum(size),0) FROM upload)
    + (SELECT coalesce(sum(size_bytes),0) FROM submission)";

/// The step of an insert into a settled account, in their order.
const STEPS: [Step; 14] = [
    Step::Ask,
    Step::WriteBlob,
    Step::NameBlob,
    Step::Begin,
    Step::Begun,
    Step::Email,
    Step::Link,
    Step::State,
    Step::Log,
    Step::Charge,
    Step::Remember,
    Step::FindBlob,
    Step::Commit,
    Step::Committed,
];

/// Runs a test on `OneAtATime` (0) and on `KeepsOpen` (1), beside each other.
fn on_both(test: impl Fn(&Data, usize) + Sync) {
    thread::scope(|scope| {
        for source in 0..2 {
            let test = &test;
            scope.spawn(move || test(&account(1_000_000), source));
        }
    });
}

/// An account with its two mailboxes, which take their ids and changes as every new item does.
fn account(limit: i64) -> Data {
    let data = Data::new();
    data.empty().stores()[0].make_tables(ALICE, limit).unwrap();
    data.sql(
        "INSERT INTO mailbox(id, role, enc_name) VALUES(1,'inbox',x'01'),(2,'junk',x'02');
         INSERT INTO changelog VALUES(1,1,1,1),(1,2,2,1);
         UPDATE state SET last_change=2 WHERE type=1;",
    );
    data
}

impl Data {
    fn sql(&self, sql: &str) {
        self.connection().execute_batch(sql).unwrap();
    }

    fn on(&self, source: usize) -> AccountStore {
        self.stores().into_iter().nth(source).unwrap()
    }

    /// A store on connections that went through `sql`.
    fn spoiled(&self, source: usize, sql: &'static str) -> AccountStore {
        let data = self.0.clone();
        match source {
            0 => self.store(Spoiled(OneAtATime { data }, sql)),
            _ => self.store(Spoiled(KeepsOpen::new(data), sql)),
        }
    }

    /// A store that says busy after a moment and not after 5 s.
    fn hasty(&self, source: usize) -> AccountStore {
        self.spoiled(source, "PRAGMA busy_timeout=20")
    }

    /// A connection inside a read transaction on rows that stand in the log, so that no checkpoint can empty it.
    fn blocker(&self) -> Connection {
        let conn = self.connection();
        conn.execute_batch("UPDATE mailbox SET sort=sort+1; BEGIN; SELECT * FROM mailbox;")
            .unwrap();
        conn
    }

    /// The names of the committed blobs, and the number of temporary files.
    fn files(&self) -> (Vec<String>, usize) {
        let paths = AccountPaths::new(&self.0, ALICE);
        let (mut blobs, mut temporary) = (Vec::new(), 0);
        let mut open = vec![paths.blobs];
        while let Some(directory) = open.pop() {
            for entry in fs::read_dir(directory).into_iter().flatten() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    open.push(path);
                } else if path.starts_with(&paths.tmp) {
                    temporary += 1;
                } else {
                    blobs.push(path.file_name().unwrap().to_str().unwrap().to_owned());
                }
            }
        }
        blobs.sort();
        (blobs, temporary)
    }

    /// Checks that everything in the account belongs together, and returns how many messages there are.
    /// `all_blobs`: also that there is no blob without a row.
    fn check(&self, all_blobs: bool) -> usize {
        let conn = self.connection();
        assert_eq!(state(&conn).2, "ok");
        let one = |sql: &str| text(&conn, sql);
        assert_eq!(
            one("SELECT count(*) FROM pragma_foreign_key_check"),
            "0",
            "a foreign key"
        );
        let messages = one("SELECT count(*) FROM email");
        // One link, one entry and one id for each message, and what it is charged.
        for sql in [
            "SELECT count(*) FROM email JOIN email_mailbox ON email_id=id",
            "SELECT count(*) FROM email_mailbox",
            "SELECT count(*) FROM email WHERE id=created_change",
            "SELECT count(*) FROM email JOIN changelog ON type=2 AND change_id=id AND item_id=id AND op=1",
            "SELECT count(*) FROM changelog WHERE type=2",
            "SELECT count(DISTINCT change_id) FROM changelog WHERE type=2",
            "SELECT coalesce(max(change_id),0) FROM changelog WHERE type=2",
            "SELECT last_change FROM state WHERE type=2",
            "SELECT count(*) FROM ingest_dedupe",
        ] {
            assert_eq!(one(sql), messages, "{sql}");
        }
        assert_eq!(one("SELECT used_bytes FROM quota"), one(CHARGED));
        let mut statement = conn
            .prepare("SELECT lower(hex(blob_id)), size_bytes FROM email ORDER BY 1")
            .unwrap();
        let named: Vec<(String, i64)> = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let (blobs, _) = self.files();
        for (name, size) in &named {
            assert!(blobs.contains(name), "a message without its body");
            let id = crate::names::blob_id(name.as_ref()).unwrap();
            let file = AccountPaths::new(&self.0, ALICE).blob(id).file;
            let length = fs::metadata(file).unwrap().len() + SMALL as u64;
            assert_eq!(i64::try_from(length).unwrap(), *size);
        }
        if all_blobs {
            let sent =
                one("(SELECT count(*) FROM upload) + (SELECT count(blob_id) FROM submission)");
            let sent: usize = sent.parse().unwrap();
            assert_eq!(blobs.len(), named.len() + sent, "a blob without a row");
        }
        named.len()
    }

    /// The body of the only message.
    fn body(&self) -> Vec<u8> {
        let (blobs, _) = self.files();
        assert_eq!(blobs.len(), 1);
        let id = crate::names::blob_id(blobs[0].as_ref()).unwrap();
        fs::read(AccountPaths::new(&self.0, ALICE).blob(id).file).unwrap()
    }
}

/// Two hours from now, when everything that is there is old enough.
fn later() -> SystemTime {
    SystemTime::now() + 2 * HOUR
}

fn sweep(store: &AccountStore) -> Sweeping {
    store.sweep(ALICE, later())
}

fn done(deleted: u64) -> Sweeping {
    Sweeping::Done {
        deleted,
        strange: 0,
    }
}

fn most(max: usize) -> NonZeroUsize {
    NonZeroUsize::new(max).unwrap()
}

/// A `/set` of mailboxes without an entry.
const NOTHING: MailboxSet<'_> = MailboxSet {
    if_in_state: None,
    create: &[],
    update: &[],
    destroy: &[],
    most: 256,
};

/// Another id for each call, in every process.
#[expect(
    clippy::unnecessary_wraps,
    reason = "a source of random bytes can fail"
)]
fn random() -> Option<[u8; 16]> {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut id = [0; 16];
    id[..4].copy_from_slice(&n.wrapping_mul(0x9e37_79b9).to_be_bytes());
    id[4..8].copy_from_slice(&std::process::id().to_be_bytes());
    Some(id)
}

#[derive(Clone)]
struct Mail {
    to: AccountUuid,
    id: [u8; 16],
    role: Role,
    announced: u64,
    budget: usize,
    now: SystemTime,
}

fn mail(id: u8, body: &[u8]) -> Mail {
    Mail {
        to: ALICE,
        id: [id; 16],
        role: Role::Inbox,
        announced: body.len() as u64,
        budget: usize::MAX,
        now: SystemTime::now(),
    }
}

impl Mail {
    fn send(&self, store: &AccountStore, body: &mut dyn Read) -> Inserted {
        self.send_as(store, body, &random)
    }

    fn send_as(
        &self,
        store: &AccountStore,
        body: &mut dyn Read,
        random: &dyn Fn() -> Option<[u8; 16]>,
    ) -> Inserted {
        let mut budget = Budget::new(self.budget);
        store.insert(self.to, self.delivery(body, &mut budget), random)
    }

    fn delivery<'a>(&self, body: &'a mut dyn Read, budget: &'a mut Budget) -> Delivery<'a> {
        Delivery {
            id: self.id,
            routing: ROUTING,
            pkesk: PKESK,
            envelope: ENVELOPE,
            edge_sig: [0xe5; 64],
            seal_epoch: 7,
            received_hour: 494_112,
            size_bucket: 3,
            mailbox: self.role,
            body_length: self.announced,
            body,
            budget,
            now: self.now,
        }
    }

    /// Sends it with a body that must not be asked for.
    fn send_unread(&self, store: &AccountStore) -> Inserted {
        self.send(store, &mut Unread)
    }
}

fn send(store: &AccountStore, id: u8, mut body: &[u8]) -> Inserted {
    mail(id, body).send(store, &mut body)
}

struct Unread;

impl Read for Unread {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("the body was read");
    }
}

/// Everything that a store was about to do.
type Seen = Arc<Mutex<Vec<Step>>>;

/// Notes every step and does `act` at it.
fn hook(
    store: &mut AccountStore,
    act: impl Fn(Step, Option<&Connection>) -> Result<(), StoreError> + Send + Sync + 'static,
) -> Seen {
    let seen = Seen::default();
    let steps = Arc::clone(&seen);
    store.hook = Some(Box::new(move |step, conn| {
        steps.lock().unwrap().push(step);
        act(step, conn)
    }));
    seen
}

fn take(seen: &Seen) -> Vec<Step> {
    std::mem::take(&mut seen.lock().unwrap())
}

/// Fails at each of these steps, once.
fn fail_at(store: &mut AccountStore, steps: &[Step], error: StoreError) -> Seen {
    let left = Mutex::new(steps.to_vec());
    hook(store, move |step, _| {
        let mut left = left.lock().unwrap();
        match left.iter().position(|at| *at == step) {
            Some(at) => {
                left.remove(at);
                Err(error)
            }
            None => Ok(()),
        }
    })
}

/// Does `act` the first time that `at` comes, in place of another process or thread.
fn meanwhile(store: &mut AccountStore, at: Step, act: impl Fn() + Send + Sync + 'static) {
    let done = AtomicBool::new(false);
    hook(store, move |step, _| {
        if step == at && !done.swap(true, Ordering::Relaxed) {
            act();
        }
        Ok(())
    });
}

/// This test in a new process, with `value` for it to work on.
fn child(test: &str, value: &str) -> Output {
    command(test, value).output().unwrap()
}

fn command(test: &str, value: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([&format!("database::tests::insert::{test}"), "--exact"])
        .env(CHILD, value);
    command
}

/// What a parent gave its child: some numbers, and the directory, which the child does not remove.
fn given<const N: usize>() -> Option<([usize; N], std::mem::ManuallyDrop<Data>)> {
    let value = std::env::var(CHILD).ok()?;
    let mut parts = value.splitn(N + 1, ':');
    let numbers = std::array::from_fn(|_| parts.next().unwrap().parse().unwrap());
    let data = Data(parts.next().unwrap().into());
    Some((numbers, std::mem::ManuallyDrop::new(data)))
}

#[test]
fn a_delivery_is_stored_as_the_contract_says() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let seen = hook(&mut store, |_, _| Ok(()));
        let first = Mail {
            now: SystemTime::UNIX_EPOCH + 494_113 * HOUR - Duration::from_nanos(1),
            ..mail(0xd1, b"body")
        };
        assert_eq!(
            first.send(&store, &mut &b"body"[..]),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(take(&seen)[0], Step::Checkpoint);
        let second = Mail {
            role: Role::Junk,
            now: SystemTime::UNIX_EPOCH - HOUR,
            ..mail(0xd2, b"")
        };
        assert_eq!(
            second.send(&store, &mut io::empty()),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(take(&seen), STEPS);
        assert_eq!(data.check(true), 2);

        let conn = data.connection();
        let row = |n: i64| {
            let sql = "concat_ws('|', id, typeof(blob_id), length(blob_id), typeof(pkesk), CAST(pkesk AS TEXT),
                 CAST(envelope AS TEXT), CAST(routing AS TEXT), received_hour, size_bucket, size_bytes, typeof(size_bytes),
                 typeof(thread_hint), typeof(edge_sig), hex(edge_sig)=replace(hex(zeroblob(64)),'00','E5'), seal_epoch, created_change)";
            text(&conn, &format!("SELECT {sql} FROM email WHERE id={n}"))
        };
        let middle = "blob|16|blob|xyzzy-marker|xyzzy-marker-envelope|xyzzy-marker-routing-of-39-bytes-------|494112|3";
        let end = "integer|null|blob|1|7";
        assert_eq!(row(1), format!("1|{middle}|76|{end}|1"));
        assert_eq!(row(2), format!("2|{middle}|72|{end}|2"));
        let ids = "SELECT group_concat(concat_ws('|', typeof(delivery_id), hex(delivery_id), at), ' ') FROM ingest_dedupe";
        let (one, two) = ("D1".repeat(16), "D2".repeat(16));
        assert_eq!(text(&conn, ids), format!("blob|{one}|494112 blob|{two}|0"));
        let links =
            "SELECT group_concat(concat_ws('|', email_id, mailbox_id), ' ') FROM email_mailbox";
        assert_eq!(text(&conn, links), "1|1 2|2");
        assert_eq!(text(&conn, "SELECT used_bytes FROM quota"), "148");
        assert_eq!(
            text(&conn, "SELECT min_retained FROM state WHERE type=2"),
            "0"
        );
        assert_eq!(
            text(&conn, "SELECT count(*) FROM changelog WHERE type=1"),
            "2"
        );
    });
}

#[test]
fn empty_fields_are_empty_and_not_null() {
    let data = account(100);
    let delivery = Delivery {
        id: [1; 16],
        routing: b"",
        pkesk: b"",
        envelope: b"",
        edge_sig: [0; 64],
        seal_epoch: u32::MAX,
        received_hour: u32::MAX,
        size_bucket: u8::MAX,
        mailbox: Role::Inbox,
        body_length: 0,
        body: &mut io::empty(),
        budget: &mut Budget::new(0),
        now: SystemTime::now(),
    };
    let stored = data.on(0).insert(ALICE, delivery, &random);
    assert_eq!(stored, Inserted::Committed(PushHandles::default()));
    let sql = "SELECT concat_ws('|', typeof(pkesk), typeof(envelope), typeof(routing), received_hour, size_bucket, size_bytes, seal_epoch) FROM email";
    assert_eq!(
        text(&data.connection(), sql),
        "blob|blob|blob|4294967295|255|0|4294967295"
    );
}

#[test]
fn fr_2_the_same_delivery_is_stored_once() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(
            send(&store, 1, b"first"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(send(&store, 1, b"first"), Inserted::StoredAlready);
        assert_eq!(send(&store, 1, b"second"), Inserted::StoredAlready);
        // After a restart, on a full quota, without a mailbox and with a full disk for the blobs.
        drop(store);
        data.sql("UPDATE quota SET limit_bytes=used_bytes");
        data.sql("UPDATE mailbox SET role=NULL");
        let mut store = data.on(source);
        let disk = ModelDisk::new(&AccountPaths::new(&data.0, ALICE).account);
        disk.restart(Trouble::StopAt(0));
        store.blobs = FsBlobStore::on(data.0.clone(), disk);
        let again = mail(1, &[b'x'; 5_000]);
        assert_eq!(again.send_unread(&store), Inserted::StoredAlready);
        assert_eq!(data.check(true), 1);
        assert_eq!(data.body(), b"first");
    });
}

/// The first reason in the order of the request is the answer, and the body is not read.
#[test]
fn a_delivery_that_must_fail_is_refused_before_its_body_is_read() {
    on_both(|data, source| {
        let store = data.on(source);
        let large = Mail {
            announced: 1_000_000,
            ..mail(1, b"")
        };
        assert_eq!(large.send_unread(&store), Inserted::OverQuota);
        for announced in [i64::MAX as u64, u64::MAX] {
            let huge = Mail {
                announced,
                ..mail(1, b"")
            };
            assert_eq!(huge.send_unread(&store), Inserted::OverQuota);
        }
        data.sql("UPDATE mailbox SET role='other' WHERE role='inbox'");
        assert_eq!(large.send_unread(&store), Inserted::NoMailbox);
        assert_eq!(data.files(), (vec![], 0));
        assert_eq!(data.check(true), 0);
    });
}

#[test]
fn an_account_that_cannot_take_mail_is_told_apart() {
    on_both(|data, source| {
        // Nothing is done to a database that is not one of this version, a checkpoint included.
        let refused_on = |mut store, expected| {
            let seen = hook(&mut store, |_, _| Ok(()));
            assert_eq!(mail(1, b"").send_unread(&store), expected);
            assert_eq!(take(&seen), []);
        };
        let refused = |expected| refused_on(data.on(source), expected);
        for (version, expected) in [
            (0, Inserted::NotMigrated),
            (-1, Inserted::NotMigrated),
            (2, Inserted::Failed),
        ] {
            data.sql(&format!("PRAGMA user_version={version}"));
            refused(expected);
        }
        data.sql("PRAGMA user_version=1");
        let weak = data.spoiled(source, "PRAGMA synchronous=OFF");
        refused_on(weak, Inserted::Failed);
        let without = mail(1, b"").send_as(&data.on(source), &mut Unread, &|| None);
        assert_eq!(without, Inserted::Failed);
        assert_eq!(data.check(true), 0);

        fs::write(data.file(), [0; 99]).unwrap();
        refused(Inserted::NoSuchAccount);
        fs::remove_file(data.file()).unwrap();
        refused(Inserted::NoSuchAccount);
        fs::remove_dir_all(data.file().parent().unwrap()).unwrap();
        refused(Inserted::NoSuchAccount);
        assert!(!data.file().parent().unwrap().exists());
    });
}

#[test]
fn no_mailbox() {
    on_both(|data, source| {
        let mut store = data.on(source);
        data.sql("DELETE FROM mailbox WHERE role='junk'");
        let junk = Mail {
            role: Role::Junk,
            ..mail(1, b"")
        };
        assert_eq!(junk.send_unread(&store), Inserted::NoMailbox);
        // The one that is there goes away while the body arrives.
        let path = data.0.clone();
        meanwhile(&mut store, Step::Begin, move || {
            let conn = open(&path, ALICE, Access::Writer).unwrap();
            conn.execute_batch("DELETE FROM mailbox").unwrap();
        });
        assert_eq!(send(&store, 1, b"body"), Inserted::NoMailbox);
        assert_eq!(data.check(true), 0);
    });
}

#[test]
fn the_lowest_mailbox_id_wins() {
    on_both(|data, source| {
        // The contract's `mailbox_role` refuses a second inbox: without it, the order of the look-up is on its own.
        data.sql(
            "DROP INDEX mailbox_role;
             UPDATE mailbox SET id=9 WHERE role='inbox';
             INSERT INTO mailbox(id,role,enc_name) VALUES(5,'inbox',x''),(7,'inbox',x'')",
        );
        assert_eq!(
            send(&data.on(source), 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        let conn = data.connection();
        assert_eq!(text(&conn, "SELECT mailbox_id FROM email_mailbox"), "5");
    });
}

#[test]
fn the_file_refuses_a_second_inbox() {
    on_both(|data, source| {
        let sql = "INSERT INTO mailbox(id,role,enc_name) VALUES(5,'inbox',x'01')";
        let refused = data.connection().execute_batch(sql);
        let unique = StoreError::Database(2067); // SQLITE_CONSTRAINT_UNIQUE
        assert_eq!(refused.map_err(StoreError::from), Err(unique));
        assert_eq!(
            send(&data.on(source), 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        let conn = data.connection();
        assert_eq!(text(&conn, "SELECT mailbox_id FROM email_mailbox"), "1");
    });
}

#[test]
fn a_missing_quota_row_is_a_failure() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let path = data.0.clone();
        meanwhile(&mut store, Step::Begin, move || {
            let conn = open(&path, ALICE, Access::Writer).unwrap();
            conn.execute_batch("DELETE FROM quota").unwrap();
        });
        assert_eq!(send(&store, 1, b"body"), Inserted::Failed);
        assert_eq!(mail(1, b"").send_unread(&store), Inserted::Failed);
        data.sql("INSERT INTO quota VALUES(1,1000,0)");
        assert_eq!(data.check(true), 0);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
    });
}

#[test]
fn at_the_limit_it_fits_and_one_byte_more_does_not() {
    on_both(|data, source| {
        data.sql("UPDATE quota SET limit_bytes=2*76");
        let mut store = data.on(source);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(mail(2, b"body+").send_unread(&store), Inserted::OverQuota);
        // The use rises by one byte while the body arrives: only the CHECK sees it.
        let path = data.0.clone();
        let set = move |sql| {
            let conn = open(&path, ALICE, Access::Writer).unwrap();
            conn.execute_batch(sql).unwrap();
        };
        let raise = set.clone();
        meanwhile(&mut store, Step::Begin, move || {
            raise("UPDATE quota SET used_bytes=used_bytes+1");
        });
        assert_eq!(send(&store, 2, b"body"), Inserted::OverQuota);
        set("UPDATE quota SET used_bytes=used_bytes-1");
        assert_eq!(data.check(true), 1);
        assert!(store.is_settled(ALICE));
        assert_eq!(
            send(&store, 2, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(data.check(true), 2);
    });
}

/// Sends a delivery with `pkesk` and `envelope` of these lengths and a budget with room to spare. Returns the
/// result and what is left of the budget.
fn send_sealed(
    store: &AccountStore,
    mail: &Mail,
    (pkesk, envelope): (usize, usize),
    body: &mut dyn Read,
) -> (Inserted, usize) {
    let (pkesk, envelope) = (vec![1; pkesk], vec![2; envelope]);
    let mut budget = Budget::new(4 * LARGEST_PKESK_AND_ENVELOPE);
    let delivery = Delivery {
        pkesk: &pkesk,
        envelope: &envelope,
        ..mail.delivery(body, &mut budget)
    };
    let inserted = store.insert(mail.to, delivery, &random);
    (inserted, budget.remaining())
}

#[test]
fn inv_5_the_sealed_fields_at_their_most_are_taken_and_one_byte_more_is_not() {
    const MOST: usize = 1_048_576;
    assert_eq!(LARGEST_PKESK_AND_ENVELOPE, MOST);
    on_both(|data, source| {
        data.sql("UPDATE quota SET limit_bytes=100000000");
        let mut store = data.on(source);
        let seen = hook(&mut store, |_, _| Ok(()));
        let bodiless = [(MOST + 1, 0), (0, MOST + 1), (MOST, 1), (1, MOST)]
            .map(|lengths| (mail(1, b""), lengths));
        let with_a_body = (mail(1, b"body"), (MOST, 1));
        let for_junk = Mail {
            role: Role::Junk,
            ..mail(1, b"")
        };
        for (mail, lengths) in bodiless
            .into_iter()
            .chain([with_a_body, (for_junk, (MOST, 1))])
        {
            let (inserted, left) = send_sealed(&store, &mail, lengths, &mut Unread);
            assert_eq!(inserted, Inserted::OverBudget, "{lengths:?}");
            assert_eq!(left, 4 * MOST, "{lengths:?}");
            // The first call on a store settles the account before it asks.
            let mut steps = take(&seen);
            steps.retain(|step| *step != Step::Checkpoint);
            assert_eq!(steps, [Step::Ask], "{lengths:?}");
        }
        assert_eq!(data.files(), (vec![], 0));
        assert_eq!(data.check(true), 0);

        for (id, lengths) in [(1, (MOST, 0)), (2, (0, MOST)), (3, (MOST / 2, MOST / 2))] {
            let (inserted, _) = send_sealed(&store, &mail(id, b""), lengths, &mut &b""[..]);
            assert_eq!(
                inserted,
                Inserted::Committed(PushHandles::default()),
                "{lengths:?}"
            );
        }
        let stored = "SELECT count(*) || ' ' || sum(length(pkesk) + length(envelope)) FROM email";
        assert_eq!(text(&data.connection(), stored), format!("3 {}", 3 * MOST));
    });
}

/// The bound stands behind what is asked first: the order of SCR-038, decision 5, is as it was.
#[test]
fn a_delivery_over_the_bound_is_first_told_what_the_account_says() {
    on_both(|data, source| {
        let store = data.on(source);
        let over = (LARGEST_PKESK_AND_ENVELOPE, 1);
        let ended = |mail: &Mail| send_sealed(&store, mail, over, &mut Unread).0;
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(ended(&mail(1, b"")), Inserted::StoredAlready);
        // The limit of this account is below the fields.
        assert_eq!(ended(&mail(2, b"")), Inserted::OverQuota);
        let unknown = Mail {
            to: AccountUuid([9; 16]),
            ..mail(2, b"")
        };
        assert_eq!(ended(&unknown), Inserted::NoSuchAccount);
        assert_eq!(data.check(true), 1);
    });
}

/// Only the quota's `CHECK` says that the quota is full.
#[test]
fn a_check_of_another_table_is_not_the_quota() {
    on_both(|data, source| {
        data.sql(
            "CREATE TRIGGER t AFTER INSERT ON changelog BEGIN UPDATE quota SET used_bytes=-1; END",
        );
        assert_eq!(send(&data.on(source), 1, b"body"), Inserted::Failed);
        // And no other failure of the charge.
        data.sql(
            "DROP TRIGGER t;
             CREATE TRIGGER t BEFORE UPDATE ON quota BEGIN SELECT RAISE(ABORT, 'no'); END",
        );
        assert_eq!(send(&data.on(source), 1, b"body"), Inserted::Failed);
        assert_eq!(data.check(true), 0);
    });
}

/// The order of SCR-038, "The transaction of step 2": what each step finds of the message.
#[test]
fn the_rows_are_written_in_the_order_of_the_request() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let found = Arc::new(Mutex::new(Vec::new()));
        let rows = Arc::clone(&found);
        hook(&mut store, move |step, conn| {
            if STEPS[4..].contains(&step) {
                let sql = "SELECT concat((SELECT count(*) FROM email), (SELECT count(*) FROM email_mailbox),
                    (SELECT last_change FROM state WHERE type=2), (SELECT count(*) FROM changelog WHERE type=2),
                    (SELECT used_bytes>0 FROM quota), (SELECT count(*) FROM ingest_dedupe))";
                rows.lock().unwrap().push(text(conn.unwrap(), sql));
            }
            Ok(())
        });
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        let expected = [
            "000000", "000000", "100000", "110000", "111000", "111100", "111110", "111111",
            "111111", "111111",
        ];
        assert_eq!(*found.lock().unwrap(), expected);
    });
}

#[test]
fn a_repeat_that_is_stored_meanwhile_is_found_in_the_transaction() {
    on_both(|data, source| {
        for rollback_fails in [false, true] {
            let id = 1 + u8::from(rollback_fails);
            let mut store = data.on(source);
            let other = data.on(source);
            let once = AtomicBool::new(false);
            hook(&mut store, move |step, _| match step {
                Step::Begin if !once.swap(true, Ordering::Relaxed) => {
                    assert_eq!(
                        send(&other, id, b"first"),
                        Inserted::Committed(PushHandles::default())
                    );
                    // The id is asked for before the mailbox.
                    let lease = other.writer(ALICE).unwrap();
                    lease.0.execute_batch("UPDATE mailbox SET role=NULL")?;
                    Ok(())
                }
                Step::RollBack if rollback_fails => Err(BROKEN),
                _ => Ok(()),
            });
            // After a rollback that failed the account is not settled, and nothing is acknowledged.
            let expected = if rollback_fails {
                Inserted::Failed
            } else {
                Inserted::StoredAlready
            };
            assert_eq!(send(&store, id, b"second"), expected);
            assert_eq!(data.check(!rollback_fails), usize::from(id));
            assert_eq!(send(&store, id, b"third"), Inserted::StoredAlready);
            data.sql("UPDATE mailbox SET role='inbox' WHERE id=1");
        }
    });
}

/// A commit of another thread fails between the look-up of the id and the answer.
#[test]
fn a_repeat_is_not_acknowledged_when_the_account_became_unsettled() {
    on_both(|data, source| {
        assert_eq!(
            send(&data.on(source), 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        let mut store = data.on(source);
        let itself: Arc<OnceLock<Arc<AccountStore>>> = Arc::default();
        let same = Arc::clone(&itself);
        meanwhile(&mut store, Step::Ask, move || {
            same.get().unwrap().unsettle(ALICE);
        });
        let store = Arc::new(store);
        itself.set(Arc::clone(&store)).ok().unwrap();
        assert_eq!(mail(1, b"").send_unread(&store), Inserted::Failed);
        assert_eq!(mail(1, b"").send_unread(&store), Inserted::StoredAlready);
    });
}

/// Stops a process at every step. This shows nothing about a power cut: what the process wrote reaches the
/// disk all the same.
#[test]
fn a_crash_at_every_step_leaves_the_whole_message_or_none() {
    if let Some(([source, last], data)) = given() {
        let mut store = data.on(source);
        let passed = AtomicUsize::new(0);
        hook(&mut store, move |_, _| {
            if passed.fetch_add(1, Ordering::Relaxed) == last {
                std::process::abort();
            }
            Ok(())
        });
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        return;
    }
    let test = "a_crash_at_every_step_leaves_the_whole_message_or_none";
    // The checkpoint comes first, because the process is new.
    let count = STEPS.len() + 1;
    on_both(|_, source| {
        for step in 0..=count {
            let data = account(1_000);
            let ended = child(test, &format!("{source}:{step}:{}", data.0.display()));
            if step == count {
                assert!(ended.status.success(), "a step is not covered: {ended:?}");
                assert!(String::from_utf8_lossy(&ended.stdout).contains("1 passed"));
            } else {
                assert_eq!(ended.status.signal(), Some(SIGABRT), "{ended:?}");
            }
            let stored = data.check(false);
            assert_eq!(stored, usize::from(step + 1 >= count), "step {step}");
            let again = if stored == 1 {
                Inserted::StoredAlready
            } else {
                Inserted::Committed(PushHandles::default())
            };
            let store = data.on(source);
            assert_eq!(send(&store, 1, b"body"), again, "step {step}");
            assert_eq!(data.check(false), 1, "step {step}");
            assert!(matches!(sweep(&store), Sweeping::Done { strange: 0, .. }));
            assert_eq!(data.check(true), 1, "step {step}");
            assert_eq!(data.files().1, 0, "step {step}");
            assert_eq!(data.body(), b"body", "step {step}");
        }
    });
}

#[test]
fn a_failure_at_every_step_leaves_nothing_but_leftovers() {
    on_both(|_, source| {
        for step in [Step::Checkpoint].into_iter().chain(STEPS) {
            let data = account(1_000);
            let mut store = data.on(source);
            let seen = fail_at(&mut store, &[step], BROKEN);
            let sent = matches!(step, Step::Commit | Step::Committed);
            let expected = if sent {
                Inserted::CommitFailed
            } else {
                Inserted::Failed
            };
            assert_eq!(send(&store, 1, b"body"), expected, "{step:?}");
            if STEPS[4..12].contains(&step) {
                assert!(take(&seen).ends_with(&[Step::RollBack, Step::DropBlob]));
            }
            let stored = usize::from(step == Step::Committed);
            assert_eq!(data.check(!sent), stored, "{step:?}");
            // Once a commit was sent, the blob stays.
            let (blobs, temporary) = data.files();
            assert_eq!(blobs.len(), usize::from(sent), "{step:?}");
            assert_eq!(temporary, 0, "{step:?}");
            let settled = !sent && step != Step::Checkpoint;
            assert_eq!(store.is_settled(ALICE), settled, "{step:?}");

            let again = [
                Inserted::Committed(PushHandles::default()),
                Inserted::StoredAlready,
            ]
            .into_iter()
            .nth(stored)
            .unwrap();
            assert_eq!(send(&store, 1, b"body"), again, "{step:?}");
            assert_eq!(sweep(&store), done(u64::from(step == Step::Commit)));
            assert_eq!(data.check(true), 1, "{step:?}");
            assert_eq!(data.files().1, 0, "{step:?}");
        }
    });
}

#[test]
fn a_failed_rollback_keeps_the_blob_and_the_next_call_settles() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let steps = [Step::Charge, Step::RollBack];
        let seen = fail_at(&mut store, &steps, StoreError::NoSpace);
        // The first failure is the answer.
        assert_eq!(send(&store, 1, b"body"), Inserted::NoSpace);
        assert!(!take(&seen).contains(&Step::DropBlob));
        assert_eq!(data.check(false), 0);
        assert_eq!(data.files().0.len(), 1);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(take(&seen)[0], Step::Checkpoint);
    });
}

#[test]
fn a_blob_that_cannot_be_deleted_is_left_to_the_sweep() {
    on_both(|data, source| {
        let mut store = data.on(source);
        fail_at(&mut store, &[Step::Charge, Step::DropBlob], BROKEN);
        assert_eq!(send(&store, 1, b"body"), Inserted::Failed);
        assert_eq!(data.files().0.len(), 1);
        assert_eq!(sweep(&store), done(1));
        assert_eq!(data.check(true), 0);
    });
}

/// Notes, each time a writer is given back, whether Alice's account counts as settled then.
struct Watched<S> {
    source: S,
    store: Arc<OnceLock<Arc<AccountStore>>>,
    settled: Arc<Mutex<Vec<bool>>>,
}

struct WatchedWriter<'a, S>(Lease<'a>, &'a Watched<S>);

impl<S: Databases> Databases for Watched<S> {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let lease = self.source.writer(a)?;
        Ok(Lease::new(WatchedWriter(lease, self)))
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.source.reader(a)
    }
}

impl<S> std::ops::Deref for WatchedWriter<'_, S> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.0.0
    }
}

impl<S> Drop for WatchedWriter<'_, S> {
    fn drop(&mut self) {
        // Not there yet while the test itself prepares the store.
        if let Some(store) = self.1.store.get() {
            let settled = store.is_settled(ALICE);
            self.1.settled.lock().unwrap().push(settled);
        }
    }
}

/// Runs `call` on an account that is settled, with these steps failing, and returns what the writers it gave
/// back found.
fn settled_when_given_back(
    data: &Data,
    source: usize,
    steps: &[Step],
    call: impl Fn(&AccountStore),
) -> Vec<bool> {
    let (itself, settled) = (Arc::default(), Arc::default());
    let path = data.0.clone();
    let mut store = if source == 0 {
        data.store(Watched {
            source: OneAtATime { data: path },
            store: Arc::clone(&itself),
            settled: Arc::clone(&settled),
        })
    } else {
        data.store(Watched {
            source: KeepsOpen::new(path),
            store: Arc::clone(&itself),
            settled: Arc::clone(&settled),
        })
    };
    drop(store.writer(ALICE).unwrap());
    fail_at(&mut store, steps, BROKEN);
    let store = Arc::new(store);
    itself.set(Arc::clone(&store)).ok().unwrap();
    call(&store);
    settled.lock().unwrap().clone()
}

/// Otherwise somebody could take the writer of an account that still counts as settled, and a sweep would
/// delete the body of a commit that comes back after a crash.
#[test]
fn the_account_is_unsettled_before_the_writer_is_given_back() {
    on_both(|data, source| {
        let insert = |store: &AccountStore| {
            send(store, 1, b"body");
        };
        for steps in [
            &[Step::Commit][..],
            &[Step::Committed],
            &[Step::Charge, Step::RollBack],
        ] {
            let found = settled_when_given_back(data, source, steps, insert);
            assert_eq!(found, [false], "{steps:?}");
            data.sql("DELETE FROM ingest_dedupe");
        }
        // A step that fails and is rolled back changes nothing.
        let found = settled_when_given_back(data, source, &[Step::Charge], insert);
        assert_eq!(found, [true]);
        let found = settled_when_given_back(data, source, &[], |store| {
            store.make_tables(ALICE, 1).unwrap_err();
        });
        assert_eq!(found, [false]);
    });
}

/// `SQLite` refuses this commit itself, and leaves the transaction open.
#[test]
fn a_commit_that_sqlite_refuses_is_rolled_back() {
    on_both(|data, source| {
        let mut store = data.on(source);
        let once = AtomicBool::new(false);
        let seen = hook(&mut store, move |step, conn| {
            if step == Step::Commit && !once.swap(true, Ordering::Relaxed) {
                conn.unwrap().execute_batch(
                    "PRAGMA defer_foreign_keys=ON; INSERT INTO email_mailbox VALUES(77,77)",
                )?;
            }
            Ok(())
        });
        assert_eq!(send(&store, 1, b"body"), Inserted::CommitFailed);
        assert!(!store.is_settled(ALICE));
        assert_eq!(data.check(false), 0);
        assert_eq!(data.files().0.len(), 1);
        take(&seen);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(take(&seen)[0], Step::Checkpoint);
    });
}

type Call = fn(&AccountStore) -> String;

/// Every call there is, but for the insert. For each its answer while the checkpoint is busy, its answer when
/// it goes through, and how many steps it makes after the checkpoint.
fn calls() -> [(Call, &'static str, &'static str, usize); 13] {
    [
        (
            |store| format!("{:?}", store.writer(ALICE).err()),
            "Some(Busy)",
            "None",
            0,
        ),
        (
            |store| format!("{:?}", store.reader(ALICE).err()),
            "Some(Busy)",
            "None",
            0,
        ),
        (
            |store| format!("{:?}", store.make_tables(ALICE, 1)),
            "Err(Busy)",
            "Err(DatabaseInUse)",
            0,
        ),
        // SCR-038 has no "busy" for it.
        (
            |store| format!("{:?}", store.create(ALICE, 1)),
            "Failed",
            "ExistsAlready",
            0,
        ),
        // It keeps one blob and deletes the other.
        (
            |store| format!("{:?}", sweep(store)),
            "Busy",
            "Done { deleted: 1, strange: 0 }",
            9,
        ),
        (
            |store| format!("{:?}", store.set_limit(ALICE, 900)),
            "Busy",
            "Set",
            3,
        ),
        // What the handle of the user asks.
        (
            |store| {
                let changes = store.changes(ALICE, ItemType::EncryptedEmail, 0, most(9));
                format!("{:?}", changes.map(|changes| changes.rows.len()))
            },
            "Err(Busy)",
            "Ok(1)",
            1,
        ),
        (
            |store| {
                format!(
                    "{:?}",
                    store.message(ALICE, 1).map(|found| found.size_bytes)
                )
            },
            "Err(Busy)",
            "Ok(78)",
            0,
        ),
        (
            |store| format!("{:?}", store.body(ALICE, 1).err()),
            "Some(Busy)",
            "None",
            0,
        ),
        (
            |store| format!("{:?}", store.usage(ALICE).map(|usage| usage.used)),
            "Err(Busy)",
            "Ok(78)",
            0,
        ),
        (
            |store| format!("{:?}", store.add_mailbox(ALICE, Role::Junk, b"x")),
            "Err(Busy)",
            "Err(MailboxExists)",
            3,
        ),
        (
            |store| format!("{:?}", store.mailboxes(ALICE).map(|found| found.list.len())),
            "Err(Busy)",
            "Ok(2)",
            1,
        ),
        (
            |store| {
                let set = MailboxSet {
                    destroy: &[9],
                    ..NOTHING
                };
                let done = store.set_mailboxes(ALICE, &set, |done| Some(done.destroyed.clone()));
                format!("{done:?}")
            },
            "Err(Busy)",
            "Ok(Some([Err(NotFound)]))",
            7,
        ),
    ]
}

/// The four calls for mail.
fn calls_for_mail() -> [(Call, &'static str, &'static str, usize); 4] {
    [
        (
            |store| {
                let found = store.emails(ALICE, &[1].into(), true, true, 0);
                format!("{:?}", found.map(|found| found.list.len()))
            },
            "Err(Busy)",
            "Ok(1)",
            1,
        ),
        (
            |store| {
                let found = store.query(ALICE, &Filter::default(), false, 0, 9, true);
                format!("{:?}", found.map(|found| (found.ids, found.total)))
            },
            "Err(Busy)",
            "Ok(([1], Some(1)))",
            1,
        ),
        (
            |store| {
                let found = store.threads(ALICE, &[[7; 32]].into(), most(9));
                format!("{:?}", found.map(|found| found.len()))
            },
            "Err(Busy)",
            "Ok(0)",
            1,
        ),
        (
            |store| {
                let set = EmailSet {
                    if_in_state: None,
                    update: &[],
                    destroy: &[9],
                };
                let done = store.set_emails(ALICE, &set, |done| Some(done.destroyed.clone()));
                format!("{done:?}")
            },
            "Err(Busy)",
            "Ok(Some([Err(NotFound)]))",
            7,
        ),
    ]
}

/// The first test that SCR-038, decision 5, owes.
#[test]
fn after_a_failed_commit_every_call_settles_first() {
    on_both(|_, source| {
        let prepare = || {
            let data = account(1_000);
            let mut store = data.hasty(source);
            assert_eq!(
                send(&store, 1, b"before"),
                Inserted::Committed(PushHandles::default())
            );
            let seen = fail_at(&mut store, &[Step::Commit], BROKEN);
            assert_eq!(send(&store, 2, b"body"), Inserted::CommitFailed);
            assert!(!take(&seen).contains(&Step::Checkpoint));
            assert_eq!(data.files().0.len(), 2, "the blob stays");
            (data, store, seen)
        };
        let calls = calls().into_iter().chain(calls_for_mail());
        let calls = calls.chain(submission::calls()).chain(keys::calls());
        for (call, busy, answer, steps) in calls {
            let (data, store, seen) = prepare();
            let blocker = data.blocker();
            for _ in 0..2 {
                assert_eq!(call(&store), busy);
                assert_eq!(take(&seen), [Step::Checkpoint]);
                assert_eq!(data.files().0.len(), 2, "nothing is deleted");
            }
            blocker.execute_batch("ROLLBACK").unwrap();
            assert_eq!(call(&store), answer);
            let seen = take(&seen);
            assert_eq!((seen[0], seen.len()), (Step::Checkpoint, 1 + steps));
            assert!(!seen[1..].contains(&Step::Checkpoint));
        }
        // And the insert.
        let (data, store, seen) = prepare();
        let blocker = data.blocker();
        for id in [1, 2, 3] {
            assert_eq!(mail(id, b"").send_unread(&store), Inserted::Busy);
            assert_eq!(take(&seen), [Step::Checkpoint]);
        }
        assert_eq!(data.files().0.len(), 2, "nothing is deleted");
        blocker.execute_batch("ROLLBACK").unwrap();
        assert_eq!(
            send(&store, 2, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(take(&seen)[..2], [Step::Checkpoint, Step::Ask]);
        assert_eq!(sweep(&store), done(1));
        assert_eq!(data.check(true), 2);
    });
}

#[test]
fn after_a_failed_commit_nothing_is_acknowledged_before_a_checkpoint() {
    on_both(|data, source| {
        let mut store = data.hasty(source);
        let seen = fail_at(&mut store, &[Step::Committed], BROKEN);
        assert_eq!(send(&store, 1, b"body"), Inserted::CommitFailed);
        take(&seen);
        let blocker = data.blocker();
        assert_eq!(mail(1, b"").send_unread(&store), Inserted::Busy);
        blocker.execute_batch("ROLLBACK").unwrap();
        assert_eq!(mail(1, b"").send_unread(&store), Inserted::StoredAlready);
        assert_eq!(take(&seen), [Step::Checkpoint, Step::Checkpoint, Step::Ask]);
        assert_eq!(data.check(true), 1);
    });
}

/// `SQLite` refuses the commit itself.
#[test]
fn after_a_failed_commit_of_the_tables_the_next_call_settles() {
    on_both(|_, source| {
        let data = Data::new();
        let store = data.empty().on(source);
        let mut spoil = |conn: &Connection| {
            if !conn.is_autocommit() && state(conn).0 == 1 {
                conn.execute_batch(
                    "PRAGMA defer_foreign_keys=ON; INSERT INTO email_mailbox VALUES(77,77)",
                )
                .unwrap();
            }
        };
        let made = store.make_tables_in_steps(ALICE, 1, &mut spoil);
        assert_eq!(made, Err(StoreError::Database(787))); // SQLITE_CONSTRAINT_FOREIGNKEY
        assert!(!store.is_settled(ALICE));
        store.make_tables(ALICE, 1).unwrap();
        assert!(store.is_settled(ALICE));
    });
}

/// The second test that SCR-038, decision 5, owes. It shows the order in the store. The sync of the commit has
/// happened here, so it does not show that a checkpoint makes bytes durable that no sync has covered.
#[test]
fn a_new_process_settles_before_it_says_stored_already() {
    if let Some(([source, repeats], data)) = given() {
        let mut store = data.hasty(source);
        if repeats == 0 {
            hook(&mut store, |step, _| {
                if step == Step::Committed {
                    std::process::abort();
                }
                Ok(())
            });
            send(&store, 1, b"body");
            unreachable!();
        }
        let log = data.file().with_file_name("account.db-wal");
        assert!(fs::metadata(&log).unwrap().len() > 32, "the log is empty");
        let blocker = data.connection();
        blocker
            .execute_batch("BEGIN; SELECT * FROM email;")
            .unwrap();
        let seen = hook(&mut store, |_, _| Ok(()));
        assert_eq!(mail(1, b"").send_unread(&store), Inserted::Busy);
        assert_eq!(take(&seen), [Step::Checkpoint]);
        blocker.execute_batch("ROLLBACK").unwrap();
        assert_eq!(mail(1, b"").send_unread(&store), Inserted::StoredAlready);
        assert_eq!(take(&seen), [Step::Checkpoint, Step::Ask]);
        assert_eq!(fs::metadata(&log).unwrap().len(), 0, "the log is not empty");
        assert_eq!(mail(1, b"").send_unread(&store), Inserted::StoredAlready);
        assert_eq!(take(&seen), [Step::Ask]);
        return;
    }
    let test = "a_new_process_settles_before_it_says_stored_already";
    on_both(|data, source| {
        let run = |repeats| child(test, &format!("{source}:{repeats}:{}", data.0.display()));
        assert_eq!(run(0).status.signal(), Some(SIGABRT));
        let ended = run(1);
        assert!(ended.status.success(), "{ended:?}");
        assert!(String::from_utf8_lossy(&ended.stdout).contains("1 passed"));
    });
}

#[test]
fn the_commit_checks_that_the_blob_is_there() {
    on_both(|data, source| {
        // At the rename the temporary file is gone, and in the transaction the blob.
        for step in [Step::NameBlob, Step::Begin, Step::FindBlob] {
            let mut store = data.on(source);
            let blobs = AccountPaths::new(&data.0, ALICE).blobs;
            meanwhile(&mut store, step, move || remove_files(&blobs));
            assert_eq!(send(&store, 1, b"body"), Inserted::BlobGone, "{step:?}");
            assert_eq!(data.files(), (vec![], 0));
            assert_eq!(data.check(true), 0);
        }
        assert_eq!(
            send(&data.on(source), 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
    });
}

fn remove_files(directory: &Path) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            remove_files(&path);
        } else {
            fs::remove_file(path).unwrap();
        }
    }
}

/// So nobody can commit between the look at the id and the rows.
#[test]
fn the_transaction_holds_the_write_lock_from_its_start() {
    on_both(|data, source| {
        let mut store = data.on(source);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        let path = data.0.clone();
        let locked = Arc::new(Mutex::new(Vec::new()));
        let found = Arc::clone(&locked);
        hook(&mut store, move |step, _| {
            let other = open(&path, ALICE, Access::Writer).unwrap();
            other.execute_batch("PRAGMA busy_timeout=0").unwrap();
            if other.execute_batch("BEGIN IMMEDIATE; ROLLBACK").is_err() {
                found.lock().unwrap().push(step);
            }
            Ok(())
        });
        assert_eq!(
            send(&store, 2, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(std::mem::take(&mut *locked.lock().unwrap()), STEPS[4..13]);
        let again = store.add_mailbox(ALICE, Role::Inbox, b"x");
        assert_eq!(again, Err(StoreError::MailboxExists));
        assert_eq!(*locked.lock().unwrap(), [Step::Begun, Step::RollBack]);
    });
}

#[test]
fn no_connection_is_held_while_the_body_is_read() {
    struct Asks<'a>(&'a AccountStore, usize);
    impl Read for Asks<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            // The kept connections would be out, and this would wait for ever.
            drop(self.0.writer(ALICE).unwrap());
            drop(self.0.reader(ALICE).unwrap());
            let length = self.1.min(buffer.len()).min(1);
            self.1 -= length;
            Ok(length)
        }
    }
    on_both(|data, source| {
        let store = data.on(source);
        let sent = mail(1, b"four").send(&store, &mut Asks(&store, 4));
        assert_eq!(sent, Inserted::Committed(PushHandles::default()));
    });
}

/// Takes 5 s: the wait of `SQLite` itself.
#[test]
fn a_busy_writer_is_waited_for_and_then_reported() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        let holder = data.connection();
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        thread::scope(|scope| {
            let waits = scope.spawn(|| send(&store, 2, b"body"));
            thread::sleep(Duration::from_millis(300));
            assert!(!waits.is_finished());
            holder.execute_batch("ROLLBACK").unwrap();
            assert_eq!(
                waits.join().unwrap(),
                Inserted::Committed(PushHandles::default())
            );
        });
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        let start = Instant::now();
        assert_eq!(send(&store, 3, b"body"), Inserted::Busy);
        assert!(start.elapsed() > Duration::from_secs(4));
        holder.execute_batch("ROLLBACK").unwrap();
        assert_eq!(data.check(true), 2);
    });
}

#[test]
fn no_space_from_the_blob_from_a_statement_and_from_the_commit() {
    on_both(|data, source| {
        // The disk of the blobs is full at each of its steps in turn.
        for at in 0.. {
            let mut store = data.on(source);
            let disk = ModelDisk::new(&AccountPaths::new(&data.0, ALICE).account);
            disk.restart(Trouble::FailAt(at));
            store.blobs = FsBlobStore::on(data.0.clone(), disk.clone());
            let sent = send(&store, 1, b"body");
            if disk.steps().len() <= at {
                assert_eq!(sent, Inserted::Committed(PushHandles::default()));
                assert!(at > 10, "too few steps");
                break;
            }
            assert_eq!(sent, Inserted::NoSpace, "step {at}");
            assert_eq!(disk.files(), Vec::<PathBuf>::new(), "step {at}");
            let rows = "SELECT count(*) FROM ingest_dedupe";
            assert_eq!(text(&data.connection(), rows), "0", "step {at}");
        }
        data.sql(
            "DELETE FROM email; DELETE FROM ingest_dedupe; DELETE FROM changelog WHERE type=2",
        );
        data.sql("UPDATE state SET last_change=0 WHERE type=2; UPDATE quota SET used_bytes=0");

        // No page more than there are.
        let full = data.spoiled(source, "PRAGMA max_page_count=1");
        let envelope = vec![b'x'; 50_000];
        let large = |store: &AccountStore| {
            let delivery = Delivery {
                id: [1; 16],
                routing: ROUTING,
                pkesk: PKESK,
                envelope: &envelope,
                edge_sig: [0; 64],
                seal_epoch: 0,
                received_hour: 0,
                size_bucket: 0,
                mailbox: Role::Inbox,
                body_length: 0,
                body: &mut io::empty(),
                budget: &mut Budget::new(usize::MAX),
                now: SystemTime::now(),
            };
            store.insert(ALICE, delivery, &random)
        };
        assert_eq!(large(&full), Inserted::NoSpace);
        assert_eq!(data.check(true), 0);
        assert!(full.is_settled(ALICE));

        // The commit reports it: the blob stays all the same. Then the checkpoint does.
        for step in [Step::Commit, Step::Checkpoint] {
            let mut store = data.on(source);
            fail_at(&mut store, &[step], StoreError::NoSpace);
            assert_eq!(large(&store), Inserted::NoSpace);
            assert!(!store.is_settled(ALICE));
            assert_eq!(data.check(false), 0);
            assert_eq!(data.files().0.len(), 1);
        }
        assert_eq!(
            large(&data.on(source)),
            Inserted::Committed(PushHandles::default())
        );
    });
}

/// A source of random bytes that gives one id again must not cost the message that has it its body, also
/// not when the disk fails at any step.
#[test]
fn the_body_of_another_message_is_never_deleted() {
    on_both(|data, source| {
        let same = || Some([0xcc; 16]);
        let disk = ModelDisk::new(&AccountPaths::new(&data.0, ALICE).account);
        let mut store = data.on(source);
        store.blobs = FsBlobStore::on(data.0.clone(), disk.clone());
        let first = mail(1, b"first").send_as(&store, &mut &b"first"[..], &same);
        assert_eq!(first, Inserted::Committed(PushHandles::default()));
        for at in 0.. {
            let disk = disk.copy();
            disk.restart(Trouble::FailAt(at));
            store.blobs = FsBlobStore::on(data.0.clone(), disk.clone());
            let second = mail(2, b"second").send_as(&store, &mut &b"second"[..], &same);
            let reached = at < disk.steps().len();
            disk.restart(Trouble::None);
            let mut body = Vec::new();
            let blob = store.blobs.get(ALICE, BlobId([0xcc; 16]));
            blob.unwrap().1.read_to_end(&mut body).unwrap();
            assert_eq!(body, b"first", "step {at}");
            assert!(matches!(second, Inserted::Failed | Inserted::NoSpace));
            if !reached {
                assert_eq!(second, Inserted::Failed);
                assert_eq!(disk.files().len(), 1, "a temporary file is left");
                break;
            }
        }
    });
}

/// While one delivery is between its temporary file and the final name, another one gets the same id.
#[test]
fn the_temporary_file_of_another_delivery_is_never_deleted() {
    on_both(|data, source| {
        let same = || Some([0xcc; 16]);
        let mut store = data.on(source);
        let other = data.on(source);
        meanwhile(&mut store, Step::NameBlob, move || {
            let second = mail(2, b"second").send_as(&other, &mut &b"second"[..], &same);
            assert_eq!(second, Inserted::Failed);
        });
        let first = mail(1, b"first").send_as(&store, &mut &b"first"[..], &same);
        assert_eq!(first, Inserted::Committed(PushHandles::default()));
        assert_eq!(data.check(true), 1);
        assert_eq!(data.files().1, 0);
        assert_eq!(data.body(), b"first");
    });
}

#[test]
fn quota_under_concurrent_ingest() {
    on_both(|data, source| {
        // Room for 7 of 24, and a rest.
        data.sql("UPDATE quota SET limit_bytes=7*76+75");
        let store = data.on(source);
        let stored = AtomicUsize::new(0);
        thread::scope(|scope| {
            for thread in 0..6 {
                let (store, stored) = (&store, &stored);
                scope.spawn(move || {
                    for n in 0..4 {
                        match patiently(store, 1 + thread * 4 + n) {
                            Inserted::Committed(_) => stored.fetch_add(1, Ordering::Relaxed),
                            other => {
                                assert_eq!(other, Inserted::OverQuota);
                                0
                            }
                        };
                    }
                });
            }
        });
        assert_eq!(stored.into_inner(), 7);
        assert_eq!(data.check(true), 7);
    });
}

/// Sends until the answer is not busy, as the edge does.
fn patiently(store: &AccountStore, id: u8) -> Inserted {
    loop {
        let sent = send(store, id, b"body");
        if sent != Inserted::Busy {
            return sent;
        }
    }
}

#[test]
fn the_same_delivery_from_many_threads() {
    on_both(|data, source| {
        let store = data.on(source);
        let answers = Mutex::new(Vec::new());
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let sent = patiently(&store, 1);
                    answers.lock().unwrap().push(sent);
                });
            }
        });
        let answers = answers.into_inner().unwrap();
        let count = |wanted| answers.iter().filter(|sent| **sent == wanted).count();
        assert_eq!(
            count(Inserted::Committed(PushHandles::default())),
            1,
            "{answers:?}"
        );
        assert_eq!(count(Inserted::StoredAlready), 7, "{answers:?}");
        assert_eq!(data.check(true), 1);
    });
}

#[test]
fn one_id_in_two_accounts() {
    on_both(|data, source| {
        fs::create_dir_all(database_path(&data.0, BOB).parent().unwrap()).unwrap();
        configure(&Connection::open(database_path(&data.0, BOB)).unwrap()).unwrap();
        let mut store = data.on(source);
        store.make_tables(BOB, 1_000).unwrap();
        let conn = open(&data.0, BOB, Access::Writer).unwrap();
        conn.execute_batch("INSERT INTO mailbox(id,role,enc_name) VALUES(1,'inbox',x'')")
            .unwrap();
        assert_eq!(
            send(&store, 1, b"for alice"),
            Inserted::Committed(PushHandles::default())
        );
        let to_bob = Mail {
            to: BOB,
            ..mail(1, b"for bob")
        };
        assert_eq!(
            to_bob.send(&store, &mut &b"for bob"[..]),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(text(&conn, "SELECT count(*) FROM email"), "1");
        assert_eq!(data.check(true), 1);
        assert_eq!(data.body(), b"for alice");
        // A failed commit concerns its own account only.
        fail_at(&mut store, &[Step::Commit], BROKEN);
        assert_eq!(send(&store, 2, b"body"), Inserted::CommitFailed);
        assert!(!store.is_settled(ALICE) && store.is_settled(BOB));
    });
}

#[test]
fn a_deleted_id_is_not_given_again() {
    on_both(|data, source| {
        let store = data.on(source);
        assert_eq!(
            send(&store, 1, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(
            send(&store, 2, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        data.sql("DELETE FROM email WHERE id=2");
        assert_eq!(
            send(&store, 3, b"body"),
            Inserted::Committed(PushHandles::default())
        );
        let ids = "SELECT group_concat(id) FROM (SELECT id FROM email ORDER BY id)";
        assert_eq!(text(&data.connection(), ids), "1,3");
    });
}

proptest! {
    // Each case makes two accounts and syncs every message.
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// `check` looks for an entry of its own for each message, without a gap, up to `last_change`.
    #[test]
    fn the_change_log_is_monotonic(
        deliveries in prop::collection::vec((1..6_u8, prop::option::of(0..STEPS.len())), 1..10),
    ) {
        on_both(|data, source| {
            let mut store = data.on(source);
            let mut stored = std::collections::HashSet::new();
            for (id, failure) in &deliveries {
                let step = failure.map(|at| STEPS[at]);
                fail_at(&mut store, step.as_slice(), BROKEN);
                let sent = send(&store, *id, b"body");
                if sent == Inserted::StoredAlready {
                    assert!(stored.contains(id));
                }
                if sent == Inserted::Committed(PushHandles::default()) || step == Some(Step::Committed) {
                    stored.insert(*id);
                }
                assert_eq!(data.check(false), stored.len());
            }
        });
    }
}

#[test]
fn a_body_of_another_length_is_not_stored() {
    on_both(|data, source| {
        let store = data.on(source);
        // Around the size of one piece of the blob store too.
        for length in [4, 65_536] {
            for given in [0, length - 1, length + 1, length + 70_000] {
                let body = vec![b'x'; given];
                let wrong = Mail {
                    announced: length as u64,
                    ..mail(1, b"")
                };
                let sent = wrong.send(&store, &mut &body[..]);
                assert_eq!(sent, Inserted::BodyFailed, "{given} for {length}");
                assert_eq!(data.files(), (vec![], 0));
            }
        }
        assert_eq!(
            mail(1, b"").send(&store, &mut &b"x"[..]),
            Inserted::BodyFailed
        );
        assert_eq!(
            mail(1, b"body").send(&store, &mut Fails),
            Inserted::BodyFailed
        );
        assert_eq!(data.files(), (vec![], 0));
        assert_eq!(data.check(true), 0);
        assert_eq!(
            send(&store, 1, &vec![b'x'; 65_536]),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(data.check(true), 1);
    });
}

struct Fails;

impl Read for Fails {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        // Not an error of the store's disk, although it looks like one.
        Err(io::Error::new(ErrorKind::StorageFull, MARKER))
    }
}

#[test]
fn inv_5_the_budget_covers_the_whole_record() {
    on_both(|data, source| {
        let store = data.on(source);
        let with = |id, budget| Mail {
            budget,
            ..mail(id, b"body")
        };
        let body = &mut &b"body"[..];
        assert_eq!(with(1, SMALL + 3).send(&store, body), Inserted::OverBudget);
        // Too small for the three small fields: the body is not asked for.
        for budget in [0, 11, 12, 32, 33, SMALL - 1] {
            assert_eq!(with(1, budget).send_unread(&store), Inserted::OverBudget);
        }
        assert_eq!(data.files(), (vec![], 0));
        assert_eq!(
            with(1, SMALL + 4).send(&store, &mut &b"body"[..]),
            Inserted::Committed(PushHandles::default())
        );

        data.sql(&format!("UPDATE quota SET limit_bytes={}", i64::MAX));
        let endless = Mail {
            announced: 1 << 40,
            budget: 200_000,
            ..mail(2, b"")
        };
        let mut body = Endless(0);
        assert_eq!(endless.send(&store, &mut body), Inserted::OverBudget);
        assert!(body.0 < 300_000, "read {} bytes", body.0);
        assert_eq!(data.check(true), 1);
        assert_eq!(data.files().1, 0);
    });
}

/// A body without end, and how much of it was read.
struct Endless(usize);

impl Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        buffer.fill(b'x');
        self.0 += buffer.len();
        Ok(buffer.len())
    }
}

/// Each time the store asks for more, all it took before must be in the file.
struct Large {
    left: u64,
    given: u64,
    tmp: PathBuf,
}

impl Read for Large {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        assert!(buffer.len() <= 1 << 20);
        let file = fs::read_dir(&self.tmp)?.next().unwrap()?;
        assert_eq!(file.metadata()?.len(), self.given);
        let length = self.left.min(buffer.len() as u64);
        self.left -= length;
        self.given += length;
        Ok(usize::try_from(length).unwrap())
    }
}

#[test]
fn a_large_body_is_not_held_in_memory() {
    const LENGTH: u64 = 32 << 20;
    on_both(|data, source| {
        data.sql("UPDATE quota SET limit_bytes=1<<30");
        let mut body = Large {
            left: LENGTH,
            given: 0,
            tmp: AccountPaths::new(&data.0, ALICE).tmp,
        };
        let large = Mail {
            announced: LENGTH,
            ..mail(1, b"")
        };
        assert_eq!(
            large.send(&data.on(source), &mut body),
            Inserted::Committed(PushHandles::default())
        );
        assert_eq!(data.check(true), 1);
    });
}

#[test]
fn inv_7_a_result_repeats_nothing_of_the_input() {
    on_both(|data, source| {
        let store = data.on(source);
        let fails = mail(1, b"body").send(&store, &mut Fails);
        let stored = send(&store, 0x6d, MARKER.as_bytes());
        let again = send(&store, 0x6d, MARKER.as_bytes());
        data.sql(&format!("ALTER TABLE quota RENAME TO \"{MARKER}\""));
        let broken = send(&store, 2, b"body");
        let expected = ["BodyFailed", "Committed", "StoredAlready", "Failed"];
        let texts = [fails, stored, again, broken].map(|sent| format!("{sent:?}"));
        assert_eq!(texts, expected);
    });
}

/// Which failure of the store is which result. T17a answers by them.
#[test]
fn every_failure_has_its_result() {
    let kind = ErrorKind::PermissionDenied;
    for (error, result) in [
        (StoreError::NoSpace, Inserted::NoSpace),
        (StoreError::NotMigrated, Inserted::NotMigrated),
        (StoreError::NoSuchAccount, Inserted::NoSuchAccount),
        (StoreError::Busy, Inserted::Busy),
        (StoreError::OverBudget, Inserted::OverBudget),
        (StoreError::Reader(kind), Inserted::BodyFailed),
        (StoreError::NoSuchBlob, Inserted::BlobGone),
        (StoreError::BlobExists, Inserted::Failed),
        (StoreError::Disk(kind), Inserted::Failed),
        (StoreError::DatabaseNewer, Inserted::Failed),
        (StoreError::NoConnection, Inserted::Failed),
        (StoreError::Setting("synchronous"), Inserted::Failed),
        (StoreError::Database(275), Inserted::Failed),
    ] {
        assert_eq!(Inserted::from(error), result, "{error}");
    }
}
