//! Submissions on the real store and the real pool, as whole requests. The expected bytes are typed from SCR-061.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use inkfold_store::{
    AccountStore, AccountUuid, AuthContext, Budget, CreateAccount, Created, Databases, Lease,
    LeaseError, MessageStore, database_path,
};
use inkfold_tenancy::{AccountDbPool, Error as PoolError};
use inkfold_wire::{FixedBytes, write};

use super::*;
use crate::{
    AllowedCall, Caller, DeviceStanding, HANDLERS, Handlers, Method, Role, read_request,
    run_request,
};

/// The time of the examples of SCR-061.
const NOW: u64 = 1_778_803_200;
const WEEK: u64 = 604_800;
const KEY: &str = "aHubLHClxmXOsn-yl2Hu2RaIZQhROP1uEsEzYtcR_0E";
/// The ids of the example, and its account: the bytes 0 to 15.
const SUB: &str = "d24d31ffb4ef5d15fba115260bc3c0e0";
const BLOB: &str = "b9f00102030405060708090a0b0c0d0e";
const ME: u8 = 0;

fn account_bytes(account: u8) -> [u8; 16] {
    if account == ME {
        std::array::from_fn(|i| u8::try_from(i).unwrap())
    } else {
        [account; 16]
    }
}

fn text_of(account: u8) -> String {
    let written = write(&AccountId(account_bytes(account))).unwrap();
    String::from_utf8(written[1..written.len() - 1].to_vec()).unwrap()
}

fn bytes(hex: &str) -> [u8; 16] {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(16)
}

struct Joined {
    pool: AccountDbPool<AccountUuid>,
    /// How many connections were asked for.
    asked: Arc<AtomicUsize>,
    /// At `n`, the `n`th connection asked for from now is refused as busy. At 0, none is.
    busy: Arc<AtomicUsize>,
}

impl Joined {
    fn ask(&self) -> Result<(), LeaseError> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        // A plain load and store: these tests ask from one thread.
        let left = self.busy.load(Ordering::Relaxed);
        self.busy.store(left.saturating_sub(1), Ordering::Relaxed);
        if left == 1 {
            return Err(LeaseError::Busy);
        }
        Ok(())
    }
}

fn lease_error(error: PoolError) -> LeaseError {
    match error {
        PoolError::Busy => LeaseError::Busy,
        PoolError::NoDatabase => LeaseError::NoDatabase,
        PoolError::NoSpace => LeaseError::NoSpace,
        _ => LeaseError::Failed,
    }
}

impl Databases for Joined {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.ask()?;
        let lease = self.pool.writer(&a, Duration::from_secs(30));
        Ok(Lease::new(lease.map_err(lease_error)?))
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.ask()?;
        let lease = self.pool.reader(&a, Duration::from_secs(30));
        Ok(Lease::new(lease.map_err(lease_error)?))
    }
}

struct Vault {
    data: PathBuf,
    store: Arc<AccountStore>,
    asked: Arc<AtomicUsize>,
    busy: Arc<AtomicUsize>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).ok();
    }
}

impl Vault {
    fn new(accounts: &[u8]) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("inkfold-submission-{}-{next}", std::process::id());
        let data = std::env::temp_dir().join(name);
        fs::remove_dir_all(&data).ok();
        fs::create_dir(&data).unwrap();
        let (root, started): (PathBuf, _) = (data.clone(), Instant::now());
        let path = move |a: &AccountUuid| database_path(Path::new(&root), *a);
        let pool = AccountDbPool::new(8_192, path, move || started.elapsed()).unwrap();
        let asked = Arc::default();
        let busy = Arc::default();
        let joined = Joined {
            pool,
            asked: Arc::clone(&asked),
            busy: Arc::clone(&busy),
        };
        let store = AccountStore::new(&data, joined).unwrap();
        for &account in accounts {
            let a = AccountUuid(account_bytes(account));
            fs::create_dir_all(database_path(&data, a).parent().unwrap()).unwrap();
            let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
            assert_eq!(create.create(a, 100_000_000), Created::Made);
        }
        Self {
            data,
            store,
            asked,
            busy,
        }
    }

    fn handle(&self, account: u8) -> AccountHandle {
        let a = AccountUuid(account_bytes(account));
        let auth = AuthContext::made_by_vault_core(a);
        self.store.account(a, &auth).ok().unwrap()
    }

    fn upload(&self, account: u8, blob: &str, body: &[u8], expires: u64) {
        let blob = BlobId(bytes(blob));
        let mut budget = Budget::new(100);
        let expires = i64::try_from(expires).unwrap();
        self.handle(account)
            .add_upload(blob, &mut &body[..], &mut budget, expires)
            .unwrap();
    }

    /// An upload that lives past every time of these tests.
    fn blob(&self, account: u8, byte: u8) -> String {
        let blob = hex(byte);
        self.upload(account, &blob, b"sealed", 4_000_000_000);
        blob
    }

    /// Every file of an account with its bytes.
    fn files(&self, account: u8) -> BTreeMap<PathBuf, Vec<u8>> {
        let database = database_path(&self.data, AccountUuid(account_bytes(account)));
        let mut found = BTreeMap::new();
        let mut directories = vec![database.parent().unwrap().to_owned()];
        while let Some(directory) = directories.pop() {
            for entry in fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    directories.push(path);
                } else {
                    let bytes = fs::read(&path).unwrap();
                    found.insert(path, bytes);
                }
            }
        }
        found
    }

    /// The one entry of the response to one call. With `now`, a `/set` runs at that time and not at the clock's.
    fn call(&self, account: u8, method: &str, more: &str, now: Option<u64>) -> String {
        let id = text_of(account);
        let body = format!(
            r#"{{"using":["urn:ietf:params:jmap:submission"],"methodCalls":[["{method}",{{"accountId":"{id}"{more}}},"c0"]]}}"#
        );
        let caller = Caller {
            account: &id,
            role: Role::Member,
            device: DeviceStanding::Registered,
        };
        let mut budget = inkfold_wire::Budget {
            bytes: 1_048_576,
            items: 65_536,
            depth: 16,
        };
        let request = read_request(
            body.as_bytes(),
            &mut budget,
            &["urn:ietf:params:jmap:submission"],
        );
        let mut own = Own {
            vault: self,
            account,
            now,
        };
        let response = run_request(caller, request.ok().unwrap(), &mut own).unwrap();
        let written = String::from_utf8(response.finish(&FixedBytes([0; 32])).unwrap()).unwrap();
        let entries = written.strip_prefix(r#"{"methodResponses":["#).unwrap();
        let entries = entries.rsplit_once(r#"],"sessionState":"#).unwrap().0;
        entries.to_owned()
    }

    /// The arguments of the answer to a call that did not fail.
    fn answer(&self, account: u8, method: &str, more: &str, now: Option<u64>) -> String {
        let entry = self.call(account, method, more, now);
        let head = format!(r#"["{method}","#);
        let entry = entry
            .strip_prefix(&head)
            .unwrap_or_else(|| panic!("{entry}"));
        entry.strip_suffix(r#","c0"]"#).unwrap().to_owned()
    }
}

/// The method table of the product on the real store.
struct Own<'a> {
    vault: &'a Vault,
    account: u8,
    now: Option<u64>,
}

impl Handlers for Own<'_> {
    fn handle(
        &mut self,
        call: AllowedCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        if let (Method::EmailSubmissionSet, Some(now)) = (call.method(), self.now) {
            let set = arguments.into_type().map_err(invalid)?;
            let now = UNIX_EPOCH + Duration::from_secs(now);
            return apply(&self.vault.handle(self.account), set, now, &|_| {});
        }
        let row = HANDLERS.iter().find(|row| row.0 == call.method()).unwrap();
        // The arguments are judged before the account is opened, as `vault-core` does it.
        let ready = row.1(arguments)?;
        ready(&self.vault.handle(self.account))
    }
}

/// One entry of `create`. `hold` is empty, or the member with its comma.
fn entry(creation: &str, id: &str, blob: &str, hold: &str) -> String {
    format!(
        r#""{creation}":{{"id":"{id}","blobId":"{blob}","keyId":"{KEY}","recipientCount":2{hold}}}"#
    )
}

fn create(entries: &[String]) -> String {
    format!(r#","create":{{{}}}"#, entries.join(","))
}

fn hold(until: u64) -> String {
    format!(r#","holdUntil":{until}"#)
}

fn cancel(id: &str) -> String {
    format!(r#","update":{{"{id}":{{"state":"canceled"}}}}"#)
}

/// The answer of a `/set` with these four maps.
fn set_answer(account: u8, maps: [&str; 4]) -> String {
    let [created, not_created, updated, not_updated] = maps;
    format!(
        r#"{{"accountId":"{}","created":{{{created}}},"notCreated":{{{not_created}}},"updated":{{{updated}}},"notUpdated":{{{not_updated}}}}}"#,
        text_of(account)
    )
}

fn exists(creation: &str, id: &str) -> String {
    format!(r#""{creation}":{{"type":"alreadyExists","existingId":"{id}"}}"#)
}

#[test]
fn the_examples_of_scr_061_section_5() {
    let vault = Vault::new(&[ME]);
    vault.upload(ME, BLOB, b"sealed", NOW + 3_600);
    let account = "00010203-0405-0607-0809-0a0b0c0d0e0f";

    let more = create(&[entry("k1", SUB, BLOB, &hold(NOW + 10))]);
    assert_eq!(
        vault.call(ME, "EmailSubmission/set", &more, Some(NOW)),
        format!(
            r#"["EmailSubmission/set",{{"accountId":"{account}","created":{{"k1":{{"id":"{SUB}","state":"held","failure":null,"updated":1778803200}}}},"notCreated":{{}},"updated":{{}},"notUpdated":{{}}}},"c0"]"#
        )
    );
    let more =
        r#","ids":null,"properties":["recipientCount","holdUntil","state","failure","updated"]"#;
    assert_eq!(
        vault.call(ME, "EmailSubmission/get", more, None),
        format!(
            r#"["EmailSubmission/get",{{"accountId":"{account}","list":[{{"id":"{SUB}","recipientCount":2,"holdUntil":1778803210,"state":"held","failure":null,"updated":1778803200}}],"notFound":[]}},"c0"]"#
        )
    );
}

#[test]
fn the_same_create_through_the_door() {
    let vault = Vault::new(&[ME]);
    let blob = vault.blob(ME, 1);
    let now = || UNIX_EPOCH.elapsed().unwrap().as_secs();
    let before = now();
    let more = create(&[entry("k1", SUB, &blob, &hold(NOW + 10))]);
    let answer = vault.answer(ME, "EmailSubmission/set", &more, None);
    let updated = (before..=now())
        .find(|t| answer.contains(&format!(r#""updated":{t}}}"#)))
        .unwrap_or_else(|| panic!("{answer}"));
    let object =
        format!(r#""k1":{{"id":"{SUB}","state":"queued","failure":null,"updated":{updated}}}"#);
    assert_eq!(answer, set_answer(ME, [&object, "", "", ""]));
}

#[test]
fn the_first_state() {
    let vault = Vault::new(&[ME]);
    let cases = [
        (String::new(), "queued", r#""holdUntil":null,"#),
        (r#","holdUntil":null"#.to_owned(), "queued", ""),
        (hold(NOW - 1), "queued", ""),
        (hold(NOW), "queued", ""),
        (hold(NOW + 1), "held", ""),
    ];
    for (byte, (member, state, named)) in (1..).zip(cases) {
        let blob = vault.blob(ME, byte);
        let more = create(&[entry("k1", &hex(byte), &blob, &member)]);
        let object = format!(
            r#""k1":{{"id":"{}",{named}"state":"{state}","failure":null,"updated":{NOW}}}"#,
            hex(byte)
        );
        assert_eq!(
            vault.answer(ME, "EmailSubmission/set", &more, Some(NOW)),
            set_answer(ME, [&object, "", "", ""]),
            "{member}"
        );
    }
    // A member that is not there is `null` in `/get`.
    let more = format!(r#","ids":["{}"],"properties":["holdUntil"]"#, hex(1));
    let listed = vault.answer(ME, "EmailSubmission/get", &more, None);
    assert!(
        listed.contains(&format!(
            r#""list":[{{"id":"{}","holdUntil":null}}]"#,
            hex(1)
        )),
        "{listed}"
    );
}

#[test]
fn a_hold_of_7_days_passes_and_one_second_more_does_not() {
    let vault = Vault::new(&[ME]);
    let blob = vault.blob(ME, 1);
    let more = create(&[entry("k1", SUB, &blob, &hold(NOW + WEEK + 1))]);
    let refused = r#""k1":{"type":"invalidProperties","properties":["holdUntil"]}"#;
    assert_eq!(
        vault.answer(ME, "EmailSubmission/set", &more, Some(NOW)),
        set_answer(ME, ["", refused, "", ""])
    );
    let more = create(&[entry("k1", SUB, &blob, &hold(NOW + WEEK))]);
    let answer = vault.answer(ME, "EmailSubmission/set", &more, Some(NOW));
    assert!(answer.contains(r#""state":"held""#), "{answer}");
}

#[test]
fn the_same_create_twice_is_one_submission() {
    let vault = Vault::new(&[ME]);
    let blob = vault.blob(ME, 1);
    let one = create(&[entry("k1", SUB, &blob, "")]);
    vault.answer(ME, "EmailSubmission/set", &one, Some(NOW));
    assert_eq!(
        vault.answer(ME, "EmailSubmission/set", &one, Some(NOW)),
        set_answer(ME, ["", &exists("k1", SUB), "", ""])
    );
    // Under two creation ids in one call: the first makes it.
    let other = vault.blob(ME, 2);
    let two = create(&[
        entry("a", &hex(9), &other, ""),
        entry("b", &hex(9), &other, ""),
    ]);
    let answer = vault.answer(ME, "EmailSubmission/set", &two, Some(NOW));
    assert!(answer.contains(r#""created":{"a":{"#), "{answer}");
    assert!(answer.contains(&exists("b", &hex(9))), "{answer}");
    // After a cancel.
    vault.answer(ME, "EmailSubmission/set", &cancel(SUB), Some(NOW));
    assert_eq!(
        vault.answer(ME, "EmailSubmission/set", &one, Some(NOW)),
        set_answer(ME, ["", &exists("k1", SUB), "", ""])
    );
    let more = format!(r#","ids":["{SUB}"],"properties":["state"]"#);
    let listed = vault.answer(ME, "EmailSubmission/get", &more, None);
    assert!(listed.contains(r#""state":"canceled""#), "{listed}");
}

#[test]
fn the_order_of_refusals() {
    let vault = Vault::new(&[ME]);
    let blob = vault.blob(ME, 1);
    let first = create(&[entry("k1", SUB, &blob, "")]);
    vault.answer(ME, "EmailSubmission/set", &first, Some(NOW));
    let late = hold(NOW + WEEK + 1);
    let held = r#""k1":{"type":"invalidProperties","properties":["holdUntil"]}"#.to_owned();
    // The upload is used now, so each of these is wrong in two ways.
    for (id, member, refused) in [
        (SUB.to_owned(), late.clone(), exists("k1", SUB)),
        (SUB.to_owned(), String::new(), exists("k1", SUB)),
        (hex(9), late, held),
    ] {
        let more = create(&[entry("k1", &id, &blob, &member)]);
        assert_eq!(
            vault.answer(ME, "EmailSubmission/set", &more, Some(NOW)),
            set_answer(ME, ["", &refused, "", ""])
        );
    }
}

#[test]
fn a_blob_that_cannot_be_sent() {
    let vault = Vault::new(&[ME, 2]);
    let used = vault.blob(ME, 1);
    let first = create(&[entry("k1", &hex(1), &used, "")]);
    vault.answer(ME, "EmailSubmission/set", &first, Some(NOW));
    vault.upload(ME, &hex(2), b"sealed", NOW);
    vault.upload(ME, &hex(3), b"", NOW + 100);
    let theirs = vault.blob(2, 4);
    let refused = set_answer(ME, ["", r#""k1":{"type":"blobNotFound"}"#, "", ""]);
    for blob in [used, hex(2), hex(3), theirs, hex(5)] {
        let more = create(&[entry("k1", SUB, &blob, "")]);
        assert_eq!(
            vault.answer(ME, "EmailSubmission/set", &more, Some(NOW)),
            refused,
            "{blob}"
        );
    }
}

#[test]
fn a_cancel() {
    let vault = Vault::new(&[ME]);
    let (queued, held) = (hex(1), hex(2));
    let two = create(&[
        entry("a", &queued, &vault.blob(ME, 1), ""),
        entry("b", &held, &vault.blob(ME, 2), &hold(NOW + 60)),
    ]);
    vault.answer(ME, "EmailSubmission/set", &two, Some(NOW));
    for id in [&queued, &held, &queued] {
        let null = format!(r#""{id}":null"#);
        assert_eq!(
            vault.answer(ME, "EmailSubmission/set", &cancel(id), Some(NOW)),
            set_answer(ME, ["", "", &null, ""])
        );
    }
    let unknown = format!(r#""{SUB}":{{"type":"notFound"}}"#);
    assert_eq!(
        vault.answer(ME, "EmailSubmission/set", &cancel(SUB), Some(NOW)),
        set_answer(ME, ["", "", "", &unknown])
    );
}

/// An id that another account has is an id that nobody has, it is free here, and nothing of theirs changes.
#[test]
fn inv_11_another_accounts_submission_is_not_there() {
    let vault = Vault::new(&[ME, 2]);
    let theirs = vault.blob(2, 1);
    let more = create(&[entry("k1", SUB, &theirs, "")]);
    vault.answer(2, "EmailSubmission/set", &more, Some(NOW));
    let before = vault.files(2);
    let get = |id: &str| {
        let more = format!(r#","ids":["{id}"]"#);
        vault.answer(ME, "EmailSubmission/get", &more, None)
    };
    let call_off = |id: &str| vault.answer(ME, "EmailSubmission/set", &cancel(id), Some(NOW));
    let nobodys = hex(9);
    assert_eq!(get(SUB), get(&nobodys).replace(&nobodys, SUB));
    assert_eq!(call_off(SUB), call_off(&nobodys).replace(&nobodys, SUB));
    let mine = create(&[entry("k1", SUB, &vault.blob(ME, 3), "")]);
    let answer = vault.answer(ME, "EmailSubmission/set", &mine, Some(NOW));
    assert!(answer.contains(r#""state":"queued""#), "{answer}");
    call_off(SUB);
    assert!(vault.files(2) == before, "a file of account 2 changed");
    let more = format!(r#","ids":["{SUB}"],"properties":["state"]"#);
    let listed = vault.answer(2, "EmailSubmission/get", &more, None);
    assert!(listed.contains(r#""state":"queued""#), "{listed}");
}

#[test]
fn get_gives_each_id_once_and_in_order() {
    let vault = Vault::new(&[ME]);
    for byte in [3, 1] {
        let more = create(&[entry("k1", &hex(byte), &vault.blob(ME, byte), "")]);
        vault.answer(ME, "EmailSubmission/set", &more, Some(NOW));
    }
    let get = |ids: String| {
        let more = format!(r#","ids":{ids},"properties":[]"#);
        vault.answer(ME, "EmailSubmission/get", &more, None)
    };
    let expected = |list: &[u8], not_found: &[u8]| {
        let quoted = |bytes: &[u8], head: &str, tail: &str| {
            let all: Vec<_> = bytes
                .iter()
                .map(|&b| format!("{head}{}{tail}", hex(b)))
                .collect();
            all.join(",")
        };
        format!(
            r#"{{"accountId":"{}","list":[{}],"notFound":[{}]}}"#,
            text_of(ME),
            quoted(list, r#"{"id":""#, r#""}"#),
            quoted(not_found, "\"", "\"")
        )
    };
    let asked = [4, 3, 2, 1, 3, 4]
        .map(|b| format!(r#""{}""#, hex(b)))
        .join(",");
    assert_eq!(get(format!("[{asked}]")), expected(&[1, 3], &[2, 4]));
    assert_eq!(get("null".to_owned()), expected(&[1, 3], &[]));
    assert_eq!(get("[]".to_owned()), expected(&[], &[]));
}

#[test]
fn updated_is_the_same_in_both_answers() {
    let vault = Vault::new(&[ME]);
    let more = create(&[entry("k1", SUB, &vault.blob(ME, 1), "")]);
    let answer = vault.answer(ME, "EmailSubmission/set", &more, None);
    let updated = answer.split(r#""updated":"#).nth(1).unwrap();
    let updated = updated.split('}').next().unwrap();
    let more = format!(r#","ids":["{SUB}"],"properties":["updated"]"#);
    let listed = vault.answer(ME, "EmailSubmission/get", &more, None);
    assert!(
        listed.contains(&format!(r#""updated":{updated}}}"#)),
        "{listed}"
    );
}

#[test]
fn the_port_hears_of_a_create_that_commits_and_of_nothing_else() {
    static HEARD: Mutex<Vec<[u8; 16]>> = Mutex::new(Vec::new());
    assert!(on_submission_created(|account| HEARD
        .lock()
        .unwrap()
        .push(account.0)));
    assert!(!on_submission_created(|_| {}));
    // An account that no other test has: the port is one for the process.
    let vault = Vault::new(&[77]);
    let heard = || {
        HEARD
            .lock()
            .unwrap()
            .iter()
            .filter(|a| **a == [77; 16])
            .count()
    };
    let refused = create(&[entry("k1", SUB, &hex(5), "")]);
    vault.answer(77, "EmailSubmission/set", &refused, None);
    assert_eq!(heard(), 0, "refused");
    let two = create(&[
        entry("a", &hex(1), &vault.blob(77, 1), ""),
        entry("b", &hex(2), &vault.blob(77, 2), ""),
    ]);
    vault.answer(77, "EmailSubmission/set", &two, None);
    assert_eq!(heard(), 1, "one call for the call that committed");
    vault.answer(77, "EmailSubmission/set", &cancel(&hex(1)), None);
    assert_eq!(heard(), 1, "a cancel");
}

fn stored(state: &str, failure: Option<&str>) -> Submission {
    Submission {
        id: [1; 16],
        recipients: 1,
        hold_until: None,
        state: state.to_owned(),
        failure: failure.map(str::to_owned),
        updated: 5,
    }
}

#[test]
fn each_state_has_its_word() {
    use SubmissionFailure::{KeyExpired, Refused, Undelivered};
    use SubmissionState as State;
    let all = |stored| object(stored, [true; 5]);
    for (word, state) in [
        ("held", State::Held),
        ("queued", State::Queued),
        ("sending", State::Sending),
        ("delivered", State::Delivered),
        ("failed", State::Failed),
        ("canceled", State::Canceled),
        ("unknown", State::Unknown),
    ] {
        let object = all(stored(word, None)).unwrap();
        assert_eq!(object.state, Some(state), "{word}");
        assert_eq!(object.failure, Given::Null, "{word}");
    }
    for (word, failure) in [
        ("keyExpired", KeyExpired),
        ("refused", Refused),
        ("undelivered", Undelivered),
    ] {
        let object = all(stored("failed", Some(word))).unwrap();
        assert_eq!(object.failure, Given::Value(failure), "{word}");
    }
    let fault = Err(MethodErrorType::ServerFail);
    assert_eq!(all(stored("lost", None)), fault);
    assert_eq!(all(stored("failed", Some("lost"))), fault);
    // A stored number without a form on the wire.
    let unwritable: [fn(&mut Submission); 3] = [
        |s| s.recipients = 0,
        |s| s.updated = -1,
        |s| s.hold_until = Some(-1),
    ];
    for spoil in unwritable {
        let mut submission = stored("queued", None);
        spoil(&mut submission);
        assert_eq!(all(submission), fault);
    }
    // A value that was not asked for is not looked at.
    assert!(object(stored("lost", Some("lost")), [false; 5]).is_ok());
}

#[test]
fn each_refusal_has_its_name() {
    let id = SubmissionId([1; 16]);
    let only = SetError::Only;
    let property = |name: &str| SetError::InvalidProperties {
        properties: vec![name.to_owned()],
    };
    for (why, error) in [
        (Refused::Exists, SetError::AlreadyExists { existing_id: id }),
        (Refused::TooMany, only(SetErrorName::OverQuota)),
        (Refused::HoldTooLong, property("holdUntil")),
        (Refused::KeyNotValid, property("keyId")),
        (Refused::NoSuchUpload, only(SetErrorName::BlobNotFound)),
        (Refused::NotFound, only(SetErrorName::NotFound)),
        (Refused::CannotUnsend, only(SetErrorName::CannotUnsend)),
    ] {
        assert_eq!(refused(why, id), error);
    }
}

fn error(kind: &str) -> String {
    format!(r#"["error",{{"type":"{kind}"}},"c0"]"#)
}

#[test]
fn bad_arguments_come_first() {
    let vault = Vault::new(&[ME]);
    let reference = r##","#ids":{"resultOf":"c0","name":"Mailbox/get","path":"/ids"}"##;
    let recipients = |count: &str| {
        let entry = entry("k", SUB, BLOB, "");
        create(&[entry.replace(":2", &format!(":{count}"))])
    };
    let bad = [
        (
            "EmailSubmission/get",
            r#","ids":null,"unknown":1"#.to_owned(),
        ),
        ("EmailSubmission/get", format!(r#","ids":null{reference}"#)),
        ("EmailSubmission/get", String::new()),
        ("EmailSubmission/set", r#","unknown":1"#.to_owned()),
        ("EmailSubmission/set", reference.to_owned()),
        ("EmailSubmission/set", r#","destroy":[]"#.to_owned()),
        ("EmailSubmission/set", recipients("0")),
        ("EmailSubmission/set", recipients("101")),
        (
            "EmailSubmission/set",
            cancel(SUB).replace("canceled", "queued"),
        ),
    ];
    for (method, more) in bad {
        let before = vault.asked.load(Ordering::Relaxed);
        assert_eq!(
            vault.call(ME, method, &more, None),
            error("invalidArguments"),
            "{method} {more}"
        );
        let after = vault.asked.load(Ordering::Relaxed);
        assert_eq!(after, before, "the store was asked: {method}");
    }
    // 1 and 100 recipients pass: there is no such upload.
    for count in ["1", "100"] {
        let answer = vault.answer(ME, "EmailSubmission/set", &recipients(count), None);
        assert!(answer.contains("blobNotFound"), "{answer}");
    }
}

#[test]
fn inv_7_a_failure_shows_nothing() {
    let vault = Vault::new(&[ME]);
    for (method, more) in [
        ("EmailSubmission/get", r#","ids":["secret"]"#),
        ("EmailSubmission/set", r#","create":{"secret":{}}"#),
    ] {
        let answer = vault.call(ME, method, more, None);
        assert_eq!(answer, error("invalidArguments"), "{method}");
    }
}

#[test]
fn a_create_and_a_cancel_in_one_call() {
    let vault = Vault::new(&[ME]);
    let entry = entry("k1", SUB, &vault.blob(ME, 1), "");
    let more = format!("{}{}", create(&[entry]), cancel(SUB));
    let made = format!(
        r#""k1":{{"id":"{SUB}","holdUntil":null,"state":"queued","failure":null,"updated":{NOW}}}"#
    );
    let canceled = format!(r#""{SUB}":null"#);
    assert_eq!(
        vault.answer(ME, "EmailSubmission/set", &more, Some(NOW)),
        set_answer(ME, [&made, "", &canceled, ""])
    );
    let more = format!(r#","ids":["{SUB}"],"properties":["state"]"#);
    let listed = vault.answer(ME, "EmailSubmission/get", &more, None);
    assert!(listed.contains(r#""state":"canceled""#), "{listed}");
}

#[test]
fn each_of_two_cancels_gets_its_own_result() {
    let vault = Vault::new(&[ME]);
    let (there, not_there) = (hex(1), hex(2));
    let more = create(&[entry("k1", &there, &vault.blob(ME, 1), "")]);
    vault.answer(ME, "EmailSubmission/set", &more, Some(NOW));
    let both = format!(
        r#","update":{{"{there}":{{"state":"canceled"}},"{not_there}":{{"state":"canceled"}}}}"#
    );
    let canceled = format!(r#""{there}":null"#);
    let unknown = format!(r#""{not_there}":{{"type":"notFound"}}"#);
    assert_eq!(
        vault.answer(ME, "EmailSubmission/set", &both, Some(NOW)),
        set_answer(ME, ["", "", &canceled, &unknown])
    );
}

#[test]
fn get_without_properties_gives_every_member() {
    let vault = Vault::new(&[ME]);
    let more = create(&[entry("k1", SUB, &vault.blob(ME, 1), "")]);
    vault.answer(ME, "EmailSubmission/set", &more, Some(NOW));
    let expected = format!(
        r#"{{"accountId":"{}","list":[{{"id":"{SUB}","recipientCount":2,"holdUntil":null,"state":"queued","failure":null,"updated":{NOW}}}],"notFound":[]}}"#,
        text_of(ME)
    );
    for properties in ["", r#","properties":null"#] {
        let more = format!(r#","ids":["{SUB}"]{properties}"#);
        assert_eq!(
            vault.answer(ME, "EmailSubmission/get", &more, None),
            expected,
            "{properties:?}"
        );
    }
}

/// The port runs after the commit, so a second handle reads the new row from inside it.
#[test]
fn a_wake_finds_the_held_row_also_beside_a_refused_entry() {
    let vault = Vault::new(&[ME]);
    let more = create(&[
        entry("a", &hex(1), &vault.blob(ME, 1), &hold(NOW + 60)),
        entry("b", &hex(2), &hex(5), ""),
    ]);
    let body = format!(r#"{{"accountId":"{}"{more}}}"#, text_of(ME));
    let mut budget = inkfold_wire::Budget {
        bytes: 1_048_576,
        items: 65_536,
        depth: 16,
    };
    let call: SubmissionSet = inkfold_wire::read(body.as_bytes(), &mut budget).unwrap();
    let heard = RefCell::new(Vec::new());
    let port = |account: AccountId| {
        let rows = vault.handle(ME).submissions(&[bytes(&hex(1))]).unwrap();
        let states: Vec<String> = rows.into_iter().map(|row| row.state).collect();
        heard.borrow_mut().push((account.0, states));
    };
    let now = UNIX_EPOCH + Duration::from_secs(NOW);
    apply(&vault.handle(ME), call, now, &port).unwrap();
    assert_eq!(
        heard.into_inner(),
        [(account_bytes(ME), vec!["held".to_owned()])]
    );
}

#[test]
fn the_key_id_is_stored() {
    /// The bytes that `KEY` writes.
    const KEY_BYTES: [u8; 32] = [
        0x68, 0x7b, 0x9b, 0x2c, 0x70, 0xa5, 0xc6, 0x65, 0xce, 0xb2, 0x7f, 0xb2, 0x97, 0x61, 0xee,
        0xd9, 0x16, 0x88, 0x65, 0x08, 0x51, 0x38, 0xfd, 0x6e, 0x12, 0xc1, 0x33, 0x62, 0xd7, 0x11,
        0xff, 0x41,
    ];
    let vault = Vault::new(&[ME]);
    let holds_the_key = || {
        let files = vault.files(ME);
        files
            .values()
            .any(|file| file.windows(32).any(|part| part == KEY_BYTES))
    };
    let more = create(&[entry("k1", SUB, &vault.blob(ME, 1), "")]);
    assert!(!holds_the_key());
    vault.answer(ME, "EmailSubmission/set", &more, Some(NOW));
    assert!(holds_the_key());
}

/// `ids: null` gives 256 of the open submissions, those that changed last.
#[test]
fn get_without_ids_gives_256() {
    let vault = Vault::new(&[ME]);
    let id = |n: u32| format!("{n:032x}");
    let entry_of = |n: u32| {
        vault.upload(ME, &id(n), b"sealed", 4_000_000_000);
        entry(&format!("k{n}"), &id(n), &id(n), "")
    };
    // The last id first and earlier, so it is the one that changed longest ago.
    let first = create(&[entry_of(257)]);
    vault.answer(ME, "EmailSubmission/set", &first, Some(NOW));
    let rest = create(&(1..=256).map(entry_of).collect::<Vec<_>>());
    vault.answer(ME, "EmailSubmission/set", &rest, Some(NOW + 1));
    let listed: Vec<_> = (1..=256)
        .map(|n| format!(r#"{{"id":"{}"}}"#, id(n)))
        .collect();
    assert_eq!(
        vault.answer(
            ME,
            "EmailSubmission/get",
            r#","ids":null,"properties":[]"#,
            None
        ),
        format!(
            r#"{{"accountId":"{}","list":[{}],"notFound":[]}}"#,
            text_of(ME),
            listed.join(",")
        )
    );
}

#[test]
fn a_busy_store_is_not_told_as_server_fail() {
    let vault = Vault::new(&[ME]);
    let more = create(&[entry("k1", SUB, &vault.blob(ME, 1), "")]);
    // Opening the account asks too: the connection refused is the first one after that.
    let before = vault.asked.load(Ordering::Relaxed);
    vault.handle(ME);
    let opening = vault.asked.load(Ordering::Relaxed) - before;
    for (method, more) in [
        ("EmailSubmission/get", r#","ids":null"#),
        ("EmailSubmission/set", more.as_str()),
    ] {
        vault.busy.store(opening + 1, Ordering::Relaxed);
        assert_eq!(
            vault.call(ME, method, more, None),
            error("serverUnavailable"),
            "{method}"
        );
        assert_eq!(vault.busy.load(Ordering::Relaxed), 0, "not asked: {method}");
    }
}

#[test]
fn a_null_hold_is_null_in_get() {
    let vault = Vault::new(&[ME]);
    let more = create(&[entry("k1", SUB, &vault.blob(ME, 1), r#","holdUntil":null"#)]);
    vault.answer(ME, "EmailSubmission/set", &more, Some(NOW));
    let more = format!(r#","ids":["{SUB}"],"properties":["holdUntil"]"#);
    assert_eq!(
        vault.answer(ME, "EmailSubmission/get", &more, None),
        format!(
            r#"{{"accountId":"{}","list":[{{"id":"{SUB}","holdUntil":null}}],"notFound":[]}}"#,
            text_of(ME)
        )
    );
}
