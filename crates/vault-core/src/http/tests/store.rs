//! Which files of `vault-core` can reach an account's data (INV-11). `xtask/layers.txt` holds the crate and not the
//! place, so the first tests read the sources. Then the calls of `POST /jmap` on the real store and the real pool
//! (card T18b2c): the check of the caller, the devices and the methods are the test's own.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::ready;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use inkfold_jmap::{Capability, Handler, Method, Ready, Role, Served, store_failed};
use inkfold_store::{
    AccountStore, AccountUuid, AuthContext, BlobId, Budget, CreateAccount, Created, Databases,
    Lease, LeaseError, MessageStore, StoreError, database_path,
};
use inkfold_tenancy::{AccountDbPool, Error};
use inkfold_wire::{AccountId, Answer, Arguments, DeviceId, MethodErrorType};

use super::bodies::{announced, of};
use super::fakes::{NONCE, World};
use super::limits::logged;
use super::*;
use crate::http::answer::Nonce;
use crate::http::api::{Api, Logins, Member, NoLogin};
use crate::http::serve::{Caller, Checks, Ended, FirstStep};
use crate::methods::{NotKnown, Standing, StoreMethods};

/// The files below `src` that hold `text`, but for the tests.
fn files_with(text: &str) -> Vec<String> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    let mut directories = vec![src.clone()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.file_stem().unwrap() == "tests" {
                continue;
            }
            if path.is_dir() {
                directories.push(path);
            } else if fs::read_to_string(&path).unwrap().contains(text) {
                let name = path.strip_prefix(&src).unwrap();
                found.push(name.to_str().unwrap().to_owned());
            }
        }
    }
    found.sort();
    found
}

/// A card that needs another place changes the list in its own pull request, where the CTO reads it.
#[test]
fn inv_11_one_file_opens_accounts() {
    for name in ["AuthContext", "MessageStore"] {
        assert_eq!(
            files_with(name),
            ["methods.rs", "upload_store.rs"],
            "{name}"
        );
    }
    // Each type that is made, by the file that makes it. `start.rs` makes the sweep's type once, at the start, and no
    // type with which an account is opened or written (card T20d1a).
    let mut made = Vec::new();
    for file in files_with("made_by_vault_core") {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join(&file);
        let source = fs::read_to_string(path).unwrap();
        for (at, _) in source.match_indices("made_by_vault_core") {
            let before = source[..at].trim_end_matches("::");
            let name = before.rsplit(|c: char| !c.is_alphanumeric() && c != '_');
            made.push(format!("{file} {}", name.take(1).collect::<String>()));
        }
    }
    assert_eq!(
        made,
        [
            "methods.rs AuthContext",
            "start.rs SweepAccount",
            "upload_store.rs AuthContext"
        ]
    );
    assert!(!files_with("AccountDbPool").contains(&"start.rs".to_owned()));
}

/// `UploadStore` takes a bare account id, so whoever can call it can write into any account.
#[test]
fn inv_11_one_file_stores_uploads() {
    assert_eq!(files_with(".put("), ["upload.rs"]);
    assert_eq!(files_with("::put("), [""; 0]);
    assert_eq!(files_with("UploadStore"), ["upload_store.rs"]);
}

const WAIT: Duration = Duration::from_secs(30);
const SERVED: [Capability; 3] = [
    Capability::Submission,
    Capability::Crypto,
    Capability::Admin,
];
/// Every method that is not deferred, and whether it changes state.
const METHODS: [(&str, Method, bool); 22] = [
    ("Mailbox/get", Method::MailboxGet, false),
    ("Mailbox/changes", Method::MailboxChanges, false),
    ("Mailbox/set", Method::MailboxSet, true),
    ("EncryptedEmail/get", Method::EncryptedEmailGet, false),
    ("EncryptedEmail/query", Method::EncryptedEmailQuery, false),
    (
        "EncryptedEmail/changes",
        Method::EncryptedEmailChanges,
        false,
    ),
    ("EncryptedEmail/set", Method::EncryptedEmailSet, true),
    ("Thread/get", Method::ThreadGet, false),
    ("EmailSubmission/get", Method::EmailSubmissionGet, false),
    ("EmailSubmission/set", Method::EmailSubmissionSet, true),
    ("Key/get", Method::KeyGet, false),
    ("Key/set", Method::KeySet, true),
    ("Device/get", Method::DeviceGet, false),
    ("Device/set", Method::DeviceSet, true),
    ("Device/revoke", Method::DeviceRevoke, true),
    ("Device/renewCert", Method::DeviceRenewCert, true),
    ("Alias/get", Method::AliasGet, false),
    ("Alias/set", Method::AliasSet, true),
    ("KeyLookup/query", Method::KeyLookupQuery, false),
    ("PushSubscription/get", Method::PushSubscriptionGet, false),
    ("PushSubscription/set", Method::PushSubscriptionSet, true),
    ("Quota/get", Method::QuotaGet, false),
];

/// What the handlers did: `judged` or `ran`, and the account. A handler is a plain function, so it stands here, and
/// each test has accounts of its own.
static DONE_BY: Mutex<Vec<(&str, String)>> = Mutex::new(Vec::new());
/// The accounts whose device a handler revoked.
static REVOKED_BY_A_CALL: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn did(account: &str) -> Vec<&'static str> {
    let done = DONE_BY.lock().unwrap();
    let of_one = done.iter().filter(|(_, whose)| whose == account);
    of_one.map(|(what, _)| *what).collect()
}

/// Takes `accountId` and nothing else.
fn judged(arguments: Arguments) -> Result<String, MethodErrorType> {
    let read = arguments.into_type::<BTreeMap<String, String>>();
    let mut read = read.map_err(|_| MethodErrorType::InvalidArguments)?;
    let account = read.remove("accountId");
    let account = account.filter(|_| read.is_empty());
    let account = account.ok_or(MethodErrorType::InvalidArguments)?;
    DONE_BY.lock().unwrap().push(("judged", account.clone()));
    Ok(account)
}

/// Answers what the account that it was given holds.
fn usage(account: String) -> Ready {
    Box::new(move |handle| {
        DONE_BY.lock().unwrap().push(("ran", account));
        let used = handle.usage().map_err(store_failed)?.used;
        Answer::of(&BTreeMap::from([("used", used)])).map_err(|_| MethodErrorType::ServerFail)
    })
}

fn take(arguments: Arguments) -> Result<Ready, MethodErrorType> {
    judged(arguments).map(usage)
}

/// Revokes the device that calls.
fn revoke(arguments: Arguments) -> Result<Ready, MethodErrorType> {
    let account = judged(arguments)?;
    REVOKED_BY_A_CALL.lock().unwrap().insert(account.clone());
    Ok(usage(account))
}

static TABLE: [(Method, Handler); 22] = {
    let mut table: [(Method, Handler); 22] = [(Method::QuotaGet, take); 22];
    let mut at = 0;
    while at < table.len() {
        table[at].0 = METHODS[at].1;
        if matches!(METHODS[at].1, Method::DeviceRevoke) {
            table[at].1 = revoke;
        }
        at += 1;
    }
    table
};

/// Good arguments, and then the method itself fails.
fn fails(arguments: Arguments, error: StoreError) -> Result<Ready, MethodErrorType> {
    let account = judged(arguments)?;
    Ok(Box::new(move |_| {
        DONE_BY.lock().unwrap().push(("ran", account));
        Err(store_failed(error))
    }))
}

static FAILING: [(Method, Handler); 3] = [
    (Method::MailboxSet, |a| fails(a, StoreError::StateMismatch)),
    (Method::MailboxChanges, |a| {
        fails(a, StoreError::CannotCalculateChanges)
    }),
    (Method::QuotaGet, take),
];

#[derive(Default)]
struct Devices {
    revoked: Mutex<BTreeSet<(DeviceId, AccountId)>>,
    fails: AtomicBool,
}

impl Standing for Devices {
    fn stands(&self, device: DeviceId, account: AccountId) -> Result<bool, NotKnown> {
        if self.fails.load(Ordering::SeqCst) {
            return Err(NotKnown);
        }
        let by_a_call = REVOKED_BY_A_CALL.lock().unwrap();
        Ok(!by_a_call.contains(&account.to_text())
            && !self.revoked.lock().unwrap().contains(&(device, account)))
    }
}

/// A caller. The token names the account, and the proof the device and the role: `1.m`.
struct Who {
    account: AccountId,
    proof: String,
}

fn device(number: u8) -> DeviceId {
    DeviceId([number; 16])
}

impl Member for Who {
    fn account(&self) -> AccountId {
        self.account
    }

    fn role(&self) -> Role {
        match self.proof.split_once('.').unwrap().1 {
            "o" => Role::Owner,
            "a" => Role::Admin,
            _ => Role::Member,
        }
    }

    fn device(&self) -> DeviceId {
        device(self.proof.split_once('.').unwrap().0.parse().unwrap())
    }
}

/// Every check passes.
struct Gate;

impl Checks for Gate {
    type Token = String;
    type Step = String;
    type Accepted = Who;

    fn serving(&self) -> impl Future<Output = bool> + Send {
        ready(true)
    }

    fn token(&self, text: &str) -> impl Future<Output = Option<String>> + Send {
        ready(text.strip_prefix("of-").map(str::to_owned))
    }

    fn first_step(
        &self,
        account: String,
        proof: &str,
        _: &str,
        _: &str,
    ) -> impl Future<Output = FirstStep<String>> + Send {
        let caller = Caller {
            account,
            lives: Duration::from_mins(15),
            step: proof.to_owned(),
        };
        ready(FirstStep::Passed(caller, Nonce::new(NONCE).unwrap()))
    }

    fn second_step(
        &self,
        caller: Caller<String>,
        _: [u8; 32],
    ) -> impl Future<Output = Result<Who, Ended>> + Send {
        let mut budget = inkfold_wire::Budget {
            bytes: 36,
            items: 0,
            depth: 0,
        };
        ready(Ok(Who {
            account: AccountId::from_text(&caller.account, &mut budget).unwrap(),
            proof: caller.step,
        }))
    }

    fn still_allowed(&self, caller: Who) -> impl Future<Output = Result<Who, Ended>> + Send {
        ready(Ok(caller))
    }
}

struct Alice;

impl Logins for Alice {
    fn login(&self, _: AccountId) -> Result<String, NoLogin> {
        Ok("alice".into())
    }
}

/// The connections that the store asked for, and what the next ones get.
#[derive(Default)]
struct Asked {
    accounts: Mutex<Vec<AccountUuid>>,
    /// Once.
    fails: Mutex<Option<LeaseError>>,
    busy: AtomicBool,
}

struct Joined(Arc<AccountDbPool<AccountUuid>>, Arc<Asked>);

impl Joined {
    fn ask(&self, a: AccountUuid) -> Result<(), LeaseError> {
        self.1.accounts.lock().unwrap().push(a);
        if self.1.busy.load(Ordering::SeqCst) {
            return Err(LeaseError::Busy);
        }
        self.1.fails.lock().unwrap().take().map_or(Ok(()), Err)
    }
}

fn lease_error(error: Error) -> LeaseError {
    match error {
        Error::Busy => LeaseError::Busy,
        Error::NoDatabase => LeaseError::NoDatabase,
        _ => LeaseError::Failed,
    }
}

impl Databases for Joined {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.ask(a)?;
        let lease = self.0.writer(&a, WAIT);
        lease.map(Lease::new).map_err(lease_error)
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.ask(a)?;
        let lease = self.0.reader(&a, WAIT);
        lease.map(Lease::new).map_err(lease_error)
    }
}

/// A vault on a data directory, which goes when the test ends.
struct Real {
    data: PathBuf,
    address: SocketAddr,
    asked: Arc<Asked>,
    devices: Arc<Devices>,
}

impl Drop for Real {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).ok();
    }
}

fn id(number: u8) -> String {
    AccountId([number; 16]).to_text()
}

impl Real {
    /// With these accounts. Each holds an upload of as many bytes as its number.
    async fn with(table: &'static [(Method, Handler)], accounts: &[u8]) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("inkfold-methods-{}-{next}", std::process::id());
        let data = std::env::temp_dir().join(name);
        // A killed run with the same process id may have left it.
        fs::remove_dir_all(&data).ok();
        fs::create_dir(&data).unwrap();
        let (root, started) = (data.clone(), Instant::now());
        let path = move |a: &AccountUuid| database_path(&root, *a);
        let pool = AccountDbPool::new(8_192, path, move || started.elapsed());
        let asked = Arc::new(Asked::default());
        let joined = Joined(Arc::new(pool.unwrap()), Arc::clone(&asked));
        let store = AccountStore::new(&data, joined).unwrap();
        let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
        for &number in accounts {
            let a = AccountUuid([number; 16]);
            fs::create_dir_all(database_path(&data, a).parent().unwrap()).unwrap();
            assert_eq!(create.create(a, 1_000_000), Created::Made);
            let handle = store.account(a, &AuthContext::made_by_vault_core(a));
            let body = vec![0; usize::from(number)];
            let mut budget = Budget::new(body.len());
            let blob = BlobId([1; 16]);
            let added = handle
                .unwrap()
                .add_upload(blob, &mut &body[..], &mut budget, i64::MAX);
            assert_eq!(added, Ok(i64::from(number)));
        }
        asked.accounts.lock().unwrap().clear();
        let devices = Arc::new(Devices::default());
        let methods: StoreMethods<Devices, Who> =
            StoreMethods::new(store, Arc::clone(&devices), table);
        let api = Api::new(base(), Served::new(&SERVED), Alice, methods);
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = bound.local_addr().unwrap();
        let settings = Settings::new(base(), Limits::START).unwrap();
        let uploads = Arc::new(World::default());
        tokio::spawn(listen(bound, settings, Gate, api, uploads));
        Self {
            data,
            address,
            asked,
            devices,
        }
    }

    async fn new(accounts: &[u8]) -> Self {
        Self::with(&TABLE, accounts).await
    }

    async fn connect(&self) -> Client {
        Client(TcpStream::connect(self.address).await.unwrap())
    }

    /// The answer to these calls of this account, from the device and with the role of `proof`.
    async fn ask(&self, account: u8, proof: &str, calls: &[String]) -> Reply {
        let mut client = self.connect().await;
        client.send(post(account, proof, calls)).await;
        let reply = client.reply().await;
        client.0.set_zero_linger().unwrap();
        reply
    }

    /// The accounts that the store asked a connection for since the last look.
    fn asked(&self) -> Vec<String> {
        let asked = std::mem::take(&mut *self.asked.accounts.lock().unwrap());
        asked.iter().map(|a| AccountId(a.0).to_text()).collect()
    }
}

fn post(account: u8, proof: &str, calls: &[String]) -> Vec<u8> {
    let using = [
        "urn:ietf:params:jmap:core",
        "urn:ietf:params:jmap:submission",
        "urn:x-inkfoldmail:crypto",
        "urn:x-inkfoldmail:admin",
    ];
    let calls = calls.join(",");
    let body = format!(r#"{{"using":{using:?},"methodCalls":[{calls}]}}"#);
    let request = of(&id(account), api()).without("DPoP").with("DPoP", proof);
    let mut bytes = announced(request, body.len());
    bytes.extend(body.bytes());
    bytes
}

/// A call with the id `c0`. `more` is what stands behind the account, with its comma.
fn call(name: &str, account: &str, more: &str) -> String {
    format!(r#"["{name}",{{"accountId":"{account}"{more}}},"c0"]"#)
}

fn mine(name: &str, account: u8) -> String {
    call(name, &id(account), "")
}

fn used(name: &str, bytes: u8) -> String {
    format!(r#"["{name}",{{"used":{bytes}}},"c0"]"#)
}

fn error(kind: &str) -> String {
    format!(r#"["error",{{"type":"{kind}"}},"c0"]"#)
}

/// The entries of an answer, without the state of the Session.
fn entries(reply: &Reply) -> &str {
    assert_eq!(reply.status, "HTTP/1.1 200 OK", "{}", reply.body);
    let rest = reply.body.strip_prefix(r#"{"methodResponses":["#).unwrap();
    rest.rsplit_once(r#"],"sessionState":"#).unwrap().0
}

#[test]
fn each_caller_reads_the_own_account() {
    on_loopback(async {
        let vault = Real::new(&[11, 12]).await;
        for account in [11, 12] {
            let reply = vault
                .ask(account, "1.m", &[mine("Quota/get", account)])
                .await;
            assert_eq!(entries(&reply), used("Quota/get", account));
        }
    });
}

#[test]
fn inv_11_every_method_reaches_the_own_account_only() {
    // Another member, an administrator and an owner have accounts. Nobody has the last one.
    let others = [id(22), id(23), id(24), id(25), "install".to_owned()];
    on_loopback(async {
        let vault = Real::new(&[21, 22, 23, 24]).await;
        for (name, _, _) in METHODS {
            let mut refused = None;
            for proof in ["1.m", "1.a", "1.o"] {
                for other in &others {
                    let reply = vault.ask(21, proof, &[call(name, other, "")]).await;
                    assert_eq!(entries(&reply), error("forbidden"), "{name} {other}");
                    assert_eq!(*refused.get_or_insert(reply.clone()), reply, "{name}");
                    assert_eq!(vault.asked(), [""; 0], "{name} {other}");
                }
                let before = did(&id(21)).len();
                let reply = vault.ask(21, proof, &[mine(name, 21)]).await;
                // `Device/revoke` leaves the device of this account revoked.
                REVOKED_BY_A_CALL.lock().unwrap().remove(&id(21));
                assert_eq!(entries(&reply), used(name, 21), "{proof}");
                assert_eq!(did(&id(21))[before..], ["judged", "ran"], "{name}");
                let asked = vault.asked();
                assert!(!asked.is_empty(), "{name}");
                assert!(asked.iter().all(|whose| *whose == id(21)), "{name}");
            }
        }
        for other in &others {
            assert_eq!(did(other), [""; 0], "{other}");
        }
    });
}

#[test]
fn inv_4_a_revoked_device_changes_nothing() {
    on_loopback(async {
        let vault = Real::new(&[31]).await;
        let gone = (device(1), AccountId([31; 16]));
        vault.devices.revoked.lock().unwrap().insert(gone);
        for (name, _, changes) in METHODS {
            let before = did(&id(31)).len();
            let reply = vault.ask(31, "1.m", &[mine(name, 31)]).await;
            if changes {
                assert_eq!(entries(&reply), error("forbidden"), "{name}");
                assert_eq!(did(&id(31)).len(), before, "{name}");
                assert_eq!(vault.asked(), [""; 0], "{name}");
            } else {
                assert_eq!(entries(&reply), used(name, 31), "{name}");
                vault.asked();
            }
        }
        // The other device of the same account is not revoked.
        let reply = vault.ask(31, "2.m", &[mine("Mailbox/set", 31)]).await;
        assert_eq!(entries(&reply), used("Mailbox/set", 31));
    });
}

#[test]
fn inv_4_the_device_is_looked_up_before_each_change() {
    on_loopback(async {
        let vault = Real::new(&[32]).await;
        let calls = [
            mine("Mailbox/set", 32),
            mine("Device/revoke", 32),
            mine("Mailbox/set", 32),
            mine("Quota/get", 32),
        ];
        let reply = vault.ask(32, "1.m", &calls).await;
        let expected = [
            used("Mailbox/set", 32),
            used("Device/revoke", 32),
            error("forbidden"),
            used("Quota/get", 32),
        ];
        assert_eq!(entries(&reply), expected.join(","));
    });
}

#[test]
fn a_look_up_that_fails_is_a_fault() {
    on_loopback(async {
        let vault = Real::new(&[41]).await;
        vault.devices.fails.store(true, Ordering::SeqCst);
        let reply = vault.ask(41, "1.m", &[mine("Mailbox/set", 41)]).await;
        assert_eq!(entries(&reply), error("serverFail"));
        assert_eq!(did(&id(41)), [""; 0]);
        assert_eq!(vault.asked(), [""; 0]);
    });
}

#[test]
fn a_method_that_fails_on_the_open_account_is_answered_with_its_error() {
    on_loopback(async {
        let vault = Real::with(&FAILING, &[111]).await;
        let calls = [
            mine("Mailbox/set", 111),
            mine("Mailbox/changes", 111),
            mine("Quota/get", 111),
        ];
        let reply = vault.ask(111, "1.m", &calls).await;
        let expected = [
            error("stateMismatch"),
            error("cannotCalculateChanges"),
            used("Quota/get", 111),
        ];
        assert_eq!(entries(&reply), expected.join(","));
        assert_eq!(did(&id(111)), ["judged", "ran"].repeat(3));
        // One connection to open the account, and one for `Quota/get`: the failures did not drop the handle.
        assert_eq!(vault.asked(), vec![id(111); 2]);
    });
}

#[test]
fn a_method_that_is_not_built_is_unknown() {
    on_loopback(async {
        let vault = Real::with(inkfold_jmap::HANDLERS, &[51]).await;
        // A revoked device too: the table comes before the second look.
        let gone = (device(1), AccountId([51; 16]));
        vault.devices.revoked.lock().unwrap().insert(gone);
        let built = |method| inkfold_jmap::HANDLERS.iter().any(|row| row.0 == method);
        for (name, _, _) in METHODS.iter().filter(|(_, method, _)| !built(*method)) {
            let reply = vault.ask(51, "1.m", &[mine(name, 51)]).await;
            assert_eq!(entries(&reply), error("unknownMethod"), "{name}");
        }
        assert_eq!(vault.asked(), [""; 0]);
    });
}

#[test]
fn a_busy_store_is_unavailable_and_the_other_calls_run() {
    on_loopback(async {
        // Nobody has made the account 62.
        let vault = Real::new(&[61]).await;
        *vault.asked.fails.lock().unwrap() = Some(LeaseError::Busy);
        let calls = [mine("Quota/get", 61), mine("Quota/get", 61)];
        let reply = vault.ask(61, "1.m", &calls).await;
        let expected = [error("serverUnavailable"), used("Quota/get", 61)];
        assert_eq!(entries(&reply), expected.join(","));
        let reply = vault.ask(62, "1.m", &[mine("Quota/get", 62)]).await;
        assert_eq!(entries(&reply), error("serverFail"));
    });
}

#[test]
fn the_account_is_opened_once_for_a_request() {
    on_loopback(async {
        let vault = Real::new(&[71, 72]).await;
        let mut client = vault.connect().await;
        client.send(post(71, "1.m", &[])).await;
        assert_eq!(entries(&client.reply().await), "");
        assert_eq!(vault.asked(), [""; 0]);
        // One connection to open the account, and one for each call.
        for account in [71, 71, 72] {
            let calls = [mine("Quota/get", account), mine("Quota/get", account)];
            client.send(post(account, "1.m", &calls)).await;
            let one = used("Quota/get", account);
            assert_eq!(entries(&client.reply().await), [one.clone(), one].join(","));
            assert_eq!(vault.asked(), vec![id(account); 3]);
        }
    });
}

#[test]
fn bad_arguments_come_before_a_busy_store() {
    on_loopback(async {
        let vault = Real::new(&[81]).await;
        vault.asked.busy.store(true, Ordering::SeqCst);
        let by_reference = r##","#ids":{"resultOf":"c0","name":"Mailbox/get","path":"/ids"}"##;
        for more in [r#","unknown":"x""#, by_reference] {
            let reply = vault
                .ask(81, "1.m", &[call("Quota/get", &id(81), more)])
                .await;
            assert_eq!(entries(&reply), error("invalidArguments"), "{more}");
        }
        assert_eq!(vault.asked(), [""; 0]);
        let reply = vault.ask(81, "1.m", &[mine("Quota/get", 81)]).await;
        assert_eq!(entries(&reply), error("serverUnavailable"));
    });
}

#[test]
fn the_place_of_the_second_look() {
    on_loopback(async {
        let vault = Real::new(&[91]).await;
        let gone = (device(1), AccountId([91; 16]));
        vault.devices.revoked.lock().unwrap().insert(gone);
        let bad = call("Mailbox/set", &id(91), r#","unknown":"x""#);
        let reply = vault.ask(91, "1.m", &[bad]).await;
        assert_eq!(entries(&reply), error("forbidden"));
    });
}

#[test]
fn inv_7_no_failure_names_the_account_the_device_or_a_path() {
    on_loopback(async {
        logged("");
        let vault = Real::new(&[101]).await;
        let failing = Real::with(&FAILING, &[103]).await;
        let unbuilt = Real::with(inkfold_jmap::HANDLERS, &[104]).await;
        let mut secrets = vec![device(1).to_text()];
        for account in 101..=104 {
            secrets.push(id(account));
            // The directory of an account.
            secrets.push(format!("{account:02x}").repeat(16));
        }
        for data in [&vault.data, &failing.data, &unbuilt.data] {
            secrets.push(data.to_str().unwrap().to_owned());
        }
        let calls = [mine("Mailbox/set", 101)];
        let mut answers = Vec::new();
        *vault.asked.fails.lock().unwrap() = Some(LeaseError::Failed);
        answers.push((vault.ask(101, "1.m", &calls).await, "serverFail"));
        vault.asked.busy.store(true, Ordering::SeqCst);
        answers.push((vault.ask(101, "1.m", &calls).await, "serverUnavailable"));
        let bad = [call("Mailbox/set", &id(101), r#","unknown":"x""#)];
        answers.push((vault.ask(101, "1.m", &bad).await, "invalidArguments"));
        vault.asked.busy.store(false, Ordering::SeqCst);
        // The door's own refusal of another account.
        let other = [mine("Quota/get", 102)];
        answers.push((vault.ask(101, "1.m", &other).await, "forbidden"));
        vault.devices.fails.store(true, Ordering::SeqCst);
        answers.push((vault.ask(101, "1.m", &calls).await, "serverFail"));
        vault.devices.fails.store(false, Ordering::SeqCst);
        let gone = (device(1), AccountId([101; 16]));
        vault.devices.revoked.lock().unwrap().insert(gone);
        answers.push((vault.ask(101, "1.m", &calls).await, "forbidden"));
        // Nobody has made the account 102.
        answers.push((vault.ask(102, "1.m", &other).await, "serverFail"));
        for (name, kind) in [
            ("Mailbox/set", "stateMismatch"),
            ("Mailbox/changes", "cannotCalculateChanges"),
        ] {
            let reply = failing.ask(103, "1.m", &[mine(name, 103)]).await;
            answers.push((reply, kind));
        }
        let reply = unbuilt.ask(104, "1.m", &[mine("Quota/get", 104)]).await;
        answers.push((reply, "unknownMethod"));
        for (reply, kind) in &answers {
            assert_eq!(entries(reply), error(kind));
        }
        for secret in secrets {
            assert_eq!(logged(&secret), 0, "{secret}");
            for (reply, _) in &answers {
                assert!(!entries(reply).contains(&secret), "{secret}");
            }
        }
    });
}

/// The measurement of card T19a2, deliverable 5. Not to be merged. `PHASE` is `fill` or one of the shapes, and `DIR`
/// is an empty directory for the first run. Each run is a process of its own.
mod measure {
    use inkfold_store::{Delivery, InsertDelivery, Inserted, MailboxSet, NewMailbox};

    use super::*;

    const MOST: usize = 8_388_608;
    const HALF: usize = 524_288;
    /// A call id that nearly fills the request.
    const LONG: usize = 1_047_000;
    const NUMBERS: [&str; 9] = ["e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8", "e9"];

    fn status_line(name: &str) -> u64 {
        let text = fs::read_to_string("/proc/self/status").unwrap();
        let line = text.lines().find(|line| line.starts_with(name)).unwrap();
        let kib: u64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        kib * 1024
    }

    /// The status line, the length of the body, and the body if it is wanted.
    async fn exchange(address: SocketAddr, request: &[u8], keep: bool) -> (String, usize, Vec<u8>) {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(request).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        let status = head.lines().next().unwrap().to_owned();
        let length: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .map_or(0, |value| value.parse().unwrap());
        let (mut left, mut body) = (length, Vec::new());
        let mut piece = vec![0; 0x1_0000];
        while left > 0 {
            let read = stream.read(&mut piece).await.unwrap();
            assert!(read > 0);
            left -= read;
            if keep {
                body.extend_from_slice(&piece[..read]);
            }
        }
        (status, length, body)
    }

    fn get(sixth: &str, id_of_call: &str) -> String {
        let mut ids: Vec<&str> = NUMBERS[..5].to_vec();
        ids.push(sixth);
        let account = id(1);
        format!(
            r#"["EncryptedEmail/get",{{"accountId":"{account}","ids":{ids:?}}},"{id_of_call}"]"#
        )
    }

    #[test]
    fn measure_encrypted_email_get() {
        on_loopback(run());
    }

    async fn run() {
        let phase = std::env::var("PHASE").unwrap();
        let data = PathBuf::from(std::env::var("DIR").unwrap());
        let (root, started) = (data.clone(), Instant::now());
        let path = move |a: &AccountUuid| database_path(&root, *a);
        let pool = AccountDbPool::new(8_192, path, move || started.elapsed()).unwrap();
        let joined = Joined(Arc::new(pool), Arc::new(Asked::default()));
        let store = AccountStore::new(&data, joined).unwrap();
        let a = AccountUuid([1; 16]);
        let filling = phase == "fill";
        if filling {
            let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
            fs::create_dir_all(database_path(&data, a).parent().unwrap()).unwrap();
            assert_eq!(create.create(a, 1_000_000_000), Created::Made);
            let handle = store
                .account(a, &AuthContext::made_by_vault_core(a))
                .ok()
                .unwrap();
            let inbox = NewMailbox {
                role: Some("inbox"),
                enc_name: b"name",
                parent: None,
                sort: 0,
            };
            let set = MailboxSet {
                if_in_state: None,
                create: &[inbox],
                update: &[],
                destroy: &[],
                most: 256,
            };
            handle.set_mailboxes(&set, |_| Some(())).unwrap();
        }
        let names = AtomicUsize::new(1);
        let random = move || Some((names.fetch_add(1, Ordering::Relaxed) as u128).to_le_bytes());
        let insert = InsertDelivery::made_by_vault_core(Arc::clone(&store), random);
        let methods: StoreMethods<Devices, Who> =
            StoreMethods::new(store, Arc::new(Devices::default()), inkfold_jmap::HANDLERS);
        let api = Api::new(base(), Served::new(&SERVED), Alice, methods);
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = bound.local_addr().unwrap();
        let settings = Settings::new(base(), Limits::START).unwrap();
        tokio::spawn(listen(
            bound,
            settings,
            Gate,
            api,
            Arc::new(World::default()),
        ));

        if filling {
            let deliver = |number: u8, pkesk: usize, envelope: usize| {
                let delivery = Delivery {
                    id: [number; 16],
                    routing: &[7; 39],
                    pkesk: &vec![1; pkesk],
                    envelope: &vec![2; envelope],
                    edge_sig: [3; 64],
                    seal_epoch: 1,
                    received_hour: 494_112,
                    size_bucket: 2,
                    mailbox: inkfold_store::Role::Inbox,
                    body_length: 4,
                    body: &mut &b"body"[..],
                    budget: &mut Budget::new(16_777_216),
                    now: std::time::SystemTime::now(),
                };
                assert_eq!(insert.insert(a, delivery), Inserted::Committed);
            };
            for number in 1..=5 {
                deliver(number, HALF, HALF);
            }
            deliver(6, 3, 3);
            let request = post(1, "1.m", &[get("e6", "c0")]);
            let (_, _, body) = exchange(address, &request, true).await;
            let body = String::from_utf8(body).unwrap();
            let from = body.find(r#"["EncryptedEmail/get","#).unwrap() + 22;
            let to = body.rfind(r#","c0"]],"sessionState""#).unwrap();
            let base = to - from;
            // e7: the answer has exactly the most. e8: the most less what a short call id takes beside it. e9: less
            // what a long one takes.
            for (number, target) in [(7, MOST), (8, MOST - 28), (9, MOST - 26 - LONG)] {
                let characters = target - base + 4;
                let (pkesk, characters) = match characters % 4 {
                    1 => (4, characters - 2),
                    _ => (3, characters),
                };
                deliver(number, pkesk, characters * 3 / 4);
            }
            return;
        }

        let long = "a".repeat(LONG);
        let calls = match phase.as_str() {
            "one" => vec![get("e7", "c0")],
            "short" => vec![get("e8", "c0"), get("e7", "c1")],
            "long-second" => vec![get("e8", "c0"), get("e7", &long)],
            "long-first" => vec![get("e9", &long), get("e7", "c1")],
            _ => panic!("{phase}"),
        };
        let request = post(1, "1.m", &calls);
        let before = status_line("VmRSS:");
        fs::write("/proc/self/clear_refs", "5").unwrap();
        let reset = status_line("VmHWM:");
        let (status, length, _) = exchange(address, &request, false).await;
        let peak = status_line("VmHWM:");
        println!(
            "MEASURE {phase} request={} status=\"{status}\" answer={length} before={before} reset={reset} peak={peak} delta={}",
            request.len(),
            peak - before
        );
    }
}
