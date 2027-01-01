//! Upload, download and the Session over HTTP on the real store, the real pool and a real `system.db` (card T20d3a).
//! The check of the caller and, for the upload and the download, the work are fakes. Messages come in through *insert
//! a delivery*.

use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use inkfold_jmap::{AdminCall, AllowedCall, Capability, Handlers, Served};
use inkfold_store::{
    AccountHandle, AccountStore, AccountUuid, AuthContext, Budget, CreateAccount, Created,
    Databases, Delivery, InsertDelivery, Inserted, Lease, LeaseError, NewSubmission, PushHandles,
    Role, SubmissionSet, database_path,
};
use inkfold_tenancy::system::SystemDb;
use inkfold_tenancy::{AccountDbPool, open_database};
use inkfold_wire::{AccountId, Answer, Arguments, BlobId, MethodErrorType};

use super::bodies::{announced, fault, of, problem};
use super::fakes::{Accepted, NONCE, World};
use super::limits::logged;
use super::*;
use crate::http::api::{Api, Methods};
use crate::ports::{self, Opened, Stored};
use crate::upload_store::UploadStore;

/// The accounts of [`super::fakes::ME`] and of the other one.
const A: u8 = 0xa1;
const B: u8 = 0xb2;
/// An account whose 16 bytes all differ.
const MIXED: [u8; 16] = distinct(0x40);
const WAIT: Duration = Duration::from_secs(5);
const DAY: Duration = Duration::from_hours(24);

type Pool = AccountDbPool<AccountUuid>;

/// 16 different bytes, so that a conversion which drops or moves one is seen.
const fn distinct(first: u8) -> [u8; 16] {
    let mut id = [first; 16];
    let mut at = 0;
    let mut here = first;
    while at < 16 {
        id[at] = here;
        here = here.wrapping_add(1);
        at += 1;
    }
    id
}

/// The real store, which tells how many of the readers that it has given out are not yet read to their end and
/// dropped.
struct Watched<S>(S, Arc<()>);

struct Counted(
    Box<dyn Read + Send>,
    #[expect(dead_code, reason = "held to be counted")] Arc<()>,
);

impl Read for Counted {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.0.read(to)
    }
}

impl<S: Store> Store for Watched<S> {
    fn put(
        &self,
        account: AccountId,
        body: &mut dyn Read,
        most: u64,
    ) -> Result<Stored, ports::Refusal> {
        self.0.put(account, body, most)
    }

    fn open(&self, account: AccountId, blob: BlobId) -> Result<Opened, ports::Refusal> {
        let (length, reader) = self.0.open(account, blob)?;
        Ok((length, Box::new(Counted(reader, Arc::clone(&self.1)))))
    }
}

struct Joined(Arc<Pool>);

impl Databases for Joined {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let lease = self.0.writer(&a, WAIT);
        lease.map(Lease::new).map_err(|_| LeaseError::Busy)
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let lease = self.0.reader(&a, WAIT);
        lease.map(Lease::new).map_err(|_| LeaseError::Busy)
    }
}

/// A new directory, which goes when it is dropped.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("inkfold-blobs-{}-{next}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        // A killed run with the same process id may have left it.
        fs::remove_dir_all(&dir).ok();
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

/// A vault on the real store, with the accounts [`A`], [`B`] and [`MIXED`], each with its inbox.
struct Real {
    data: Dir,
    pool: Arc<Pool>,
    store: Arc<AccountStore>,
    delivery: InsertDelivery,
    delivered: Arc<AtomicU8>,
    vault: Vault,
    readers: Arc<()>,
}

impl Real {
    async fn new() -> Self {
        let data = Dir::new();
        let (root, started) = (data.0.clone(), Instant::now());
        let path = move |a: &AccountUuid| database_path(&root, *a);
        let pool = AccountDbPool::new(8_192, path, move || started.elapsed());
        let pool = Arc::new(pool.unwrap());
        let store = AccountStore::new(&data.0, Joined(Arc::clone(&pool))).unwrap();
        let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
        for account in [[A; 16], [B; 16], MIXED] {
            let a = AccountUuid(account);
            fs::create_dir_all(database_path(&data.0, a).parent().unwrap()).unwrap();
            assert_eq!(create.create(a, 100_000_000), Created::Made);
            let handle = handle(&store, account);
            handle.add_mailbox(Role::Inbox, b"inbox").unwrap();
        }
        let delivered = Arc::new(AtomicU8::new(0));
        let next = Arc::clone(&delivered);
        let name = move || Some(distinct(next.fetch_add(1, Ordering::SeqCst) + 1));
        let delivery = InsertDelivery::made_by_vault_core(Arc::clone(&store), name);
        // The uploads get the names 101, 102 and so on.
        let uploaded = AtomicU8::new(101);
        let random = move || Some(distinct(uploaded.fetch_add(1, Ordering::SeqCst)));
        let uploads = UploadStore::new(Arc::clone(&store), random, DAY);
        let readers = Arc::new(());
        let watched = Watched(uploads, Arc::clone(&readers));
        let vault = Vault::on(Arc::new(World::default()), watched, Limits::START).await;
        Self {
            data,
            pool,
            store,
            delivery,
            delivered,
            vault,
            readers,
        }
    }

    /// A message with this body, and the blob that it is.
    fn deliver(&self, account: u8, body: &[u8]) -> BlobId {
        self.deliver_to([account; 16], body)
    }

    fn deliver_to(&self, account: [u8; 16], mut body: &[u8]) -> BlobId {
        let mut budget = Budget::new(10_000_000);
        let number = self.delivered.load(Ordering::SeqCst) + 1;
        let delivery = Delivery {
            id: [number; 16],
            routing: b"routing",
            pkesk: b"pkesk",
            envelope: b"envelope",
            edge_sig: [0; 64],
            seal_epoch: 1,
            received_hour: 1,
            size_bucket: 1,
            mailbox: Role::Inbox,
            body_length: u64::try_from(body.len()).unwrap(),
            body: &mut body,
            budget: &mut budget,
            now: SystemTime::now(),
        };
        let inserted = self.delivery.insert(AccountUuid(account), delivery);
        assert_eq!(inserted, Inserted::Committed(PushHandles::default()));
        BlobId(distinct(number))
    }

    /// Uploads this text as [`A`], and gives its blob.
    async fn upload(&self, body: &'static str) -> BlobId {
        let reply = self.vault.ask(&super::upload().body(body)).await;
        assert_eq!(reply.status, "HTTP/1.1 200 OK", "{}", reply.body);
        let (_, rest) = reply.body.split_once(r#""blobId":""#).unwrap();
        let (id, _) = rest.split_once('"').unwrap();
        let mut budget = inkfold_wire::Budget {
            bytes: 32,
            items: 0,
            depth: 0,
        };
        BlobId::from_text(id, &mut budget).unwrap()
    }

    /// Names the upload in a new submission of [`A`].
    fn submit(&self, BlobId(blob): BlobId) -> &'static str {
        let new = NewSubmission {
            id: [9; 16],
            blob: inkfold_store::BlobId(blob),
            key_id: [0; 32],
            key_is_valid: true,
            recipients: 1,
            hold_until: None,
        };
        let set = SubmissionSet {
            create: &[new],
            cancel: &[],
            now: SystemTime::now(),
        };
        let done = handle(&self.store, [A; 16]).set_submissions(&set, |done| Some(done.created[0]));
        done.unwrap().unwrap().unwrap()
    }
}

fn handle(store: &Arc<AccountStore>, account: [u8; 16]) -> AccountHandle {
    use inkfold_store::MessageStore as _;
    let a = AccountUuid(account);
    store
        .account(a, &AuthContext::made_by_vault_core(a))
        .ok()
        .unwrap()
}

/// The download of this blob by [`A`]. The blob may be any segment of a path.
fn download(blob: &str) -> Request {
    let me = fakes::ME;
    let target = format!("/jmap/download/{me}/{blob}/application%2Foctet-stream/blob");
    let mut request = Request::new("GET", "/");
    request.target = target;
    request
}

/// SCR-060, decision 1: the answer to a download.
fn a_blob(bytes: &str) -> Reply {
    let fields = [
        ("content-type", "application/octet-stream"),
        ("content-disposition", r#"attachment; filename="blob""#),
        ("dpop-nonce", NONCE),
    ];
    Reply::ours("200 OK", &fields, bytes)
}

fn not_found() -> Reply {
    let body = r#"{"type":"urn:ietf:params:jmap:error:notFound","status":404}"#;
    problem("404 Not Found", body)
}

/// ASCII, so that a reply can hold it, and no two places near each other are alike.
fn text(bytes: usize) -> String {
    (0..bytes)
        .map(|at| char::from(b'a' + u8::try_from(at % 23).unwrap()))
        .collect()
}

#[test]
fn a_message_that_was_delivered_can_be_downloaded() {
    on_loopback(async {
        let real = Real::new().await;
        for bytes in [0, 5, 5_000_000] {
            let body = text(bytes);
            let blob = real.deliver(A, body.as_bytes());
            let reply = real.vault.ask(&download(&blob.to_text())).await;
            assert!(reply == a_blob(&body), "{bytes}: {:?}", reply.fields);
        }
    });
}

#[test]
fn ids_of_sixteen_different_bytes_reach_their_account_and_blob() {
    on_loopback(async {
        let real = Real::new().await;
        let account = AccountId(MIXED).to_text();
        let blob = real.deliver_to(MIXED, b"mixed");
        let mut request = of(&account, download(&blob.to_text()));
        request.target = request.target.replace(fakes::ME, &account);
        assert_eq!(real.vault.ask(&request).await, a_blob("mixed"));
        let used = || handle(&real.store, MIXED).usage().unwrap().used;
        let before = used();
        let mut request = of(&account, super::upload()).body("sealed");
        request.target = request.target.replace(fakes::ME, &account);
        let reply = real.vault.ask(&request).await;
        assert_eq!(reply.status, "HTTP/1.1 200 OK", "{}", reply.body);
        assert_eq!(used(), before + 6);
    });
}

#[test]
fn inv_11_404_is_one_answer() {
    on_loopback(async {
        let real = Real::new().await;
        let others = real.deliver(B, b"of B");
        let upload = real.upload("an upload").await;
        let submitted = real.upload("a submission").await;
        assert_eq!(real.submit(submitted), "queued");
        let unknown = BlobId([0x99; 16]);
        for blob in [
            unknown.to_text(),
            "zz".to_owned(),
            upload.to_text(),
            submitted.to_text(),
            others.to_text(),
        ] {
            assert_eq!(
                real.vault.ask(&download(&blob)).await,
                not_found(),
                "{blob}"
            );
        }
    });
}

#[test]
fn a_lost_file_is_our_fault() {
    on_loopback(async {
        let real = Real::new().await;
        let blob = real.deliver(A, b"lost");
        let account = database_path(&real.data.0, AccountUuid([A; 16]));
        fs::remove_dir_all(account.with_file_name("blobs")).unwrap();
        assert_eq!(real.vault.ask(&download(&blob.to_text())).await, fault());
    });
}

#[test]
fn an_upload_is_charged_and_a_submission_can_name_it() {
    on_loopback(async {
        let real = Real::new().await;
        let used = || handle(&real.store, [A; 16]).usage().unwrap().used;
        let before = used();
        let blob = real.upload("sealed").await;
        assert_eq!(used(), before + 6);
        assert_eq!(real.submit(blob), "queued");
        assert_eq!(used(), before + 6);
    });
}

#[test]
fn a_client_that_stops_reading_holds_no_connection_of_the_database() {
    on_loopback(async {
        let real = Real::new().await;
        let large = real.deliver(A, text(5_000_000).as_bytes());
        let small = real.deliver(A, b"small");
        let mut stalled = Vec::new();
        // As many as the account has readers.
        for _ in 0..2 {
            let mut client = real.vault.connect().await;
            client.send(download(&large.to_text()).bytes()).await;
            client.0.read_u8().await.unwrap();
            stalled.push(client);
        }
        let account = AccountUuid([A; 16]);
        {
            // Both bodies are still being read, so what follows is asked while the two downloads run.
            assert_eq!(Arc::strong_count(&real.readers), 2 + stalled.len());
            let none = Duration::ZERO;
            let _writer = real.pool.writer(&account, none).ok().unwrap();
            let _first = real.pool.reader(&account, none).ok().unwrap();
            let _second = real.pool.reader(&account, none).ok().unwrap();
        }
        let reply = real.vault.ask(&download(&small.to_text())).await;
        assert_eq!(reply, a_blob("small"));
        real.upload("while they wait").await;
    });
}

/// Notes each request that reached the methods.
struct Ran(Arc<Mutex<usize>>);

struct Nothing;

impl Handlers for Nothing {
    fn handle(&mut self, _: AllowedCall<'_>, _: Arguments) -> Result<Answer, MethodErrorType> {
        Err(MethodErrorType::ServerFail)
    }

    fn administers(&self, _: &str) -> bool {
        false
    }

    fn administer(&mut self, _: AdminCall<'_>, _: Arguments) -> Result<Answer, MethodErrorType> {
        Err(MethodErrorType::ServerFail)
    }
}

impl Methods for Ran {
    type Caller = Accepted;
    type OfOne = Nothing;

    fn of(&self, _: &Accepted) -> Nothing {
        *self.0.lock().unwrap() += 1;
        Nothing
    }
}

/// A vault whose logins come from a real `system.db` with these accounts.
struct Named {
    _data: Dir,
    address: SocketAddr,
    ran: Arc<Mutex<usize>>,
}

impl Named {
    /// Each account with the SQL literal of its login.
    async fn new(accounts: &[(u8, &str)]) -> Self {
        let data = Dir::new();
        let file = data.0.join("system.db");
        let system = SystemDb::create(&file, 1_800_000_000).unwrap();
        let connection = open_database(&file).unwrap();
        for (number, login) in accounts {
            let id = format!("{number:02x}").repeat(16);
            connection
                .execute_batch(&format!(
                    "PRAGMA ignore_check_constraints=ON; \
                     INSERT INTO account VALUES(x'{id}', {login}, 'member', 'active', 1, 1, NULL, 1)"
                ))
                .unwrap();
        }
        let ran = Arc::new(Mutex::new(0));
        let served = Served::new(&[Capability::Submission]);
        let api = Api::new(base(), served, Arc::new(system), Ran(Arc::clone(&ran)));
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = bound.local_addr().unwrap();
        let settings = Settings::new(base(), Limits::START).unwrap();
        let world = Arc::new(World::default());
        tokio::spawn(listen(bound, settings, Arc::clone(&world), api, world));
        Self {
            _data: data,
            address,
            ran,
        }
    }

    async fn ask(&self, bytes: &[u8]) -> Reply {
        let mut client = Client(TcpStream::connect(self.address).await.unwrap());
        client.send(bytes).await;
        client.reply().await
    }

    async fn session(&self, account: u8) -> Reply {
        let request = Request::new("GET", "/.well-known/jmap");
        self.ask(&of(&account_text(account), request).bytes()).await
    }

    async fn call(&self, account: u8) -> Reply {
        let body = r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[]}"#;
        let request = of(&account_text(account), super::api());
        let mut bytes = announced(request, body.len());
        bytes.extend(body.bytes());
        self.ask(&bytes).await
    }
}

fn account_text(number: u8) -> String {
    AccountId([number; 16]).to_text()
}

#[test]
fn each_session_has_the_login_of_its_own_account() {
    on_loopback(async {
        let named = Named::new(&[(A, "'anna'"), (B, "'ben'")]).await;
        for (account, login, other) in [(A, "anna", "ben"), (B, "ben", "anna")] {
            let reply = named.session(account).await;
            assert_eq!(reply.status, "HTTP/1.1 200 OK", "{}", reply.body);
            let username = format!(r#""username":"{login}""#);
            assert!(reply.body.contains(&username), "{}", reply.body);
            assert!(!reply.body.contains(other), "{}", reply.body);
        }
    });
}

#[test]
fn a_damaged_or_missing_login_is_a_fault_and_nothing_runs() {
    on_loopback(async {
        // No text, and nobody has the account `B`.
        let named = Named::new(&[(A, "x'00'")]).await;
        for account in [A, B] {
            assert_eq!(named.session(account).await, fault(), "{account}");
            assert_eq!(named.call(account).await, fault(), "{account}");
        }
        assert_eq!(*named.ran.lock().unwrap(), 0);
    });
}

#[test]
fn inv_7_no_id_path_or_login_in_a_log_line() {
    on_loopback(async {
        logged("");
        let real = Real::new().await;
        let lost = real.deliver(A, b"lost");
        let account = database_path(&real.data.0, AccountUuid([A; 16]));
        fs::remove_dir_all(account.with_file_name("blobs")).unwrap();
        assert_eq!(real.vault.ask(&download(&lost.to_text())).await, fault());
        let unknown = BlobId([0x99; 16]).to_text();
        assert_eq!(real.vault.ask(&download(&unknown)).await, not_found());
        let damaged = Named::new(&[(A, "x'00'")]).await;
        assert_eq!(damaged.session(A).await, fault());
        let named = Named::new(&[(A, "'planted-login'")]).await;
        assert_eq!(named.session(A).await.status, "HTTP/1.1 200 OK");
        for secret in [
            account_text(A),
            format!("{A:02x}").repeat(16),
            lost.to_text(),
            unknown,
            real.data.0.to_str().unwrap().to_owned(),
            "planted-login".to_owned(),
        ] {
            assert_eq!(logged(&secret), 0, "{secret}");
        }
    });
}
