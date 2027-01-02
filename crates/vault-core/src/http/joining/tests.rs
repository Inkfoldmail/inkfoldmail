//! The tests of card T37e2, by their numbers there: the real gate and part A behind the real listener, on a real
//! `system.db`, a real account store and a real `auth.db` behind the fake `vault-auth` of card T22d4a. The bodies are
//! made by hand and the proofs are signed here, as in the tests of part A. Test 6 is in `callers/joining/tests.rs`.

use std::env;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use inkfold_authsvc::database::{AuthDb, DeviceKey};
use inkfold_authsvc::gate::Gate;
use inkfold_authsvc::gate::joining::{
    Found, Head, Invite, JoiningGate, Keys, Kind, Link, Place, Recovery,
};
use inkfold_authsvc::login::password_finish;
use inkfold_authsvc::tokens::Rules;
use inkfold_authsvc::{dpop, proofs};
use inkfold_evp::{AuthRefusal, AuthToCore as A, CoreToAuth as Q, Uuid};
use inkfold_jmap::{AllowedCall, BaseAddress, Handlers, Served};
use inkfold_obs::Registry;
use inkfold_signed::fields::{Value, write as write_fields};
use inkfold_signed::labels::ENROLMENT_BINDING;
use inkfold_store::AccountStore;
use inkfold_tenancy::open_database;
use inkfold_tenancy::system::{
    self as tenancy, Founding, InviteScope, Joining, Lifetime, NewInvite, QuotaLimit, SystemDb,
};
use inkfold_wire::{
    AccountId, Answer as Written, Arguments, Bytes, EnrolAccount, FixedBytes, MethodErrorType,
    write,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Builder;
use tokio::time::{sleep, timeout};

use crate::account_locks::AccountLocks;
use crate::callers::{Callers, Enrolling};
use crate::databases::PoolDatabases;
use crate::devices::Devices;
use crate::enrol::Edge;
use crate::http::api::{Api, Logins as LoginNames, Methods, NoLogin};
use crate::http::path::{self, Enrol};
use crate::http::serve::{Limits, Listener, Settings as ServerSettings, listen};
use crate::logins::fake::{Fake, Reply as Says, answers};
use crate::logins::{Logins, Pool, Settings};
use crate::upload_store::UploadStore;

/// The clock of the vault, which only `advance` moves.
const NOW: u64 = 1_798_000_000;
const BASE: &str = "https://vault.example.org";
const OWNER: [u8; 16] = [0x0a; 16];
const OWNERS_PHONE: [u8; 16] = [0x0d; 16];
const ANNA: [u8; 16] = [0xa1; 16];
const BEN: [u8; 16] = [0xb2; 16];
/// Their invites run out after a minute, and are withdrawn.
const CARL: [u8; 16] = [0xc3; 16];
const DORA: [u8; 16] = [0xd4; 16];
const PHONE: [u8; 16] = [0xd0; 16];
const BENS_PHONE: [u8; 16] = [0xd2; 16];
/// Seeds of disposable keys. The invite's key of an account, then the others.
const ANNAS_INVITE: u8 = 1;
const BENS_INVITE: u8 = 2;
const CARLS_INVITE: u8 = 6;
const DORAS_INVITE: u8 = 7;
const RECOVERY: u8 = 3;
const DEVICE_KEY: u8 = 4;
const BENS_RECOVERY: u8 = 5;
/// The key of `recovery/reset`, which the vault does not have.
const RESET: u8 = 8;
const STRANGER: u8 = 9;
/// The published base point of ristretto255, which is a valid public key for the record.
const POINT: [u8; 32] = [
    0xe2, 0xf2, 0xae, 0x0a, 0x6a, 0xbc, 0x4e, 0x71, 0xa8, 0x84, 0xa9, 0x61, 0xc5, 0x00, 0x51, 0x5f,
    0x58, 0xe3, 0x0b, 0x6a, 0xa5, 0x82, 0xdd, 0x8d, 0xb6, 0xa6, 0x59, 0x45, 0xe0, 0x8d, 0x2d, 0x76,
];

const START: &str = "/enrol/password/start";
const ACCOUNT: &str = "/enrol/account";
const ACTIVATE: &str = "/enrol/activate";
const LOGIN: &str = "/auth/login/start";
const PAGE: &str = "/.well-known/inkfoldmail/enrol";
const INSTALL: &str = "/.well-known/inkfoldmail/install";

fn run<F: Future>(test: F) -> F::Output {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let done = timeout(Duration::from_mins(2), test).await;
        done.expect("the test took too long")
    })
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

fn base64url(bytes: &[u8]) -> String {
    let json = String::from_utf8(write(&Bytes(bytes.to_vec())).unwrap()).unwrap();
    json.trim_matches('"').to_owned()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn binding_of(account: [u8; 16], signer: u8) -> [u8; 244] {
    let mut object = Vec::new();
    let reset = public(RESET);
    let fields = [
        Value::Id(&[9; 16]),
        Value::Id(&account),
        Value::Bytes(&[0xaa; 32]),
        Value::Bytes(&reset),
        Value::U64(NOW),
    ];
    write_fields(ENROLMENT_BINDING, &fields, &mut object);
    let signature = key(signer).sign(&object).to_bytes();
    object.extend_from_slice(&signature);
    object.try_into().unwrap()
}

/// A member's `/enrol/account`, as their app would make it.
fn body_of(account: [u8; 16]) -> Vec<u8> {
    let ben = account == BEN;
    let mut upload = [0x5a; 192];
    upload[..32].copy_from_slice(&POINT);
    write(&EnrolAccount {
        device_id: inkfold_wire::DeviceId(if ben { BENS_PHONE } else { PHONE }),
        device_public_key: FixedBytes(public(DEVICE_KEY)),
        registration_upload: FixedBytes(upload),
        recovery_public_key: FixedBytes(public(if ben { BENS_RECOVERY } else { RECOVERY })),
        wrapped_arks: FixedBytes([1; 213]),
        wrapped_openpgp: Bytes(vec![2; 97]).try_into().unwrap(),
        wrapped_mek: FixedBytes([3; 126]),
        wrapped_thread_hmac: FixedBytes([4; 132]),
        wrapped_aik: FixedBytes([5; 124]),
        signed_device_list: FixedBytes([6; 247]),
        enrolment_binding: FixedBytes(binding_of(
            account,
            if ben { BENS_INVITE } else { ANNAS_INVITE },
        )),
    })
    .unwrap()
}

fn start_body() -> Vec<u8> {
    format!(r#"{{"registrationRequest":"{}"}}"#, base64url(&[8; 32])).into_bytes()
}

/// The body with spaces behind it, which JSON allows.
fn padded(mut body: Vec<u8>, to: usize) -> Vec<u8> {
    assert!(body.len() <= to);
    body.resize(to, b' ');
    body
}

fn login_body() -> Vec<u8> {
    format!(
        r#"{{"deviceId":"{}","ke1":"{}"}}"#,
        "ee".repeat(16),
        base64url(&[1; 96])
    )
    .into_bytes()
}

/// A `DPoP` value for `POST` on `path`, signed by `signer` under the key of `named`.
fn proof_of(named: u8, signer: u8, path: &str, body: &[u8], nonce: &str, time: u64) -> String {
    proof_for(named, signer, "POST", path, body, nonce, time)
}

/// Signs a fixture request for the given method and path.
pub(crate) fn proof_for(
    named: u8,
    signer: u8,
    method: &str,
    path: &str,
    body: &[u8],
    nonce: &str,
    time: u64,
) -> String {
    static JTI: AtomicUsize = AtomicUsize::new(0);
    let x = base64url(&public(named));
    let header = format!(
        r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}}}"#
    );
    let nonce = if nonce.is_empty() {
        String::new()
    } else {
        format!(r#""nonce":"{nonce}","#)
    };
    let claims = format!(
        r#"{{"jti":"j{}","htm":"{method}","htu":"{BASE}{path}","iat":{time},{nonce}"bh":"{}"}}"#,
        JTI.fetch_add(1, SeqCst),
        base64url(&sha256(body)),
    );
    let input = [header, claims]
        .map(|part| base64url(part.as_bytes()))
        .join(".");
    let signature = base64url(&key(signer).sign(input.as_bytes()).to_bytes());
    format!("{input}.{signature}")
}

/// A head and a body with these fields, which have to say how long it is.
fn head(method: &str, path: &str, fields: &str) -> Vec<u8> {
    format!("{method} {path} HTTP/1.1\r\nHost: vault.example.org\r\n{fields}\r\n").into_bytes()
}

const JSON: &str = "Content-Type: application/json\r\n";

fn declared(path: &str, fields: &str, body: &[u8]) -> Vec<u8> {
    let fields = format!("{JSON}Content-Length: {}\r\n{fields}", body.len());
    let mut request = head("POST", path, &fields);
    request.extend_from_slice(body);
    request
}

fn chunked(path: &str, fields: &str, body: &[u8]) -> Vec<u8> {
    let fields = format!("{JSON}Transfer-Encoding: chunked\r\n{fields}");
    let mut request = head("POST", path, &fields);
    request.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
    request.extend_from_slice(body);
    request.extend_from_slice(b"\r\n0\r\n\r\n");
    request
}

/// An answer: the status line's end, the fields in order without `date`, the body.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reply {
    status: String,
    fields: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn field(&self, name: &str) -> Option<&str> {
        let found = self.fields.iter().find(|(here, _)| here == name);
        found.map(|(_, value)| value.as_str())
    }

    /// The status, the last part of the problem's type or of the challenge's error, and whether there is a nonce.
    fn said(&self) -> String {
        let body = String::from_utf8_lossy(&self.body);
        let name = body.split(r#""type":""#).nth(1);
        let name = name.map(|rest| rest.split('"').next().unwrap().to_owned());
        let name = name.map(|name| name.rsplit(':').next().unwrap().to_owned());
        let challenge = self.field("www-authenticate");
        let challenge = challenge.and_then(|text| text.split(r#"error=""#).nth(1));
        let challenge = challenge.map(|rest| rest.split('"').next().unwrap().to_owned());
        let nonce = if self.field("dpop-nonce").is_some() {
            " nonce"
        } else {
            ""
        };
        let name = name.or(challenge).unwrap_or_else(|| "-".to_owned());
        format!("{} {name}{nonce}", &self.status[..3])
    }
}

struct Client(TcpStream);

impl Client {
    async fn send(&mut self, bytes: &[u8]) {
        self.0.write_all(bytes).await.unwrap();
    }

    async fn head(&mut self) -> Option<String> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(self.0.read_u8().await.ok()?);
        }
        Some(String::from_utf8(head).unwrap())
    }

    async fn expect_continue(&mut self) {
        let head = self.head().await.unwrap();
        assert_eq!(head, "HTTP/1.1 100 Continue\r\n\r\n");
    }

    /// `None` if the connection ends without a whole head.
    async fn reply(&mut self) -> Option<Reply> {
        let head = self.head().await?;
        let mut lines = head.trim_end().split("\r\n");
        let status = lines.next().unwrap().strip_prefix("HTTP/1.1 ");
        let status = status.unwrap().to_owned();
        let mut fields: Vec<(String, String)> = lines
            .map(|line| {
                let (name, value) = line.split_once(": ").unwrap();
                (name.to_ascii_lowercase(), value.to_owned())
            })
            .filter(|(name, _)| name != "date")
            .collect();
        fields.sort();
        let length = fields.iter().find(|(name, _)| name == "content-length");
        let mut body = vec![0; length.map_or(0, |(_, value)| value.parse().unwrap())];
        self.0.read_exact(&mut body).await.unwrap();
        Some(Reply {
            status,
            fields,
            body,
        })
    }
}

/// What the fake `vault-auth` has.
struct Auth {
    db: Mutex<AuthDb>,
    asked: Mutex<Vec<&'static str>>,
    /// The next question of this name is not answered before the sender has sent.
    parked: Mutex<Option<(&'static str, Receiver<()>)>>,
}

impl Auth {
    fn answer(&self, question: &Q) -> Says {
        let name = match question {
            Q::RegisterStart(_) => "RegisterStart",
            Q::Enrol(_) => "Enrol",
            Q::FindDevice(_) => "FindDevice",
            Q::FindRecovery(_) => "FindRecovery",
            _ => "another",
        };
        self.asked.lock().unwrap().push(name);
        let parked = self.parked.lock().unwrap().take_if(|(of, _)| *of == name);
        if let Some((_, go)) = parked {
            go.recv().unwrap();
        }
        let mut db = self.db.lock().unwrap();
        match question {
            Q::RegisterStart(start) => {
                if db.has_record(AccountId(start.account.0)).unwrap() {
                    answers(&A::Refused(AuthRefusal::AlreadyStored))
                } else {
                    answers(&A::PasswordAnswer([[7; 32]; 2]))
                }
            }
            Q::Enrol(first) => {
                let record = password_finish(first.upload.as_flattened().try_into().unwrap());
                let key = DeviceKey {
                    account: AccountId(first.account.0),
                    pubkey: first.pubkey,
                };
                let device = inkfold_wire::DeviceId(first.device.0);
                let done = db.enrol(device, &key, &record.unwrap(), &first.recovery);
                match done.unwrap() {
                    inkfold_authsvc::database::Enrolled::Done => answers(&A::Done),
                    inkfold_authsvc::database::Enrolled::AlreadyStored => {
                        answers(&A::Refused(AuthRefusal::AlreadyStored))
                    }
                }
            }
            Q::FindDevice(id) => match db.find_device(inkfold_wire::DeviceId(id.0)).unwrap() {
                Some(key) => answers(&A::Device(inkfold_evp::Device {
                    account: Uuid(key.account.0),
                    pubkey: key.pubkey,
                })),
                None => answers(&A::Refused(AuthRefusal::NotKnown)),
            },
            Q::FindRecovery(pubkey) => match db.find_recovery(pubkey).unwrap() {
                Some(found) => answers(&A::Recovery(inkfold_evp::Recovery {
                    account: Uuid(found.account.0),
                    device: Uuid([0; 16]),
                    body: [0; 32],
                })),
                None => answers(&A::Refused(AuthRefusal::NotKnown)),
            },
            _ => answers(&A::Refused(AuthRefusal::Failed)),
        }
    }
}

struct Known;

impl Edge for Known {
    fn authority_known(&self) -> bool {
        true
    }
}

#[derive(Clone)]
struct Nobody;

impl LoginNames for Nobody {
    fn login(&self, _: AccountId) -> Result<String, NoLogin> {
        Ok("anna".into())
    }
}

impl Handlers for Nobody {
    fn handle(&mut self, _: AllowedCall<'_>, _: Arguments) -> Result<Written, MethodErrorType> {
        Err(MethodErrorType::ServerFail)
    }
}

impl Methods for Nobody {
    type Caller = inkfold_authsvc::gate::Caller;
    type OfOne = Nobody;

    fn of(&self, _: &inkfold_authsvc::gate::Caller) -> Nobody {
        Nobody
    }
}

/// A listener that says of each connection that it comes from the address the test has set.
struct Peers(TcpListener, Arc<Mutex<IpAddr>>);

impl Listener for Peers {
    type Stream = TcpStream;

    async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
        let (stream, _) = Listener::accept(&mut self.0).await?;
        Ok((stream, SocketAddr::new(*self.1.lock().unwrap(), 40_000)))
    }
}

fn invite(account: [u8; 16], login: &str, seed: u8, seconds: u32) -> NewInvite {
    NewInvite {
        account: tenancy::AccountId(account),
        has_folder: false,
        key: public(seed),
        login: login.to_owned(),
        role: tenancy::Role::Member,
        quota: QuotaLimit::new(1 << 30).unwrap(),
        outbound_per_day: QuotaLimit::new(1).unwrap(),
        lifetime: Lifetime::new(seconds).unwrap(),
    }
}

/// An owner, and Anna, Ben, Carl (for a minute) and Dora (withdrawn) invited by him.
fn system(path: &Path) -> SystemDb {
    let now = i64::try_from(NOW).unwrap();
    let founding = Founding::create(path, now).unwrap();
    let mut owner = invite(OWNER, "o@example.org", 0x0a, 3_600);
    owner.role = tenancy::Role::Owner;
    founding
        .found(&<_>::default(), &["example.org".to_owned()], &owner, now)
        .unwrap()
        .unwrap();
    drop(founding);
    let db = SystemDb::open(path).unwrap();
    let joining = Joining::new(&db, tenancy::AccountId(OWNER));
    let phone = tenancy::DeviceId(OWNERS_PHONE);
    joining
        .first_device(phone, &[1; 32], &[0x0a; 32], now)
        .unwrap()
        .unwrap();
    joining.activate(now).unwrap().unwrap();
    let scope = InviteScope::new(&db, tenancy::AccountId(OWNER), phone);
    let invites = [
        invite(ANNA, "a@example.org", ANNAS_INVITE, 3_600),
        invite(BEN, "b@example.org", BENS_INVITE, 3_600),
        invite(CARL, "c@example.org", CARLS_INVITE, 60),
        invite(DORA, "d@example.org", DORAS_INVITE, 3_600),
    ];
    let made = |made: &[_], _: &[_]| made.iter().all(Result::is_ok);
    scope.set_invites(&invites, &[], now, made).unwrap();
    let dora = [tenancy::AccountId(DORA)];
    scope
        .set_invites(&[], &dora, now, |_, gone| gone.iter().all(Result::is_ok))
        .unwrap();
    db
}

struct Vault {
    data: PathBuf,
    address: SocketAddr,
    auth: Arc<Auth>,
    /// The address that the next connection comes from.
    peer: Arc<Mutex<IpAddr>>,
    clock: Arc<AtomicU64>,
    serving: Arc<AtomicBool>,
    fake: Fake,
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).ok();
    }
}

fn fresh_data() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let next = NEXT.fetch_add(1, SeqCst);
    let exe = env::current_exe().unwrap();
    let name = format!("joining-{}-{next}", std::process::id());
    let data = exe.parent().unwrap().join(name);
    fs::create_dir_all(&data).unwrap();
    data.canonicalize().unwrap()
}

const HOME: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const AWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

impl Vault {
    async fn new() -> Self {
        Self::on(fresh_data()).await
    }

    /// The vault on a folder that may already hold a descriptor.
    async fn on(data: PathBuf) -> Self {
        Self::limited(data, Limits::START).await
    }

    async fn limited(data: PathBuf, limits: Limits) -> Self {
        let db = Arc::new(system(&data.join("system.db")));
        let auth_path = data.join("auth.db");
        AuthDb::create(&auth_path, NOW).unwrap();
        let rules = Rules {
            access_seconds: 900,
            refresh_seconds: 86_400,
            late_seconds: 120,
            max_access: 32,
        };
        let auth = Arc::new(Auth {
            db: Mutex::new(AuthDb::open(&auth_path, rules, NOW).unwrap()),
            asked: Mutex::default(),
            parked: Mutex::default(),
        });
        let script = Arc::clone(&auth);
        let fake = Fake::new(move |question| script.answer(question));
        let pool = Pool {
            before: NonZeroUsize::MIN.saturating_add(3),
            proven: NonZeroUsize::MIN.saturating_add(3),
            wait: Duration::from_secs(20),
            answer: Duration::from_secs(20),
            idle: Duration::ZERO,
        };
        let settings = Settings {
            socket: fake.socket.clone(),
            uid: rustix::process::getuid().as_raw(),
            pool,
        };
        let registry = Registry::default();
        let logins = Logins::new(settings, &registry).unwrap();
        let accounts = PoolDatabases::open(8_192, &data, || Duration::ZERO).unwrap();
        let store = AccountStore::new(&data, accounts).unwrap();
        let clock = Arc::new(AtomicU64::new(NOW));
        let read = Arc::clone(&clock);
        let read = move || read.load(SeqCst);
        let serving = Arc::new(AtomicBool::new(true));
        let enrolling = Enrolling {
            data: data.clone(),
            edge: Arc::new(Known),
            locks: Arc::new(AccountLocks::default()),
        };
        let callers = Callers::new(
            db,
            logins,
            Arc::clone(&store),
            Arc::clone(&serving),
            read,
            &registry,
            enrolling,
        );
        let base = BaseAddress::new(BASE).unwrap();
        let api = Api::new(base, Served::new(&[]), Nobody, Nobody);
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = bound.local_addr().unwrap();
        let base = BaseAddress::new(BASE).unwrap();
        let server = ServerSettings::new(base, limits).unwrap();
        let uploads = UploadStore::new(store, || None, Duration::from_hours(24));
        let peer = Arc::new(Mutex::new(HOME));
        let listener = Peers(bound, Arc::clone(&peer));
        tokio::spawn(listen(listener, server, callers.unwrap(), api, uploads));
        Self {
            data,
            address,
            auth,
            peer,
            clock,
            serving,
            fake,
        }
    }

    async fn connect(&self) -> Client {
        Client(TcpStream::connect(self.address).await.unwrap())
    }

    async fn send(&self, bytes: &[u8]) -> Reply {
        let mut client = self.connect().await;
        client.send(bytes).await;
        client.reply().await.expect("no answer")
    }

    /// A proof of `seed` for `body` on `path`, as a field of the head.
    fn field(&self, seed: u8, path: &str, body: &[u8], nonce: &str) -> String {
        let time = self.clock.load(SeqCst);
        let proof = proof_of(seed, seed, path, body, nonce, time);
        format!("DPoP: {proof}\r\n")
    }

    /// A nonce of the account of the key, as a client gets its first one.
    async fn nonce(&self, seed: u8, path: &str) -> String {
        let field = self.field(seed, path, b"{}", "");
        let reply = self.send(&declared(path, &field, b"{}")).await;
        assert_eq!(reply.said(), "401 use_dpop_nonce nonce");
        reply.field("dpop-nonce").unwrap().to_owned()
    }

    /// The whole request with a good proof.
    async fn signed(&self, seed: u8, path: &str, body: &[u8]) -> Vec<u8> {
        let nonce = self.nonce(seed, path).await;
        declared(path, &self.field(seed, path, body, &nonce), body)
    }

    async fn call(&self, seed: u8, path: &str, body: &[u8]) -> Reply {
        let request = self.signed(seed, path, body).await;
        self.send(&request).await
    }

    fn count(&self, file: &str, sql: &str) -> i64 {
        let connection = open_database(&self.data.join(file)).unwrap();
        connection.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    fn sql(&self, sql: &str) {
        let connection = open_database(&self.data.join("system.db")).unwrap();
        connection.execute_batch(sql).unwrap();
    }

    fn park(&self, question: &'static str) -> Sender<()> {
        let (go, wait) = channel();
        *self.auth.parked.lock().unwrap() = Some((question, wait));
        go
    }

    async fn asked(&self, question: &str) {
        let until = Instant::now() + Duration::from_secs(30);
        while !self.auth.asked.lock().unwrap().contains(&question) {
            assert!(Instant::now() < until, "not asked");
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// How many devices Anna has in `system.db`.
    fn annas_devices(&self) -> i64 {
        self.count(
            "system.db",
            "SELECT count(*) FROM device_index WHERE account_uuid = x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1'",
        )
    }
}

/// An answer of ours, byte for byte but for `date` and the value of the nonce.
fn assert_ours(mut reply: Reply, status: &str, more: &[(&str, &str)], body: &str) {
    for (name, value) in &mut reply.fields {
        if name == "dpop-nonce" {
            value.clear();
        }
    }
    let length = body.len().to_string();
    let mut fields = vec![
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
    ];
    if !status.starts_with("204") {
        fields.push(("content-length", length.as_str()));
    }
    fields.extend_from_slice(more);
    fields.sort_unstable();
    let fields = fields.into_iter();
    let fields = fields.map(|(name, value)| (name.to_owned(), value.to_owned()));
    let expected = Reply {
        status: status.to_owned(),
        fields: fields.collect(),
        body: body.as_bytes().to_vec(),
    };
    assert_eq!(reply, expected);
}

const PROBLEM: (&str, &str) = ("content-type", "application/problem+json");

/// Test 7: start, account, activate, and the repeats. Each answer has a nonce, and the next request needs none asked
/// for.
#[test]
fn an_enrolment_over_http() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce(ANNAS_INVITE, START).await;
        let body = start_body();
        let field = vault.field(ANNAS_INVITE, START, &body, &nonce);
        let reply = vault.send(&declared(START, &field, &body)).await;
        let response = format!(r#"{{"registrationResponse":"{}"}}"#, base64url(&[7; 64]));
        let next = reply.field("dpop-nonce").unwrap().to_owned();
        let json = ("content-type", "application/json");
        assert_ours(reply, "200 OK", &[json, ("dpop-nonce", "")], &response);

        let account = body_of(ANNA);
        let field = vault.field(ANNAS_INVITE, ACCOUNT, &account, &next);
        let reply = vault.send(&declared(ACCOUNT, &field, &account)).await;
        let next = reply.field("dpop-nonce").unwrap().to_owned();
        assert_ours(reply, "204 No Content", &[("dpop-nonce", "")], "");
        assert_eq!(vault.annas_devices(), 1);

        let field = vault.field(RECOVERY, ACTIVATE, b"{}", &next);
        let reply = vault.send(&declared(ACTIVATE, &field, b"{}")).await;
        assert_eq!(reply.said(), "204 - nonce");
        let next = reply.field("dpop-nonce").unwrap().to_owned();

        let field = vault.field(ANNAS_INVITE, ACCOUNT, &account, &next);
        let reply = vault.send(&declared(ACCOUNT, &field, &account)).await;
        assert_eq!(reply.said(), "204 - nonce");
        let next = reply.field("dpop-nonce").unwrap().to_owned();

        let other = padded(account, 5_000);
        let field = vault.field(ANNAS_INVITE, ACCOUNT, &other, &next);
        let reply = vault.send(&declared(ACCOUNT, &field, &other)).await;
        let used = r#"{"type":"urn:x-inkfoldmail:error:inviteUsed","status":403}"#;
        assert_ours(reply, "403 Forbidden", &[PROBLEM, ("dpop-nonce", "")], used);
    });
}

/// Test 1: two faults at once give the answer of the earlier row, for each pair of neighbours.
#[test]
fn the_order_over_http() {
    run(async {
        let vault = Vault::new().await;
        let bad = "DPoP: nonsense\r\n";
        // 1 and 2: the vault serves nobody, and the method is wrong.
        vault.serving.store(false, SeqCst);
        let reply = vault.send(&head("GET", ACCOUNT, "")).await;
        assert_eq!(reply.said(), "503 serverUnavailable");
        vault.serving.store(true, SeqCst);
        let no_host = format!("GET {ACCOUNT} HTTP/1.1\r\n\r\n");
        let reply = vault.send(no_host.as_bytes()).await;
        assert_eq!(reply.said(), "400 notRequest");
        // 2 and 3: the method, and a token; the query, and another content type.
        let reply = vault
            .send(&head("GET", ACCOUNT, "Authorization: DPoP x\r\n"))
            .await;
        assert_eq!(reply.said(), "405 -");
        assert_eq!(reply.field("allow"), Some("POST"));
        let path = format!("{ACCOUNT}?x");
        let reply = vault
            .send(&head("POST", &path, "Content-Type: a/b\r\n"))
            .await;
        assert_eq!(reply.said(), "400 notRequest");
        // 3 and 4: a field of a token, and no proof; a length over the limit, and a bad proof, with no byte of it sent.
        let request = declared(ACCOUNT, "Authorization: DPoP x\r\n", b"{}");
        assert_eq!(vault.send(&request).await.said(), "400 notRequest");
        let fields = format!("{JSON}Content-Length: 98305\r\n{bad}");
        let reply = vault.send(&head("POST", ACCOUNT, &fields)).await;
        assert_eq!(reply.said(), "400 notRequest");
        assert_eq!(reply.field("connection"), Some("close"));

        // Anna's one place is taken by a body that does not come.
        let account = body_of(ANNA);
        let nonce = vault.nonce(ANNAS_INVITE, ACCOUNT).await;
        let field = vault.field(ANNAS_INVITE, ACCOUNT, &account, &nonce);
        let fields = format!(
            "{JSON}Content-Length: {}\r\nExpect: 100-continue\r\n{field}",
            account.len()
        );
        let mut slow = vault.connect().await;
        slow.send(&head("POST", ACCOUNT, &fields)).await;
        slow.expect_continue().await;
        // 4 and 5: a bad proof is told so, and not that the place is taken.
        let reply = vault.send(&declared(ACCOUNT, bad, &account)).await;
        assert_eq!(reply.said(), "401 invalid_dpop_proof");
        // 5 and 6: no place, and a body that would grow over the limit, of which nothing is sent.
        let field = vault.field(ANNAS_INVITE, ACCOUNT, &account, &nonce);
        let fields = format!("{JSON}Transfer-Encoding: chunked\r\n{field}");
        let reply = vault.send(&head("POST", ACCOUNT, &fields)).await;
        assert_eq!(reply.said(), "503 serverUnavailable nonce");
        slow.send(&account).await;
        assert_eq!(slow.reply().await.unwrap().said(), "204 - nonce");

        // 6 and 7: too long a body that is also not the proof's.
        let long = padded(start_body(), 4_097);
        let field = vault.field(
            BENS_INVITE,
            START,
            b"{}",
            &vault.nonce(BENS_INVITE, START).await,
        );
        let reply = vault.send(&chunked(START, &field, &long)).await;
        assert_eq!(reply.said(), "400 notRequest nonce");
        // 7 and 8: not JSON, and not the proof's body.
        let nonce = vault.nonce(BENS_INVITE, START).await;
        let field = vault.field(BENS_INVITE, START, b"{}", &nonce);
        let reply = vault.send(&declared(START, &field, b"no")).await;
        assert_eq!(reply.said(), "401 invalid_dpop_proof nonce");
        // 8: the proof's body, which is not JSON, and one of another shape.
        let reply = vault.call(BENS_INVITE, START, b"no").await;
        assert_eq!(reply.said(), "400 notJSON nonce");
        let reply = vault.call(BENS_INVITE, START, b"{}").await;
        assert_eq!(reply.said(), "400 notRequest nonce");
    });
}

/// Test 2 (INV-4): whoever has no key that is stored gets one answer, which is that of an unknown device at a login.
#[test]
fn inv_4_one_answer_for_every_stranger() {
    run(async {
        let vault = Vault::new().await;
        vault.clock.store(NOW + 61, SeqCst);
        let body = start_body();
        let time = NOW + 61;
        let nonce = vault.nonce(ANNAS_INVITE, START).await;
        let good = || vault.field(ANNAS_INVITE, START, &body, &nonce);
        let two = format!("{}{}", good(), good());
        let one = |proof: String| format!("DPoP: {proof}\r\n");
        let strangers = [
            (
                "unknown",
                one(proof_of(STRANGER, STRANGER, START, &body, "", time)),
            ),
            // Anna's key is named, and another invite's key has signed.
            (
                "signature",
                one(proof_of(ANNAS_INVITE, BENS_INVITE, START, &body, "", time)),
            ),
            (
                "expired",
                one(proof_of(CARLS_INVITE, CARLS_INVITE, START, &body, "", time)),
            ),
            (
                "withdrawn",
                one(proof_of(DORAS_INVITE, DORAS_INVITE, START, &body, "", time)),
            ),
            ("no field", String::new()),
            ("two good proofs", two),
        ];
        let mut answers = Vec::new();
        for (name, field) in strangers {
            let reply = vault.send(&declared(START, &field, &body)).await;
            assert_eq!(reply.said(), "401 invalid_dpop_proof", "{name}");
            answers.push(reply);
        }
        let first = answers[0].clone();
        assert_ours(
            first.clone(),
            "401 Unauthorized",
            &[
                ("connection", "close"),
                (
                    "www-authenticate",
                    r#"DPoP error="invalid_dpop_proof", algs="EdDSA""#,
                ),
            ],
            "",
        );
        assert!(answers.iter().all(|reply| *reply == first));

        let login = login_body();
        let proof = proof_of(STRANGER, STRANGER, LOGIN, &login, "", time);
        let field = format!("DPoP: {proof}\r\n");
        let mut reply = vault.send(&declared(LOGIN, &field, &login)).await;
        // A login has read its body before it refuses, so it does not close. Every other byte is the same.
        assert_eq!(reply.field("connection"), None);
        let logins = reply.clone();
        reply.fields.push(("connection".into(), "close".into()));
        reply.fields.sort();
        assert_eq!(reply, first);

        // A request that declares no body is not closed: its `401` is the login's, byte for byte, with nothing added.
        let proof = one(proof_of(STRANGER, STRANGER, START, b"", "", time));
        let enrolment = vault.send(&declared(START, &proof, b"")).await;
        assert_eq!(enrolment.said(), "401 invalid_dpop_proof");
        assert_eq!(enrolment, logins);
    });
}

/// The address in the proof is the configured one, whatever `Host` the request names.
#[test]
fn the_host_field_is_not_the_base() {
    run(async {
        let vault = Vault::new().await;
        let request = vault.signed(ANNAS_INVITE, START, &start_body()).await;
        let request = String::from_utf8(request).unwrap();
        let other = request.replace("Host: vault.example.org", "Host: other.example.net");
        assert_ne!(other, request);
        assert_eq!(vault.send(other.as_bytes()).await.said(), "200 - nonce");
    });
}

/// Row 3: a body that is not said to be JSON is refused.
#[test]
fn a_body_of_another_type_is_not_a_request() {
    run(async {
        let vault = Vault::new().await;
        for kind in ["Content-Type: text/plain\r\n", ""] {
            let body = start_body();
            let nonce = vault.nonce(ANNAS_INVITE, START).await;
            let proof = vault.field(ANNAS_INVITE, START, &body, &nonce);
            let fields = format!("{kind}Content-Length: {}\r\n{proof}", body.len());
            let mut request = head("POST", START, &fields);
            request.extend_from_slice(&body);
            let reply = vault.send(&request).await;
            assert_eq!(reply.said(), "400 notRequest", "{kind:?}");
        }
    });
}

/// Row 6: a body that stops is closed without an answer.
#[test]
fn a_body_that_stops_gets_no_answer() {
    run(async {
        let limits = Limits {
            piece: Duration::from_millis(300),
            ..Limits::START
        };
        let vault = Vault::limited(fresh_data(), limits).await;
        let body = start_body();
        let request = vault.signed(ANNAS_INVITE, START, &body).await;
        let mut client = vault.connect().await;
        client
            .send(&request[..request.len() - body.len() / 2])
            .await;
        assert_eq!(client.reply().await, None);
    });
}

/// A time that the store of invites cannot be asked at is a failure of ours and no wrong try.
#[test]
fn a_time_past_the_store_is_our_fault() {
    run(async {
        let vault = Vault::new().await;
        let body = start_body();
        let wrong = |time| {
            let proof = proof_of(STRANGER, STRANGER, START, &body, "", time);
            declared(START, &format!("DPoP: {proof}\r\n"), &body)
        };
        vault.clock.store(u64::MAX, SeqCst);
        for _ in 0..31 {
            assert_eq!(vault.send(&wrong(NOW)).await.said(), "500 serverFail");
        }
        vault.clock.store(NOW, SeqCst);
        assert_eq!(
            vault.send(&wrong(NOW)).await.said(),
            "401 invalid_dpop_proof"
        );
    });
}

/// Test 3: a client with a bad proof is answered without its body being asked for. The share is in
/// `http/tests/ceiling.rs`.
#[test]
fn no_byte_of_a_body_before_the_proof() {
    run(async {
        let vault = Vault::new().await;
        let body = body_of(ANNA);
        let expect = format!(
            "{JSON}Content-Length: {}\r\nExpect: 100-continue\r\n",
            body.len()
        );
        for path in [START, ACCOUNT, ACTIVATE] {
            let length = if path == ACCOUNT { &expect } else { "" };
            let length = if length.is_empty() {
                format!("{JSON}Content-Length: 2\r\nExpect: 100-continue\r\n")
            } else {
                length.to_owned()
            };
            let proof = proof_of(STRANGER, STRANGER, path, &body, "", NOW);
            let fields = format!("{length}DPoP: {proof}\r\n");
            let reply = vault.send(&head("POST", path, &fields)).await;
            assert_eq!(reply.said(), "401 invalid_dpop_proof", "{path}");
        }
        // A good proof is asked for its body.
        let nonce = vault.nonce(ANNAS_INVITE, ACCOUNT).await;
        let field = vault.field(ANNAS_INVITE, ACCOUNT, &body, &nonce);
        let mut client = vault.connect().await;
        client
            .send(&head("POST", ACCOUNT, &format!("{expect}{field}")))
            .await;
        client.expect_continue().await;
    });
}

/// Test 4 (INV-4): each key opens the calls of its kind and no other.
#[test]
fn inv_4_each_key_at_each_other_path() {
    run(async {
        let vault = Vault::new().await;
        let account = body_of(ANNA);
        let reply = vault.call(ANNAS_INVITE, ACCOUNT, &account).await;
        assert_eq!(reply.said(), "204 - nonce");
        let refused = |reply: Reply| assert_eq!(reply.said(), "401 invalid_dpop_proof");

        // The invite key at activate, at the API, at a login and at a link.
        let field = vault.field(ANNAS_INVITE, ACTIVATE, b"{}", "");
        refused(vault.send(&declared(ACTIVATE, &field, b"{}")).await);
        let field = vault.field(ANNAS_INVITE, "/jmap", b"{}", "");
        let reply = vault.send(&declared("/jmap", &field, b"{}")).await;
        assert_eq!(reply.said(), "401 -");
        assert_eq!(
            reply.field("www-authenticate"),
            Some(r#"DPoP algs="EdDSA""#)
        );
        let login = login_body();
        let field = vault.field(ANNAS_INVITE, LOGIN, &login, "");
        refused(vault.send(&declared(LOGIN, &field, &login)).await);
        let field = vault.field(ANNAS_INVITE, "/link/device", b"{}", "");
        let reply = vault.send(&declared("/link/device", &field, b"{}")).await;
        assert_eq!(reply.said(), "404 notFound");

        // The recovery key at an invite's call, and the key of `recovery/reset` at activate.
        for path in [ACCOUNT, START] {
            let field = vault.field(RECOVERY, path, &account, "");
            refused(vault.send(&declared(path, &field, &account)).await);
        }
        let field = vault.field(RESET, ACTIVATE, b"{}", "");
        refused(vault.send(&declared(ACTIVATE, &field, b"{}")).await);
        let reply = vault.call(RECOVERY, ACTIVATE, b"{}").await;
        assert_eq!(reply.said(), "204 - nonce");
    });
}

/// Test 5: the limit of each call, declared and chunked, and the fields.
#[test]
fn the_limits_of_each_call() {
    run(async {
        let vault = Vault::new().await;
        for (path, seed, most) in [(START, ANNAS_INVITE, 4_096), (ACTIVATE, STRANGER, 4_096)] {
            // Over the limit: refused before the proof, which is a bad one.
            let over = padded(b"{}".to_vec(), most + 1);
            let reply = vault.send(&declared(path, "DPoP: x\r\n", &over)).await;
            assert_eq!(reply.said(), "400 notRequest", "{path}");
            if path == START {
                let reply = vault.call(seed, path, &padded(start_body(), most)).await;
                assert_eq!(reply.said(), "200 - nonce");
                let grown = padded(start_body(), most + 1);
                let nonce = vault.nonce(seed, path).await;
                let field = vault.field(seed, path, &grown, &nonce);
                let reply = vault.send(&chunked(path, &field, &grown)).await;
                assert_eq!(reply.said(), "400 notRequest nonce");
            }
        }
        let most = 98_304;
        let account = padded(body_of(ANNA), most);
        assert_eq!(
            vault.call(ANNAS_INVITE, ACCOUNT, &account).await.said(),
            "204 - nonce"
        );
        let nonce = vault.nonce(ANNAS_INVITE, ACCOUNT).await;
        let field = vault.field(ANNAS_INVITE, ACCOUNT, &account, &nonce);
        let reply = vault.send(&chunked(ACCOUNT, &field, &account)).await;
        assert_eq!(reply.said(), "204 - nonce");
        let grown = padded(account, most + 1);
        let nonce = vault.nonce(ANNAS_INVITE, ACCOUNT).await;
        let field = vault.field(ANNAS_INVITE, ACCOUNT, &grown, &nonce);
        let reply = vault.send(&chunked(ACCOUNT, &field, &grown)).await;
        assert_eq!(reply.said(), "400 notRequest nonce");
        let reply = vault.send(&declared(ACCOUNT, &field, &grown)).await;
        assert_eq!(reply.said(), "400 notRequest");

        // Recovery is there now: its limit, declared.
        let reply = vault
            .call(RECOVERY, ACTIVATE, &padded(b"{}".to_vec(), 4_096))
            .await;
        assert_eq!(reply.said(), "204 - nonce");

        for field in [
            "Authorization: DPoP x\r\n",
            "Content-Encoding: identity\r\n",
        ] {
            let reply = vault.send(&declared(START, field, b"{}")).await;
            assert_eq!(reply.said(), "400 notRequest", "{field}");
        }
        for coding in [
            "Transfer-Encoding: Chunked\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
        ] {
            let reply = vault
                .send(&head("POST", START, &format!("{JSON}{coding}")))
                .await;
            assert_eq!(&reply.status[..3], "400", "{coding}");
        }
    });
}

/// Test 8: 30 wrong tries of one address, and no good signature is refused for the count.
#[test]
fn thirty_wrong_tries_of_one_address() {
    run(async {
        let vault = Vault::new().await;
        let body = start_body();
        let wrong = || {
            let proof = proof_of(STRANGER, STRANGER, START, &body, "", NOW);
            declared(START, &format!("DPoP: {proof}\r\n"), &body)
        };
        for _ in 0..30 {
            assert_eq!(vault.send(&wrong()).await.said(), "401 invalid_dpop_proof");
        }
        let reply = vault.send(&wrong()).await;
        assert_eq!(reply.said(), "429 rateLimit");
        assert_eq!(reply.field("retry-after"), Some("900"));
        *vault.peer.lock().unwrap() = AWAY;
        assert_eq!(vault.send(&wrong()).await.said(), "401 invalid_dpop_proof");
        *vault.peer.lock().unwrap() = HOME;
        let reply = vault.call(ANNAS_INVITE, START, &body).await;
        assert_eq!(reply.said(), "200 - nonce");
    });
}

/// Test 9: a store that cannot be asked is a failure of ours and no wrong try.
#[test]
fn a_store_that_fails_is_no_wrong_try() {
    run(async {
        let vault = Vault::new().await;
        let wrong = |path: &str| {
            let proof = proof_of(STRANGER, STRANGER, path, b"{}", "", NOW);
            declared(path, &format!("DPoP: {proof}\r\n"), b"{}")
        };
        vault.sql("ALTER TABLE invite RENAME TO gone");
        for _ in 0..31 {
            assert_eq!(vault.send(&wrong(START)).await.said(), "500 serverFail");
        }
        vault.sql("ALTER TABLE gone RENAME TO invite");
        // `vault-auth` is away: nothing listens at its socket.
        let socket = &vault.fake.socket;
        let moved = socket.with_extension("gone");
        fs::rename(socket, &moved).unwrap();
        for _ in 0..31 {
            let reply = vault.send(&wrong(ACTIVATE)).await;
            assert_eq!(reply.said(), "503 serverUnavailable");
        }
        fs::rename(&moved, socket).unwrap();
        assert_eq!(
            vault.send(&wrong(START)).await.said(),
            "401 invalid_dpop_proof"
        );
    });
}

/// Test 10: one `/enrol/account` body of one account at once.
#[test]
fn one_account_body_at_a_time() {
    run(async {
        let vault = Vault::new().await;
        let account = body_of(ANNA);
        let nonce = vault.nonce(ANNAS_INVITE, ACCOUNT).await;
        let field = vault.field(ANNAS_INVITE, ACCOUNT, &account, &nonce);
        let fields = format!(
            "{JSON}Content-Length: {}\r\nExpect: 100-continue\r\n{field}",
            account.len()
        );
        let mut first = vault.connect().await;
        first.send(&head("POST", ACCOUNT, &fields)).await;
        first.expect_continue().await;

        let field = vault.field(ANNAS_INVITE, ACCOUNT, &account, &nonce);
        let reply = vault.send(&declared(ACCOUNT, &field, &account)).await;
        assert_eq!(reply.said(), "503 serverUnavailable nonce");
        let reply = vault.call(BENS_INVITE, ACCOUNT, &body_of(BEN)).await;
        assert_eq!(reply.said(), "204 - nonce");

        first.send(&account).await;
        assert_eq!(first.reply().await.unwrap().said(), "204 - nonce");
        let reply = vault.call(ANNAS_INVITE, ACCOUNT, &account).await;
        assert_eq!(reply.said(), "204 - nonce");
    });
}

/// Test 11: a client that is gone does not end an enrolment between two writes.
#[test]
fn a_client_that_leaves_after_the_body() {
    run(async {
        let vault = Vault::new().await;
        let request = vault.signed(ANNAS_INVITE, ACCOUNT, &body_of(ANNA)).await;
        let go = vault.park("Enrol");
        let mut client = vault.connect().await;
        client.send(&request).await;
        vault.asked("Enrol").await;
        drop(client);
        // The server sees the end of the connection before the writes go on.
        sleep(Duration::from_millis(200)).await;
        go.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        while vault.annas_devices() == 0 {
            assert!(Instant::now() < until, "the enrolment stopped");
            sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(vault.count("auth.db", "SELECT count(*) FROM credential"), 1);
    });
}

/// OP-5: past the work deadline the connection is closed without an answer, and the writes go on. The account's place
/// is held until they are done.
#[test]
fn a_late_enrolment_gets_no_answer_and_goes_on() {
    run(async {
        let limits = Limits {
            work: Duration::from_millis(300),
            ..Limits::START
        };
        let vault = Vault::limited(fresh_data(), limits).await;
        let account = body_of(ANNA);
        let request = vault.signed(ANNAS_INVITE, ACCOUNT, &account).await;
        let go = vault.park("Enrol");
        let mut client = vault.connect().await;
        client.send(&request).await;
        assert_eq!(client.reply().await, None);
        let reply = vault.call(ANNAS_INVITE, ACCOUNT, &account).await;
        assert_eq!(reply.said(), "503 serverUnavailable nonce");
        assert_eq!(vault.annas_devices(), 0);
        go.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        while vault.annas_devices() == 0 {
            assert!(Instant::now() < until, "the enrolment stopped");
            sleep(Duration::from_millis(5)).await;
        }
    });
}

/// SCR-070, "Example": the descriptor as it is stored.
fn descriptor() -> Vec<u8> {
    let stored: &[u8; 249] =
        include_bytes!("../../../../inkfold-testkit/tests/fixtures/scr-070-install-descriptor.bin");
    let bytes = stored.to_vec();
    assert_eq!(bytes.len(), 249);
    bytes
}

/// A vault whose folder was made ready by `prepare` before it was made.
async fn prepared(prepare: impl FnOnce(&Path)) -> Vault {
    let data = fresh_data();
    prepare(&data.join("install-descriptor"));
    Vault::on(data).await
}

/// Test 12: the page and the descriptor.
#[test]
fn the_two_files() {
    run(async {
        let stored = descriptor();
        let vault = prepared(|file| fs::write(file, &stored).unwrap()).await;
        // Read once: what happens to the file later is not served.
        fs::write(vault.data.join("install-descriptor"), "later").unwrap();
        let get = |path: &str| head("GET", path, "");
        let text = ("content-type", "text/plain; charset=utf-8");
        let page = "Install the app, then scan the code.\n";
        assert_eq!(page.len(), 37);
        assert_ours(vault.send(&get(PAGE)).await, "200 OK", &[text], page);

        let reply = vault.send(&get(INSTALL)).await;
        assert_eq!(reply.status, "200 OK");
        assert_eq!(reply.body, stored);
        assert_eq!(
            reply.field("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(reply.field("dpop-nonce"), None);

        for path in [PAGE, INSTALL] {
            let reply = vault.send(&declared(path, "", b"")).await;
            assert_eq!(reply.said(), "405 -", "{path}");
            assert_eq!(reply.field("allow"), Some("GET"));
            let query = format!("{path}?x");
            assert_eq!(vault.send(&get(&query)).await.said(), "400 notRequest");
            for fields in ["Content-Length: 1\r\n\r\nx", "Content-Encoding: gzip\r\n"] {
                let reply = vault.send(&head("GET", path, fields)).await;
                assert_eq!(reply.said(), "400 notRequest", "{path}");
            }
        }

        let most = vec![7; 1_024];
        let vault = prepared(|file| fs::write(file, &most).unwrap()).await;
        assert_eq!(vault.send(&get(INSTALL)).await.body, most);
        let none = [
            prepared(|_| {}).await,
            prepared(|file| fs::write(file, vec![7; 1_025]).unwrap()).await,
            prepared(|file| fs::create_dir(file).unwrap()).await,
            // A pipe, which nobody writes to: the start does not wait for it.
            prepared(|file| {
                let made = Command::new("mkfifo").arg(file).status();
                assert!(made.unwrap().success());
            })
            .await,
            prepared(|file| {
                let other = file.with_extension("other");
                fs::write(&other, "x").unwrap();
                std::os::unix::fs::symlink(other, file).unwrap();
            })
            .await,
        ];
        for (number, vault) in none.iter().enumerate() {
            let reply = vault.send(&get(INSTALL)).await;
            assert_eq!(reply.said(), "404 notFound", "{number}");
        }
    });
}

/// Finds nothing; only which paths a kind takes is looked at.
struct NoKeys;

impl Keys for NoKeys {
    fn find(
        &self,
        _: Place,
        _: &[u8; 32],
        _: u64,
    ) -> impl Future<Output = Result<Option<Found>, inkfold_authsvc::gate::Failure>> + Send {
        std::future::ready(Ok(None))
    }
}

/// Whether the gate takes the path for this kind: a path that is not of the kind is its own fault.
async fn takes<K: Kind>(gate: &Gate<Logins, Devices>, path: &str) -> bool {
    let head = Head {
        proof: None,
        method: "POST",
        base: BASE,
        path,
        address: HOME,
    };
    let joining = JoiningGate::new(NoKeys);
    let refused = joining
        .first_step::<K, _, _>(gate, &head, NOW, Instant::now())
        .await;
    refused.err().unwrap().why != inkfold_authsvc::gate::Refusal::OurFault
}

/// Test 13 (SCR-091): no path is served by two checks.
#[test]
fn no_path_is_served_by_two_checks() {
    use hyper::Method;
    let token = [
        "/.well-known/jmap",
        "/jmap",
        "/jmap/ws",
        "/jmap/upload/a",
        "/jmap/download/a/b/application%2Foctet-stream/blob",
        "/auth/logout",
        "/auth/password/start",
        "/auth/password/finish",
    ];
    let open = ["/auth/login/start", "/auth/login/finish", "/auth/refresh"];
    let enrol = [START, ACCOUNT, ACTIVATE, PAGE, INSTALL];
    let invites = [START, ACCOUNT];
    let links = ["/link/device", "/link/collect"];
    let recoveries = [
        ACTIVATE,
        "/recovery/wrap",
        "/recovery/password/start",
        "/recovery/device",
    ];
    let mut all: Vec<&str> = [&token[..], &open, &enrol, &invites, &links, &recoveries].concat();
    all.sort_unstable();
    all.dedup();
    for path in all {
        let uri: hyper::Uri = path.parse().unwrap();
        let method = [Method::GET, Method::POST];
        let takers = [
            method.iter().any(|m| path::route(m, &uri).is_ok()),
            method
                .iter()
                .any(|m| matches!(path::open(m, &uri), Some(Ok(_)))),
            method
                .iter()
                .any(|m| matches!(path::enrol(m, &uri), Some(Ok(_)))),
        ];
        let routers = takers.iter().filter(|takes| **takes).count();
        // The links and the other three calls of a recovery have no router yet (T37f, T37g).
        let later = (links.contains(&path) || recoveries.contains(&path)) && path != ACTIVATE;
        assert_eq!(routers, usize::from(!later), "{path}");
        let page = matches!(
            path::enrol(&Method::GET, &uri),
            Some(Ok(Enrol::Page | Enrol::Install))
        );
        assert_eq!(page, [PAGE, INSTALL].contains(&path), "{path}");
    }
    // Each list here is the gate's, and no path is of two kinds.
    run(async {
        let vault = Vault::new().await;
        let settings = Settings {
            socket: vault.fake.socket.clone(),
            uid: rustix::process::getuid().as_raw(),
            pool: Pool {
                before: NonZeroUsize::MIN,
                proven: NonZeroUsize::MIN,
                wait: Duration::from_secs(5),
                answer: Duration::from_secs(5),
                idle: Duration::ZERO,
            },
        };
        let logins = Logins::new(settings, &Registry::default()).unwrap();
        let db = Arc::new(SystemDb::open(&vault.data.join("system.db")).unwrap());
        let devices = Devices::new(db, logins.clone(), &Registry::default()).unwrap();
        let settings = proofs::Settings {
            max_entries: 16,
            limits: dpop::Limits::new(60, 60, 64).unwrap(),
            nonce_seconds: 300,
        };
        let gate = Gate::new(logins, devices, settings);
        for path in [&token[..], &open, &enrol, &links, &recoveries].concat() {
            assert_eq!(
                takes::<Invite>(&gate, path).await,
                invites.contains(&path),
                "{path}"
            );
            assert_eq!(
                takes::<Link>(&gate, path).await,
                links.contains(&path),
                "{path}"
            );
            assert_eq!(
                takes::<Recovery>(&gate, path).await,
                recoveries.contains(&path),
                "{path}"
            );
        }
    });
}

/// Set in the process whose log is read.
const CHILD: &str = "INKFOLD_T37E2_LOG";

/// Test 14 (INV-7): the calls of the tests above log no address, id, key or body.
#[test]
fn inv_7_no_line_names_anything() {
    let (_, module) = module_path!().split_once("::").unwrap();
    let child = Command::new(env::current_exe().unwrap())
        .args([
            &format!("{module}::the_process_whose_log_is_read"),
            "--exact",
            "--nocapture",
        ])
        .env(CHILD, "yes")
        .output()
        .unwrap();
    let output = String::from_utf8([child.stdout, child.stderr].concat()).unwrap();
    assert!(child.status.success(), "{output}");
    // One line of the product's, so that an empty log does not pass.
    let line = "no signed descriptor is served";
    assert!(output.contains(line), "{output}");
    for name in [
        "example.org",
        "192.0.2",
        "a1a1a1a1",
        &u32::from_be_bytes([0xa1; 4]).to_string(),
        "161, 161",
        &base64url(&ANNA),
        &base64url(&PHONE),
        &base64url(&public(ANNAS_INVITE)),
        &base64url(&[6; 24]),
    ] {
        assert!(!output.contains(name), "{name} in {output}");
    }
}

#[test]
fn the_process_whose_log_is_read() {
    if env::var_os(CHILD).is_none() {
        return;
    }
    inkfold_obs::log_to("vault-core", std::io::stderr()).unwrap();
    an_enrolment_over_http();
    the_order_over_http();
    inv_4_one_answer_for_every_stranger();
    no_byte_of_a_body_before_the_proof();
    inv_4_each_key_at_each_other_path();
    the_limits_of_each_call();
    one_account_body_at_a_time();
    a_client_that_leaves_after_the_body();
    a_late_enrolment_gets_no_answer_and_goes_on();
    thirty_wrong_tries_of_one_address();
    a_store_that_fails_is_no_wrong_try();
    the_two_files();
    the_host_field_is_not_the_base();
    a_body_of_another_type_is_not_a_request();
    a_body_that_stops_gets_no_answer();
    a_time_past_the_store_is_our_fault();
}

fn lookup_count(vault: &Vault) -> usize {
    vault
        .auth
        .asked
        .lock()
        .unwrap()
        .iter()
        .filter(|&&name| name == "FindRecovery")
        .count()
}

fn lookup_head(vault: &Vault) -> Vec<u8> {
    let proof = vault.field(RECOVERY, ACTIVATE, b"{}", "");
    head(
        "POST",
        ACTIVATE,
        &format!("{JSON}Content-Length: 2\r\n{proof}"),
    )
}

async fn parked_lookup(vault: &Vault) -> (Client, Sender<()>) {
    let go = vault.park("FindRecovery");
    let mut client = vault.connect().await;
    client.send(&lookup_head(vault)).await;
    vault.asked("FindRecovery").await;
    (client, go)
}

async fn joining_is_saturated(vault: &Vault) {
    let reply = vault.send(&lookup_head(vault)).await;
    assert_ours(
        reply,
        "503 Service Unavailable",
        &[PROBLEM, ("connection", "close")],
        r#"{"type":"urn:ietf:params:jmap:error:serverUnavailable","status":503}"#,
    );
    assert_eq!(lookup_count(vault), 1);
}

/// No body is needed for this first-step refusal. An admitted second check
/// increments the fake's count only after the parked check has finished.
async fn lookup_slot_returns(vault: &Vault) {
    loop {
        let reply = vault.send(&lookup_head(vault)).await;
        if reply.said() == "503 serverUnavailable" {
            sleep(Duration::from_millis(5)).await;
            continue;
        }
        assert_eq!(reply.said(), "401 invalid_dpop_proof");
        assert_eq!(lookup_count(vault), 2);
        break;
    }
}

#[test]
fn joining_first_step_groups_peers_and_admits_another_group() {
    run(async {
        for (peer, same, different) in [
            (HOME, "::ffff:192.0.2.1".parse().unwrap(), AWAY),
            (
                "2001:db8:1:2::1".parse().unwrap(),
                "2001:db8:1:2::2".parse().unwrap(),
                "2001:db8:1:3::1".parse().unwrap(),
            ),
        ] {
            let stored = descriptor();
            let vault = prepared(|path| fs::write(path, &stored).unwrap()).await;
            *vault.peer.lock().unwrap() = peer;
            let (mut first, go) = parked_lookup(&vault).await;

            *vault.peer.lock().unwrap() = same;
            joining_is_saturated(&vault).await;
            let page = vault.send(&head("GET", PAGE, "")).await;
            assert_eq!(page.said(), "200 -");
            let install = vault.send(&head("GET", INSTALL, "")).await;
            assert_eq!(install.body, stored);

            *vault.peer.lock().unwrap() = different;
            let body = start_body();
            let proof = vault.field(ANNAS_INVITE, START, &body, "");
            let request = declared(START, &proof, &body);
            assert_eq!(
                vault.send(&request).await.said(),
                "401 use_dpop_nonce nonce"
            );

            go.send(()).unwrap();
            assert_eq!(
                first.reply().await.unwrap().said(),
                "401 invalid_dpop_proof"
            );
            *vault.peer.lock().unwrap() = peer;
            lookup_slot_returns(&vault).await;
        }
    });
}

#[test]
fn joining_first_step_timeout_retains_the_global_and_peer_places() {
    run(async {
        for strangers in [1, 2] {
            let limits = Limits {
                check: Duration::from_secs(1),
                strangers,
                ..Limits::START
            };
            let vault = Vault::limited(fresh_data(), limits).await;
            let (mut client, go) = parked_lookup(&vault).await;
            assert_eq!(client.reply().await.unwrap().said(), "500 serverFail");
            joining_is_saturated(&vault).await;
            *vault.peer.lock().unwrap() = AWAY;
            if strangers == 1 {
                joining_is_saturated(&vault).await;
            } else {
                let body = start_body();
                let proof = vault.field(ANNAS_INVITE, START, &body, "");
                let reply = vault.send(&declared(START, &proof, &body)).await;
                assert_eq!(reply.said(), "401 use_dpop_nonce nonce");
            }
            go.send(()).unwrap();
            *vault.peer.lock().unwrap() = HOME;
            lookup_slot_returns(&vault).await;
        }
    });
}

#[test]
fn joining_first_step_disconnect_retains_an_active_lookup() {
    run(async {
        let limits = Limits {
            strangers: 1,
            ..Limits::START
        };
        let vault = Vault::limited(fresh_data(), limits).await;
        let (client, go) = parked_lookup(&vault).await;
        drop(client);
        joining_is_saturated(&vault).await;
        *vault.peer.lock().unwrap() = AWAY;
        joining_is_saturated(&vault).await;
        go.send(()).unwrap();
        lookup_slot_returns(&vault).await;
    });
}

#[test]
fn a_stalled_joining_body_does_not_hold_first_step_places() {
    run(async {
        let limits = Limits {
            strangers: 1,
            ..Limits::START
        };
        let vault = Vault::limited(fresh_data(), limits).await;
        let account = body_of(ANNA);
        let nonce = vault.nonce(ANNAS_INVITE, ACCOUNT).await;
        let proof = vault.field(ANNAS_INVITE, ACCOUNT, &account, &nonce);
        let fields = format!(
            "{JSON}Content-Length: {}\r\nExpect: 100-continue\r\n{proof}",
            account.len()
        );
        let mut first = vault.connect().await;
        first.send(&head("POST", ACCOUNT, &fields)).await;
        first.expect_continue().await;
        let reply = vault.call(BENS_INVITE, ACCOUNT, &body_of(BEN)).await;
        assert_eq!(reply.said(), "204 - nonce");
        first.send(&account).await;
        assert_eq!(first.reply().await.unwrap().said(), "204 - nonce");
    });
}
