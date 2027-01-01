//! The real gate behind the real listener, on a real `system.db` and the fake `vault-auth` of T22d4a, and a client that
//! signs its proofs without a token. No account database is opened by these calls, so there is none.

use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use ed25519_dalek::{Signer, SigningKey};
use inkfold_evp::{AuthRefusal, AuthToCore as A, CoreToAuth as Q, Uuid};
use inkfold_jmap::{AllowedCall, BaseAddress, Handlers, Served};
use inkfold_obs::Registry;
use inkfold_store::{AccountStore, AccountUuid, Databases, Lease, LeaseError};
use inkfold_tenancy::open_database;
use inkfold_tenancy::system::{
    self as tenancy, Founding, InviteScope, Joining, Lifetime, NewInvite, QuotaLimit, SystemDb,
};
use inkfold_wire::{AccountId, Answer as Written, Arguments, Bytes, MethodErrorType, write};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::callers::{Callers, Enrolling};
use crate::enrol::NoEdge;
use crate::http::api::{Api, Logins as LoginNames, Methods, NoLogin};
use crate::http::serve::{Limits, Settings as ServerSettings, listen};
use crate::logins::fake::{Fake, Reply as Says, answers, frame};
use crate::logins::{Logins, Pool, Settings};
use crate::upload_store::UploadStore;

pub const BASE: &str = "https://vault.example.org";
const FOUNDED: i64 = 1_798_000_000;
const OWNER: [u8; 16] = [0x0a; 16];
pub const ANNA: [u8; 16] = [0xa1; 16];
const OWNERS_PHONE: [u8; 16] = [0x0d; 16];
pub const PHONE: [u8; 16] = [0xd0; 16];
pub const UNKNOWN: [u8; 16] = [0xee; 16];
pub const SEED: u8 = 1;
/// The refresh token of Anna's phone: 43 characters.
pub const REFRESH: &str = "annas-refresh-token-aaaaaaaaaaaaaaaaaaaaaaa";

pub fn base64url(bytes: &[u8]) -> String {
    let json = String::from_utf8(write(&Bytes(bytes.to_vec())).unwrap()).unwrap();
    json.trim_matches('"').to_owned()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn hex(device: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(device))
}

pub fn start_body(device: [u8; 16]) -> String {
    let ke1 = base64url(&[1; 96]);
    format!(r#"{{"deviceId":"{}","ke1":"{ke1}"}}"#, hex(device))
}

pub fn finish_body(device: [u8; 16]) -> String {
    let ke3 = base64url(&[2; 64]);
    format!(r#"{{"deviceId":"{}","ke3":"{ke3}"}}"#, hex(device))
}

pub fn refresh_body(token: &str) -> String {
    format!(
        r#"{{"deviceId":"{}","refresh_token":"{token}"}}"#,
        hex(PHONE)
    )
}

pub const START: &str = "/auth/login/start";
pub const FINISH: &str = "/auth/login/finish";
pub const REFRESHED: &str = "/auth/refresh";

/// What `vault-auth` says to a refresh token, when it is looked up and when it is used.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Live,
    Unknown,
    LateCopy,
    Reused,
    /// The look says a reuse, and the refresh itself a late copy.
    Turned,
    Wait(u16),
}

#[derive(Clone, Copy)]
pub enum Start {
    /// KE2, all of this byte.
    Ke2(u8),
    Wait(u16),
}

pub struct State {
    /// The account and the key that `vault-auth` names for a device.
    pub devices: HashMap<[u8; 16], ([u8; 16], [u8; 32])>,
    pub token: Token,
    pub start: Start,
    /// What a finish says: `false` is code 5.
    pub finishes: bool,
    /// The clock moves on by so much while a pair is made.
    pub slow: u64,
    /// The answer about a device comes after so long.
    pub slow_device: Duration,
    /// The answer to a login start or finish comes after so long.
    pub slow_login: Duration,
    pub asked: Vec<&'static str>,
    /// The KE3 of the last finish that was asked.
    pub ke3: Option<[[u8; 32]; 2]>,
    pairs: u8,
}

/// The text of the `n`th token of a kind.
pub fn pair_text(kind: char, n: u8) -> String {
    format!("{kind}{n:0>42}")
}

fn says(state: &Mutex<State>, clock: &AtomicU64, question: &Q) -> Says {
    let mut state = state.lock().unwrap();
    let refused = |why| answers(&A::Refused(why));
    let pair = |state: &mut State| {
        clock.fetch_add(state.slow, Ordering::SeqCst);
        state.pairs += 1;
        let access = pair_text('a', state.pairs);
        let refresh = pair_text('r', state.pairs);
        let answer = frame(&A::Pair(inkfold_evp::Pair {
            access: access.as_bytes().try_into().unwrap(),
            refresh: refresh.as_bytes().try_into().unwrap(),
            expires_in: 900,
        }));
        Says::Bytes(answer)
    };
    let (kind, says) = match question {
        Q::FindDevice(device) => (
            "FindDevice",
            match state.devices.get(&device.0) {
                Some(&(account, pubkey)) => answers(&A::Device(inkfold_evp::Device {
                    account: Uuid(account),
                    pubkey,
                })),
                None => refused(AuthRefusal::NotKnown),
            },
        ),
        Q::FindRefresh(_) => (
            "FindRefresh",
            match state.token {
                Token::Live | Token::Wait(_) => answers(&A::Done),
                Token::Unknown => refused(AuthRefusal::NotKnown),
                Token::LateCopy => refused(AuthRefusal::Spent),
                Token::Reused | Token::Turned => refused(AuthRefusal::Reused),
            },
        ),
        Q::Refresh(_) => (
            "Refresh",
            match state.token {
                Token::Live => pair(&mut state),
                Token::Unknown => refused(AuthRefusal::NotKnown),
                Token::LateCopy | Token::Turned => refused(AuthRefusal::Spent),
                Token::Reused => refused(AuthRefusal::Reused),
                Token::Wait(seconds) => answers(&A::Wait(inkfold_evp::Wait { seconds })),
            },
        ),
        Q::LoginStart(_) => (
            "LoginStart",
            match state.start {
                Start::Ke2(byte) => answers(&A::LoginAnswer([[byte; 32]; 10])),
                Start::Wait(seconds) => answers(&A::Wait(inkfold_evp::Wait { seconds })),
            },
        ),
        Q::LoginFinish(_) => (
            "LoginFinish",
            if state.finishes {
                pair(&mut state)
            } else {
                refused(AuthRefusal::LoginFailed)
            },
        ),
        _ => ("another", refused(AuthRefusal::Failed)),
    };
    state.asked.push(kind);
    if let Q::LoginFinish(finish) = question {
        state.ke3 = Some(*finish.ke3);
    }
    let slow = match kind {
        "FindDevice" => state.slow_device,
        "LoginStart" | "LoginFinish" => state.slow_login,
        _ => Duration::ZERO,
    };
    match says {
        Says::Bytes(answer) if !slow.is_zero() => Says::Parts(vec![(slow, answer)]),
        other => other,
    }
}

/// These calls open no account.
struct NoAccounts;

impl Databases for NoAccounts {
    fn writer(&self, _: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        Err(LeaseError::Failed)
    }

    fn reader(&self, _: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        Err(LeaseError::Failed)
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

fn invite(account: [u8; 16], login: &str, role: tenancy::Role) -> NewInvite {
    NewInvite {
        account: tenancy::AccountId(account),
        has_folder: false,
        key: [account[0]; 32],
        login: login.to_owned(),
        role,
        quota: QuotaLimit::new(1).unwrap(),
        outbound_per_day: QuotaLimit::new(1).unwrap(),
        lifetime: Lifetime::new(3600).unwrap(),
    }
}

fn join(db: &SystemDb, account: [u8; 16], device: [u8; 16]) {
    let joining = Joining::new(db, tenancy::AccountId(account));
    let device = tenancy::DeviceId(device);
    joining
        .first_device(device, &[1; 32], &[account[0]; 32], FOUNDED)
        .unwrap()
        .unwrap();
    joining.activate(FOUNDED).unwrap().unwrap();
}

/// The owner and Anna, a member, each with one device.
fn system_db(path: &std::path::Path) -> SystemDb {
    let founding = Founding::create(path, FOUNDED).unwrap();
    let owner = invite(OWNER, "o@example.org", tenancy::Role::Owner);
    // A fixed test key of 32 zero bytes: this module has no need to name its type.
    founding
        .found(
            &<_>::default(),
            &["example.org".to_owned()],
            &owner,
            FOUNDED,
        )
        .unwrap()
        .unwrap();
    drop(founding);
    let db = SystemDb::open(path).unwrap();
    join(&db, OWNER, OWNERS_PHONE);
    let anna = invite(ANNA, "a@example.org", tenancy::Role::Member);
    InviteScope::new(
        &db,
        tenancy::AccountId(OWNER),
        tenancy::DeviceId(OWNERS_PHONE),
    )
    .set_invites(&[anna], &[], FOUNDED, |made, _| made[0].is_ok())
    .unwrap();
    join(&db, ANNA, PHONE);
    db
}

/// An answer: the status line's end, the fields in order without `date`, the body.
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: String,
    pub fields: Vec<(String, String)>,
    pub body: String,
}

impl Reply {
    pub fn field(&self, name: &str) -> Option<&str> {
        let found = self.fields.iter().find(|(here, _)| here == name);
        found.map(|(_, value)| value.as_str())
    }

    /// The status, the last part of the problem's type or of the challenge's error, and whether there is a nonce.
    pub fn said(&self) -> String {
        let name = self.body.split(r#""type":""#).nth(1);
        let name = name.map(|rest| rest.split('"').next().unwrap());
        let name = name.map(|name| name.rsplit(':').next().unwrap());
        let challenge = self.field("www-authenticate");
        let challenge = challenge.and_then(|text| text.split(r#"error=""#).nth(1));
        let challenge = challenge.map(|rest| rest.split('"').next().unwrap());
        let nonce = if self.field("dpop-nonce").is_some() {
            " nonce"
        } else {
            ""
        };
        let code = &self.status[..3];
        format!("{code} {}{nonce}", name.or(challenge).unwrap_or("-"))
    }
}

pub struct Client(pub TcpStream);

impl Client {
    pub async fn send(&mut self, bytes: &[u8]) {
        self.0.write_all(bytes).await.unwrap();
    }

    async fn head(&mut self) -> Option<String> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(self.0.read_u8().await.ok()?);
        }
        Some(String::from_utf8(head).unwrap())
    }

    /// The server waits for the body.
    pub async fn expect_continue(&mut self) {
        let head = self.head().await.unwrap();
        assert_eq!(head, "HTTP/1.1 100 Continue\r\n\r\n");
    }

    /// `None` if the connection ends without a whole head.
    pub async fn reply(&mut self) -> Option<Reply> {
        let head = self.head().await?;
        let mut lines = head.trim_end().split("\r\n");
        let status = lines.next().unwrap().strip_prefix("HTTP/1.1 ").unwrap();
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
            status: status.to_owned(),
            fields,
            body: String::from_utf8(body).unwrap(),
        })
    }
}

pub struct Vault {
    pub data: PathBuf,
    address: SocketAddr,
    pub state: Arc<Mutex<State>>,
    pub serving: Arc<AtomicBool>,
    clock: Arc<AtomicU64>,
    registry: Arc<Registry>,
    _fake: Fake,
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).ok();
    }
}

impl Vault {
    pub async fn new() -> Self {
        Self::with(Limits::START).await
    }

    pub async fn with(limits: Limits) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let now = now.unwrap();
        let name = format!(
            "inkfold-open-{}-{}-{next}",
            std::process::id(),
            now.as_nanos()
        );
        let data = std::env::temp_dir().join(name);
        fs::create_dir(&data).unwrap();
        let db = Arc::new(system_db(&data.join("system.db")));
        let store = AccountStore::new(&data, NoAccounts).unwrap();

        let clock = Arc::new(AtomicU64::new(now.as_secs()));
        let state = Arc::new(Mutex::new(State {
            devices: HashMap::from([(PHONE, (ANNA, key(SEED).verifying_key().to_bytes()))]),
            token: Token::Live,
            start: Start::Ke2(3),
            finishes: true,
            slow: 0,
            slow_device: Duration::ZERO,
            slow_login: Duration::ZERO,
            asked: Vec::new(),
            ke3: None,
            pairs: 0,
        }));
        let (script, ticking) = (Arc::clone(&state), Arc::clone(&clock));
        let fake = Fake::new(move |question| says(&script, &ticking, question));

        let registry = Arc::new(Registry::default());
        let pool = Pool {
            before: NonZeroUsize::MIN.saturating_add(3),
            proven: NonZeroUsize::MIN.saturating_add(3),
            wait: Duration::from_secs(5),
            answer: Duration::from_secs(20),
            idle: Duration::from_secs(20),
        };
        let settings = Settings {
            socket: fake.socket.clone(),
            uid: rustix::process::getuid().as_raw(),
            pool,
        };
        let logins = Logins::new(settings, &registry).unwrap();
        let serving = Arc::new(AtomicBool::new(true));
        let read = Arc::clone(&clock);
        let read = move || read.load(Ordering::SeqCst);
        let flag = Arc::clone(&serving);
        let enrolling = Enrolling {
            data: data.clone(),
            edge: Arc::new(NoEdge),
            locks: Arc::default(),
        };
        let callers = Callers::new(
            db,
            logins,
            Arc::clone(&store),
            flag,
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
        tokio::spawn(listen(bound, server, callers.unwrap(), api, uploads));

        Self {
            data,
            address,
            state,
            serving,
            clock,
            registry,
            _fake: fake,
        }
    }

    pub fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// The questions since the last look.
    pub fn asked(&self) -> Vec<&'static str> {
        std::mem::take(&mut self.state().asked)
    }

    pub fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    pub fn sql(&self, sql: &str) {
        let connection = open_database(&self.data.join("system.db")).unwrap();
        connection
            .execute_batch(&format!("PRAGMA ignore_check_constraints=ON; {sql}"))
            .unwrap();
    }

    /// How many devices of `system.db` are revoked, as another connection sees it.
    pub fn revoked(&self) -> i64 {
        let connection = open_database(&self.data.join("system.db")).unwrap();
        connection
            .query_row(
                "SELECT count(*) FROM device_index WHERE revoked=1",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    pub fn counted(&self, name: &str) -> u64 {
        let mut text = String::new();
        self.registry.write_prometheus(&mut text).unwrap();
        let name = format!("inkfoldmail_vault_core_{name}_total ");
        let found = text.lines().find_map(|line| line.strip_prefix(&name));
        found.map_or(0, |count| count.parse().unwrap())
    }

    pub async fn connect(&self) -> Client {
        Client(TcpStream::connect(self.address).await.unwrap())
    }

    pub async fn send(&self, bytes: &[u8]) -> Reply {
        let mut client = self.connect().await;
        client.send(bytes).await;
        client.reply().await.expect("no answer")
    }

    /// The `DPoP` value of a proof without a token.
    pub fn proof(&self, seed: u8, path: &str, body: &str, nonce: Option<&str>) -> String {
        static JTI: AtomicUsize = AtomicUsize::new(0);
        let jti = JTI.fetch_add(1, Ordering::Relaxed);
        let x = base64url(&key(seed).verifying_key().to_bytes());
        let header = format!(
            r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}}}"#
        );
        let nonce = nonce.map(|nonce| format!(r#""nonce":"{nonce}","#));
        let claims = format!(
            r#"{{"jti":"jti-{jti}","htm":"POST","htu":"{BASE}{path}","iat":{},{}"bh":"{}"}}"#,
            self.now(),
            nonce.unwrap_or_default(),
            base64url(&sha256(body.as_bytes())),
        );
        let input = [header, claims]
            .map(|part| base64url(part.as_bytes()))
            .join(".");
        let signature = base64url(&key(seed).sign(input.as_bytes()).to_bytes());
        format!("{input}.{signature}")
    }

    /// The whole request, signed by `seed`.
    pub fn signed(&self, seed: u8, path: &str, body: &str, nonce: Option<&str>) -> Vec<u8> {
        let proof = self.proof(seed, path, body, nonce);
        request(path, &format!("DPoP: {proof}\r\n"), body)
    }

    /// A nonce of Anna's account, as a client gets its first one.
    pub async fn nonce(&self) -> String {
        let body = start_body(PHONE);
        let reply = self.send(&self.signed(SEED, START, &body, None)).await;
        assert_eq!(reply.said(), "401 use_dpop_nonce nonce");
        reply.field("dpop-nonce").unwrap().to_owned()
    }

    /// A request with a good proof.
    pub async fn call(&self, path: &str, body: &str) -> Reply {
        let nonce = self.nonce().await;
        self.asked();
        self.send(&self.signed(SEED, path, body, Some(&nonce)))
            .await
    }
}

/// A request with these fields and a body of a declared length.
pub fn request(path: &str, fields: &str, body: &str) -> Vec<u8> {
    let length = body.len();
    format!(
        "POST {path} HTTP/1.1\r\nHost: vault.example.org\r\nContent-Type: application/json\r\n\
         Content-Length: {length}\r\n{fields}\r\n{body}"
    )
    .into_bytes()
}

/// A second device of Anna (card T22d4e), and the seed of its key.
pub const TABLET: [u8; 16] = [0xd1; 16];
pub const TABLET_SEED: u8 = 2;

pub fn tablet_refresh_body() -> String {
    refresh_body(REFRESH).replace(&hex(PHONE), &hex(TABLET))
}

impl Vault {
    /// Puts the second device into both stores.
    pub fn add_tablet(&self) {
        let pubkey = key(TABLET_SEED).verifying_key().to_bytes();
        self.state().devices.insert(TABLET, (ANNA, pubkey));
        self.sql(&format!(
            "INSERT INTO device_index(device_id,account_uuid) VALUES(x'{}',x'{}')",
            hex(TABLET),
            hex(ANNA)
        ));
    }
}
