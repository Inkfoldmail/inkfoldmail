//! The real gate behind the real listener, on a real `system.db`, a real account store and the fake `vault-auth` of
//! T22d4a, and a client that signs its proofs as in the gate's tests.

use std::collections::HashMap;
use std::fs;
use std::future::ready;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use ed25519_dalek::{Signer, SigningKey};
use inkfold_evp::{AuthRefusal, AuthToCore as A, CoreToAuth as Q, Uuid};
use inkfold_jmap::{AllowedCall, BaseAddress, Handlers, Served};
use inkfold_obs::Registry;
use inkfold_store::{
    AccountStore, AccountUuid, AuthContext, CreateAccount, Created, Databases, FirstKeys, Lease,
    LeaseError, MessageStore, NewDevice, database_path,
};
use inkfold_tenancy::system::{
    self as tenancy, Founding, InviteScope, Joining, Lifetime, NewInvite, QuotaLimit, SystemDb,
};
use inkfold_tenancy::{AccountDbPool, open_database};
use inkfold_wire::{
    AccountId, Answer as Written, Arguments, Bytes, LoginStart, MethodErrorType, RefreshRequest,
    write,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

use super::super::*;
use crate::callers::Enrolling;
use crate::enrol::NoEdge;
use crate::http::answer::Nonce;
use crate::http::answer::{Answer, Refusal};
use crate::http::api::{Api, Logins as LoginNames, Methods, NoLogin};
use crate::http::path::EnrolCall;
use crate::http::serve::{
    Begun, Finish, Joins, Limits, Run, Settings as ServerSettings, Strangers, listen,
};
use crate::logins::fake::{Fake, Reply as Says, answers, frame};
use crate::logins::{Pool, Settings};
use crate::upload_store::UploadStore;
use hyper::body::Bytes as Body;
use inkfold_authsvc::gate::Signed;
use inkfold_authsvc::gate::joining::Head;

pub const BASE: &str = "https://vault.example.org";
const FOUNDED: i64 = 1_798_000_000;
pub const OWNER: [u8; 16] = [0x0a; 16];
pub const ANNA: [u8; 16] = [0xa1; 16];
pub const OWNERS_PHONE: [u8; 16] = [0x0d; 16];
pub const PHONE: [u8; 16] = [0xd0; 16];

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn base64url(bytes: &[u8]) -> String {
    let json = String::from_utf8(write(&Bytes(bytes.to_vec())).unwrap()).unwrap();
    json.trim_matches('"').to_owned()
}

/// A disposable key for each seed.
pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn public(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

fn jkt(public: &[u8; 32]) -> String {
    let x = base64url(public);
    let jwk = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    base64url(&sha256(jwk.as_bytes()))
}

/// Who sends a request: a member or the owner, with the phone's key and an access token.
#[derive(Clone, Copy)]
pub struct Who {
    pub account: [u8; 16],
    pub device: [u8; 16],
    pub seed: u8,
    pub token: &'static str,
}

pub const ANNAS: Who = Who {
    account: ANNA,
    device: PHONE,
    seed: 1,
    token: "annas-access-token-aaaaaaaaaaaaaaaaaaaaaaaa",
};

pub const OWNERS: Who = Who {
    account: OWNER,
    device: OWNERS_PHONE,
    seed: 2,
    token: "owners-access-token-aaaaaaaaaaaaaaaaaaaaaaa",
};

impl Who {
    pub fn id(&self) -> String {
        AccountId(self.account).to_text()
    }
}

pub struct Token {
    pub account: [u8; 16],
    pub device: [u8; 16],
    pub key: [u8; 32],
    pub end: u64,
    pub from_login: bool,
    pub first_use: bool,
}

/// How a question to the fake goes wrong.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Wrong {
    /// Nobody listens from before the answer before on: the question is never asked. The vault of these tests keeps no
    /// connection, so it has to connect for the question and finds nobody.
    Away,
    Silent,
    /// The connection closes without an answer.
    Lost,
    Failed,
}

#[derive(Default)]
pub struct State {
    pub tokens: HashMap<[u8; 32], Token>,
    /// The account and the key that `vault-auth` names for a device.
    pub devices: HashMap<[u8; 16], ([u8; 16], [u8; 32])>,
    pub asked: Vec<&'static str>,
    /// The question with this number, from 1, among those in `asked`.
    pub wrong: Option<(usize, Wrong)>,
    /// What the password start says instead of its answer.
    pub password: Option<PasswordSays>,
    /// The record of the last password change that `vault-auth` was given.
    pub new_record: Option<[[u8; 32]; 6]>,
    /// How long a logout takes.
    pub slow_logout: Duration,
    socket: PathBuf,
}

#[derive(Clone, Copy)]
pub enum PasswordSays {
    Wait(u16),
    Refused(AuthRefusal),
}

impl State {
    pub fn token(&mut self, who: Who) -> &mut Token {
        self.tokens.get_mut(&sha256(who.token.as_bytes())).unwrap()
    }
}

fn kind(question: &Q) -> &'static str {
    match question {
        Q::FindAccess(_) => "FindAccess",
        Q::FindDevice(_) => "FindDevice",
        Q::Use(_) => "Use",
        Q::LogOut(_) => "LogOut",
        Q::PasswordStart(_) => "PasswordStart",
        Q::PasswordFinish(_) => "PasswordFinish",
        _ => "another",
    }
}

pub fn says(state: &Mutex<State>, question: &Q) -> Says {
    let mut state = state.lock().unwrap();
    state.asked.push(kind(question));
    let number = state.asked.len();
    let wrong = state.wrong;
    match wrong {
        Some((at, Wrong::Silent)) if at == number => return Says::Silence,
        Some((at, Wrong::Lost)) if at == number => return Says::Close(Vec::new()),
        Some((at, Wrong::Failed)) if at == number => {
            return answers(&A::Refused(AuthRefusal::Failed));
        }
        _ => {}
    }
    let mut pause = Duration::ZERO;
    let jkt_text: String;
    let answer = match question {
        Q::FindAccess(asked) => match state.tokens.get(&*asked.token) {
            Some(token) => {
                jkt_text = jkt(&token.key);
                A::Access(inkfold_evp::Access {
                    account: Uuid(token.account),
                    device: Uuid(token.device),
                    jkt: jkt_text.as_bytes().try_into().unwrap(),
                    expires: token.end,
                    from_login: token.from_login,
                    first_use: token.first_use,
                })
            }
            None => A::Refused(AuthRefusal::NotKnown),
        },
        Q::FindDevice(device) => match state.devices.get(&device.0) {
            Some(&(account, pubkey)) => A::Device(inkfold_evp::Device {
                account: Uuid(account),
                pubkey,
            }),
            None => A::Refused(AuthRefusal::NotKnown),
        },
        Q::Use(_) => A::Done,
        Q::FindRecovery(_) => A::Refused(AuthRefusal::NotKnown),
        Q::PasswordFinish(asked) => {
            state.new_record = Some(*asked.upload);
            A::Done
        }
        Q::LogOut(asked) => {
            pause = state.slow_logout;
            if pause.is_zero() {
                state.tokens.remove(&*asked.token);
            }
            A::Done
        }
        Q::PasswordStart(_) => match state.password {
            Some(PasswordSays::Wait(seconds)) => A::Wait(inkfold_evp::Wait { seconds }),
            Some(PasswordSays::Refused(why)) => A::Refused(why),
            None => A::PasswordAnswer([[7; 32]; 2]),
        },
        _ => A::Refused(AuthRefusal::Failed),
    };
    let bytes = frame(&answer);
    if wrong == Some((number + 1, Wrong::Away)) {
        fs::remove_file(&state.socket).unwrap();
        return Says::Close(bytes);
    }
    if pause.is_zero() {
        Says::Bytes(bytes)
    } else {
        Says::Parts(vec![(pause, bytes)])
    }
}

/// The account databases, with a count of the leases and switches that make them busy or failing.
struct Pooled {
    pool: AccountDbPool<AccountUuid>,
    opened: Arc<AtomicUsize>,
    busy: Arc<AtomicBool>,
    failing: Arc<AtomicBool>,
}

impl Databases for Pooled {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.lease()?;
        let lease = self.pool.writer(&a, Duration::from_secs(10));
        lease.map(Lease::new).map_err(|_| LeaseError::Failed)
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.lease()?;
        let lease = self.pool.reader(&a, Duration::from_secs(10));
        lease.map(Lease::new).map_err(|_| LeaseError::Failed)
    }
}

impl Pooled {
    fn lease(&self) -> Result<(), LeaseError> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        if self.busy.load(Ordering::SeqCst) {
            return Err(LeaseError::Busy);
        }
        if self.failing.load(Ordering::SeqCst) {
            return Err(LeaseError::Failed);
        }
        Ok(())
    }
}

/// What ran: the login name for the Session, the handlers for the API.
#[derive(Clone, Default)]
pub struct Ran(pub Arc<Mutex<Vec<String>>>);

impl LoginNames for Ran {
    fn login(&self, _: AccountId) -> Result<String, NoLogin> {
        Ok("anna".into())
    }
}

pub struct NoCalls;

impl Handlers for NoCalls {
    fn handle(&mut self, _: AllowedCall<'_>, _: Arguments) -> Result<Written, MethodErrorType> {
        Err(MethodErrorType::ServerFail)
    }
}

impl Methods for Ran {
    type Caller = gate::Caller;
    type OfOne = NoCalls;

    fn of(&self, caller: &gate::Caller) -> NoCalls {
        let role = Member::role(caller);
        let account = Member::account(caller).to_text();
        let device = Member::device(caller).0[0];
        let said = format!("{account} {role:?} {device:02x}");
        self.0.lock().unwrap().push(said);
        NoCalls
    }
}

pub type Clock = Box<dyn Fn() -> u64 + Send + Sync>;

/// The same [`Callers`] behind the listener and in the hands of the test. With the flag set, the answer of a logout or of
/// half of a password change brings a nonce that no earlier step can have brought.
struct Shared(Arc<Callers<Clock>>, Arc<AtomicBool>);

/// No test of this folder calls an enrolment.
fn enrolling(data: &std::path::Path) -> Enrolling {
    Enrolling {
        data: data.to_path_buf(),
        edge: Arc::new(NoEdge),
        locks: Arc::default(),
    }
}

pub const OF_THE_CALL: &str = "of-the-call";

impl Shared {
    async fn marked(marked: Arc<AtomicBool>, told: impl Future<Output = Told> + Send) -> Told {
        let (answer, nonce) = told.await;
        let own = Nonce::new(OF_THE_CALL);
        (
            answer,
            if marked.load(Ordering::SeqCst) {
                own
            } else {
                nonce
            },
        )
    }
}

// No test of this file sends a call without a token.
impl Strangers for Shared {
    fn login_start(&self, _: LoginStart, _: Signed<'_>) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }

    fn login_finish(&self, _: Finish, _: Signed<'_>) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }

    fn refresh(&self, _: RefreshRequest, _: Signed<'_>) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }
}

impl Joins for Shared {
    type Joining = <Callers<Clock> as Joins>::Joining;

    fn before_body(
        &self,
        call: EnrolCall,
        head: Head<'_>,
    ) -> impl Future<Output = Result<Begun<Self::Joining>, Told>> + Send {
        self.0.before_body(call, head)
    }

    fn after_body(
        &self,
        step: Self::Joining,
        body: Zeroizing<Vec<u8>>,
        sha256: [u8; 32],
    ) -> impl Future<Output = (Result<Run, Answer>, Option<Nonce>)> + Send {
        self.0.after_body(step, body, sha256)
    }

    fn descriptor(&self) -> Option<Body> {
        self.0.descriptor()
    }
}

impl Checks for Shared {
    type Token = gate::Token;
    type Step = gate::FirstStep;
    type Accepted = gate::Caller;

    fn serving(&self) -> impl Future<Output = bool> + Send {
        self.0.serving()
    }

    fn token(&self, text: &str) -> impl Future<Output = Result<Option<gate::Token>, Ended>> + Send {
        self.0.token(text)
    }

    fn first_step(
        &self,
        token: gate::Token,
        proof: &str,
        method: &str,
        url: &str,
        purpose: Purpose,
    ) -> impl Future<Output = FirstStep<gate::FirstStep>> + Send {
        self.0.first_step(token, proof, method, url, purpose)
    }

    fn second_step(
        &self,
        caller: Caller<gate::FirstStep>,
        sha256: [u8; 32],
    ) -> impl Future<Output = Looked<gate::Caller>> + Send {
        self.0.second_step(caller, sha256)
    }

    fn still_allowed(
        &self,
        caller: gate::Caller,
    ) -> impl Future<Output = Looked<gate::Caller>> + Send {
        self.0.still_allowed(caller)
    }

    fn log_out(&self, caller: gate::Caller) -> impl Future<Output = Told> + Send {
        Self::marked(Arc::clone(&self.1), self.0.log_out(caller))
    }

    fn password_start(
        &self,
        caller: gate::Caller,
        body: Vec<u8>,
    ) -> impl Future<Output = Told> + Send {
        Self::marked(Arc::clone(&self.1), self.0.password_start(caller, body))
    }

    fn password_finish(
        &self,
        caller: gate::Caller,
        body: Zeroizing<Vec<u8>>,
    ) -> impl Future<Output = Told> + Send {
        Self::marked(Arc::clone(&self.1), self.0.password_finish(caller, body))
    }
}

/// An answer: the status line's end, the fields by name in lower case, the body.
#[derive(Debug)]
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

    pub fn nonce(&self) -> Option<&str> {
        self.field("dpop-nonce")
    }

    /// The status, the last part of the problem's type or of the challenge's error, and whether there is a nonce.
    pub fn said(&self) -> String {
        let code = &self.status[..3];
        let name = self.body.split(r#""type":""#).nth(1);
        let name = name.map(|rest| rest.split('"').next().unwrap());
        let name = name.map(|name| name.rsplit(':').next().unwrap());
        let challenge = self.field("www-authenticate");
        let challenge = challenge.and_then(|text| text.split(r#"error=""#).nth(1));
        let challenge = challenge.map(|rest| rest.split('"').next().unwrap());
        let nonce = if self.nonce().is_some() { " nonce" } else { "" };
        format!("{code} {}{nonce}", name.or(challenge).unwrap_or("-"))
    }
}

pub struct Client(TcpStream);

impl Client {
    pub async fn send(&mut self, bytes: &[u8]) {
        self.0.write_all(bytes).await.unwrap();
    }

    /// `None` if the connection ends without a whole head.
    pub async fn reply(&mut self) -> Option<Reply> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(self.0.read_u8().await.ok()?);
        }
        let head = String::from_utf8(head).unwrap();
        let mut lines = head.trim_end().split("\r\n");
        let status = lines.next().unwrap().strip_prefix("HTTP/1.1 ").unwrap();
        let fields: Vec<(String, String)> = lines
            .map(|line| {
                let (name, value) = line.split_once(": ").unwrap();
                (name.to_ascii_lowercase(), value.to_owned())
            })
            .collect();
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

/// A request before it is signed.
#[derive(Clone, Copy)]
pub struct Route<'a> {
    pub method: &'static str,
    pub path: &'a str,
    pub kind: &'static str,
    pub body: &'a str,
}

pub const API: Route = Route {
    method: "POST",
    path: "/jmap",
    kind: "application/json",
    body: r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[]}"#,
};

pub const SESSION: Route = Route {
    method: "GET",
    path: "/.well-known/jmap",
    kind: "",
    body: "",
};

pub const LOGOUT: Route = Route {
    method: "POST",
    path: "/auth/logout",
    kind: "",
    body: "",
};

pub const START: Route = Route {
    method: "POST",
    path: "/auth/password/start",
    kind: "application/json",
    body: r#"{"registrationRequest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
};

/// 256 characters: 192 bytes.
pub const FINISH: Route = Route {
    method: "POST",
    path: "/auth/password/finish",
    kind: "application/json",
    body: concat!(
        r#"{"registrationUpload":""#,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        r#""}"#
    ),
};

pub struct Options {
    pub limits: Limits,
    /// Whether each member's database has the device. `false`: enrolled with no device under this id.
    pub enrolled: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            limits: Limits::START,
            enrolled: true,
        }
    }
}

pub struct Vault {
    pub data: PathBuf,
    address: SocketAddr,
    pub callers: Arc<Callers<Clock>>,
    pub state: Arc<Mutex<State>>,
    pub clock: Arc<AtomicU64>,
    pub serving: Arc<AtomicBool>,
    pub opened: Arc<AtomicUsize>,
    pub busy: Arc<AtomicBool>,
    pub failing: Arc<AtomicBool>,
    pub marked: Arc<AtomicBool>,
    pub ran: Ran,
    pub registry: Arc<Registry>,
    _fake: Fake,
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).ok();
    }
}

/// The store of the members in `data`, as [`Vault::new`] makes it but with nothing counted.
pub fn plain_store(data: &std::path::Path) -> Arc<AccountStore> {
    let (root, started) = (data.to_path_buf(), Instant::now());
    let path = move |a: &AccountUuid| database_path(&root, *a);
    let pool = AccountDbPool::new(8_192, path, move || started.elapsed()).unwrap();
    let (opened, busy, failing) = Default::default();
    account_store(
        data,
        true,
        Pooled {
            pool,
            opened,
            busy,
            failing,
        },
    )
}

/// The joining paths already served by the vault's enrolment router.
pub const ENROLMENT_PATHS: [&str; 3] =
    ["/enrol/password/start", "/enrol/account", "/enrol/activate"];

/// The paths that `vault-auth` serves through the edge, as its gate lists them. A test of another crate may not
/// name the private trait that holds them, so they are read from its source.
pub fn paths_of_vault_auth() -> Vec<&'static str> {
    let source = include_str!("../../../../inkfold-authsvc/src/gate/joining.rs");
    let lists = source
        .split("const PATHS: &'static [&'static str] = &[")
        .skip(1);
    let lists = lists.map(|list| list.split(']').next().unwrap());
    let paths: Vec<_> = lists
        .flat_map(|list| list.split('"').skip(1).step_by(2))
        .collect();
    // A source laid out in another way must not give a test with nothing in it.
    assert_ne!(paths, [""; 0]);
    paths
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
pub fn system_db(path: &std::path::Path) -> SystemDb {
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

fn account_store(data: &std::path::Path, enrolled: bool, pooled: Pooled) -> Arc<AccountStore> {
    let store = AccountStore::new(data, pooled).unwrap();
    let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
    for who in [ANNAS, OWNERS] {
        let account = AccountUuid(who.account);
        let database = database_path(data, account);
        fs::create_dir_all(database.parent().unwrap()).unwrap();
        assert_eq!(create.create(account, 1_000_000), Created::Made);
        let auth = AuthContext::made_by_vault_core(account);
        let handle = store.account(account, &auth).ok().unwrap();
        let mut id = who.device;
        if !enrolled {
            id[0] ^= 0xff;
        }
        let keys = FirstKeys {
            device: NewDevice {
                id,
                pubkey: public(who.seed),
            },
            signed_device_list: &[1],
            wrapped_arks: &[1; 213],
            wrapped_openpgp: &[1; 97],
            wrapped_mek: &[1; 126],
            wrapped_thread_hmac: &[1; 132],
            wrapped_aik: &[1; 124],
            enrolment_binding: &[1; 244],
        };
        handle.enrol(&keys, SystemTime::now()).ok().unwrap();
    }
    store
}

impl Vault {
    pub async fn new() -> Self {
        Self::with(Options::default()).await
    }

    #[expect(clippy::too_many_lines, reason = "one fixture, set up in order")]
    pub async fn with(options: Options) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        // The time too: a run that was stopped leaves its directory, and its process id comes again.
        let time = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let time = time.unwrap().as_nanos();
        let name = format!("inkfold-callers-{}-{time}-{next}", std::process::id());
        let data = std::env::temp_dir().join(name);
        fs::create_dir(&data).unwrap();

        let db = Arc::new(system_db(&data.join("system.db")));

        let (opened, busy) = (Arc::new(AtomicUsize::new(0)), Arc::default());
        let failing = Arc::default();
        let (root, started) = (data.clone(), Instant::now());
        let path = move |a: &AccountUuid| database_path(&root, *a);
        let pool = AccountDbPool::new(8_192, path, move || started.elapsed()).unwrap();
        let pooled = Pooled {
            pool,
            opened: Arc::clone(&opened),
            busy: Arc::clone(&busy),
            failing: Arc::clone(&failing),
        };
        let store = account_store(&data, options.enrolled, pooled);

        let clock = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let clock = Arc::new(AtomicU64::new(clock.unwrap().as_secs()));
        let now = clock.load(Ordering::SeqCst);
        let state = Arc::new(Mutex::new(State::default()));
        {
            let mut state = state.lock().unwrap();
            for who in [ANNAS, OWNERS] {
                let key = public(who.seed);
                state.devices.insert(who.device, (who.account, key));
                let token = Token {
                    account: who.account,
                    device: who.device,
                    key,
                    end: now + 900,
                    from_login: true,
                    first_use: true,
                };
                state.tokens.insert(sha256(who.token.as_bytes()), token);
            }
        }
        let script = Arc::clone(&state);
        let fake = Fake::new(move |question| says(&script, question));
        state.lock().unwrap().socket.clone_from(&fake.socket);

        let registry = Arc::new(Registry::default());
        let pool = Pool {
            before: NonZeroUsize::MIN.saturating_add(3),
            proven: NonZeroUsize::MIN.saturating_add(3),
            wait: Duration::from_secs(5),
            answer: Duration::from_secs(20),
            // No connection is used twice, so `Wrong::Away` has no race with the close of a kept one.
            idle: Duration::ZERO,
        };
        let settings = Settings {
            socket: fake.socket.clone(),
            uid: rustix::process::getuid().as_raw(),
            pool,
        };
        let logins = Logins::new(settings, &registry).unwrap();
        let serving = Arc::new(AtomicBool::new(true));
        let read = Arc::clone(&clock);
        let read: Clock = Box::new(move || read.load(Ordering::SeqCst));
        let callers = Callers::new(
            db,
            logins,
            Arc::clone(&store),
            Arc::clone(&serving),
            read,
            &registry,
            enrolling(&data),
        );
        let callers = Arc::new(callers.unwrap());

        let ran = Ran::default();
        let base = BaseAddress::new(BASE).unwrap();
        let api = Api::new(base, Served::new(&[]), ran.clone(), ran.clone());
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = bound.local_addr().unwrap();
        let base = BaseAddress::new(BASE).unwrap();
        let server = ServerSettings::new(base, options.limits).unwrap();
        let next = std::sync::atomic::AtomicU8::new(1);
        let random = move || Some([next.fetch_add(1, Ordering::Relaxed); 16]);
        let day = Duration::from_hours(24);
        let uploads = UploadStore::new(Arc::clone(&store), random, day);
        let marked = Arc::default();
        let shared = Shared(Arc::clone(&callers), Arc::clone(&marked));
        tokio::spawn(listen(bound, server, shared, api, uploads));

        Self {
            data,
            address,
            callers,
            state,
            clock,
            serving,
            opened,
            busy,
            failing,
            marked,
            ran,
            registry,
            _fake: fake,
        }
    }

    pub(super) async fn listen_for_publication<M>(&mut self, methods: M, limits: Limits)
    where
        M: Methods<Caller = gate::Caller>,
    {
        let base = BaseAddress::new(BASE).unwrap();
        let api = Api::new(
            base.clone(),
            Served::new(&[inkfold_jmap::Capability::Crypto]),
            self.ran.clone(),
            methods,
        );
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        self.address = bound.local_addr().unwrap();
        let server = ServerSettings::new(base, limits).unwrap();
        let uploads = UploadStore::new(
            Arc::clone(&self.callers.store),
            || Some([1; 16]),
            Duration::from_hours(24),
        );
        let checked = Shared(Arc::clone(&self.callers), Arc::clone(&self.marked));
        tokio::spawn(listen(bound, server, checked, api, uploads));
    }

    pub fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    pub fn advance(&self, seconds: u64) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }

    pub fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// The questions since the last look.
    pub fn asked(&self) -> Vec<&'static str> {
        std::mem::take(&mut self.state().asked)
    }

    pub fn ran(&self) -> Vec<String> {
        std::mem::take(&mut *self.ran.0.lock().unwrap())
    }

    /// The `n`-th question from now goes wrong.
    pub fn wrong(&self, n: usize, how: Wrong) {
        let mut state = self.state();
        state.asked.clear();
        state.wrong = Some((n, how));
        if how == Wrong::Away && n == 1 {
            fs::remove_file(&state.socket).unwrap();
        }
    }

    pub fn sql(&self, sql: &str) {
        let connection = open_database(&self.data.join("system.db")).unwrap();
        connection
            .execute_batch(&format!("PRAGMA ignore_check_constraints=ON; {sql}"))
            .unwrap();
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

    /// The whole request with a proof signed by `seed`.
    pub fn signed(&self, who: Who, seed: u8, route: Route<'_>, nonce: Option<&str>) -> Vec<u8> {
        static JTI: AtomicUsize = AtomicUsize::new(0);
        let jti = format!("jti-{}", JTI.fetch_add(1, Ordering::Relaxed));
        Self::signed_at(who, seed, route, nonce, self.now(), &jti)
    }

    /// [`Vault::signed`] with the time and the `jti` of the proof.
    pub fn signed_at(
        who: Who,
        seed: u8,
        route: Route<'_>,
        nonce: Option<&str>,
        iat: u64,
        jti: &str,
    ) -> Vec<u8> {
        let Route {
            method,
            path,
            kind,
            body,
        } = route;
        let path = if path.ends_with('/') {
            format!("{path}{}", who.id())
        } else {
            path.replace("{me}", &who.id())
        };
        let proof = proof(seed, method, &path, who.token, nonce, body, iat, jti);
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: vault.example.org\r\nAuthorization: DPoP {}\r\nDPoP: {proof}\r\n",
            who.token
        );
        if !kind.is_empty() {
            let length = body.len();
            head = [
                head,
                format!("Content-Type: {kind}\r\nContent-Length: {length}\r\n"),
            ]
            .concat();
        }
        head += "\r\n";
        head += body;
        head.into_bytes()
    }

    pub async fn send(&self, bytes: &[u8]) -> Reply {
        let mut client = self.connect().await;
        client.send(bytes).await;
        client.reply().await.expect("no answer")
    }

    /// A nonce of this account, as a client gets its first one.
    pub async fn nonce(&self, who: Who) -> String {
        let reply = self.send(&self.signed(who, who.seed, SESSION, None)).await;
        assert_eq!(reply.said(), "401 use_dpop_nonce nonce");
        reply.nonce().unwrap().to_owned()
    }

    /// A request with a good proof.
    pub async fn request(&self, who: Who, route: Route<'_>) -> Reply {
        let nonce = self.nonce(who).await;
        self.asked();
        self.send(&self.signed(who, who.seed, route, Some(&nonce)))
            .await
    }
}

#[allow(clippy::too_many_arguments)]
pub fn proof(
    seed: u8,
    method: &str,
    path: &str,
    token: &str,
    nonce: Option<&str>,
    body: &str,
    iat: u64,
    jti: &str,
) -> String {
    let x = base64url(&public(seed));
    let header = format!(
        r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}}}"#
    );
    let nonce = nonce.map(|nonce| format!(r#""nonce":"{nonce}","#));
    let claims = format!(
        r#"{{"jti":"{jti}","htm":"{method}","htu":"{BASE}{path}","iat":{iat},"ath":"{}",{}"bh":"{}"}}"#,
        base64url(&sha256(token.as_bytes())),
        nonce.unwrap_or_default(),
        base64url(&sha256(body.as_bytes())),
    );
    let input = [header, claims]
        .map(|part| base64url(part.as_bytes()))
        .join(".");
    let signature = base64url(&key(seed).sign(input.as_bytes()).to_bytes());
    format!("{input}.{signature}")
}

pub fn same_nonce(nonce: Option<&Nonce>, text: &str) -> bool {
    nonce == Nonce::new(text).as_ref()
}
