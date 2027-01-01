//! The tests of card T37e, part A, by their numbers there: a real `system.db`, a real account store and a real
//! `auth.db` behind the fake `vault-auth` of card T22d4a. The bodies are made by hand, and the proofs are signed here.

use std::env;
use std::fs;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use inkfold_authsvc::database::{AuthDb, DeviceKey};
use inkfold_authsvc::gate::Gate;
use inkfold_authsvc::gate::joining::{Found, Head, JoiningGate, Keys, Kind, Place};
use inkfold_authsvc::login::password_finish;
use inkfold_authsvc::tokens::Rules;
use inkfold_authsvc::{dpop, proofs};
use inkfold_evp::{AuthRefusal, AuthToCore as A, CoreToAuth as Q};
use inkfold_obs::Registry;
use inkfold_signed::fields::{Value, write as write_fields};
use inkfold_signed::labels::ENROLMENT_BINDING;
use inkfold_store::{
    AccountHandle, AccountUuid, AuthContext, Databases, KeysPatch, Lease, LeaseError, MessageStore,
    database_path,
};
use inkfold_tenancy::open_database;
use inkfold_tenancy::system::{Founding, InviteScope, Lifetime, NewInvite, QuotaLimit};
use inkfold_wire::{Bytes, FixedBytes, write};
use sha2::{Digest, Sha256};
use tokio::runtime::Builder;
use tokio::time::sleep;

use super::*;
use crate::databases::PoolDatabases;
use crate::devices::Devices;
use crate::logins::fake::{Fake, Reply, answers, socket_path};
use crate::logins::{Pool, Settings};

/// The time of every request. It is not the time of the clock, so a stored time shows where it came from.
const NOW: u64 = 1_798_000_000;
const HOUR: u32 = 3_600;
const BASE: &str = "https://vault.example.org";
const OWNER: [u8; 16] = [0x0a; 16];
const OWNERS_PHONE: [u8; 16] = [0x0d; 16];
const ANNA: [u8; 16] = [0xa1; 16];
const BEN: [u8; 16] = [0xb2; 16];
const PHONE: [u8; 16] = [0xd0; 16];
const BENS_PHONE: [u8; 16] = [0xd2; 16];
/// Seeds of disposable keys.
const ANNAS_INVITE: u8 = 1;
const BENS_INVITE: u8 = 2;
const RECOVERY: u8 = 3;
const DEVICE_KEY: u8 = 4;
/// The published base point of ristretto255, which is a valid public key for the record.
const POINT: [u8; 32] = [
    0xe2, 0xf2, 0xae, 0x0a, 0x6a, 0xbc, 0x4e, 0x71, 0xa8, 0x84, 0xa9, 0x61, 0xc5, 0x00, 0x51, 0x5f,
    0x58, 0xe3, 0x0b, 0x6a, 0xa5, 0x82, 0xdd, 0x8d, 0xb6, 0xa6, 0x59, 0x45, 0xe0, 0x8d, 0x2d, 0x76,
];

fn run<F: Future>(test: F) -> F::Output {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(test)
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

fn upload() -> [u8; 192] {
    let mut upload = [0x5a; 192];
    upload[..32].copy_from_slice(&POINT);
    upload
}

/// What a binding says, and who signs it.
#[derive(Clone, Copy)]
struct Binding {
    account: [u8; 16],
    signer: u8,
}

fn binding_of(say: Binding) -> [u8; 244] {
    let mut object = Vec::new();
    let fields = [
        Value::Id(&[9; 16]),
        Value::Id(&say.account),
        Value::Bytes(&[0xaa; 32]),
        Value::Bytes(&[0xbb; 32]),
        Value::U64(NOW),
    ];
    write_fields(ENROLMENT_BINDING, &fields, &mut object);
    let signature = key(say.signer).sign(&object).to_bytes();
    object.extend_from_slice(&signature);
    object.try_into().unwrap()
}

/// Anna's body, as her app would make it: any bytes of the right lengths but for the upload and the binding.
fn body_of(account: [u8; 16]) -> EnrolAccount {
    EnrolAccount {
        device_id: inkfold_wire::DeviceId(if account == BEN { BENS_PHONE } else { PHONE }),
        device_public_key: FixedBytes(public(DEVICE_KEY)),
        registration_upload: FixedBytes(upload()),
        recovery_public_key: FixedBytes(public(if account == BEN { 5 } else { RECOVERY })),
        wrapped_arks: FixedBytes([1; 213]),
        wrapped_openpgp: Bytes(vec![2; 97]).try_into().unwrap(),
        wrapped_mek: FixedBytes([3; 126]),
        wrapped_thread_hmac: FixedBytes([4; 132]),
        wrapped_aik: FixedBytes([5; 124]),
        signed_device_list: FixedBytes([6; 247]),
        enrolment_binding: FixedBytes(binding_of(Binding {
            account,
            signer: if account == BEN {
                BENS_INVITE
            } else {
                ANNAS_INVITE
            },
        })),
    }
}

fn anna_body() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(write(&body_of(ANNA)).unwrap())
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, SeqCst);
        let exe = env::current_exe().unwrap();
        let name = format!("enrol-{}-{next}", std::process::id());
        let dir = Self(exe.parent().unwrap().join(name));
        fs::create_dir_all(&dir.0).unwrap();
        dir
    }
}

fn invite(account: [u8; 16], login: &str, seed: u8, role: tenancy::Role) -> NewInvite {
    NewInvite {
        account: tenancy::AccountId(account),
        has_folder: false,
        key: public(seed),
        login: login.to_owned(),
        role,
        quota: QuotaLimit::new(1 << 30).unwrap(),
        outbound_per_day: QuotaLimit::new(1).unwrap(),
        lifetime: Lifetime::new(HOUR).unwrap(),
    }
}

/// An owner, and Anna and Ben invited by him.
fn system(path: &Path) -> SystemDb {
    let now = seconds(NOW).unwrap();
    let founding = Founding::create(path, now).unwrap();
    founding
        .found(
            &<_>::default(),
            &["example.org".to_owned()],
            &invite(OWNER, "o@example.org", 0x0a, tenancy::Role::Owner),
            now,
        )
        .unwrap()
        .unwrap();
    drop(founding);
    let db = SystemDb::open(path).unwrap();
    let owner = Joining::new(&db, tenancy::AccountId(OWNER));
    let phone = tenancy::DeviceId(OWNERS_PHONE);
    owner
        .first_device(phone, &[1; 32], &[0x0a; 32], now)
        .unwrap()
        .unwrap();
    owner.activate(now).unwrap().unwrap();
    let invites = [
        invite(ANNA, "a@example.org", ANNAS_INVITE, tenancy::Role::Member),
        invite(BEN, "b@example.org", BENS_INVITE, tenancy::Role::Member),
    ];
    InviteScope::new(&db, tenancy::AccountId(OWNER), phone)
        .set_invites(&invites, &[], now, |made, _| made.iter().all(Result::is_ok))
        .unwrap();
    db
}

/// What the fake `vault-auth` has, and what it was asked.
struct Auth {
    db: Mutex<AuthDb>,
    asked: Mutex<Vec<&'static str>>,
    /// The answer to the next question of this name, in place of the real one.
    forced: Mutex<Option<(&'static str, Reply)>>,
    /// The next question of this name is not answered before the sender has sent.
    parked: Mutex<Option<(&'static str, Receiver<()>)>>,
}

impl Auth {
    fn answer(&self, question: &Q) -> Reply {
        let name = match question {
            Q::RegisterStart(start) if start.first => "RegisterStart first",
            Q::RegisterStart(_) => "RegisterStart",
            Q::Enrol(_) => "Enrol",
            Q::FindDevice(_) => "FindDevice",
            Q::FindRecovery(_) => "FindRecovery",
            _ => panic!("no such question in an enrolment"),
        };
        self.asked.lock().unwrap().push(name);
        let parked = self.parked.lock().unwrap().take_if(|(of, _)| *of == name);
        if let Some((_, go)) = parked {
            go.recv().unwrap();
        }
        let forced = self.forced.lock().unwrap().take_if(|(of, _)| *of == name);
        if let Some((_, reply)) = forced {
            return reply;
        }
        let mut db = self.db.lock().unwrap();
        match question {
            Q::RegisterStart(start) => {
                let account = inkfold_wire::AccountId(start.account.0);
                if db.has_record(account).unwrap() {
                    answers(&A::Refused(AuthRefusal::AlreadyStored))
                } else {
                    answers(&A::PasswordAnswer([[7; 32]; 2]))
                }
            }
            Q::Enrol(first) => {
                let record = password_finish(first.upload.as_flattened().try_into().unwrap());
                let key = DeviceKey {
                    account: inkfold_wire::AccountId(first.account.0),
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
                    account: evp::Uuid(key.account.0),
                    pubkey: key.pubkey,
                })),
                None => answers(&A::Refused(AuthRefusal::NotKnown)),
            },
            Q::FindRecovery(pubkey) => match db.find_recovery(pubkey).unwrap() {
                Some(found) => answers(&A::Recovery(evp::Recovery {
                    account: evp::Uuid(found.account.0),
                    device: evp::Uuid([0; 16]),
                    body: [0; 32],
                })),
                None => answers(&A::Refused(AuthRefusal::NotKnown)),
            },
            _ => unreachable!(),
        }
    }
}

#[derive(Default)]
struct Known {
    yes: AtomicBool,
    asked: AtomicUsize,
}

struct TestEdge(Arc<Known>);

impl Edge for TestEdge {
    fn authority_known(&self) -> bool {
        self.0.asked.fetch_add(1, SeqCst);
        self.0.yes.load(SeqCst)
    }
}

/// The keys of the invites and the recoveries, in memory.
struct Stored;

impl Keys for Stored {
    async fn find(
        &self,
        place: Place,
        key: &[u8; 32],
        _now: u64,
    ) -> Result<Option<Found>, Failure> {
        std::future::ready(()).await;
        let account = match place {
            Place::Invites if *key == public(ANNAS_INVITE) => ANNA,
            Place::Invites if *key == public(BENS_INVITE) => BEN,
            Place::RecoveryKeys if *key == public(RECOVERY) => ANNA,
            _ => return Ok(None),
        };
        Ok(Some(Found {
            account: inkfold_wire::AccountId(account),
            key: *key,
        }))
    }
}

/// The product's pool, which can be told to refuse the next writer.
#[derive(Clone)]
struct Refusing(PoolDatabases, Arc<Mutex<Option<LeaseError>>>);

impl Databases for Refusing {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        match self.1.lock().unwrap().take() {
            Some(error) => Err(error),
            None => self.0.writer(a),
        }
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.0.reader(a)
    }
}

struct World {
    // Before the directory, so that the files are closed when it goes.
    enrolment: Enrolment,
    edge: Arc<Known>,
    auth: Arc<Auth>,
    fake: Fake,
    gate: Gate<Logins, Devices>,
    joining: JoiningGate<Stored>,
    /// What the next writer of an account database says in place of a connection.
    no_writer: Arc<Mutex<Option<LeaseError>>>,
    dir: Dir,
}

fn logins(socket: PathBuf) -> Logins {
    let pool = Pool {
        before: NonZeroUsize::MIN.saturating_add(1),
        proven: NonZeroUsize::MIN.saturating_add(3),
        wait: Duration::from_secs(20),
        answer: Duration::from_secs(20),
        idle: Duration::from_secs(5),
    };
    let uid = rustix::process::getuid().as_raw();
    Logins::new(Settings { socket, uid, pool }, &Registry::default()).unwrap()
}

impl World {
    fn new() -> Self {
        let dir = Dir::new();
        let data = dir.0.canonicalize().unwrap();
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
            forced: Mutex::default(),
            parked: Mutex::default(),
        });
        let script = Arc::clone(&auth);
        let fake = Fake::new(move |question| script.answer(question));
        let logins = logins(fake.socket.clone());
        let pool = PoolDatabases::open(8_192, &data, || Duration::ZERO).unwrap();
        let no_writer = Arc::default();
        let refusing = Refusing(pool, Arc::clone(&no_writer));
        let store = AccountStore::new(&data, refusing).unwrap();
        let edge = Arc::new(Known::default());
        edge.yes.store(true, SeqCst);
        let devices = Devices::new(Arc::clone(&db), logins.clone(), &Registry::default());
        let settings = proofs::Settings {
            max_entries: 1024,
            limits: dpop::Limits::new(60, 60, 64).unwrap(),
            nonce_seconds: 300,
        };
        let gate = Gate::new(logins.clone(), devices.unwrap(), settings);
        let enrolment = Enrolment::new(
            db,
            logins,
            store,
            data,
            Arc::new(TestEdge(Arc::clone(&edge))),
            Arc::default(),
        );
        Self {
            enrolment,
            edge,
            auth,
            fake,
            gate,
            joining: JoiningGate::new(Stored),
            no_writer,
            dir,
        }
    }

    /// A caller that signed `body` for `path` with the key of `seed`, checked at `time`.
    async fn joiner_at<K: Kind>(&self, path: &str, seed: u8, body: &[u8], time: u64) -> Joiner<K> {
        static JTI: AtomicUsize = AtomicUsize::new(0);
        let address: IpAddr = "192.0.2.1".parse().unwrap();
        let mut nonce = String::new();
        loop {
            let x = base64url(&public(seed));
            let header = format!(
                r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}}}"#
            );
            let claims = format!(
                r#"{{"jti":"j{}","htm":"POST","htu":"{BASE}{path}","iat":{time},{nonce}"bh":"{}"}}"#,
                JTI.fetch_add(1, SeqCst),
                base64url(&sha256(body)),
            );
            let input = [header, claims]
                .map(|part| base64url(part.as_bytes()))
                .join(".");
            let signature = base64url(&key(seed).sign(input.as_bytes()).to_bytes());
            let proof = format!("{input}.{signature}");
            let head = Head {
                proof: Some(proof.as_bytes()),
                method: "POST",
                base: BASE,
                path,
                address,
            };
            let first = self
                .joining
                .first_step::<K, _, _>(&self.gate, &head, time, Instant::now());
            match first.await {
                Ok(step) => {
                    let hash = sha256(body);
                    let second = self.joining.second_step(step.value, &hash, time);
                    return second.await.ok().unwrap().value;
                }
                Err(refused) => {
                    let fresh = refused.nonce.unwrap();
                    assert!(nonce.is_empty(), "refused with the nonce too");
                    nonce = format!(r#""nonce":"{}","#, fresh.as_str());
                }
            }
        }
    }

    async fn start(&self, seed: u8) -> Result<[u8; 64], Refused> {
        let body = json_of_start();
        let path = "/enrol/password/start";
        let joiner = self.joiner_at(path, seed, &body, NOW).await;
        self.enrolment.password_start(joiner, body).await
    }

    async fn send(&self, seed: u8, body: Zeroizing<Vec<u8>>) -> Result<(), Refused> {
        let joiner = self.joiner_at("/enrol/account", seed, &body, NOW).await;
        self.enrolment.account(joiner, body).await
    }

    async fn anna(&self) -> Result<(), Refused> {
        self.send(ANNAS_INVITE, anna_body()).await
    }

    async fn activate_at(&self, time: u64) -> Result<(), Refused> {
        self.activate_with(b"{}", time).await
    }

    async fn activate_with(&self, body: &[u8], time: u64) -> Result<(), Refused> {
        let body = Zeroizing::new(body.to_vec());
        let joiner = self
            .joiner_at("/enrol/activate", RECOVERY, &body, time)
            .await;
        self.enrolment.activate(joiner, body).await
    }

    fn data(&self) -> PathBuf {
        self.dir.0.canonicalize().unwrap()
    }

    fn handle(&self, account: [u8; 16]) -> AccountHandle {
        let id = AccountUuid(account);
        let auth = AuthContext::made_by_vault_core(id);
        MessageStore::account(&self.enrolment.store, id, &auth).unwrap()
    }

    fn account_db(&self, account: [u8; 16]) -> PathBuf {
        database_path(&self.data(), AccountUuid(account))
    }

    /// Every row of the three files, of Anna's and Ben's accounts.
    fn all(&self) -> String {
        [
            self.data().join("system.db"),
            self.data().join("auth.db"),
            self.account_db(ANNA),
            self.account_db(BEN),
        ]
        .map(|path| dump(&path))
        .join("\n")
    }

    fn sql(&self, file: &str, sql: &str) {
        let connection = open_database(&self.data().join(file)).unwrap();
        connection
            .execute_batch(&format!("PRAGMA ignore_check_constraints=ON; {sql}"))
            .unwrap();
    }

    fn system_count(&self, sql: &str) -> i64 {
        count(&self.data().join("system.db"), sql)
    }

    fn asked(&self) -> Vec<&'static str> {
        std::mem::take(&mut self.auth.asked.lock().unwrap())
    }

    fn force(&self, question: &'static str, reply: Reply) {
        *self.auth.forced.lock().unwrap() = Some((question, reply));
    }

    fn park(&self, question: &'static str) -> Sender<()> {
        let (go, wait) = channel();
        *self.auth.parked.lock().unwrap() = Some((question, wait));
        go
    }

    /// Does `then` when the writes have reached `at`.
    fn at(&mut self, at: Step, then: impl Fn() + Send + Sync + 'static) {
        self.enrolment.step = Arc::new(move |step| {
            if step == at {
                then();
            }
        });
    }

    fn stop_at(&mut self, at: Step) {
        self.at(at, || panic!("stopped here"));
    }

    /// Holds the writes at `at` until the sender has sent or is gone. The flag says that they are there.
    fn park_at(&mut self, at: Step) -> (Sender<()>, Arc<AtomicBool>) {
        let (go, wait) = channel::<()>();
        let (wait, there) = (Mutex::new(wait), Arc::new(AtomicBool::new(false)));
        let reached = Arc::clone(&there);
        self.at(at, move || {
            reached.store(true, SeqCst);
            wait.lock().unwrap().recv().ok();
        });
        (go, there)
    }

    fn go_on(&mut self) {
        self.enrolment.step = Arc::new(|_| {});
    }
}

fn json_of_start() -> Zeroizing<Vec<u8>> {
    let start = RegistrationStart {
        registration_request: FixedBytes([8; 32]),
    };
    Zeroizing::new(write(&start).unwrap())
}

/// One number out of a file.
fn count(path: &Path, sql: &str) -> i64 {
    let connection = open_database(path).unwrap();
    connection.query_row(sql, [], |row| row.get(0)).unwrap()
}

/// Every row of every table, or "none" for a file that is not there.
fn dump(path: &Path) -> String {
    if !path.exists() {
        return "none".to_owned();
    }
    let connection = open_database(path).unwrap();
    let text = |sql: &str| -> String {
        let found = connection.query_row(sql, [], |row| row.get::<_, Option<String>>(0));
        found.unwrap().unwrap_or_default()
    };
    let tables = text("SELECT group_concat(name) FROM sqlite_schema WHERE type='table'");
    let rows = tables.split(',').map(|table| {
        let columns = text(&format!(
            "SELECT group_concat('quote(\"' || name || '\")', '||'',''||') FROM pragma_table_info('{table}')"
        ));
        let rows = text(&format!("SELECT group_concat(row, ';') FROM (SELECT {columns} AS row FROM \"{table}\" ORDER BY 1)"));
        format!("{table}: {rows}")
    });
    rows.collect::<Vec<_>>().join("\n")
}

/// Waits until a `future` that runs has nothing more to do but wait.
async fn settle() {
    sleep(Duration::from_millis(300)).await;
}

async fn until(done: impl Fn() -> bool) {
    for _ in 0..2_000 {
        if done() {
            return;
        }
        sleep(Duration::from_millis(5)).await;
    }
    panic!("it never happened");
}

fn spawn_send(
    world: &Arc<World>,
    seed: u8,
    body: Zeroizing<Vec<u8>>,
) -> tokio::task::JoinHandle<Result<(), Refused>> {
    let world = Arc::clone(world);
    tokio::spawn(async move { world.send(seed, body).await })
}

/// Test 1. Each step takes a repeat of the same content as done, and no step is left out after one.
#[test]
fn a_stop_after_each_write_then_the_same_body() {
    for step in [
        Step::Login,
        Step::Folder,
        Step::Database,
        Step::Keys,
        Step::Device,
    ] {
        run(async {
            let mut world = World::new();
            world.stop_at(step);
            assert_eq!(world.anna().await, Err(Refused::Failed), "{step:?}");
            world.go_on();
            assert_eq!(world.anna().await, Ok(()), "{step:?}");
            let account = world.account_db(ANNA);
            assert_eq!(count(&account, "SELECT count(*) FROM device"), 1);
            assert_eq!(count(&account, "SELECT count(*) FROM keyset"), 1);
            let auth = world.data().join("auth.db");
            assert_eq!(count(&auth, "SELECT count(*) FROM credential"), 1);
            let devices = "SELECT count(*) FROM device_index \
                           WHERE account_uuid=x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1'";
            assert_eq!(world.system_count(devices), 1);
            // Another body, after all of it.
            let before = world.all();
            let mut other = body_of(ANNA);
            other.wrapped_mek = FixedBytes([0x33; 126]);
            let other = Zeroizing::new(write(&other).unwrap());
            assert_eq!(
                world.send(ANNAS_INVITE, other).await,
                Err(Refused::InviteUsed)
            );
            assert_eq!(world.all(), before);
        });
    }
}

/// The times that are stored are the one that the proof was judged with, and the key is the binding's.
#[test]
fn the_writes_hold_the_time_of_the_proof_and_the_key_of_the_binding() {
    run(async {
        let world = World::new();
        assert_eq!(world.anna().await, Ok(()));
        let used =
            "SELECT used_at FROM invite WHERE account_uuid=x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1'";
        assert_eq!(world.system_count(used), seconds(NOW).unwrap());
        let made = count(&world.account_db(ANNA), "SELECT created FROM device");
        assert_eq!(made, seconds(NOW).unwrap());
        let aik = "SELECT count(*) FROM account WHERE aik_pub=x\
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'";
        assert_eq!(world.system_count(aik), 1);
        let used_by = SystemDb::invite(
            &world.enrolment.db,
            &public(ANNAS_INVITE),
            seconds(NOW).unwrap(),
        );
        assert_eq!(
            used_by.unwrap().unwrap().used_by,
            Some(sha256(&anna_body()))
        );
        let folder = fs::metadata(world.account_db(ANNA).parent().unwrap()).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&folder.permissions()) & 0o777,
            0o700
        );
    });
}

/// Test 2 (INV-4). A used invite is answered before anything is compared or written.
#[test]
fn inv_4_an_old_body_changes_nothing() {
    run(async {
        let world = World::new();
        assert_eq!(world.anna().await, Ok(()));
        assert_eq!(world.activate_at(NOW).await, Ok(()));
        // The member changes the password, adds a device, and changes the list and the OpenPGP wrap.
        let account = inkfold_wire::AccountId(ANNA);
        let device = DeviceKey {
            account,
            pubkey: public(9),
        };
        let mut new_upload = upload();
        new_upload[100] = 0;
        let record = password_finish(&new_upload).unwrap();
        let recovered = world
            .auth
            .db
            .lock()
            .unwrap()
            .recover(inkfold_wire::DeviceId([9; 16]), &device, &record, &[1; 32])
            .unwrap();
        assert!(matches!(
            recovered,
            inkfold_authsvc::database::Recovered::Done
        ));
        let patch = KeysPatch {
            key_bundle: None,
            signed_device_list: Some(&[0x66; 247]),
            wrapped_openpgp: Some(&[0x22; 97]),
        };
        world.handle(ANNA).set_keys(&patch, |_| Some(())).unwrap();
        let before = world.all();
        world.asked();
        world.edge.yes.store(false, SeqCst);
        assert_eq!(world.anna().await, Ok(()));
        assert_eq!(world.all(), before);
        assert_eq!(world.asked(), Vec::<&str>::new());
    });
}

/// Test 3. The lock of the account holds the second body until the first is done, and no other account.
#[test]
fn two_bodies_for_one_invite() {
    run(async {
        let world = Arc::new(World::new());
        let go = world.park("Enrol");
        let first = spawn_send(&world, ANNAS_INVITE, anna_body());
        until(|| world.auth.asked.lock().unwrap().contains(&"Enrol")).await;
        let mut other = body_of(ANNA);
        other.device_public_key = FixedBytes(public(8));
        let other = Zeroizing::new(write(&other).unwrap());
        let second = spawn_send(&world, ANNAS_INVITE, other);
        // A start of the same account waits too: one lock for the account, not one for a call.
        let start = {
            let world = Arc::clone(&world);
            tokio::spawn(async move { world.start(ANNAS_INVITE).await })
        };
        settle().await;
        assert!(!second.is_finished() && !start.is_finished());
        assert_eq!(world.edge.asked.load(SeqCst), 1);
        // Another account does not wait for this one.
        let bens = Zeroizing::new(write(&body_of(BEN)).unwrap());
        assert_eq!(world.send(BENS_INVITE, bens).await, Ok(()));
        go.send(()).unwrap();
        assert_eq!(first.await.unwrap(), Ok(()));
        assert_eq!(second.await.unwrap(), Err(Refused::InviteUsed));
        assert_eq!(start.await.unwrap(), Err(Refused::InviteUsed));
        let devices = world.handle(ANNA).devices().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].pubkey, public(DEVICE_KEY));
    });
}

/// A body whose binding is not the one that OP-5 takes.
fn with_binding(say: Binding) -> Zeroizing<Vec<u8>> {
    let mut body = body_of(ANNA);
    body.enrolment_binding = FixedBytes(binding_of(say));
    Zeroizing::new(write(&body).unwrap())
}

/// A binding of five fields of any widths, signed by Anna's invite key.
fn signed_binding(install: &[u8], recovery: &[u8], created: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut object = Vec::new();
    let fields = [
        Value::Bytes(install),
        Value::Id(&ANNA),
        Value::Bytes(&[0xaa; 32]),
        Value::Bytes(recovery),
        Value::Bytes(created),
    ];
    write_fields(ENROLMENT_BINDING, &fields, &mut object);
    let signature = key(ANNAS_INVITE).sign(&object).to_bytes();
    object.extend_from_slice(&signature);
    let mut body = body_of(ANNA);
    body.enrolment_binding = FixedBytes(object.try_into().unwrap());
    Zeroizing::new(write(&body).unwrap())
}

/// The object has one length, so a field of another width takes a second one with it. Each of the three fields whose
/// content nobody reads is paired with each other.
#[test]
fn a_binding_with_fields_of_other_widths_is_no_request() {
    run(async {
        let world = World::new();
        let before = world.all();
        for (install, recovery, created) in [(17, 31, 8), (17, 32, 7), (16, 33, 7)] {
            let body = signed_binding(
                &[9; 33][..install],
                &[0xbb; 33][..recovery],
                &[0; 8][..created],
            );
            assert_eq!(
                world.send(ANNAS_INVITE, body).await,
                Err(Refused::NotRequest),
                "{install} {recovery} {created}"
            );
            assert_eq!(world.all(), before);
        }
    });
}

#[test]
fn an_invite_that_is_gone_after_the_proof_writes_nothing() {
    let annas = "WHERE account_uuid=x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1'";
    for gone in [
        format!("DELETE FROM invite {annas}"),
        format!("UPDATE invite SET expires={NOW} {annas}"),
    ] {
        run(async {
            let world = World::new();
            let body = anna_body();
            let joiner = world.joiner_at("/enrol/account", ANNAS_INVITE, &body, NOW);
            let joiner = joiner.await;
            world.sql("system.db", &gone);
            let before = world.all();
            let answer = world.enrolment.account(joiner, body).await;
            assert_eq!(answer, Err(Refused::UnknownKey), "{gone}");
            assert_eq!(world.asked(), Vec::<&str>::new());
            assert_eq!(world.all(), before);
        });
    }
}

/// INV-4, INV-11. The stored keys of the gate say one account and the invite of `system.db` another.
#[test]
fn an_invite_of_another_account_than_the_joiners_is_as_unknown() {
    run(async {
        let world = World::new();
        let anna = "x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1'";
        let ben = "x'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2'";
        let body = anna_body();
        let joiner = world.joiner_at("/enrol/account", ANNAS_INVITE, &body, NOW);
        let joiner = joiner.await;
        world.sql(
            "system.db",
            &format!(
                "DELETE FROM invite WHERE account_uuid={ben}; \
                 UPDATE invite SET account_uuid={ben} WHERE account_uuid={anna}"
            ),
        );
        let before = world.all();
        let answer = world.enrolment.account(joiner, body).await;
        assert_eq!(answer, Err(Refused::UnknownKey));
        assert_eq!(world.asked(), Vec::<&str>::new());
        assert_eq!(world.all(), before);
    });
}

/// INV-4. OP-7: equal, then unequal, then the edge.
#[test]
fn inv_4_another_body_for_a_used_invite_is_refused_before_the_edge() {
    run(async {
        let world = World::new();
        assert_eq!(world.anna().await, Ok(()));
        world.edge.yes.store(false, SeqCst);
        world.asked();
        let mut other = body_of(ANNA);
        other.wrapped_mek = FixedBytes([0x33; 126]);
        let other = Zeroizing::new(write(&other).unwrap());
        let answer = world.send(ANNAS_INVITE, other).await;
        assert_eq!(answer, Err(Refused::InviteUsed));
        assert_eq!(world.asked(), Vec::<&str>::new());
    });
}

#[test]
fn activate_waits_for_the_lock_of_the_account() {
    run(async {
        let world = Arc::new(World::new());
        let go = world.park("Enrol");
        let first = spawn_send(&world, ANNAS_INVITE, anna_body());
        until(|| world.auth.asked.lock().unwrap().contains(&"Enrol")).await;
        let activate = {
            let world = Arc::clone(&world);
            tokio::spawn(async move { world.activate_at(NOW).await })
        };
        settle().await;
        assert!(!activate.is_finished());
        go.send(()).unwrap();
        assert_eq!(first.await.unwrap(), Ok(()));
        assert_eq!(activate.await.unwrap(), Ok(()));
    });
}

#[test]
fn the_lock_is_held_to_the_last_write() {
    // `Keys` ends the second write and `Device` the third.
    for step in [Step::Keys, Step::Device] {
        run(async {
            let mut world = World::new();
            let (go, there) = world.park_at(step);
            let world = Arc::new(world);
            let first = spawn_send(&world, ANNAS_INVITE, anna_body());
            until(|| there.load(SeqCst)).await;
            let start = {
                let world = Arc::clone(&world);
                tokio::spawn(async move { world.start(ANNAS_INVITE).await })
            };
            settle().await;
            assert!(!start.is_finished());
            go.send(()).unwrap();
            assert_eq!(first.await.unwrap(), Ok(()));
            assert_eq!(start.await.unwrap(), Err(Refused::InviteUsed));
        });
    }
}

#[test]
fn a_caller_of_account_that_goes_away_does_not_free_the_lock() {
    run(async {
        let mut world = World::new();
        let (go, there) = world.park_at(Step::Login);
        let world = Arc::new(world);
        let first = spawn_send(&world, ANNAS_INVITE, anna_body());
        until(|| there.load(SeqCst)).await;
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let start = {
            let world = Arc::clone(&world);
            tokio::spawn(async move { world.start(ANNAS_INVITE).await })
        };
        settle().await;
        assert!(!start.is_finished());
        go.send(()).unwrap();
        assert_eq!(start.await.unwrap(), Err(Refused::InviteUsed));
    });
}

/// `activate` has one write and no place to stop in it: the one blocking thread is taken, so its write waits in line.
#[test]
fn a_caller_of_activate_that_goes_away_does_not_free_the_lock() {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let world = Arc::new(World::new());
        let empty = Zeroizing::new(b"{}".to_vec());
        let activating = world.joiner_at("/enrol/activate", RECOVERY, &empty, NOW);
        let activating = activating.await;
        let body = json_of_start();
        let starting = world.joiner_at("/enrol/password/start", ANNAS_INVITE, &body, NOW);
        let starting = starting.await;

        let (go, wait) = channel::<()>();
        let taken = spawn_blocking(move || wait.recv().ok());
        let activate = {
            let world = Arc::clone(&world);
            tokio::spawn(async move { world.enrolment.activate(activating, empty).await })
        };
        until(|| world.edge.asked.load(SeqCst) == 1).await;
        activate.abort();
        assert!(activate.await.unwrap_err().is_cancelled());
        let start = {
            let world = Arc::clone(&world);
            tokio::spawn(async move { world.enrolment.password_start(starting, body).await })
        };
        settle().await;
        assert!(!start.is_finished());
        go.send(()).unwrap();
        taken.await.unwrap();
        assert_eq!(start.await.unwrap(), Ok([7; 64]));
    });
}

#[test]
fn a_body_of_another_shape_for_start_and_activate() {
    run(async {
        let world = World::new();
        let before = world.all();
        for (body, why) in [
            (&b"{"[..], Refused::NotJson),
            (&br#"{"extra":1}"#[..], Refused::NotRequest),
        ] {
            let joiner = world.joiner_at("/enrol/password/start", ANNAS_INVITE, body, NOW);
            let joiner = joiner.await;
            let body_of_start = Zeroizing::new(body.to_vec());
            let start = world.enrolment.password_start(joiner, body_of_start).await;
            assert_eq!(start, Err(why));
            assert_eq!(world.activate_with(body, NOW).await, Err(why));
        }
        assert_eq!(world.asked(), Vec::<&str>::new());
        assert_eq!(world.all(), before);
    });
}

/// The first write of the keys is closed for good, so every member is read back.
#[test]
fn the_account_holds_what_the_body_said() {
    run(async {
        let world = World::new();
        assert_eq!(world.anna().await, Ok(()));
        let quota = count(&world.account_db(ANNA), "SELECT limit_bytes FROM quota");
        assert_eq!(quota, 1 << 30);
        let sent = body_of(ANNA);
        let handle = world.handle(ANNA);
        let keys = handle.keys().unwrap();
        assert_eq!(keys.key_bundle, None);
        assert_eq!(keys.signed_device_list, sent.signed_device_list.0);
        assert_eq!(keys.wrapped_arks, sent.wrapped_arks.0);
        assert_eq!(keys.wrapped_openpgp, sent.wrapped_openpgp.get());
        assert_eq!(keys.wrapped_mek, sent.wrapped_mek.0);
        assert_eq!(keys.wrapped_thread_hmac, sent.wrapped_thread_hmac.0);
        assert_eq!(keys.wrapped_aik, sent.wrapped_aik.0);
        assert_eq!(keys.enrolment_binding, sent.enrolment_binding.0);
        let devices = handle.devices().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id, sent.device_id.0);
        assert_eq!(devices[0].pubkey, sent.device_public_key.0);
    });
}

/// Test 7, *create*. Which outcome each row is has been read in the store's `create.rs`: all three have one answer. A
/// folder that is gone is a real one; a full disk and a failure of the pool are said by the pool's place.
#[test]
fn each_failure_of_create_is_ours() {
    for refusal in [None, Some(LeaseError::NoSpace), Some(LeaseError::Failed)] {
        run(async {
            let mut world = World::new();
            let folder = world.account_db(ANNA).parent().unwrap().to_owned();
            let no_writer = Arc::clone(&world.no_writer);
            world.at(Step::Folder, move || match refusal {
                None => fs::remove_dir_all(&folder).unwrap(),
                Some(error) => *no_writer.lock().unwrap() = Some(error),
            });
            assert_eq!(world.anna().await, Err(Refused::Failed), "{refusal:?}");
            assert_eq!(world.system_count("SELECT count(*) FROM device_index"), 1);
            world.go_on();
            assert_eq!(world.anna().await, Ok(()), "{refusal:?}");
        });
    }
}

/// Deliverable 3: both follow a proof, so they use those connections and count for their account (SCR-064).
#[test]
fn the_two_questions_of_an_enrolment_are_after_a_proof() {
    const HELD: [u8; 32] = [0xee; 32];
    let fake = Fake::new(|question| match question {
        Q::RegisterStart(start) if start.request == HELD => Reply::Silence,
        Q::RegisterStart(_) => answers(&A::PasswordAnswer([[7; 32]; 2])),
        Q::Enrol(_) => answers(&A::Done),
        _ => Reply::Silence,
    });
    let pool = Pool {
        before: NonZeroUsize::MIN,
        proven: NonZeroUsize::MIN.saturating_add(3),
        wait: Duration::from_millis(200),
        answer: Duration::from_secs(20),
        idle: Duration::from_secs(5),
    };
    let uid = rustix::process::getuid().as_raw();
    let socket = fake.socket.clone();
    let logins = Logins::new(Settings { socket, uid, pool }, &Registry::default()).unwrap();
    let (anna, ben) = (inkfold_wire::AccountId(ANNA), inkfold_wire::AccountId(BEN));
    let first = |account: [u8; 16]| evp::Enrol {
        account: evp::Uuid(account),
        device: evp::Uuid(PHONE),
        pubkey: [1; 32],
        upload: blocks(&upload()),
        recovery: [2; 32],
    };
    let asked = || fake.seen.questions.load(SeqCst);
    run(async {
        // The one connection before a proof is busy.
        let busy = logins.clone();
        let busy = tokio::spawn(async move { busy.find_recovery([9; 32]).await.map(|_| ()) });
        until(|| asked() == 1).await;
        let start = logins.register_start(anna, &[8; 32], true).await;
        assert!(matches!(start, Ok(Ok(_))));
        assert!(matches!(logins.enrol(first(ANNA)).await, Ok(Ok(()))));
        // Two of Anna's are in the air: her third waits, and Ben's do not.
        let held: Vec<_> = (0..2)
            .map(|_| {
                let logins = logins.clone();
                tokio::spawn(
                    async move { logins.register_start(anna, &HELD, true).await.map(|_| ()) },
                )
            })
            .collect();
        until(|| asked() == 5).await;
        let third = logins.register_start(anna, &[8; 32], true).await;
        assert!(matches!(third, Err(Failure::Away)), "register_start");
        let third = logins.enrol(first(ANNA)).await;
        assert!(matches!(third, Err(Failure::Away)), "enrol");
        let start = logins.register_start(ben, &[8; 32], true).await;
        assert!(matches!(start, Ok(Ok(_))));
        assert!(matches!(logins.enrol(first(BEN)).await, Ok(Ok(()))));
        busy.abort();
        held.iter().for_each(tokio::task::JoinHandle::abort);
    });
}

/// `store::write` refuses a time that `SystemTime` cannot hold by itself, whatever its caller has checked.
#[test]
fn a_time_past_the_end_of_the_clock_stores_no_key() {
    run(async {
        let world = World::new();
        let account = inkfold_wire::AccountId(ANNA);
        let past = i64::MAX.unsigned_abs() + 1;
        let answer = store::write(&world.enrolment, account, &body_of(ANNA), past);
        assert_eq!(answer, Err(Refused::Failed));
        let keys = count(&world.account_db(ANNA), "SELECT count(*) FROM keyset");
        assert_eq!(keys, 0);
        let last = i64::MAX.unsigned_abs();
        let answer = store::write(&world.enrolment, account, &body_of(ANNA), last);
        assert_eq!(answer, Ok(()));
    });
}

/// Test 4. Each refusal by state, and by shape, leaves all the files as they were and the invite unused.
#[test]
fn state_refusals_write_nothing() {
    run(async {
        let world = World::new();
        let good = Binding {
            account: ANNA,
            signer: ANNAS_INVITE,
        };
        // Signed by the invite's key and of the right length, with two widths that are not those of SCR-070.
        let mut shifted = Vec::new();
        let fields = [
            Value::Bytes(&[9; 17]),
            Value::Id(&ANNA),
            Value::Bytes(&[0xaa; 32]),
            Value::Bytes(&[0xbb; 31]),
            Value::U64(NOW),
        ];
        write_fields(ENROLMENT_BINDING, &fields, &mut shifted);
        let signature = key(ANNAS_INVITE).sign(&shifted).to_bytes();
        shifted.extend_from_slice(&signature);
        let mut widths = body_of(ANNA);
        widths.enrolment_binding = FixedBytes(shifted.try_into().unwrap());
        let mut flipped = body_of(ANNA);
        flipped.enrolment_binding.0[60] ^= 1;
        let text = String::from_utf8(anna_body().to_vec()).unwrap();
        let cases = [
            (
                with_binding(Binding {
                    signer: BENS_INVITE,
                    ..good
                }),
                Refused::NotRequest,
            ),
            (
                with_binding(Binding {
                    account: BEN,
                    ..good
                }),
                Refused::NotRequest,
            ),
            (Zeroizing::new(write(&widths).unwrap()), Refused::NotRequest),
            (
                Zeroizing::new(write(&flipped).unwrap()),
                Refused::NotRequest,
            ),
            (Zeroizing::new(b"{".to_vec()), Refused::NotJson),
            (
                Zeroizing::new(text.replacen('{', r#"{"extra":1,"#, 1).into_bytes()),
                Refused::NotRequest,
            ),
        ];
        let before = world.all();
        for (body, why) in cases {
            assert_eq!(world.send(ANNAS_INVITE, body).await, Err(why));
            assert_eq!(world.all(), before);
        }
        world.edge.yes.store(false, SeqCst);
        world.asked();
        assert_eq!(world.anna().await, Err(Refused::EdgeUnreachable));
        assert_eq!(
            world.start(ANNAS_INVITE).await,
            Err(Refused::EdgeUnreachable)
        );
        assert_eq!(world.activate_at(NOW).await, Err(Refused::EdgeUnreachable));
        assert_eq!(world.asked(), Vec::<&str>::new());
        assert_eq!(world.all(), before);
        assert!(!NoEdge.authority_known());
    });
}

#[test]
fn a_device_id_of_another_account_is_refused_from_either_store() {
    for in_system in [true, false] {
        run(async {
            let world = World::new();
            let ben = "x'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2'";
            let phone = "x'd0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0'";
            if in_system {
                let sql = format!(
                    "INSERT INTO device_index(device_id, account_uuid, revoked) VALUES({phone}, {ben}, 0)"
                );
                world.sql("system.db", &sql);
            } else {
                let key = DeviceKey {
                    account: inkfold_wire::AccountId(BEN),
                    pubkey: public(9),
                };
                let id = inkfold_wire::DeviceId(PHONE);
                world.auth.db.lock().unwrap().add_device(id, &key).unwrap();
            }
            let before = world.all();
            assert_eq!(
                world.anna().await,
                Err(Refused::DeviceExists),
                "{in_system}"
            );
            assert_eq!(world.all(), before);
            assert!(!world.asked().contains(&"Enrol"));
        });
    }
}

/// Test 5. Nothing is active before the third write, whatever key signs.
#[test]
fn activate_needs_the_third_write() {
    let state =
        "SELECT state='invited' FROM account WHERE uuid=x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1'";
    run(async {
        let mut world = World::new();
        for step in [Step::Login, Step::Keys] {
            world.stop_at(step);
            assert_eq!(world.anna().await, Err(Refused::Failed));
            assert_eq!(world.activate_at(NOW).await, Err(Refused::Forbidden));
            assert_eq!(world.system_count(state), 1, "{step:?}");
        }
        world.go_on();
        assert_eq!(world.anna().await, Ok(()));
        // The invite has run out, and the member is still activated.
        let later = NOW + u64::from(HOUR) + 1;
        assert_eq!(world.activate_at(later).await, Ok(()));
        assert_eq!(world.system_count(state), 0);
        assert_eq!(world.activate_at(later).await, Ok(()));
        world.sql(
            "system.db",
            "UPDATE account SET state='suspended' WHERE uuid=x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1'",
        );
        assert_eq!(
            world.activate_at(later).await,
            Err(Refused::AccountSuspended)
        );
    });
}

/// Test 6. A start is refused as soon as there is a record, and `vault-auth` says so before the password function.
#[test]
fn password_start_after_a_record() {
    run(async {
        let mut world = World::new();
        assert_eq!(world.start(ANNAS_INVITE).await, Ok([7; 64]));
        assert_eq!(world.asked(), ["RegisterStart first"]);
        world.stop_at(Step::Login);
        assert_eq!(world.anna().await, Err(Refused::Failed));
        for _ in [Step::Login, Step::Device] {
            world.asked();
            assert_eq!(world.start(ANNAS_INVITE).await, Err(Refused::InviteUsed));
            assert_eq!(world.asked(), ["RegisterStart first"]);
            world.go_on();
            assert_eq!(world.anna().await, Ok(()));
        }
    });
}

fn refusal(code: AuthRefusal) -> Reply {
    answers(&A::Refused(code))
}

/// Test 7, the answers of `vault-auth`.
#[test]
fn every_answer_of_vault_auth() {
    let wait = || answers(&A::Wait(inkfold_evp::Wait { seconds: 5 }));
    let cases: [(&str, Reply, Refused); 6] = [
        ("RegisterStart first", wait(), Refused::Wait(5)),
        (
            "RegisterStart first",
            refusal(AuthRefusal::Malformed),
            Refused::NotRequest,
        ),
        (
            "RegisterStart first",
            refusal(AuthRefusal::Failed),
            Refused::Failed,
        ),
        (
            "Enrol",
            refusal(AuthRefusal::Malformed),
            Refused::NotRequest,
        ),
        ("Enrol", refusal(AuthRefusal::Failed), Refused::Failed),
        ("Enrol", Reply::Close(Vec::new()), Refused::Failed),
    ];
    for (question, reply, why) in cases {
        run(async {
            let world = World::new();
            world.force(question, reply);
            let answer = if question == "Enrol" {
                world.anna().await
            } else {
                world.start(ANNAS_INVITE).await.map(|_| ())
            };
            assert_eq!(answer, Err(why), "{question}");
            assert_eq!(world.system_count("SELECT count(*) FROM device_index"), 1);
            assert_eq!(dump(&world.account_db(ANNA)), "none");
        });
    }
    run(async {
        let world = World::new();
        world.force("Enrol", refusal(AuthRefusal::AlreadyStored));
        assert_eq!(world.anna().await, Err(Refused::InviteUsed));
        assert_eq!(dump(&world.account_db(ANNA)), "none");
        world.force("FindDevice", refusal(AuthRefusal::Failed));
        assert_eq!(world.anna().await, Err(Refused::Failed));
        // Nobody listens: not a byte was written.
        let mut away = world.enrolment.clone();
        away.logins = logins(socket_path());
        let body = anna_body();
        let joiner = world.joiner_at("/enrol/account", ANNAS_INVITE, &body, NOW);
        assert_eq!(
            away.account(joiner.await, body).await,
            Err(Refused::Unavailable)
        );
        assert!(world.fake.seen.questions.load(SeqCst) > 0);
    });
}

/// Test 7, the answers of `system.db` and of the account store after the first write.
#[test]
fn every_answer_after_the_first_write() {
    let annas = "account_uuid=x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1'";
    let cases = [
        // The invite ran out or was withdrawn between the writes.
        (
            format!("UPDATE invite SET expires=0 WHERE {annas}"),
            Refused::UnknownKey,
        ),
        (
            format!("UPDATE invite SET used_at=1, used_sha256=zeroblob(32) WHERE {annas}"),
            Refused::InviteUsed,
        ),
        (
            "INSERT INTO device_index(device_id, account_uuid, revoked) VALUES(\
             x'd0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0', x'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2', 0)"
                .to_owned(),
            Refused::DeviceExists,
        ),
        ("DROP TABLE device_index".to_owned(), Refused::Failed),
    ];
    for (sql, why) in cases {
        run(async {
            let mut world = World::new();
            let file = world.data().join("system.db");
            world.at(Step::Keys, move || {
                open_database(&file).unwrap().execute_batch(&sql).unwrap();
            });
            assert_eq!(world.anna().await, Err(why));
        });
    }
}

#[test]
fn what_the_store_refuses_stops_before_the_third_write() {
    run(async {
        // Where the folder should be there is a file.
        let world = World::new();
        let folder = world.account_db(ANNA).parent().unwrap().to_owned();
        fs::create_dir_all(folder.parent().unwrap()).unwrap();
        fs::write(&folder, b"x").unwrap();
        assert_eq!(world.anna().await, Err(Refused::Failed));
        fs::remove_file(&folder).unwrap();
        assert_eq!(world.anna().await, Ok(()));
    });
    run(async {
        // The same device and record with another wrap, after a stop between the second write and the third.
        let mut world = World::new();
        world.stop_at(Step::Keys);
        assert_eq!(world.anna().await, Err(Refused::Failed));
        world.go_on();
        let mut other = body_of(ANNA);
        other.wrapped_aik = FixedBytes([0x55; 124]);
        let other = Zeroizing::new(write(&other).unwrap());
        assert_eq!(
            world.send(ANNAS_INVITE, other).await,
            Err(Refused::InviteUsed)
        );
        assert_eq!(world.system_count("SELECT count(*) FROM device_index"), 1);
    });
}

/// Test 8 (INV-11). Only the account of the key that signed is written.
#[test]
fn inv_11_only_the_account_of_the_key() {
    run(async {
        let world = World::new();
        // Anna signs Ben's data with a binding that names Ben and that her invite's key has signed. Nothing is written.
        let before = world.all();
        let mut bens = body_of(BEN);
        bens.enrolment_binding = FixedBytes(binding_of(Binding {
            account: BEN,
            signer: ANNAS_INVITE,
        }));
        let bens = Zeroizing::new(write(&bens).unwrap());
        assert_eq!(
            world.send(ANNAS_INVITE, bens).await,
            Err(Refused::NotRequest)
        );
        assert_eq!(world.all(), before);
        // Ben's device id and keys in a body of Anna's: they become Anna's, and Ben has nothing.
        let mut body = body_of(ANNA);
        body.device_id = inkfold_wire::DeviceId(BENS_PHONE);
        let body = Zeroizing::new(write(&body).unwrap());
        assert_eq!(world.send(ANNAS_INVITE, body).await, Ok(()));
        assert_eq!(dump(&world.account_db(BEN)), "none");
        let bens = "SELECT count(*) FROM device_index \
                    WHERE account_uuid=x'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2'";
        assert_eq!(world.system_count(bens), 0);
    });
}

const CHILD: &str = "ENROL_LOG_CHILD";

/// Test 9 (INV-7). What the calls log names no id, login, key or body.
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
    assert!(output.contains("the peer on the socket"), "{output}");
    for name in [
        "example.org",
        "a1a1a1a1",
        // The log takes no text of a value, so an id could only be logged as numbers.
        &u32::from_be_bytes([0xa1; 4]).to_string(),
        &u64::from_be_bytes([0xa1; 8]).to_string(),
        &u128::from_be_bytes(ANNA).to_string(),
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
    run(async {
        let world = World::new();
        assert!(world.anna().await.is_ok());
        assert!(world.anna().await.is_ok());
        assert!(world.start(ANNAS_INVITE).await.is_err());
        assert!(world.activate_at(NOW).await.is_ok());
        let bens = Zeroizing::new(write(&body_of(BEN)).unwrap());
        assert!(world.send(ANNAS_INVITE, bens).await.is_err());
        // One line, so that an empty log does not pass: a `vault-auth` with another UID.
        let mut wrong = world.enrolment.clone();
        let socket = world.fake.socket.clone();
        let uid = rustix::process::getuid().as_raw() + 1;
        let pool = Settings::START;
        wrong.logins = Logins::new(Settings { socket, uid, pool }, &Registry::default()).unwrap();
        let body = json_of_start();
        let joiner = world.joiner_at("/enrol/password/start", ANNAS_INVITE, &body, NOW);
        assert!(wrong.password_start(joiner.await, body).await.is_err());
    });
}

/// OP-9: `account.db` has one version, so no migration runs between *create* and *enrol*. Whoever adds a second says
/// how this card gets its connection.
#[test]
fn an_account_database_has_one_version() {
    let start = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/start.rs"));
    let declared = "const ACCOUNT: [Migration<'_>; 1] =";
    assert!(start.unwrap().contains(declared));
}

/// The question that part B's look for a recovery key asks.
#[test]
fn a_recovery_key_is_found_after_the_first_write() {
    run(async {
        let world = World::new();
        let logins = &world.enrolment.logins;
        assert!(
            logins
                .find_recovery(public(RECOVERY))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(world.anna().await, Ok(()));
        let found = logins.find_recovery(public(RECOVERY)).await.unwrap();
        assert_eq!(found.unwrap().account.0, ANNA);
    });
}

/// Test 7: a busy store is `503`, and every other failure of it `500` (OP-10). No test can make one busy.
#[test]
fn a_busy_store_is_unavailable_and_any_other_failure_is_ours() {
    use inkfold_store::StoreError;
    assert_eq!(store::not_stored(StoreError::Busy), Refused::Unavailable);
    assert_eq!(store::not_stored(StoreError::NoSpace), Refused::Failed);
}
