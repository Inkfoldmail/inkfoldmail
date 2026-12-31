//! The tests of card T22d4b, by their numbers there, on a real `system.db` and the fake of T22d4a.

use std::fs;
use std::io::{Read, Write};
use std::num::NonZeroUsize;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::Duration;

use inkfold_authsvc::gate::{Devices as _, Gate};
use inkfold_authsvc::{dpop, proofs};
use inkfold_evp::{AuthRefusal, AuthToCore as A, Budget, CoreToAuth as Q, Uuid};
use inkfold_tenancy::open_database;
use inkfold_tenancy::system::{
    AdminScope, Founding, InviteScope, Joining, Lifetime, NewInvite, QuotaLimit,
};
use inkfold_wire::AccountId;
use tokio::runtime::Builder;
use tokio::time::timeout;

use super::*;
use crate::logins::{Pool, Settings};

const NOW: i64 = 1_798_000_000;
const OWNER: [u8; 16] = [0x0a; 16];
const ANNA: [u8; 16] = [0xa1; 16];
/// Anna's device in `system.db`, and in `vault-auth` as far as a test does not say otherwise.
const PHONE: [u8; 16] = [0xd0; 16];
const OWNERS: [u8; 16] = [0x0d; 16];
const UNKNOWN: [u8; 16] = [0xee; 16];
const KEY: [u8; 32] = [0x4b; 32];

fn run<F: Future>(test: F) -> F::Output {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(test)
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
    joining
        .first_device(tenancy::DeviceId(device), &[1; 32], &[account[0]; 32], NOW)
        .unwrap()
        .unwrap();
    joining.activate(NOW).unwrap().unwrap();
}

/// A new `system.db` with the owner and Anna, each with one device.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let exe = std::env::current_exe().unwrap();
        let name = format!("devices-{}-{next}", std::process::id());
        let dir = Self(exe.parent().unwrap().join(name));
        fs::create_dir_all(&dir.0).unwrap();
        let founding = Founding::create(&dir.file(), NOW).unwrap();
        // A fixed test key of 32 zero bytes: this crate has no `zeroize` to name its type.
        founding
            .found(
                &Default::default(),
                &["example.org".to_owned()],
                &invite(OWNER, "o@example.org", tenancy::Role::Owner),
                NOW,
            )
            .unwrap()
            .unwrap();
        drop(founding);
        let db = dir.open();
        join(&db, OWNER, OWNERS);
        InviteScope::new(&db, tenancy::AccountId(OWNER), tenancy::DeviceId(OWNERS))
            .set_invites(
                &[invite(ANNA, "a@example.org", tenancy::Role::Member)],
                &[],
                NOW,
                |made, _| made[0].is_ok(),
            )
            .unwrap();
        join(&db, ANNA, PHONE);
        dir
    }

    fn file(&self) -> PathBuf {
        self.0.join("system.db")
    }

    fn open(&self) -> SystemDb {
        SystemDb::open(&self.file()).unwrap()
    }

    /// Changes the file as no call of the product does.
    fn sql(&self, sql: &str) {
        let connection = open_database(&self.file()).unwrap();
        connection
            .execute_batch(&format!("PRAGMA ignore_check_constraints=ON; {sql}"))
            .unwrap();
    }
}

/// What the fake says of a device.
fn knows(account: [u8; 16]) -> A<'static> {
    A::Device(inkfold_evp::Device {
        account: Uuid(account),
        pubkey: KEY,
    })
}

/// A `vault-auth` that is none, for the one question of a device. The fake of T22d4a is private to `logins`, and a
/// second copy of its file would count its socket paths from 0 again in the same process.
struct Fake {
    socket: PathBuf,
    questions: Arc<AtomicUsize>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        fs::remove_dir_all(self.socket.parent().unwrap()).ok();
    }
}

impl Fake {
    fn new(script: impl Fn([u8; 16]) -> A<'static> + Send + Sync + 'static) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        // Short, because macOS takes at most 104 bytes of a socket path.
        let dir = std::env::temp_dir().join(format!("if4b-{}-{next}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let questions = Arc::new(AtomicUsize::new(0));
        let (counted, script) = (Arc::clone(&questions), Arc::new(script));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (counted, script) = (Arc::clone(&counted), Arc::clone(&script));
                thread::spawn(move || {
                    let mut stream = stream.unwrap();
                    let mut bytes = [0; Q::LARGEST_FRAME];
                    // One question is out on a connection at a time, so one read after another gathers one frame.
                    let mut have = 0;
                    while let Ok(read @ 1..) = stream.read(&mut bytes[have..]) {
                        have += read;
                        let mut budget = Budget::new(Q::LARGEST_FRAME);
                        let Some((question, _)) = Q::read(&bytes[..have], &mut budget).unwrap()
                        else {
                            continue;
                        };
                        let Q::FindDevice(id) = question else {
                            panic!("only FindDevice here");
                        };
                        counted.fetch_add(1, Ordering::SeqCst);
                        let mut answer = Vec::new();
                        script(id.0).write(&mut answer).unwrap();
                        stream.write_all(&answer).unwrap();
                        have = 0;
                    }
                });
            }
        });
        Self { socket, questions }
    }
}

const NOT_KNOWN: A<'static> = A::Refused(AuthRefusal::NotKnown);
const FAILED: A<'static> = A::Refused(AuthRefusal::Failed);

/// Knows Anna's phone, and nothing else.
fn annas_phone() -> Fake {
    Fake::new(|id| if id == PHONE { knows(ANNA) } else { NOT_KNOWN })
}

fn devices(dir: &Dir, fake: &Fake) -> (Devices, Registry) {
    with_uid(dir, fake, rustix::process::getuid().as_raw())
}

fn with_uid(dir: &Dir, fake: &Fake, uid: u32) -> (Devices, Registry) {
    let registry = Registry::default();
    let pool = Pool {
        before: NonZeroUsize::MIN,
        proven: NonZeroUsize::MIN,
        wait: Duration::from_secs(5),
        answer: Duration::from_secs(5),
        idle: Duration::from_secs(5),
    };
    let socket = fake.socket.clone();
    let logins = Logins::new(Settings { socket, uid, pool }, &registry).unwrap();
    let devices = Devices::new(Arc::new(dir.open()), logins, &registry).unwrap();
    (devices, registry)
}

/// What the gate would see of an answer.
fn said(answer: Result<Option<gate::Device>, Failure>) -> String {
    match answer {
        Ok(Some(found)) => format!(
            "account {:x} key {:x} revoked {} {:?} {:?}",
            found.account.0[0], found.key[0], found.revoked, found.state, found.role
        ),
        Ok(None) => "none".to_owned(),
        Err(failure) => format!("{failure:?}"),
    }
}

async fn ask(devices: &Devices, id: [u8; 16]) -> String {
    said(devices.device(DeviceId(id)).await)
}

#[track_caller]
fn counted_one_store(registry: &Registry, times: u64) {
    let mut text = String::new();
    registry.write_prometheus(&mut text).unwrap();
    let name = "inkfoldmail_vault_core_device_one_store_total ";
    // A counter that is still 0 has no line.
    let found = text.lines().find_map(|line| line.strip_prefix(name));
    let found = found.map_or(0, |count| count.parse::<u64>().unwrap());
    assert_eq!(found, times, "{text}");
}

/// Test 1.
#[test]
fn the_two_answers_make_one() {
    run(async {
        let known: fn([u8; 16]) -> A<'static> = |_| knows(ANNA);
        let others: fn([u8; 16]) -> A<'static> = |_| knows(OWNER);
        let not: fn([u8; 16]) -> A<'static> = |_| NOT_KNOWN;
        let fails: fn([u8; 16]) -> A<'static> = |_| FAILED;
        let whole = "account a1 key 4b revoked false Active Member";
        // What vault-auth says, the device asked for, the answer, and how often one store alone knew it.
        for (auth, id, answer, one_store) in [
            (known, PHONE, whole, 0),
            (others, PHONE, "OurFault", 0),
            (known, UNKNOWN, "none", 1),
            (not, PHONE, "none", 1),
            (not, UNKNOWN, "none", 0),
            (fails, PHONE, "OurFault", 0),
            (fails, UNKNOWN, "OurFault", 0),
        ] {
            let dir = Dir::new();
            let fake = Fake::new(auth);
            let (devices, registry) = devices(&dir, &fake);
            assert_eq!(ask(&devices, id).await, answer);
            counted_one_store(&registry, one_store);
        }
        // Away stays away: nothing was asked of vault-auth. A damaged row of system.db is our fault.
        let dir = Dir::new();
        let fake = annas_phone();
        let (away, _) = with_uid(&dir, &fake, rustix::process::getuid().as_raw() + 1);
        assert_eq!(ask(&away, PHONE).await, "Away");
        assert_eq!(ask(&away, UNKNOWN).await, "Away");
        dir.sql("UPDATE account SET role='x' WHERE login='a@example.org'");
        assert_eq!(ask(&away, PHONE).await, "OurFault");
        let (devices, _) = devices(&dir, &fake);
        assert_eq!(ask(&devices, PHONE).await, "OurFault");
    });
}

/// Test 2.
#[test]
fn both_stores_are_asked_for_an_unknown_device() {
    run(async {
        let dir = Dir::new();
        let fake = annas_phone();
        let (devices, _) = devices(&dir, &fake);
        let (away, _) = with_uid(&dir, &fake, rustix::process::getuid().as_raw() + 1);
        dir.sql("ALTER TABLE device_index RENAME TO gone");
        for (nth, id) in [(1, PHONE), (2, UNKNOWN)] {
            assert_eq!(ask(&devices, id).await, "OurFault");
            assert_eq!(fake.questions.load(Ordering::SeqCst), nth);
            // system.db is asked though vault-auth gave no answer.
            assert_eq!(ask(&away, id).await, "OurFault");
        }
    });
}

/// Test 3.
#[test]
fn a_device_revoked_between_two_calls_is_revoked_in_the_second() {
    run(async {
        let dir = Dir::new();
        let changed = Arc::new(AtomicBool::new(false));
        let says = Arc::clone(&changed);
        let fake = Fake::new(move |_| {
            let changed = says.load(Ordering::SeqCst);
            A::Device(inkfold_evp::Device {
                account: Uuid(ANNA),
                pubkey: if changed { [0x4c; 32] } else { KEY },
            })
        });
        let (devices, _) = devices(&dir, &fake);
        assert_eq!(
            ask(&devices, PHONE).await,
            "account a1 key 4b revoked false Active Member"
        );
        changed.store(true, Ordering::SeqCst);
        dir.sql(
            "UPDATE device_index SET revoked=1; UPDATE account SET state='suspended', role='admin'",
        );
        assert_eq!(
            ask(&devices, PHONE).await,
            "account a1 key 4c revoked true Suspended Admin"
        );
    });
}

/// Holds the write lock of `system.db` from another connection until it hears `release`.
fn hold_the_write_lock(dir: &Dir) -> (thread::JoinHandle<()>, Sender<()>) {
    let db = dir.open();
    let (held, is_held) = channel();
    let (release, released): (Sender<()>, Receiver<()>) = channel();
    let holder = thread::spawn(move || {
        let owner = AdminScope::new(&db, tenancy::AccountId(OWNER), tenancy::DeviceId(OWNERS));
        // `answer` is called inside the transaction. It refuses, so nothing is written.
        let refused = owner.revoke_devices(&[], NOW, |_| {
            held.send(()).unwrap();
            released.recv().unwrap();
            false
        });
        assert!(refused.is_err());
    });
    is_held.recv().unwrap();
    (holder, release)
}

fn revoked(db: &SystemDb) -> bool {
    db.device(tenancy::DeviceId(PHONE))
        .unwrap()
        .unwrap()
        .revoked
}

/// Test 4.
#[test]
fn inv_4_a_reuse_is_stored_before_it_is_told() {
    run(async {
        let dir = Dir::new();
        let fake = annas_phone();
        let (devices, _) = devices(&dir, &fake);
        let second = dir.open();
        let (holder, release) = hold_the_write_lock(&dir);
        let mut told = std::pin::pin!(devices.revoke_reused(DeviceId(PHONE), 7));
        let early = timeout(Duration::from_millis(300), &mut told).await;
        assert!(early.is_err(), "told while nothing could be written");
        assert!(!revoked(&second));
        release.send(()).unwrap();
        assert_eq!(told.await, Ok(()));
        assert!(revoked(&second));
        holder.join().unwrap();
        // Again, and for a device that is revoked already.
        assert_eq!(
            devices.revoke_reused(DeviceId(PHONE), u64::MAX).await,
            Ok(())
        );
        let unknown = devices.revoke_reused(DeviceId(UNKNOWN), 7).await;
        assert_eq!(unknown, Err(Failure::OurFault));
        // A time that the audit entry cannot hold keeps no device alive.
        let late = devices.revoke_reused(DeviceId(OWNERS), u64::MAX).await;
        assert_eq!(late, Ok(()));
        let owners = second.device(tenancy::DeviceId(OWNERS)).unwrap().unwrap();
        assert!(owners.revoked);
    });
}

/// Test 4: a file that cannot be written. `SQLite` waits 5 seconds for the lock.
#[test]
fn inv_4_a_revocation_that_cannot_be_written_is_our_fault() {
    run(async {
        let dir = Dir::new();
        let fake = annas_phone();
        let (devices, _) = devices(&dir, &fake);
        let (holder, release) = hold_the_write_lock(&dir);
        let told = devices.revoke_reused(DeviceId(PHONE), 7).await;
        assert_eq!(told, Err(Failure::OurFault));
        release.send(()).unwrap();
        holder.join().unwrap();
        assert!(!revoked(&dir.open()));
    });
}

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

/// Test 5.
#[test]
fn one_file_names_reused_device() {
    assert_eq!(files_with("ReusedDevice"), ["devices.rs"]);
}

/// One `Logins` serves the gate and `Devices`, as T22d4c builds them. That it compiles is the test.
#[test]
fn the_gate_and_the_devices_share_one_logins() {
    let dir = Dir::new();
    let socket = dir.0.join("none");
    let settings = Settings {
        socket,
        uid: 0,
        pool: Settings::START,
    };
    let registry = Registry::default();
    let logins = Logins::new(settings, &registry).unwrap();
    let devices = Devices::new(Arc::new(dir.open()), logins.clone(), &registry).unwrap();
    let settings = proofs::Settings {
        max_entries: 1024,
        limits: dpop::Limits::new(60, 60, 64).unwrap(),
        nonce_seconds: 300,
    };
    let _gate: Gate<Logins, Devices> = Gate::new(logins, devices, settings);
}

/// Test 6.
#[test]
fn all_five_states_and_three_roles() {
    run(async {
        let dir = Dir::new();
        let fake = annas_phone();
        let (devices, _) = devices(&dir, &fake);
        for stored_state in ["invited", "active", "suspended", "offboarding", "deleted"] {
            for stored_role in ["owner", "admin", "member"] {
                dir.sql(&format!(
                    "UPDATE account SET state='{stored_state}', role='{stored_role}' WHERE login='a@example.org'"
                ));
                let found = devices.device(DeviceId(PHONE)).await.unwrap().unwrap();
                assert_eq!(format!("{:?}", found.state).to_lowercase(), stored_state);
                assert_eq!(format!("{:?}", found.role).to_lowercase(), stored_role);
                assert!(found.account == AccountId(ANNA) && !found.revoked);
            }
        }
    });
}
