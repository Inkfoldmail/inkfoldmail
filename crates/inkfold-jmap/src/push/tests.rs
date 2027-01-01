//! The two methods against a real account database, with a port that records (card T26c2b).

use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use inkfold_store::{
    AccountStore, AccountUuid, AuthContext, CreateAccount, Created, Databases, Lease, LeaseError,
    MessageStore, database_path,
};
use inkfold_tenancy::{AccountDbPool, Error as PoolError, open_database};
use inkfold_wire::{AccountId, Budget, FixedBytes, PushCreate, Response, write};

use super::*;

const NOW: i64 = 1_778_803_200;
const ME: [u8; 16] = [0x11; 16];
const PHONE: [u8; 16] = [0xd0; 16];
const LAPTOP: [u8; 16] = [0xd1; 16];
const HANDLE: [u8; 32] = [0x5a; 32];
const OTHER_HANDLE: [u8; 32] = [0xc3; 32];

// A value that holds a handle has no `Debug` (INV-7): with one, `f` is ambiguous and this does not compile.
trait AmbiguousIfDebug<A> {
    fn f() {}
}
impl<T: ?Sized> AmbiguousIfDebug<()> for T {}
struct HasDebug;
impl<T: ?Sized + Debug> AmbiguousIfDebug<HasDebug> for T {}
const _: fn() = || {
    <PushSet as AmbiguousIfDebug<_>>::f();
    <PushCreate as AmbiguousIfDebug<_>>::f();
    <PushHandle as AmbiguousIfDebug<_>>::f();
};

#[derive(Default)]
struct LeaseCounts {
    writers: AtomicUsize,
    readers: AtomicUsize,
}

impl LeaseCounts {
    fn read(&self) -> (usize, usize) {
        (
            self.writers.load(Ordering::SeqCst),
            self.readers.load(Ordering::SeqCst),
        )
    }
}

/// With the flag set it lends no writer.
struct Pool {
    inner: AccountDbPool<AccountUuid>,
    broken: Arc<AtomicBool>,
    leases: Arc<LeaseCounts>,
}

impl Databases for Pool {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.leases.writers.fetch_add(1, Ordering::SeqCst);
        if self.broken.load(Ordering::SeqCst) {
            return Err(LeaseError::Failed);
        }
        let lease = self.inner.writer(&a, Duration::from_secs(30));
        lease.map(Lease::new).map_err(lease_error)
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        self.leases.readers.fetch_add(1, Ordering::SeqCst);
        let lease = self.inner.reader(&a, Duration::from_secs(30));
        lease.map(Lease::new).map_err(lease_error)
    }
}

fn lease_error(error: PoolError) -> LeaseError {
    match error {
        PoolError::Busy => LeaseError::Busy,
        PoolError::NoDatabase => LeaseError::NoDatabase,
        _ => LeaseError::Failed,
    }
}

struct Vault {
    data: PathBuf,
    store: Arc<AccountStore>,
    broken: Arc<AtomicBool>,
    leases: Arc<LeaseCounts>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).ok();
    }
}

impl Vault {
    fn new(accounts: &[[u8; 16]]) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("inkfold-push-{}-{next}", std::process::id());
        let data = std::env::temp_dir().join(name);
        fs::remove_dir_all(&data).ok();
        fs::create_dir(&data).unwrap();
        let (root, started) = (data.clone(), Instant::now());
        let path = move |a: &AccountUuid| database_path(Path::new(&root), *a);
        let pool = AccountDbPool::new(8_192, path, move || started.elapsed()).unwrap();
        let broken = Arc::new(AtomicBool::new(false));
        let leases = Arc::new(LeaseCounts::default());
        let pool = Pool {
            inner: pool,
            broken: Arc::clone(&broken),
            leases: Arc::clone(&leases),
        };
        let store = AccountStore::new(&data, pool).unwrap();
        for &account in accounts {
            let a = AccountUuid(account);
            fs::create_dir_all(database_path(&data, a).parent().unwrap()).unwrap();
            let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
            assert_eq!(create.create(a, 1_000_000), Created::Made);
        }
        Self {
            data,
            store,
            broken,
            leases,
        }
    }

    fn handle(&self, account: [u8; 16]) -> AccountHandle {
        handle_of(&self.store, account)
    }

    /// Every file of an account with its bytes, but for the shared memory index, which a reader changes.
    fn files(&self, account: [u8; 16]) -> BTreeMap<PathBuf, Vec<u8>> {
        let database = database_path(&self.data, AccountUuid(account));
        let mut found = BTreeMap::new();
        for entry in fs::read_dir(database.parent().unwrap()).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() && !path.to_str().unwrap().ends_with("-shm") {
                let bytes = fs::read(&path).unwrap();
                found.insert(path, bytes);
            }
        }
        found
    }

    fn row(&self, account: [u8; 16], device: [u8; 16]) -> Option<[u8; 32]> {
        row(&self.handle(account), device)
    }

    fn put(&self, account: [u8; 16], device: [u8; 16], handle: [u8; 32], standing: &[[u8; 16]]) {
        self.handle(account)
            .set_push_handle(device, &PushHandle::new(&handle), NOW, standing)
            .unwrap();
    }
}

fn handle_of(store: &Arc<AccountStore>, account: [u8; 16]) -> AccountHandle {
    let a = AccountUuid(account);
    let auth = AuthContext::made_by_vault_core(a);
    store.account(a, &auth).ok().unwrap()
}

fn row(handle: &AccountHandle, device: [u8; 16]) -> Option<[u8; 32]> {
    let found = handle.push_handle(device).unwrap();
    found.map(|handle| *handle.bytes())
}

/// What the port saw. `row` is what the store held for the device when `bind` came.
#[derive(Debug, PartialEq)]
enum Saw {
    Bind {
        device: [u8; 16],
        handle: [u8; 32],
        now: i64,
        row: Option<[u8; 32]>,
    },
    Forget([u8; 16]),
}

#[derive(Default)]
struct Port {
    store: Option<Arc<AccountStore>>,
    saw: Mutex<Vec<Saw>>,
    gone: Mutex<BTreeSet<[u8; 16]>>,
    full: AtomicBool,
}

impl Port {
    fn new(vault: &Vault) -> Self {
        Self {
            store: Some(Arc::clone(&vault.store)),
            ..Self::default()
        }
    }

    fn saw(&self) -> Vec<Saw> {
        std::mem::take(&mut *self.saw.lock().unwrap())
    }
}

impl PushPort for Port {
    fn bind(&self, device: [u8; 16], handle: &[u8; 32], now: i64) -> Result<(), Full> {
        let row = self
            .store
            .as_ref()
            .and_then(|store| row(&handle_of(store, ME), device));
        self.saw.lock().unwrap().push(Saw::Bind {
            device,
            handle: *handle,
            now,
            row,
        });
        if self.full.load(Ordering::SeqCst) {
            return Err(Full);
        }
        self.gone.lock().unwrap().remove(&device);
        Ok(())
    }

    fn forget(&self, device: &[u8; 16]) {
        self.saw.lock().unwrap().push(Saw::Forget(*device));
    }

    fn is_gone(&self, device: &[u8; 16]) -> bool {
        self.gone.lock().unwrap().contains(device)
    }
}

/// The object of an answer, as it stands in a response.
fn text(answer: &Answer) -> String {
    let mut response = Response::default();
    response.push("m", answer, "c").unwrap();
    let written = response.finish(&FixedBytes([0; 32])).unwrap();
    let written = String::from_utf8(written).unwrap();
    let object = written
        .strip_prefix(r#"{"methodResponses":[["m","#)
        .unwrap();
    let (object, _) = object.split_once(r#","c"]],"#).unwrap();
    assert_eq!(object.len(), answer.written());
    object.to_owned()
}

fn id(device: [u8; 16]) -> String {
    let written = write(&DeviceId(device)).unwrap();
    String::from_utf8(written[1..written.len() - 1].to_vec()).unwrap()
}

fn ids(devices: &[[u8; 16]]) -> Vec<DeviceId> {
    devices.iter().copied().map(DeviceId).collect()
}

fn ask(
    vault: &Vault,
    port: &Port,
    account: [u8; 16],
    asked: Option<Vec<DeviceId>>,
) -> Result<String, MethodErrorType> {
    let call = PushGet {
        account_id: AccountId(account),
        ids: asked,
        properties: inkfold_wire::Given::Absent,
    };
    get(&call, &vault.handle(account), PHONE, port).map(|answer| text(&answer))
}

fn arguments(
    account: [u8; 16],
    creation: &str,
    new: Option<[u8; 32]>,
    destroy: &[[u8; 16]],
) -> PushSet {
    let create = new.map(|handle| {
        let mut budget = Budget {
            bytes: creation.len(),
            items: 0,
            depth: 0,
        };
        let creation = inkfold_wire::CreationId::from_text(creation, &mut budget).unwrap();
        let handle = FixedBytes(handle);
        BTreeMap::from([(creation, PushCreate { handle })])
    });
    PushSet {
        account_id: AccountId(account),
        create,
        destroy: (!destroy.is_empty()).then(|| destroy.iter().copied().map(DeviceId).collect()),
    }
}

/// A `set` of the phone, with both devices standing.
fn change(
    vault: &Vault,
    port: &Port,
    new: Option<[u8; 32]>,
    destroy: &[[u8; 16]],
) -> Result<String, MethodErrorType> {
    let call = arguments(ME, "k1", new, destroy);
    let standing = [PHONE, LAPTOP];
    set(call, &vault.handle(ME), PHONE, port, NOW, &standing).map(|answer| text(&answer))
}

/// The handle as a client writes it.
fn encoded(handle: [u8; 32]) -> String {
    let written = write(&FixedBytes(handle)).unwrap();
    String::from_utf8(written[1..written.len() - 1].to_vec()).unwrap()
}

fn u128_at(handle: [u8; 32], at: usize) -> u128 {
    u128::from_be_bytes(std::array::from_fn(|i| handle[at + i]))
}

/// Whether `text` holds the 32 bytes raw, in hex or in base64url.
fn holds(text: &str, handle: [u8; 32]) -> bool {
    let hex = format!("{:032x}{:032x}", u128_at(handle, 0), u128_at(handle, 16));
    let raw = String::from_utf8_lossy(&handle).into_owned();
    [encoded(handle), hex, raw, format!("{handle:?}")]
        .iter()
        .any(|form| text.contains(form.as_str()))
}

fn subscribed(account: [u8; 16]) -> String {
    format!(
        r#"{{"accountId":"{}","list":[{{"id":"{}"}}],"notFound":[]}}"#,
        AccountId(account).to_text(),
        id(PHONE)
    )
}

fn empty(account: [u8; 16]) -> String {
    format!(
        r#"{{"accountId":"{}","list":[],"notFound":[]}}"#,
        AccountId(account).to_text()
    )
}

#[test]
fn set_writes_the_row_and_binds_the_handle_of_the_call() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    for handle in [HANDLE, OTHER_HANDLE] {
        let written = change(&vault, &port, Some(handle), &[]).unwrap();
        assert!(written.contains(&format!(r#""created":{{"k1":{{"id":"{}"}}}}"#, id(PHONE))));
        assert!(!holds(&written, handle));
        let bound = Saw::Bind {
            device: PHONE,
            handle,
            now: NOW,
            row: Some(handle),
        };
        assert_eq!(port.saw(), [bound]);
        assert_eq!(vault.row(ME, PHONE), Some(handle));
    }
}

#[test]
fn get_names_the_own_device_and_no_handle() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    for asked in [None, Some(ids(&[PHONE]))] {
        assert_eq!(ask(&vault, &port, ME, asked), Ok(empty(ME)));
    }
    change(&vault, &port, Some(HANDLE), &[]).unwrap();
    for asked in [None, Some(ids(&[PHONE])), Some(ids(&[PHONE, PHONE]))] {
        let written = ask(&vault, &port, ME, asked).unwrap();
        assert_eq!(written, subscribed(ME));
        assert!(!holds(&written, HANDLE));
    }
    assert_eq!(ask(&vault, &port, ME, Some(ids(&[]))), Ok(empty(ME)));
}

#[test]
fn get_writes_nothing() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    for state in ["no row", "a row", "gone"] {
        if state == "a row" {
            vault.put(ME, PHONE, HANDLE, &[PHONE]);
        }
        if state == "gone" {
            port.gone.lock().unwrap().insert(PHONE);
        }
        let before = vault.files(ME);
        ask(&vault, &port, ME, None).unwrap();
        ask(&vault, &port, ME, Some(ids(&[PHONE, LAPTOP]))).unwrap();
        assert_eq!(vault.files(ME), before, "{state}");
    }
    assert_eq!(vault.row(ME, PHONE), Some(HANDLE));
}

#[test]
fn a_gone_handle_is_not_shown_and_the_next_set_replaces_it() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    change(&vault, &port, Some(HANDLE), &[]).unwrap();
    port.gone.lock().unwrap().insert(PHONE);
    let before = vault.files(ME);
    assert_eq!(ask(&vault, &port, ME, None), Ok(empty(ME)));
    assert_eq!(vault.files(ME), before);
    // After a restart the queue knows nothing, until the relay says gone again.
    let restarted = Port::new(&vault);
    assert_eq!(ask(&vault, &restarted, ME, None), Ok(subscribed(ME)));
    change(&vault, &port, Some(OTHER_HANDLE), &[]).unwrap();
    assert_eq!(vault.row(ME, PHONE), Some(OTHER_HANDLE));
    assert_eq!(ask(&vault, &port, ME, None), Ok(subscribed(ME)));
}

#[test]
fn another_devices_id_is_not_found() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    let observe = || {
        [
            ask(&vault, &port, ME, Some(ids(&[LAPTOP, LAPTOP]))),
            change(&vault, &port, None, &[LAPTOP, LAPTOP]),
        ]
    };
    let without = observe();
    vault.put(ME, LAPTOP, OTHER_HANDLE, &[LAPTOP]);
    assert_eq!(observe(), without);
    let account = AccountId(ME).to_text();
    let laptop = id(LAPTOP);
    assert_eq!(
        without,
        [
            Ok(format!(
                r#"{{"accountId":"{account}","list":[],"notFound":["{laptop}"]}}"#
            )),
            Ok(format!(
                r#"{{"accountId":"{account}","created":{{}},"notCreated":{{}},"destroyed":[],"notDestroyed":{{"{laptop}":{{"type":"notFound"}}}}}}"#
            )),
        ]
    );
    assert_eq!(vault.row(ME, LAPTOP), Some(OTHER_HANDLE));
    assert_eq!(port.saw(), []);
}

#[test]
fn inv_11_a_second_account_sees_nothing_of_the_first() {
    const THEM: [u8; 16] = [0x22; 16];
    let vault = Vault::new(&[ME, THEM]);
    let port = Port::new(&vault);
    vault.put(ME, PHONE, HANDLE, &[PHONE]);
    vault.put(ME, LAPTOP, HANDLE, &[PHONE, LAPTOP]);
    let mine = vault.files(ME);
    // The same device id in the other account.
    assert_eq!(ask(&vault, &port, THEM, None), Ok(empty(THEM)));
    let call = arguments(THEM, "k1", Some(OTHER_HANDLE), &[]);
    set(call, &vault.handle(THEM), PHONE, &port, NOW, &[PHONE]).unwrap();
    let call = arguments(THEM, "k1", None, &[PHONE]);
    set(call, &vault.handle(THEM), PHONE, &port, NOW, &[PHONE]).unwrap();
    assert_eq!(vault.files(ME), mine);
    assert_eq!(vault.row(ME, PHONE), Some(HANDLE));
    assert_eq!(vault.row(ME, LAPTOP), Some(HANDLE));
}

#[test]
fn a_set_takes_away_the_rows_of_devices_that_no_longer_stand() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    let all: Vec<[u8; 16]> = (1..=20).map(|n| [n; 16]).collect();
    for &device in &all {
        vault.put(ME, device, HANDLE, &all);
    }
    // 16 devices that are not revoked (SCR-071), the phone among them.
    let mut standing: Vec<[u8; 16]> = all[..15].to_vec();
    standing.push(PHONE);
    let call = arguments(ME, "k1", Some(HANDLE), &[]);
    set(call, &vault.handle(ME), PHONE, &port, NOW, &standing).unwrap();
    let rows = all.iter().chain([&PHONE]);
    let left: Vec<[u8; 16]> = rows
        .copied()
        .filter(|&device| vault.row(ME, device).is_some())
        .collect();
    assert_eq!(left, standing);
}

#[test]
fn inv_4_a_revoked_caller_writes_nothing() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    vault.put(ME, LAPTOP, OTHER_HANDLE, &[LAPTOP]);
    let before = vault.files(ME);
    // Revoked between the look before the call and the write: the list comes without the caller.
    let call = arguments(ME, "k1", Some(HANDLE), &[]);
    let answer = set(call, &vault.handle(ME), PHONE, &port, NOW, &[LAPTOP]);
    assert_eq!(answer.err(), Some(MethodErrorType::Forbidden));
    assert_eq!(vault.files(ME), before);
    assert_eq!(port.saw(), []);
}

#[test]
fn inv_4_a_destroy_by_a_revoked_caller_deletes_nothing() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    vault.put(ME, PHONE, HANDLE, &[PHONE]);
    let call = arguments(ME, "k1", None, &[PHONE]);
    let answer = set(call, &vault.handle(ME), PHONE, &port, NOW, &[LAPTOP]);
    assert_eq!(answer.err(), Some(MethodErrorType::Forbidden));
    assert_eq!(vault.row(ME, PHONE), Some(HANDLE));
    assert_eq!(port.saw(), []);
}

#[test]
fn a_store_that_cannot_write_is_server_fail_and_binds_nothing() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    vault.broken.store(true, Ordering::SeqCst);
    let answer = change(&vault, &port, Some(HANDLE), &[]);
    assert_eq!(answer, Err(MethodErrorType::ServerFail));
    assert_eq!(port.saw(), []);
}

#[test]
fn failed_combined_change_preserves_the_old_row_and_skips_the_port() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    vault.put(ME, PHONE, OTHER_HANDLE, &[PHONE]);
    vault.broken.store(true, Ordering::SeqCst);

    let answer = change(&vault, &port, Some(HANDLE), &[PHONE]);
    assert_eq!(answer, Err(MethodErrorType::ServerFail));
    assert_eq!(vault.row(ME, PHONE), Some(OTHER_HANDLE));
    assert_eq!(port.saw(), []);
}

#[test]
fn combined_change_uses_one_writer_and_forgets_even_if_the_queue_is_full() {
    let vault = Vault::new(&[ME]);
    let port = Port::default();
    port.full.store(true, Ordering::SeqCst);
    vault.put(ME, PHONE, OTHER_HANDLE, &[PHONE]);
    let handle = vault.handle(ME);
    let (writers, readers) = vault.leases.read();

    let call = arguments(ME, "k1", Some(HANDLE), &[PHONE, PHONE]);
    let answer = set(call, &handle, PHONE, &port, NOW, &[PHONE, LAPTOP]).unwrap();
    assert_eq!(vault.leases.read(), (writers + 1, readers));
    let written = text(&answer);
    let account = AccountId(ME).to_text();
    let phone = id(PHONE);
    assert_eq!(
        written,
        format!(
            r#"{{"accountId":"{account}","created":{{"k1":{{"id":"{phone}"}}}},"notCreated":{{}},"destroyed":["{phone}"],"notDestroyed":{{}}}}"#
        )
    );
    let bound = Saw::Bind {
        device: PHONE,
        handle: HANDLE,
        now: NOW,
        row: None,
    };
    assert_eq!(port.saw(), [bound, Saw::Forget(PHONE)]);
    assert_eq!(vault.row(ME, PHONE), None);
}

#[test]
fn empty_and_foreign_destroy_only_calls_take_no_lease() {
    let vault = Vault::new(&[ME]);
    let port = Port::default();
    vault.put(ME, LAPTOP, OTHER_HANDLE, &[LAPTOP]);
    let handle = vault.handle(ME);
    let counts = vault.leases.read();
    let account = AccountId(ME).to_text();
    let laptop = id(LAPTOP);
    for (destroy, refused) in [
        (
            [LAPTOP, LAPTOP].as_slice(),
            format!(r#"{{"{laptop}":{{"type":"notFound"}}}}"#),
        ),
        ([].as_slice(), "{}".to_owned()),
    ] {
        let call = arguments(ME, "k1", None, destroy);
        let written =
            set(call, &handle, PHONE, &port, NOW, &[PHONE, LAPTOP]).map(|answer| text(&answer));
        assert_eq!(
            written,
            Ok(format!(
                r#"{{"accountId":"{account}","created":{{}},"notCreated":{{}},"destroyed":[],"notDestroyed":{refused}}}"#
            ))
        );
        assert_eq!(vault.leases.read(), counts);
        assert_eq!(port.saw(), []);
    }
    assert_eq!(vault.row(ME, LAPTOP), Some(OTHER_HANDLE));
}

#[test]
fn destroy_takes_a_row_of_another_form_too() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    vault.put(ME, PHONE, HANDLE, &[PHONE]);
    let file = database_path(&vault.data, AccountUuid(ME));
    let database = open_database(&file).unwrap();
    database
        .execute_batch("UPDATE push_handle SET form=1")
        .unwrap();
    let written = change(&vault, &port, None, &[PHONE]).unwrap();
    let not_found = format!(
        r#""notDestroyed":{{"{}":{{"type":"notFound"}}}}"#,
        id(PHONE)
    );
    assert!(written.contains(&not_found));
    let rows = "SELECT count(*) FROM push_handle";
    let left: i64 = database.query_row(rows, [], |row| row.get(0)).unwrap();
    assert_eq!(left, 0);
    assert_eq!(port.saw(), [Saw::Forget(PHONE)]);
}

#[test]
fn destroy_takes_the_row_and_forgets() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    vault.put(ME, PHONE, HANDLE, &[PHONE]);
    let account = AccountId(ME).to_text();
    let phone = id(PHONE);
    let first = change(&vault, &port, None, &[PHONE, PHONE]).unwrap();
    assert_eq!(
        first,
        format!(
            r#"{{"accountId":"{account}","created":{{}},"notCreated":{{}},"destroyed":["{phone}"],"notDestroyed":{{}}}}"#
        )
    );
    assert_eq!(vault.row(ME, PHONE), None);
    assert_eq!(port.saw(), [Saw::Forget(PHONE)]);
    let second = change(&vault, &port, None, &[PHONE]).unwrap();
    assert_eq!(
        second,
        format!(
            r#"{{"accountId":"{account}","created":{{}},"notCreated":{{}},"destroyed":[],"notDestroyed":{{"{phone}":{{"type":"notFound"}}}}}}"#
        )
    );
    assert_eq!(port.saw(), [Saw::Forget(PHONE)]);
}

#[test]
fn a_full_queue_keeps_the_row_and_succeeds() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    port.full.store(true, Ordering::SeqCst);
    let written = change(&vault, &port, Some(HANDLE), &[]).unwrap();
    assert!(written.contains(r#""notCreated":{}"#));
    assert!(written.contains(&format!(r#""k1":{{"id":"{}"}}"#, id(PHONE))));
    assert_eq!(vault.row(ME, PHONE), Some(HANDLE));
}

#[test]
fn create_and_destroy_in_one_call() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    let written = change(&vault, &port, Some(HANDLE), &[PHONE]).unwrap();
    let phone = id(PHONE);
    assert!(written.contains(&format!(r#""created":{{"k1":{{"id":"{phone}"}}}}"#)));
    assert!(written.contains(&format!(r#""destroyed":["{phone}"]"#)));
    // Both writes have committed by the time the port reads the row (SCR-183).
    let bound = Saw::Bind {
        device: PHONE,
        handle: HANDLE,
        now: NOW,
        row: None,
    };
    assert_eq!(port.saw(), [bound, Saw::Forget(PHONE)]);
    assert_eq!(vault.row(ME, PHONE), None);
}

#[test]
fn the_largest_answers_are_under_the_bound() {
    const BOUND: usize = 16_384;
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    vault.put(ME, PHONE, HANDLE, &[PHONE]);
    let others: Vec<[u8; 16]> = (0..=255).map(|n| [n; 16]).filter(|d| *d != PHONE).collect();
    assert_eq!(others.len(), 255);
    let mut asked = others.clone();
    asked.push(PHONE);
    let got = ask(&vault, &port, ME, Some(ids(&asked))).unwrap();
    let call = arguments(ME, &"k".repeat(255), Some(HANDLE), &others);
    let changed = set(call, &vault.handle(ME), PHONE, &port, NOW, &[PHONE]).unwrap();
    let changed = text(&changed);
    println!("get: {} bytes, set: {} bytes", got.len(), changed.len());
    assert!(got.len() < BOUND && changed.len() < BOUND);
    // The parts are all there: 255 not found, one created, 255 refused.
    assert_eq!(got.matches('"').count(), 2 * (3 + 1 + 1 + 255 + 1));
    assert_eq!(changed.matches("notFound").count(), 255);
}

#[test]
fn inv_7_no_handle_in_an_answer_or_an_error_text() {
    let vault = Vault::new(&[ME]);
    let port = Port::new(&vault);
    let mut seen = Vec::new();
    for full in [false, true] {
        port.full.store(full, Ordering::SeqCst);
        seen.push(change(&vault, &port, Some(HANDLE), &[]));
        seen.push(ask(&vault, &port, ME, None));
    }
    port.gone.lock().unwrap().insert(PHONE);
    seen.push(ask(&vault, &port, ME, None));
    let call = arguments(ME, "k1", Some(HANDLE), &[]);
    let refused = set(call, &vault.handle(ME), PHONE, &port, NOW, &[]);
    seen.push(refused.map(|answer| text(&answer)));
    assert_eq!(seen.len(), 6);
    assert!(!holds(&format!("{seen:?}"), HANDLE));
}
