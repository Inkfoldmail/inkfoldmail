//! `PushSubscription/get` and `/set` through `OfOne::handle`, on a real account database and a real `system.db`
//! (card T26c2b).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use inkfold_jmap::{Caller, DeviceStanding, HANDLERS, Role, serve};
use inkfold_store::{
    AccountHandle, AccountStore, AccountUuid, AuthContext, CreateAccount, Created, Databases,
    Lease, LeaseError, MessageStore, PushHandle, database_path,
};
use inkfold_tenancy::system::{
    self, Founding, InviteScope, Joining, Lifetime, NewInvite, QuotaLimit, SystemDb,
};
use inkfold_tenancy::{AccountDbPool, open_database};
use inkfold_wire::{AccountId, Budget, DeviceId, FixedBytes};

use super::limits::logged;
use crate::http::api::{Member, Methods};
use crate::methods::{NotKnown, Standing, StoreMethods};

const NOW: i64 = 1_798_000_000;
/// What the wall clock of the start says.
const WALL: u64 = 1_798_000_123;
const OWNER: [u8; 16] = [0x0a; 16];
const ANNA: [u8; 16] = [0xa1; 16];
const OWNERS: [u8; 16] = [0x0d; 16];
/// Anna's devices. The calls come from the laptop.
const PHONE: [u8; 16] = [0xd0; 16];
const LAPTOP: [u8; 16] = [0xd1; 16];
const HANDLE: [u8; 32] = [0x5a; 32];
const OLD: [u8; 32] = [0xc3; 32];

/// What the look before a call that changes state answers.
struct Look(bool);

impl Standing for Look {
    fn stands(&self, _: DeviceId, _: AccountId) -> Result<bool, NotKnown> {
        Ok(self.0)
    }
}

fn wall() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(WALL)
}

struct Laptop;

impl Member for Laptop {
    fn account(&self) -> AccountId {
        AccountId(ANNA)
    }

    fn role(&self) -> Role {
        Role::Member
    }

    fn device(&self) -> DeviceId {
        DeviceId(LAPTOP)
    }
}

struct Pool(AccountDbPool<AccountUuid>);

impl Databases for Pool {
    fn writer(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let lease = self.0.writer(&a, Duration::from_secs(30));
        lease.map(Lease::new).map_err(|_| LeaseError::Failed)
    }

    fn reader(&self, a: AccountUuid) -> Result<Lease<'_>, LeaseError> {
        let lease = self.0.reader(&a, Duration::from_secs(30));
        lease.map(Lease::new).map_err(|_| LeaseError::Failed)
    }
}

fn invite(account: [u8; 16], login: &str, role: system::Role) -> NewInvite {
    NewInvite {
        account: system::AccountId(account),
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
    let joining = Joining::new(db, system::AccountId(account));
    joining
        .first_device(system::DeviceId(device), &[1; 32], &[account[0]; 32], NOW)
        .unwrap()
        .unwrap();
    joining.activate(NOW).unwrap().unwrap();
}

/// Anna with a phone and a laptop in a new `system.db`, and her account database.
struct Vault {
    data: PathBuf,
    store: Arc<AccountStore>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).ok();
    }
}

impl Vault {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let exe = std::env::current_exe().unwrap();
        let name = format!("push-{}-{next}", std::process::id());
        let data = exe.parent().unwrap().join(name);
        fs::remove_dir_all(&data).ok();
        fs::create_dir_all(&data).unwrap();
        let file = data.join("system.db");
        // A fixed test key of 32 zero bytes: this module has no need to name its type.
        Founding::create(&file, NOW)
            .unwrap()
            .found(
                &<_>::default(),
                &["example.org".to_owned()],
                &invite(OWNER, "o@example.org", system::Role::Owner),
                NOW,
            )
            .unwrap()
            .unwrap();
        let db = SystemDb::open(&file).unwrap();
        join(&db, OWNER, OWNERS);
        InviteScope::new(&db, system::AccountId(OWNER), system::DeviceId(OWNERS))
            .set_invites(
                &[invite(ANNA, "a@example.org", system::Role::Member)],
                &[],
                NOW,
                |made, _| made[0].is_ok(),
            )
            .unwrap();
        join(&db, ANNA, LAPTOP);
        let (root, started) = (data.clone(), Instant::now());
        let path = move |a: &AccountUuid| database_path(Path::new(&root), *a);
        let pool = AccountDbPool::new(8_192, path, move || started.elapsed()).unwrap();
        let store = AccountStore::new(&data, Pool(pool)).unwrap();
        let a = AccountUuid(ANNA);
        fs::create_dir_all(database_path(&data, a).parent().unwrap()).unwrap();
        let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
        assert_eq!(create.create(a, 1_000_000), Created::Made);
        let vault = Self { data, store };
        let phone = "INSERT INTO device_index(device_id, account_uuid) VALUES";
        vault.sql(&format!("{phone}(x'{}', x'{}')", hex(PHONE), hex(ANNA)));
        vault
    }

    /// Changes `system.db` as no call of the product does.
    fn sql(&self, sql: &str) {
        let connection = open_database(&self.data.join("system.db")).unwrap();
        connection.execute_batch(sql).unwrap();
    }

    fn revoke(&self, device: [u8; 16]) {
        self.sql(&format!(
            "UPDATE device_index SET revoked=1 WHERE device_id=x'{}'",
            hex(device)
        ));
    }

    fn handle(&self) -> AccountHandle {
        let a = AccountUuid(ANNA);
        let auth = AuthContext::made_by_vault_core(a);
        self.store.account(a, &auth).ok().unwrap()
    }

    fn row(&self, device: [u8; 16]) -> Option<[u8; 32]> {
        let found = self.handle().push_handle(device).unwrap();
        found.map(|handle| *handle.bytes())
    }

    fn put(&self, device: [u8; 16], handle: [u8; 32]) {
        self.handle()
            .set_push_handle(device, &PushHandle::new(&handle), NOW, &[PHONE, LAPTOP])
            .unwrap();
    }

    fn system(&self) -> Arc<SystemDb> {
        Arc::new(SystemDb::open(&self.data.join("system.db")).unwrap())
    }

    fn methods(&self) -> StoreMethods<Look, Laptop> {
        self.without_push(true).with_push(self.system(), wall)
    }

    fn without_push(&self, stands: bool) -> StoreMethods<Look, Laptop> {
        StoreMethods::new(Arc::clone(&self.store), Arc::new(Look(stands)), HANDLERS)
    }
}

/// The one entry of the response to one call of the laptop.
fn ask(methods: &StoreMethods<Look, Laptop>, method: &str, more: &str) -> String {
    let account = AccountId(ANNA).to_text();
    let body = format!(
        r#"{{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["{method}",{{"accountId":"{account}"{more}}},"c0"]]}}"#
    );
    let caller = Caller {
        account: &account,
        role: Role::Member,
        device: DeviceStanding::Registered,
    };
    let mut budget = Budget {
        bytes: 1_048_576,
        items: 65_536,
        depth: 16,
    };
    let served = ["urn:ietf:params:jmap:core"];
    let mut of_one = methods.of(&Laptop);
    let response = serve(caller, body.as_bytes(), &mut budget, &served, &mut of_one);
    let written = response.ok().unwrap().finish(&FixedBytes([0; 32])).unwrap();
    let written = String::from_utf8(written).unwrap();
    let entries = written.strip_prefix(r#"{"methodResponses":["#).unwrap();
    entries
        .rsplit_once(r#"],"sessionState":"#)
        .unwrap()
        .0
        .to_owned()
}

fn hex<const N: usize>(bytes: [u8; N]) -> String {
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn encoded(handle: [u8; 32]) -> String {
    let written = inkfold_wire::write(&FixedBytes(handle)).unwrap();
    String::from_utf8(written[1..written.len() - 1].to_vec()).unwrap()
}

fn create(creation: &str, handle: [u8; 32]) -> String {
    let handle = encoded(handle);
    format!(r#","create":{{"{creation}":{{"handle":"{handle}"}}}}"#)
}

const GET: &str = "PushSubscription/get";
const SET: &str = "PushSubscription/set";

fn failed(kind: &str) -> String {
    format!(r#"["error",{{"type":"{kind}"}},"c0"]"#)
}

#[test]
fn the_two_methods_reach_their_functions_with_the_device_of_the_token() {
    let vault = Vault::new();
    let methods = vault.methods();
    let account = AccountId(ANNA).to_text();
    let (phone, laptop) = (hex(PHONE), hex(LAPTOP));
    // The creation id names the phone; the row is the laptop's.
    assert_eq!(
        ask(&methods, SET, &create(&phone, HANDLE)),
        format!(
            r#"["{SET}",{{"accountId":"{account}","created":{{"{phone}":{{"id":"{laptop}"}}}},"notCreated":{{}},"destroyed":[],"notDestroyed":{{}}}},"c0"]"#
        )
    );
    assert_eq!(vault.row(LAPTOP), Some(HANDLE));
    assert_eq!(vault.row(PHONE), None);
    assert_eq!(
        ask(&methods, GET, &format!(r#","ids":["{phone}"]"#)),
        format!(r#"["{GET}",{{"accountId":"{account}","list":[],"notFound":["{phone}"]}},"c0"]"#)
    );
    assert_eq!(
        ask(&methods, GET, r#","ids":null"#),
        format!(
            r#"["{GET}",{{"accountId":"{account}","list":[{{"id":"{laptop}"}}],"notFound":[]}},"c0"]"#
        )
    );
}

#[test]
fn created_is_read_from_the_wall_clock_of_the_start() {
    let vault = Vault::new();
    ask(&vault.methods(), SET, &create("k1", HANDLE));
    let file = database_path(&vault.data, AccountUuid(ANNA));
    let database = open_database(&file).unwrap();
    let row = "SELECT created FROM push_handle";
    let created: i64 = database.query_row(row, [], |row| row.get(0)).unwrap();
    assert_eq!(created.try_into(), Ok(WALL));
}

#[test]
fn a_set_takes_away_the_row_of_a_revoked_device() {
    let vault = Vault::new();
    vault.put(PHONE, OLD);
    vault.revoke(PHONE);
    ask(&vault.methods(), SET, &create("k1", HANDLE));
    assert_eq!(vault.row(PHONE), None);
    assert_eq!(vault.row(LAPTOP), Some(HANDLE));
}

#[test]
fn inv_4_a_revoked_caller_writes_nothing() {
    let vault = Vault::new();
    vault.put(LAPTOP, OLD);
    // Revoked before the call: the look before it.
    let refused = ask(
        &vault.without_push(false).with_push(vault.system(), wall),
        SET,
        &create("k1", HANDLE),
    );
    assert_eq!(refused, failed("forbidden"));
    // Revoked between that look and the read of who stands.
    vault.revoke(LAPTOP);
    let methods = vault.methods();
    assert_eq!(
        ask(&methods, SET, &create("k1", HANDLE)),
        failed("forbidden")
    );
    let destroy = format!(r#","destroy":["{}"]"#, hex(LAPTOP));
    assert_eq!(ask(&methods, SET, &destroy), failed("forbidden"));
    assert_eq!(vault.row(LAPTOP), Some(OLD));
}

#[test]
fn a_failing_system_db_is_server_fail_and_writes_nothing() {
    let vault = Vault::new();
    vault.put(PHONE, OLD);
    let methods = vault.methods();
    vault.sql("ALTER TABLE device_index RENAME TO gone");
    assert_eq!(
        ask(&methods, SET, &create("k1", HANDLE)),
        failed("serverFail")
    );
    assert_eq!(vault.row(PHONE), Some(OLD));
    assert_eq!(vault.row(LAPTOP), None);
}

#[test]
fn two_creates_and_too_many_entries_are_refused() {
    let vault = Vault::new();
    let methods = vault.methods();
    let handle = encoded(HANDLE);
    let two = format!(r#","create":{{"a":{{"handle":"{handle}"}},"b":{{"handle":"{handle}"}}}}"#);
    assert_eq!(ask(&methods, SET, &two), failed("invalidArguments"));
    // A back-reference is an argument that no method has (D2).
    let reference = format!(r##","#destroy":["{}"]"##, hex(LAPTOP));
    assert_eq!(ask(&methods, SET, &reference), failed("invalidArguments"));
    let reference = r##","ids":null,"#ids":null"##;
    assert_eq!(ask(&methods, GET, reference), failed("invalidArguments"));
    assert_eq!(vault.row(LAPTOP), None);
    let ids = |count: usize| vec![format!(r#""{}""#, hex(PHONE)); count].join(",");
    let get = |count| format!(r#","ids":[{}]"#, ids(count));
    assert!(ask(&methods, GET, &get(256)).starts_with(&format!(r#"["{GET}""#)));
    assert_eq!(ask(&methods, GET, &get(257)), failed("requestTooLarge"));
    // `create` and `destroy` together.
    let both = |count| format!(r#"{},"destroy":[{}]"#, create("k1", HANDLE), ids(count));
    assert_eq!(ask(&methods, SET, &both(256)), failed("requestTooLarge"));
    assert_eq!(vault.row(LAPTOP), None);
    assert!(ask(&methods, SET, &both(255)).starts_with(&format!(r#"["{SET}""#)));
}

#[test]
fn inv_7_no_handle_in_a_log_line_or_an_answer() {
    const MARKER: [u8; 32] = *b"handle-marker-of-the-push-test!!";
    // Also takes the log for the test.
    assert_eq!(logged(&encoded(MARKER)), 0);
    let vault = Vault::new();
    let methods = vault.methods();
    let answers = [
        ask(&methods, SET, &create("k1", MARKER)),
        ask(&methods, GET, r#","ids":null"#),
        ask(&vault.without_push(true), SET, &create("k1", MARKER)),
    ];
    let forms = [
        encoded(MARKER),
        hex(MARKER),
        String::from_utf8_lossy(&MARKER).into_owned(),
    ];
    for form in forms {
        assert_eq!(logged(&form), 0);
        assert!(!answers.iter().any(|answer| answer.contains(&form)));
    }
}
