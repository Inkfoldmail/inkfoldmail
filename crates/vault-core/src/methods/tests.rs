//! T47b1 through the JMAP door and real disposable databases.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use inkfold_jmap::{Caller, DeviceStanding, HANDLERS, Role, serve};
use inkfold_store::{
    CreateAccount, Created, FirstKeys, Joined, KeysPatch, NewDevice, database_path,
};
use inkfold_tenancy::open_database;
use inkfold_wire::{Bytes, FixedBytes};

use super::*;
use crate::databases::PoolDatabases;
#[cfg(feature = "test-install")]
use crate::standing::SystemStanding;

// The private listener's standing reader still has to be exercised in default
// dispatch tests, where the listener and its module are absent.
#[cfg(not(feature = "test-install"))]
#[path = "../standing.rs"]
mod standing;
#[cfg(not(feature = "test-install"))]
use standing::SystemStanding;

const ANNA: AccountId = AccountId([1; 16]);
const BEN: AccountId = AccountId([2; 16]);
const CORE: &str = "urn:ietf:params:jmap:core";
const CRYPTO: &str = "urn:x-inkfoldmail:crypto";
const GET: &str = "Key/get";

#[derive(Clone, Copy)]
struct Checked(AccountId);

impl Member for Checked {
    fn account(&self) -> AccountId {
        self.0
    }

    fn role(&self) -> Role {
        Role::Member
    }

    fn device(&self) -> DeviceId {
        DeviceId(self.0.0)
    }
}

struct StandingOnlyForWrites;

impl Standing for StandingOnlyForWrites {
    fn stands(&self, _: DeviceId, _: AccountId) -> Result<bool, NotKnown> {
        panic!("a checked read needs no write-time device lookup");
    }
}

type TestMethods = StoreMethods<StandingOnlyForWrites, Checked>;

struct Fixture {
    store: Arc<AccountStore>,
    system: Arc<SystemDb>,
    data: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).unwrap();
    }
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::current_exe().unwrap();
        let data = path
            .parent()
            .unwrap()
            .join(format!("key-get-{}-{next}", std::process::id()));
        fs::create_dir(&data).unwrap();

        let pool = PoolDatabases::open(8_192, &data, || Duration::ZERO).unwrap();
        let store = AccountStore::new(&data, pool).unwrap();
        let system = Arc::new(SystemDb::create(&data.join("system.db"), 0).unwrap());
        for id in [ANNA, BEN] {
            let account = AccountUuid(id.0);
            fs::create_dir_all(database_path(&data, account).parent().unwrap()).unwrap();
            let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
            assert_eq!(create.create(account, 1_000_000), Created::Made);
        }
        Self {
            store,
            system,
            data,
        }
    }

    fn handle(&self, id: AccountId) -> AccountHandle {
        let uuid = AccountUuid(id.0);
        self.store
            .account(uuid, &AuthContext::made_by_vault_core(uuid))
            .unwrap()
    }

    fn enrol(&self, id: AccountId, signed: &[u8]) {
        let keys = FirstKeys {
            device: NewDevice {
                id: Checked(id).device().0,
                pubkey: [8; 32],
            },
            signed_device_list: signed,
            wrapped_arks: &[2; 213],
            wrapped_openpgp: &[3; 97],
            wrapped_mek: &[4; 126],
            wrapped_thread_hmac: &[5; 132],
            wrapped_aik: &[6; 124],
            enrolment_binding: &[7; 244],
        };
        assert_eq!(
            self.handle(id).enrol(&keys, UNIX_EPOCH).unwrap(),
            Joined::Done
        );
    }

    fn methods(&self) -> TestMethods {
        StoreMethods::new(
            Arc::clone(&self.store),
            Arc::new(StandingOnlyForWrites),
            HANDLERS,
        )
    }

    fn enabled(&self) -> TestMethods {
        self.methods().with_key_get(Arc::clone(&self.system))
    }

    fn account_sql(&self, account: AccountId, sql: &str) {
        open_database(&database_path(&self.data, AccountUuid(account.0)))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }
}

fn request(
    methods: &StoreMethods<impl Standing, Checked>,
    member: AccountId,
    target: AccountId,
    method: &str,
    more: &str,
) -> String {
    let target = target.to_text();
    let calls = format!(r#"["{method}",{{"accountId":"{target}"{more}}},"c0"]"#);
    request_calls(methods, member, &calls)
}

fn request_calls(
    methods: &StoreMethods<impl Standing, Checked>,
    member: AccountId,
    calls: &str,
) -> String {
    let body = format!(r#"{{"using":["{CORE}","{CRYPTO}"],"methodCalls":[{calls}]}}"#);
    let account = member.to_text();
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
    let response = serve(
        caller,
        body.as_bytes(),
        &mut budget,
        &[CORE, CRYPTO],
        &mut methods.of(&Checked(member)),
    )
    .unwrap()
    .finish(&FixedBytes([0; 32]))
    .unwrap();
    String::from_utf8(response).unwrap()
}

fn entry(response: &str) -> &str {
    let entries = response.strip_prefix(r#"{"methodResponses":["#).unwrap();
    entries.rsplit_once(r#"],"sessionState":"#).unwrap().0
}

fn ask(
    methods: &StoreMethods<impl Standing, Checked>,
    member: AccountId,
    target: AccountId,
    method: &str,
    more: &str,
) -> String {
    entry(&request(methods, member, target, method, more)).to_owned()
}

fn get(methods: &TestMethods, more: &str) -> String {
    ask(methods, ANNA, ANNA, GET, more)
}

fn failure(kind: &str) -> String {
    format!(r#"["error",{{"type":"{kind}"}},"c0"]"#)
}

fn answer(account: AccountId, list: &str, not_found: &str) -> String {
    let account = account.to_text();
    format!(
        r#"["{GET}",{{"accountId":"{account}","list":[{list}],"notFound":[{not_found}]}},"c0"]"#
    )
}

fn encoded(bytes: &[u8]) -> String {
    Bytes(bytes.to_vec()).to_text()
}

#[test]
fn opt_in_is_separate_from_push_and_from_the_default_api() {
    let f = Fixture::new();
    f.enrol(ANNA, &[1]);
    let bare = f.methods();
    let push = f.methods().with_push(Arc::clone(&f.system), || UNIX_EPOCH);
    let keys = f.enabled();
    let both = f.enabled().with_push(Arc::clone(&f.system), || UNIX_EPOCH);
    let ids = r#","ids":null"#;
    for methods in [&bare, &push] {
        assert_eq!(get(methods, ids), failure("unknownMethod"));
    }
    for methods in [&keys, &both] {
        assert!(get(methods, ids).starts_with(r#"["Key/get","#));
        assert_eq!(
            ask(methods, ANNA, ANNA, "Key/set", ""),
            failure("unknownMethod")
        );
        assert_eq!(
            ask(methods, ANNA, ANNA, "Device/get", ids),
            failure("unknownMethod")
        );
    }
    let push_get = |methods| ask(methods, ANNA, ANNA, "PushSubscription/get", ids);
    assert_eq!(push_get(&bare), failure("unknownMethod"));
    assert_eq!(push_get(&keys), failure("unknownMethod"));
    assert!(push_get(&push).starts_with(r#"["PushSubscription/get","#));
    assert_eq!(push_get(&push), push_get(&both));
}

#[test]
fn values_are_read_byte_for_byte_and_only_for_selected_properties() {
    let f = Fixture::new();
    f.enrol(ANNA, &[1]);
    let methods = f.enabled();
    let select = |name| format!(r#","ids":null,"properties":["{name}"]"#);
    let only = |name: &str, value: &str| {
        let row = format!(r#"{{"id":"singleton","{name}":{value}}}"#);
        answer(ANNA, &row, "")
    };
    for name in ["submissionKey", "keyBundle"] {
        assert_eq!(get(&methods, &select(name)), only(name, "null"));
    }
    let patch = KeysPatch {
        key_bundle: Some(&[9, 10]),
        ..KeysPatch::default()
    };
    assert_eq!(
        f.handle(ANNA).set_keys(&patch, |_| Some(())).unwrap(),
        Some(())
    );
    f.system.add_submission_key(&[7, 8]).unwrap();
    assert_eq!(
        get(&methods, &select("submissionKey")),
        only("submissionKey", r#""Bwg""#)
    );
    f.system.add_submission_key(&[1, 2, 3]).unwrap();
    let values: [(&str, &[u8]); 8] = [
        ("submissionKey", &[1, 2, 3]),
        ("keyBundle", &[9, 10]),
        ("signedDeviceList", &[1]),
        ("wrappedArks", &[2; 213]),
        ("wrappedOpenpgp", &[3; 97]),
        ("wrappedMek", &[4; 126]),
        ("wrappedThreadHmac", &[5; 132]),
        ("wrappedAik", &[6; 124]),
    ];
    let mut all = String::from(r#"{"id":"singleton""#);
    for (name, bytes) in values {
        let value = format!(r#""{}""#, encoded(bytes));
        assert_eq!(get(&methods, &select(name)), only(name, &value));
        write!(all, r#","{name}":{value}"#).unwrap();
    }
    all.push('}');
    let expected = answer(ANNA, &all, "");
    assert_eq!(get(&methods, r#","ids":null"#), expected);
    assert_eq!(get(&methods, r#","ids":null,"properties":null"#), expected);
    assert_eq!(
        get(
            &methods,
            r#","ids":["singleton"],"properties":["wrappedAik","submissionKey"]"#
        ),
        answer(
            ANNA,
            &format!(
                r#"{{"id":"singleton","submissionKey":"AQID","wrappedAik":"{}"}}"#,
                encoded(&[6; 124])
            ),
            ""
        )
    );
}

#[test]
fn the_largest_key_answer_fits_the_scr_143_bound() {
    let f = Fixture::new();
    let submission = vec![1; 1_048_572];
    let bundle = vec![9; 16_384];
    let signed = vec![8; 16_384];
    let openpgp = vec![3; 65_632];

    f.enrol(ANNA, &signed);
    let patch = KeysPatch {
        key_bundle: Some(&bundle),
        wrapped_openpgp: Some(&openpgp),
        ..KeysPatch::default()
    };
    assert_eq!(
        f.handle(ANNA).set_keys(&patch, |_| Some(())).unwrap(),
        Some(())
    );
    f.system.add_submission_key(&submission).unwrap();

    let unknown = (1..=255)
        .map(|n| format!(r#""{n:0>255}""#))
        .collect::<Vec<_>>()
        .join(",");
    let args = format!(r#","ids":["singleton",{unknown}]"#);
    let response = request(&f.enabled(), ANNA, ANNA, GET, &args);
    let fields: [(&str, &[u8]); 8] = [
        ("submissionKey", &submission),
        ("keyBundle", &bundle),
        ("signedDeviceList", &signed),
        ("wrappedArks", &[2; 213]),
        ("wrappedOpenpgp", &openpgp),
        ("wrappedMek", &[4; 126]),
        ("wrappedThreadHmac", &[5; 132]),
        ("wrappedAik", &[6; 124]),
    ];
    let mut row = String::from(r#"{"id":"singleton""#);
    for (name, value) in fields {
        write!(row, r#","{name}":"{}""#, encoded(value)).unwrap();
    }
    row.push('}');

    let expected = answer(ANNA, &row, &unknown);
    assert!(entry(&response).bytes().eq(expected.bytes()));
    assert_eq!(response.len(), 1_596_223);
    assert!(response.len() <= 8_388_608);
}

#[test]
fn ids_and_invalid_arguments_use_the_existing_wire_contract() {
    const ID: &str = r#"{"id":"singleton"}"#;
    let f = Fixture::new();
    f.enrol(ANNA, &[1]);
    let methods = f.enabled();
    for (more, list, not_found) in [
        (r#","ids":[],"properties":[]"#, "", ""),
        (r#","ids":["other"],"properties":[]"#, "", r#""other""#),
        (
            r#","ids":["singleton","other","singleton"],"properties":["id"]"#,
            ID,
            r#""other""#,
        ),
        (r#","ids":null,"properties":[]"#, ID, ""),
    ] {
        assert_eq!(get(&methods, more), answer(ANNA, list, not_found));
    }
    for more in [
        "",
        r#","ids":"singleton""#,
        r#","ids":null,"properties":["unknown"]"#,
        r#","ids":null,"properties":["enrolmentBinding"]"#,
    ] {
        assert_eq!(get(&methods, more), failure("invalidArguments"));
    }
    for (count, expected) in [
        (256, answer(ANNA, ID, "")),
        (257, failure("requestTooLarge")),
    ] {
        let ids = vec![r#""singleton""#; count].join(",");
        assert_eq!(
            get(&methods, &format!(r#","ids":[{ids}],"properties":[]"#)),
            expected
        );
    }
}

#[test]
fn corrupt_selected_data_and_database_errors_fail_closed() {
    let f = Fixture::new();
    let methods = f.enabled();
    let select = |name| format!(r#","ids":null,"properties":["{name}"]"#);
    let failed = failure("serverFail");
    assert_eq!(get(&methods, &select("keyBundle")), failed);
    f.enrol(ANNA, &[1]);
    f.account_sql(
        ANNA,
        "UPDATE keyset SET key_bundle=x'', signed_device_list=x'', wrapped_openpgp=x'00'",
    );
    for name in ["keyBundle", "signedDeviceList", "wrappedOpenpgp"] {
        assert_eq!(get(&methods, &select(name)), failed);
    }
    assert_eq!(
        get(&methods, &select("id")),
        answer(ANNA, r#"{"id":"singleton"}"#, "")
    );

    f.system.add_submission_key(&[1]).unwrap();
    f.system.add_submission_key(&[]).unwrap();
    assert_eq!(get(&methods, &select("submissionKey")), failed);
    f.system.add_submission_key(&vec![1; 1_048_573]).unwrap();
    assert_eq!(get(&methods, &select("submissionKey")), failed);
    open_database(&f.data.join("system.db"))
        .unwrap()
        .execute_batch("DROP TABLE submission_key")
        .unwrap();
    assert_eq!(get(&methods, &select("submissionKey")), failed);
    assert_eq!(
        get(&methods, &select("id")),
        answer(ANNA, r#"{"id":"singleton"}"#, "")
    );
    f.account_sql(ANNA, "DROP TABLE keyset");
    assert_eq!(get(&methods, &select("id")), failed);
}

#[test]
fn inv_11_each_checked_member_reads_only_the_own_keyset() {
    let f = Fixture::new();
    f.enrol(ANNA, &[1]);
    f.enrol(BEN, &[2]);
    let methods = f.enabled();
    let more = r#","ids":null,"properties":["signedDeviceList"]"#;
    for (own, other, expected) in [(ANNA, BEN, "AQ"), (BEN, ANNA, "Ag")] {
        let row = format!(r#"{{"id":"singleton","signedDeviceList":"{expected}"}}"#);
        assert_eq!(ask(&methods, own, own, GET, more), answer(own, &row, ""));
        assert_eq!(ask(&methods, own, other, GET, more), failure("forbidden"));
        assert_eq!(
            ask(&methods, own, AccountId([3; 16]), GET, more),
            failure("forbidden")
        );
    }
}

const DEVICE_GET: &str = "Device/get";

struct DeviceFixture {
    inner: Fixture,
}

impl DeviceFixture {
    fn new() -> Self {
        let inner = Fixture::new();
        for (account, login) in [(ANNA, "anna"), (BEN, "ben")] {
            inner.enrol(account, &[1]);
            let id = DeviceId(account.0).to_text();
            open_database(&inner.data.join("system.db"))
                .unwrap()
                .execute_batch(&format!(
                    "INSERT INTO account(uuid,login,role,state,quota_bytes,outbound_per_day,updated)
                       VALUES (x'{id}','{login}','member','active',0,0,0);
                     INSERT INTO device_index(device_id,account_uuid) VALUES (x'{id}',x'{id}');"
                ))
                .unwrap();
        }
        Self { inner }
    }

    fn system_sql(&self, sql: &str) {
        open_database(&self.inner.data.join("system.db"))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn methods(&self) -> TestMethods {
        self.inner.enabled().with_device_get()
    }

    fn get(&self, arguments: &str) -> String {
        ask(&self.methods(), ANNA, ANNA, DEVICE_GET, arguments)
    }
}

fn device_answer(account: AccountId, list: &str, not_found: &str) -> String {
    let account = account.to_text();
    format!(
        r#"["{DEVICE_GET}",{{"accountId":"{account}","list":[{list}],"notFound":[{not_found}]}},"c0"]"#
    )
}

#[test]
fn inv_11_device_get_joins_only_the_callers_rows() {
    let f = DeviceFixture::new();
    let anna = DeviceId(ANNA.0).to_text();
    let ben = DeviceId(BEN.0).to_text();
    let account_only = DeviceId([3; 16]).to_text();
    let system_only = DeviceId([4; 16]).to_text();
    let revoked = DeviceId([5; 16]).to_text();
    f.inner.account_sql(
        ANNA,
        &format!(
            "INSERT INTO device(id,pubkey,created) VALUES (x'{account_only}',zeroblob(32),20);
             INSERT INTO device(id,pubkey,name_enc,created)
               VALUES (x'{revoked}',zeroblob(32),x'010203',30);"
        ),
    );
    f.system_sql(&format!(
        "INSERT INTO device_index(device_id,account_uuid,revoked) VALUES
           (x'{revoked}',x'{anna}',1), (x'{system_only}',x'{anna}',0);"
    ));
    let own =
        format!(r#"{{"id":"{anna}","encName":null,"created":0,"revoked":false,"cert":null}}"#);
    let blocked =
        format!(r#"{{"id":"{revoked}","encName":"AQID","created":30,"revoked":true,"cert":null}}"#);
    assert_eq!(
        f.get(r#","ids":null"#),
        device_answer(ANNA, &format!("{own},{blocked}"), "")
    );
    assert_eq!(
        f.get(&format!(
            r#","ids":["{revoked}","{ben}","{system_only}","{account_only}","{revoked}"],"properties":["revoked"]"#
        )),
        device_answer(
            ANNA,
            &format!(r#"{{"id":"{revoked}","revoked":true}}"#),
            &format!(r#""{ben}","{account_only}","{system_only}""#)
        )
    );
    let methods = f.methods();
    let ids = r#","ids":null,"properties":[]"#;
    assert_eq!(
        ask(&methods, BEN, BEN, DEVICE_GET, ids),
        device_answer(BEN, &format!(r#"{{"id":"{ben}"}}"#), "")
    );
    assert_eq!(
        ask(&methods, ANNA, BEN, DEVICE_GET, ids),
        failure("forbidden")
    );
    assert_eq!(
        ask(&methods, ANNA, AccountId([9; 16]), DEVICE_GET, ids),
        failure("forbidden")
    );
}

#[test]
fn inv_4_device_get_refuses_a_caller_revoked_after_the_door_check() {
    let f = DeviceFixture::new();
    let anna = DeviceId(ANNA.0).to_text();
    let ids = r#","ids":null,"properties":[]"#;
    assert_eq!(
        f.get(ids),
        device_answer(ANNA, &format!(r#"{{"id":"{anna}"}}"#), "")
    );
    f.system_sql(&format!(
        "UPDATE device_index SET revoked=1 WHERE device_id=x'{anna}';"
    ));
    assert_eq!(f.get(ids), failure("forbidden"));
    f.system_sql(&format!(
        "UPDATE device_index SET revoked=0 WHERE device_id=x'{anna}';
         UPDATE account SET state='suspended' WHERE uuid=x'{anna}';"
    ));
    assert_eq!(f.get(ids), failure("forbidden"));
}

#[test]
fn device_get_uses_typed_arguments_and_requires_its_own_opt_in() {
    let f = DeviceFixture::new();
    let epoch = || UNIX_EPOCH;
    let disabled = [
        f.inner.methods(),
        f.inner.enabled(),
        f.inner
            .methods()
            .with_push(Arc::clone(&f.inner.system), epoch),
    ];
    for methods in disabled {
        assert_eq!(
            ask(&methods, ANNA, ANNA, DEVICE_GET, r#","ids":null"#),
            failure("unknownMethod")
        );
    }
    assert_eq!(
        f.get(r#","ids":[],"properties":null"#),
        device_answer(ANNA, "", "")
    );
    for bad in [
        "",
        r#","ids":["xyz"]"#,
        r#","ids":null,"properties":["pubkey"]"#,
    ] {
        assert_eq!(f.get(bad), failure("invalidArguments"));
    }
    let id = DeviceId(ANNA.0).to_text();
    let mut ids = Vec::new();
    for _ in 0..256 {
        ids.push(format!(r#""{id}""#));
    }
    assert_eq!(
        f.get(&format!(r#","ids":[{}],"properties":[]"#, ids.join(","))),
        device_answer(ANNA, &format!(r#"{{"id":"{id}"}}"#), "")
    );
    ids.push(format!(r#""{id}""#));
    assert_eq!(
        f.get(&format!(r#","ids":[{}]"#, ids.join(","))),
        failure("requestTooLarge")
    );
}

#[test]
fn device_get_fails_closed_on_damaged_rows_and_read_failures() {
    let f = DeviceFixture::new();
    f.inner
        .account_sql(ANNA, "UPDATE device SET created=-1, name_enc=x'';");
    for property in ["created", "encName"] {
        assert_eq!(
            f.get(&format!(r#","ids":null,"properties":["{property}"]"#)),
            failure("serverFail")
        );
    }
    let id = DeviceId(ANNA.0).to_text();
    assert_eq!(
        f.get(r#","ids":null,"properties":[]"#),
        device_answer(ANNA, &format!(r#"{{"id":"{id}"}}"#), "")
    );
    f.inner.account_sql(
        ANNA,
        "PRAGMA ignore_check_constraints=ON; UPDATE device SET id=x'01';",
    );
    assert_eq!(
        f.get(r#","ids":null,"properties":[]"#),
        failure("serverFail")
    );
    f.inner.account_sql(
        ANNA,
        &format!("UPDATE device SET id=x'{id}', created=0, name_enc=NULL;"),
    );
    assert_eq!(
        f.get(r#","ids":null,"properties":[]"#),
        device_answer(ANNA, &format!(r#"{{"id":"{id}"}}"#), "")
    );
    f.system_sql("DROP TABLE device_index;");
    assert_eq!(
        f.get(r#","ids":null,"properties":[]"#),
        failure("serverFail")
    );
}

#[test]
fn device_get_accepts_the_exact_limit_and_refuses_one_byte_more() {
    let f = DeviceFixture::new();
    let device = DeviceId(ANNA.0).to_text();
    let account = ANNA.to_text();
    let ids = "WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<5746)";
    let make_id = "CAST(printf('%016d',n) AS BLOB)";
    f.inner.account_sql(
        ANNA,
        &format!(
            "{ids} INSERT INTO device(id,pubkey,name_enc,created)
             SELECT {make_id},zeroblob(32),
               CASE WHEN n=5746 THEN zeroblob(481) ELSE zeroblob(1024) END,0 FROM ids;"
        ),
    );
    f.system_sql(&format!(
        "{ids} INSERT INTO device_index(device_id,account_uuid,revoked)
         SELECT {make_id},x'{device}',1 FROM ids;"
    ));

    // The empty method answer is 76 bytes, Anna's device adds 96, the
    // 5,745 full revoked rows add 1,460 each, and the last row adds 736.
    let full = f.get(r#","ids":null"#);
    let answer = full
        .strip_prefix(r#"["Device/get","#)
        .and_then(|body| body.strip_suffix(r#","c0"]"#));
    assert_eq!(answer.map(str::len), Some(8_388_608));
    assert_eq!(full.matches(r#""id":"#).count(), 5747);
    drop(full);

    f.inner.account_sql(
        ANNA,
        "UPDATE device SET name_enc=zeroblob(482) WHERE id=CAST(printf('%016d',5746) AS BLOB);",
    );
    let calls = format!(
        r#"["Device/get",{{"accountId":"{account}","ids":null}},"c0"],["Device/get",{{"accountId":"{account}","ids":["{device}"],"properties":[]}},"c1"]"#
    );
    let response = request_calls(&f.methods(), ANNA, &calls);
    let expected = format!(
        r#"{},["Device/get",{{"accountId":"{account}","list":[{{"id":"{device}"}}],"notFound":[]}},"c1"]"#,
        failure("requestTooLarge")
    );
    assert_eq!(entry(&response), expected);

    let projected = f.get(r#","ids":null,"properties":[]"#);
    assert_eq!(projected.matches(r#""id":"#).count(), 5747);
}

mod key_set;

const DEVICE_SET: &str = "Device/set";

impl DeviceFixture {
    fn writer(&self) -> StoreMethods<SystemStanding, Checked> {
        StoreMethods::new(
            Arc::clone(&self.inner.store),
            Arc::new(SystemStanding(Arc::clone(&self.inner.system))),
            HANDLERS,
        )
        .with_device_set()
    }

    fn set(&self, arguments: &str) -> String {
        ask(&self.writer(), ANNA, ANNA, DEVICE_SET, arguments)
    }
}

fn device_set_answer(account: AccountId, updated: &str, not_updated: &str) -> String {
    let account = account.to_text();
    format!(
        r#"["{DEVICE_SET}",{{"accountId":"{account}","updated":{{{updated}}},"notUpdated":{{{not_updated}}}}},"c0"]"#
    )
}

#[test]
fn inv_11_device_set_changes_only_rows_in_the_callers_account() {
    let f = DeviceFixture::new();
    let own = DeviceId(ANNA.0).to_text();
    let foreign = DeviceId(BEN.0).to_text();
    let account_only = DeviceId([3; 16]).to_text();
    let index_only = DeviceId([4; 16]).to_text();
    let revoked = DeviceId([5; 16]).to_text();
    f.inner.account_sql(
        ANNA,
        &format!(
            "INSERT INTO device(id,pubkey,name_enc,created) VALUES
             (x'{account_only}',zeroblob(32),x'01',0), (x'{revoked}',zeroblob(32),NULL,0);"
        ),
    );
    f.system_sql(&format!(
        "INSERT INTO device_index(device_id,account_uuid,revoked) VALUES
         (x'{index_only}',x'{own}',0), (x'{revoked}',x'{own}',1);"
    ));
    f.inner
        .handle(BEN)
        .rename_device(BEN.0, Some(b"other"))
        .unwrap();
    let mixed = format!(
        r#","update":{{"{own}":{{"encName":"AQID"}},"{foreign}":{{"encName":"AQID"}},"{account_only}":{{}},"{index_only}":{{}},"{revoked}":{{"encName":"BA"}}}}"#
    );
    let missing = r#"{"type":"notFound"}"#;
    assert_eq!(
        f.set(&mixed),
        device_set_answer(
            ANNA,
            &format!(r#""{own}":null,"{account_only}":null,"{revoked}":null"#),
            &format!(r#""{foreign}":{missing},"{index_only}":{missing}"#)
        )
    );
    let names = f.inner.handle(ANNA).devices().unwrap();
    assert_eq!(
        names
            .into_iter()
            .map(|device| device.name_enc)
            .collect::<Vec<_>>(),
        [Some(vec![1, 2, 3]), Some(vec![1]), Some(vec![4])]
    );
    let mut foreign_rows = f.inner.handle(BEN).devices().unwrap();
    assert_eq!(foreign_rows.len(), 1);
    assert_eq!(
        foreign_rows.pop().unwrap().name_enc.as_deref(),
        Some(&b"other"[..])
    );

    let clear = format!(r#","update":{{"{own}":{{"encName":null}}}}"#);
    assert_eq!(
        f.set(&clear),
        device_set_answer(ANNA, &format!(r#""{own}":null"#), "")
    );
    assert!(
        f.inner.handle(ANNA).devices().unwrap()[0]
            .name_enc
            .is_none()
    );
    for target in [BEN, AccountId([0x99; 16])] {
        assert_eq!(
            ask(&f.writer(), ANNA, target, DEVICE_SET, &mixed),
            failure("forbidden")
        );
    }
}

#[test]
fn inv_4_device_set_rechecks_standing_before_parsing_or_writing() {
    let f = DeviceFixture::new();
    let id = DeviceId(ANNA.0).to_text();
    let update = format!(r#","update":{{"{id}":{{"encName":"AQ"}}}}"#);
    assert_eq!(f.set(r#","update":null"#), failure("invalidArguments"));
    assert_eq!(
        ask(&f.methods(), ANNA, ANNA, DEVICE_SET, &update),
        failure("unknownMethod")
    );
    f.system_sql(&format!(
        "UPDATE device_index SET revoked=1 WHERE device_id=x'{id}';"
    ));
    assert_eq!(f.set(&update), failure("forbidden"));
    assert_eq!(f.set(r#","update":null"#), failure("forbidden"));
    assert!(
        f.inner.handle(ANNA).devices().unwrap()[0]
            .name_enc
            .is_none()
    );
}

#[test]
fn device_set_bounds_the_answer_and_refuses_a_malformed_patch() {
    let f = DeviceFixture::new();
    let id = DeviceId(ANNA.0).to_text();
    assert_eq!(f.set(r#","update":{}"#), device_set_answer(ANNA, "", ""));
    for patch in [r#"{"encName":""}"#, r#"{"revoked":true}"#] {
        let arguments = format!(r#","update":{{"{id}":{patch}}}"#);
        assert_eq!(f.set(&arguments), failure("invalidArguments"));
    }
    let mut rows = Vec::new();
    let mut patches = Vec::new();
    for n in 0..=255 {
        let id = DeviceId([n; 16]);
        if n < 128 && id.0 != ANNA.0 {
            rows.push(format!("(x'{}',zeroblob(32),0)", id.to_text()));
        }
        patches.push(format!(r#""{}":{{}}"#, id.to_text()));
    }
    f.inner.account_sql(
        ANNA,
        &format!(
            "INSERT INTO device(id,pubkey,created) VALUES {};",
            rows.join(",")
        ),
    );
    let response = f.set(&format!(r#","update":{{{}}}"#, patches.join(",")));
    let body = response
        .strip_prefix(r#"["Device/set","#)
        .and_then(|tail| tail.strip_suffix(r#","c0"]"#))
        .unwrap();
    assert!(body.len() < 32_768);
    let mut budget = Budget {
        bytes: 32_768,
        items: 4096,
        depth: 6,
    };
    let answer: inkfold_wire::DeviceSetAnswer =
        inkfold_wire::read(body.as_bytes(), &mut budget).unwrap();
    assert_eq!(answer.updated.len(), 128);
    assert_eq!(answer.not_updated.len(), 128);
    patches[0] = format!(r#""{}":{{"encName":"AQ"}}"#, DeviceId([0; 16]).to_text());
    patches.push(r#""00000000000000000000000000000001":{}"#.to_owned());
    assert_eq!(
        f.set(&format!(r#","update":{{{}}}"#, patches.join(","))),
        failure("requestTooLarge")
    );
    assert!(
        f.inner
            .handle(ANNA)
            .devices()
            .unwrap()
            .iter()
            .all(|row| row.name_enc.is_none())
    );
}

const DEVICE_REVOKE: &str = "Device/revoke";

#[derive(Debug, PartialEq, Eq)]
enum RevokeEvent {
    Evict([u8; 16], Vec<[u8; 16]>),
    Forget([u8; 16]),
}

type RevokeEvents = Arc<std::sync::Mutex<Vec<RevokeEvent>>>;
type RevokeMethods = StoreMethods<SystemStanding, Checked>;

impl DeviceFixture {
    fn revoke_methods(
        &self,
        auth: &crate::logins::fake::Fake,
        locks: Arc<crate::account_locks::AccountLocks>,
        events: &RevokeEvents,
    ) -> RevokeMethods {
        let registry = inkfold_obs::Registry::default();
        let logins = crate::logins::Logins::new(
            crate::logins::Settings {
                socket: auth.socket.clone(),
                uid: rustix::process::getuid().as_raw(),
                pool: crate::logins::Settings::START,
            },
            &registry,
        )
        .unwrap();
        let system = Arc::clone(&self.inner.system);
        let database = Arc::clone(&system);
        let evictions = Arc::clone(events);
        let forgotten = Arc::clone(events);
        self.writer()
            .with_device_revoke_for_test(revocation::Revoke {
                locks,
                system,
                logins,
                evict: Arc::new(move |account, ids| {
                    for id in ids {
                        let row = database.device(system::DeviceId(id.0)).unwrap().unwrap();
                        assert_eq!(row.account.0, account.0);
                        assert!(row.revoked);
                    }
                    evictions.lock().unwrap().push(RevokeEvent::Evict(
                        account.0,
                        ids.iter().map(|id| id.0).collect(),
                    ));
                }),
                forget_push: Arc::new(move |id| {
                    forgotten.lock().unwrap().push(RevokeEvent::Forget(id.0));
                }),
            })
    }

    fn index_device(&self, n: u8, owner: AccountId, revoked: bool) {
        let id = DeviceId([n; 16]).to_text();
        let owner = DeviceId(owner.0).to_text();
        self.system_sql(&format!(
            "INSERT INTO device_index(device_id,account_uuid,revoked) VALUES (x'{id}',x'{owner}',{});",
            i32::from(revoked)
        ));
    }

    fn seed_push(&self, account: AccountId, ids: &[u8]) {
        let ids: Vec<_> = ids.iter().map(|n| [*n; 16]).collect();
        let handle = self.inner.handle(account);
        for id in &ids {
            handle
                .set_push_handle(*id, &inkfold_store::PushHandle::new(&[1; 32]), 0, &ids)
                .unwrap();
        }
    }

    fn is_revoked(&self, n: u8) -> bool {
        self.inner
            .system
            .device(system::DeviceId([n; 16]))
            .unwrap()
            .is_some_and(|row| row.revoked)
    }
}

fn revoke_auth(
    ownership: impl Fn(u8) -> Option<AccountId> + Send + Sync + 'static,
) -> crate::logins::fake::Fake {
    use crate::logins::fake::{Fake, answers};
    use inkfold_evp::{AuthRefusal, AuthToCore, CoreToAuth, Device, Uuid};

    Fake::new(move |question| {
        let CoreToAuth::FindDevice(id) = question else {
            panic!("only the existing device lookup is expected");
        };
        ownership(id.0[0]).map_or_else(
            || answers(&AuthToCore::Refused(AuthRefusal::NotKnown)),
            |owner| {
                answers(&AuthToCore::Device(Device {
                    account: Uuid(owner.0),
                    pubkey: [0; 32],
                }))
            },
        )
    })
}

fn runtime_for_revoke() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn revoke_arguments(ids: &[u8]) -> String {
    let ids: Vec<_> = ids
        .iter()
        .map(|n| format!(r#""{}""#, DeviceId([*n; 16]).to_text()))
        .collect();
    format!(r#","ids":[{}]"#, ids.join(","))
}

fn revoke_request(methods: RevokeMethods, ids: &[u8]) -> String {
    let arguments = revoke_arguments(ids);
    runtime_for_revoke().block_on(async {
        tokio::task::spawn_blocking(move || ask(&methods, ANNA, ANNA, DEVICE_REVOKE, &arguments))
            .await
            .unwrap()
    })
}

fn revoke_reply(revoked: &[u8], refused: &[(u8, &str)]) -> String {
    let account = ANNA.to_text();
    let revoked = revoke_arguments(revoked)
        .trim_start_matches(r#","ids":"#)
        .to_owned();
    let refused: Vec<_> = refused
        .iter()
        .map(|&(n, reason)| format!(r#""{}":{{"type":"{reason}"}}"#, DeviceId([n; 16]).to_text()))
        .collect();
    format!(
        r#"["{DEVICE_REVOKE}",{{"accountId":"{account}","revoked":{revoked},"notRevoked":{{{}}}}},"c0"]"#,
        refused.join(",")
    )
}

#[test]
fn inv_11_device_revoke_evicts_only_confirmed_own_candidates() {
    let f = DeviceFixture::new();
    let auth = revoke_auth(|n| match n {
        5 => Some(ANNA),
        6 => Some(BEN),
        _ => None,
    });
    let events = RevokeEvents::default();
    let locks = Arc::new(crate::account_locks::AccountLocks::default());
    f.index_device(3, ANNA, false);
    f.index_device(6, ANNA, false);
    f.index_device(8, ANNA, true);
    let rows: Vec<_> = [2, 4, 6]
        .map(|n| format!("(x'{}',zeroblob(32),0)", DeviceId([n; 16]).to_text()))
        .into();
    f.inner.account_sql(
        ANNA,
        &format!(
            "INSERT INTO device(id,pubkey,created) VALUES {};",
            rows.join(",")
        ),
    );
    f.seed_push(ANNA, &[3, 4, 5, 6, 8]);
    f.seed_push(BEN, &[2]);
    let methods = f.revoke_methods(&auth, Arc::clone(&locks), &events);
    for target in [BEN, AccountId([0xff; 16])] {
        assert_eq!(
            ask(
                &methods,
                ANNA,
                target,
                DEVICE_REVOKE,
                &revoke_arguments(&[3])
            ),
            failure("forbidden")
        );
    }
    assert_eq!(auth.seen.questions.load(Ordering::Relaxed), 0);
    let response = revoke_request(methods, &[5, 3, 2, 4, 5, 6, 7, 8]);
    let confirmed = [5, 3, 4, 8];
    assert_eq!(
        response,
        revoke_reply(
            &confirmed,
            &[(2, "notFound"), (6, "notFound"), (7, "notFound")]
        )
    );
    let expected = std::iter::once(RevokeEvent::Evict(
        ANNA.0,
        confirmed.map(|n| [n; 16]).into(),
    ))
    .chain(confirmed.map(|n| RevokeEvent::Forget([n; 16])))
    .collect::<Vec<_>>();
    assert_eq!(*events.lock().unwrap(), expected);
    let handle = f.inner.handle(ANNA);
    for n in confirmed {
        assert!(handle.push_handle([n; 16]).unwrap().is_none());
    }
    assert!(handle.push_handle([6; 16]).unwrap().is_some());
    assert!(f.inner.handle(BEN).push_handle([2; 16]).unwrap().is_some());
    assert!(!f.is_revoked(2) && !f.is_revoked(6));
    assert!(
        f.inner
            .system
            .device(system::DeviceId([7; 16]))
            .unwrap()
            .is_none()
    );

    events.lock().unwrap().clear();
    let methods = f.revoke_methods(&auth, locks, &events);
    assert_eq!(revoke_request(methods, &[4, 4]), revoke_reply(&[4], &[]));
    assert_eq!(
        *events.lock().unwrap(),
        [
            RevokeEvent::Evict(ANNA.0, vec![[4; 16]]),
            RevokeEvent::Forget([4; 16])
        ]
    );
}

#[test]
fn inv_4_device_revoke_checks_caller_inside_an_all_foreign_transaction() {
    let f = DeviceFixture::new();
    let system = f.inner.data.join("system.db");
    let id = DeviceId(ANNA.0).to_text();
    let auth = revoke_auth(move |_| {
        open_database(&system)
            .unwrap()
            .execute_batch(&format!(
                "UPDATE account SET state='suspended' WHERE uuid=x'{id}';"
            ))
            .unwrap();
        Some(BEN)
    });
    let events = RevokeEvents::default();
    let methods = f.revoke_methods(&auth, Arc::default(), &events);
    assert_eq!(revoke_request(methods, &[2]), failure("forbidden"));
    assert_eq!(*events.lock().unwrap(), []);
}

#[test]
fn device_revoke_keeps_the_last_app_and_checks_the_raw_limits() {
    let f = DeviceFixture::new();
    let auth = revoke_auth(|_| None);
    let events = RevokeEvents::default();
    let locks = Arc::new(crate::account_locks::AccountLocks::default());
    assert_eq!(
        ask(
            &f.methods(),
            ANNA,
            ANNA,
            DEVICE_REVOKE,
            &revoke_arguments(&[1])
        ),
        failure("unknownMethod")
    );
    for (ids, error) in [
        (vec![], "invalidArguments"),
        (vec![1; 17], "invalidArguments"),
        (vec![1; 257], "requestTooLarge"),
    ] {
        let methods = f.revoke_methods(&auth, Arc::clone(&locks), &events);
        assert_eq!(revoke_request(methods, &ids), failure(error));
    }
    assert_eq!(auth.seen.questions.load(Ordering::Relaxed), 0);

    let methods = f.revoke_methods(&auth, Arc::clone(&locks), &events);
    assert_eq!(
        revoke_request(methods, &[1]),
        revoke_reply(&[], &[(1, "forbidden")])
    );
    assert!(!f.is_revoked(1));
    assert_eq!(*events.lock().unwrap(), []);

    let mut ids = [1; 16];
    ids[1..].copy_from_slice(&(8..23).collect::<Vec<_>>());
    let methods = f.revoke_methods(&auth, locks, &events);
    let actual = revoke_request(methods, &ids);
    let mut refused = ids.map(|id| (id, "notFound"));
    refused[0].1 = "forbidden";
    assert_eq!(actual, revoke_reply(&[], &refused));
    let body = actual
        .strip_prefix(r#"["Device/revoke","#)
        .unwrap()
        .strip_suffix(r#","c0"]"#)
        .unwrap();
    assert_eq!(body.len(), 961);
}

#[test]
fn device_revoke_failed_system_commit_delivers_no_eviction() {
    let f = DeviceFixture::new();
    f.index_device(3, ANNA, false);
    f.seed_push(ANNA, &[3]);
    f.system_sql(
        "CREATE TABLE failed_revoke(id BLOB REFERENCES device_index(device_id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER make_commit_fail AFTER UPDATE OF revoked ON device_index
         BEGIN INSERT INTO failed_revoke VALUES (zeroblob(16)); END;",
    );
    let auth = revoke_auth(|_| None);
    let events = RevokeEvents::default();
    let methods = f.revoke_methods(&auth, Arc::default(), &events);
    assert_eq!(revoke_request(methods, &[3]), failure("serverFail"));
    assert!(!f.is_revoked(3));
    assert_eq!(*events.lock().unwrap(), []);
    assert!(f.inner.handle(ANNA).push_handle([3; 16]).unwrap().is_some());
}

#[test]
fn inv_4_device_revoke_self_still_blocks_next_call_after_push_cleanup_failure() {
    let f = DeviceFixture::new();
    f.index_device(3, ANNA, false);
    f.index_device(4, ANNA, false);
    f.seed_push(ANNA, &[1, 3]);
    let device = DeviceId(ANNA.0).to_text();
    f.inner.account_sql(
        ANNA,
        &format!(
            "CREATE TRIGGER refuse_first_push_delete BEFORE DELETE ON push_handle
             WHEN OLD.device_id=x'{device}' BEGIN SELECT RAISE(ABORT, 'disposable failure'); END;"
        ),
    );
    let auth = revoke_auth(|_| None);
    let events = RevokeEvents::default();
    let methods = f.revoke_methods(&auth, Arc::default(), &events);
    let account = ANNA.to_text();
    let ids = revoke_arguments(&[1, 3]);
    let calls = format!(
        r#"["Device/revoke",{{"accountId":"{account}"{ids}}},"c0"],["Device/set",{{"accountId":"{account}","update":null}},"c1"]"#
    );
    let response = runtime_for_revoke().block_on(async {
        tokio::task::spawn_blocking(move || request_calls(&methods, ANNA, &calls))
            .await
            .unwrap()
    });
    assert_eq!(
        entry(&response),
        format!(
            r#"{},["error",{{"type":"forbidden"}},"c1"]"#,
            failure("serverFail")
        )
    );
    assert!(f.is_revoked(1) && f.is_revoked(3) && !f.is_revoked(4));
    assert_eq!(
        *events.lock().unwrap(),
        [
            RevokeEvent::Evict(ANNA.0, vec![[1; 16], [3; 16]]),
            RevokeEvent::Forget([1; 16]),
            RevokeEvent::Forget([3; 16]),
        ]
    );
    let handle = f.inner.handle(ANNA);
    assert!(handle.push_handle([1; 16]).unwrap().is_some());
    assert!(handle.push_handle([3; 16]).unwrap().is_none());
}

#[test]
fn device_revoke_serialization_refusal_rolls_back_and_returns_no_confirmation() {
    let f = DeviceFixture::new();
    f.index_device(3, ANNA, false);
    let scope = MemberScope::new(
        &f.inner.system,
        system::AccountId(ANNA.0),
        system::DeviceId(ANNA.0),
    );
    let wanted = DeviceId([3; 16]);
    let refused = revocation::commit(
        &scope,
        ANNA,
        &[wanted],
        &std::collections::BTreeSet::new(),
        &[system::DeviceId(wanted.0)],
        &[],
        |_| None,
    );
    assert_eq!(refused.err(), Some(MethodErrorType::ServerFail));
    assert!(!f.is_revoked(3));
}

#[test]
fn device_revoke_stops_before_a_write_if_auth_ownership_is_unavailable() {
    let f = DeviceFixture::new();
    f.index_device(3, ANNA, false);
    let auth = revoke_auth(|_| None);
    fs::remove_file(&auth.socket).unwrap();
    let events = RevokeEvents::default();
    let methods = f.revoke_methods(&auth, Arc::default(), &events);
    assert_eq!(revoke_request(methods, &[3]), failure("serverUnavailable"));
    assert!(!f.is_revoked(3));
    assert_eq!(*events.lock().unwrap(), []);
}

#[test]
fn inv_4_device_revoke_holds_shared_lock_and_evicts_after_waiter_is_dropped() {
    use std::sync::Mutex;
    use std::sync::mpsc::channel;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    struct LockedStanding {
        system: SystemStanding,
        locks: Arc<crate::account_locks::AccountLocks>,
    }

    impl Standing for LockedStanding {
        fn stands(&self, device: DeviceId, account: AccountId) -> Result<bool, NotKnown> {
            let runtime = tokio::runtime::Handle::current();
            // The shared guard is held by this call. No other request is running.
            let lock =
                runtime.block_on(async { timeout(Duration::ZERO, self.locks.lock(account)).await });
            assert!(lock.is_err());
            self.system.stands(device, account)
        }
    }

    let f = DeviceFixture::new();
    f.index_device(3, ANNA, false);
    let soon = Duration::from_secs(5);
    let (asked, seen) = oneshot::channel();
    let (resume, paused) = channel();
    let asked = Mutex::new(Some(asked));
    let paused = Mutex::new(paused);
    let auth = revoke_auth(move |_| {
        asked.lock().unwrap().take().unwrap().send(()).unwrap();
        paused.lock().unwrap().recv_timeout(soon).unwrap();
        None
    });
    let events = RevokeEvents::default();
    let locks = Arc::new(crate::account_locks::AccountLocks::default());
    let mut fixture_methods = f.revoke_methods(&auth, Arc::clone(&locks), &events);
    let revoke = Arc::try_unwrap(fixture_methods.revoke_for_test.take().unwrap())
        .ok()
        .unwrap();
    let methods = StoreMethods::new(
        Arc::clone(&f.inner.store),
        Arc::new(LockedStanding {
            system: SystemStanding(Arc::clone(&f.inner.system)),
            locks: Arc::clone(&locks),
        }),
        HANDLERS,
    )
    .with_device_revoke_for_test(revoke);

    runtime_for_revoke().block_on(async {
        let waiter = tokio::spawn(async move {
            tokio::task::spawn_blocking(move || {
                ask(&methods, ANNA, ANNA, DEVICE_REVOKE, &revoke_arguments(&[3]))
            })
            .await
        });
        timeout(soon, seen).await.unwrap().unwrap();
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        resume.send(()).unwrap();
        // Once the durable work releases the shared lock, eviction is already done.
        let _guard = timeout(soon, locks.lock(ANNA)).await.unwrap();
        assert!(f.is_revoked(3));
        assert_eq!(
            *events.lock().unwrap(),
            [
                RevokeEvent::Evict(ANNA.0, vec![[3; 16]]),
                RevokeEvent::Forget([3; 16])
            ]
        );
    });
}
