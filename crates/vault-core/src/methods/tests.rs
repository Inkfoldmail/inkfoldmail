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
    methods: &TestMethods,
    member: AccountId,
    target: AccountId,
    method: &str,
    more: &str,
) -> String {
    let target = target.to_text();
    let body = format!(
        r#"{{"using":["{CORE}","{CRYPTO}"],"methodCalls":[["{method}",{{"accountId":"{target}"{more}}},"c0"]]}}"#
    );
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
        &mut methods.of(Checked(member)),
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
    methods: &TestMethods,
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
