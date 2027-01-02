use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use std::{env, fs};

use inkfold_jmap::{Caller, DeviceStanding, HANDLERS, serve};
use inkfold_wire::{AccountQueryAnswer, Budget, Call, FixedBytes, InviteSetAnswer, read};

use super::*;
use crate::callers::tests::fixture::{OWNER, OWNERS_PHONE, plain_store, system_db};
use crate::http::api::{Member, Methods};
use crate::methods::{NotKnown, Standing, StoreMethods};

const ADMIN: &str = "urn:x-inkfoldmail:admin";
const NOW: u64 = 1_800_000_000;

struct Checked(Role);

impl Member for Checked {
    fn account(&self) -> AccountId {
        AccountId(OWNER)
    }

    fn role(&self) -> Role {
        self.0
    }

    fn device(&self) -> DeviceId {
        DeviceId(OWNERS_PHONE)
    }
}

struct Lookup {
    result: Mutex<Option<bool>>,
    attempts: AtomicUsize,
}

impl Standing for Lookup {
    fn stands(&self, device: DeviceId, actor: AccountId) -> Result<bool, NotKnown> {
        assert_eq!(device, DeviceId(OWNERS_PHONE));
        assert_eq!(actor, AccountId(OWNER));
        self.attempts.fetch_add(1, Ordering::Relaxed);
        self.result.lock().unwrap().ok_or(NotKnown)
    }
}

struct Fixture {
    data: PathBuf,
    standing: Arc<Lookup>,
    methods: StoreMethods<Lookup, Checked>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_wall(|| UNIX_EPOCH + Duration::from_secs(NOW))
    }

    fn with_wall(wall: fn() -> SystemTime) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let data = env::temp_dir().join(format!(
            "admin-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&data).unwrap();
        let standing = Arc::new(Lookup {
            result: Mutex::new(Some(true)),
            attempts: AtomicUsize::new(0),
        });
        let methods = StoreMethods::new(plain_store(&data), Arc::clone(&standing), HANDLERS)
            .with_invites(Administration {
                system: Arc::new(system_db(&data.join("system.db"))),
                data: data.clone(),
                wall,
            });
        Self {
            data,
            standing,
            methods,
        }
    }

    fn rows(&self) -> [u32; 4] {
        inkfold_tenancy::open_database(&self.data.join("system.db"))
            .unwrap()
            .query_row(
                "SELECT (SELECT count(*) FROM account), (SELECT count(*) FROM address), \
                 (SELECT count(*) FROM invite), (SELECT count(*) FROM audit)",
                [],
                |row| Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?]),
            )
            .unwrap()
    }

    fn ask(&self, role: Role, members: &str) -> Call {
        self.ask_method(role, "Invite/set", members)
    }

    fn ask_method(&self, role: Role, method: &str, members: &str) -> Call {
        let checked = Checked(role);
        let body = format!(
            r#"{{"using":["{ADMIN}"],"methodCalls":[["{method}",{{"accountId":"install"{members}}},"x"]]}}"#
        );
        let bytes = serve(
            Caller {
                account: &checked.account().to_text(),
                role: checked.role(),
                device: DeviceStanding::Registered,
            },
            body.as_bytes(),
            &mut budget(),
            &[ADMIN],
            &mut self.methods.of(&checked),
        )
        .unwrap()
        .finish(&FixedBytes([0; 32]))
        .unwrap();
        let body = std::str::from_utf8(&bytes).unwrap();
        let entry = body
            .strip_prefix(r#"{"methodResponses":["#)
            .unwrap()
            .rsplit_once(r#"],"sessionState":"#)
            .unwrap()
            .0;
        read(entry.as_bytes(), &mut budget()).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.data).unwrap();
    }
}

fn budget() -> Budget {
    Budget {
        bytes: 32_768,
        items: 4_096,
        depth: 16,
    }
}

fn error(answer: &Call) -> &str {
    assert_eq!(answer.0, "error");
    answer.1.text("type").unwrap()
}

#[test]
fn role_then_count_then_standing_then_typed_arguments() {
    let f = Fixture::new();
    let list = vec!["0"; 256].join(",");
    let many = format!(r#","create":{{"one":0}},"destroy":[{list}]"#);
    assert_eq!(error(&f.ask(Role::Member, &many)), "forbidden");
    assert_eq!(error(&f.ask(Role::Owner, &many)), "requestTooLarge");
    assert_eq!(f.standing.attempts.load(Ordering::Relaxed), 0);

    let wrong_shape = r#","destroy":true"#;
    *f.standing.result.lock().unwrap() = Some(false);
    assert_eq!(error(&f.ask(Role::Owner, wrong_shape)), "forbidden");
    *f.standing.result.lock().unwrap() = None;
    assert_eq!(error(&f.ask(Role::Owner, wrong_shape)), "serverFail");
    *f.standing.result.lock().unwrap() = Some(true);
    assert_eq!(error(&f.ask(Role::Owner, wrong_shape)), "invalidArguments");
    assert_eq!(f.standing.attempts.load(Ordering::Relaxed), 3);
}

#[test]
fn caps_count_raw_destroy_entries_and_exclude_update() {
    let f = Fixture::new();
    let id = AccountId([0x39; 16]).to_text();
    let entry = format!(r#""{id}""#);
    let repeated = vec![entry; 256].join(",");
    let Call(name, args, _) = f.ask(Role::Owner, &format!(r#","destroy":[{repeated}]"#));
    assert_eq!(name, "Invite/set");
    let answer: InviteSetAnswer = args.into_type().unwrap();
    assert_eq!(answer.not_destroyed.len(), 1);
    assert!(answer.not_destroyed.contains_key(&AccountId([0x39; 16])));
    let update = format!(r#","update":[{repeated},0]"#);
    assert_eq!(error(&f.ask(Role::Owner, &update)), "invalidArguments");
}

#[test]
fn invite_uses_the_injected_clock_and_existing_lifetime() {
    let f = Fixture::new();
    for (number, lifetime) in [(0x31, 1), (0x32, 86_400), (0x33, 0), (0x34, 86_401)] {
        let before = f.rows();
        let response = f.ask(Role::Owner, &create(number, lifetime));
        if (1..=86_400).contains(&lifetime) {
            assert_eq!(response.0, "Invite/set");
            let answer: InviteSetAnswer = response.1.into_type().unwrap();
            assert_eq!(
                answer.created.values().next().unwrap().expires.get(),
                NOW + lifetime
            );
        } else {
            assert_eq!(error(&response), "invalidArguments");
            assert_eq!(f.rows(), before);
        }
    }
}

#[test]
fn a_clock_before_the_epoch_refuses_to_create_an_invite() {
    let f = Fixture::with_wall(|| UNIX_EPOCH - Duration::from_secs(1));
    let before = f.rows();
    assert_eq!(error(&f.ask(Role::Owner, &create(0x39, 120))), "serverFail");
    assert_eq!(f.rows(), before);
}

fn create(number: u8, lifetime: u64) -> String {
    let id = AccountId([number; 16]).to_text();
    let key = inkfold_wire::Bytes(vec![number; 32]).to_text();
    format!(
        r#","create":{{"x":{{"accountUuid":"{id}","inviteKey":"{key}","login":"i{number}@example.org","role":"member","quotaBytes":1,"outboundPerDay":1,"expiresIn":{lifetime}}}}}"#
    )
}

#[test]
fn account_query_uses_the_current_role_and_needs_no_wall_clock() {
    let f = Fixture::with_wall(|| panic!("query must not read the wall clock"));
    inkfold_tenancy::open_database(&f.data.join("system.db"))
        .unwrap()
        .execute_batch(
            "UPDATE account SET role='owner' WHERE login='a@example.org'; \
             UPDATE account SET role='member' WHERE login='o@example.org'",
        )
        .unwrap();
    let before = f.rows();
    let Call(name, args, _) = f.ask_method(Role::Owner, "Account/query", "");
    assert_eq!(name, "Account/query");
    let answer: AccountQueryAnswer = args.into_type().unwrap();
    assert_eq!(answer.ids, [AccountId(OWNER)]);
    assert_eq!(answer.total.get(), 1);
    assert_eq!(f.rows(), before);
    assert_eq!(f.standing.attempts.load(Ordering::Relaxed), 0);
}
