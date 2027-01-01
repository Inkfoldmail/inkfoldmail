//! Every database here is a real file below `target`, made and filled by the public calls of `inkfold-tenancy`
//! that the product uses. No statement of SQL: so there is no row of `domain`, and no account that is being
//! offboarded or is deleted.

use std::fs;
use std::path::PathBuf;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use inkfold_tenancy::system::{
    Account, AccountId, AccountState, Chain, DeviceId, Domain, DomainState, Founding, InviteScope,
    Joining, Lifetime, NewInvite, ReusedDevice, Role, SystemDb,
};
use inkfold_wire::{Budget, Call, FixedBytes, MethodError, Response, read, write};
use proptest::prelude::*;

use super::*;
use crate::table::{Reach, Refusal as Judged, judge, reaches};

const NOW: i64 = 1_798_000_000;
const QUOTA: i64 = 10_737_418_240;

#[derive(Clone, Copy)]
struct Person {
    /// The first byte of the id; the others count up from it.
    first: u8,
    login: &'static str,
    role: Role,
}

impl Person {
    fn id(self) -> AccountId {
        let mut next = self.first;
        AccountId([(); 16].map(|()| {
            let byte = next;
            next += 1;
            byte
        }))
    }

    fn device(self) -> DeviceId {
        DeviceId([self.first + 1; 16])
    }

    fn text(self) -> String {
        String::from_utf8(write(&wire::AccountId(self.id().0)).unwrap())
            .unwrap()
            .trim_matches('"')
            .to_owned()
    }
}

const fn person(first: u8, login: &'static str, role: Role) -> Person {
    Person { first, login, role }
}

const ANNA: Person = person(0x00, "a@example.org", Role::Owner);
const BEN: Person = person(0x10, "b@example.org", Role::Member);
const CARA: Person = person(0x20, "cara@example.org", Role::Admin);
const DORA: Person = person(0x30, "dora@example.org", Role::Owner);
const EDDA: Person = person(0x40, "edda@example.org", Role::Admin);
const FRED: Person = person(0x50, "fred@example.org", Role::Member);
const NOBODY: Person = person(0x90, "nobody@example.org", Role::Member);
/// Invited and never joined.
const GINA: Person = person(0x60, "gina@example.org", Role::Member);

const EVERYBODY: [Person; 6] = [ANNA, BEN, CARA, DORA, EDDA, FRED];

/// A directory of its own for one test, removed at the end.
struct Vault {
    db: SystemDb,
    dir: PathBuf,
}

impl Drop for Vault {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).ok();
    }
}

fn invite(who: Person) -> NewInvite {
    NewInvite {
        account: who.id(),
        has_folder: false,
        key: [who.first; 32],
        login: who.login.to_owned(),
        role: who.role,
        quota: QuotaLimit::new(QUOTA).unwrap(),
        outbound_per_day: QuotaLimit::new(100).unwrap(),
        lifetime: Lifetime::new(3600).unwrap(),
    }
}

fn join(db: &SystemDb, who: Person) {
    let joining = Joining::new(db, who.id());
    joining
        .first_device(who.device(), &[1; 32], &[who.first; 32], NOW)
        .unwrap()
        .unwrap();
    joining.activate(NOW).unwrap().unwrap();
}

/// `system.db` with these people, the first of whom is the owner who founded it and invited the others.
fn vault(people: &[Person], invited: &[Person]) -> Vault {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let exe = std::env::current_exe().unwrap();
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("{}-{next}", std::process::id());
    let dir = exe.parent().unwrap().join("admin-tests").join(name);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("system.db");
    let (first, others) = people.split_first().unwrap();
    let founding = Founding::create(&path, NOW).unwrap();
    // A fixed test key of 32 zero bytes: this crate has no `zeroize` to name its type.
    founding
        .found(
            &<_>::default(),
            &["example.org".to_owned()],
            &invite(*first),
            NOW,
        )
        .unwrap()
        .unwrap();
    drop(founding);
    let db = SystemDb::open(&path).unwrap();
    join(&db, *first);
    let scope = InviteScope::new(&db, first.id(), first.device());
    for who in others.iter().chain(invited) {
        scope
            .set_invites(&[invite(*who)], &[], NOW, |made, _| made[0].is_ok())
            .unwrap();
    }
    for who in others {
        join(&db, *who);
    }
    Vault { db, dir }
}

fn everybody() -> Vault {
    vault(&EVERYBODY, &[GINA])
}

impl Vault {
    /// The bytes of the database and of its log. The `-shm` is left out: each reader changes it.
    fn bytes(&self) -> Vec<Option<Vec<u8>>> {
        ["system.db", "system.db-wal"]
            .map(|file| fs::read(self.dir.join(file)).ok())
            .into()
    }

    fn unchanged(&self, before: &[Option<Vec<u8>>]) {
        assert!(self.bytes() == before, "a file changed");
    }

    fn account(&self, who: Person) -> Account {
        let scope = AdminScope::new(&self.db, ANNA.id(), ANNA.device());
        scope.accounts(&[who.id()]).unwrap().remove(0)
    }
}

/// The store: it answers what the test says, and counts.
struct Store(Applied, u32);

impl Limits for Store {
    fn set(&mut self, _: tenancy::AccountId, _: &Order) -> Applied {
        self.1 += 1;
        self.0
    }
}

fn budget() -> Budget {
    Budget {
        bytes: 1 << 16,
        items: 1 << 12,
        depth: 16,
    }
}

/// The invocation that answers `request`, as `vault-core` will run it: the role of the caller at the door,
/// then `judge`, then the handler.
fn run(vault: &Vault, who: Person, store: &mut Store, patience: Duration, request: &str) -> String {
    let Call(name, arguments, id) = read(request.as_bytes(), &mut budget()).unwrap();
    let objects = arguments.count("ids") + arguments.count("update");
    let scope = AdminScope::new(&vault.db, who.id(), who.device());
    let answer = match judge(who.role, &name, objects) {
        Ok(allowed) => handle_within(patience, &allowed, &scope, store, NOW, arguments),
        Err(Judged::RoleTooLow) => Err(MethodErrorType::Forbidden),
        Err(Judged::TooManyObjects) => Err(MethodErrorType::RequestTooLarge),
        Err(Judged::UnknownMethod | Judged::NoRow) => Err(MethodErrorType::UnknownMethod),
    };
    let mut response = Response::default();
    match answer {
        Ok(answer) => response.push(&name, &answer, &id),
        Err(kind) => response.push("error", &Answer::of(&MethodError { kind }).unwrap(), &id),
    }
    .unwrap();
    let body = String::from_utf8(response.finish(&FixedBytes([0; 32])).unwrap()).unwrap();
    let start = r#"{"methodResponses":["#.len();
    body[start..body.find(r#"],"sessionState""#).unwrap()].to_owned()
}

fn call(vault: &Vault, who: Person, request: &str) -> String {
    let mut store = Store(Applied::Done, 0);
    run(vault, who, &mut store, PATIENCE, request)
}

/// A request for `method` with these members beside `accountId`.
fn request(method: &str, members: &str) -> String {
    format!(r#"["{method}",{{"accountId":"install"{members}}},"c"]"#)
}

fn set(who: Person, patch: &str) -> String {
    request(
        "Account/set",
        &format!(r#","update":{{"{}":{patch}}}"#, who.text()),
    )
}

fn get(who: Person) -> String {
    request("Account/get", &format!(r#","ids":["{}"]"#, who.text()))
}

fn error(kind: &str) -> String {
    format!(r#"["error",{{"type":"{kind}"}},"c"]"#)
}

fn updated(who: Person) -> String {
    let id = who.text();
    format!(
        r#"["Account/set",{{"accountId":"install","updated":{{"{id}":null}},"notUpdated":{{}}}},"c"]"#
    )
}

fn not_updated(who: Person, error: &str) -> String {
    let id = who.text();
    format!(
        r#"["Account/set",{{"accountId":"install","updated":{{}},"notUpdated":{{"{id}":{error}}}}},"c"]"#
    )
}

fn invalid(who: Person, property: &str) -> String {
    let error = format!(r#"{{"type":"invalidProperties","properties":["{property}"]}}"#);
    not_updated(who, &error)
}

/// The examples of SCR-073, change 3, as one story, byte for byte.
#[test]
fn the_examples_of_scr_073() {
    let vault = vault(&[ANNA, BEN], &[]);
    let answered = call(
        &vault,
        ANNA,
        r#"["Account/set",{"accountId":"install","update":{"10111213-1415-1617-1819-1a1b1c1d1e1f":{"state":"suspended"}}},"a0"]"#,
    );
    assert_eq!(
        answered,
        r#"["Account/set",{"accountId":"install","updated":{"10111213-1415-1617-1819-1a1b1c1d1e1f":null},"notUpdated":{}},"a0"]"#
    );
    let all = call(
        &vault,
        ANNA,
        r#"["Account/get",{"accountId":"install","ids":null,"properties":["login","role","state","quotaBytes","quotaPending"]},"a1"]"#,
    );
    assert_eq!(
        all,
        r#"["Account/get",{"accountId":"install","list":[{"id":"00010203-0405-0607-0809-0a0b0c0d0e0f","login":"a@example.org","role":"owner","state":"active","quotaBytes":10737418240,"quotaPending":null},{"id":"10111213-1415-1617-1819-1a1b1c1d1e1f","login":"b@example.org","role":"member","state":"suspended","quotaBytes":10737418240,"quotaPending":null}],"notFound":[]},"a1"]"#
    );
    let one = call(
        &vault,
        ANNA,
        r#"["Account/get",{"accountId":"install","ids":["10111213-1415-1617-1819-1a1b1c1d1e1f"],"properties":["login","role","state","quotaBytes","quotaPending"]},"a1"]"#,
    );
    assert_eq!(
        one,
        r#"["Account/get",{"accountId":"install","list":[{"id":"10111213-1415-1617-1819-1a1b1c1d1e1f","login":"b@example.org","role":"member","state":"suspended","quotaBytes":10737418240,"quotaPending":null}],"notFound":[]},"a1"]"#
    );
    let log = call(
        &vault,
        ANNA,
        r#"["AuditLog/query",{"accountId":"install","before":null,"limit":1},"a3"]"#,
    );
    assert_eq!(
        log,
        r#"["AuditLog/query",{"accountId":"install","list":[{"seq":4,"at":1798000000,"actor":"00010203-0405-0607-0809-0a0b0c0d0e0f","action":"accountSuspended","account":"10111213-1415-1617-1819-1a1b1c1d1e1f","role":null,"quotaBytes":null,"domain":null}],"hasMore":true},"a3"]"#
    );
    let offboarded = call(
        &vault,
        ANNA,
        r#"["Account/offboard",{"accountId":"install","ids":["10111213-1415-1617-1819-1a1b1c1d1e1f"]},"a2"]"#,
    );
    assert_eq!(
        offboarded,
        r#"["Account/offboard",{"accountId":"install","offboarded":["10111213-1415-1617-1819-1a1b1c1d1e1f"],"notOffboarded":{}},"a2"]"#
    );
}

fn device_text(who: Person) -> String {
    String::from_utf8(write(&wire::DeviceId(who.device().0)).unwrap())
        .unwrap()
        .trim_matches('"')
        .to_owned()
}

/// The answer of `Account/offboard` or `Device/revoke` for one id that was done or not.
fn one_of(method: &str, id: &str, refused: Option<&str>) -> String {
    let (done, not_done) = if method == "Account/offboard" {
        ("offboarded", "notOffboarded")
    } else {
        ("revoked", "notRevoked")
    };
    let (list, map) = match refused {
        None => (format!(r#""{id}""#), String::new()),
        Some(error) => (String::new(), format!(r#""{id}":{error}"#)),
    };
    format!(
        r#"["{method}",{{"accountId":"install","{done}":[{list}],"{not_done}":{{{map}}}}},"c"]"#
    )
}

/// SCR-073, change 2: the same reach as `Account/set`. A device out of reach is answered as one that nobody has.
#[test]
fn inv_11_each_caller_and_each_target_of_revoke_and_offboard() {
    for (who, targets) in REACH {
        for (target, outcome) in targets {
            let ids = |id: &str| format!(r#","ids":["{id}"]"#);
            let not_found = r#"{"type":"notFound"}"#;
            for method in ["Device/revoke", "Account/offboard"] {
                let vault = everybody();
                let before = vault.bytes();
                let revoke = method == "Device/revoke";
                let id = if revoke {
                    device_text(target)
                } else {
                    target.text()
                };
                let answered = call(&vault, who, &request(method, &ids(&id)));
                let expected = match (who.role, outcome) {
                    (Role::Member, _) => error("forbidden"),
                    (_, Done) => one_of(method, &id, None),
                    (_, Forbidden) if !revoke => {
                        one_of(method, &id, Some(r#"{"type":"forbidden"}"#))
                    }
                    _ => one_of(method, &id, Some(not_found)),
                };
                assert_eq!(answered, expected, "{} {}", who.login, target.login);
                if answered != one_of(method, &id, None) {
                    vault.unchanged(&before);
                }
            }
        }
    }
}

#[test]
fn an_offboarded_account_is_out_and_stays_out() {
    let vault = everybody();
    let ids = format!(r#","ids":["{0}","{0}","{1}"]"#, BEN.text(), GINA.text());
    let answered = call(&vault, ANNA, &request("Account/offboard", &ids));
    let expected = format!(
        r#"["Account/offboard",{{"accountId":"install","offboarded":["{}"],"notOffboarded":{{"{}":{{"type":"invalidProperties","properties":["state"]}}}}}},"c"]"#,
        BEN.text(),
        GINA.text()
    );
    assert_eq!(answered, expected);
    let device = vault.db.device(BEN.device()).unwrap().unwrap();
    assert!(device.revoked);
    assert_eq!(device.state, AccountState::Offboarding);
    let back = call(&vault, ANNA, &set(BEN, r#"{"state":"active"}"#));
    assert_eq!(back, invalid(BEN, "state"));
    let log = call(&vault, ANNA, &request("AuditLog/query", r#","limit":1"#));
    assert!(log.contains(r#""action":"offboardingStarted""#), "{log}");
}

/// SCR-061, section 10, and SCR-073, change 3: an id that is named twice is answered once.
#[test]
fn a_device_named_twice_is_revoked_once() {
    let vault = everybody();
    let ben = device_text(BEN);
    let ids = format!(r#","ids":["{ben}","{ben}"]"#);
    let answered = call(&vault, ANNA, &request("Device/revoke", &ids));
    assert_eq!(answered, one_of("Device/revoke", &ben, None));
}

/// SCR-073, change 3: an account that is offboarded already has its own set error and holds up no other.
#[test]
fn an_account_offboarded_already_does_not_hold_up_the_others() {
    let vault = everybody();
    let ids = format!(r#","ids":["{}"]"#, BEN.text());
    call(&vault, ANNA, &request("Account/offboard", &ids));
    let ids = format!(
        r#","ids":["{}","{}","{}"]"#,
        CARA.text(),
        BEN.text(),
        FRED.text()
    );
    let expected = format!(
        r#"["Account/offboard",{{"accountId":"install","offboarded":["{}","{}"],"notOffboarded":{{"{}":{{"type":"invalidProperties","properties":["state"]}}}}}},"c"]"#,
        CARA.text(),
        FRED.text(),
        BEN.text()
    );
    assert_eq!(
        call(&vault, ANNA, &request("Account/offboard", &ids)),
        expected
    );
}

/// Ruled by the CTO, 2026-12-30: `Account/offboard` is one transaction, so an error answer means that nothing was
/// done. Another owner revokes the caller's device while the call runs: the call is done whole or not at all. In
/// every other round the revocation waits until the first account is seen to be offboarded.
#[test]
fn a_call_to_offboard_is_done_whole_or_not_at_all() {
    const LOGINS: [&str; 14] = [
        "m0@example.org",
        "m1@example.org",
        "m2@example.org",
        "m3@example.org",
        "m4@example.org",
        "m5@example.org",
        "m6@example.org",
        "m7@example.org",
        "m8@example.org",
        "m9@example.org",
        "m10@example.org",
        "m11@example.org",
        "m12@example.org",
        "m13@example.org",
    ];
    let mut first = 0x9e;
    let members = LOGINS.map(|login| {
        first += 2;
        person(first, login, Role::Member)
    });
    let people: Vec<_> = [ANNA, DORA].into_iter().chain(members).collect();
    let ids: Vec<_> = members
        .iter()
        .map(|who| format!(r#""{}""#, who.text()))
        .collect();
    let ids = format!(r#","ids":[{}]"#, ids.join(","));
    for round in 0..40 {
        let vault = vault(&people, &[]);
        let other = SystemDb::open(&vault.dir.join("system.db")).unwrap();
        let start = Barrier::new(2);
        let over = AtomicBool::new(false);
        let answered = std::thread::scope(|threads| {
            threads.spawn(|| {
                start.wait();
                let seen = || other.device(members[0].device()).unwrap().unwrap().revoked;
                while round % 2 == 1 && !seen() && !over.load(Ordering::Relaxed) {
                    std::hint::spin_loop();
                }
                AdminScope::new(&other, DORA.id(), DORA.device())
                    .revoke_devices(&[ANNA.device()], NOW, |found| found[0].is_ok())
                    .unwrap();
            });
            start.wait();
            let answered = call(&vault, ANNA, &request("Account/offboard", &ids));
            over.store(true, Ordering::Relaxed);
            answered
        });
        let scope = AdminScope::new(&vault.db, DORA.id(), DORA.device());
        let offboarded = scope
            .accounts(&members.map(Person::id))
            .unwrap()
            .iter()
            .filter(|account| account.state == AccountState::Offboarding)
            .count();
        let log = scope.log(None, 256, None).unwrap();
        let entries = log
            .list
            .iter()
            .filter(|entry| entry.action == "offboardingStarted")
            .count();
        let done = if answered == error("forbidden") {
            0
        } else {
            assert!(answered.contains(r#""notOffboarded":{}"#), "{answered}");
            members.len()
        };
        assert_eq!(
            (offboarded, entries),
            (done, done),
            "round {round}: {answered}"
        );
        assert!(matches!(vault.db.check_chain(), Ok(Chain::Whole(_))));
    }
}

#[test]
fn accounts_are_read_as_asked() {
    let vault = vault(&[ANNA, BEN], &[GINA]);
    // Asked twice, answered once; an unknown one twice as well; only the named member and the id.
    let ids = [NOBODY, BEN, BEN, NOBODY, ANNA].map(|who| format!(r#""{}""#, who.text()));
    let members = format!(r#","ids":[{}],"properties":["login"]"#, ids.join(","));
    assert_eq!(
        call(&vault, ANNA, &request("Account/get", &members)),
        format!(
            r#"["Account/get",{{"accountId":"install","list":[{{"id":"{}","login":"b@example.org"}},{{"id":"{}","login":"a@example.org"}}],"notFound":["{}"]}},"c"]"#,
            BEN.text(),
            ANNA.text(),
            NOBODY.text()
        )
    );
    // Every member, without `properties`.
    assert_eq!(
        call(&vault, ANNA, &get(GINA)),
        format!(
            r#"["Account/get",{{"accountId":"install","list":[{{"id":"{}","login":"gina@example.org","role":"member","state":"invited","quotaBytes":10737418240,"quotaPending":null,"updated":1798000000}}],"notFound":[]}},"c"]"#,
            GINA.text()
        )
    );
    let page = |members: &str| call(&vault, ANNA, &request("Account/query", members));
    let ids = |position: u64, ids: &[Person]| {
        let ids: Vec<_> = ids
            .iter()
            .map(|who| format!(r#""{}""#, who.text()))
            .collect();
        format!(
            r#"["Account/query",{{"accountId":"install","position":{position},"ids":[{}],"total":3}},"c"]"#,
            ids.join(",")
        )
    };
    assert_eq!(page(""), ids(0, &[ANNA, BEN, GINA]));
    assert_eq!(page(r#","position":1,"limit":1"#), ids(1, &[BEN]));
    // Beyond what 32 bits hold.
    assert_eq!(page(r#","position":4294967296"#), ids(1 << 32, &[]));
    // A member gets the own account, also with `null`.
    let all = request("Account/get", r#","ids":null,"properties":["login"]"#);
    assert_eq!(
        call(&vault, BEN, &all),
        format!(
            r#"["Account/get",{{"accountId":"install","list":[{{"id":"{}","login":"b@example.org"}}],"notFound":[]}},"c"]"#,
            BEN.text()
        )
    );
}

/// The id is asked by the same member in two installs: in one it is another's account, in the other nobody's.
#[test]
fn inv_11_a_member_cannot_tell_another_account_from_none() {
    let with = vault(&[ANNA, BEN, FRED], &[]);
    let without = vault(&[ANNA, BEN], &[]);
    let answered = call(&with, BEN, &get(FRED));
    assert_eq!(answered, call(&without, BEN, &get(FRED)));
    assert!(answered.contains(&format!(r#""list":[],"notFound":["{}"]"#, FRED.text())));
}

#[test]
fn more_than_256_accounts_are_not_listed_in_one_call() {
    let vault = vault(&[ANNA], &[]);
    let scope = InviteScope::new(&vault.db, ANNA.id(), ANNA.device());
    let all = request("Account/get", r#","ids":null,"properties":[]"#);
    for n in 1..=256_u16 {
        let [high, low] = n.to_be_bytes();
        let mut id = [0xee; 16];
        (id[0], id[1]) = (high, low);
        let mut new = invite(NOBODY);
        new.account = AccountId(id);
        new.key[..2].copy_from_slice(&[high, low]);
        new.login = format!("{n}@example.org");
        scope
            .set_invites(&[new], &[], NOW, |made, _| made[0].is_ok())
            .unwrap();
        // Joined, so that no more than 64 invites are unused.
        let joining = Joining::new(&vault.db, AccountId(id));
        let mut device = [0xdd; 16];
        (device[0], device[1]) = (high, low);
        let body = new_body(high, low);
        joining
            .first_device(DeviceId(device), &[1; 32], &body, NOW)
            .unwrap()
            .unwrap();
        if n == 255 {
            assert!(call(&vault, ANNA, &all).starts_with(r#"["Account/get""#));
        }
    }
    assert_eq!(call(&vault, ANNA, &all), error("requestTooLarge"));
}

fn new_body(high: u8, low: u8) -> [u8; 32] {
    let mut body = [0; 32];
    (body[0], body[1]) = (high, low);
    body
}

#[test]
fn a_call_that_does_not_fit_is_refused_whole() {
    let vault = everybody();
    let before = vault.bytes();
    for patch in [
        r#"{"quotaBytes":-1}"#,
        r#"{"quotaBytes":9007199254740992}"#,
        r#"{"quotaBytes":1,"state":"active"}"#,
        r#"{"quotaBytes":null}"#,
        r#"{"state":"offboarding"}"#,
        r#"{"login":"x"}"#,
        "[]",
    ] {
        let answered = call(&vault, ANNA, &set(BEN, patch));
        assert_eq!(answered, error("invalidArguments"), "{patch}");
    }
    for (method, members) in [
        ("Account/get", ""),
        ("Account/get", r#","ids":["x"]"#),
        ("Account/get", r#","ids":null,"properties":["used"]"#),
        ("Account/query", r#","limit":0"#),
        ("Account/query", r#","limit":257"#),
        ("Account/query", r#","position":-1"#),
        ("Account/set", ""),
        ("Account/set", r#","update":{},"create":{}"#),
        ("AuditLog/query", r#","limit":257"#),
        ("Domain/get", r#","ids":["01"]"#),
    ] {
        let answered = call(&vault, ANNA, &request(method, members));
        assert_eq!(answered, error("invalidArguments"), "{method} {members}");
    }
    let seventeen = vec![format!(r#""{}""#, BEN.text()); 17].join(",");
    let seventeen = format!(r#","ids":[{seventeen}]"#);
    let devices = vec![format!(r#""{}""#, device_text(BEN)); 17].join(",");
    let devices = format!(r#","ids":[{devices}]"#);
    for (method, members) in [
        ("Account/offboard", seventeen.as_str()),
        ("Account/offboard", r#","ids":[]"#),
        ("Account/offboard", r#","ids":null"#),
        ("Account/offboard", r##","#ids":{}"##),
        ("Device/revoke", devices.as_str()),
        ("Device/revoke", r#","ids":[]"#),
        ("Device/revoke", r##","#ids":{}"##),
    ] {
        let answered = call(&vault, ANNA, &request(method, members));
        assert_eq!(answered, error("invalidArguments"), "{method} {members}");
    }
    vault.unchanged(&before);
}

/// SCR-073, change 3: `notFound`, `forbidden`, `state`, `role`, `quotaBytes`. Each pair gives the first.
#[test]
fn set_errors_come_in_their_order() {
    let vault = everybody();
    let not_found = r#"{"type":"notFound"}"#;
    let forbidden = r#"{"type":"forbidden"}"#;
    let before = vault.bytes();
    for (who, patch) in [
        (NOBODY, r#"{"state":"suspended"}"#),
        (NOBODY, r#"{"role":"admin"}"#),
        (NOBODY, r#"{"quotaBytes":1}"#),
    ] {
        let answered = call(&vault, CARA, &set(who, patch));
        assert_eq!(answered, not_updated(who, not_found), "{patch}");
    }
    // An invited member: out of reach by the role granted before anything of its state.
    for patch in [
        r#"{"role":"admin","state":"suspended"}"#,
        r#"{"role":"owner"}"#,
    ] {
        let answered = call(&vault, CARA, &set(GINA, patch));
        assert_eq!(answered, not_updated(GINA, forbidden), "{patch}");
    }
    let both = r#"{"role":"admin","state":"suspended"}"#;
    assert_eq!(call(&vault, ANNA, &set(GINA, both)), invalid(GINA, "state"));
    let role_only = set(GINA, r#"{"role":"admin"}"#);
    assert_eq!(call(&vault, ANNA, &role_only), invalid(GINA, "role"));
    let limit = set(GINA, r#"{"quotaBytes":1}"#);
    assert_eq!(call(&vault, ANNA, &limit), invalid(GINA, "quotaBytes"));
    // Out of reach before the limit: an owner's mailbox is not asked about.
    let mut store = Store(Applied::Refused, 0);
    let ask = set(ANNA, r#"{"quotaBytes":1}"#);
    let answered = run(&vault, CARA, &mut store, PATIENCE, &ask);
    assert_eq!(answered, not_updated(ANNA, forbidden));
    assert_eq!(store.1, 0);
    // An administrator grants no role, though the member is within reach.
    let grant = set(BEN, r#"{"role":"admin"}"#);
    assert_eq!(call(&vault, CARA, &grant), not_updated(BEN, forbidden));
    vault.unchanged(&before);
}

/// Whom each caller reaches: the caller, a member, an administrator, an owner, and nobody.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome {
    Done,
    Forbidden,
    NotFound,
}
use Outcome::{Done, Forbidden, NotFound};

/// SCR-073, change 2, for `Account/set` of role and state; a limit differs in one place, an owner's own.
const REACH: [(Person, [(Person, Outcome); 5]); 3] = [
    (
        ANNA,
        [
            (ANNA, Forbidden),
            (BEN, Done),
            (CARA, Done),
            (DORA, Done),
            (NOBODY, NotFound),
        ],
    ),
    (
        CARA,
        [
            (CARA, Forbidden),
            (BEN, Done),
            (EDDA, Forbidden),
            (ANNA, Forbidden),
            (NOBODY, NotFound),
        ],
    ),
    (
        BEN,
        [
            (BEN, Forbidden),
            (FRED, Forbidden),
            (CARA, Forbidden),
            (ANNA, Forbidden),
            (NOBODY, Forbidden),
        ],
    ),
];

#[test]
fn inv_11_each_caller_and_each_target_of_every_method() {
    for (who, targets) in REACH {
        for (target, outcome) in targets {
            let vault = everybody();
            let before = vault.bytes();
            // Get: a member sees the own account only.
            let sees = target.first != NOBODY.first
                && (who.role != Role::Member || target.first == who.first);
            let got = call(&vault, who, &get(target));
            assert_eq!(got.contains(r#""notFound":[]"#), sees, "{got}");
            let login = format!(r#""login":"{}""#, target.login);
            assert_eq!(got.contains(&login), sees, "{got}");
            vault.unchanged(&before);

            // Set: state and role, then the limit.
            for patch in [r#"{"state":"suspended"}"#, r#"{"role":"member"}"#] {
                let answered = call(&vault, who, &set(target, patch));
                let expected = match (who.role, outcome) {
                    (Role::Member, _) => error("forbidden"),
                    (_, Done) => updated(target),
                    (_, Forbidden) => not_updated(target, r#"{"type":"forbidden"}"#),
                    (_, NotFound) => not_updated(target, r#"{"type":"notFound"}"#),
                };
                assert_eq!(answered, expected, "{} {} {patch}", who.login, target.login);
                if outcome != Done {
                    vault.unchanged(&before);
                }
            }
            // The table and its judge agree with what the database decided.
            if target.first != NOBODY.first {
                let reach = judge(who.role, "Account/set", 1).map_or(Reach::None, |a| a.reach());
                let agreed = reaches(reach, who.id(), target.id(), target.role);
                assert_eq!(agreed, outcome == Done, "{} {}", who.login, target.login);
            }
            let vault = everybody();
            let before = vault.bytes();
            let answered = call(&vault, who, &set(target, r#"{"quotaBytes":5}"#));
            let own_limit = who.role == Role::Owner && target.first == who.first;
            let expected = match (who.role, outcome) {
                (Role::Member, _) => error("forbidden"),
                (_, Done) => updated(target),
                _ if own_limit => updated(target),
                (_, Forbidden) => not_updated(target, r#"{"type":"forbidden"}"#),
                (_, NotFound) => not_updated(target, r#"{"type":"notFound"}"#),
            };
            assert_eq!(answered, expected, "{} {}", who.login, target.login);
            if answered != updated(target) {
                vault.unchanged(&before);
            }
        }
    }
}

#[test]
fn inv_11_each_caller_of_the_methods_without_a_target() {
    let vault = everybody();
    let before = vault.bytes();
    for who in [ANNA, CARA, BEN] {
        let member = who.role == Role::Member;
        let page = call(&vault, who, &request("Account/query", ""));
        let total = if member { 1 } else { EVERYBODY.len() + 1 };
        assert!(page.contains(&format!(r#""total":{total}}}"#)), "{page}");
        let log = call(&vault, who, &request("AuditLog/query", ""));
        // A member gets the one entry about the own account, the invite.
        assert_eq!(log.matches(r#""seq""#).count(), if member { 1 } else { 8 });
        assert_eq!(log.contains(&FRED.text()), !member);
        assert_eq!(
            call(&vault, who, &request("Domain/get", r#","ids":null"#)),
            r#"["Domain/get",{"accountId":"install","list":[{"id":"1","name":"example.org","state":"pending"}],"notFound":[]},"c"]"#
        );
    }
    // A caller whose device is not that of the account may call nothing.
    let stranger = Person {
        first: NOBODY.first,
        ..ANNA
    };
    for (method, members) in [
        ("Account/get", r#","ids":null"#),
        ("Account/get", r#","ids":[]"#),
        ("Account/query", ""),
        ("Account/set", r#","update":{}"#),
        ("AuditLog/query", ""),
        ("Domain/get", r#","ids":null"#),
    ] {
        let answered = call(&vault, stranger, &request(method, members));
        assert_eq!(answered, error("forbidden"), "{method}");
    }
    let limit = call(&vault, stranger, &set(BEN, r#"{"quotaBytes":1}"#));
    assert_eq!(limit, error("forbidden"));
    vault.unchanged(&before);
}

#[test]
fn a_reuse_is_shown_to_its_own_account_only() {
    let vault = vault(&[ANNA, BEN, CARA], &[]);
    let second = DeviceId([0x77; 16]);
    Joining::new(&vault.db, BEN.id())
        .further_device(BEN.device(), second)
        .unwrap()
        .unwrap();
    vault.db.revoke(ReusedDevice::new(second), NOW).unwrap();
    let log = request("AuditLog/query", "");
    for who in [ANNA, CARA] {
        assert!(!call(&vault, who, &log).contains("reuseRevoked"));
    }
    assert!(call(&vault, BEN, &log).contains(r#""actor":null,"action":"reuseRevoked""#));
    // `before` goes back from there.
    let older = call(&vault, ANNA, &request("AuditLog/query", r#","before":3"#));
    assert!(older.contains(r#""seq":2,"#) && !older.contains(r#""seq":3,"#));
    assert!(older.contains(r#""action":"inviteMade""#) && older.contains(r#""hasMore":false"#));
}

#[test]
fn a_role_and_a_limit_are_set_and_logged() {
    let vault = vault(&[ANNA, BEN], &[]);
    assert_eq!(
        call(&vault, ANNA, &set(BEN, r#"{"role":"admin"}"#)),
        updated(BEN)
    );
    assert_eq!(vault.account(BEN).role, Role::Admin);
    assert_eq!(
        call(&vault, ANNA, &set(BEN, r#"{"quotaBytes":5}"#)),
        updated(BEN)
    );
    let log = call(&vault, ANNA, &request("AuditLog/query", r#","limit":2"#));
    assert!(log.contains(r#""action":"quotaChanged","account":"10111213-1415-1617-1819-1a1b1c1d1e1f","role":null,"quotaBytes":5,"domain":null}"#));
    assert!(log.contains(r#""action":"roleChanged","account":"10111213-1415-1617-1819-1a1b1c1d1e1f","role":"admin","quotaBytes":null,"domain":null}"#));
}

#[test]
fn a_limit_below_the_use_fails() {
    let vault = vault(&[ANNA, BEN], &[]);
    let mut store = Store(Applied::Refused, 0);
    let answered = run(
        &vault,
        ANNA,
        &mut store,
        PATIENCE,
        &set(BEN, r#"{"quotaBytes":1}"#),
    );
    assert_eq!(answered, invalid(BEN, "quotaBytes"));
    assert_eq!(store.1, 1);
    let account = vault.account(BEN);
    assert_eq!((account.quota.get(), account.quota_pending), (QUOTA, None));
}

#[test]
fn a_busy_account_takes_the_limit_later() {
    let vault = vault(&[ANNA, BEN], &[]);
    let mut store = Store(Applied::Later, 0);
    let ask = set(BEN, r#"{"quotaBytes":5}"#);
    assert_eq!(run(&vault, ANNA, &mut store, PATIENCE, &ask), updated(BEN));
    assert_eq!(store.1, 1);
    let shown = call(&vault, ANNA, &get(BEN));
    assert!(
        shown.contains(r#""quotaBytes":10737418240,"quotaPending":5"#),
        "{shown}"
    );
    vault.db.run_intents(NOW, |_, _| Applied::Done).unwrap();
    let shown = call(&vault, ANNA, &get(BEN));
    assert!(
        shown.contains(r#""quotaBytes":5,"quotaPending":null"#),
        "{shown}"
    );
}

#[test]
fn when_the_time_is_up_the_store_is_not_asked_and_the_order_stands() {
    let vault = vault(&[ANNA, BEN], &[]);
    let mut store = Store(Applied::Done, 0);
    let ask = set(BEN, r#"{"quotaBytes":5}"#);
    assert_eq!(
        run(&vault, ANNA, &mut store, Duration::ZERO, &ask),
        updated(BEN)
    );
    assert_eq!(store.1, 0);
    assert_eq!(vault.account(BEN).quota_pending, QuotaLimit::new(5));
}

#[test]
fn entries_of_both_kinds_are_answered_together() {
    let vault = everybody();
    let update = format!(
        r#","update":{{"{}":{{"state":"suspended"}},"{}":{{"quotaBytes":5}},"{}":{{"quotaBytes":5}},"{}":{{}}}}"#,
        BEN.text(),
        FRED.text(),
        NOBODY.text(),
        EDDA.text()
    );
    assert_eq!(
        call(&vault, ANNA, &request("Account/set", &update)),
        format!(
            r#"["Account/set",{{"accountId":"install","updated":{{"{}":null,"{}":null,"{}":null}},"notUpdated":{{"{}":{{"type":"notFound"}}}}}},"c"]"#,
            BEN.text(),
            EDDA.text(),
            FRED.text(),
            NOBODY.text()
        )
    );
    assert_eq!(vault.account(BEN).state, AccountState::Suspended);
    assert_eq!(vault.account(FRED).quota.get(), 5);
}

#[test]
fn a_domain_is_answered_as_asked() {
    let domains = || {
        [
            (1, DomainState::Active),
            (2, DomainState::Disabled),
            (3, DomainState::Pending),
        ]
        .map(|(id, state)| Domain {
            id,
            name: format!("{id}.example"),
            state,
        })
        .into()
    };
    let answered = |members: &str| {
        let Call(_, arguments, _) =
            read(request("Domain/get", members).as_bytes(), &mut budget()).unwrap();
        let answer = domain_answer(domains(), arguments.into_type().unwrap()).unwrap();
        String::from_utf8(write(&answer).unwrap()).unwrap()
    };
    assert_eq!(
        answered(r#","ids":null"#),
        r#"{"accountId":"install","list":[{"id":"1","name":"1.example","state":"active"},{"id":"2","name":"2.example","state":"disabled"},{"id":"3","name":"3.example","state":"pending"}],"notFound":[]}"#
    );
    assert_eq!(
        answered(r#","ids":["2","9","2"],"properties":["state"]"#),
        r#"{"accountId":"install","list":[{"id":"2","state":"disabled"}],"notFound":["9"]}"#
    );
    let count = |domains: i64| {
        let many = (0..domains)
            .map(|id| Domain {
                id,
                name: String::new(),
                state: DomainState::Active,
            })
            .collect();
        let Call(_, arguments, _) = read(
            request("Domain/get", r#","ids":null"#).as_bytes(),
            &mut budget(),
        )
        .unwrap();
        let answer = domain_answer(many, arguments.into_type().unwrap());
        answer.map(|answer| answer.list.len())
    };
    assert_eq!(count(MOST.into()), Ok(256));
    assert_eq!(count(257), Err(MethodErrorType::RequestTooLarge));
}

/// Every name of SCR-072, change 5, also those that no product code writes yet.
#[test]
fn each_action_of_the_log_has_its_name() {
    for action in [
        "accountSuspended",
        "accountReactivated",
        "roleChanged",
        "quotaChanged",
        "deviceRevoked",
        "reuseRevoked",
        "offboardingStarted",
        "inviteMade",
        "inviteWithdrawn",
    ] {
        let entry = tenancy::Entry {
            seq: 1,
            at: NOW,
            actor: None,
            action,
            account: Some(BEN.id()),
            domain: None,
            role: None,
            quota: None,
        };
        let written = write(&audit_entry(&entry).unwrap()).unwrap();
        let written = String::from_utf8(written).unwrap();
        assert!(written.contains(&format!(r#""action":"{action}""#)));
    }
}

/// SCR-003, part a, decision 7: the entries 10 and 11 about a domain, as `AuditLog/query` answers them.
#[test]
fn entries_about_a_domain_are_answered() {
    let vault = vault(&[ANNA], &[]);
    AdminScope::new(&vault.db, ANNA.id(), ANNA.device())
        .set_domains(&[], &[(1, DomainState::Active)], NOW, |_, _| true)
        .unwrap();
    assert_eq!(
        call(&vault, ANNA, &request("AuditLog/query", "")),
        r#"["AuditLog/query",{"accountId":"install","list":[{"seq":3,"at":1798000000,"actor":"00010203-0405-0607-0809-0a0b0c0d0e0f","action":"domainActivated","account":null,"role":null,"quotaBytes":null,"domain":"1"},{"seq":2,"at":1798000000,"actor":null,"action":"inviteMade","account":"00010203-0405-0607-0809-0a0b0c0d0e0f","role":"owner","quotaBytes":null,"domain":null},{"seq":1,"at":1798000000,"actor":null,"action":"domainAdded","account":null,"role":null,"quotaBytes":null,"domain":"1"}],"hasMore":false},"c"]"#
    );
}

/// A store during whose work the caller's device is revoked.
struct Revoking<'a>(&'a SystemDb, DeviceId);

impl Limits for Revoking<'_> {
    fn set(&mut self, _: tenancy::AccountId, _: &Order) -> Applied {
        self.0.revoke(ReusedDevice::new(self.1), NOW).unwrap();
        Applied::Done
    }
}

/// A call of limits alone is not judged a second time after its limits are set: what was done is told.
#[test]
fn a_limit_that_was_set_is_answered_though_the_caller_is_revoked_meanwhile() {
    let vault = vault(&[ANNA, BEN], &[]);
    let Call(name, arguments, _) =
        read(set(BEN, r#"{"quotaBytes":5}"#).as_bytes(), &mut budget()).unwrap();
    let scope = AdminScope::new(&vault.db, ANNA.id(), ANNA.device());
    let allowed = judge(Role::Owner, &name, 1).unwrap();
    let mut store = Revoking(&vault.db, ANNA.device());
    assert!(handle(allowed, &scope, &mut store, NOW, arguments).is_ok());
}

/// The limit is ordered and set before the one transaction of roles and states finds the caller revoked: the call
/// is an error, and the limit stands and is in the log.
#[test]
fn a_call_that_is_refused_half_way_keeps_the_limit_that_was_set() {
    let vault = vault(&[ANNA, BEN, CARA, DORA], &[]);
    let update = format!(
        r#","update":{{"{}":{{"quotaBytes":5}},"{}":{{"state":"suspended"}}}}"#,
        BEN.text(),
        CARA.text()
    );
    let Call(name, arguments, _) =
        read(request("Account/set", &update).as_bytes(), &mut budget()).unwrap();
    let scope = AdminScope::new(&vault.db, ANNA.id(), ANNA.device());
    let allowed = judge(Role::Owner, &name, 2).unwrap();
    let mut store = Revoking(&vault.db, ANNA.device());
    let answered = handle(allowed, &scope, &mut store, NOW, arguments);
    assert_eq!(answered.err(), Some(MethodErrorType::Forbidden));
    let other = AdminScope::new(&vault.db, DORA.id(), DORA.device());
    let accounts = other.accounts(&[BEN.id(), CARA.id()]).unwrap();
    assert_eq!(accounts[0].quota.get(), 5);
    assert_eq!(accounts[1].state, AccountState::Active);
    let log = call(&vault, DORA, &request("AuditLog/query", ""));
    assert!(log.contains(r#""action":"quotaChanged""#));
    assert!(!log.contains("accountSuspended"));
}

/// Two entries of one transaction that end differently: each gets its own outcome.
#[test]
fn each_entry_of_a_call_gets_its_own_outcome() {
    let vault = vault(&[ANNA, BEN, CARA], &[]);
    let update = format!(
        r#","update":{{"{}":{{"state":"suspended"}},"{}":{{"state":"suspended"}}}}"#,
        ANNA.text(),
        BEN.text()
    );
    assert_eq!(
        call(&vault, CARA, &request("Account/set", &update)),
        format!(
            r#"["Account/set",{{"accountId":"install","updated":{{"{}":null}},"notUpdated":{{"{}":{{"type":"forbidden"}}}}}},"c"]"#,
            BEN.text(),
            ANNA.text()
        )
    );
    assert_eq!(vault.account(BEN).state, AccountState::Suspended);
    assert_eq!(vault.account(ANNA).state, AccountState::Active);
}

#[test]
fn what_is_no_refusal_of_the_caller_is_a_server_fault() {
    assert_eq!(failed(AdminError::NoAnswer), MethodErrorType::ServerFail);
    assert_eq!(
        failed(AdminError::DamagedEntry(1)),
        MethodErrorType::ServerFail
    );
    assert_eq!(number(-1).err(), Some(MethodErrorType::ServerFail));
    assert_eq!(number(1 << 53).err(), Some(MethodErrorType::ServerFail));
}

/// A value for a member: mostly near what a method takes.
fn value() -> impl Strategy<Value = String> {
    let ids: Vec<String> = EVERYBODY
        .iter()
        .chain(&[GINA, NOBODY])
        .map(|who| who.text())
        .collect();
    let patch = prop_oneof![
        Just(r#"{"state":"suspended"}"#),
        Just(r#"{"state":"active"}"#),
        Just(r#"{"role":"owner"}"#),
        Just(r#"{"role":"member","state":"suspended"}"#),
        Just(r#"{"quotaBytes":0}"#),
        Just(r#"{"quotaBytes":9007199254740991}"#),
        Just("{}"),
        Just("null"),
    ];
    let update = prop::collection::btree_map(prop::sample::select(ids.clone()), patch, 0..4)
        .prop_map(|entries| {
            let entries: Vec<_> = entries
                .iter()
                .map(|(id, patch)| format!(r#""{id}":{patch}"#))
                .collect();
            format!("{{{}}}", entries.join(","))
        });
    prop_oneof![
        4 => update,
        2 => prop::collection::vec(prop::sample::select(ids), 0..4)
            .prop_map(|ids| format!(r#"["{}"]"#, ids.join(r#"",""#))),
        1 => any::<i64>().prop_map(|number| number.to_string()),
        1 => Just("null".to_owned()),
        1 => "\\PC{0,20}",
    ]
}

/// B10.2 over a real `system.db`: any arguments to any method give an answer or an error name, and the answer is
/// strict JSON. The database is carried from call to call. The check for an owner at the end is weak (its calls
/// almost never suspend or demote both owners): the `inv_11_` matrix holds that rule.
#[test]
fn any_arguments_give_strict_json_and_an_owner_stays() {
    let vault = everybody();
    let methods = prop::sample::select(vec![
        "Account/get",
        "Account/query",
        "Account/set",
        "AuditLog/query",
        "Domain/get",
        "Device/revoke",
        "Account/offboard",
    ]);
    let names = prop::sample::select(vec![
        "update",
        "ids",
        "properties",
        "position",
        "limit",
        "before",
        "x",
    ]);
    let members = prop::collection::btree_map(names, value(), 0..4);
    let callers = prop::sample::select(vec![0_usize, 2, 3, 4]);
    proptest!(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() }, |(
        method in methods, members in members, caller in callers
    )| {
        let members: String = members
            .iter()
            .map(|(n, v)| [r#",""#, n, r#"":"#, v].concat())
            .collect();
        let request = request(method, &members);
        if read::<Call>(request.as_bytes(), &mut budget()).is_ok() {
            // The role of the caller as it is now, as the door reads it.
            let mut who = EVERYBODY[caller];
            who.role = AdminScope::new(&vault.db, ANNA.id(), ANNA.device())
                .accounts(&[who.id()])
                .ok()
                .and_then(|found| found.first().map(|account| account.role))
                .unwrap_or(who.role);
            let answered = call(&vault, who, &request);
            let answered = format!(r#"{{"r":{answered}}}"#);
            prop_assert!(read::<Arguments>(answered.as_bytes(), &mut budget()).is_ok());
        }
        let mut owners = 0;
        for person in EVERYBODY {
            let scope = AdminScope::new(&vault.db, person.id(), person.device());
            if let Ok(found) = scope.accounts(&[person.id()]) {
                owners += found
                    .iter()
                    .filter(|a| a.role == Role::Owner && a.state == AccountState::Active)
                    .count();
            }
        }
        prop_assert!(owners > 0);
    });
}

#[test]
fn invite_set_is_not_run_here() {
    let vault = everybody();
    let before = vault.bytes();
    for who in [ANNA, CARA] {
        assert_eq!(
            call(&vault, who, &request("Invite/set", "")),
            error("serverFail")
        );
    }
    vault.unchanged(&before);
}

#[test]
fn query_requires_a_judgment_for_account_query_before_decoding() {
    let vault = vault(&[ANNA], &[]);
    let scope = AdminScope::new(&vault.db, ANNA.id(), ANNA.device());
    let allowed = judge(Role::Owner, "Account/get", 0).unwrap();
    let Call(_, arguments, _) = read(
        br#"["Account/query",{"accountId":"install","position":true},"q"]"#,
        &mut Budget {
            bytes: 256,
            items: 32,
            depth: 8,
        },
    )
    .unwrap();
    assert!(matches!(
        query_accounts(&allowed, &scope, arguments),
        Err(MethodErrorType::ServerFail)
    ));
}
