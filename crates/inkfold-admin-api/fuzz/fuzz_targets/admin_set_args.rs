#![forbid(unsafe_code)]
#![no_main]
//! B10.2: any arguments to an administration method, over a real `system.db`, give an answer or an error name,
//! the answer is strict JSON, and an active owner stays.
//!
//! The first byte of an input chooses the caller, the second the method and what the store says; the rest is the
//! arguments. Each input starts from the same database, so that a crash repeats from its input alone.

use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;

use inkfold_admin_api::{Limits, handle, judge};
use inkfold_tenancy::system::{
    AccountId, AccountState, AdminScope, Applied, DeviceId, Founding, InviteScope, Joining,
    Lifetime, NewInvite, Order, QuotaLimit, Role, SystemDb,
};
use inkfold_wire::{Arguments, Budget, Call, FixedBytes, Response, read};
use libfuzzer_sys::fuzz_target;

const NOW: i64 = 1_798_000_000;
const METHODS: [&str; 5] = [
    "Account/get",
    "Account/query",
    "Account/set",
    "AuditLog/query",
    "Domain/get",
];
/// The first byte of the account id, and the role. The last one is invited and never joins.
const PEOPLE: [(u8, Role); 7] = [
    (0x00, Role::Owner),
    (0x10, Role::Member),
    (0x20, Role::Admin),
    (0x30, Role::Owner),
    (0x40, Role::Admin),
    (0x50, Role::Member),
    (0x60, Role::Member),
];
const JOINED: usize = 6;

/// The ids of the tests of the crate: sixteen bytes that count up from the first.
fn account(first: u8) -> AccountId {
    let mut next = first;
    AccountId([(); 16].map(|()| {
        let byte = next;
        next += 1;
        byte
    }))
}

fn device(first: u8) -> DeviceId {
    DeviceId([first + 1; 16])
}

fn invite((first, role): (u8, Role)) -> NewInvite {
    NewInvite {
        account: account(first),
        has_folder: false,
        key: [first; 32],
        login: format!("p{first}"),
        role,
        quota: QuotaLimit::new(1 << 30).unwrap(),
        outbound_per_day: QuotaLimit::new(100).unwrap(),
        lifetime: Lifetime::new(3600).unwrap(),
    }
}

fn join(db: &SystemDb, first: u8) {
    let joining = Joining::new(db, account(first));
    joining
        .first_device(device(first), &[1; 32], &[first; 32], NOW)
        .unwrap()
        .unwrap();
    joining.activate(NOW).unwrap().unwrap();
}

/// The directory of this process, and the bytes of the database that every input starts from.
static START: LazyLock<(PathBuf, Vec<u8>)> = LazyLock::new(|| {
    let dir = std::env::temp_dir().join(format!("admin_set_args-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("start.db");
    fs::remove_file(&path).ok();
    let founding = Founding::create(&path, NOW).unwrap();
    founding
        .invite_owner(&invite(PEOPLE[0]), NOW)
        .unwrap()
        .unwrap();
    drop(founding);
    let db = SystemDb::open(&path).unwrap();
    let owner = PEOPLE[0].0;
    join(&db, owner);
    let scope = InviteScope::new(&db, account(owner), device(owner));
    for person in &PEOPLE[1..] {
        scope
            .set_invites(&[invite(*person)], &[], NOW, |made, _| made[0].is_ok())
            .unwrap();
    }
    for person in &PEOPLE[1..JOINED] {
        join(&db, person.0);
    }
    drop(db);
    // The last connection is closed, so the log is in the file.
    assert!(!dir.join("start.db-wal").exists());
    let bytes = fs::read(&path).unwrap();
    (dir, bytes)
});

struct Store(Applied);

impl Limits for Store {
    fn set(&mut self, _: AccountId, _: &Order) -> Applied {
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

fuzz_target!(|input: &[u8]| {
    let [who, how, arguments @ ..] = input else {
        return;
    };
    let method = METHODS[usize::from(*how) % METHODS.len()];
    let request = [
        format!(r#"["{method}","#).as_bytes(),
        arguments,
        br#","c"]"#,
    ]
    .concat();
    let Ok(Call(name, arguments, id)) = read(&request, &mut budget()) else {
        return;
    };

    let (dir, start) = &*START;
    let path = dir.join("system.db");
    for file in ["system.db-wal", "system.db-shm"] {
        fs::remove_file(dir.join(file)).ok();
    }
    fs::write(&path, start).unwrap();
    let db = SystemDb::open(&path).unwrap();

    let (first, role) = PEOPLE[usize::from(*who) % JOINED];
    let store = [Applied::Done, Applied::Later, Applied::Refused][usize::from(*how) / 5 % 3];
    let scope = AdminScope::new(&db, account(first), device(first));
    let objects = arguments.count("ids") + arguments.count("update");
    let Ok(allowed) = judge(role, &name, objects) else {
        return;
    };
    let mut response = Response::default();
    if let Ok(answer) = handle(allowed, &scope, &mut Store(store), NOW, arguments) {
        response.push(&name, &answer, &id).unwrap();
        let body = response.finish(&FixedBytes([0; 32])).unwrap();
        let mut ample = Budget {
            bytes: usize::MAX,
            items: usize::MAX,
            depth: 16,
        };
        read::<Arguments>(&body, &mut ample).unwrap();
    }

    let owner_stays = PEOPLE[..JOINED].iter().any(|(first, _)| {
        AdminScope::new(&db, account(*first), device(*first))
            .accounts(&[account(*first)])
            .is_ok_and(|found| {
                found
                    .iter()
                    .any(|a| a.role == Role::Owner && a.state == AccountState::Active)
            })
    });
    assert!(owner_stays);
});
