//! The tests of card T37e3, by their numbers there. A real `system.db` in a folder of its own.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use inkfold_store::{AccountUuid, database_path};
use inkfold_tenancy::open_database;
use inkfold_tenancy::system::{
    self as tenancy, Founding, InviteScope, Joining, Lifetime, NewInvite, QuotaLimit,
};
use inkfold_wire::{Budget, Call, FixedBytes, Response, read, write};

use super::*;

const OWNER: u8 = 0x10;
const OWNERS: u8 = 0x11;
const ADMIN: u8 = 0x20;
const ADMINS: u8 = 0x21;
const MEMBER: u8 = 0x30;
const MEMBERS: u8 = 0x31;
const NOW: i64 = 1_000;

fn new_invite(n: u8, login: &str, role: tenancy::Role) -> NewInvite {
    NewInvite {
        account: tenancy::AccountId([n; 16]),
        has_folder: false,
        key: [n; 32],
        login: login.to_owned(),
        role,
        quota: QuotaLimit::new(1).unwrap(),
        outbound_per_day: QuotaLimit::new(1).unwrap(),
        lifetime: Lifetime::new(3600).unwrap(),
    }
}

/// An owner, an administrator and a member, each active with one device.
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
        let name = format!("invites-{}-{next}", std::process::id());
        let dir = Self(exe.parent().unwrap().join(name));
        fs::create_dir_all(&dir.0).unwrap();
        let founding = Founding::create(&dir.file(), NOW).unwrap();
        // A fixed test key of 32 zero bytes: this crate has no `zeroize` to name its type.
        founding
            .found(
                &<_>::default(),
                &["example.org".to_owned()],
                &new_invite(OWNER, "o@example.org", tenancy::Role::Owner),
                NOW,
            )
            .unwrap()
            .unwrap();
        drop(founding);
        let db = dir.open();
        join(&db, OWNER, OWNERS);
        InviteScope::new(
            &db,
            tenancy::AccountId([OWNER; 16]),
            tenancy::DeviceId([OWNERS; 16]),
        )
        .set_invites(
            &[
                new_invite(ADMIN, "a@example.org", tenancy::Role::Admin),
                new_invite(MEMBER, "m@example.org", tenancy::Role::Member),
            ],
            &[],
            NOW,
            |made, _| made.iter().all(Result::is_ok),
        )
        .unwrap();
        join(&db, ADMIN, ADMINS);
        join(&db, MEMBER, MEMBERS);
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
        connection.execute_batch(sql).unwrap();
    }

    /// Every row that this method may write, as one text.
    fn rows(&self) -> String {
        let connection = open_database(&self.file()).unwrap();
        connection
            .query_row(
                "SELECT (SELECT group_concat(hex(uuid)||login||role||state) FROM account) \
                 || '|' || (SELECT count(*) FROM address) \
                 || '|' || (SELECT count(*) FROM invite) \
                 || '|' || (SELECT count(*) FROM audit)",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap()
    }

    /// Calls the handler as the join card will, and gives the answer as it is sent.
    fn ask(&self, who: (u8, u8), now: i64, members: &str) -> String {
        let db = self.open();
        let call = format!(r#"["Invite/set",{{"accountId":"install"{members}}},"0"]"#);
        let mut budget = Budget {
            bytes: 1 << 20,
            items: 1 << 16,
            depth: 16,
        };
        let Call(name, arguments, id) = read(call.as_bytes(), &mut budget).unwrap();
        let actor = AccountId([who.0; 16]);
        let device = DeviceId([who.1; 16]);
        // The trusted request role can be older than the stored role. The transaction still judges the actor.
        let allowed = inkfold_admin_api::judge(tenancy::Role::Owner, &name, 0).unwrap();
        match invite_set(allowed, &db, actor, device, &self.0, now, arguments) {
            Ok(answer) => {
                let mut response = Response::default();
                response.push(&name, &answer, &id).unwrap();
                let body = response.finish(&FixedBytes([0; 32])).unwrap();
                let body = String::from_utf8(body).unwrap();
                let start = body.find(r#"{"accountId""#).unwrap();
                body[start..body.find(r#","0"]]"#).unwrap()].to_owned()
            }
            Err(error) => format!("{error:?}"),
        }
    }
}

fn join(db: &SystemDb, account: u8, device: u8) {
    let joining = Joining::new(db, tenancy::AccountId([account; 16]));
    joining
        .first_device(
            tenancy::DeviceId([device; 16]),
            &[1; 32],
            &[account; 32],
            NOW,
        )
        .unwrap()
        .unwrap();
    joining.activate(NOW).unwrap().unwrap();
}

const BY_OWNER: (u8, u8) = (OWNER, OWNERS);
const BY_ADMIN: (u8, u8) = (ADMIN, ADMINS);
const BY_MEMBER: (u8, u8) = (MEMBER, MEMBERS);

/// The text of the id of 16 times `n`.
fn id(n: u8) -> String {
    let text = write(&AccountId([n; 16])).unwrap();
    String::from_utf8(text)
        .unwrap()
        .trim_matches('"')
        .to_owned()
}

/// One entry of `create`, with the creation id `c<n>`.
fn entry(n: u8, login: &str, role: &str) -> String {
    let key = write(&FixedBytes([n; 32])).unwrap();
    format!(
        r#""c{n:03}":{{"accountUuid":"{}","inviteKey":{},"login":"{login}","role":"{role}","quotaBytes":5,"outboundPerDay":6,"expiresIn":100}}"#,
        id(n),
        String::from_utf8(key).unwrap(),
    )
}

fn create(entries: &[String]) -> String {
    format!(r#","create":{{{}}}"#, entries.join(","))
}

fn destroy(ids: &[u8]) -> String {
    let ids: Vec<_> = ids.iter().map(|n| format!(r#""{}""#, id(*n))).collect();
    format!(r#","destroy":[{}]"#, ids.join(","))
}

/// The answer in which only `created` and `notCreated` say something.
fn answered(created: &[String], refused: &[String]) -> String {
    format!(
        r#"{{"accountId":"install","created":{{{}}},"notCreated":{{{}}},"destroyed":[],"notDestroyed":{{}}}}"#,
        created.join(","),
        refused.join(",")
    )
}

fn made(n: u8) -> String {
    format!(r#""c{n:03}":{{"id":"{}","expires":1100}}"#, id(n))
}

fn no(n: u8, error: &str) -> String {
    format!(r#""c{n:03}":{{"type":{error}}}"#)
}

const FORBIDDEN: &str = r#""forbidden""#;
const OVER_QUOTA: &str = r#""overQuota""#;
const BAD_ID: &str = r#""invalidProperties","properties":["accountUuid"]"#;
const BAD_LOGIN: &str = r#""invalidProperties","properties":["login"]"#;
const BAD_KEY: &str = r#""invalidProperties","properties":["inviteKey"]"#;

#[test]
fn inv_12_who_may_invite_whom() {
    let dir = Dir::new();
    let all = create(&[
        entry(0x41, "x1@example.org", "owner"),
        entry(0x42, "x2@example.org", "admin"),
        entry(0x43, "x3@example.org", "member"),
    ]);
    assert_eq!(
        dir.ask(BY_OWNER, NOW, &all),
        answered(&[made(0x41), made(0x42), made(0x43)], &[])
    );
    // No answer shows what is stored: the role, `quotaBytes` and `outboundPerDay` are read from the file.
    let connection = open_database(&dir.file()).unwrap();
    let rows: String = connection
        .query_row(
            "SELECT group_concat(login||' '||role||' '||quota_bytes||' '||outbound_per_day, ';') FROM \
             (SELECT * FROM account WHERE login LIKE 'x%' ORDER BY login)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        rows,
        "x1@example.org owner 5 6;x2@example.org admin 5 6;x3@example.org member 5 6"
    );
    drop(connection);
    let all = create(&[
        entry(0x51, "y1@example.org", "owner"),
        entry(0x52, "y2@example.org", "admin"),
        entry(0x53, "y3@example.org", "member"),
    ]);
    assert_eq!(
        dir.ask(BY_ADMIN, NOW, &all),
        answered(&[made(0x53)], &[no(0x51, FORBIDDEN), no(0x52, FORBIDDEN)])
    );
    let before = dir.rows();
    let one = create(&[entry(0x61, "z@example.org", "member")]);
    assert_eq!(dir.ask(BY_MEMBER, NOW, &one), "Forbidden");
    assert_eq!(dir.ask(BY_MEMBER, NOW, ""), "Forbidden");
    assert_eq!(dir.rows(), before);
}

/// Card T37e3, OP-3: whatever has the name of the account's folder, the id is taken.
#[test]
fn an_id_that_is_taken() {
    let dir = Dir::new();
    let folder = |n: u8| {
        let path = database_path(&dir.0, AccountUuid([n; 16]));
        path.parent().unwrap().to_owned()
    };
    let literal = "accounts/72727272-7272-7272-7272-727272727272";
    assert_eq!(folder(0x72), dir.0.join(literal));
    fs::create_dir_all(folder(0x72)).unwrap();
    fs::write(folder(0x73), "").unwrap();
    symlink(dir.0.join("nowhere"), folder(0x74)).unwrap();
    let invited = create(&[entry(0x71, "x1@example.org", "member")]);
    assert_eq!(
        dir.ask(BY_OWNER, NOW, &invited),
        answered(&[made(0x71)], &[])
    );
    let entries = [MEMBER, 0x71, 0x72, 0x73, 0x74].map(|n| entry(n, "new@example.org", "member"));
    let refused = [MEMBER, 0x71, 0x72, 0x73, 0x74].map(|n| no(n, BAD_ID));
    assert_eq!(
        dir.ask(BY_OWNER, NOW, &create(&entries)),
        answered(&[], &refused)
    );
}

/// A look that fails for another reason than "not found" says nothing about the folder.
#[test]
fn a_folder_that_cannot_be_looked_at_is_our_fault() {
    let dir = Dir::new();
    fs::write(dir.0.join("accounts"), "").unwrap();
    let before = dir.rows();
    let one = create(&[entry(0x41, "x@example.org", "member")]);
    assert_eq!(dir.ask(BY_OWNER, NOW, &one), "ServerFail");
    assert_eq!(dir.rows(), before);
}

#[test]
fn the_order_of_the_set_errors() {
    let dir = Dir::new();
    // The key of entry 0x81 is that of nobody yet: the entry after it brings it again.
    let first = create(&[entry(0x81, "one@example.org", "member")]);
    assert_eq!(dir.ask(BY_OWNER, NOW, &first), answered(&[made(0x81)], &[]));
    let same_key = |n: u8, login: &str| {
        let key = String::from_utf8(write(&FixedBytes([0x81; 32])).unwrap()).unwrap();
        let own = String::from_utf8(write(&FixedBytes([n; 32])).unwrap()).unwrap();
        entry(n, login, "member").replace(&own, &key)
    };
    // `forbidden` before the taken id; the id before the login; the login before the key; the key alone.
    let faults = create(&[
        entry(0x81, "one@example.org", "member"),
        same_key(0x82, "one@example.org"),
        same_key(0x83, "free@example.org"),
    ]);
    assert_eq!(
        dir.ask(BY_ADMIN, NOW, &faults),
        answered(
            &[],
            &[no(0x81, BAD_ID), no(0x82, BAD_LOGIN), no(0x83, BAD_KEY)]
        )
    );
    let above = create(&[entry(0x81, "one@example.org", "admin")]);
    assert_eq!(
        dir.ask(BY_ADMIN, NOW, &above),
        answered(&[], &[no(0x81, FORBIDDEN)])
    );
    // One invite is unused; 63 more fill the 64 places, and the 65th is over, whatever else is wrong with it.
    let more: Vec<_> = (132..195)
        .map(|n| entry(n, &format!("n{n}@example.org"), "member"))
        .collect();
    let created: Vec<_> = (132..195).map(made).collect();
    assert_eq!(
        dir.ask(BY_OWNER, NOW, &create(&more)),
        answered(&created, &[])
    );
    let over = create(&[
        entry(200, "n200@example.org", "member"),
        entry(MEMBER, "one@example.org", "member"),
    ]);
    assert_eq!(
        dir.ask(BY_OWNER, NOW, &over),
        answered(&[], &[no(MEMBER, OVER_QUOTA), no(200, OVER_QUOTA)])
    );
}

#[test]
fn destroy_of_each_kind() {
    let dir = Dir::new();
    let two = create(&[
        entry(0x91, "one@example.org", "member"),
        entry(0x92, "two@example.org", "owner"),
    ]);
    assert_eq!(
        dir.ask(BY_OWNER, NOW, &two),
        answered(&[made(0x91), made(0x92)], &[])
    );
    // Device and `used_at` as a first write leaves them.
    let used = create(&[entry(0x93, "used@example.org", "member")]);
    assert_eq!(dir.ask(BY_OWNER, NOW, &used), answered(&[made(0x93)], &[]));
    dir.sql(
        "UPDATE invite SET used_at=1, used_sha256=zeroblob(32) \
         WHERE account_uuid=unhex('93939393939393939393939393939393')",
    );
    let admin = dir.ask(BY_ADMIN, NOW, &destroy(&[0x92]));
    let forbidden = format!(r#""{}":{{"type":"forbidden"}}"#, id(0x92));
    assert_eq!(
        admin,
        format!(
            r#"{{"accountId":"install","created":{{}},"notCreated":{{}},"destroyed":[],"notDestroyed":{{{forbidden}}}}}"#
        )
    );
    // `0x91` twice: it is answered once.
    let asked = dir.ask(BY_OWNER, NOW, &destroy(&[0x91, 0x93, 0x99, 0x91]));
    let not = [
        format!(r#""{}":{{"type":"forbidden"}}"#, id(0x93)),
        format!(r#""{}":{{"type":"notFound"}}"#, id(0x99)),
    ];
    assert_eq!(
        asked,
        format!(
            r#"{{"accountId":"install","created":{{}},"notCreated":{{}},"destroyed":["{}"],"notDestroyed":{{{}}}}}"#,
            id(0x91),
            not.join(",")
        )
    );
}

#[test]
fn create_runs_in_the_order_of_its_keys() {
    let dir = Dir::new();
    let same = create(&[
        entry(0x41, "same@example.org", "member"),
        entry(0x42, "same@example.org", "member"),
    ]);
    assert_eq!(
        dir.ask(BY_OWNER, NOW, &same),
        answered(&[made(0x41)], &[no(0x42, BAD_LOGIN)])
    );
}

#[test]
fn destroy_runs_in_the_order_of_the_list() {
    let dir = Dir::new();
    let two = create(&[
        entry(0x51, "one@example.org", "member"),
        entry(0x52, "two@example.org", "member"),
    ]);
    assert_eq!(
        dir.ask(BY_OWNER, NOW, &two),
        answered(&[made(0x51), made(0x52)], &[])
    );
    let withdrawn = format!(r#""destroyed":["{}","{}"]"#, id(0x52), id(0x51));
    let said = dir.ask(BY_OWNER, NOW, &destroy(&[0x52, 0x51]));
    assert!(said.contains(&withdrawn), "{said}");
}

/// `inkfold-tenancy` refuses a capital letter, so the handler must not change the login.
#[test]
fn the_login_is_passed_on_unchanged() {
    let dir = Dir::new();
    let capital = create(&[entry(0x41, "Capital@example.org", "member")]);
    assert_eq!(
        dir.ask(BY_OWNER, NOW, &capital),
        answered(&[], &[no(0x41, BAD_LOGIN)])
    );
}

/// `expires` of an invite made at this time is above 2^53 - 1, which no answer can hold.
#[test]
fn the_answer_comes_before_the_commit() {
    let dir = Dir::new();
    let before = dir.rows();
    let one = create(&[entry(0x41, "x@example.org", "member")]);
    assert_eq!(dir.ask(BY_OWNER, (1 << 53) - 50, &one), "ServerFail");
    assert_eq!(dir.rows(), before);
}

#[test]
fn a_changed_caller() {
    for change in [
        "UPDATE account SET state='suspended' WHERE login='a@example.org'",
        "UPDATE account SET role='member' WHERE login='a@example.org'",
        "UPDATE device_index SET revoked=1 WHERE device_id=unhex('21212121212121212121212121212121')",
    ] {
        let dir = Dir::new();
        dir.sql(change);
        let before = dir.rows();
        let one = create(&[entry(0x41, "x@example.org", "member")]);
        assert_eq!(dir.ask(BY_ADMIN, NOW, &one), "Forbidden", "{change}");
        assert_eq!(dir.rows(), before, "{change}");
    }
}

#[test]
fn the_answer_in_the_form_of_061() {
    let dir = Dir::new();
    for empty in ["", r#","create":{},"destroy":[]"#] {
        assert_eq!(dir.ask(BY_OWNER, NOW, empty), answered(&[], &[]));
    }
    // 100 seconds after `NOW`.
    let one = create(&[entry(0x41, "x@example.org", "member")]);
    assert_eq!(dir.ask(BY_OWNER, NOW, &one), answered(&[made(0x41)], &[]));
}

#[test]
fn arguments_of_another_shape_write_nothing() {
    let dir = Dir::new();
    let before = dir.rows();
    let one = entry(0x41, "x@example.org", "member");
    for wrong in [
        one.replace(r#""quotaBytes":5"#, r#""quotaBytes":9007199254740992"#),
        one.replace(r#""expiresIn":100"#, r#""expiresIn":86401"#),
        one.replace(r#""role":"member""#, r#""role":"root""#),
    ] {
        assert_ne!(wrong, one);
        assert_eq!(
            dir.ask(BY_OWNER, NOW, &create(&[wrong])),
            "InvalidArguments"
        );
    }
    assert_eq!(dir.rows(), before);
}

/// Card T37e, deliverable 9: the role and the entry are in order, and the install has no key of the Directory.
#[test]
fn an_install_without_a_key_is_our_fault() {
    let dir = Dir::new();
    dir.sql("DELETE FROM directory");
    let before = dir.rows();
    let one = create(&[entry(0x41, "x@example.org", "member")]);
    assert_eq!(dir.ask(BY_OWNER, NOW, &one), "ServerFail");
    assert_eq!(dir.rows(), before);
}

/// The handler writes no line at all, and what it refuses carries no login: an error is a name, and a set
/// error names a property.
#[test]
fn inv_7_no_line_names_a_login() {
    let source = include_str!("../invites.rs");
    for writes in ["inkfold_obs", "print", "dbg!", "warn!", "info!", "error!"] {
        assert!(!source.contains(writes), "{writes}");
    }
    let dir = Dir::new();
    let taken = create(&[entry(0x41, "m@example.org", "member")]);
    let said = dir.ask(BY_OWNER, NOW, &taken);
    assert_eq!(said, answered(&[], &[no(0x41, BAD_LOGIN)]));
}

#[test]
fn a_judgment_for_another_method_stops_before_typed_arguments() {
    let dir = Dir::new();
    let Call(_, args, _) = read(
        br#"["Invite/set",{"accountId":"install","destroy":true},"x"]"#,
        &mut Budget {
            bytes: 128,
            items: 32,
            depth: 8,
        },
    )
    .unwrap();
    let allowed = inkfold_admin_api::judge(tenancy::Role::Owner, "Account/get", 0).unwrap();
    assert!(matches!(
        invite_set(
            allowed,
            &dir.open(),
            AccountId([OWNER; 16]),
            DeviceId([OWNERS; 16]),
            &dir.0,
            NOW,
            args
        ),
        Err(MethodErrorType::ServerFail)
    ));
}
