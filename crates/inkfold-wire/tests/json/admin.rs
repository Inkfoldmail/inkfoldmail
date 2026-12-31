//! The objects of the administration (SCR-073, change 3). The examples stand here as their text stands there.

use std::fmt::Debug;
use std::marker::PhantomData;

use inkfold_wire::{
    AccountGet, AccountGetAnswer, AccountId, AccountObject, AccountOffboard, AccountOffboardAnswer,
    AccountPatch, AccountProperty, AccountQuery, AccountQueryAnswer, AccountRole, AccountSet,
    AccountSetAnswer, AccountState, AccountStateOrder, AdminDeviceRevoke, AdminDeviceRevokeAnswer,
    AuditAction, AuditEntry, AuditLogQuery, AuditLogQueryAnswer, Budget, CreationId, DomainCreate,
    DomainCreated, DomainGet, DomainGetAnswer, DomainId, DomainObject, DomainPatch, DomainProperty,
    DomainSet, DomainSetAnswer, DomainState, Given, Install, SetError, SetErrorName, UnsignedInt,
    Updated, write,
};
use proptest::collection::{btree_map, vec};
use proptest::option;
use proptest::prelude::*;
use proptest::sample::select;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::object_limits::assert_names;
use crate::part_2_members::May::{BeLeftOut, BeNull, Both, Neither};
use crate::part_2_members::{
    Member, assert_members, assert_members_but, assert_no_more, assert_wrong,
};
use crate::support::{assert_error_hides, assert_refused, assert_same_text, read_as};

const INSTALL: Member = ("accountId", Neither, r#""install""#);
const ID: &str = r#""10111213-1415-1617-1819-1a1b1c1d1e1f""#;
const IDS: &str = r#"["10111213-1415-1617-1819-1a1b1c1d1e1f"]"#;

const DEVICE: &str = r#""dddab0c5fe1ec70989d926c1d6e988d2""#;

/// A call or its answer comes back byte for byte.
fn assert_example<T: Serialize + DeserializeOwned>(example: &str) {
    assert_same_text::<(String, T, String)>(example);
}

#[test]
fn the_examples_come_back_byte_for_byte() {
    assert_example::<AccountSet>(
        r#"["Account/set",{"accountId":"install","update":{"10111213-1415-1617-1819-1a1b1c1d1e1f":{"state":"suspended"}}},"a0"]"#,
    );
    assert_example::<AccountSetAnswer>(
        r#"["Account/set",{"accountId":"install","updated":{"10111213-1415-1617-1819-1a1b1c1d1e1f":null},"notUpdated":{}},"a0"]"#,
    );
    assert_example::<AccountGet>(
        r#"["Account/get",{"accountId":"install","ids":null,"properties":["login","role","state","quotaBytes","quotaPending"]},"a1"]"#,
    );
    assert_example::<AccountGetAnswer>(
        r#"["Account/get",{"accountId":"install","list":[{"id":"10111213-1415-1617-1819-1a1b1c1d1e1f","login":"b","role":"member","state":"suspended","quotaBytes":10737418240,"quotaPending":null}],"notFound":[]},"a1"]"#,
    );
    assert_example::<AccountOffboard>(
        r#"["Account/offboard",{"accountId":"install","ids":["10111213-1415-1617-1819-1a1b1c1d1e1f"]},"a2"]"#,
    );
    assert_example::<AccountOffboardAnswer>(
        r#"["Account/offboard",{"accountId":"install","offboarded":["10111213-1415-1617-1819-1a1b1c1d1e1f"],"notOffboarded":{}},"a2"]"#,
    );
    assert_example::<AuditLogQuery>(
        r#"["AuditLog/query",{"accountId":"install","before":null,"limit":1},"a3"]"#,
    );
    assert_example::<AuditLogQueryAnswer>(
        r#"["AuditLog/query",{"accountId":"install","list":[{"seq":1,"at":1798000000,"actor":"00010203-0405-0607-0809-0a0b0c0d0e0f","action":"accountSuspended","account":"10111213-1415-1617-1819-1a1b1c1d1e1f","role":null,"quotaBytes":null,"domain":null}],"hasMore":false},"a3"]"#,
    );
    // SCR-003, part a, decision 4.
    assert_example::<DomainSet>(
        r#"["Domain/set",{"accountId":"install","create":{"d":{"name":"example.net"}}},"a4"]"#,
    );
    assert_example::<DomainSetAnswer>(
        r#"["Domain/set",{"accountId":"install","created":{"d":{"id":"2","state":"pending"}},"notCreated":{},"updated":{},"notUpdated":{}},"a4"]"#,
    );
    assert_example::<DomainSet>(
        r#"["Domain/set",{"accountId":"install","update":{"2":{"state":"active"}}},"a5"]"#,
    );
    assert_example::<DomainSetAnswer>(
        r#"["Domain/set",{"accountId":"install","created":{},"notCreated":{},"updated":{"2":null},"notUpdated":{}},"a5"]"#,
    );
}

#[test]
fn install_is_that_text_and_no_other() {
    assert_same_text::<Install>(r#""install""#);
    assert_refused::<Install>(&[
        r#""Install""#,
        r#""install ""#,
        r#""""#,
        r#""singleton""#,
        ID,
        "null",
        "[]",
        "{}",
    ]);
    assert_error_hides::<Install>("MARKER");
}

#[test]
fn a_domain_id_has_one_text() {
    for text in [r#""0""#, r#""1""#, r#""9007199254740991""#] {
        assert_same_text::<DomainId>(text);
    }
    assert_eq!(
        DomainId::from_text(
            "10",
            &mut Budget {
                bytes: 2,
                items: 0,
                depth: 0
            }
        ),
        Ok(DomainId(UnsignedInt::try_from(10).unwrap()))
    );
    assert_refused::<DomainId>(&[
        r#""01""#,
        r#""+1""#,
        r#""-1""#,
        r#""-0""#,
        r#""1 ""#,
        r#"" 1""#,
        r#""1.0""#,
        r#""1e0""#,
        r#""[1]""#,
        r#""""#,
        r#""9007199254740992""#,
        "1",
        "null",
    ]);
    assert_error_hides::<DomainId>("MARKER");
}

/// The `/get` of a type: each property of its object, and none of `others`.
fn assert_get<G, A>(ids: &'static str, members: &[Member], others: &[&str])
where
    G: Serialize + DeserializeOwned,
    A: Serialize + DeserializeOwned,
{
    let get = |name: &str| {
        format!(r#"{{"accountId":"install","ids":{ids},"properties":["id","{name}"]}}"#)
    };
    for (name, ..) in members {
        assert_same_text::<G>(&get(name));
    }
    for name in ["", "ID", "accountId"].iter().chain(others) {
        assert_wrong::<G>(&get(name));
    }
    assert_members::<G>(&[
        INSTALL,
        ("ids", BeNull, ids),
        ("properties", Both, r#"["id"]"#),
    ]);
    assert_members::<A>(&[INSTALL, ("list", Neither, "[]"), ("notFound", Neither, ids)]);
    // An account id is no administration call, and no type here has a state.
    assert_wrong::<G>(&format!(r#"{{"accountId":{ID},"ids":null}}"#));
    assert_wrong::<A>(&format!(r#"{{"accountId":{ID},"list":[],"notFound":[]}}"#));
    assert_wrong::<A>(r#"{"accountId":"install","state":"s1","list":[],"notFound":[]}"#);
}

#[test]
fn an_account() {
    let account = [
        ("id", Neither, ID),
        ("login", BeLeftOut, r#""b""#),
        ("role", BeLeftOut, r#""member""#),
        ("state", BeLeftOut, r#""offboarding""#),
        ("quotaBytes", BeLeftOut, "9007199254740991"),
        ("quotaPending", Both, "0"),
        ("updated", BeLeftOut, "1798000000"),
    ];
    // SCR-073 gives a login no limit, nor the name of a domain.
    assert_members_but::<AccountObject>(&account, &["login"]);
    // SCR-073: "There is no member for the storage used, for device ids, for aliases or for the last login."
    let others = ["used", "devices", "aliases", "lastLogin", "quota_bytes"];
    assert_get::<AccountGet, AccountGetAnswer>(IDS, &account, &others);
}

#[test]
fn a_query_of_accounts() {
    assert_members::<AccountQuery>(&[
        INSTALL,
        ("position", BeLeftOut, "0"),
        ("limit", BeLeftOut, "256"),
    ]);
    // Whoever answers takes a missing position for 0.
    let short = read_as::<AccountQuery>(r#"{"accountId":"install"}"#).unwrap();
    assert_eq!((short.position, short.limit), (None, None));
    let query = |limit| format!(r#"{{"accountId":"install","position":0,"limit":{limit}}}"#);
    assert_same_text::<AccountQuery>(&query(1));
    assert_refused::<AccountQuery>(&[&query(0), &query(257)]);
    assert_no_more::<AccountQuery>(
        &[("accountId", INSTALL.2), ("position", "0")],
        &["filter", "sort", "anchor", "calculateTotal"],
    );
    assert_members::<AccountQueryAnswer>(&[
        INSTALL,
        ("position", Neither, "3"),
        ("ids", Neither, IDS),
        ("total", Neither, "4"),
    ]);
}

/// The member's examples of SCR-061, section 10, with `install`. SCR-073 has none of its own for these.
#[test]
fn a_revocation_by_an_administrator_comes_back_byte_for_byte() {
    assert_example::<AdminDeviceRevoke>(
        r#"["Device/revoke",{"accountId":"install","ids":["dddab0c5fe1ec70989d926c1d6e988d2"]},"c2"]"#,
    );
    assert_example::<AdminDeviceRevokeAnswer>(
        r#"["Device/revoke",{"accountId":"install","revoked":["dddab0c5fe1ec70989d926c1d6e988d2"],"notRevoked":{}},"c2"]"#,
    );
}

/// 1 to 16 ids, `install` and nothing else.
#[test]
fn a_revocation_and_an_offboarding() {
    const DEVICES: &str = r#"["dddab0c5fe1ec70989d926c1d6e988d2"]"#;
    assert_members::<AdminDeviceRevoke>(&[INSTALL, ("ids", Neither, DEVICES)]);
    assert_members::<AccountOffboard>(&[INSTALL, ("ids", Neither, IDS)]);
    assert_members::<AdminDeviceRevokeAnswer>(&[
        INSTALL,
        ("revoked", Neither, DEVICES),
        ("notRevoked", Neither, "{}"),
    ]);
    assert_members::<AccountOffboardAnswer>(&[
        INSTALL,
        ("offboarded", Neither, IDS),
        ("notOffboarded", Neither, "{}"),
    ]);
    let call = |id: &str, count| {
        let ids = vec![id; count].join(",");
        format!(r#"{{"accountId":"install","ids":[{ids}]}}"#)
    };
    for count in [1, 16] {
        assert_same_text::<AdminDeviceRevoke>(&call(DEVICE, count));
        assert_same_text::<AccountOffboard>(&call(ID, count));
    }
    assert_refused::<AdminDeviceRevoke>(&[&call(DEVICE, 0), &call(DEVICE, 17)]);
    assert_refused::<AccountOffboard>(&[&call(ID, 0), &call(ID, 17)]);
}

#[test]
fn a_set_of_accounts() {
    const UPDATE: &str = r#"{"10111213-1415-1617-1819-1a1b1c1d1e1f":{"quotaBytes":0}}"#;
    assert_members::<AccountSet>(&[INSTALL, ("update", Neither, UPDATE)]);
    assert_no_more::<AccountSet>(
        &[("accountId", INSTALL.2), ("update", "{}")],
        &["create", "destroy", "ifInState"],
    );
    assert_members::<AccountSetAnswer>(&[
        INSTALL,
        (
            "updated",
            Neither,
            r#"{"10111213-1415-1617-1819-1a1b1c1d1e1f":null}"#,
        ),
        (
            "notUpdated",
            Neither,
            r#"{"10111213-1415-1617-1819-1a1b1c1d1e1f":{"type":"invalidProperties","properties":["state"]}}"#,
        ),
    ]);
}

#[test]
fn a_patch_is_a_limit_alone_or_a_role_and_a_state() {
    let limit = UnsignedInt::try_from(10_737_418_240).unwrap();
    let standing = |role, state| AccountPatch::Standing { role, state };
    let (admin, active) = (Some(AccountRole::Admin), Some(AccountStateOrder::Active));
    for (text, patch) in [
        (r#"{"quotaBytes":10737418240}"#, AccountPatch::Quota(limit)),
        (r#"{"role":"admin"}"#, standing(admin, None)),
        (r#"{"state":"active"}"#, standing(None, active)),
        (
            r#"{"role":"admin","state":"active"}"#,
            standing(admin, active),
        ),
        ("{}", standing(None, None)),
    ] {
        assert_same_text::<AccountPatch>(text);
        assert_eq!(read_as(text), Ok(patch));
    }
    for wrong in [
        r#"{"quotaBytes":1,"role":"admin"}"#,
        r#"{"state":"active","quotaBytes":1}"#,
        r#"{"role":"admin","state":"active","quotaBytes":1}"#,
        r#"{"quotaBytes":-1}"#,
        r#"{"quotaBytes":9007199254740992}"#,
        r#"{"quotaBytes":null}"#,
        r#"{"role":null}"#,
        r#"{"state":null}"#,
        r#"{"state":"offboarding"}"#,
        r#"{"state":"invited"}"#,
        r#"{"state":"deleted"}"#,
        r#"{"quotaPending":1}"#,
        r#"{"login":"b"}"#,
        r#"["admin","active",1]"#,
        "[]",
        "null",
    ] {
        assert_wrong::<AccountPatch>(wrong);
    }
    let twice = read_as::<AccountPatch>(r#"{"quotaBytes":1,"quotaBytes":1}"#);
    assert_eq!(twice, Err(inkfold_wire::Error::DuplicateKey));
}

#[test]
fn a_query_of_the_log() {
    assert_members::<AuditLogQuery>(&[
        INSTALL,
        ("before", Both, "9007199254740991"),
        ("limit", BeLeftOut, "256"),
    ]);
    let query = |limit| format!(r#"{{"accountId":"install","limit":{limit}}}"#);
    assert_same_text::<AuditLogQuery>(&query(1));
    assert_refused::<AuditLogQuery>(&[&query(0), &query(257)]);
    assert_members::<AuditLogQueryAnswer>(&[
        INSTALL,
        ("list", Neither, "[]"),
        ("hasMore", Neither, "true"),
    ]);
    assert_members::<AuditEntry>(&[
        ("seq", Neither, "1"),
        ("at", Neither, "1798000000"),
        ("actor", BeNull, ID),
        ("action", Neither, r#""roleChanged""#),
        ("account", BeNull, ID),
        ("role", BeNull, r#""owner""#),
        ("quotaBytes", BeNull, "0"),
        ("domain", BeNull, r#""2""#),
    ]);
    // `domain` is the text of the number and not the number.
    let entry = format!(
        r#"{{"seq":1,"at":1,"actor":null,"action":"domainAdded","account":{ID},"role":null,"quotaBytes":null,"domain":"2"}}"#
    );
    assert_wrong::<AuditEntry>(&entry.replace(r#""domain":"2""#, r#""domain":2"#));
}

/// SCR-070, decision 10: the detail of the first is the role, the second has none.
#[test]
fn an_entry_tells_of_an_invite() {
    for (action, role) in [("inviteMade", r#""member""#), ("inviteWithdrawn", "null")] {
        assert_same_text::<AuditEntry>(&format!(
            r#"{{"seq":1,"at":1,"actor":{ID},"action":"{action}","account":{ID},"role":{role},"quotaBytes":null,"domain":null}}"#
        ));
    }
}

/// SCR-003, part a, decision 7: numbers 10 and 11, with and without an actor.
#[test]
fn an_entry_tells_of_a_domain() {
    for action in ["domainAdded", "domainActivated"] {
        for actor in [ID, "null"] {
            assert_same_text::<AuditEntry>(&format!(
                r#"{{"seq":1,"at":1,"actor":{actor},"action":"{action}","account":null,"role":null,"quotaBytes":null,"domain":"2"}}"#
            ));
        }
    }
    let old = [
        "accountSuspended",
        "accountReactivated",
        "roleChanged",
        "quotaChanged",
        "deviceRevoked",
        "reuseRevoked",
        "offboardingStarted",
        "inviteMade",
        "inviteWithdrawn",
    ];
    for action in old {
        assert_same_text::<AuditEntry>(&format!(
            r#"{{"seq":1,"at":1,"actor":null,"action":"{action}","account":{ID},"role":null,"quotaBytes":null,"domain":null}}"#
        ));
    }
}

/// "The id of a device is not shown."
#[test]
fn an_entry_has_no_place_for_a_device() {
    for name in ["device", "detail", "deviceId"] {
        assert_wrong::<AuditEntry>(&format!(
            r#"{{"seq":1,"at":1,"actor":null,"action":"deviceRevoked","account":{ID},"role":null,"quotaBytes":null,"domain":null,"{name}":null}}"#
        ));
    }
}

#[test]
fn a_domain() {
    let domain = [
        ("id", Neither, r#""1""#),
        ("name", BeLeftOut, r#""example.org""#),
        ("state", BeLeftOut, r#""pending""#),
    ];
    assert_members_but::<DomainObject>(&domain, &["name"]);
    let others = ["dkimSelectors", "dkim_selectors", "addresses"];
    assert_get::<DomainGet, DomainGetAnswer>(r#"["1","20"]"#, &domain, &others);
}

#[test]
fn a_set_of_domains() {
    const CREATE: &str = r#"{"d":{"name":"example.net"}}"#;
    const UPDATE: &str = r#"{"2":{"state":"active"}}"#;
    assert_members::<DomainSet>(&[
        INSTALL,
        ("create", BeLeftOut, CREATE),
        ("update", BeLeftOut, UPDATE),
    ]);
    assert_no_more::<DomainSet>(&[("accountId", INSTALL.2)], &["destroy", "ifInState"]);
    assert_members_but::<DomainCreate>(&[("name", Neither, r#""example.net""#)], &["name"]);
    assert_no_more::<DomainCreate>(&[("name", r#""a.b""#)], &["state", "id", "dkimSelectors"]);
    // The vault judges a name, for its entry alone.
    for name in ["", "Example.org", "example", "a b.example"] {
        assert_same_text::<DomainCreate>(&format!(r#"{{"name":"{name}"}}"#));
    }
    assert_members::<DomainPatch>(&[("state", Neither, r#""active""#)]);
    assert_no_more::<DomainPatch>(&[("state", r#""active""#)], &["name", "dkimSelectors"]);
    for state in ["pending", "active", "disabled"] {
        assert_same_text::<DomainPatch>(&format!(r#"{{"state":"{state}"}}"#));
    }
    for state in [r#""gone""#, r#""Active""#, r#"{"active":null}"#] {
        assert_wrong::<DomainPatch>(&format!(r#"{{"state":{state}}}"#));
    }
    assert_members::<DomainCreated>(&[
        ("id", Neither, r#""2""#),
        ("state", Neither, r#""pending""#),
    ]);
    assert_members::<DomainSetAnswer>(&[
        INSTALL,
        ("created", Neither, r#"{"d":{"id":"2","state":"pending"}}"#),
        ("notCreated", Neither, r#"{"d":{"type":"overQuota"}}"#),
        ("updated", Neither, r#"{"2":null}"#),
        ("notUpdated", Neither, r#"{"2":{"type":"notFound"}}"#),
    ]);
}

#[test]
fn inv_7_an_error_of_the_reader_does_not_hold_the_name_of_a_domain() {
    for text in [
        r#"{"accountId":"install","create":{"d":{"name":"MARKER","name":"MARKER"}}}"#,
        r#"{"accountId":"install","create":{"d":{"name":"MARKER","MARKER":1}}}"#,
        r#"{"accountId":"install","create":{"d":"MARKER"}}"#,
        r#"{"accountId":"install","create":{"d":{"name":["MARKER"]}}}"#,
    ] {
        let error = read_as::<DomainSet>(text).err();
        let shown = error.map(|error| format!("{error} {error:?}"));
        assert!(shown.is_some_and(|shown| !shown.contains("MARKER")));
    }
}

/// Each value beside its text, both ways, and no other text.
macro_rules! assert_list {
    ($type:ident: $($variant:ident = $name:literal)*) => {
        assert_names::<$type>(&[$($name),*]);
        $(
            assert_eq!($type::$variant.as_str(), $name);
            assert_eq!(read_as(concat!('"', $name, '"')), Ok($type::$variant));
        )*
    };
}

#[test]
fn a_closed_list_has_its_names_and_no_other() {
    assert_list!(AccountRole: Owner = "owner" Admin = "admin" Member = "member");
    assert_list!(AccountState: Invited = "invited" Active = "active" Suspended = "suspended"
        Offboarding = "offboarding" Deleted = "deleted");
    assert_list!(AccountStateOrder: Active = "active" Suspended = "suspended");
    assert_list!(DomainState: Pending = "pending" Active = "active" Disabled = "disabled");
    assert_list!(AuditAction: AccountSuspended = "accountSuspended"
        AccountReactivated = "accountReactivated" RoleChanged = "roleChanged"
        QuotaChanged = "quotaChanged" DeviceRevoked = "deviceRevoked"
        ReuseRevoked = "reuseRevoked" OffboardingStarted = "offboardingStarted"
        InviteMade = "inviteMade" InviteWithdrawn = "inviteWithdrawn"
        DomainAdded = "domainAdded" DomainActivated = "domainActivated");
    assert_refused::<AuditAction>(&[r#""inviteUsed""#]);
}

#[test]
fn a_property_is_that_of_its_variant() {
    macro_rules! assert_properties {
        ($type:ident: $($variant:ident = $name:literal)*) => {$(
            assert_eq!($type::$variant.as_str(), $name);
            assert_eq!(read_as(concat!('"', $name, '"')), Ok($type::$variant));
        )*};
    }
    assert_properties!(AccountProperty: Id = "id" Login = "login" Role = "role" State = "state"
        QuotaBytes = "quotaBytes" QuotaPending = "quotaPending" Updated = "updated");
    assert_properties!(DomainProperty: Id = "id" Name = "name" State = "state");
    assert_error_hides::<AccountProperty>("MARKER");
    assert_error_hides::<DomainProperty>("MARKER");
}

#[test]
fn inv_7_what_holds_a_login_or_a_name_has_no_debug_text() {
    struct Shown<T>(PhantomData<T>);
    impl<T: Debug> Shown<T> {
        const DEBUG: bool = true;
    }
    trait Otherwise {
        const DEBUG: bool = false;
    }
    impl<T> Otherwise for Shown<T> {}

    let shown = [
        Shown::<AccountObject>::DEBUG,
        Shown::<AccountGetAnswer>::DEBUG,
        Shown::<DomainObject>::DEBUG,
        Shown::<DomainGetAnswer>::DEBUG,
        Shown::<DomainSet>::DEBUG,
        Shown::<DomainCreate>::DEBUG,
    ];
    assert_eq!(shown, [false; 6]);
    // The search does see one where there is one.
    let seen = [Shown::<AccountSet>::DEBUG, Shown::<AuditEntry>::DEBUG];
    assert_eq!(seen, [true; 2]);
}

/// Some of the types have no `Debug`, so a failure shows what they were made from.
fn assert_same<T: Serialize + DeserializeOwned + PartialEq>(
    value: &T,
) -> Result<(), TestCaseError> {
    let read = write(value).and_then(read_as::<T>);
    prop_assert!(read.is_ok_and(|read| read == *value));
    Ok(())
}

fn account() -> impl Strategy<Value = AccountId> {
    any::<[u8; 16]>().prop_map(AccountId)
}

fn domain() -> impl Strategy<Value = DomainId> {
    number().prop_map(DomainId)
}

fn creation() -> impl Strategy<Value = CreationId> {
    "[a-z0-9]{1,8}".prop_filter_map("a creation id", |id| read_as(format!("\"{id}\"")).ok())
}

fn state() -> impl Strategy<Value = DomainState> {
    select(vec![
        DomainState::Pending,
        DomainState::Active,
        DomainState::Disabled,
    ])
}

fn number() -> impl Strategy<Value = UnsignedInt> {
    (0..1_u64 << 53).prop_filter_map("in range", |number| UnsignedInt::try_from(number).ok())
}

fn given<T: Debug + Clone>(value: impl Strategy<Value = T>) -> impl Strategy<Value = Given<T>> {
    prop_oneof![
        Just(Given::Absent),
        Just(Given::Null),
        value.prop_map(Given::Value)
    ]
}

fn role() -> impl Strategy<Value = AccountRole> {
    select(vec![
        AccountRole::Owner,
        AccountRole::Admin,
        AccountRole::Member,
    ])
}

fn patch() -> impl Strategy<Value = AccountPatch> {
    let state = select(vec![
        AccountStateOrder::Active,
        AccountStateOrder::Suspended,
    ]);
    prop_oneof![
        number().prop_map(AccountPatch::Quota),
        (option::of(role()), option::of(state))
            .prop_map(|(role, state)| AccountPatch::Standing { role, state }),
    ]
}

prop_compose! {
    fn entry()(
        (seq, at) in (number(), number()),
        actor in option::of(account()),
        action in select(vec![AuditAction::RoleChanged, AuditAction::ReuseRevoked, AuditAction::DomainAdded]),
        account in option::of(account()),
        role in option::of(role()),
        quota_bytes in option::of(number()),
        domain in option::of(domain()),
    ) -> AuditEntry {
        AuditEntry { seq, at, actor, action, account, role, quota_bytes, domain }
    }
}

proptest! {
    #[test]
    fn a_get_of_accounts_and_its_answer_come_back(
        ids in option::of(vec(account(), 0..4)),
        properties in given(vec(select(vec![AccountProperty::Login, AccountProperty::QuotaPending]), 0..3)),
        id in account(),
        login in option::of(any::<String>()),
        role in option::of(role()),
        state in option::of(select(vec![AccountState::Invited, AccountState::Deleted])),
        (quota_bytes, quota_pending, updated) in (option::of(number()), given(number()), option::of(number())),
    ) {
        let not_found = ids.clone().unwrap_or_default();
        assert_same(&AccountGet { account_id: Install, ids, properties })?;
        let object = AccountObject { id, login, role, state, quota_bytes, quota_pending, updated };
        assert_same(&AccountGetAnswer { account_id: Install, list: vec![object], not_found })?;
    }

    #[test]
    fn a_query_and_a_set_of_accounts_and_their_answers_come_back(
        (start, position, total) in (option::of(number()), number(), number()),
        limit in option::of(1..=256_i64),
        ids in vec(account(), 0..4),
        update in btree_map(account(), patch(), 0..4),
        updated in btree_map(account(), Just(Updated::AsAsked), 0..4),
        not_updated in btree_map(account(), Just(SetError::Only(SetErrorName::Forbidden)), 0..4),
    ) {
        let limit = limit.map(|limit| limit.try_into().unwrap());
        assert_same(&AccountQuery { account_id: Install, position: start, limit })?;
        assert_same(&AccountQueryAnswer { account_id: Install, position, ids, total })?;
        assert_same(&AccountSet { account_id: Install, update })?;
        assert_same(&AccountSetAnswer { account_id: Install, updated, not_updated })?;
    }

    #[test]
    fn a_query_of_the_log_and_its_answer_come_back(
        before in given(number()),
        limit in option::of(1..=256_i64),
        list in vec(entry(), 0..4),
        has_more in any::<bool>(),
    ) {
        let limit = limit.map(|limit| limit.try_into().unwrap());
        assert_same(&AuditLogQuery { account_id: Install, before, limit })?;
        assert_same(&AuditLogQueryAnswer { account_id: Install, list, has_more })?;
    }

    #[test]
    fn a_set_of_domains_and_its_answer_come_back(
        names in option::of(btree_map(creation(), any::<String>(), 0..4)),
        update in option::of(btree_map(domain(), state().prop_map(|state| DomainPatch { state }), 0..4)),
        created in btree_map(creation(), (domain(), state()).prop_map(|(id, state)| DomainCreated { id, state }), 0..4),
        not_created in btree_map(creation(), Just(SetError::Only(SetErrorName::OverQuota)), 0..4),
        updated in btree_map(domain(), Just(Updated::AsAsked), 0..4),
        not_updated in btree_map(domain(), Just(SetError::Only(SetErrorName::NotFound)), 0..4),
    ) {
        let create = names.map(|names| names.into_iter().map(|(id, name)| (id, DomainCreate { name })).collect());
        assert_same(&DomainSet { account_id: Install, create, update })?;
        assert_same(&DomainSetAnswer { account_id: Install, created, not_created, updated, not_updated })?;
    }

    #[test]
    fn a_get_of_domains_and_its_answer_come_back(
        ids in option::of(vec(domain(), 0..4)),
        properties in given(vec(select(vec![DomainProperty::Id, DomainProperty::Name]), 0..3)),
        id in domain(),
        name in option::of(any::<String>()),
        state in option::of(select(vec![DomainState::Pending, DomainState::Disabled])),
    ) {
        let not_found = ids.clone().unwrap_or_default();
        assert_same(&DomainGet { account_id: Install, ids, properties })?;
        assert_same(&DomainGetAnswer {
            account_id: Install,
            list: vec![DomainObject { id, name, state }],
            not_found,
        })?;
    }
}
