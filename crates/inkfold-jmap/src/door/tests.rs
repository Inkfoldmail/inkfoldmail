//! The table and what only a table other than the real one can show.

use inkfold_wire::MethodErrorType;

use super::{Caller, DeviceStanding, Refusal, Role, Row, Scope, TABLE, judge};
use crate::method::{METHODS, Method};

/// The rows as the card has them, written out here and not taken from the product code.
const ROWS: [Row; 24] = [
    (Method::MailboxGet, Role::Member, Scope::OwnAccount),
    (Method::MailboxChanges, Role::Member, Scope::OwnAccount),
    (Method::MailboxSet, Role::Member, Scope::OwnAccount),
    (Method::EncryptedEmailGet, Role::Member, Scope::OwnAccount),
    (Method::EncryptedEmailQuery, Role::Member, Scope::OwnAccount),
    (
        Method::EncryptedEmailChanges,
        Role::Member,
        Scope::OwnAccount,
    ),
    (Method::EncryptedEmailSet, Role::Member, Scope::OwnAccount),
    (
        Method::EncryptedEmailImport,
        Role::Member,
        Scope::OwnAccount,
    ),
    (Method::ThreadGet, Role::Member, Scope::OwnAccount),
    (Method::EmailSubmissionGet, Role::Member, Scope::OwnAccount),
    (Method::EmailSubmissionSet, Role::Member, Scope::OwnAccount),
    (Method::KeyGet, Role::Member, Scope::OwnAccount),
    (Method::KeySet, Role::Member, Scope::OwnAccount),
    (Method::DeviceGet, Role::Member, Scope::OwnAccount),
    (Method::DeviceSet, Role::Member, Scope::OwnAccount),
    (Method::DeviceRevoke, Role::Member, Scope::OwnAccount),
    (Method::DeviceRenewCert, Role::Member, Scope::OwnAccount),
    (Method::AliasGet, Role::Member, Scope::OwnAccount),
    (Method::AliasSet, Role::Member, Scope::OwnAccount),
    (Method::KeyLookupQuery, Role::Member, Scope::OwnAccount),
    (Method::FeedbackSet, Role::Member, Scope::OwnAccount),
    (Method::PushSubscriptionGet, Role::Member, Scope::OwnAccount),
    (Method::PushSubscriptionSet, Role::Member, Scope::OwnAccount),
    (Method::QuotaGet, Role::Member, Scope::OwnAccount),
];

const ROLES: [Role; 3] = [Role::Member, Role::Admin, Role::Owner];

fn verdict(
    table: &[Row],
    role: Role,
    method: &str,
    account: Option<&str>,
) -> Result<Method, Refusal> {
    let caller = Caller {
        account: "a1",
        role,
        device: DeviceStanding::Registered,
    };
    let using = METHODS.iter().map(|row| row.2.to_owned());
    let using: Vec<_> = using.collect();
    judge(table, caller, &using, method, account).map(|allowed| allowed.method())
}

#[test]
fn the_table_has_the_expected_rows() {
    assert_eq!(TABLE, ROWS);
}

#[test]
fn every_method_has_exactly_one_row_and_one_name() {
    assert_eq!(METHODS.len(), 24);
    for (name, method, _) in METHODS {
        let rows = TABLE.iter().filter(|row| row.0 == *method).count();
        assert_eq!(rows, 1, "rows of {name}");
        let names = METHODS.iter().filter(|known| known.1 == *method).count();
        assert_eq!(names, 1, "names of {method:?}");
    }
}

#[test]
fn a_method_without_a_row_is_refused() {
    let table = [(Method::MailboxGet, Role::Member, Scope::OwnAccount)];
    for role in ROLES {
        let own = Some("a1");
        assert_eq!(
            verdict(&table, role, "Mailbox/set", own),
            Err(Refusal::NoRow)
        );
        assert_eq!(
            verdict(&table, role, "Mailbox/get", own),
            Ok(Method::MailboxGet)
        );
    }
}

#[test]
fn a_role_below_the_row_is_refused() {
    let table = [
        (Method::MailboxGet, Role::Member, Scope::OwnAccount),
        (Method::AliasSet, Role::Admin, Scope::OwnAccount),
        (Method::KeySet, Role::Owner, Scope::OwnAccount),
    ];
    let low = Err(Refusal::RoleTooLow);
    for (name, expected) in [
        ("Mailbox/get", [Ok(Method::MailboxGet); 3]),
        (
            "Alias/set",
            [low, Ok(Method::AliasSet), Ok(Method::AliasSet)],
        ),
        ("Key/set", [low, low, Ok(Method::KeySet)]),
    ] {
        let found = ROLES.map(|role| verdict(&table, role, name, Some("a1")));
        assert_eq!(found, expected, "{name}");
    }
}

#[test]
fn the_row_and_the_role_come_before_the_account() {
    let table = [(Method::KeySet, Role::Owner, Scope::OwnAccount)];
    for account in [None, Some("b2")] {
        let found = ["Key/get", "Key/set"].map(|name| verdict(&table, Role::Admin, name, account));
        assert_eq!(found, [Err(Refusal::NoRow), Err(Refusal::RoleTooLow)]);
    }
}

#[test]
fn a_refusal_says_which_check_failed() {
    for (refusal, text, name) in [
        (
            Refusal::UnknownMethod,
            "no such method",
            MethodErrorType::UnknownMethod,
        ),
        (
            Refusal::NoRow,
            "the method has no authorisation row",
            MethodErrorType::ServerFail,
        ),
        (
            Refusal::RoleTooLow,
            "the role is too low",
            MethodErrorType::Forbidden,
        ),
        (
            Refusal::NoAccount,
            "the call names no account",
            MethodErrorType::InvalidArguments,
        ),
        (
            Refusal::NotOwnAccount,
            "the account is not the caller's",
            MethodErrorType::Forbidden,
        ),
    ] {
        assert_eq!(refusal.to_string(), text);
        assert_eq!(MethodErrorType::from(refusal), name);
    }
}
