use super::*;

const ROLES: [Role; 3] = [Role::Owner, Role::Admin, Role::Member];

/// SCR-073, change 2, written out by hand: each method with its reach for an owner, an administrator and a
/// member.
const EXPECTED: [(&str, AdminMethod, [Reach; 3]); 8] = [
    (
        "Account/get",
        AdminMethod::AccountGet,
        [Reach::All, Reach::All, Reach::Own],
    ),
    (
        "Account/query",
        AdminMethod::AccountQuery,
        [Reach::All, Reach::All, Reach::Own],
    ),
    (
        "Account/set",
        AdminMethod::AccountSet,
        [Reach::AllButSelf, Reach::Members, Reach::None],
    ),
    (
        "AuditLog/query",
        AdminMethod::AuditLogQuery,
        [Reach::All, Reach::All, Reach::Own],
    ),
    (
        "Domain/get",
        AdminMethod::DomainGet,
        [Reach::All, Reach::All, Reach::All],
    ),
    (
        "Device/revoke",
        AdminMethod::DeviceRevoke,
        [Reach::AllButSelf, Reach::Members, Reach::None],
    ),
    (
        "Account/offboard",
        AdminMethod::AccountOffboard,
        [Reach::AllButSelf, Reach::Members, Reach::None],
    ),
    // SCR-070, decision 10: which role an administrator may give is judged by `InviteScope`.
    (
        "Invite/set",
        AdminMethod::InviteSet,
        [Reach::All, Reach::Members, Reach::None],
    ),
];

#[test]
fn inv_11_every_method_and_role_has_the_reach_of_the_request() {
    for (name, method, reaches) in EXPECTED {
        for (role, reach) in ROLES.into_iter().zip(reaches) {
            let expected = if reach == Reach::None {
                Err(Refusal::RoleTooLow)
            } else {
                Ok((method, reach))
            };
            let found = judge(role, name, 1).map(|allowed| (allowed.method(), allowed.reach()));
            assert_eq!(found, expected, "{name} {role:?}");
        }
    }
    assert_eq!(ADMIN_TABLE.len(), EXPECTED.len() * ROLES.len());
}

/// The names of B5.10 that version 1 does not have, the recovery of an organisation first (INV-12).
#[test]
fn inv_12_every_other_name_is_an_unknown_method() {
    for name in [
        "OrgRecovery/get",
        "OrgRecovery/set",
        "Domain/set",
        "Address/get",
        "Address/set",
        "Install/get",
        "Install/set",
        // What an administrator never does to another account, and names that only look like one of ours.
        "Device/get",
        "Device/set",
        "Device/renewCert",
        "Key/get",
        "Key/set",
        "EncryptedEmail/get",
        "account/get",
        "Account/get ",
        "Account",
        "",
    ] {
        for role in ROLES {
            assert_eq!(judge(role, name, 0), Err(Refusal::UnknownMethod), "{name}");
        }
    }
}

#[test]
fn inv_12_invite_set_is_a_method_that_a_member_may_not_call() {
    for role in [Role::Owner, Role::Admin] {
        let allowed = judge(role, "Invite/set", 1).map(|allowed| allowed.method());
        assert_eq!(allowed, Ok(AdminMethod::InviteSet), "{role:?}");
    }
    assert_eq!(
        judge(Role::Member, "Invite/set", 1),
        Err(Refusal::RoleTooLow)
    );
}

#[test]
fn a_row_that_is_missing_or_stands_twice_is_refused() {
    let row = (AdminMethod::AccountSet, Role::Owner, Reach::All);
    let other_method = (AdminMethod::AccountGet, Role::Owner, Reach::All);
    let other_role = (AdminMethod::AccountSet, Role::Admin, Reach::All);
    let verdict =
        |table: &[_]| judge_by(table, Role::Owner, "Account/set", 1).map(|allowed| allowed.reach());
    assert_eq!(verdict(&[other_method, other_role]), Err(Refusal::NoRow));
    assert_eq!(verdict(&[row, row]), Err(Refusal::NoRow));
    assert_eq!(
        verdict(&[other_method, row, other_role]),
        Ok(Reach::All),
        "rows of another method or role do not count"
    );
}

#[test]
fn a_call_has_at_most_256_objects() {
    for (name, _, _) in EXPECTED {
        assert!(judge(Role::Owner, name, 256).is_ok(), "{name}");
        assert_eq!(
            judge(Role::Owner, name, 257),
            Err(Refusal::TooManyObjects),
            "{name}"
        );
    }
}

/// SCR-061, 1.7: method, row, role, number of objects.
#[test]
fn a_call_that_is_wrong_twice_gets_the_first_refusal() {
    let none = (AdminMethod::AccountSet, Role::Member, Reach::None);
    for (table, name, expected) in [
        (&[][..], "OrgRecovery/get", Refusal::UnknownMethod),
        (&[], "Account/set", Refusal::NoRow),
        (&[none, none], "Account/set", Refusal::NoRow),
        (&[none], "Account/set", Refusal::RoleTooLow),
    ] {
        assert_eq!(judge_by(table, Role::Member, name, 257), Err(expected));
    }
}

#[test]
fn inv_11_a_reach_lets_through_only_its_accounts() {
    let (actor, other) = (AccountId([1; 16]), AccountId([2; 16]));
    // The caller's own account, then another one, each as owner, administrator and member.
    for (reach, own, others) in [
        (Reach::All, [true; 3], [true; 3]),
        (Reach::AllButSelf, [false; 3], [true; 3]),
        (Reach::Members, [false; 3], [false, false, true]),
        (Reach::Own, [true; 3], [false; 3]),
        (Reach::None, [false; 3], [false; 3]),
    ] {
        let to = |target| ROLES.map(|role| reaches(reach, actor, target, role));
        assert_eq!(to(actor), own, "{reach:?}, own");
        assert_eq!(to(other), others, "{reach:?}, other");
    }
}
