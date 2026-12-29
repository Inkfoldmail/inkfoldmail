//! The door from outside: who gets through to the handlers, over a fake store.

use std::collections::BTreeMap;

use inkfold_jmap::{AllowedCall, Caller, DeviceStanding, Handlers, Method, Refusal, Role, call};

/// The methods of B5.6, written out here and not taken from the product code.
const METHODS: [(&str, Method); 23] = [
    ("Mailbox/get", Method::MailboxGet),
    ("Mailbox/changes", Method::MailboxChanges),
    ("Mailbox/set", Method::MailboxSet),
    ("EncryptedEmail/get", Method::EncryptedEmailGet),
    ("EncryptedEmail/query", Method::EncryptedEmailQuery),
    ("EncryptedEmail/changes", Method::EncryptedEmailChanges),
    ("EncryptedEmail/set", Method::EncryptedEmailSet),
    ("EncryptedEmail/import", Method::EncryptedEmailImport),
    ("Thread/get", Method::ThreadGet),
    ("EmailSubmission/set", Method::EmailSubmissionSet),
    ("Key/get", Method::KeyGet),
    ("Key/set", Method::KeySet),
    ("Device/get", Method::DeviceGet),
    ("Device/set", Method::DeviceSet),
    ("Device/revoke", Method::DeviceRevoke),
    ("Device/renewCert", Method::DeviceRenewCert),
    ("Alias/get", Method::AliasGet),
    ("Alias/set", Method::AliasSet),
    ("KeyLookup/query", Method::KeyLookupQuery),
    ("Feedback/set", Method::FeedbackSet),
    ("PushSubscription/get", Method::PushSubscriptionGet),
    ("PushSubscription/set", Method::PushSubscriptionSet),
    ("Quota/get", Method::QuotaGet),
];

/// The accounts of the fake store, each with the role of its holder. `OTHERS` has a second one of each.
const CALLERS: [(&str, Role); 3] = [
    ("m1", Role::Member),
    ("a1", Role::Admin),
    ("o1", Role::Owner),
];
const OTHERS: [&str; 3] = ["m2", "a2", "o2"];

/// A store that notes which account each call touched.
struct FakeStore {
    accounts: BTreeMap<&'static str, Vec<Method>>,
}

impl FakeStore {
    fn new() -> Self {
        let ids = CALLERS.map(|(id, _)| id).into_iter().chain(OTHERS);
        Self {
            accounts: ids.map(|id| (id, Vec::new())).collect(),
        }
    }

    /// Every call that reached the store, with its account.
    fn touched(&self) -> Vec<(&'static str, Method)> {
        let calls = self.accounts.iter();
        calls
            .flat_map(|(id, methods)| methods.iter().map(|method| (*id, *method)))
            .collect()
    }
}

impl Handlers for FakeStore {
    type Answer = Method;

    fn handle(&mut self, call: AllowedCall<'_>) -> Method {
        let account = self.accounts.get_mut(call.account());
        account
            .expect("an account of the store")
            .push(call.method());
        call.method()
    }
}

fn registered(account: &str, role: Role) -> Caller<'_> {
    Caller {
        account,
        role,
        device: DeviceStanding::Registered,
    }
}

/// A device that is not registered gets nowhere, whatever its role and whatever else is wrong.
fn only_a_registered_device_may_call(method: &str) {
    for (own, role) in CALLERS {
        for (device, refusal) in [
            (DeviceStanding::Revoked, Refusal::RevokedDevice),
            (DeviceStanding::NotProven, Refusal::UnprovenDevice),
        ] {
            let mut store = FakeStore::new();
            let caller = Caller {
                account: own,
                role,
                device,
            };
            for account in [Some(own), Some("m2"), None] {
                let answer = call(caller, method, account, &mut store);
                assert_eq!(answer, Err(refusal), "{role:?}");
            }
            assert_eq!(store.touched(), [], "{role:?}");
        }
    }
}

macro_rules! inv_4 {
    ($($test:ident: $method:literal,)*) => {
        $(#[test]
        fn $test() {
            only_a_registered_device_may_call($method);
        })*

        #[test]
        fn inv_4_has_a_test_for_every_method() {
            assert_eq!([$($method),*], METHODS.map(|(name, _)| name));
        }
    };
}

inv_4! {
    inv_4_mailbox_get: "Mailbox/get",
    inv_4_mailbox_changes: "Mailbox/changes",
    inv_4_mailbox_set: "Mailbox/set",
    inv_4_encrypted_email_get: "EncryptedEmail/get",
    inv_4_encrypted_email_query: "EncryptedEmail/query",
    inv_4_encrypted_email_changes: "EncryptedEmail/changes",
    inv_4_encrypted_email_set: "EncryptedEmail/set",
    inv_4_encrypted_email_import: "EncryptedEmail/import",
    inv_4_thread_get: "Thread/get",
    inv_4_email_submission_set: "EmailSubmission/set",
    inv_4_key_get: "Key/get",
    inv_4_key_set: "Key/set",
    inv_4_device_get: "Device/get",
    inv_4_device_set: "Device/set",
    inv_4_device_revoke: "Device/revoke",
    inv_4_device_renew_cert: "Device/renewCert",
    inv_4_alias_get: "Alias/get",
    inv_4_alias_set: "Alias/set",
    inv_4_key_lookup_query: "KeyLookup/query",
    inv_4_feedback_set: "Feedback/set",
    inv_4_push_subscription_get: "PushSubscription/get",
    inv_4_push_subscription_set: "PushSubscription/set",
    inv_4_quota_get: "Quota/get",
}

#[test]
fn inv_11_every_method_reaches_only_the_callers_own_account() {
    for (name, method) in METHODS {
        for (own, role) in CALLERS {
            let caller = registered(own, role);
            let mut store = FakeStore::new();
            // The last ones differ from the caller's id by a case, a space or their length.
            let near = [own.to_uppercase(), format!("{own} "), own[..1].to_owned()];
            let foreign = CALLERS.map(|(id, _)| id).into_iter().chain(OTHERS);
            let foreign = foreign.filter(|id| *id != own);
            let foreign = foreign.chain(["nobody", "install", ""]);
            for id in foreign.chain(near.iter().map(String::as_str)) {
                let answer = call(caller, name, Some(id), &mut store);
                assert_eq!(
                    answer,
                    Err(Refusal::NotOwnAccount),
                    "{name}, {role:?}, {id:?}"
                );
            }
            let answer = call(caller, name, None, &mut store);
            assert_eq!(answer, Err(Refusal::NoAccount), "{name}, {role:?}");
            assert_eq!(store.touched(), [], "{name}, {role:?}");

            assert_eq!(call(caller, name, Some(own), &mut store), Ok(method));
            assert_eq!(store.touched(), [(own, method)]);
        }
    }
}

#[test]
fn a_method_outside_the_list_is_refused() {
    let mut store = FakeStore::new();
    for name in [
        "",
        "Mailbox",
        "mailbox/get",
        "Mailbox/get ",
        "Mailbox/query",
        "Email/get",
        // Admin methods of B5.10.
        "Account/set",
        "Install/get",
    ] {
        for account in [Some("o1"), Some("m2"), None] {
            let answer = call(registered("o1", Role::Owner), name, account, &mut store);
            assert_eq!(answer, Err(Refusal::UnknownMethod), "{name:?}");
        }
    }
    assert_eq!(store.touched(), []);
}

#[test]
fn a_device_is_judged_before_the_method() {
    let caller = Caller {
        device: DeviceStanding::Revoked,
        ..registered("m1", Role::Member)
    };
    let answer = call(caller, "Email/get", None, &mut FakeStore::new());
    assert_eq!(answer, Err(Refusal::RevokedDevice));
}

#[test]
fn inv_7_a_refusal_shows_nothing_of_the_input() {
    const MARKER: &str = "canary";
    let caller = registered("m1", Role::Member);
    let mut store = FakeStore::new();
    for (method, account) in [(MARKER, None), ("Mailbox/get", Some(MARKER))] {
        let refusal = call(caller, method, account, &mut store).unwrap_err();
        let text = format!("{refusal:?} {refusal}");
        assert!(!text.contains(MARKER), "{text}");
    }
}

#[test]
fn a_refusal_says_which_check_failed() {
    for (refusal, text) in [
        (Refusal::RevokedDevice, "the device is revoked"),
        (Refusal::UnprovenDevice, "the device is not proven"),
        (Refusal::UnknownMethod, "no such method"),
        (Refusal::NoRow, "the method has no authorisation row"),
        (Refusal::RoleTooLow, "the role is too low"),
        (Refusal::NoAccount, "the call names no account"),
        (Refusal::NotOwnAccount, "the account is not the caller's"),
    ] {
        assert_eq!(refusal.to_string(), text);
    }
}
