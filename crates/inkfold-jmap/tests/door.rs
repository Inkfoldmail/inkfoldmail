#![forbid(unsafe_code)]
//! The door from outside: whole requests, who gets through to the handlers, and the bytes of the answers, over
//! a fake store.
//!
//! `cfg(test)` is always on here. Clippy allows `unwrap` in helpers only where it sees that.

use std::collections::BTreeMap;

use inkfold_jmap::{
    AdminCall, AllowedCall, Caller, DeviceStanding, Handlers, Method, RequestRefusal, Role,
    read_request, run_request,
};
use inkfold_wire::{
    Answer, Arguments, Budget, ChangesArgs, EmailId, Error, FixedBytes, Get, MethodErrorType,
    Response,
};

const CORE: &str = "urn:ietf:params:jmap:core";
const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
const CRYPTO: &str = "urn:x-inkfoldmail:crypto";
const SERVED: [&str; 3] = [CORE, SUBMISSION, CRYPTO];

/// The methods of B5.6 and SCR-061, each with its capability, written out here and not taken from the product code.
const METHODS: [(&str, Method, &str); 24] = [
    ("Mailbox/get", Method::MailboxGet, CRYPTO),
    ("Mailbox/changes", Method::MailboxChanges, CRYPTO),
    ("Mailbox/set", Method::MailboxSet, CRYPTO),
    ("EncryptedEmail/get", Method::EncryptedEmailGet, CRYPTO),
    ("EncryptedEmail/query", Method::EncryptedEmailQuery, CRYPTO),
    (
        "EncryptedEmail/changes",
        Method::EncryptedEmailChanges,
        CRYPTO,
    ),
    ("EncryptedEmail/set", Method::EncryptedEmailSet, CRYPTO),
    (
        "EncryptedEmail/import",
        Method::EncryptedEmailImport,
        CRYPTO,
    ),
    ("Thread/get", Method::ThreadGet, CRYPTO),
    (
        "EmailSubmission/get",
        Method::EmailSubmissionGet,
        SUBMISSION,
    ),
    (
        "EmailSubmission/set",
        Method::EmailSubmissionSet,
        SUBMISSION,
    ),
    ("Key/get", Method::KeyGet, CRYPTO),
    ("Key/set", Method::KeySet, CRYPTO),
    ("Device/get", Method::DeviceGet, CRYPTO),
    ("Device/set", Method::DeviceSet, CRYPTO),
    ("Device/revoke", Method::DeviceRevoke, CRYPTO),
    ("Device/renewCert", Method::DeviceRenewCert, CRYPTO),
    ("Alias/get", Method::AliasGet, CRYPTO),
    ("Alias/set", Method::AliasSet, CRYPTO),
    ("KeyLookup/query", Method::KeyLookupQuery, CRYPTO),
    ("Feedback/set", Method::FeedbackSet, CRYPTO),
    ("PushSubscription/get", Method::PushSubscriptionGet, CORE),
    ("PushSubscription/set", Method::PushSubscriptionSet, CORE),
    ("Quota/get", Method::QuotaGet, CRYPTO),
];

/// In the list, but not in version 1 (SCR-061, 3.5 and 14).
const DEFERRED: [Method; 2] = [Method::EncryptedEmailImport, Method::FeedbackSet];

/// Accounts that exist, each with the role of its holder. `OTHERS` has a second one of each.
const CALLERS: [(&str, Role); 3] = [
    ("m1", Role::Member),
    ("a1", Role::Admin),
    ("o1", Role::Owner),
];
const OTHERS: [&str; 3] = ["m2", "a2", "o2"];

const AMPLE: Budget = Budget {
    bytes: 1 << 20,
    items: 1 << 16,
    depth: 16,
};

/// SCR-060, decision 2.
const MAX_ANSWERED: usize = 7_339_008;

/// A store that only notes which account each call touched, and answers `{}`.
#[derive(Default)]
struct FakeStore {
    touched: Vec<(String, Method)>,
}

impl Handlers for FakeStore {
    fn handle(&mut self, call: AllowedCall<'_>, _: Arguments) -> Result<Answer, MethodErrorType> {
        self.touched
            .push((call.account().to_owned(), call.method()));
        Ok(empty())
    }
}

/// Handlers made of a function.
struct With<F>(F);

impl<F: FnMut(Method, Arguments) -> Result<Answer, MethodErrorType>> Handlers for With<F> {
    fn handle(
        &mut self,
        call: AllowedCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        self.0(call.method(), arguments)
    }
}

#[cfg(test)]
fn empty() -> Answer {
    Answer::of(&BTreeMap::<String, String>::new()).unwrap()
}

fn registered(account: &str, role: Role) -> Caller<'_> {
    Caller {
        account,
        role,
        device: DeviceStanding::Registered,
    }
}

const MEMBER: Caller<'static> = Caller {
    account: "m1",
    role: Role::Member,
    device: DeviceStanding::Registered,
};

/// A request that uses these capabilities, with these calls as JSON.
fn request(using: &[&str], calls: &[String]) -> String {
    let calls = calls.join(",");
    format!(r#"{{"using":{using:?},"methodCalls":[{calls}]}}"#)
}

/// A call with the id `c0`. `more` is what stands behind the account, with its comma.
fn call(name: &str, account: Option<&str>, more: &str) -> String {
    let account = account.map(|id| format!(r#""accountId":"{id}""#));
    let account = account.unwrap_or_default();
    format!(r#"["{name}",{{{account}{more}}},"c0"]"#)
}

/// Handlers that note every call and answer each with `{}`.
#[derive(Default)]
struct Noted(Vec<String>);

impl Handlers for Noted {
    fn handle(&mut self, call: AllowedCall<'_>, _: Arguments) -> Result<Answer, MethodErrorType> {
        self.0
            .push(format!("{:?} {}", call.method(), call.account()));
        Ok(empty())
    }

    fn administers(&self, name: &str) -> bool {
        ADMIN_METHODS.contains(&name)
    }

    fn administer(&mut self, call: AdminCall<'_>, _: Arguments) -> Result<Answer, MethodErrorType> {
        self.0.push(format!("{} {}", call.name(), call.account()));
        Ok(empty())
    }
}

/// `serve` of the crate, for every test of this file. Before it, a look with handlers of its own that both halves give
/// what `serve` gives; and `run_request` by itself refuses a device that is not registered.
#[cfg(test)]
fn serve<H: Handlers>(
    caller: Caller<'_>,
    body: &[u8],
    budget: &mut Budget,
    served: &[&str],
    handlers: &mut H,
) -> Result<Response, RequestRefusal> {
    let bytes = |response: Response| response.finish(&FixedBytes([0; 32])).unwrap();
    let (mut left, mut noted) = (*budget, Noted::default());
    let read = read_request(body, &mut left, served);
    let refusal = match caller.device {
        DeviceStanding::Registered => None,
        DeviceStanding::Revoked => Some(RequestRefusal::RevokedDevice),
        DeviceStanding::NotProven => Some(RequestRefusal::UnprovenDevice),
    };
    if refusal.is_some() {
        if let Ok(request) = read {
            assert_eq!(run_request(caller, request, &mut noted).err(), refusal);
        }
        assert_eq!(noted.0, [""; 0]);
    } else {
        let halves = read.and_then(|request| run_request(caller, request, &mut noted));
        let (mut left_whole, mut noted_whole) = (*budget, Noted::default());
        let whole = inkfold_jmap::serve(caller, body, &mut left_whole, served, &mut noted_whole);
        assert_eq!(halves.map(bytes), whole.map(bytes));
        assert_eq!((left, noted.0), (left_whole, noted_whole.0));
    }
    inkfold_jmap::serve(caller, body, budget, served, handlers)
}

#[test]
fn run_request_refuses_a_device_that_is_not_registered_by_itself() {
    for (device, refusal) in [
        (DeviceStanding::Revoked, RequestRefusal::RevokedDevice),
        (DeviceStanding::NotProven, RequestRefusal::UnprovenDevice),
    ] {
        let body = request(&SERVED, &[call("Quota/get", Some("m1"), "")]);
        let read = read_request(body.as_bytes(), &mut AMPLE.clone(), &SERVED).ok();
        let mut store = FakeStore::default();
        let caller = Caller { device, ..MEMBER };
        let answer = run_request(caller, read.unwrap(), &mut store);
        assert_eq!(answer.err(), Some(refusal));
        assert_eq!(store.touched, []);
    }
}

/// The entries of the response, without what stands around them.
#[cfg(test)]
fn ask(
    caller: Caller<'_>,
    body: &str,
    handlers: &mut impl Handlers,
) -> Result<String, RequestRefusal> {
    let response = serve(
        caller,
        body.as_bytes(),
        &mut AMPLE.clone(),
        &SERVED,
        handlers,
    )?;
    let body = String::from_utf8(response.finish(&FixedBytes([0; 32])).unwrap()).unwrap();
    let body = body.strip_prefix(r#"{"methodResponses":["#).unwrap();
    let (entries, _) = body.rsplit_once(r#"],"sessionState":"#).unwrap();
    Ok(entries.to_owned())
}

/// Asks for one call, with every capability in `using`.
#[cfg(test)]
fn ask_one(caller: Caller<'_>, call: String, handlers: &mut impl Handlers) -> String {
    ask(caller, &request(&SERVED, &[call]), handlers).unwrap()
}

fn error(kind: &str) -> String {
    format!(r#"["error",{{"type":"{kind}"}},"c0"]"#)
}

/// What a call that the door lets through gives with the `FakeStore`.
fn passed(name: &str, method: Method) -> String {
    if DEFERRED.contains(&method) {
        return error("unknownMethod");
    }
    format!(r#"["{name}",{{}},"c0"]"#)
}

/// `count` texts of a list, all alike and none an id.
fn list(count: usize) -> String {
    vec![r#""?""#; count].join(",")
}

/// `count` members of an object.
fn members(count: usize) -> String {
    let members: Vec<_> = (0..count).map(|n| format!(r#""k{n}":{{}}"#)).collect();
    members.join(",")
}

/// A device that is not registered gets nowhere, whatever its role and whatever else is wrong. Nothing of the
/// body is read.
fn only_a_registered_device_may_call(method: &str) {
    for (own, role) in CALLERS {
        for (device, refusal) in [
            (DeviceStanding::Revoked, RequestRefusal::RevokedDevice),
            (DeviceStanding::NotProven, RequestRefusal::UnprovenDevice),
        ] {
            let mut store = FakeStore::default();
            let caller = Caller {
                account: own,
                role,
                device,
            };
            let calls = [Some(own), Some("m2"), None].map(|account| call(method, account, ""));
            let bodies = calls.map(|call| request(&SERVED, &[call]));
            for body in bodies.into_iter().chain([method.to_owned()]) {
                let mut left = AMPLE;
                let answer = serve(caller, body.as_bytes(), &mut left, &SERVED, &mut store);
                assert_eq!(answer.err(), Some(refusal), "{role:?}");
                assert_eq!(left, AMPLE, "{role:?}");
            }
            assert_eq!(store.touched, [], "{role:?}");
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
            assert_eq!([$($method),*], METHODS.map(|(name, ..)| name));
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
    inv_4_email_submission_get: "EmailSubmission/get",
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
    for (name, method, _) in METHODS {
        for (own, role) in CALLERS {
            let caller = registered(own, role);
            let mut store = FakeStore::default();
            // The last ones differ from the caller's id by a case, a space or their length.
            let near = [own.to_uppercase(), format!("{own} "), own[..1].to_owned()];
            let foreign = CALLERS.map(|(id, _)| id).into_iter().chain(OTHERS);
            let foreign = foreign.filter(|id| *id != own);
            let foreign = foreign.chain(["nobody", "install", "", "?/\u{e9}"]);
            for id in foreign.chain(near.iter().map(String::as_str)) {
                let answer = ask_one(caller, call(name, Some(id), ""), &mut store);
                assert_eq!(answer, error("forbidden"), "{name}, {role:?}, {id:?}");
            }
            let no_text = [
                "null".to_owned(),
                "1".to_owned(),
                format!(r#"["{own}"]"#),
                format!(r#"{{"{own}":"{own}"}}"#),
            ];
            let no_text = no_text.map(|value| format!(r#""accountId":{value}"#));
            for wrong in no_text.iter().map(String::as_str).chain([""]) {
                let answer = ask_one(caller, call(name, None, wrong), &mut store);
                assert_eq!(
                    answer,
                    error("invalidArguments"),
                    "{name}, {role:?}, {wrong}"
                );
            }
            assert_eq!(store.touched, [], "{name}, {role:?}");

            let answer = ask_one(caller, call(name, Some(own), ""), &mut store);
            assert_eq!(answer, passed(name, method));
            let reached = [(own.to_owned(), method)];
            let reached = &reached[..usize::from(!DEFERRED.contains(&method))];
            assert_eq!(store.touched, reached, "{name}, {role:?}");
        }
    }
}

#[test]
fn a_method_outside_the_list_is_refused() {
    let mut store = FakeStore::default();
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
            let answer = ask_one(
                registered("o1", Role::Owner),
                call(name, account, ""),
                &mut store,
            );
            assert_eq!(answer, error("unknownMethod"), "{name:?}");
        }
    }
    assert_eq!(store.touched, []);
}

const ADMIN: &str = "urn:x-inkfoldmail:admin";
const ADMIN_SERVED: [&str; 4] = [CORE, SUBMISSION, CRYPTO, ADMIN];

/// The administration methods of SCR-073 that wait for nothing.
const ADMIN_METHODS: [&str; 5] = [
    "Account/get",
    "Account/query",
    "Account/set",
    "AuditLog/query",
    "Domain/get",
];

/// Administration as `vault-core` will join it, with a judge that knows one rule: a member may not call a `/set`
/// or a `/revoke`. It notes what it was given.
#[derive(Default)]
struct Install {
    names: Vec<&'static str>,
    administered: Vec<(String, String, Role, usize)>,
    handled: Vec<(String, Method)>,
}

impl Install {
    fn new(names: &[&'static str]) -> Self {
        Self {
            names: names.to_vec(),
            ..Self::default()
        }
    }
}

impl Handlers for Install {
    fn handle(&mut self, call: AllowedCall<'_>, _: Arguments) -> Result<Answer, MethodErrorType> {
        self.handled
            .push((call.account().to_owned(), call.method()));
        Ok(empty())
    }

    fn administers(&self, name: &str) -> bool {
        self.names.contains(&name)
    }

    fn administer(
        &mut self,
        call: AdminCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        assert_eq!(arguments.text("accountId"), Some("install"));
        let (name, account) = (call.name().to_owned(), call.account().to_owned());
        self.administered
            .push((name, account, call.role(), call.objects()));
        let writes = ["/set", "/revoke", "/offboard"]
            .iter()
            .any(|verb| call.name().ends_with(verb));
        if writes && call.role() == Role::Member {
            return Err(MethodErrorType::Forbidden);
        }
        if call.objects() > 256 {
            return Err(MethodErrorType::RequestTooLarge);
        }
        Ok(by_install())
    }
}

#[cfg(test)]
fn by_install() -> Answer {
    Answer::of(&BTreeMap::from([("by", "install")])).unwrap()
}

fn administered(name: &str) -> String {
    format!(r#"["{name}",{{"by":"install"}},"c0"]"#)
}

/// As `ask`, on a server that shows the admin capability too.
#[cfg(test)]
fn ask_admin(
    caller: Caller<'_>,
    body: &str,
    handlers: &mut impl Handlers,
) -> Result<String, RequestRefusal> {
    let mut left = AMPLE;
    let answer = serve(caller, body.as_bytes(), &mut left, &ADMIN_SERVED, handlers)?;
    let body = String::from_utf8(answer.finish(&FixedBytes([0; 32])).unwrap()).unwrap();
    let body = body.strip_prefix(r#"{"methodResponses":["#).unwrap();
    let (entries, _) = body.rsplit_once(r#"],"sessionState":"#).unwrap();
    Ok(entries.to_owned())
}

/// One call, with these capabilities in `using`.
#[cfg(test)]
fn ask_install(
    caller: Caller<'_>,
    using: &[&str],
    call: String,
    handlers: &mut impl Handlers,
) -> String {
    ask_admin(caller, &request(using, &[call]), handlers).unwrap()
}

/// The account and the role are the caller's, also if the arguments name others.
#[test]
fn a_call_to_install_reaches_administration_as_the_caller() {
    let others = r#","account":"o2","role":"owner","caller":{"accountId":"o2"}"#;
    for name in ADMIN_METHODS {
        for (own, role) in CALLERS {
            for more in ["", others] {
                let mut install = Install::new(&ADMIN_METHODS);
                let call = call(name, Some("install"), more);
                let answer = ask_install(registered(own, role), &[ADMIN], call, &mut install);
                let expected = if name == "Account/set" && role == Role::Member {
                    error("forbidden")
                } else {
                    administered(name)
                };
                assert_eq!(answer, expected, "{name}, {role:?}");
                let seen = [(name.to_owned(), own.to_owned(), role, 0)];
                assert_eq!(install.administered, seen);
                assert_eq!(install.handled, []);
            }
        }
    }
}

/// SCR-073, change 2: without the exact id, or without the capability in `using`, no such name exists.
#[test]
fn an_administration_method_needs_install_and_the_capability() {
    for name in ADMIN_METHODS {
        for (own, role) in CALLERS {
            let mut install = Install::new(&ADMIN_METHODS);
            let caller = registered(own, role);
            let texts = [own, "m2", "", "Install", "install "];
            let calls = texts.map(|account| call(name, Some(account), ""));
            let no_text = ["", r#""accountId":["install"]"#, r#""accountId":null"#];
            let no_text = no_text.map(|more| call(name, None, more));
            for call in calls.into_iter().chain(no_text) {
                let answer = ask_install(caller, &ADMIN_SERVED, call.clone(), &mut install);
                assert_eq!(answer, error("unknownMethod"), "{call}");
            }
            for using in [&SERVED[..], &[]] {
                let call = call(name, Some("install"), "");
                let answer = ask_install(caller, using, call, &mut install);
                assert_eq!(answer, error("unknownMethod"), "{name}, {using:?}");
            }
            assert_eq!(install.administered, []);
            assert_eq!(install.handled, []);
        }
    }
}

#[test]
fn none_of_the_24_methods_reaches_anything_through_install() {
    for (name, ..) in METHODS {
        for (own, role) in CALLERS {
            let mut install = Install::new(&ADMIN_METHODS);
            let call = call(name, Some("install"), "");
            let caller = registered(own, role);
            let answer = ask_install(caller, &ADMIN_SERVED, call, &mut install);
            assert_eq!(answer, error("forbidden"), "{name}, {role:?}");
            assert_eq!(install.administered, []);
            assert_eq!(install.handled, []);
        }
    }
}

/// The one name in both lists (AF-33): the account chooses the list, also when `using` has both capabilities.
#[test]
fn device_revoke_means_what_its_account_says() {
    const NAME: &str = "Device/revoke";
    let owner = registered("o1", Role::Owner);
    let handled = format!(r#"["{NAME}",{{}},"c0"]"#);
    let install = administered(NAME);
    let forbidden = error("forbidden");
    let unknown = error("unknownMethod");
    let before = &ADMIN_METHODS[..];
    let after = &[NAME][..];
    for (names, using, account, expected) in [
        (before, &[CRYPTO][..], "o1", &handled),
        (before, &[ADMIN], "o1", &unknown),
        (before, &[CRYPTO, ADMIN], "o1", &handled),
        (before, &[CRYPTO], "install", &forbidden),
        (before, &[ADMIN], "install", &unknown),
        (before, &[CRYPTO, ADMIN], "install", &forbidden),
        (after, &[CRYPTO], "o1", &handled),
        (after, &[ADMIN], "o1", &unknown),
        (after, &[CRYPTO, ADMIN], "o1", &handled),
        (after, &[CRYPTO], "install", &forbidden),
        (after, &[ADMIN], "install", &install),
        (after, &[CRYPTO, ADMIN], "install", &install),
        (after, &[CRYPTO, ADMIN], "m2", &forbidden),
    ] {
        let mut handlers = Install::new(names);
        let call = call(NAME, Some(account), "");
        let answer = ask_install(owner, using, call, &mut handlers);
        assert_eq!(&answer, expected, "{names:?}, {using:?}, {account}");
        let ran = (handlers.handled.len(), handlers.administered.len());
        let own = usize::from(*expected == handled);
        let admin = usize::from(*expected == install);
        assert_eq!(ran, (own, admin), "{names:?}, {using:?}, {account}");
    }
}

/// SCR-061, 1.7: the role before the number. So the door hands the number on and refuses nothing for it.
#[test]
fn the_number_of_objects_is_handed_to_administration() {
    const SET: &str = "Account/set";
    const GET: &str = "Account/get";
    const REVOKE: &str = "Device/revoke";
    const OFFBOARD: &str = "Account/offboard";
    let member = registered("m1", Role::Member);
    let owner = registered("o1", Role::Owner);
    let ids = |count| format!(r#","ids":[{}]"#, list(count));
    let set = |update| {
        let (create, update, destroy) = (members(1), members(update), list(2));
        format!(r#","create":{{{create}}},"update":{{{update}}},"destroy":[{destroy}]"#)
    };
    let too_large = error("requestTooLarge");
    for (caller, name, more, count, expected) in [
        (member, SET, set(254), 257, error("forbidden")),
        (owner, SET, set(254), 257, too_large.clone()),
        (owner, SET, set(253), 256, administered(SET)),
        (owner, GET, ids(257), 257, too_large.clone()),
        (owner, GET, ids(256), 256, administered(GET)),
        (member, REVOKE, ids(257), 257, error("forbidden")),
        (owner, REVOKE, ids(257), 257, too_large.clone()),
        (member, OFFBOARD, ids(257), 257, error("forbidden")),
        (owner, OFFBOARD, ids(257), 257, too_large),
        (owner, OFFBOARD, ids(256), 256, administered(OFFBOARD)),
    ] {
        let mut install = Install::new(&[SET, GET, REVOKE, OFFBOARD]);
        let call = call(name, Some("install"), &more);
        let answer = ask_install(caller, &[ADMIN], call, &mut install);
        assert_eq!(answer, expected, "{name}, {count}");
        assert_eq!(install.administered[0].3, count, "{name}");
    }
}

#[test]
fn inv_4_only_a_registered_device_reaches_administration() {
    for name in ADMIN_METHODS.into_iter().chain(["Device/revoke"]) {
        for (own, role) in CALLERS {
            for (device, refusal) in [
                (DeviceStanding::Revoked, RequestRefusal::RevokedDevice),
                (DeviceStanding::NotProven, RequestRefusal::UnprovenDevice),
            ] {
                let mut install = Install::new(&[name]);
                let caller = Caller {
                    account: own,
                    role,
                    device,
                };
                let body = request(&[ADMIN], &[call(name, Some("install"), "")]);
                let mut left = AMPLE;
                let body = body.as_bytes();
                let answer = serve(caller, body, &mut left, &ADMIN_SERVED, &mut install);
                assert_eq!(answer.err(), Some(refusal), "{name}, {role:?}");
                assert_eq!(left, AMPLE, "{name}, {role:?}");
                assert_eq!(install.administered, []);
            }
        }
    }
}

/// A server that does not show the capability has no administration, whatever its handlers say.
#[test]
fn administration_needs_the_capability_in_the_session() {
    let mut install = Install::new(&ADMIN_METHODS);
    let body = request(&[ADMIN], &[call("Account/get", Some("install"), "")]);
    let answer = ask(registered("o1", Role::Owner), &body, &mut install);
    assert_eq!(answer, Err(RequestRefusal::UnknownCapability));
    assert_eq!(install.administered, []);
}

#[test]
fn administration_counts_towards_the_16_calls() {
    let owner = registered("o1", Role::Owner);
    let calls = |count| vec![call("Account/get", Some("install"), ""); count];
    let mut install = Install::new(&ADMIN_METHODS);
    let answer = ask_admin(owner, &request(&[ADMIN], &calls(16)), &mut install);
    assert_eq!(answer, Ok(vec![administered("Account/get"); 16].join(",")));
    assert_eq!(install.administered.len(), 16);

    let mut install = Install::new(&ADMIN_METHODS);
    let answer = ask_admin(owner, &request(&[ADMIN], &calls(17)), &mut install);
    assert_eq!(answer, Err(RequestRefusal::TooManyCalls));
    assert_eq!(install.administered, []);
}

/// Answers every call with half of the bytes that a request may have, and notes which kind of call ran.
#[derive(Default)]
struct Half(Vec<&'static str>);

#[cfg(test)]
fn half() -> Answer {
    Answer::of(&BTreeMap::from([("a", "x".repeat(MAX_ANSWERED / 2))])).unwrap()
}

impl Handlers for Half {
    fn handle(&mut self, _: AllowedCall<'_>, _: Arguments) -> Result<Answer, MethodErrorType> {
        self.0.push("own");
        Ok(half())
    }

    fn administers(&self, name: &str) -> bool {
        ADMIN_METHODS.contains(&name)
    }

    fn administer(&mut self, _: AdminCall<'_>, _: Arguments) -> Result<Answer, MethodErrorType> {
        self.0.push("install");
        Ok(half())
    }
}

/// SCR-060, decision 2: the answers of both kinds count together, and behind too many bytes neither kind runs.
#[test]
fn the_answers_of_administration_count_towards_the_bytes() {
    let install = call("Account/get", Some("install"), "");
    let own = call("Quota/get", Some("o1"), "");
    let too_large = error("requestTooLarge");
    for (first, second, expected) in [
        (&install, &install, ["install", "install"]),
        (&own, &install, ["own", "install"]),
        (&install, &own, ["install", "own"]),
        (&own, &own, ["own", "own"]),
    ] {
        let calls = [first, second, &install, &own].map(String::clone);
        let mut handlers = Half::default();
        let body = request(&ADMIN_SERVED, &calls);
        let answer = ask_admin(registered("o1", Role::Owner), &body, &mut handlers).unwrap();
        assert_eq!(handlers.0, expected);
        let refused = answer.rsplit("x\"}").next().unwrap();
        assert_eq!(refused, format!(r#","c0"],{too_large},{too_large}"#));
    }
}

/// Handlers that say yes and bring no `administer`.
struct OnlyYes;

impl Handlers for OnlyYes {
    fn handle(&mut self, _: AllowedCall<'_>, _: Arguments) -> Result<Answer, MethodErrorType> {
        Ok(empty())
    }

    fn administers(&self, _: &str) -> bool {
        true
    }
}

#[test]
fn handlers_with_the_default_bodies_administer_nothing() {
    let owner = registered("o1", Role::Owner);
    let mut store = FakeStore::default();
    // A yes by default would give `unknownMethod`, from the default of `administer`.
    let mailbox = call("Mailbox/get", Some("install"), "");
    let answer = ask_install(owner, &ADMIN_SERVED, mailbox.clone(), &mut store);
    assert_eq!(answer, error("forbidden"));
    assert_eq!(store.touched, []);
    let answer = ask_install(owner, &ADMIN_SERVED, mailbox, &mut OnlyYes);
    assert_eq!(answer, error("unknownMethod"));
}

#[test]
fn a_device_is_judged_before_the_method() {
    for (device, refusal) in [
        (DeviceStanding::Revoked, RequestRefusal::RevokedDevice),
        (DeviceStanding::NotProven, RequestRefusal::UnprovenDevice),
    ] {
        let caller = Caller { device, ..MEMBER };
        let body = request(&SERVED, &[call("Email/get", None, "")]);
        let answer = ask(caller, &body, &mut FakeStore::default());
        assert_eq!(answer, Err(refusal));
    }
}

/// The marker as method, capability, account, name and value of an argument, member of the request, and call id.
#[test]
fn inv_7_a_refusal_shows_nothing_of_the_input() {
    const MARKER: &str = "canary";
    let mut store = FakeStore::default();
    let argument = format!(r##","ids":{{}},"#{MARKER}":"{MARKER}""##);
    for call in [
        call(MARKER, None, ""),
        call("Mailbox/get", Some(MARKER), ""),
        call("Mailbox/get", None, &argument[1..]),
        call("Feedback/set", Some("m1"), &argument),
    ] {
        let entry = ask_one(MEMBER, call.clone(), &mut store);
        assert!(entry.starts_with(r#"["error","#), "{entry}");
        assert!(!entry.contains(MARKER), "{entry}");

        let call = call.replace(r#""c0""#, &format!(r#""{MARKER}""#));
        let entry = ask_one(MEMBER, call, &mut store);
        let end = format!(r#","{MARKER}"]"#);
        let start = entry.strip_suffix(&end).unwrap();
        assert!(!start.contains(MARKER), "{entry}");
    }
    for body in [
        MARKER.to_owned(),
        request(&[MARKER], &[]),
        format!(r#"{{"using":[],"methodCalls":[],"{MARKER}":"{MARKER}"}}"#),
    ] {
        let refusal = ask(MEMBER, &body, &mut store).unwrap_err();
        let text = format!("{refusal:?} {refusal}");
        assert!(!text.contains(MARKER), "{text}");
    }
    assert_eq!(store.touched, []);
}

#[test]
fn a_refusal_says_which_check_failed() {
    for (refusal, text) in [
        (RequestRefusal::RevokedDevice, "the device is revoked"),
        (RequestRefusal::UnprovenDevice, "the device is not proven"),
        (
            RequestRefusal::Json(Error::Malformed),
            "the input is not one JSON value",
        ),
        (
            RequestRefusal::TooManyCalls,
            "the request has too many calls",
        ),
        (
            RequestRefusal::UnknownCapability,
            "the request uses an unknown capability",
        ),
    ] {
        assert_eq!(refusal.to_string(), text);
    }
}

/// B5.6, with an account id in the form of SCR-053. The handler gets the arguments as they were sent.
#[test]
fn the_example_of_the_spec_reaches_the_handler() {
    const OWN: &str = "00010203-0405-0607-0809-0a0b0c0d0e0f";
    let ids = r#","ids":["e7Q"],"properties":["id","keywords"]"#;
    let body = request(
        &[CORE, CRYPTO],
        &[call("EncryptedEmail/get", Some(OWN), ids)],
    );
    let mut seen = Vec::new();
    let mut handlers = With(|method, arguments: Arguments| {
        let get: Get<Vec<EmailId>, String> = arguments.into_type().unwrap();
        seen.push((method, get.account_id.to_text(), get.ids[0].to_text()));
        Ok(empty())
    });
    let answer = ask(registered(OWN, Role::Member), &body, &mut handlers);
    assert_eq!(answer.unwrap(), r#"["EncryptedEmail/get",{},"c0"]"#);
    let expected = (Method::EncryptedEmailGet, OWN.to_owned(), "e7Q".to_owned());
    assert_eq!(seen, [expected]);
}

/// The door leaves types and values to the handler, whose errors come back by their names.
#[test]
fn what_the_door_does_not_judge_is_the_handlers() {
    const OWN: &str = "00010203-0405-0607-0809-0a0b0c0d0e0f";
    let mut handlers = With(|_, arguments: Arguments| {
        let read = arguments.into_type::<ChangesArgs>();
        read.map_err(|_| MethodErrorType::InvalidArguments)?;
        Err(MethodErrorType::StateMismatch)
    });
    for (more, kind) in [
        (r#","sinceState":"s1""#, "stateMismatch"),
        (r#","sinceState":"s1","maxChanges":0"#, "invalidArguments"),
        (r##","#sinceState":"s1""##, "invalidArguments"),
        (r#","sinceState":"s1","more":1"#, "invalidArguments"),
    ] {
        let call = call("Mailbox/changes", Some(OWN), more);
        let answer = ask_one(registered(OWN, Role::Member), call, &mut handlers);
        assert_eq!(answer, error(kind), "{more}");
    }
}

#[test]
fn a_request_has_at_most_16_calls() {
    let calls = |count| vec![call("Quota/get", Some("m1"), ""); count];
    let mut store = FakeStore::default();
    let answer = ask(MEMBER, &request(&SERVED, &calls(16)), &mut store).unwrap();
    assert_eq!(answer, [r#"["Quota/get",{},"c0"]"#; 16].join(","));
    assert_eq!(store.touched.len(), 16);

    let mut store = FakeStore::default();
    let answer = ask(MEMBER, &request(&SERVED, &calls(17)), &mut store);
    assert_eq!(answer, Err(RequestRefusal::TooManyCalls));
    assert_eq!(store.touched, []);
}

#[test]
fn the_checks_of_the_request_come_in_their_order() {
    let mut store = FakeStore::default();
    let calls = vec![call("Quota/get", Some("m1"), ""); 17];
    let too_many = request(&["urn:other"], &calls);
    let shape = too_many.replacen('{', r#"{"more":1,"#, 1);
    let wrong_shape = Err(RequestRefusal::Json(Error::WrongShape));
    assert_eq!(ask(MEMBER, &shape, &mut store), wrong_shape);
    let too_many = ask(MEMBER, &too_many, &mut store);
    assert_eq!(too_many, Err(RequestRefusal::TooManyCalls));
    let unknown = ask(MEMBER, &request(&["urn:other"], &calls[..1]), &mut store);
    assert_eq!(unknown, Err(RequestRefusal::UnknownCapability));
    assert_eq!(store.touched, []);
}

#[test]
fn using_names_only_what_the_session_shows() {
    let mut store = FakeStore::default();
    let calls = [call("Quota/get", Some("m1"), "")];
    for (using, served, known) in [
        (&[CRYPTO, CORE][..], &[CORE, CRYPTO][..], true),
        (&[CRYPTO, CRYPTO], &[CORE, CRYPTO], true),
        (&[CORE, CRYPTO], &[CRYPTO], false),
        (&[CRYPTO, SUBMISSION], &[CORE, CRYPTO], false),
        (&[CRYPTO], &[], false),
        (&[CRYPTO, "URN:IETF:PARAMS:JMAP:CORE"], &SERVED, false),
    ] {
        let body = request(using, &calls);
        let mut left = AMPLE;
        let answer = serve(MEMBER, body.as_bytes(), &mut left, served, &mut store);
        let refused = (!known).then_some(RequestRefusal::UnknownCapability);
        assert_eq!(answer.err(), refused, "{using:?}");
    }
    assert_eq!(store.touched.len(), 2);
}

/// The account is another's: a method that is known gives `forbidden`, and the two deferred ones do too.
#[test]
fn every_method_needs_its_one_capability() {
    let mut store = FakeStore::default();
    for (name, _, own) in METHODS {
        let calls = [call(name, Some("m2"), "")];
        let answer = ask(MEMBER, &request(&[own], &calls), &mut store).unwrap();
        assert_eq!(answer, error("forbidden"), "{name}");
        let others: Vec<_> = SERVED.into_iter().filter(|other| *other != own).collect();
        for using in [&others[..], &[]] {
            // As for a method that does not exist, whatever the account.
            for account in ["m1", "m2"] {
                let body = request(using, &[call(name, Some(account), "")]);
                let answer = ask(MEMBER, &body, &mut store).unwrap();
                assert_eq!(answer, error("unknownMethod"), "{name}");
            }
        }
    }
    assert_eq!(store.touched, []);
}

/// The example of SCR-061, 3.5, with a short account id.
#[test]
fn a_deferred_method_is_unknown_behind_the_door() {
    let mut store = FakeStore::default();
    for name in ["EncryptedEmail/import", "Feedback/set"] {
        for more in ["", r#","emails":{}"#, r##","#x":[1,null],"create":7"##] {
            let own = ask_one(MEMBER, call(name, Some("m1"), more), &mut store);
            assert_eq!(own, r#"["error",{"type":"unknownMethod"},"c0"]"#);
            let foreign = ask_one(MEMBER, call(name, Some("m2"), more), &mut store);
            assert_eq!(foreign, error("forbidden"));
        }
    }
    let many = format!(r#","create":{{{}}}"#, members(257));
    let many = ask_one(MEMBER, call("Feedback/set", Some("m1"), &many), &mut store);
    assert_eq!(many, error("requestTooLarge"));
    assert_eq!(store.touched, []);
}

#[test]
fn a_call_names_at_most_256_objects() {
    let ids = |count| format!(r#","ids":[{}]"#, list(count));
    let set = |create, update, destroy| {
        let (create, update) = (members(create), members(update));
        let destroy = list(destroy);
        format!(r#","create":{{{create}}},"update":{{{update}}},"destroy":[{destroy}]"#)
    };
    for (name, method, _) in METHODS {
        let (fits, too_many) = if name.ends_with("/get") || name == "Device/revoke" {
            (vec![ids(0), ids(256)], vec![ids(257)])
        } else if name.ends_with("/set") {
            (
                vec![
                    set(256, 0, 0),
                    set(0, 256, 0),
                    set(0, 0, 256),
                    set(100, 100, 56),
                ],
                vec![
                    set(257, 0, 0),
                    set(0, 257, 0),
                    set(0, 0, 257),
                    set(100, 100, 57),
                    set(256, 1, 0),
                    set(0, 256, 1),
                    set(1, 0, 256),
                ],
            )
        } else {
            // No count of these: what they do not know is for the reader of their arguments.
            (vec![ids(257), set(257, 0, 0)], vec![])
        };
        for more in fits {
            let mut store = FakeStore::default();
            let answer = ask_one(MEMBER, call(name, Some("m1"), &more), &mut store);
            assert_eq!(answer, passed(name, method));
        }
        for more in too_many {
            let mut store = FakeStore::default();
            let answer = ask_one(MEMBER, call(name, Some("m1"), &more), &mut store);
            assert_eq!(answer, error("requestTooLarge"), "{name}");
            assert_eq!(store.touched, [], "{name}");
        }
    }
}

#[test]
fn an_id_that_stands_twice_counts_twice() {
    let twice: Vec<_> = (0..129).map(|n| format!(r#""m{n}","m{n}""#)).collect();
    let more = format!(r#","destroy":[{}]"#, twice.join(","));
    let call = call("Mailbox/set", Some("m1"), &more);
    let answer = ask_one(MEMBER, call, &mut FakeStore::default());
    assert_eq!(answer, error("requestTooLarge"));
}

/// SCR-061, 1.7: the number comes before the shape.
#[test]
fn ids_that_are_an_object_are_counted_too() {
    let mut store = FakeStore::default();
    for (count, expected) in [
        (256, r#"["Mailbox/get",{},"c0"]"#),
        (257, &error("requestTooLarge")),
    ] {
        let more = format!(r#","ids":{{{}}}"#, members(count));
        let answer = ask_one(MEMBER, call("Mailbox/get", Some("m1"), &more), &mut store);
        assert_eq!(answer, expected);
    }
    assert_eq!(store.touched.len(), 1);
}

#[test]
fn ids_that_are_no_list_are_the_handlers() {
    for more in ["", r#","ids":null"#, r#","ids":257"#] {
        let mut store = FakeStore::default();
        let answer = ask_one(MEMBER, call("Quota/get", Some("m1"), more), &mut store);
        assert_eq!(answer, r#"["Quota/get",{},"c0"]"#);
        assert_eq!(store.touched.len(), 1);
    }
}

/// SCR-061, 1.7: the method, the account, the number of objects.
#[test]
fn the_checks_of_a_call_come_in_their_order() {
    let many = format!(r#""ids":[{}]"#, list(257));
    let behind = format!(",{many}");
    for (call, kind) in [
        (call("Mailbox/query", Some("m2"), &behind), "unknownMethod"),
        (call("Mailbox/get", Some("m2"), &behind), "forbidden"),
        (call("Mailbox/get", None, &many), "invalidArguments"),
        (call("Mailbox/get", Some("m1"), &behind), "requestTooLarge"),
    ] {
        let mut store = FakeStore::default();
        assert_eq!(ask_one(MEMBER, call, &mut store), error(kind));
        assert_eq!(store.touched, []);
    }
}

#[test]
fn a_refused_call_does_not_stop_the_next() {
    for bad in [
        call("Email/get", Some("m1"), ""),
        call("Mailbox/get", Some("m2"), ""),
        call("Feedback/set", Some("m1"), ""),
    ] {
        let mut store = FakeStore::default();
        let calls = [
            r#"["Mailbox/get",{"accountId":"m1"},"b"]"#.to_owned(),
            bad.replace("c0", r#"\"\u0061"#),
            r#"["Quota/get",{"accountId":"m1"},""]"#.to_owned(),
        ];
        let answer = ask(MEMBER, &request(&SERVED, &calls), &mut store).unwrap();
        let (first, rest) = answer.split_once(r#"["error","#).unwrap();
        assert_eq!(first, r#"["Mailbox/get",{},"b"],"#);
        assert!(rest.ends_with(r#","\"a"],["Quota/get",{},""]"#), "{rest}");
        let ran: Vec<_> = store.touched.iter().map(|(_, method)| *method).collect();
        assert_eq!(ran, [Method::MailboxGet, Method::QuotaGet]);
    }
}

/// SCR-060, decisions 2 and 3: a call behind more than 7,339,008 bytes of answers is not run, and whatever else
/// is wrong with it is not said.
#[test]
fn no_call_runs_behind_too_many_bytes_of_answers() {
    let around = r#"["Quota/get",{"a":""},"c0"]"#.len();
    let second = [
        ("Mailbox/set", Some("m1"), r#"["Mailbox/set",{},"c0"]"#),
        ("Email/get", Some("m1"), &error("unknownMethod")),
        ("Mailbox/set", Some("m2"), &error("forbidden")),
        ("Mailbox/set", None, &error("invalidArguments")),
        ("Feedback/set", Some("m1"), &error("unknownMethod")),
    ];
    for (written, runs) in [
        (MAX_ANSWERED - 1, true),
        (MAX_ANSWERED, true),
        (MAX_ANSWERED + 1, false),
    ] {
        for (name, account, small) in second {
            let mut ran = Vec::new();
            let mut handlers = With(|method, _| {
                ran.push(method);
                if method != Method::QuotaGet {
                    return Ok(empty());
                }
                let filler = "x".repeat(written - around);
                Ok(Answer::of(&BTreeMap::from([("a", filler)])).unwrap())
            });
            let calls = [call("Quota/get", Some("m1"), ""), call(name, account, "")];
            let answer = ask(MEMBER, &request(&SERVED, &calls), &mut handlers).unwrap();
            let (first, last) = answer.split_at(written);
            assert!(first.ends_with(r#"x"},"c0"]"#));
            let too_large = error("requestTooLarge");
            let expected = if runs { small } else { &too_large };
            assert_eq!(last, format!(",{expected}"), "{written}");
            let set_runs = runs && small.starts_with(r#"["Mailbox/set""#);
            assert_eq!(ran.contains(&Method::MailboxSet), set_runs, "{written}");
        }
    }
}

/// SCR-060, decision 2: all answers together count, and every call behind them is refused with an entry of its own.
#[test]
fn the_answers_of_a_request_count_together() {
    let half = MAX_ANSWERED / 2;
    let mut ran = 0;
    let mut handlers = With(|_, _| {
        ran += 1;
        Ok(Answer::of(&BTreeMap::from([("a", "x".repeat(half))])).unwrap())
    });
    let calls =
        ["c0", "c1", "c2", "c3"].map(|id| call("Quota/get", Some("m1"), "").replace("c0", id));
    let answer = ask(MEMBER, &request(&SERVED, &calls), &mut handlers).unwrap();
    assert_eq!(ran, 2);
    let refused = answer.rsplit("x\"}").next().unwrap();
    let expected = r#","c1"],["error",{"type":"requestTooLarge"},"c2"],["error",{"type":"requestTooLarge"},"c3"]"#;
    assert_eq!(refused, expected);
}

#[test]
fn inv_5_no_call_runs_when_the_request_is_over_the_budget() {
    let body = request(&[CRYPTO], &[call("Quota/get", Some("m1"), "")]);
    // Items: 2 members of the request, 1 name, 1 call with 3 parts, 1 argument. Depth: the request, the list, the
    // call, its arguments.
    let exact = Budget {
        bytes: body.len(),
        items: 8,
        depth: 4,
    };
    let less = [
        (
            Budget {
                bytes: exact.bytes - 1,
                ..exact
            },
            Error::BytesSpent,
        ),
        (
            Budget {
                items: exact.items - 1,
                ..exact
            },
            Error::ItemsSpent,
        ),
        (
            Budget {
                depth: exact.depth - 1,
                ..exact
            },
            Error::DepthSpent,
        ),
    ];
    let mut store = FakeStore::default();
    for (mut left, error) in less {
        let answer = serve(MEMBER, body.as_bytes(), &mut left, &SERVED, &mut store);
        assert_eq!(answer.err(), Some(RequestRefusal::Json(error)));
    }
    assert_eq!(store.touched, []);
    let mut left = exact;
    let answer = serve(MEMBER, body.as_bytes(), &mut left, &SERVED, &mut store);
    assert_eq!(answer.err(), None);
    assert_eq!((left.bytes, left.items, store.touched.len()), (0, 0, 1));
}
