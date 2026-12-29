#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as the body of a request, from two callers, and once more with their account ids swapped. No
//! handler may see a call for another account than the caller's, no call may run for both callers (INV-11), and
//! the response is strict JSON with one answer for each call. No handler gets a deferred method, or one whose
//! capability is not in `using`.

use std::collections::BTreeMap;

use inkfold_jmap::{AllowedCall, Caller, DeviceStanding, Handlers, Method, Role, serve};
use inkfold_wire::{Answer, Arguments, Budget, FixedBytes, MethodErrorType, Request, read};
use libfuzzer_sys::fuzz_target;
use serde::Deserialize;

const ACCOUNTS: [&str; 2] = ["m1", "m2"];
const SERVED: [&str; 3] = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:submission",
    "urn:x-inkfoldmail:crypto",
];
const BUDGET: Budget = Budget {
    bytes: 1 << 16,
    items: 1 << 12,
    depth: 16,
};

/// The body of a response, for the strict reader.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Body {
    method_responses: Vec<(String, Arguments, String)>,
    session_state: FixedBytes<32>,
}

/// The capability of a method that a handler may get (SCR-061).
fn capability(method: Method) -> &'static str {
    match method {
        Method::EncryptedEmailImport | Method::FeedbackSet => panic!("a deferred method"),
        Method::PushSubscriptionGet | Method::PushSubscriptionSet => SERVED[0],
        Method::EmailSubmissionGet | Method::EmailSubmissionSet => SERVED[1],
        _ => SERVED[2],
    }
}

/// Answers `{}` to every call that the door may let through for its account and with this `using`, and stops at
/// any other.
struct Only {
    account: &'static str,
    using: Vec<String>,
}

impl Handlers for Only {
    fn handle(
        &mut self,
        call: AllowedCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        assert_eq!(call.account(), self.account);
        assert!(arguments.text("accountId") == Some(self.account));
        let needed = capability(call.method());
        assert!(self.using.iter().any(|name| name == needed));
        Answer::of(&BTreeMap::<String, String>::new()).map_err(|_| MethodErrorType::ServerFail)
    }
}

/// For each call, whether it ran. `None` if the whole request was refused.
fn ran(account: &'static str, input: &[u8]) -> Option<Vec<bool>> {
    let caller = Caller {
        account,
        role: Role::Owner,
        device: DeviceStanding::Registered,
    };
    let request = read::<Request>(input, &mut BUDGET.clone()).ok();
    let (using, calls) = request.map_or((Vec::new(), None), |request| {
        (request.using, Some(request.method_calls.len()))
    });
    let mut left = BUDGET;
    let mut handlers = Only { account, using };
    let response = serve(caller, input, &mut left, &SERVED, &mut handlers);
    assert!(left.bytes <= BUDGET.bytes && left.items <= BUDGET.items);
    let body = response.ok()?.finish(&FixedBytes([7; 32])).unwrap();
    let mut ample = Budget {
        bytes: usize::MAX,
        items: usize::MAX,
        depth: 16,
    };
    let body: Body = read(&body, &mut ample).unwrap();
    assert!(body.session_state == FixedBytes([7; 32]));
    assert_eq!(Some(body.method_responses.len()), calls);
    let answers = body.method_responses.into_iter();
    Some(answers.map(|(name, ..)| name != "error").collect())
}

/// No call runs for both callers, and either both get answers or neither does.
fn check(input: &[u8]) {
    let [one, two] = ACCOUNTS.map(|account| ran(account, input));
    assert_eq!(one.as_ref().map(Vec::len), two.as_ref().map(Vec::len));
    let both = one.into_iter().flatten().zip(two.into_iter().flatten());
    assert!(both.into_iter().all(|(one, two)| !(one && two)));
}

fuzz_target!(|input: &[u8]| {
    check(input);
    if let Ok(text) = str::from_utf8(input) {
        let [one, two] = ACCOUNTS;
        let swapped: Vec<_> = text.split(one).map(|part| part.replace(two, one)).collect();
        check(swapped.join(two).as_bytes());
    }
});
