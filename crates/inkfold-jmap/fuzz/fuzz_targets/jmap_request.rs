#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as the body of a request, from two callers, and once more with their account ids swapped. No
//! handler may see a call for another account than the caller's, no call may run for both callers (INV-11), and
//! the response is strict JSON with one answer for each call.

use std::collections::BTreeMap;

use inkfold_jmap::{AllowedCall, Caller, DeviceStanding, Handlers, Role, serve};
use inkfold_wire::{Answer, Arguments, Budget, FixedBytes, MethodErrorType, read};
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

/// Answers `{}` to every call for its account, and stops at one for another.
struct Only(&'static str);

impl Handlers for Only {
    fn handle(
        &mut self,
        call: AllowedCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        assert_eq!(call.account(), self.0);
        assert!(arguments.text("accountId") == Some(self.0));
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
    let mut left = BUDGET;
    let response = serve(caller, input, &mut left, &SERVED, &mut Only(account));
    assert!(left.bytes <= BUDGET.bytes && left.items <= BUDGET.items);
    let body = response.ok()?.finish(&FixedBytes([7; 32])).unwrap();
    let mut ample = Budget {
        bytes: usize::MAX,
        items: usize::MAX,
        depth: 16,
    };
    let body: Body = read(&body, &mut ample).unwrap();
    assert!(body.session_state == FixedBytes([7; 32]));
    let answers = body.method_responses.into_iter();
    Some(answers.map(|(name, ..)| name != "error").collect())
}

/// No call runs for both callers, and both get as many answers.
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
