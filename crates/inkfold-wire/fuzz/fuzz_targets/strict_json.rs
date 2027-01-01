#![forbid(unsafe_code)]
#![no_main]
//! Any bytes into a type with a struct, a map and a list, into one with the types of SCR-053, and into the
//! common forms, errors and objects of SCR-061 and SCR-073. What is read must come back the same after it is
//! written, and no error may leave more budget than there was. As the arguments of a call, the bytes must give what they
//! give alone. As a bare text, what one of the string types takes must be the text that it writes. The bytes
//! are read as a whole request too, and its arguments into the types of SCR-061, as the two objects of
//! SCR-060, as the messages of the WebSocket, and as the bodies of `/auth`; those with a token have no `==`, so
//! the two texts written for them are compared.

use std::collections::BTreeMap;

use inkfold_wire::{
    AccountGet, AccountGetAnswer, AccountId, AccountOffboard, AccountOffboardAnswer, AccountQuery,
    AccountQueryAnswer, AccountSet, AccountSetAnswer, AdminDeviceRevoke, AdminDeviceRevokeAnswer,
    AliasGet, AliasGetAnswer, AliasSet, AliasSetAnswer, AnyId, Arguments, AuditLogQuery,
    AuditLogQueryAnswer, BlobId, Budget, Bytes, BytesBetween, Changes, ChangesArgs, ClientMessage,
    CreationId, DeviceGet, DeviceGetAnswer, DeviceId, DeviceRenewCert, DeviceRenewCertAnswer,
    DeviceRevoke, DeviceRevokeAnswer, DeviceSet, DeviceSetAnswer, DomainGet, DomainGetAnswer,
    DomainId, DomainSet, DomainSetAnswer, EmailGet, EmailGetAnswer, EmailId, EmailPatch,
    EmailQuery, EmailQueryAnswer, EmailSet, EmailSetAnswer, Error, ErrorName, FixedBytes, Get,
    GetAnswer, GetAnswerWithState, Given, Install, Int, KeyGet, KeyGetAnswer, KeyLookupAnswer,
    KeyLookupQuery, KeySet, KeySetAnswer, LoginFinish, LoginStart, LoginStartAnswer, MailboxGet,
    MailboxGetAnswer, MailboxId, MailboxSet, MailboxSetAnswer, MethodError, PasswordFinish,
    Problem, PushGet, PushGetAnswer, PushSet, PushSetAnswer, QuotaGet, QuotaGetAnswer,
    RefreshRequest, Request, Session, SetError, Singleton, State, StateChange, SubmissionGet,
    SubmissionGetAnswer, SubmissionId, SubmissionSet, SubmissionSetAnswer, ThreadGet,
    ThreadGetAnswer, TokenPair, True, UnsignedInt, never_null, read, write,
};
use libfuzzer_sys::fuzz_target;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// No float: `serde_json` does not promise that one comes back the same.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    id: String,
    small: u8,
    big: i64,
    error: Option<ErrorName>,
    flags: BTreeMap<String, bool>,
    parts: Vec<Node>,
}

/// `FixedBytes` is short here, so that the fuzzer often finds a text of its length.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Texts {
    account: Option<AccountId>,
    blob: Option<BlobId>,
    device: Option<DeviceId>,
    email: Option<EmailId>,
    mailbox: Option<MailboxId>,
    state: Option<State>,
    bytes: Option<Bytes>,
    fixed: Option<FixedBytes<3>>,
    int: Option<Int>,
    unsigned: Option<UnsignedInt>,
    #[serde(default)]
    update: BTreeMap<EmailId, bool>,
}

/// The kinds of field and the types of SCR-061 that no common form holds.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Object {
    id: Singleton,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    given: Given<BytesBetween<1, 3>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    never: Option<BTreeMap<EmailId, Option<True>>>,
    #[serde(deserialize_with = "Option::deserialize")]
    created: Option<BTreeMap<CreationId, SetError>>,
}

/// Runs a generic function for each type of the API.
macro_rules! for_each_form {
    ($function:ident($($argument:expr),*)) => {
        $function::<Object>($($argument),*);
        $function::<Get<Vec<EmailId>, String>>($($argument),*);
        $function::<Get<Option<Vec<AnyId>>, String>>($($argument),*);
        $function::<GetAnswer<Object, AnyId>>($($argument),*);
        $function::<GetAnswerWithState<Object, MailboxId>>($($argument),*);
        $function::<ChangesArgs>($($argument),*);
        $function::<Changes<EmailId>>($($argument),*);
        $function::<MethodError>($($argument),*);
        $function::<SetError>($($argument),*);
        $function::<MailboxGet>($($argument),*);
        $function::<MailboxGetAnswer>($($argument),*);
        $function::<MailboxSet>($($argument),*);
        $function::<MailboxSetAnswer>($($argument),*);
        $function::<EmailGet>($($argument),*);
        $function::<EmailGetAnswer>($($argument),*);
        $function::<EmailQuery>($($argument),*);
        $function::<EmailQueryAnswer>($($argument),*);
        $function::<EmailSet>($($argument),*);
        $function::<EmailSetAnswer>($($argument),*);
        $function::<EmailPatch>($($argument),*);
        $function::<ThreadGet>($($argument),*);
        $function::<ThreadGetAnswer>($($argument),*);
        $function::<SubmissionSet>($($argument),*);
        $function::<SubmissionSetAnswer>($($argument),*);
        $function::<SubmissionGet>($($argument),*);
        $function::<SubmissionGetAnswer>($($argument),*);
        $function::<KeyGet>($($argument),*);
        $function::<KeyGetAnswer>($($argument),*);
        $function::<AliasGet>($($argument),*);
        $function::<AliasGetAnswer>($($argument),*);
        $function::<AliasSet>($($argument),*);
        $function::<AliasSetAnswer>($($argument),*);
        $function::<DeviceGet>($($argument),*);
        $function::<DeviceGetAnswer>($($argument),*);
        $function::<DeviceRenewCert>($($argument),*);
        $function::<DeviceRenewCertAnswer>($($argument),*);
        $function::<DeviceRevoke>($($argument),*);
        $function::<DeviceRevokeAnswer>($($argument),*);
        $function::<DeviceSet>($($argument),*);
        $function::<DeviceSetAnswer>($($argument),*);
        $function::<KeyLookupQuery>($($argument),*);
        $function::<KeyLookupAnswer>($($argument),*);
        $function::<KeySet>($($argument),*);
        $function::<KeySetAnswer>($($argument),*);
        $function::<PushGet>($($argument),*);
        $function::<PushGetAnswer>($($argument),*);
        $function::<PushSet>($($argument),*);
        $function::<PushSetAnswer>($($argument),*);
        $function::<QuotaGet>($($argument),*);
        $function::<QuotaGetAnswer>($($argument),*);
        $function::<AccountGet>($($argument),*);
        $function::<AccountOffboard>($($argument),*);
        $function::<AccountOffboardAnswer>($($argument),*);
        $function::<AdminDeviceRevoke>($($argument),*);
        $function::<AdminDeviceRevokeAnswer>($($argument),*);
        $function::<AccountGetAnswer>($($argument),*);
        $function::<AccountQuery>($($argument),*);
        $function::<AccountQueryAnswer>($($argument),*);
        $function::<AccountSet>($($argument),*);
        $function::<AccountSetAnswer>($($argument),*);
        $function::<AuditLogQuery>($($argument),*);
        $function::<AuditLogQueryAnswer>($($argument),*);
        $function::<DomainGet>($($argument),*);
        $function::<DomainGetAnswer>($($argument),*);
        $function::<DomainSet>($($argument),*);
        $function::<DomainSetAnswer>($($argument),*);
    };
}

const BUDGET: Budget = Budget {
    bytes: 1 << 16,
    items: 256,
    depth: 16,
};

fn check<T: PartialEq + Serialize + DeserializeOwned>(input: &[u8]) {
    let mut left = BUDGET;
    let result = read::<T>(input, &mut left);
    assert!(left.bytes <= BUDGET.bytes && left.items <= BUDGET.items);
    if let Ok(value) = result {
        // A missing `Option` is written as `null`, so the second text may be longer.
        let mut ample = Budget {
            bytes: usize::MAX,
            items: usize::MAX,
            ..BUDGET
        };
        // Not `assert_eq`: some of the types have no `Debug`, so a failure is found with the input.
        assert!(read(&write(&value).unwrap(), &mut ample) == Ok(value));
    }
}

const AMPLE: Budget = Budget {
    bytes: usize::MAX,
    items: usize::MAX,
    depth: 100,
};

/// For a type with no `==`: what is read, written and read again is written as the same text.
fn check_written<T: Serialize + DeserializeOwned>(input: &[u8]) {
    if let Ok(value) = read::<T>(input, &mut BUDGET.clone()) {
        let first = write(&value).unwrap();
        let again = read::<T>(&first, &mut AMPLE.clone()).unwrap();
        assert!(write(&again).unwrap() == first);
    }
}

/// The arguments of the only call of a request around `input`.
fn stored(input: &[u8]) -> Result<Arguments, Error> {
    let request = [
        br#"{"using":[],"methodCalls":[["a","#.as_slice(),
        input,
        br#","b"]]}"#,
    ];
    let mut request = read::<Request>(&request.concat(), &mut AMPLE.clone())?;
    Ok(request.method_calls.remove(0).1)
}

/// Alone and as the arguments of a call. An input that is not one JSON value could end the call around it.
fn check_both_ways<T: PartialEq + Serialize + DeserializeOwned>(input: &[u8]) {
    check::<T>(input);
    let alone = read::<T>(input, &mut BUDGET.clone());
    if matches!(alone, Ok(_) | Err(Error::WrongShape)) {
        assert!(stored(input).and_then(Arguments::into_type::<T>) == alone);
    }
}

/// The arguments of the call at `place`, read anew because making a type uses them up.
fn check_call<T: PartialEq + Serialize + DeserializeOwned>(input: &[u8], place: usize) {
    let mut request = read::<Request>(input, &mut BUDGET.clone()).unwrap();
    let arguments = request.method_calls.swap_remove(place).1;
    if let Ok(value) = arguments.into_type::<T>() {
        assert!(read(&write(&value).unwrap(), &mut AMPLE.clone()) == Ok(value));
    }
}

macro_rules! check_text {
    ($text:ident: $($type:ty)*) => {$(
        if let Ok(value) = <$type>::from_text($text, &mut BUDGET.clone()) {
            assert_eq!(value.to_text(), $text);
        }
    )*};
}

fuzz_target!(|input: &[u8]| {
    check::<Node>(input);
    check::<Texts>(input);
    check::<Problem>(input);
    check::<Session>(input);
    check::<ClientMessage>(input);
    check::<StateChange>(input);
    check::<LoginStart>(input);
    check::<LoginStartAnswer>(input);
    check::<LoginFinish>(input);
    check::<PasswordFinish>(input);
    check_written::<RefreshRequest>(input);
    check_written::<TokenPair>(input);
    for_each_form!(check_both_ways(input));
    if let Ok(request) = read::<Request>(input, &mut BUDGET.clone()) {
        // The first few: each is read anew for each type.
        for place in 0..request.method_calls.len().min(4) {
            for_each_form!(check_call(input, place));
        }
    }
    if let Ok(text) = str::from_utf8(input) {
        check_text!(text: AccountId BlobId DeviceId EmailId MailboxId State Bytes FixedBytes<3>);
        check_text!(text: SubmissionId CreationId AnyId Singleton Install DomainId);
    }
});
