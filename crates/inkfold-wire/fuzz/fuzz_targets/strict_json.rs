#![forbid(unsafe_code)]
#![no_main]
//! Any bytes into a type with a struct, a map and a list, and into one with the ten types of SCR-053. What is
//! read must come back the same after it is written, and no error may leave more budget than there was. As a
//! bare text, what one of the eight string types takes must be the text that it writes.

use std::collections::BTreeMap;
use std::fmt::Debug;

use inkfold_wire::{
    AccountId, BlobId, Budget, Bytes, DeviceId, EmailId, ErrorName, FixedBytes, Int, MailboxId,
    State, UnsignedInt, read, write,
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

const BUDGET: Budget = Budget {
    bytes: 1 << 16,
    items: 256,
    depth: 16,
};

fn check<T: Debug + PartialEq + Serialize + DeserializeOwned>(input: &[u8]) {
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
        // `Debug` of the types of SCR-053 shows no value, so a failure is found with the input.
        assert_eq!(read(&write(&value).unwrap(), &mut ample), Ok(value));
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
    if let Ok(text) = str::from_utf8(input) {
        check_text!(text: AccountId BlobId DeviceId EmailId MailboxId State Bytes FixedBytes<3>);
    }
});
