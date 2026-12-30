#![forbid(unsafe_code)]
#![no_main]
//! Any bytes as each body and each answer of joining, and as the texts of the two QR codes (SCR-070, SCR-071). A
//! body that is read comes back the same after it is written. A text that is read is the text that is written, and
//! one that is refused leaves no part of a secret.

use inkfold_wire::{
    Budget, EnrolAccount, Error, InviteSet, InviteSetAnswer, InviteText, LinkApprove,
    LinkCollected, LinkCreate, LinkCreateAnswer, LinkDevice, LinkPending, LinkPendingAnswer,
    LinkReveal, LinkText, RecoveryDevice, RecoveryWrapAnswer, RegistrationStart,
    RegistrationStartAnswer, read, write,
};
use libfuzzer_sys::fuzz_target;
use serde::Serialize;
use serde::de::DeserializeOwned;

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
        // Not `assert_eq`: no type of joining has a `Debug`.
        assert!(read(&write(&value).unwrap(), &mut BUDGET.clone()) == Ok(value));
    }
}

macro_rules! check_text {
    ($type:ident, $text:ident) => {
        let (mut left, mut secret) = (BUDGET, [7; 16]);
        let result = $type::read($text, &mut secret, &mut left);
        let covered = $text.len() <= BUDGET.bytes;
        let spent = if covered { $text.len() } else { 0 };
        assert_eq!(BUDGET.bytes - left.bytes, spent);
        match result {
            Ok(value) => {
                let mut written = String::new();
                value.write(&secret, &mut written).unwrap();
                assert_eq!(written, $text);
                assert!(written.len() <= 512);
            }
            Err(error) => {
                assert_eq!(error == Error::BytesSpent, !covered);
                assert_eq!(secret, [0; 16]);
            }
        }
    };
}

fuzz_target!(|input: &[u8]| {
    check::<RegistrationStart>(input);
    check::<RegistrationStartAnswer>(input);
    check::<EnrolAccount>(input);
    check::<LinkCreate>(input);
    check::<LinkCreateAnswer>(input);
    check::<LinkDevice>(input);
    check::<LinkPending>(input);
    check::<LinkPendingAnswer>(input);
    check::<LinkReveal>(input);
    check::<LinkApprove>(input);
    check::<LinkCollected>(input);
    check::<RecoveryWrapAnswer>(input);
    check::<RecoveryDevice>(input);
    check::<InviteSet>(input);
    check::<InviteSetAnswer>(input);
    if let Ok(text) = str::from_utf8(input) {
        check_text!(InviteText, text);
        check_text!(LinkText, text);
    }
});
