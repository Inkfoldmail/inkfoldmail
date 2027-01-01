use core::time::Duration;

use inkfold_keybundle::device_list::{self, Device, DeviceList, Kind};
use inkfold_keybundle::pair::{self, Refusal};
use inkfold_keybundle::{
    BUDGET, Budget, MOST_AHEAD, Pinned, ReadError, Refusal as BundleRefusal, write,
};
use sha2::{Digest, Sha256};

use crate::support::{EXPIRY, pin_1, said, test_1, test_2};

const NOW: Duration = Duration::from_secs(EXPIRY.as_secs() - 1);

fn pin() -> Pinned {
    let bundle = said();
    Pinned {
        account: bundle.account,
        install: bundle.install,
        aik: pin_1(),
        highest_version: Some(bundle.version),
    }
}

fn list(install: [u8; 16], version: u64) -> DeviceList {
    DeviceList {
        version,
        devices: vec![Device {
            id: [1; 16],
            public: [2; 32],
            added: 3,
            kind: Kind::App,
        }],
        revoked: vec![[4; 16]],
        install,
    }
}

fn list_hash(signed: &[u8]) -> [u8; 32] {
    // SCR-069 hashes the signed bytes, excluding the trailing Ed25519 signature.
    Sha256::digest(signed.split_last_chunk::<64>().unwrap().0).into()
}

fn bundle(signed_list: &[u8]) -> Vec<u8> {
    let mut bundle = said();
    bundle.device_list_hash = list_hash(signed_list);
    bundle.write()
}

fn refusal(edge: &Pinned, bundle: &[u8], list: &[u8], now: Duration) -> Option<Refusal> {
    pair::check(
        edge,
        bundle,
        list,
        now,
        &mut BUDGET.clone(),
        &mut device_list::BUDGET.clone(),
    )
    .err()
}

#[test]
fn matching_pair_borrows_the_bundle_and_the_original_signed_list() {
    let edge = pin();
    let source = list(edge.install, 1);
    let bytes = device_list::sign(&source, &test_1()).unwrap();
    let signed_bundle = bundle(&bytes);
    let mut bundle_budget = BUDGET.clone();
    let mut list_budget = device_list::BUDGET.clone();
    let pair = pair::check(
        &edge,
        &signed_bundle,
        &bytes,
        NOW,
        &mut bundle_budget,
        &mut list_budget,
    )
    .unwrap();
    assert_eq!(pair.bundle().account(), &edge.account);
    assert_eq!(pair.bundle().keys().device_list_hash, list_hash(&bytes));
    assert!(pair.list().list() == &source);
    assert!(core::ptr::eq(
        pair.list().signed_part().as_ptr(),
        bytes.as_ptr()
    ));
    assert_eq!(list_budget.bytes, device_list::BUDGET.bytes - bytes.len());
    assert_eq!(list_budget.fields, 0);

    let mut whole_hash = said();
    whole_hash.device_list_hash = Sha256::digest(&bytes).into();
    assert_eq!(
        refusal(&edge, &whole_hash.write(), &bytes, NOW),
        Some(Refusal::WrongListHash)
    );
}

#[test]
fn wrong_install_or_signer_is_refused_even_with_a_matching_hash() {
    let edge = pin();
    let wrong_install = device_list::sign(&list([8; 16], 1), &test_1()).unwrap();
    assert_eq!(
        refusal(&edge, &bundle(&wrong_install), &wrong_install, NOW),
        Some(Refusal::WrongListInstall)
    );

    let wrong_signer = device_list::sign(&list(edge.install, 1), &test_2()).unwrap();
    assert_eq!(
        refusal(&edge, &bundle(&wrong_signer), &wrong_signer, NOW),
        Some(Refusal::List(ReadError::NotSigned))
    );

    let first = device_list::sign(&list(edge.install, 1), &test_1()).unwrap();
    let next = device_list::sign(&list(edge.install, 2), &test_1()).unwrap();
    assert_eq!(
        refusal(&edge, &bundle(&first), &next, NOW),
        Some(Refusal::WrongListHash)
    );
}

#[test]
fn every_bundle_refusal_leaves_the_list_budget_untouched() {
    let edge = pin();
    let signed_list = device_list::sign(&list(edge.install, 1), &test_1()).unwrap();
    let valid = bundle(&signed_list);
    let wrong_signer = write(&said().contents(), &test_2()).unwrap();
    let mut wrong_account = said();
    wrong_account.account[0] ^= 1;
    let mut wrong_install = said();
    wrong_install.install[0] ^= 1;
    let mut stale = said();
    stale.version -= 1;
    let mut too_far = said();
    too_far.expires = NOW + MOST_AHEAD + Duration::from_secs(1);
    let short = Budget {
        bytes: valid.len() - 1,
        fields: BUDGET.fields,
    };
    let huge = vec![0; BUDGET.bytes + 1];
    for (bundle, now, mut bundle_budget, expected) in [
        (
            wrong_signer,
            NOW,
            BUDGET.clone(),
            Refusal::Bundle(BundleRefusal::NotSigned),
        ),
        (
            wrong_account.write(),
            NOW,
            BUDGET.clone(),
            Refusal::Bundle(BundleRefusal::WrongAccount),
        ),
        (
            wrong_install.write(),
            NOW,
            BUDGET.clone(),
            Refusal::Bundle(BundleRefusal::WrongInstall),
        ),
        (
            stale.write(),
            NOW,
            BUDGET.clone(),
            Refusal::Bundle(BundleRefusal::LowerVersion),
        ),
        (
            valid.clone(),
            EXPIRY,
            BUDGET.clone(),
            Refusal::Bundle(BundleRefusal::Expired),
        ),
        (
            too_far.write(),
            NOW,
            BUDGET.clone(),
            Refusal::BundleTooFarAhead,
        ),
        (
            valid,
            NOW,
            short,
            Refusal::Bundle(BundleRefusal::OverBudget),
        ),
        (
            vec![],
            NOW,
            BUDGET.clone(),
            Refusal::Bundle(BundleRefusal::Malformed),
        ),
        (
            huge,
            NOW,
            Budget {
                bytes: BUDGET.bytes + 1,
                fields: BUDGET.fields,
            },
            Refusal::Bundle(BundleRefusal::Malformed),
        ),
    ] {
        let mut list_budget = device_list::BUDGET.clone();
        assert_eq!(
            pair::check(
                &edge,
                &bundle,
                &signed_list,
                now,
                &mut bundle_budget,
                &mut list_budget
            )
            .err(),
            Some(expected)
        );
        assert_eq!(list_budget, device_list::BUDGET);
    }
}

#[test]
fn exactly_ninety_days_is_valid_and_list_limit_is_enforced() {
    let edge = pin();
    let signed_list = device_list::sign(&list(edge.install, 1), &test_1()).unwrap();
    let mut source = said();
    source.expires = NOW + MOST_AHEAD;
    source.device_list_hash = list_hash(&signed_list);
    let signed_bundle = source.write();
    assert_eq!(refusal(&edge, &signed_bundle, &signed_list, NOW), None);

    let mut too_small = Budget {
        bytes: signed_list.len() - 1,
        fields: device_list::BUDGET.fields,
    };
    let before = too_small.clone();
    assert_eq!(
        pair::check(
            &edge,
            &signed_bundle,
            &signed_list,
            NOW,
            &mut BUDGET.clone(),
            &mut too_small
        )
        .err(),
        Some(Refusal::List(ReadError::OverBudget))
    );
    assert_eq!(too_small, before);

    assert_eq!(
        refusal(&edge, &signed_bundle, b"broken list", NOW),
        Some(Refusal::List(ReadError::Malformed))
    );
    let huge = vec![0; device_list::BUDGET.bytes + 1];
    let mut budget = Budget {
        bytes: huge.len(),
        fields: device_list::BUDGET.fields,
    };
    assert_eq!(
        pair::check(
            &edge,
            &signed_bundle,
            &huge,
            NOW,
            &mut BUDGET.clone(),
            &mut budget
        )
        .err(),
        Some(Refusal::List(ReadError::Malformed))
    );
}
