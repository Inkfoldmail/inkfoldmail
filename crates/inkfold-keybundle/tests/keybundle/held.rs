//! What a held bundle still says: its version, and its expiry (card T33d).

use core::time::Duration;

use inkfold_keybundle::{BUDGET, Budget, MOST_AHEAD, Pinned, Reader, Refusal, check, held_version};

use crate::support::{
    EXPIRY, Said, count, example, pin_1, pin_2, said, test_1, test_2, with_field,
};

const BEFORE_EXPIRY: Duration = Duration::from_secs(1_799_999_999);

/// What the edge holds, so that the example passes.
fn pinned() -> Pinned {
    Pinned {
        account: count(0x00),
        install: count(0xF0),
        aik: pin_1(),
        highest_version: Some(7),
    }
}

/// The answer of `held_version`, after it was compared with that of `check` before, at and long after the expiry:
/// where `check` accepts or refuses only the version or the expiry, it gives the version, and everywhere else the same
/// refusal. Both leave the same budget.
fn held_with(pinned: &Pinned, bytes: &[u8], budget: &Budget) -> Result<u64, Refusal> {
    let mut left = budget.clone();
    let held = held_version(&Reader, pinned, bytes, &mut left);
    for now in [BEFORE_EXPIRY, EXPIRY, Duration::MAX] {
        let mut checked_left = budget.clone();
        match check(&Reader, Some(pinned), Some(bytes), now, &mut checked_left) {
            Ok(valid) => assert_eq!(held, Ok(valid.version())),
            Err(Refusal::LowerVersion | Refusal::Expired) => assert!(held.is_ok(), "{held:?}"),
            Err(
                refusal @ (Refusal::NotSigned
                | Refusal::Malformed
                | Refusal::OverBudget
                | Refusal::WrongAccount
                | Refusal::WrongInstall
                | Refusal::NoPin
                | Refusal::NoBundle),
            ) => assert_eq!(held, Err(refusal)),
        }
        assert_eq!(left, checked_left);
    }
    held
}

fn held(pinned: &Pinned, bytes: &[u8]) -> Result<u64, Refusal> {
    held_with(pinned, bytes, &BUDGET)
}

fn checked(pinned: &Pinned, bytes: &[u8], now: Duration) -> Option<Refusal> {
    check(&Reader, Some(pinned), Some(bytes), now, &mut BUDGET.clone()).err()
}

#[test]
fn an_expired_bundle_still_gives_its_version() {
    let (bytes, pinned) = (example(), pinned());
    assert_eq!(checked(&pinned, &bytes, EXPIRY), Some(Refusal::Expired));
    assert_eq!(held(&pinned, &bytes), Ok(7));
}

#[test]
fn the_highest_version_of_the_pin_is_not_compared() {
    let pinned = Pinned {
        highest_version: Some(8),
        ..pinned()
    };
    assert_eq!(
        checked(&pinned, &example(), BEFORE_EXPIRY),
        Some(Refusal::LowerVersion)
    );
    assert_eq!(held(&pinned, &example()), Ok(7));
}

#[test]
fn a_bundle_that_expires_at_zero_still_gives_its_version() {
    let bytes = Said {
        expires: Duration::ZERO,
        ..said()
    }
    .write();
    assert_eq!(held(&pinned(), &bytes), Ok(7));
}

/// The pins that differ from [`pinned`] in one byte, of the account and of the install, with the refusal of each.
fn one_byte_off() -> impl Iterator<Item = (usize, Pinned, Refusal)> {
    (0..16).flat_map(|at| {
        let mut account = pinned();
        account.account[at] ^= 1;
        let mut install = pinned();
        install.install[at] ^= 1;
        [
            (at, account, Refusal::WrongAccount),
            (at, install, Refusal::WrongInstall),
        ]
    })
}

#[test]
fn every_byte_of_the_account_and_install_counts_for_check() {
    for (at, pinned, refusal) in one_byte_off() {
        assert_eq!(
            checked(&pinned, &example(), BEFORE_EXPIRY),
            Some(refusal),
            "byte {at}"
        );
    }
}

#[test]
fn every_byte_of_the_account_and_install_counts_for_held_version() {
    for (at, pinned, refusal) in one_byte_off() {
        let held = held_version(&Reader, &pinned, &example(), &mut BUDGET.clone());
        assert_eq!(held, Err(refusal), "byte {at}");
    }
}

#[test]
fn inv_16_nothing_the_pinned_aik_did_not_sign_is_a_mark() {
    let other_aik = inkfold_keybundle::write(&said().contents(), &test_2()).unwrap();
    assert_eq!(held(&pinned(), &other_aik), Err(Refusal::NotSigned));
    let other_pin = Pinned {
        aik: pin_2(),
        ..pinned()
    };
    assert_eq!(held(&other_pin, &example()), Err(Refusal::NotSigned));
    for at in 0..other_aik.len() {
        let mut changed = other_aik.clone();
        changed[at] ^= 1;
        assert_eq!(
            held(&pinned(), &changed),
            Err(if at < 28 {
                Refusal::Malformed
            } else {
                Refusal::NotSigned
            }),
            "byte {at}"
        );
    }
    for length in 0..other_aik.len() {
        let cut = &other_aik[..length];
        assert_eq!(
            held(&pinned(), cut),
            Err(if length < 92 {
                Refusal::Malformed
            } else {
                Refusal::NotSigned
            }),
            "cut at {length}"
        );
    }

    let good = inkfold_keybundle::write(&said().contents(), &test_1()).unwrap();
    assert_eq!(held(&pinned(), &good), Ok(7));
    for at in 0..good.len() {
        let mut changed = good.clone();
        changed[at] ^= 1;
        assert!(held(&pinned(), &changed).is_err(), "byte {at}");
    }
    for length in 0..good.len() {
        assert!(held(&pinned(), &good[..length]).is_err(), "cut at {length}");
    }
}

#[test]
fn another_account_or_install_is_no_mark() {
    let mut account = pinned();
    account.account[15] ^= 1;
    assert_eq!(held(&account, &example()), Err(Refusal::WrongAccount));
    let mut install = pinned();
    install.install[15] ^= 1;
    assert_eq!(held(&install, &example()), Err(Refusal::WrongInstall));
}

#[test]
fn the_size_and_the_budget_are_refused_as_by_check() {
    let largest = Said {
        cert: vec![0xC0; 16_098],
        ..said()
    }
    .write();
    assert_eq!(largest.len(), 16_384);
    assert_eq!(held(&pinned(), &largest), Ok(7));

    let larger = with_field(3, vec![0xC0; 16_099]);
    assert_eq!(larger.len(), 16_385);
    assert_eq!(held(&pinned(), &larger), Err(Refusal::OverBudget));
    let room = Budget {
        bytes: 16_385,
        fields: 10,
    };
    assert_eq!(
        held_with(&pinned(), &larger, &room),
        Err(Refusal::Malformed)
    );

    let bytes = example();
    for short in [
        Budget {
            bytes: bytes.len() - 1,
            fields: 10,
        },
        Budget {
            bytes: bytes.len(),
            fields: 9,
        },
    ] {
        assert_eq!(
            held_with(&pinned(), &bytes, &short),
            Err(Refusal::OverBudget)
        );
    }
}

#[test]
fn a_valid_bundle_gives_the_expiry_that_was_signed() {
    let now = BEFORE_EXPIRY;
    for expires in [now + Duration::from_secs(1), Duration::from_secs(u64::MAX)] {
        let bytes = Said { expires, ..said() }.write();
        let pinned = pinned();
        let valid = check(
            &Reader,
            Some(&pinned),
            Some(&bytes),
            now,
            &mut BUDGET.clone(),
        );
        let Ok(valid) = valid else {
            panic!("refused: {expires:?}");
        };
        assert_eq!(valid.expires(), expires);
    }
}

#[test]
fn the_ceiling_is_90_days() {
    assert_eq!(MOST_AHEAD.as_secs(), 7_776_000);
    assert_eq!(MOST_AHEAD.subsec_nanos(), 0);
}
