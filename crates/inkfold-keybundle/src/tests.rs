//! The reader here is a fake: it compares keys and checks no signature, so these tests are no proof of INV-16. Those
//! with the real reader are in `tests/keybundle`.

use core::cell::RefCell;
use core::time::Duration;

use crate::sealed::Sealed;
use crate::{AikPublic, Budget, Contents, Pinned, ReadBundle, ReadError, Refusal, check};

const ACCOUNT: [u8; 16] = [0xA1; 16];
const OTHER_ACCOUNT: [u8; 16] = [0xB2; 16];
const INSTALL: [u8; 16] = [0xC3; 16];
const OTHER_INSTALL: [u8; 16] = [0xD4; 16];
const AIK: AikPublic = AikPublic([0x11; 32]);
const OTHER_AIK: AikPublic = AikPublic([0x22; 32]);
const BYTES: &[u8] = b"the bytes as received";
const KEYS: &str = "the keys";
const NOW: Duration = Duration::from_hours(500_000);
const NANOSECOND: Duration = Duration::from_nanos(1);
/// What the fake says a bundle has.
const FIELDS: usize = 7;

struct Fake {
    signer: AikPublic,
    readable: bool,
    account: [u8; 16],
    install: [u8; 16],
    version: u64,
    expires: Duration,
    calls: RefCell<Vec<(AikPublic, Vec<u8>)>>,
}

impl Sealed for Fake {}

impl ReadBundle for Fake {
    type Keys<'a> = &'static str;

    fn read(
        &self,
        aik: &AikPublic,
        signed: &[u8],
        budget: &mut Budget,
    ) -> Result<Contents<&'static str>, ReadError> {
        self.calls.borrow_mut().push((*aik, signed.to_vec()));
        let (Some(bytes), Some(fields)) = (
            budget.bytes.checked_sub(signed.len()),
            budget.fields.checked_sub(FIELDS),
        ) else {
            return Err(ReadError::OverBudget);
        };
        *budget = Budget { bytes, fields };
        if *aik != self.signer {
            return Err(ReadError::NotSigned);
        }
        if !self.readable {
            return Err(ReadError::Malformed);
        }
        Ok(Contents {
            account: self.account,
            install: self.install,
            version: self.version,
            expires: self.expires,
            keys: KEYS,
        })
    }
}

/// A reader that forgets the budget it was given.
struct ChargesNothing(Fake);

impl Sealed for ChargesNothing {}

impl ReadBundle for ChargesNothing {
    type Keys<'a> = &'static str;

    fn read(
        &self,
        aik: &AikPublic,
        signed: &[u8],
        _budget: &mut Budget,
    ) -> Result<Contents<&'static str>, ReadError> {
        self.0.read(aik, signed, &mut budget())
    }
}

/// A bundle that passes against [`pinned`].
fn good() -> Fake {
    Fake {
        signer: AIK,
        readable: true,
        account: ACCOUNT,
        install: INSTALL,
        version: 5,
        expires: NOW + NANOSECOND,
        calls: RefCell::default(),
    }
}

fn pinned() -> Pinned {
    Pinned {
        account: ACCOUNT,
        install: INSTALL,
        aik: AIK,
        highest_version: Some(5),
    }
}

fn budget() -> Budget {
    Budget {
        bytes: BYTES.len(),
        fields: FIELDS,
    }
}

fn refusal(reader: &Fake, pinned: &Pinned) -> Option<Refusal> {
    check(reader, Some(pinned), Some(BYTES), NOW, &mut budget()).err()
}

#[test]
fn a_good_bundle_gives_its_account_version_and_keys() {
    let Ok(valid) = check(&good(), Some(&pinned()), Some(BYTES), NOW, &mut budget()) else {
        panic!("a good bundle was refused");
    };
    assert_eq!(valid.account(), &ACCOUNT);
    assert_eq!(valid.version(), 5);
    assert_eq!(valid.keys(), &KEYS);
}

#[test]
fn without_a_pin_the_reader_is_not_called() {
    for signed in [Some(BYTES), None] {
        let (reader, mut left) = (good(), budget());
        let refused = check(&reader, None, signed, NOW, &mut left).err();
        assert_eq!(refused, Some(Refusal::NoPin));
        assert_eq!(reader.calls.borrow().len(), 0);
        assert_eq!(left, budget());
    }
}

#[test]
fn without_a_bundle_the_reader_is_not_called() {
    let (reader, mut left) = (good(), budget());
    let refused = check(&reader, Some(&pinned()), None, NOW, &mut left).err();
    assert_eq!(refused, Some(Refusal::NoBundle));
    assert_eq!(reader.calls.borrow().len(), 0);
    assert_eq!(left, budget());
}

#[test]
fn the_reader_gets_the_pinned_key_the_bytes_unchanged_and_the_budget() {
    let reader = Fake {
        signer: OTHER_AIK,
        ..good()
    };
    let mut left = Budget {
        bytes: BYTES.len() + 3,
        fields: FIELDS + 2,
    };
    let refused = check(&reader, Some(&pinned()), Some(BYTES), NOW, &mut left).err();
    assert_eq!(refused, Some(Refusal::NotSigned));
    assert!(*reader.calls.borrow() == [(AIK, BYTES.to_vec())]);
    let expected = Budget {
        bytes: 3,
        fields: 2,
    };
    assert_eq!(left, expected);
}

#[test]
fn a_bundle_signed_by_another_aik_is_refused() {
    let forged = Fake {
        signer: OTHER_AIK,
        ..good()
    };
    assert_eq!(refusal(&forged, &pinned()), Some(Refusal::NotSigned));
}

#[test]
fn a_bundle_signed_by_the_former_aik_is_refused_after_the_pin_changed() {
    let bundle = good();
    assert_eq!(refusal(&bundle, &pinned()), None);
    let changed = Pinned {
        aik: OTHER_AIK,
        ..pinned()
    };
    assert_eq!(refusal(&bundle, &changed), Some(Refusal::NotSigned));
}

#[test]
fn a_bundle_that_cannot_be_read_is_refused() {
    let bundle = Fake {
        readable: false,
        ..good()
    };
    assert_eq!(refusal(&bundle, &pinned()), Some(Refusal::Malformed));
}

#[test]
fn a_used_up_budget_is_a_refusal_of_its_own() {
    let short_of_bytes = Budget {
        bytes: BYTES.len() - 1,
        ..budget()
    };
    let short_of_fields = Budget {
        fields: FIELDS - 1,
        ..budget()
    };
    for mut short in [short_of_bytes, short_of_fields] {
        let refused = check(&good(), Some(&pinned()), Some(BYTES), NOW, &mut short).err();
        assert_eq!(refused, Some(Refusal::OverBudget));
    }
}

#[test]
fn the_byte_limit_does_not_rest_on_the_reader() {
    for (bytes, expected, calls) in [
        (BYTES.len() - 1, Some(Refusal::OverBudget), 0),
        (BYTES.len(), None, 1),
    ] {
        let reader = ChargesNothing(good());
        let given = Budget { bytes, fields: 0 };
        let mut left = given.clone();
        let refused = check(&reader, Some(&pinned()), Some(BYTES), NOW, &mut left).err();
        assert_eq!(refused, expected, "a budget of {bytes} bytes");
        assert_eq!(reader.0.calls.borrow().len(), calls);
        assert_eq!(left, given);
    }
}

#[test]
fn a_bundle_for_another_account_is_refused() {
    let bundle = Fake {
        account: OTHER_ACCOUNT,
        ..good()
    };
    assert_eq!(refusal(&bundle, &pinned()), Some(Refusal::WrongAccount));
}

#[test]
fn a_bundle_for_another_install_is_refused() {
    let bundle = Fake {
        install: OTHER_INSTALL,
        ..good()
    };
    assert_eq!(refusal(&bundle, &pinned()), Some(Refusal::WrongInstall));
}

#[test]
fn only_a_version_below_the_highest_is_refused() {
    let lower = Some(Refusal::LowerVersion);
    for (version, highest_version, expected) in [
        (4, Some(5), lower),
        (5, Some(5), None),
        (6, Some(5), None),
        (0, None, None),
        (u64::MAX, None, None),
        (0, Some(0), None),
        (0, Some(1), lower),
        (0, Some(u64::MAX), lower),
        (u64::MAX - 1, Some(u64::MAX), lower),
        (u64::MAX, Some(u64::MAX), None),
        (u64::MAX, Some(0), None),
    ] {
        let bundle = Fake { version, ..good() };
        let pinned = Pinned {
            highest_version,
            ..pinned()
        };
        assert_eq!(
            refusal(&bundle, &pinned),
            expected,
            "version {version}, highest {highest_version:?}"
        );
    }
}

#[test]
fn a_bundle_is_expired_from_the_instant_it_names() {
    for (expires, expected) in [
        (NOW.saturating_sub(NANOSECOND), Some(Refusal::Expired)),
        (NOW, Some(Refusal::Expired)),
        (NOW + NANOSECOND, None),
        (Duration::ZERO, Some(Refusal::Expired)),
        (Duration::MAX, None),
    ] {
        let bundle = Fake { expires, ..good() };
        assert_eq!(refusal(&bundle, &pinned()), expected, "{expires:?}");
    }
}

/// `NotSigned` and `Malformed` are left out as a pair: their order is the reader's.
#[test]
fn the_earlier_refusal_wins() {
    let everything_wrong = Fake {
        signer: OTHER_AIK,
        readable: true,
        account: OTHER_ACCOUNT,
        install: OTHER_INSTALL,
        version: 4,
        expires: NOW,
        calls: RefCell::default(),
    };
    assert_eq!(
        refusal(&everything_wrong, &pinned()),
        Some(Refusal::NotSigned)
    );
    let signed_but_unreadable = Fake {
        signer: AIK,
        readable: false,
        ..everything_wrong
    };
    assert_eq!(
        refusal(&signed_but_unreadable, &pinned()),
        Some(Refusal::Malformed)
    );
    let readable = Fake {
        readable: true,
        ..signed_but_unreadable
    };
    assert_eq!(refusal(&readable, &pinned()), Some(Refusal::WrongAccount));
    let right_account = Fake {
        account: ACCOUNT,
        ..readable
    };
    assert_eq!(
        refusal(&right_account, &pinned()),
        Some(Refusal::WrongInstall)
    );
    let right_install = Fake {
        install: INSTALL,
        ..right_account
    };
    assert_eq!(
        refusal(&right_install, &pinned()),
        Some(Refusal::LowerVersion)
    );
    let right_version = Fake {
        version: 5,
        ..right_install
    };
    assert_eq!(refusal(&right_version, &pinned()), Some(Refusal::Expired));
}

#[test]
fn a_missing_pin_and_a_missing_bundle_are_told_apart() {
    assert_eq!(
        Refusal::NoPin.to_string(),
        "no identity key is pinned for the account"
    );
    assert_eq!(
        Refusal::NoBundle.to_string(),
        "there is no key bundle for the account"
    );
}

#[test]
fn every_refusal_has_a_text_of_its_own() {
    let texts = [
        Refusal::NoPin,
        Refusal::NoBundle,
        Refusal::NotSigned,
        Refusal::Malformed,
        Refusal::OverBudget,
        Refusal::WrongAccount,
        Refusal::WrongInstall,
        Refusal::LowerVersion,
        Refusal::Expired,
    ]
    .map(|refusal| refusal.to_string());
    for (i, text) in texts.iter().enumerate() {
        assert_ne!(text, "");
        assert!(!texts[..i].contains(text), "{text}");
    }
}
