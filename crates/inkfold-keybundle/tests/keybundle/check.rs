//! The edge's check with the real reader (SCR-049, decision 8).

use core::time::Duration;

use inkfold_keybundle::{BUDGET, Pinned, ReadError, Reader, Refusal, WriteError, check, write};

use crate::support::{EXPIRY, Said, count, example, pin_1, pin_2, read, said, test_1};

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

fn refusal(pinned: &Pinned, bytes: &[u8], now: Duration) -> Option<Refusal> {
    check(&Reader, Some(pinned), Some(bytes), now, &mut BUDGET.clone()).err()
}

#[test]
fn a_good_bundle_gives_its_keys() {
    let (bytes, pinned) = (example(), pinned());
    let mut budget = BUDGET.clone();
    let valid = check(
        &Reader,
        Some(&pinned),
        Some(&bytes),
        BEFORE_EXPIRY,
        &mut budget,
    );
    let Ok(valid) = valid else {
        panic!("the example was refused");
    };
    assert_eq!(valid.account(), &said().account);
    assert_eq!(valid.version(), 7);
    assert_eq!(valid.keys().cert, said().cert);
    assert_eq!(valid.keys().mek_pub.suite, said().suite);
    assert_eq!(valid.keys().mek_pub.key, said().key);
    assert_eq!(valid.keys().device_list_hash, said().device_list_hash);
}

#[test]
fn the_refusals_come_in_their_order() {
    let mut edge = Pinned {
        account: count(0xFF),
        install: count(0x01),
        aik: pin_2(),
        highest_version: Some(8),
    };
    let example = example();
    let refused = |edge: &Pinned, now| refusal(edge, &example, now);
    assert_eq!(refused(&edge, EXPIRY), Some(Refusal::NotSigned));
    edge.aik = pin_1();
    assert_eq!(refused(&edge, EXPIRY), Some(Refusal::WrongAccount));
    edge.account = count(0x00);
    assert_eq!(refused(&edge, EXPIRY), Some(Refusal::WrongInstall));
    edge.install = count(0xF0);
    assert_eq!(refused(&edge, EXPIRY), Some(Refusal::LowerVersion));
    edge.highest_version = Some(7);
    assert_eq!(refused(&edge, EXPIRY), Some(Refusal::Expired));
    assert_eq!(refused(&edge, BEFORE_EXPIRY), None);
}

#[test]
fn another_account_or_install_is_refused() {
    let mut account = pinned();
    account.account[15] = 0x0E;
    assert_eq!(
        refusal(&account, &example(), BEFORE_EXPIRY),
        Some(Refusal::WrongAccount)
    );
    let mut install = pinned();
    install.install[15] ^= 1;
    assert_eq!(
        refusal(&install, &example(), BEFORE_EXPIRY),
        Some(Refusal::WrongInstall)
    );
}

#[test]
fn only_a_version_below_the_highest_is_refused() {
    for (highest_version, expected) in [
        (Some(8), Some(Refusal::LowerVersion)),
        (Some(7), None),
        (None, None),
    ] {
        let edge = Pinned {
            highest_version,
            ..pinned()
        };
        assert_eq!(refusal(&edge, &example(), BEFORE_EXPIRY), expected);
    }
}

#[test]
fn a_bundle_is_expired_from_the_second_it_names() {
    let expired = Some(Refusal::Expired);
    for (now, expected) in [
        (BEFORE_EXPIRY, None),
        (Duration::from_millis(1_799_999_999_999), None),
        (EXPIRY, expired),
        (Duration::from_secs(1_800_000_001), expired),
    ] {
        assert_eq!(refusal(&pinned(), &example(), now), expected, "{now:?}");
    }
}

/// The refusals are taken from bundles that hold the marker, in the account and in the certificate.
#[test]
fn inv_7_no_refusal_shows_what_is_in_the_bundle() {
    const MARKER: [u8; 16] = *b"MARKER-MARKER-MA";
    let marked = Said {
        account: MARKER,
        cert: MARKER.to_vec(),
        ..said()
    };
    let good = marked.write();
    let mut forged = good.clone();
    forged[60] ^= 1;
    let edge = Pinned {
        account: MARKER,
        ..pinned()
    };
    let mut texts = Vec::new();
    for (edge, bytes, now, expected) in [
        (&edge, &forged, EXPIRY, Refusal::NotSigned),
        (&edge, &good[1..].to_vec(), EXPIRY, Refusal::Malformed),
        (&edge, &vec![b'M'; 16_385], EXPIRY, Refusal::OverBudget),
        (&pinned(), &good, EXPIRY, Refusal::WrongAccount),
        (
            &Pinned {
                install: MARKER,
                account: MARKER,
                ..pinned()
            },
            &good,
            EXPIRY,
            Refusal::WrongInstall,
        ),
        (
            &Pinned {
                highest_version: Some(8),
                account: MARKER,
                ..pinned()
            },
            &good,
            EXPIRY,
            Refusal::LowerVersion,
        ),
        (&edge, &good, EXPIRY, Refusal::Expired),
    ] {
        let refused = refusal(edge, bytes, now).unwrap();
        assert_eq!(refused, expected);
        texts.push(format!("{refused} {refused:?}"));
    }
    let read_error: ReadError = read(&forged).unwrap_err();
    texts.push(format!("{read_error:?}"));
    let short_key = Said {
        key: MARKER.to_vec(),
        ..marked
    };
    let write_error: WriteError = write(&short_key.contents(), &test_1()).unwrap_err();
    texts.push(format!("{write_error} {write_error:?}"));
    // Also as `Debug` prints bytes.
    let numbers = format!("{:?}", &MARKER[..3]);
    for text in texts {
        assert!(!text.contains("MARKER"), "{text}");
        assert!(!text.contains(numbers.trim_matches(['[', ']'])), "{text}");
    }
}
