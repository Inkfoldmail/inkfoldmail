//! How a nonce is made, how long it serves, and whose it is.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::marker::PhantomData;

use super::*;

#[test]
fn the_first_nonce_goes_only_to_a_proof_whose_signature_holds() {
    for entry in [WithToken, WithoutToken] {
        for asked_before in [false, true] {
            let account = proofs(9).account(ALICE);
            if asked_before {
                let _present = account.nonce(1000).unwrap();
            }
            let good = signed(entry, &published_key(), "a", 1000, None);
            assert_eq!(ask(&account, entry, &good, 1000), Err(FreshNonce));
            let bad = signed(entry, &strange_key(), "a", 1000, None);
            assert_eq!(ask(&account, entry, &bad, 1000), Err(Signature));
            // The way out, with the same `jti`: a refused proof has not used it.
            let nonce = account.nonce(1000).unwrap();
            let again = proof(entry, "a", 1000, &nonce);
            assert_eq!(ask(&account, entry, &again, 1000), Ok(1000));
        }
    }
}

#[test]
fn a_new_nonce_is_made_when_the_present_one_is_older_than_the_period() {
    let account = proofs(9).account(ALICE);
    let first = account.nonce(1000).unwrap();
    assert_eq!(account.nonce(1300).unwrap().as_str(), first.as_str());
    let second = account.nonce(1301).unwrap();
    assert_ne!(second.as_str(), first.as_str());
    // The second counts from 1301, when it was made.
    assert_eq!(account.nonce(1601).unwrap().as_str(), second.as_str());
    assert!(serves(&account, "a", &first, 1601));
    assert!(serves(&account, "b", &second, 1601));

    let third = account.nonce(1602).unwrap();
    assert!(!serves(&account, "c", &first, 1602));
    assert!(serves(&account, "d", &second, 1602));
    assert!(serves(&account, "e", &third, 1602));
}

// Only `nonce` makes one, so a long silence is one change and not many.
#[test]
fn a_jump_over_many_periods_is_one_change() {
    let account = proofs(9).account(ALICE);
    let first = account.nonce(1000).unwrap();
    let second = account.nonce(1301).unwrap();
    // The last second of the second one.
    let later = 1301 + 1200;
    assert!(serves(&account, "a", &second, later));
    let third = account.nonce(later).unwrap();
    assert_ne!(third.as_str(), second.as_str());
    assert!(!serves(&account, "b", &first, later));
    assert!(serves(&account, "c", &second, later));
    assert!(serves(&account, "d", &third, later));
}

#[test]
fn inv_4_no_nonce_serves_longer_than_1200_seconds() {
    // The present one.
    let account = proofs(9).account(ALICE);
    let present = account.nonce(1000).unwrap();
    assert!(serves(&account, "a", &present, 2200));
    assert!(!serves(&account, "b", &present, 2201));

    // The one before, which counts from its own making.
    let account = proofs(9).account(ALICE);
    let before = account.nonce(1000).unwrap();
    let present = account.nonce(1301).unwrap();
    assert!(serves(&account, "a", &before, 2200));
    assert!(!serves(&account, "b", &before, 2201));
    assert!(serves(&account, "c", &present, 2501));
    assert!(!serves(&account, "d", &present, 2502));

    // The way out: a nonce that is given out is never one that is too old.
    let next = account.nonce(2502).unwrap();
    assert!(serves(&account, "e", &next, 2502));
}

#[test]
fn a_clock_set_back_changes_no_nonce() {
    let account = proofs(9).account(ALICE);
    let first = account.nonce(1000).unwrap();
    assert_eq!(account.nonce(1).unwrap().as_str(), first.as_str());
    // Seen by another call than `nonce`.
    assert_eq!(account.time(1301), 1301);
    let second = account.nonce(1).unwrap();
    assert_ne!(second.as_str(), first.as_str());
    // Made at 1301 and not at 1.
    assert_eq!(account.nonce(1601).unwrap().as_str(), second.as_str());
}

#[test]
fn inv_4_no_nonce_from_before_a_restart_is_accepted_after_it() {
    for entry in [WithToken, WithoutToken] {
        let before = proofs(9).account(ALICE);
        let accepted = proof(entry, "a", 1000, &before.nonce(1000).unwrap());
        assert_eq!(ask(&before, entry, &accepted, 1000), Ok(1000));
        assert_eq!(ask(&before, entry, &accepted, 1000), Err(Replay));

        let after = proofs(9).account(ALICE);
        assert_eq!(ask(&after, entry, &accepted, 1001), Err(FreshNonce));
        let _present = after.nonce(1001).unwrap();
        assert_eq!(ask(&after, entry, &accepted, 1001), Err(FreshNonce));
    }
}

#[test]
fn inv_4_a_nonce_of_one_account_is_refused_for_another() {
    let proofs = proofs(9);
    let (alice, bob) = (proofs.account(ALICE), proofs.account(BOB));
    let nonce = alice.nonce(1000).unwrap();
    assert!(!serves(&bob, "a", &nonce, 1000));
    let _bobs = bob.nonce(1000).unwrap();
    assert!(!serves(&bob, "a", &nonce, 1000));
    assert!(serves(&alice, "a", &nonce, 1000));
}

#[test]
fn inv_4_both_entries_share_the_nonce_and_the_cache() {
    for (one, other) in [(WithToken, WithoutToken), (WithoutToken, WithToken)] {
        let account = proofs(9).account(ALICE);
        let nonce = account.nonce(1000).unwrap();
        let ask = |entry, jti| ask(&account, entry, &proof(entry, jti, 1000, &nonce), 1000);
        assert_eq!(ask(one, "a"), Ok(1000));
        assert_eq!(ask(other, "b"), Ok(1000));
        assert_eq!(ask(other, "a"), Err(Replay));
    }
}

#[test]
fn ten_thousand_nonces_differ_and_have_the_letters_of_rfc_9449() {
    let account = proofs(9).account(ALICE);
    let mut seen = BTreeSet::new();
    for change in 0..10_000 {
        let nonce = account.nonce(change * (PERIOD + 1)).unwrap();
        assert_eq!(nonce.as_str().len(), 22);
        // RFC 9449, 8.1: NQCHAR.
        let allowed = |c| matches!(c, '\x21' | '\x23'..='\x5b' | '\x5d'..='\x7e');
        assert!(nonce.as_str().chars().all(allowed));
        assert!(seen.insert(nonce.as_str().to_owned()));
    }
}

/// Gives these bytes, or fails when there are none.
struct Source(Option<[u8; 16]>);

impl RngCore for Source {
    fn next_u32(&mut self) -> u32 {
        unreachable!()
    }

    fn next_u64(&mut self) -> u64 {
        unreachable!()
    }

    fn fill_bytes(&mut self, _: &mut [u8]) {
        unreachable!("it cannot say that it failed")
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), rand_core::Error> {
        let none = rand_core::Error::from(core::num::NonZeroU32::MIN);
        bytes.copy_from_slice(&self.0.ok_or(none)?);
        Ok(())
    }
}

#[test]
fn a_nonce_is_its_16_bytes_in_unpadded_base64url() {
    let counting = std::array::from_fn(|at| u8::try_from(at).unwrap());
    let one_bit = |place: usize| std::array::from_fn(|at| u8::from(at == place));
    for (bytes, text) in [
        (counting, "AAECAwQFBgcICQoLDA0ODw"),
        ([0xff; 16], "_____________________w"),
        ([0; 16], "AAAAAAAAAAAAAAAAAAAAAA"),
        (one_bit(0), "AQAAAAAAAAAAAAAAAAAAAA"),
        (one_bit(15), "AAAAAAAAAAAAAAAAAAAAAQ"),
        // With the `_` above, all 64 letters.
        (
            0x0010_8310_5187_2092_8b30_d38f_4114_9350_u128.to_be_bytes(),
            "ABCDEFGHIJKLMNOPQRSTUA",
        ),
        (
            0x5565_d865_a6dc_75e7_e086_28e4_9669_e8a5_u128.to_be_bytes(),
            "VWXYZabcdefghijklmnopQ",
        ),
        (
            0xaabb_2dba_fc31_cb3d_35db_7e39_ebbf_3dfa_u128.to_be_bytes(),
            "qrstuvwxyz0123456789-g",
        ),
    ] {
        let nonce = Nonce::new(&mut Source(Some(bytes))).ok().unwrap();
        assert_eq!(nonce.as_str(), text);
    }
}

#[test]
fn without_randomness_the_nonces_stay_as_they_were() {
    let account = proofs(9).account(ALICE);
    let fail = |now| account.lock().nonce(now, &mut Source(None)).err();
    assert_eq!(fail(1000), Some(NoRandomness));
    let first = account.nonce(1000).unwrap();
    // The present one is young, so none has to be made.
    assert_eq!(fail(1300), None);
    let second = account.nonce(1301).unwrap();
    assert_eq!(fail(1602), Some(NoRandomness));
    assert!(serves(&account, "a", &first, 1602));
    assert!(serves(&account, "b", &second, 1602));
    assert_ne!(account.nonce(1602).unwrap().as_str(), second.as_str());
}

/// Picks `true` for a type with `Debug`, and falls back to the trait's `false` for one without.
struct Probe<T>(PhantomData<T>);

impl<T: Debug> Probe<T> {
    const HAS_DEBUG: bool = true;
}

trait WithoutDebug {
    const HAS_DEBUG: bool = false;
}

impl<T> WithoutDebug for Probe<T> {}

#[test]
fn inv_7_nothing_that_holds_a_nonce_can_be_printed() {
    let printable = [
        Probe::<Nonce>::HAS_DEBUG,
        Probe::<AccountProofs>::HAS_DEBUG,
        Probe::<Proofs>::HAS_DEBUG,
        Probe::<NoRandomness>::HAS_DEBUG,
    ];
    assert_eq!(printable, [false, false, false, true]);
}

#[test]
fn inv_7_the_error_says_only_what_is_missing() {
    assert_eq!(NoRandomness.to_string(), "the system gives no randomness");
}
