//! The text of a token, and what can be printed.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::marker::PhantomData;

use inkfold_wire::{FixedBytes, write};
use proptest::prelude::*;
use rand_core::{Error, RngCore};

use super::fixture::*;
use super::*;

/// Gives its bytes, or fails.
struct Source(Option<[u8; 32]>);

impl RngCore for Source {
    fn next_u32(&mut self) -> u32 {
        unreachable!()
    }

    fn next_u64(&mut self) -> u64 {
        unreachable!()
    }

    fn fill_bytes(&mut self, _: &mut [u8]) {
        unreachable!()
    }

    fn try_fill_bytes(&mut self, to: &mut [u8]) -> Result<(), Error> {
        let failed = Error::from(core::num::NonZeroU32::MIN);
        to.copy_from_slice(&self.0.ok_or(failed)?);
        Ok(())
    }
}

proptest! {
    #[test]
    fn a_token_is_its_32_bytes_in_base64url(bytes: [u8; 32]) {
        let token = new_token(&mut Source(Some(bytes))).unwrap();
        prop_assert_eq!(token.len(), 43);
        let json = write(&FixedBytes(bytes)).unwrap();
        prop_assert_eq!(format!("\"{}\"", *token).into_bytes(), json);
        prop_assert_eq!(token.capacity(), 44);
    }
}

#[test]
fn no_randomness_is_an_error() {
    assert_eq!(new_token(&mut Source(None)).err(), Some(NoRandomness));
}

#[test]
fn every_token_is_another_one() {
    let (mut store, first) = Store::logged_in();
    let second = store.refresh(&first.refresh_token);
    let all = [first, second].map(|pair| [pair.access_token, pair.refresh_token]);
    let all: BTreeSet<_> = all.as_flattened().iter().map(|token| &**token).collect();
    assert_eq!(all.len(), 4);
}

/// FIPS 180-2, B.1.
#[test]
fn a_hash_is_the_sha_256_of_the_text() {
    let hash = TokenHash::of("abc").0;
    assert_eq!(hash[..4], [0xba, 0x78, 0x16, 0xbf]);
    assert_eq!(hash[28..], [0xf2, 0x00, 0x15, 0xad]);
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

/// Checked by the compiler.
#[test]
fn inv_7_nothing_that_holds_a_token_or_a_hash_can_be_printed() {
    const {
        assert!(Probe::<Judgment>::HAS_DEBUG);
        assert!(!Probe::<TokenHash>::HAS_DEBUG);
        assert!(!Probe::<AccessToken>::HAS_DEBUG);
        assert!(!Probe::<RefreshToken>::HAS_DEBUG);
        assert!(!Probe::<SpentToken>::HAS_DEBUG);
        assert!(!Probe::<SpentChange>::HAS_DEBUG);
        assert!(!Probe::<Pair>::HAS_DEBUG);
        assert!(!Probe::<Refreshed>::HAS_DEBUG);
        assert!(!Probe::<Tokens>::HAS_DEBUG);
        assert!(!Probe::<Step<()>>::HAS_DEBUG);
    }
}
