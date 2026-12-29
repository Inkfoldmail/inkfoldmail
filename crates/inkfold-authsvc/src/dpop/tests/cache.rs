//! Time and replay.

use super::fixture::*;
use super::*;

/// What step 1 says of a proof with this `jti` and `iat` at `now`.
fn ask(cache: &mut ReplayCache, jti: &str, iat: u64, now: u64) -> Option<Refusal> {
    refusal(Case::at(jti, iat, now).check(cache))
}

/// A cache of this size with the limits 60 and 60.
fn cache_for(max_entries: usize) -> ReplayCache {
    ReplayCache::new(max_entries, Limits::new(60, 60, 64).unwrap())
}

/// Gives the cache a time and nothing else, by a call that is refused.
fn tick(cache: &mut ReplayCache, now: u64) {
    let mut case = Case::at("tick", now, now);
    case.device = Standing::Revoked;
    assert_eq!(refusal(case.check(cache)), Some(RevokedDevice));
}

// 11
#[test]
fn the_age_of_a_proof_has_a_limit_on_both_sides() {
    let mut case = Case::good();
    case.limits = Limits::new(50, 20, 64).unwrap();
    for (iat, line) in [
        (NOW - 51, Some(TooOld)),
        (NOW - 50, None),
        (NOW + 20, None),
        (NOW + 21, Some(TooFarAhead)),
    ] {
        set(&mut case.claims, "iat", iat.to_string());
        assert_eq!(case.refusal(), line, "{iat}");
    }
}

// 11
#[test]
fn inv_4_limits_that_outlive_the_cache_cannot_be_made() {
    for (age, ahead) in [(60, 60), (120, 0), (0, 120), (0, 0)] {
        assert!(Limits::new(age, ahead, 64).is_some(), "{age} {ahead}");
    }
    for (age, ahead) in [
        (60, 61),
        (121, 0),
        (0, 121),
        (u64::MAX, 1),
        (u64::MAX, u64::MAX),
    ] {
        assert!(Limits::new(age, ahead, 64).is_none(), "{age} {ahead}");
    }
}

// 12
#[test]
fn inv_4_an_entry_covers_the_whole_life_of_its_proof() {
    let mut cache = cache_for(1);
    let iat = NOW + 60;
    assert_eq!(ask(&mut cache, "a", iat, NOW), None);
    assert_eq!(ask(&mut cache, "a", iat, NOW + 1), Some(Replay));
    assert_eq!(ask(&mut cache, "a", iat, NOW + 120), Some(Replay));
    assert_eq!(ask(&mut cache, "a", iat, NOW + 121), Some(TooOld));
}

// 25: no call takes limits, so no later call can bring others under which the proof is young again.
#[test]
fn inv_4_the_limits_of_a_cache_hold_for_its_life() {
    let iat = NOW + 120;
    let mut cache = ReplayCache::new(9, Limits::new(0, 120, 64).unwrap());
    assert_eq!(ask(&mut cache, "a", iat, NOW), None);
    assert_eq!(ask(&mut cache, "a", iat, NOW + 121), Some(TooOld));
    let mut cache = ReplayCache::new(9, Limits::new(120, 0, 64).unwrap());
    assert_eq!(ask(&mut cache, "a", iat, NOW), Some(TooFarAhead));
}

// 13
#[test]
fn inv_4_a_jti_is_used_once_in_one_account() {
    let mut cache = cache_for(9);
    assert_eq!(ask(&mut cache, "a", NOW, NOW), None);
    assert_eq!(ask(&mut cache, "a", NOW + 5, NOW + 5), Some(Replay));
    assert_eq!(ask(&mut cache, "\\u0061", NOW, NOW), Some(Replay));
    assert_eq!(ask(&mut cache, "b", NOW, NOW), None);
    let mut other_account = cache_for(9);
    assert_eq!(ask(&mut other_account, "a", NOW, NOW), None);
}

// 13
#[test]
fn inv_4_a_clock_set_back_does_not_make_a_forgotten_proof_young() {
    let mut cache = cache_for(9);
    assert_eq!(ask(&mut cache, "a", 60, 0), None);
    // This call drops the entry of `a`.
    assert_eq!(ask(&mut cache, "b", 121, 121), None);
    assert_eq!(ask(&mut cache, "a", 60, 100), Some(TooOld));
}

// 13
#[test]
fn inv_4_a_refused_call_that_drops_an_entry_keeps_its_time() {
    let mut cache = cache_for(9);
    assert_eq!(ask(&mut cache, "a", 60, 0), None);
    assert_eq!(ask(&mut cache, "b", 100, 100), None);
    // This call drops the entry of `a` and is itself refused.
    assert_eq!(ask(&mut cache, "b", 100, 121), Some(Replay));
    // At 100 the proof of `a` would be young. `now` is still 121.
    assert_eq!(ask(&mut cache, "a", 60, 100), Some(TooOld));
}

// 13
#[test]
fn inv_4_an_entry_made_while_the_clock_was_set_back_counts_from_the_latest_time() {
    let mut cache = cache_for(9);
    // Not by an accepted proof: its entry would stand in front and keep the one of `b` from being dropped.
    tick(&mut cache, NOW);
    assert_eq!(ask(&mut cache, "b", NOW, NOW - 100), None);
    assert_eq!(ask(&mut cache, "b", NOW + 120, NOW + 120), Some(Replay));
    assert_eq!(ask(&mut cache, "b", NOW + 121, NOW + 121), None);
}

// 14
#[test]
fn inv_4_and_inv_5_a_full_cache_drops_no_entry_that_counts() {
    let mut cache = cache_for(2);
    assert_eq!(ask(&mut cache, "a", NOW, NOW), None);
    assert_eq!(ask(&mut cache, "b", NOW + 10, NOW + 10), None);
    for now in [NOW + 10, NOW + 120] {
        assert_eq!(ask(&mut cache, "c", now, now), Some(CacheFull));
        assert_eq!(ask(&mut cache, "a", now, now), Some(Replay));
        assert_eq!(ask(&mut cache, "b", now, now), Some(Replay));
    }
    // The oldest entry has gone, and only that one.
    assert_eq!(ask(&mut cache, "c", NOW + 121, NOW + 121), None);
    assert_eq!(ask(&mut cache, "b", NOW + 121, NOW + 121), Some(Replay));
    assert_eq!(ask(&mut cache, "a", NOW + 121, NOW + 121), Some(CacheFull));
    assert_eq!(ask(&mut cache_for(0), "a", NOW, NOW), Some(CacheFull));
}

// 15
#[test]
fn inv_4_a_refused_proof_leaves_no_entry() {
    for line in &STEP_1[..21] {
        let mut cache = cache_for(2);
        assert_eq!(ask(&mut cache, "a", NOW, NOW), None);
        let mut case = Case::good();
        spoil(&mut case, *line);
        assert_eq!(refusal(case.check(&mut cache)), Some(*line));
        assert_eq!(ask(&mut cache, "a", NOW, NOW), Some(Replay), "{line:?}");
        assert_eq!(ask(&mut cache, JTI, NOW, NOW), None, "{line:?}");
        assert_eq!(ask(&mut cache, "b", NOW, NOW), Some(CacheFull), "{line:?}");
    }
}

// 15
#[test]
fn inv_4_every_call_keeps_its_time() {
    let later = |line: Option<Refusal>| {
        let mut case = Case::at(JTI, NOW + 500, NOW + 500);
        if let Some(line) = line {
            spoil(&mut case, line);
        }
        case
    };
    for line in STEP_1.map(Some).into_iter().chain([None]) {
        let case = later(line);
        // For `Replay` the cache has seen `NOW + 400`, when the last proof here would be young.
        let mut cache = case.cache_at(NOW + 400);
        assert_eq!(refusal(case.check(&mut cache)), line);
        let late = ask(&mut cache, "z", NOW + 400, NOW + 400);
        assert_eq!(late, Some(TooOld), "{line:?}");
    }
    let mut case = later(None);
    case.device = Standing::Registered([0; 32]);
    let mut cache = case.cache();
    assert_eq!(case.check(&mut cache).err(), Some(Error::UnusableStoredKey));
    assert_eq!(ask(&mut cache, "z", NOW, NOW), Some(TooOld));
}

// 24
#[test]
fn inv_4_a_clock_set_back_from_1000_to_900() {
    let mut cache = cache_for(9);
    tick(&mut cache, 1000);
    assert_eq!(ask(&mut cache, "a", 1060, 900), None);
    for now in [900, 999, 1021, 1120] {
        assert_eq!(ask(&mut cache, "a", 1060, now), Some(Replay), "{now}");
    }
    assert_eq!(ask(&mut cache, "a", 1060, 1121), Some(TooOld));
}
