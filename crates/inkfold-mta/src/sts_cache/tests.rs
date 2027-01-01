//! The cache tests of card T23b4a: a table over a `Duration` that the test sets.

use super::*;
use crate::sts::{Budget, read_policy, read_txt};
use crate::{TlsRequirement, TlsaRecords, tls_requirement};

const DOMAIN: &str = "example.org";
const DAY: u64 = 86_400;

fn at(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn id(text: &str) -> PolicyId {
    let record = format!("v=STSv1; id={text};");
    let strings: &[&[u8]] = &[record.as_bytes()];
    read_txt(&[strings], &mut Budget::new(1 << 12))
        .unwrap()
        .unwrap()
}

fn policy(mode: &str, max_age: u64) -> Policy {
    let body = format!("version: STSv1\nmode: {mode}\nmx: mx.example.net\nmax_age: {max_age}\n");
    read_policy(body.as_bytes(), &mut Budget::new(1 << 12)).unwrap()
}

fn store(cache: &mut Cache, domain: &str, mode: &str, max_age: u64, now: u64) -> Counted {
    cache
        .fetched(domain, &id("a"), Some(policy(mode, max_age)), at(now))
        .1
}

fn fail(cache: &mut Cache, domain: &str, new: &str, now: u64) -> (State, Counted) {
    cache.fetched(domain, &id(new), None, at(now))
}

/// `look` for `DOMAIN` with an id, as the name of its case.
fn look(cache: &mut Cache, new: &str, now: u64) -> &'static str {
    let new = id(new);
    name(&cache.look(DOMAIN, &Record::Id(&new), at(now)))
}

fn bare(cache: &mut Cache, record: &Record<'_>, now: u64) -> &'static str {
    name(&cache.look(DOMAIN, record, at(now)))
}

fn name(look: &Look) -> &'static str {
    match look {
        Look::Fetch => "fetch",
        Look::Settled(State::Enforce(_)) => "enforce",
        Look::Settled(State::NoEnforce) => "no enforce",
        Look::Settled(State::NotFetched) => "not fetched",
    }
}

fn cached(mode: &str, max_age: u64) -> Cache {
    let mut cache = Cache::new();
    store(&mut cache, DOMAIN, mode, max_age, 0);
    cache
}

#[test]
fn every_row_of_look() {
    // 1: the same id, younger than a day.
    let mut cache = cached("enforce", 10 * DAY);
    assert_eq!(look(&mut cache, "a", DAY - 1), "enforce");
    // 2: the same id, a day old; a mark holds the fetch back for 5 minutes.
    assert_eq!(look(&mut cache, "a", DAY), "fetch");
    fail(&mut cache, DOMAIN, "a", DAY);
    assert_eq!(look(&mut cache, "a", DAY + 299), "enforce");
    assert_eq!(look(&mut cache, "a", DAY + 300), "fetch");
    // 3: another id; a mark for the new id holds it back.
    let mut cache = cached("enforce", 10 * DAY);
    assert_eq!(look(&mut cache, "b", 1), "fetch");
    fail(&mut cache, DOMAIN, "b", 1);
    assert_eq!(look(&mut cache, "b", 300), "enforce");
    assert_eq!(look(&mut cache, "b", 301), "fetch");
    // 4: no record, or a lookup error, also past a day.
    for record in [Record::NoRecord, Record::LookupError] {
        assert_eq!(bare(&mut cache, &record, 10 * DAY - 1), "enforce");
    }
    for mode in ["testing", "none"] {
        assert_eq!(look(&mut cached(mode, DAY), "a", 1), "no enforce");
    }
    // 5: nothing cached and an id.
    let mut cache = Cache::new();
    assert_eq!(look(&mut cache, "a", 0), "fetch");
    fail(&mut cache, DOMAIN, "a", 0);
    assert_eq!(look(&mut cache, "a", 299), "not fetched");
    assert_eq!(look(&mut cache, "a", 300), "fetch");
    // 6 and 7.
    assert_eq!(bare(&mut cache, &Record::NoRecord, 0), "no enforce");
    assert_eq!(bare(&mut cache, &Record::LookupError, 0), "not fetched");
}

#[test]
fn a_policy_is_for_its_own_domain_alone() {
    let mut cache = Cache::new();
    store(&mut cache, "example.org.example", "enforce", DAY, 0);
    let (state, counted) = fail(&mut cache, DOMAIN, "b", 1);
    assert!(matches!(state, State::NotFetched) && counted.not_fetched);
    assert_eq!(bare(&mut cache, &Record::NoRecord, 1), "no enforce");
    store(&mut cache, DOMAIN, "none", DAY, 1);
    let look = cache.look("example.org.example", &Record::NoRecord, at(2));
    assert_eq!(name(&look), "enforce");
    assert_eq!(cache.policies.len(), 2);
}

#[test]
fn a_mark_is_for_its_own_domain_alone() {
    for (marked, asked) in [
        ("example.org.example", DOMAIN),
        (DOMAIN, "example.org.example"),
    ] {
        let mut cache = Cache::new();
        fail(&mut cache, marked, "a", 0);
        let new = id("a");
        assert_eq!(name(&cache.look(asked, &Record::Id(&new), at(1))), "fetch");
    }
}

#[test]
fn max_age_1_is_kept_for_one_second() {
    let mut cache = cached("enforce", 1);
    assert_eq!(bare(&mut cache, &Record::NoRecord, 0), "enforce");
    assert_eq!(bare(&mut cache, &Record::NoRecord, 1), "no enforce");
}

#[test]
fn a_failed_fetch_after_the_end_is_not_fetched() {
    for (now, applies) in [(DAY + 29, true), (DAY + 30, false)] {
        let mut cache = cached("enforce", DAY + 30);
        assert_eq!(look(&mut cache, "a", DAY), "fetch");
        let (state, counted) = fail(&mut cache, DOMAIN, "a", now);
        assert_eq!(state.enforce(), applies);
        assert_eq!(
            (counted.refresh_failed, counted.not_fetched),
            (applies, !applies)
        );
        assert_eq!(cache.policies.len(), usize::from(applies));
    }
}

#[test]
fn a_fetch_that_succeeds_clears_the_mark() {
    for max_age in [0, 60] {
        let mut cache = Cache::new();
        fail(&mut cache, DOMAIN, "a", 0);
        cache.fetched(DOMAIN, &id("a"), Some(policy("enforce", max_age)), at(1));
        assert!(cache.marks.is_empty());
        assert_eq!(look(&mut cache, "a", 62), "fetch");
    }
}

#[test]
fn a_success_clears_its_own_mark_alone() {
    let mut cache = Cache::new();
    fail(&mut cache, "example.net", "a", 0);
    fail(&mut cache, DOMAIN, "b", 0);
    fail(&mut cache, DOMAIN, "a", 0);
    cache.fetched(DOMAIN, &id("a"), Some(policy("enforce", DAY)), at(1));
    assert_eq!(cache.marks.len(), 2);
    assert_eq!(cache.find("example.net", &id("a")), Some(0));
    assert_eq!(cache.find(DOMAIN, &id("b")), Some(1));
    // The mark of the other id still holds its fetch back.
    assert_eq!(look(&mut cache, "b", 2), "enforce");
}

#[test]
fn the_oldest_mark_still_goes_first_after_a_success() {
    let mut cache = Cache::new();
    for n in 0..MARKS {
        fail(&mut cache, &format!("f{n}"), "a", n as u64);
    }
    cache.fetched("f0", &id("a"), Some(policy("enforce", DAY)), at(2_000));
    fail(&mut cache, "g0", "a", 2_000);
    fail(&mut cache, "g1", "a", 2_000);
    assert_eq!(cache.marks.len(), MARKS);
    assert_eq!(cache.find("f1", &id("a")), None);
    assert_eq!(cache.find("f2", &id("a")), Some(0));
}

#[test]
fn a_cached_policy_ends_at_the_smaller_of_max_age_and_30_days() {
    for (max_age, life) in [(60, 60), (2_592_000, 2_592_000), (31_557_600, 2_592_000)] {
        // Stored at 5 and again at 10: the life runs from the last fetch.
        let mut cache = Cache::new();
        store(&mut cache, DOMAIN, "enforce", max_age, 5);
        store(&mut cache, DOMAIN, "enforce", max_age, 10);
        assert_eq!(
            bare(&mut cache, &Record::NoRecord, 10 + life - 1),
            "enforce"
        );
        assert_eq!(bare(&mut cache, &Record::NoRecord, 10 + life), "no enforce");
        assert!(cache.policies.is_empty(), "an expired entry is removed");
    }
}

#[test]
fn a_cached_policy_outlives_a_failed_refresh() {
    for (mode, counts) in [("enforce", true), ("testing", true), ("none", false)] {
        let mut cache = cached(mode, 3 * DAY);
        for now in [DAY, 2 * DAY] {
            assert_eq!(look(&mut cache, "a", now), "fetch");
            let (state, counted) = fail(&mut cache, DOMAIN, "a", now);
            assert_eq!(state.enforce(), mode == "enforce");
            let expected = Counted {
                refresh_failed: counts,
                ..Counted::default()
            };
            assert_eq!(counted, expected);
        }
        let held = if mode == "enforce" {
            "enforce"
        } else {
            "no enforce"
        };
        assert_eq!(bare(&mut cache, &Record::LookupError, 3 * DAY - 1), held);
        assert_eq!(
            bare(&mut cache, &Record::LookupError, 3 * DAY),
            "not fetched"
        );
    }
}

#[test]
fn no_second_fetch_within_5_minutes() {
    let mut cache = Cache::new();
    fail(&mut cache, DOMAIN, "a", 0);
    assert_eq!(look(&mut cache, "b", 1), "fetch");
    assert_eq!(look(&mut cache, "a", 299), "not fetched");
    assert_eq!(look(&mut cache, "a", 300), "fetch");
    assert!(cache.marks.is_empty(), "a mark that ran out is dropped");
    // A second failure counts the 5 minutes anew.
    fail(&mut cache, DOMAIN, "a", 300);
    fail(&mut cache, DOMAIN, "a", 400);
    assert_eq!(cache.marks.len(), 1);
    assert_eq!(look(&mut cache, "a", 699), "not fetched");
}

#[test]
fn a_body_that_is_no_policy_keeps_the_cached_one() {
    let mut cache = cached("enforce", 10 * DAY);
    let (state, counted) = fail(&mut cache, DOMAIN, "b", 1);
    assert!(state.policy().is_some_and(|p| p.allows("mx.example.net")));
    assert!(counted.refresh_failed && !counted.not_fetched);
    assert_eq!(bare(&mut cache, &Record::NoRecord, 2), "enforce");

    let mut cache = Cache::new();
    let (state, counted) = fail(&mut cache, DOMAIN, "a", 1);
    assert!(matches!(state, State::NotFetched) && state.policy().is_none());
    assert!(counted.not_fetched && !counted.refresh_failed);
    assert!(cache.policies.is_empty());
}

#[test]
fn a_valid_policy_replaces_the_cached_one_whatever_its_mode() {
    for (first, second, then) in [
        ("enforce", "none", "no enforce"),
        ("enforce", "testing", "no enforce"),
        ("none", "enforce", "enforce"),
    ] {
        let mut cache = cached(first, 10 * DAY);
        let (state, counted) =
            cache.fetched(DOMAIN, &id("b"), Some(policy(second, 10 * DAY)), at(1));
        assert_eq!(state.enforce(), second == "enforce");
        assert_eq!(counted, Counted::default());
        assert_eq!(look(&mut cache, "b", 2), then);
    }
}

#[test]
fn max_age_0_is_used_once_and_not_kept() {
    let mut cache = cached("none", 10 * DAY);
    let (state, counted) = cache.fetched(DOMAIN, &id("b"), Some(policy("enforce", 0)), at(1));
    assert!(state.enforce());
    assert_eq!(counted, Counted::default());
    assert!(cache.policies.is_empty());
    assert_eq!(bare(&mut cache, &Record::NoRecord, 1), "no enforce");
}

/// A full cache of `enforce` policies: `d0` was used longest ago, `d999` last.
fn full() -> Cache {
    let mut cache = Cache::new();
    for n in 0..POLICIES {
        let counted = store(&mut cache, &format!("d{n}"), "enforce", 10 * DAY, n as u64);
        assert_eq!(counted, Counted::default());
    }
    cache
}

/// Adds one more domain, and says which went and what was counted.
fn one_more(cache: &mut Cache) -> (String, usize) {
    let before: Vec<String> = cache.policies.keys().cloned().collect();
    let counted = store(cache, "new.example", "enforce", 10 * DAY, 2_000);
    assert_eq!(cache.policies.len(), POLICIES);
    let mut gone = before
        .into_iter()
        .filter(|d| !cache.policies.contains_key(d));
    let out = (gone.next().unwrap(), counted.enforce_pushed_out);
    assert_eq!(gone.next(), None);
    out
}

#[test]
fn the_1001st_domain_pushes_one_out_in_the_order() {
    // Among one kind, the longest unused; a use of `d0` saves it.
    assert_eq!(one_more(&mut full()), ("d0".to_owned(), 1));
    let mut cache = full();
    cache.look("d0", &Record::NoRecord, at(1_500));
    assert_eq!(one_more(&mut cache), ("d1".to_owned(), 1));
    // A failed refresh is a use.
    let mut cache = full();
    fail(&mut cache, "d0", "a", 1_500);
    assert_eq!(one_more(&mut cache), ("d1".to_owned(), 1));

    // Each kind goes before the later ones, however lately it was used.
    let mut cache = full();
    store(&mut cache, "d600", "testing", 10 * DAY, 1_900);
    assert_eq!(one_more(&mut cache), ("d600".to_owned(), 0));
    let mut cache = full();
    store(&mut cache, "d600", "testing", 10 * DAY, 1_200);
    store(&mut cache, "d700", "none", 10 * DAY, 1_900);
    assert_eq!(one_more(&mut cache), ("d700".to_owned(), 0));
    let mut cache = full();
    store(&mut cache, "d700", "none", 10 * DAY, 1_200);
    store(&mut cache, "d800", "enforce", 50, 1_900);
    assert_eq!(one_more(&mut cache), ("d800".to_owned(), 0));

    // A domain that is held pushes nobody out.
    let mut cache = full();
    store(&mut cache, "d5", "enforce", 10 * DAY, 2_000);
    assert!(cache.policies.contains_key("d0"));
}

#[test]
fn an_enforce_policy_is_not_pushed_out_by_1000_failure_marks() {
    let mut cache = full();
    for n in 0..=MARKS {
        fail(&mut cache, &format!("f{n}"), "a", 1_000 + n as u64 / 10);
        assert_eq!(cache.marks.len(), MARKS.min(n + 1));
    }
    assert_eq!(cache.policies.len(), POLICIES);
    assert!(
        cache
            .policies
            .values()
            .all(|e| e.policy.mode() == Mode::Enforce)
    );
    // The oldest mark went.
    assert_eq!(cache.find("f0", &id("a")), None);
    assert_eq!(cache.find("f1", &id("a")), Some(0));
}

#[test]
fn the_three_states_reach_the_table_as_true_false_false() {
    let mut cache = Cache::new();
    let enforce = cache
        .fetched(DOMAIN, &id("a"), Some(policy("enforce", DAY)), at(0))
        .0;
    let (not_fetched, counted) = fail(&mut cache, "example.net", "a", 0);
    assert!(counted.not_fetched);
    for (state, requirement) in [
        (enforce, TlsRequirement::Pkix),
        (State::NoEnforce, TlsRequirement::Opportunistic),
        (not_fetched, TlsRequirement::Opportunistic),
    ] {
        assert_eq!(
            tls_requirement(state.enforce(), TlsaRecords::NotAsked),
            requirement
        );
        assert_eq!(state.policy().is_some(), state.enforce());
    }
}

#[test]
fn the_key_is_the_domain_without_case_and_final_dot() {
    let mut cache = Cache::new();
    store(&mut cache, "Example.ORG.", "enforce", DAY, 0);
    assert_eq!(look(&mut cache, "a", 1), "enforce");
    store(&mut cache, DOMAIN, "enforce", DAY, 2);
    assert_eq!(cache.policies.len(), 1);
    fail(&mut cache, "EXAMPLE.net", "a", 0);
    let new = id("a");
    let look = cache.look("example.net.", &Record::Id(&new), at(1));
    assert_eq!(name(&look), "not fetched");
}

#[test]
fn inv_7_no_debug_text_shows_a_domain_or_a_policy() {
    let mut cache = Cache::new();
    let (state, counted) = cache.fetched(
        "secret.example",
        &id("s3cr3t"),
        Some(policy("enforce", 4_242)),
        at(0),
    );
    fail(&mut cache, "hidden.example", "s3cr3t", 0);
    assert_eq!(format!("{cache:?}"), "Cache { policies: 1, marks: 1 }");
    assert_eq!(format!("{state:?}"), "Enforce(..)");
    assert_eq!(format!("{:?}", State::NoEnforce), "NoEnforce");
    assert_eq!(format!("{:?}", State::NotFetched), "NotFetched");
    assert_eq!(
        format!("{:?}", Look::Settled(state)),
        "Settled(Enforce(..))"
    );
    assert_eq!(format!("{:?}", Look::Fetch), "Fetch");
    assert_eq!(
        format!("{:?}", Record::Id(&id("s3cr3t"))),
        "Id(PolicyId(..))"
    );
    assert_eq!(
        format!("{counted:?}"),
        "Counted { not_fetched: false, refresh_failed: false, enforce_pushed_out: 0 }"
    );
}
