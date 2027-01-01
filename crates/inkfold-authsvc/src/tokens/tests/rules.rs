//! The table of SCR-060, decision 5, case by case.

use super::fixture::*;
use super::*;

#[test]
fn inv_4_a_lost_answer_costs_nothing() {
    let (mut store, first) = Store::logged_in();
    let [one, two, arrived] = [(); 3].map(|()| {
        store.now += 100;
        store.refresh(&first.refresh_token)
    });
    for unused in [one, two] {
        assert_eq!(store.unchanged(&unused.refresh_token), Kind::Invalid);
        assert!(!store.uses(&unused.access_token));
    }
    assert!(store.uses(&arrived.access_token));
}

/// refresh(R1), again refresh(R1), the second pair is used, and then the first copy arrives.
#[test]
fn inv_4_a_late_copy_of_an_honest_refresh_revokes_nobody() {
    for by_refresh in [false, true] {
        let (mut store, first) = Store::logged_in();
        let second = store.refresh(&first.refresh_token);
        if by_refresh {
            store.refresh(&second.refresh_token);
        } else {
            assert!(store.uses(&second.access_token));
        }
        assert_eq!(store.judge(&first.refresh_token), Judgment::LateCopy);
        assert_eq!(store.unchanged(&first.refresh_token), Kind::Invalid);
        store.now += 120;
        assert_eq!(store.judge(&first.refresh_token), Judgment::LateCopy);
        assert_eq!(store.unchanged(&first.refresh_token), Kind::Invalid);
        assert_eq!(store.judge(&second.refresh_token), Judgment::Live);
    }
}

#[test]
fn a_stolen_refresh_token_after_the_device_is_reused() {
    for by_refresh in [false, true] {
        let (mut store, first) = Store::logged_in();
        let second = store.refresh(&first.refresh_token);
        store.now += 500;
        if by_refresh {
            store.refresh(&second.refresh_token);
        } else {
            assert!(store.uses(&second.access_token));
        }
        store.now += 120;
        assert_eq!(store.unchanged(&first.refresh_token), Kind::Invalid);
        store.now += 1;
        assert_eq!(store.judge(&first.refresh_token), Judgment::Reused);
        assert_eq!(store.unchanged(&first.refresh_token), Kind::Reused);
        // It is a verdict each time, until the caller acts on it.
        assert_eq!(store.unchanged(&first.refresh_token), Kind::Reused);
    }
}

#[test]
fn a_stolen_refresh_token_before_the_device_is_reused() {
    let (mut store, first) = Store::logged_in();
    let device = store.refresh(&first.refresh_token);
    let thief = store.refresh(&first.refresh_token);
    assert!(store.uses(&thief.access_token));
    assert!(!store.uses(&device.access_token));
    assert_eq!(store.unchanged(&device.refresh_token), Kind::Invalid);
    store.now += 120;
    assert_eq!(store.unchanged(&first.refresh_token), Kind::Invalid);
    store.now += 1;
    assert_eq!(store.unchanged(&first.refresh_token), Kind::Reused);
}

/// The first use counts, and not the later ones.
#[test]
fn the_120_s_run_from_the_first_use() {
    let (mut store, first) = Store::logged_in();
    let second = store.refresh(&first.refresh_token);
    assert!(store.uses(&second.access_token));
    store.now += 100;
    assert!(store.uses(&second.access_token));
    store.now += 21;
    assert_eq!(store.kind(&first.refresh_token), Kind::Reused);
}

#[test]
fn after_a_login_or_a_logout_a_thief_has_nothing() {
    for logout in [false, true] {
        let (mut store, first) = Store::logged_in();
        let second = store.refresh(&first.refresh_token);
        let third = store.refresh(&second.refresh_token);
        let fourth = store.refresh(&third.refresh_token);
        // Spent, spent, replaced and newest.
        store.now += 500;
        let new = if logout {
            assert!(store.logout(&fourth.access_token));
            None
        } else {
            Some(store.login())
        };
        // After a logout the *spent* ones stay: the third was spent by the logout itself.
        let reused = (Judgment::Reused, Kind::Reused);
        let gone = (Judgment::Unknown, Kind::Invalid);
        let after_logout = [reused, reused, (Judgment::LateCopy, Kind::Invalid), gone];
        for (old, after) in [&first, &second, &third, &fourth]
            .into_iter()
            .zip(after_logout)
        {
            let (judgment, kind) = if logout { after } else { gone };
            assert_eq!(store.judge(&old.refresh_token), judgment);
            assert_eq!(store.unchanged(&old.refresh_token), kind);
            assert!(!store.uses(&old.access_token));
            // A late copy of a logout does not end the new login.
            assert!(!store.logout(&old.access_token));
        }
        if let Some(new) = new {
            assert!(store.uses(&new.access_token));
            store.refresh(&new.refresh_token);
        }
    }
}

/// A running upload is not cut off by a refresh.
#[test]
fn an_older_access_token_lives_until_its_end_and_spends_nothing() {
    let (mut store, first) = Store::logged_in();
    store.now += 100;
    let second = store.refresh(&first.refresh_token);
    store.now += 799;
    let before = store.stored();
    assert!(store.uses(&first.access_token));
    assert_eq!(store.stored(), before);
    assert_eq!(store.judge(&first.refresh_token), Judgment::Live);
    store.now += 1;
    assert!(!store.uses(&first.access_token));
    assert!(store.uses(&second.access_token));
}

#[test]
fn a_token_many_refreshes_old_is_reused_until_its_30_days_are_over() {
    let (mut store, first) = Store::logged_in();
    let end = store.now + 30 * DAY;
    let mut pair = store.refresh(&first.refresh_token);
    for count in 1..=3000 {
        store.now += 800;
        pair = store.refresh(&pair.refresh_token);
        if [2, 10, 3000].contains(&count) {
            assert_eq!(store.unchanged(&first.refresh_token), Kind::Reused);
        }
    }
    store.now = end - 1;
    assert_eq!(store.unchanged(&first.refresh_token), Kind::Reused);
    store.now = end;
    assert_eq!(store.judge(&first.refresh_token), Judgment::Unknown);
    assert_eq!(store.unchanged(&first.refresh_token), Kind::Invalid);
}

/// Each event on a state that another event has just changed.
#[test]
fn the_row_of_the_new_state_holds() {
    // Two refreshes with one token leave one live pair.
    let (mut store, first) = Store::logged_in();
    let one = store.refresh(&first.refresh_token);
    let two = store.refresh(&first.refresh_token);
    assert_eq!(store.judge(&one.refresh_token), Judgment::Unknown);
    assert_eq!(store.judge(&two.refresh_token), Judgment::Live);
    // A use of a pair that a refresh has ended, and of one that is there.
    let before = store.stored();
    assert!(!store.uses(&one.access_token));
    assert_eq!(store.stored(), before);
    assert!(store.uses(&two.access_token));
    // A refresh after that use.
    assert_eq!(store.unchanged(&first.refresh_token), Kind::Invalid);
    // A login after a logout, and a logout, a refresh and a use after a login.
    assert!(store.logout(&two.access_token));
    let new = store.login();
    let before = store.stored();
    assert!(!store.logout(&two.access_token));
    assert!(!store.uses(&two.access_token));
    assert_eq!(store.kind(&two.refresh_token), Kind::Invalid);
    assert_eq!(store.stored(), before);
    assert!(store.uses(&new.access_token));
}

#[test]
fn only_a_token_from_a_login_has_that_origin() {
    let (mut store, first) = Store::logged_in();
    assert_eq!(store.origin(&first.access_token), Some(Origin::Login));
    // With the newest token, and again with the one that is replaced by now.
    for _ in 0..2 {
        let pair = store.refresh(&first.refresh_token);
        assert_eq!(store.origin(&pair.access_token), Some(Origin::Refresh));
    }
    assert_eq!(store.origin(&first.access_token), Some(Origin::Login));
}

#[test]
fn a_password_change_ends_the_origin_and_no_token() {
    let (mut store, first) = Store::logged_in();
    let second = store.refresh(&first.refresh_token);
    store.change_password();
    for pair in [&first, &second] {
        assert_eq!(store.origin(&pair.access_token), Some(Origin::Refresh));
        assert_eq!(store.judge(&pair.refresh_token), Judgment::Live);
        assert!(store.uses(&pair.access_token));
    }
    store.refresh(&second.refresh_token);
    let new = store.login();
    assert_eq!(store.origin(&new.access_token), Some(Origin::Login));
}

#[test]
fn each_token_ends_at_its_second() {
    let (mut store, first) = Store::logged_in();
    assert_eq!(first.expires_in, 900);
    store.now = NOW + 899;
    assert!(store.uses(&first.access_token));
    store.now = NOW + 900;
    assert!(!store.uses(&first.access_token));
    assert!(!store.logout(&first.access_token));

    // The replaced token and the newest one, each 30 days from its own making.
    store.now = NOW + 1000;
    let second = store.refresh(&first.refresh_token);
    store.now = NOW + 30 * DAY - 1;
    assert_eq!(store.judge(&first.refresh_token), Judgment::Live);
    store.now += 1;
    assert_eq!(store.unchanged(&first.refresh_token), Kind::Invalid);
    store.now = NOW + 1000 + 30 * DAY - 1;
    assert_eq!(store.judge(&second.refresh_token), Judgment::Live);
    store.now += 1;
    assert_eq!(store.unchanged(&second.refresh_token), Kind::Invalid);
}

/// 32 live access tokens, the newest pair used or not. Gives the pairs, a second apart.
fn full(used: bool) -> (Store, Vec<Pair>) {
    let (mut store, first) = Store::logged_in();
    let mut pairs = vec![first];
    for _ in 1..32 {
        store.now += 1;
        let next = store.refresh(&pairs[pairs.len() - 1].refresh_token);
        pairs.push(next);
    }
    if used {
        assert!(store.uses(&pairs[31].access_token));
    }
    (store, pairs)
}

#[test]
fn too_many_live_access_tokens_stop_a_refresh_with_the_newest() {
    let (mut store, pairs) = full(false);
    let (replaced, newest) = (&pairs[30].refresh_token, &pairs[31].refresh_token);
    store.now += 5;
    // The first was made 36 s ago. The newest token is used by this, and stays.
    assert_eq!(store.kind(newest), Kind::TooOften(900 - 36));
    assert_eq!(store.judge(newest), Judgment::Live);
    assert_eq!(store.judge(replaced), Judgment::LateCopy);
    assert!(pairs.iter().all(|pair| store.uses(&pair.access_token)));
    assert_eq!(store.unchanged(newest), Kind::TooOften(864));

    store.now += 863;
    assert_eq!(store.unchanged(newest), Kind::TooOften(1));
    // Judged before the limit.
    assert_eq!(store.unchanged(replaced), Kind::Reused);
    store.now += 1;
    store.refresh(newest);
    assert_eq!(store.tokens.access.len(), 32);
}

#[test]
fn a_spent_token_is_judged_before_the_limit() {
    let (mut store, pairs) = full(true);
    assert_eq!(store.unchanged(&pairs[30].refresh_token), Kind::Invalid);
    store.now += 121;
    assert_eq!(store.unchanged(&pairs[30].refresh_token), Kind::Reused);
}

/// The access token of the pair that nobody used is not counted, because it ends.
#[test]
fn lost_answers_alone_never_reach_the_limit() {
    let (mut store, pairs) = full(false);
    for _ in 0..40 {
        store.refresh(&pairs[30].refresh_token);
    }
    assert_eq!(store.tokens.access.len(), 32);
    // With a smaller limit since then the replaced token is stopped too, and nothing changes.
    store.rules.max_access = 31;
    let left = 900 - 31;
    assert_eq!(
        store.unchanged(&pairs[30].refresh_token),
        Kind::TooOften(left)
    );
    store.rules.max_access = 0;
    let (mut empty, first) = Store::logged_in();
    empty.rules.max_access = 0;
    empty.now += 1000;
    assert_eq!(empty.kind(&first.refresh_token), Kind::TooOften(900));
}

#[test]
fn an_access_token_is_no_refresh_token_nor_the_other_way() {
    let (mut store, first) = Store::logged_in();
    let second = store.refresh(&first.refresh_token);
    for pair in [&first, &second] {
        assert_eq!(store.unchanged(&pair.access_token), Kind::Invalid);
        assert!(!store.uses(&pair.refresh_token));
        assert!(!store.logout(&pair.refresh_token));
    }
}

#[test]
fn a_token_of_another_device_is_unknown() {
    let (mut store, _) = Store::logged_in();
    let (_, other) = Store::logged_in();
    assert_eq!(store.unchanged(&other.refresh_token), Kind::Invalid);
    assert!(!store.uses(&other.access_token));
    assert!(!store.logout(&other.access_token));
}

/// A caller that hands over the wrong row must not get a device revoked.
#[test]
fn a_spent_record_counts_for_its_own_token_only() {
    let (store, _) = Store::logged_in();
    let other = SpentToken {
        sha256: TokenHash::of("other"),
        end: u64::MAX,
        since: 0,
    };
    let judge = |token| {
        let sent = TokenHash::of(token);
        store.tokens.judge(&sent, Some(&other), store.now, &RULES)
    };
    assert_eq!(judge("other"), Judgment::Reused);
    assert_eq!(judge("unknown"), Judgment::Unknown);
}

/// The key of the time of issue, and the ids of the device.
#[test]
fn a_token_keeps_its_key_and_the_state_its_device() {
    let (mut store, first) = Store::logged_in();
    let sent = TokenHash::of(&first.refresh_token);
    let tokens = store.tokens.clone();
    let step = tokens.refresh(&sent, None, "key-2", NOW, &RULES);
    assert_eq!(kind(&store.keep(step.unwrap())), Kind::Pair);
    let keys = store.tokens.access.iter().map(|token| &token.jkt);
    assert_eq!(keys.collect::<Vec<_>>(), ["key-1", "key-2"]);
    let ids = |tokens: &Tokens| (tokens.account.0, tokens.device.0);
    assert_eq!(ids(&store.tokens), ([1; 16], [2; 16]));
    assert!(store.logout(&first.access_token));
    assert_eq!(ids(&store.tokens), ([1; 16], [2; 16]));
    store.login();
    assert_eq!(ids(&store.tokens), ([1; 16], [2; 16]));
}

#[test]
fn a_clock_that_was_set_back_makes_nothing_reused() {
    let (mut store, first) = Store::logged_in();
    let second = store.refresh(&first.refresh_token);
    assert!(store.uses(&second.access_token));
    for back in [1, 3600, NOW] {
        store.now = NOW - back;
        assert_eq!(store.unchanged(&first.refresh_token), Kind::Invalid);
        assert!(store.uses(&second.access_token));
        assert_eq!(store.judge(&second.refresh_token), Judgment::Live);
    }
    // The wait is never longer than one life.
    store.rules.max_access = 1;
    assert_eq!(store.kind(&second.refresh_token), Kind::TooOften(900));
}

/// The clock goes back 30 s between two refreshes, so the older token has the later end. The answer to the
/// first use is lost, and the phone sleeps until only the older token would still be alive.
#[test]
fn inv_4_a_phone_that_slept_for_30_days_is_not_revoked() {
    let (mut store, first) = Store::logged_in();
    store.now -= 30;
    let second = store.refresh(&first.refresh_token);
    assert!(store.uses(&second.access_token));
    store.now += 30 * DAY - 1;
    assert_eq!(store.kind(&first.refresh_token), Kind::Reused);
    store.now += 1;
    assert!(!store.uses(&second.access_token));
    assert_eq!(store.kind(&second.refresh_token), Kind::Invalid);
    assert_eq!(store.kind(&first.refresh_token), Kind::Invalid);
}

/// The clock goes back 35 days between two refreshes. The newest token expires while the phone sleeps, and
/// the caller drops its row. The replaced one is accepted, and stays good when that answer is lost too.
#[test]
fn inv_4_a_replaced_token_without_a_newest_one_survives_a_lost_answer() {
    let (mut store, first) = Store::logged_in();
    store.now -= 35 * DAY;
    store.refresh(&first.refresh_token);
    store.now += 31 * DAY;
    store.prune();
    assert!(store.tokens.newest.is_none());
    let lost = store.refresh(&first.refresh_token);
    store.now += 121;
    let arrived = store.refresh(&first.refresh_token);
    assert!(!store.uses(&lost.access_token));
    assert!(store.uses(&arrived.access_token));
}

#[test]
fn a_step_that_was_not_stored_gives_no_answer() {
    let (store, first) = Store::logged_in();
    let hash = TokenHash::of(&first.access_token);
    let step = || store.tokens.clone().logout(&hash, NOW);
    assert_eq!(step().store(|_, _| Err("disk")), Err("disk"));
    let stored = step().store(|tokens, spent| {
        assert!(tokens.newest.is_none() && tokens.access.is_empty());
        // One pair, nothing replaced.
        assert!(matches!(spent, SpentChange::Keep));
        Ok::<_, &str>(())
    });
    assert_eq!(stored, Ok(Ok(())));
}

/// What a thief with the device's key and its pair does (SCR-091, "What the model shows"). At the end the device sends its
/// own token, 120 s and 121 s later.
#[test]
#[allow(clippy::too_many_lines, reason = "the table of SCR-091, row by row")]
fn inv_4_a_theft_before_a_logout_is_still_reused() {
    type Theft = fn(&mut Store, &Pair);
    // Whether the device is revoked after 120 s and after 121 s.
    const ASKED: [bool; 2] = [false, false];
    const AFTER: [bool; 2] = [false, true];
    const ALWAYS: [bool; 2] = [true, true];
    let rows: [(&str, Theft, [bool; 2]); 13] = [
        (
            "no logout: refresh, use",
            |store, pair| {
                let own = store.refresh(&pair.refresh_token);
                assert!(store.uses(&own.access_token));
            },
            AFTER,
        ),
        (
            "logout at once, with the stolen access token",
            |store, pair| assert!(store.logout(&pair.access_token)),
            ASKED,
        ),
        (
            "refresh, logout with the stolen access token",
            |store, pair| {
                store.refresh(&pair.refresh_token);
                assert!(store.logout(&pair.access_token));
            },
            ASKED,
        ),
        (
            "refresh, logout with the new access token",
            |store, pair| {
                let own = store.refresh(&pair.refresh_token);
                assert!(store.logout(&own.access_token));
            },
            AFTER,
        ),
        (
            "refresh, use, logout",
            |store, pair| {
                let own = store.refresh(&pair.refresh_token);
                assert!(store.uses(&own.access_token));
                assert!(store.logout(&own.access_token));
            },
            AFTER,
        ),
        (
            "refresh, use, 121 s, logout",
            |store, pair| {
                let own = store.refresh(&pair.refresh_token);
                assert!(store.uses(&own.access_token));
                store.now += 121;
                assert!(store.logout(&own.access_token));
            },
            ALWAYS,
        ),
        (
            "refresh, use, refresh, logout",
            |store, pair| {
                let own = store.refresh(&pair.refresh_token);
                assert!(store.uses(&own.access_token));
                let next = store.refresh(&own.refresh_token);
                assert!(store.logout(&next.access_token));
            },
            AFTER,
        ),
        (
            "refresh, use, 121 s, refresh, use, logout",
            |store, pair| {
                let own = store.refresh(&pair.refresh_token);
                assert!(store.uses(&own.access_token));
                store.now += 121;
                let next = store.refresh(&own.refresh_token);
                assert!(store.uses(&next.access_token));
                assert!(store.logout(&next.access_token));
            },
            ALWAYS,
        ),
        (
            "refresh, use, 121 s, refresh, logout with the access token before it",
            |store, pair| {
                let own = store.refresh(&pair.refresh_token);
                assert!(store.uses(&own.access_token));
                store.now += 121;
                store.refresh(&own.refresh_token);
                assert!(store.logout(&own.access_token));
            },
            ALWAYS,
        ),
        (
            "refresh, use, 121 s, logout, refresh again",
            |store, pair| {
                let own = store.refresh(&pair.refresh_token);
                assert!(store.uses(&own.access_token));
                store.now += 121;
                assert!(store.logout(&own.access_token));
                assert_eq!(store.kind(&own.refresh_token), Kind::Invalid);
            },
            ALWAYS,
        ),
        (
            "refresh twice with one token, use, 121 s, logout",
            |store, pair| {
                store.refresh(&pair.refresh_token);
                let own = store.refresh(&pair.refresh_token);
                assert!(store.uses(&own.access_token));
                store.now += 121;
                assert!(store.logout(&own.access_token));
            },
            ALWAYS,
        ),
        (
            "refresh, logout with the new access token, then the stolen one",
            |store, pair| {
                let own = store.refresh(&pair.refresh_token);
                assert!(store.logout(&own.access_token));
                assert!(!store.logout(&pair.access_token));
            },
            AFTER,
        ),
        (
            "use the stolen access token, logout with it",
            |store, pair| {
                assert!(store.uses(&pair.access_token));
                assert!(store.logout(&pair.access_token));
            },
            ASKED,
        ),
    ];
    for (name, theft, revoked) in rows {
        for (late, revoked) in [120, 121].into_iter().zip(revoked) {
            let (mut store, first) = Store::logged_in();
            theft(&mut store, &first);
            store.now += late;
            let expected = if revoked { Kind::Reused } else { Kind::Invalid };
            assert_eq!(
                store.kind(&first.refresh_token),
                expected,
                "{name}, {late} s"
            );
        }
    }
}

#[test]
fn inv_4_after_a_logout_the_live_tokens_are_invalid_and_the_spent_ones_stay() {
    let (mut store, first) = Store::logged_in();
    // The end of the first is the earlier of its own and that of the pair that replaced it.
    let end = store.now + 30 * DAY;
    store.now += 100;
    let second = store.refresh(&first.refresh_token);
    assert!(store.uses(&second.access_token));
    // *Replaced* and *newest*, and the logout is with the access token of the older pair.
    let third = store.refresh(&second.refresh_token);
    assert!(store.logout(&second.access_token));
    for late in [0, 121] {
        store.now += late;
        for old in [&second, &third] {
            assert_eq!(store.judge(&old.refresh_token), Judgment::Unknown);
            assert_eq!(store.unchanged(&old.refresh_token), Kind::Invalid);
        }
        for old in [&first, &second, &third] {
            assert!(!store.uses(&old.access_token));
        }
        let spent = [Judgment::LateCopy, Judgment::Reused][usize::from(late > 0)];
        assert_eq!(store.judge(&first.refresh_token), spent);
    }
    store.now = end - 1;
    assert_eq!(store.unchanged(&first.refresh_token), Kind::Reused);
    store.now = end;
    assert_eq!(store.unchanged(&first.refresh_token), Kind::Invalid);
}

/// The event alone, with no use before it.
#[test]
fn inv_4_a_logout_alone_spends_the_replaced_token() {
    for with_the_newest_pair in [true, false] {
        let (mut store, first) = Store::logged_in();
        // The end of the first, which is the earlier of the two.
        let end = store.now + 30 * DAY;
        store.now += 100;
        let second = store.refresh(&first.refresh_token);
        let pair = if with_the_newest_pair {
            &second
        } else {
            &first
        };
        assert!(store.logout(&pair.access_token));
        store.now += 121;
        let expected = if with_the_newest_pair {
            Kind::Reused
        } else {
            Kind::Invalid
        };
        assert_eq!(store.kind(&first.refresh_token), expected);
        assert_eq!(store.kind(&second.refresh_token), Kind::Invalid);
        // What the logout has spent stays until its own end, and no longer.
        store.now = end - 1;
        assert_eq!(store.kind(&first.refresh_token), expected);
        store.now = end;
        assert_eq!(store.kind(&first.refresh_token), Kind::Invalid);
    }
}

#[test]
fn after_a_logout_a_login_forgets_all() {
    let (mut store, first) = Store::logged_in();
    let second = store.refresh(&first.refresh_token);
    assert!(store.logout(&second.access_token));
    store.now += 121;
    let new = store.login();
    for old in [&first, &second] {
        assert_eq!(store.unchanged(&old.refresh_token), Kind::Invalid);
        // A late copy of the logout does not end the new login.
        assert!(!store.logout(&old.access_token));
    }
    assert!(store.uses(&new.access_token));
}
