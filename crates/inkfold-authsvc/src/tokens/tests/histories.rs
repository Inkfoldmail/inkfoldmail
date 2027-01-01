//! Any order of events, by the device or a thief, seen through the public calls only.

use proptest::collection::vec;
use proptest::prelude::*;

use super::fixture::*;
use super::*;

/// A pair that was given out: when, and in which login.
struct Made {
    pair: Pair,
    at: u64,
    login: usize,
}

proptest! {
    #[test]
    fn inv_4_any_order_of_events_keeps_the_rules(
        max_access in 1..5_usize,
        events in vec((0..9_u8, 0..8_usize), 1..60),
    ) {
        let mut store = Store::new();
        store.rules.max_access = max_access;
        let mut made: Vec<Made> = Vec::new();
        let mut login = 0;
        // How many pairs the last logout ended.
        let mut ended = 0;
        for (event, back) in events {
            // Mostly one of the last pairs.
            let at = made.len().checked_sub(back + 1);
            let sent = at.map(|at| (made[at].pair.refresh_token.clone(), made[at].pair.access_token.clone()));
            let new = match (event, sent) {
                (0, _) => {
                    login += 1;
                    Some(store.login())
                }
                (1..=3, Some((refresh, _))) => {
                    let before = store.judge(&refresh);
                    match store.answer(&refresh) {
                        Refreshed::Pair(pair) => {
                            prop_assert_eq!(before, Judgment::Live);
                            Some(pair)
                        }
                        Refreshed::TooOften { wait } => {
                            prop_assert_eq!(before, Judgment::Live);
                            prop_assert!((1..=900).contains(&wait));
                            None
                        }
                        Refreshed::Reused => {
                            prop_assert_eq!(before, Judgment::Reused);
                            None
                        }
                        Refreshed::InvalidToken => {
                            prop_assert!(matches!(before, Judgment::Unknown | Judgment::LateCopy));
                            None
                        }
                    }
                }
                (4 | 5, Some((_, access))) => {
                    store.uses(&access);
                    None
                }
                (6, Some((_, access))) => {
                    if back == 0 && store.logout(&access) {
                        ended = made.len();
                    }
                    None
                }
                (7, _) => {
                    store.change_password();
                    None
                }
                (_, _) => {
                    store.now += [0, 1, 119, 120, 121, 899, 900, 15 * DAY][back];
                    None
                }
            };
            if let Some(pair) = new {
                made.push(Made { pair, at: store.now, login });
            }

            let mut live = 0;
            for (index, old) in made.iter().enumerate() {
                let judgment = store.judge(&old.pair.refresh_token);
                let access = store.origin(&old.pair.access_token);
                live += usize::from(judgment == Judgment::Live);
                if index < ended {
                    prop_assert_ne!(judgment, Judgment::Live);
                    prop_assert_eq!(access, None);
                }
                if old.login != login || store.now >= old.at + 30 * DAY {
                    prop_assert_eq!(judgment, Judgment::Unknown);
                }
                if old.login != login || store.now >= old.at + 900 {
                    prop_assert_eq!(access, None);
                }
            }
            // The newest and the replaced one.
            prop_assert!(live <= 2);
            let alive = made.iter().filter(|old| store.origin(&old.pair.access_token).is_some());
            prop_assert!(alive.count() <= max_access);
        }
    }

    /// At any time a new pair is alive, unless its life is 0 or the last second there is has come.
    #[test]
    fn any_time_and_any_numbers_are_taken(
        times in vec(any::<u64>(), 4),
        life in any::<u64>(),
        max_access in 0..3_usize,
    ) {
        let mut store = Store::new();
        store.rules = Rules {
            access_seconds: life,
            refresh_seconds: life,
            late_seconds: life,
            max_access,
        };
        store.now = times[0];
        let mut pair = store.login();
        let mut made = true;
        for now in times {
            if made && life > 0 && store.now < u64::MAX {
                prop_assert_eq!(store.judge(&pair.refresh_token), Judgment::Live);
                prop_assert!(store.uses(&pair.access_token));
            }
            store.now = now;
            made = false;
            if let Refreshed::Pair(next) = store.answer(&pair.refresh_token) {
                pair = next;
                made = true;
            }
            prop_assert_ne!(store.judge(&pair.refresh_token), Judgment::Reused);
        }
    }
}
