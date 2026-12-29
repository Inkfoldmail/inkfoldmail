//! `spec-trace`: every requirement and invariant id has a test that names it.
//!
//! The marker is the test's name; `xtask/README.md` describes it.

use std::collections::BTreeSet;

use crate::error::{Error, Result};

pub const FILE: &str = "spec/requirements.md";
/// The ids that no test names yet, each with the cards that will cover it.
pub const PENDING: &str = "plan/requirements-pending.txt";

const PREFIXES: [&str; 3] = ["REQ", "FR", "INV"];

/// The ids in `text`: `REQ-…`, `FR-…` and `INV-…` as whole words.
pub fn ids(text: &str) -> BTreeSet<&str> {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .map(|word| word.trim_end_matches('-'))
        .filter(|word| {
            word.split_once('-')
                .is_some_and(|(prefix, _)| PREFIXES.contains(&prefix))
        })
        .collect()
}

/// The ids in `text` that a range starts from, as in `INV-1..INV-16`: the ids between would be missed. The
/// signs of a range are `..`, `…`, `–` and the word `to`.
pub fn ranges(text: &str) -> Vec<&str> {
    let quotes = |c: char| ['.', '`', '*'].contains(&c);
    let edge = |c: char| quotes(c) || c.is_whitespace();
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '-';
    let mut found = Vec::new();
    for sign in ["..", "\u{2026}", "\u{2013}", "to"] {
        for (at, _) in text.rmatch_indices(sign) {
            let (before, after) = (&text[..at], &text[at + sign.len()..]);
            let start = before.trim_end_matches(edge);
            let start = &start[start.trim_end_matches(is_word).len()..];
            let end = after.trim_start_matches(edge);
            let end = &end[..end.find(|c| !is_word(c)).unwrap_or(end.len())];
            let close = !before
                .trim_end_matches(quotes)
                .ends_with(char::is_whitespace);
            // `INV-1 – why` and `INV-1 to be split` are no ranges: those signs need an end too.
            let ends = match sign {
                ".." | "\u{2026}" => close,
                "\u{2013}" => close && after.starts_with(|c: char| c.is_ascii_digit()),
                _ => false,
            };
            if ends || !ids(end).is_empty() {
                found.extend(ids(start));
            }
        }
    }
    found
}

/// `T` and a number, with a small letter and a number in turn for each time the card was split: `T01b`,
/// `T16b4`, `T15d4a`. In either case.
pub fn is_card(word: &str) -> bool {
    let word = word.to_ascii_lowercase();
    let id = word.strip_prefix('t').unwrap_or_default();
    let id = id
        .strip_suffix(|c: char| c.is_ascii_lowercase())
        .unwrap_or(id);
    let mut numbers = id.split(|c: char| c.is_ascii_lowercase());
    numbers.all(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// The ids in the pending list. A line is `<id> <card>...`, with `T?` where no card is known yet.
pub fn pending(text: &str) -> Result<BTreeSet<&str>> {
    let mut found = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default();
        let words: Vec<&str> = line.split_whitespace().collect();
        let why = match words[..] {
            [] => continue,
            [id, ref cards @ ..]
                if ids(id).contains(id)
                    && !cards.is_empty()
                    && cards.iter().all(|card| *card == "T?" || is_card(card)) =>
            {
                if found.insert(id) {
                    continue;
                }
                format!("{id} is listed twice")
            }
            _ => format!("expected `<id> <card>...`, found `{}`", line.trim()),
        };
        return Err(Error::Line(PENDING, index + 1, why));
    }
    Ok(found)
}

/// The three counts of the summary, and what is wrong.
pub fn judge(text: &str, pending: &BTreeSet<&str>, tests: &[String]) -> (String, Vec<String>) {
    let ids = ids(text);
    let mut waiting = 0;
    let mut wrong: Vec<String> = ranges(text)
        .iter()
        .map(|id| {
            format!("{id} is followed by `..` or another sign of a range: write every id out")
        })
        .collect();
    let untested = untested(&ids, tests);
    let covered = ids.len() - untested.len();
    for &id in &untested {
        if pending.contains(id) {
            waiting += 1;
        } else {
            wrong.push(format!("{id} has no test and is not in {PENDING}"));
        }
    }
    let missing = ids.len() - covered - waiting;
    for id in pending {
        if !ids.contains(id) {
            wrong.push(format!("{id} is in {PENDING} but not in {FILE}"));
        } else if !untested.contains(id) {
            wrong.push(format!(
                "{id} has a test now: remove its line from {PENDING}"
            ));
        }
    }
    let counts = format!("{covered} covered, {waiting} pending, {missing} without a test");
    (counts, wrong)
}

/// The ids that no name in `tests` carries.
pub fn untested<'a>(ids: &BTreeSet<&'a str>, tests: &[String]) -> Vec<&'a str> {
    let slugs: Vec<Vec<String>> = ids
        .iter()
        .map(|id| id.to_ascii_lowercase().split('-').map(Into::into).collect())
        .collect();
    let mut named = BTreeSet::new();
    for segment in tests.iter().flat_map(|test| test.split("::")) {
        let words: Vec<&str> = segment.split('_').collect();
        for start in 0..words.len() {
            // The longest id wins, so `req_smtp_1_2` names REQ-SMTP-1-2 and not REQ-SMTP-1.
            let longest = (0..slugs.len())
                .filter(|&i| {
                    let slug = &slugs[i];
                    words[start..]
                        .iter()
                        .zip(slug)
                        .filter(|(a, b)| *a == b)
                        .count()
                        == slug.len()
                })
                .max_by_key(|&i| slugs[i].len());
            named.extend(longest);
        }
    }
    ids.iter()
        .enumerate()
        .filter(|(i, _)| !named.contains(i))
        .map(|(_, id)| *id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_whole_words_with_a_known_prefix() {
        let text =
            "| INV-1 | **FR-20**, _FR-2_ REQ-SMTP-03. NFR-7 XINV-2 INV- see INV-1..INV-16 (T08)";
        assert_eq!(
            Vec::from_iter(ids(text)),
            ["FR-2", "FR-20", "INV-1", "INV-16", "REQ-SMTP-03"]
        );
    }

    #[test]
    fn the_start_of_a_range_is_found() {
        let text = "INV-1..INV-16, `FR-2`..`FR-4` and INV-7. Then... (INV-9) 1..2 REQ-A-1...";
        assert_eq!(ranges(text), ["REQ-A-1", "FR-2", "INV-1"]);
        assert_eq!(ranges("INV-1, INV-2. INV-3"), [""; 0]);
        for range in [
            "INV-1 .. INV-11",
            "INV-1\u{2013}INV-11",
            "**INV-1** \u{2013} `INV-11`",
            "INV-1\u{2013}11",
            "INV-1\u{2026}INV-11",
            "INV-1 to INV-11",
            "`INV-1` to\n`INV-11`",
        ] {
            assert_eq!(ranges(range), ["INV-1"], "{range}");
        }
        for text in [
            "INV-1 \u{2013} what a reader sees",
            "INV-1 \u{2013} 3 tries",
            "INV-1 applies to INV-2",
            "INV-1 to be split",
            "INV-1 tokens",
            "INV-1 and more ... INV-2",
        ] {
            assert_eq!(ranges(text), [""; 0], "{text}");
        }
    }

    #[test]
    fn a_pending_line_is_an_id_and_its_cards() {
        let text = "# c\n\nINV-5 T08 T09 # why\nREQ-SMTP-1 T01b\nFR-2 T?\n";
        assert_eq!(
            Vec::from_iter(pending(text).unwrap()),
            ["FR-2", "INV-5", "REQ-SMTP-1"]
        );
        for bad in [
            "INV-5",
            "T08 INV-5",
            "INV-5 later",
            "INV-5, T08",
            "INV-5 T08,",
            "INV-5 T1\nINV-5 T2",
        ] {
            assert!(pending(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_test_covers_exactly_the_ids_in_its_name() {
        let untested = |tests: &[&str]| {
            let tests: Vec<String> = tests.iter().map(ToString::to_string).collect();
            untested(&ids("INV-1 INV-11 FR-3 REQ-SMTP-1 REQ-SMTP-1-2"), &tests)
        };
        assert_eq!(
            untested(&[]),
            ["FR-3", "INV-1", "INV-11", "REQ-SMTP-1", "REQ-SMTP-1-2"]
        );
        assert_eq!(
            untested(&["tests::inv_11_and_fr_3_hold", "req_smtp_1_2::rejects"]),
            ["INV-1", "REQ-SMTP-1"]
        );
        // Not the id: another number, letters run together, or split over two path segments.
        assert_eq!(
            untested(&["inv_12", "xinv_1", "inv1", "inv::1", "fr_30"]).len(),
            5
        );
    }
}
