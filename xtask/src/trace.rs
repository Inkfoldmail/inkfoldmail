//! `spec-trace`: every requirement and invariant id has a test that names it.
//!
//! The marker is the test's name; `xtask/README.md` describes it.

use std::collections::BTreeSet;

pub const FILE: &str = "spec/requirements.md";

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
