//! `codeowners-paths`: who owns what a change touches, and what a task card may not touch.

use crate::error::{Error, Result};
use crate::trace::is_card;

pub const FILE: &str = "CODEOWNERS";

/// What belongs to the human (spec B11.6 and B11.7). GitHub also reads CODEOWNERS from two folders, and
/// prefers the first of them to the one at the root.
const HUMAN: [&str; 8] = [
    "spec",
    "vectors",
    "deploy",
    "CLAUDE.md",
    "AGENTS.md",
    FILE,
    ".github/CODEOWNERS",
    "docs/CODEOWNERS",
];

/// Whether a line of CODEOWNERS that names `/<place>` or `/<place>/` covers `path`.
fn covers(place: &str, path: &str) -> bool {
    let rest = path.strip_prefix(place);
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

pub fn is_the_humans(path: &str) -> bool {
    HUMAN.iter().any(|place| covers(place, path))
}

/// Whether the branch has a card id after its number, as `04-t08-smtp-codec` has.
pub fn is_card_branch(name: &str) -> bool {
    let mut parts = name.split('-');
    let number = parts.next().unwrap_or_default();
    !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && parts
            .next()
            .is_some_and(|id| is_card(&id.to_ascii_uppercase()))
}

pub struct Owners<'a>(Vec<(&'a str, Vec<&'a str>)>);

impl<'a> Owners<'a> {
    /// Reads `*`, `/file` and `/folder/`. Any other pattern is an error, not a wrong answer.
    pub fn parse(text: &'a str) -> Result<Self> {
        let mut lines = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let mut words = line
                .split_whitespace()
                .take_while(|word| !word.starts_with('#'));
            let Some(pattern) = words.next() else {
                continue;
            };
            let place = pattern.strip_prefix('/').unwrap_or_default();
            if pattern != "*" && (place.is_empty() || place.contains(['*', '?', '[', '\\'])) {
                let why = format!("cannot read the pattern `{pattern}`");
                return Err(Error::Line(FILE, index + 1, why));
            }
            lines.push((pattern, words.collect()));
        }
        Ok(Self(lines))
    }

    /// The owners in the last line that covers `path`. None if there is no such line, or it names nobody.
    pub fn of(&self, path: &str) -> &[&'a str] {
        let line = self.0.iter().rev().find(|(pattern, _)| {
            let place = pattern.trim_start_matches('/');
            match place.strip_suffix('/') {
                Some(folder) => covers(folder, path) && path != folder,
                None => place == "*" || covers(place, path),
            }
        });
        line.map_or(&[], |(_, owners)| owners)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_line_that_covers_a_path_wins() {
        let text = "# c\n* @all\n/a/ @one @two # why\n/a/b.txt @three\n/free/\n";
        let owners = Owners::parse(text).unwrap();
        for (path, expected) in [
            ("x", &["@all"][..]),
            ("a", &["@all"]),
            ("ab/c", &["@all"]),
            ("a/c", &["@one", "@two"]),
            ("a/b.txt", &["@three"]),
            ("free/x", &[]),
        ] {
            assert_eq!(owners.of(path), expected, "{path}");
        }
        assert_eq!(Owners::parse("/a/ @one").unwrap().of("b"), [""; 0]);
        for pattern in ["*.rs", "docs/", "/a/*.rs", "/"] {
            assert!(
                Owners::parse(&format!("{pattern} @a")).is_err(),
                "{pattern}"
            );
        }
    }

    #[test]
    fn a_card_branch_has_a_card_id_after_its_number() {
        for name in [
            "04-t08-smtp-codec",
            "06-t01b-gates",
            "93-t16b4-names",
            "96-t15d4a-x",
            "12-T9",
        ] {
            assert!(is_card_branch(name), "{name}");
        }
        for name in [
            "09-requirements",
            "main",
            "t08-x",
            "04-t-x",
            "04-tests",
            "04-t08bc-x",
            "04-t08b4cd-x",
            "04-tb4-x",
        ] {
            assert!(!is_card_branch(name), "{name}");
        }
    }

    #[test]
    fn the_humans_paths_are_whole_names() {
        for path in [
            "spec/a/b",
            "vectors/a",
            "deploy/x",
            "AGENTS.md",
            ".github/CODEOWNERS",
        ] {
            assert!(is_the_humans(path), "{path}");
        }
        for path in [
            "specs/a",
            "plan/requirements-pending.txt",
            "crates/a/CLAUDE.md",
        ] {
            assert!(!is_the_humans(path), "{path}");
        }
    }
}
