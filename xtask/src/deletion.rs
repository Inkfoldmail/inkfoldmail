//! `test-deletion`: a change may not lose a test without a spec change request (spec B10.4).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::error::{Error, Result};
use crate::git::{self, Change};
use crate::rust::{self, Contents, Kind, Module};

/// Every path at which the change loses a test, with what is lost there.
pub fn losses(root: &Path, change: &Change) -> Result<BTreeMap<String, Vec<String>>> {
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let listing = git::git(root, &["ls-tree", "-r", "-z", "--name-only", &change.base])?;
    let listing = String::from_utf8_lossy(&listing).into_owned();
    let before: BTreeSet<&str> = listing.split_terminator('\0').collect();
    for file in &change.files {
        let path = &file.path;
        let mut lose = |path: &str, what: String| found.entry(path.into()).or_default().push(what);
        if file.deleted && is_test_file(path) {
            lose(path, "deleted".into());
        }
        if Path::new(path).extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let old = if before.contains(path.as_str()) {
            let bytes = git::git(root, &["show", &format!("{}:{path}", change.base)])?;
            rust::contents(&String::from_utf8_lossy(&bytes))
        } else {
            Contents::default()
        };
        let new = if file.deleted {
            Contents::default()
        } else {
            read(root, path)?
        };
        for (kind, name) in old.tests.keys().filter(|key| !new.tests.contains_key(key)) {
            lose(path, format!("{} {name} removed", kind.noun()));
        }
        // A test that is new here ran nowhere before, so it may arrive switched off.
        for (key, known) in &old.tests {
            let reasons = new.tests.get(key).into_iter().flatten();
            for reason in reasons.filter(|reason| !known.contains(*reason)) {
                lose(
                    path,
                    format!("{} {} switched off by {reason}", key.0.noun(), key.1),
                );
            }
        }
        for (module, why) in switched_off(&old, &new) {
            for (kind, why) in why {
                for target in module_files(root, path, module) {
                    if holds(root, &target, kind, &mut BTreeSet::new())? {
                        lose(
                            &target,
                            format!("no {} here is built: {path} {why}", kind.noun()),
                        );
                    }
                }
            }
        }
    }
    Ok(found)
}

/// B10.4 protects the files that tests read too, so any file counts here.
fn is_test_file(path: &str) -> bool {
    let folders: Vec<&str> = path.split('/').rev().skip(1).collect();
    // Seeds are the part of a fuzz corpus that is kept in the repository.
    folders.contains(&"tests")
        || (folders.contains(&"fuzz") && folders.iter().any(|f| ["corpus", "seeds"].contains(f)))
}

fn read(root: &Path, path: &str) -> Result<Contents> {
    let full = root.join(path);
    let bytes = fs::read(&full).map_err(Error::io(&full))?;
    Ok(rust::contents(&String::from_utf8_lossy(&bytes)))
}

/// The `mod name;` lines that were built before and are not built now.
fn switched_off<'c>(
    old: &'c Contents,
    new: &'c Contents,
) -> Vec<(&'c Module, Vec<(Kind, String)>)> {
    let mut found = Vec::new();
    for module in &old.modules {
        if !new.modules.iter().any(|m| m.is_same(module)) {
            let kinds = Kind::ALL
                .into_iter()
                .filter(|kind| module.off(*kind).is_none());
            let gone = format!("has no `mod {};` any more", module.name);
            found.push((module, kinds.map(|kind| (kind, gone.clone())).collect()));
        }
    }
    for module in &new.modules {
        let known = old.modules.iter().find(|m| m.is_same(module));
        let kinds = Kind::ALL.into_iter().filter_map(|kind| {
            let reasons = module.off(kind)?;
            let new = known.is_some_and(|known| known.off(kind).is_none());
            let why = Vec::from_iter(reasons.iter().map(String::as_str)).join(" ");
            new.then(|| (kind, format!("has {why} on `mod {};`", module.name)))
        });
        found.push((module, kinds.collect()));
    }
    found
}

/// The file that holds `module`, which the file at `path` declares. Two, if both places have one: the
/// compiler refuses that, but only while the `mod` line is there.
pub fn module_files(root: &Path, path: &str, module: &Module) -> Vec<String> {
    let (folder, file) = path.rsplit_once('/').unwrap_or(("", path));
    let stem = file.trim_end_matches(".rs");
    let crate_root = ["main", "lib", "mod"].contains(&stem)
        || ["tests", "benches", "examples", "bin", "fuzz_targets"]
            .contains(&folder.rsplit('/').next().unwrap_or_default());
    let mut parts = vec![folder];
    let candidates = if let Some(file) = &module.path {
        vec![file.clone()]
    } else {
        if !crate_root {
            parts.push(stem);
        }
        parts.extend(module.inside.iter().map(String::as_str));
        vec![
            format!("{}.rs", module.name),
            format!("{}/mod.rs", module.name),
        ]
    };
    parts.retain(|part| !part.is_empty());
    let candidates = candidates
        .iter()
        .map(|file| [&parts[..], &[file]].concat().join("/"));
    candidates
        .into_iter()
        .filter(|file| root.join(file).is_file())
        .collect()
}

/// Whether the file at `path`, or a module below it, has a test of this kind.
fn holds(root: &Path, path: &str, kind: Kind, seen: &mut BTreeSet<String>) -> Result<bool> {
    if !seen.insert(path.into()) {
        return Ok(false);
    }
    let contents = read(root, path)?;
    if contents
        .tests
        .iter()
        .any(|((k, _), off)| *k == kind && off.is_empty())
    {
        return Ok(true);
    }
    for module in contents.modules.iter().filter(|m| m.off(kind).is_none()) {
        for file in module_files(root, path, module) {
            if holds(root, &file, kind, seen)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The paths named in the lines that `change` adds to spec change requests, outside HTML comments, each
/// with the first request that names it.
pub fn excused(root: &Path, change: &Change) -> Result<BTreeMap<String, String>> {
    let mut named = BTreeMap::new();
    let added = git::added_lines(root, &change.base, "scr/")?;
    for (path, numbers) in added.iter().filter(|(path, _)| is_request(path)) {
        let full = root.join(path);
        let text = fs::read_to_string(&full).map_err(Error::io(&full))?;
        let shown = without_comments(&text);
        let lines: Vec<&str> = shown.lines().collect();
        let written = numbers.iter().filter_map(|number| lines.get(number - 1));
        let words = written.flat_map(|line| {
            line.split(|c: char| c.is_whitespace() || "`\"'()[]<>,;|*".contains(c))
        });
        for word in words.map(|word| word.trim_end_matches(['.', ':'])) {
            named.entry(word.into()).or_insert_with(|| path.clone());
        }
    }
    Ok(named)
}

/// `text` without `<!-- -->`, which a rendered page does not show. Every line keeps its number.
fn without_comments(text: &str) -> String {
    let mut shown = String::new();
    let mut rest = text;
    while let Some((before, comment)) = rest.split_once("<!--") {
        let (hidden, after) = comment.split_once("-->").unwrap_or((comment, ""));
        shown.push_str(before);
        shown.push(' ');
        shown.extend(hidden.matches('\n'));
        rest = after;
    }
    shown + rest
}

/// `scr/NNN-*.md`
fn is_request(path: &str) -> bool {
    let name = path
        .strip_prefix("scr/")
        .and_then(|name| name.strip_suffix(".md"));
    let number = name.and_then(|name| name.split_once('-'));
    number.is_some_and(|(number, rest)| {
        number.len() == 3 && number.bytes().all(|b| b.is_ascii_digit()) && !rest.contains('/')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_files_and_requests_are_known_by_their_paths() {
        for path in [
            "a/tests/b.rs",
            "tests/c/d.bin",
            "a/fuzz/corpus/t/1",
            "a/fuzz/seeds/body",
        ] {
            assert!(is_test_file(path), "{path}");
        }
        for path in ["a/src/tests.rs", "a/fuzz/Cargo.lock", "a/seeds/b", "tests"] {
            assert!(!is_test_file(path), "{path}");
        }
        assert!(is_request("scr/018-a-b.md"));
        for path in [
            "scr/README.md",
            "scr/18-a.md",
            "scr/018-a/b.md",
            "docs/scr/018-a.md",
        ] {
            assert!(!is_request(path), "{path}");
        }
    }
}
