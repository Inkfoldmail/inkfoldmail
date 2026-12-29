//! `contract-hash`: the frozen contracts (spec B11.4) against `contracts.lock`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::error::{Error, Result};
use crate::git;
use crate::sha256;

pub const LOCK: &str = "contracts.lock";
const DIRECTORIES: [&str; 3] = ["spec/wire", "spec/jmap", "vectors"];
const HEADER: &str = "\
# SHA-256 of every contract file (spec B11.4). Written by `cargo xtask contract-hash --update`.
# A change here needs an accepted SCR (scr/README.md).
";

/// Path relative to the repository root, with `/`, to SHA-256 in hex.
type Hashes = BTreeMap<String, String>;

/// The hash of every contract file that git tracks. `.gitattributes` keeps git from changing their line
/// endings, so the bytes on disk are the ones in the repository.
pub fn hashes(root: &Path) -> Result<Hashes> {
    let mut found = Hashes::new();
    let args = [&["--stage", "--"], &DIRECTORIES[..], &[":(glob)spec/*.sql"]].concat();
    for entry in git::files(root, &args)? {
        // `<mode> <object> <stage>\t<path>`
        let (mode, path) = entry.split_once('\t').unwrap_or(("", &entry));
        // A symlink could lead to another text without the lock noticing.
        if !mode.starts_with("100") || path.contains('\n') {
            return Err(Error::Input(format!(
                "{path}: a symlink or an unusable name"
            )));
        }
        let full = root.join(path);
        match fs::read(&full) {
            Ok(bytes) => {
                found.insert(path.into(), sha256::hex(&bytes));
            }
            // Deleted, but not yet in git: `differences` reports it.
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(Error::io(&full)(error)),
        }
    }
    Ok(found)
}

pub fn read_lock(root: &Path) -> Result<Hashes> {
    let path = root.join(LOCK);
    let text = fs::read_to_string(&path).map_err(Error::io(&path))?;
    let mut locked = Hashes::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = line.split_once("  ").filter(|(hash, _)| hash.len() == 64);
        let Some((hash, path)) = entry else {
            return Err(Error::Line(
                LOCK,
                index + 1,
                "expected `<sha-256>  <path>`".into(),
            ));
        };
        locked.insert(path.into(), hash.into());
    }
    Ok(locked)
}

pub fn write_lock(root: &Path, hashes: &Hashes) -> Result<()> {
    let mut text = HEADER.to_owned();
    for (path, hash) in hashes {
        // Writing to a `String` cannot fail.
        writeln!(text, "{hash}  {path}").map_err(|e| Error::Input(e.to_string()))?;
    }
    let path = root.join(LOCK);
    fs::write(&path, text).map_err(Error::io(&path))
}

/// One line per path that differs, sorted by path.
pub fn differences(locked: &Hashes, actual: &Hashes) -> Vec<String> {
    let mut paths: Vec<&String> = locked.keys().chain(actual.keys()).collect();
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .filter_map(|path| match (locked.get(path), actual.get(path)) {
            (Some(old), Some(new)) if old == new => None,
            (Some(_), Some(_)) => Some(format!("changed: {path}")),
            (None, _) => Some(format!("added: {path}")),
            (_, None) => Some(format!("removed: {path}")),
        })
        .collect()
}
