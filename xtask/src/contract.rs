//! `contract-hash`: the frozen contracts (spec B11.4) against `contracts.lock`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::error::{Error, Result};
use crate::sha256;

pub const LOCK: &str = "contracts.lock";
const DIRECTORIES: [&str; 3] = ["spec/wire", "spec/jmap", "vectors"];
const HEADER: &str = "\
# SHA-256 of every contract file (spec B11.4). Written by `cargo xtask contract-hash --update`.
# A change here needs an accepted SCR (scr/README.md).
";

/// Path relative to the repository root, with `/`, to SHA-256 in hex.
type Hashes = BTreeMap<String, String>;

/// The hash of every contract file. A directory that does not exist holds no files.
pub fn hashes(root: &Path) -> Result<Hashes> {
    let mut found = Hashes::new();
    for directory in DIRECTORIES {
        if root.join(directory).exists() {
            visit(root, directory, &mut found)?;
        }
    }
    for (path, is_dir) in entries(root, "spec")? {
        if !is_dir && Path::new(&path).extension().is_some_and(|e| e == "sql") {
            hash(root, path, &mut found)?;
        }
    }
    Ok(found)
}

fn visit(root: &Path, directory: &str, found: &mut Hashes) -> Result<()> {
    for (path, is_dir) in entries(root, directory)? {
        if is_dir {
            visit(root, &path, found)?;
        } else {
            hash(root, path, found)?;
        }
    }
    Ok(())
}

/// What is directly in `directory`, and whether each entry is a directory. A symlink is an error: its
/// target could change without the lock noticing.
fn entries(root: &Path, directory: &str) -> Result<Vec<(String, bool)>> {
    let full = root.join(directory);
    let mut found = Vec::new();
    if !full.exists() {
        return Ok(found);
    }
    for entry in fs::read_dir(&full).map_err(Error::io(&full))? {
        let entry = entry.map_err(Error::io(&full))?;
        let kind = entry.file_type().map_err(Error::io(&entry.path()))?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .filter(|name| !name.contains('\n') && !kind.is_symlink());
        let Some(name) = name else {
            let path = entry.path();
            return Err(Error::Input(format!(
                "{}: a symlink or an unusable name",
                path.display()
            )));
        };
        found.push((format!("{directory}/{name}"), kind.is_dir()));
    }
    Ok(found)
}

fn hash(root: &Path, path: String, found: &mut Hashes) -> Result<()> {
    let full = root.join(&path);
    let bytes = fs::read(&full).map_err(Error::io(&full))?;
    found.insert(path, sha256::hex(&bytes));
    Ok(())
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
