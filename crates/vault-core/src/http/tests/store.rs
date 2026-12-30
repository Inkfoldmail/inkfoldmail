//! Which files of `vault-core` can reach an account's data (INV-11). `xtask/layers.txt` holds the crate and not the
//! place, so these read the sources.

use std::fs;
use std::path::Path;

/// The files below `src` that hold `text`, but for the tests.
fn files_with(text: &str) -> Vec<String> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    let mut directories = vec![src.clone()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.file_stem().unwrap() == "tests" {
                continue;
            }
            if path.is_dir() {
                directories.push(path);
            } else if fs::read_to_string(&path).unwrap().contains(text) {
                let name = path.strip_prefix(&src).unwrap();
                found.push(name.to_str().unwrap().to_owned());
            }
        }
    }
    found.sort();
    found
}

/// A card that needs another place changes the list in its own pull request, where the CTO reads it.
#[test]
fn inv_11_one_file_opens_accounts() {
    for name in ["AuthContext", "MessageStore"] {
        assert_eq!(files_with(name), ["upload_store.rs"], "{name}");
    }
    // Each type that is made, by the file that makes it. `start.rs` makes the sweep's type once, at the start, and no
    // type with which an account is opened or written (card T20d1a).
    let mut made = Vec::new();
    for file in files_with("made_by_vault_core") {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join(&file);
        let source = fs::read_to_string(path).unwrap();
        for (at, _) in source.match_indices("made_by_vault_core") {
            let before = source[..at].trim_end_matches("::");
            let name = before.rsplit(|c: char| !c.is_alphanumeric() && c != '_');
            made.push(format!("{file} {}", name.take(1).collect::<String>()));
        }
    }
    assert_eq!(
        made,
        ["start.rs SweepAccount", "upload_store.rs AuthContext"]
    );
    assert!(!files_with("AccountDbPool").contains(&"start.rs".to_owned()));
}

/// `UploadStore` takes a bare account id, so whoever can call it can write into any account.
#[test]
fn inv_11_one_file_stores_uploads() {
    assert_eq!(files_with(".put("), ["upload.rs"]);
    assert_eq!(files_with("::put("), [""; 0]);
    assert_eq!(files_with("UploadStore"), ["upload_store.rs"]);
}
