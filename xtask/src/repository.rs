//! Tests of this repository itself: the crates, their first line, their lints and their owners.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::cargo::{self, Package};
use crate::gates::STAR_CRATES;

/// Copied from the table in spec B4: crate, marked ★, workstream.
const LIBRARIES: [(&str, bool, &str); 26] = [
    ("inkfold-wire", true, "ws1"),
    ("inkfold-crypto", true, "ws1"),
    ("inkfold-envelope", true, "ws1"),
    ("inkfold-pgp", true, "ws1"),
    ("inkfold-keybundle", true, "ws1"),
    ("inkfold-relay-proto", true, "ws14"),
    ("inkfold-evp", false, "ws4"),
    ("inkfold-smtp-codec", false, "ws2"),
    ("inkfold-mime-guard", false, "ws3"),
    ("inkfold-authcheck", false, "ws3"),
    ("inkfold-classify", false, "ws3"),
    ("inkfold-spool", false, "ws4"),
    ("inkfold-ingest", false, "ws4"),
    ("inkfold-store", false, "ws5"),
    ("inkfold-tenancy", false, "ws5"),
    ("inkfold-jmap", false, "ws6"),
    ("inkfold-admin-api", false, "ws13"),
    ("inkfold-authsvc", false, "ws7"),
    ("inkfold-devca", false, "ws16"),
    ("inkfold-mta", false, "ws8"),
    ("inkfold-pushsvc", false, "ws9"),
    ("inkfold-update", false, "ws15"),
    ("inkfold-config", false, "ws10"),
    ("inkfold-audit", false, "ws10"),
    ("inkfold-obs", false, "ws10"),
    ("inkfold-testkit", false, "ws11"),
];

/// Copied from the list under that table.
const BINARIES: [&str; 11] = [
    "edge-smtpd",
    "edge-keyd",
    "edge-spool",
    "edge-out",
    "edge-public",
    "edge-gate",
    "vault-core",
    "vault-auth",
    "inkfoldmail-admin",
    "inkfoldmail",
    "inkfold-relay",
];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

fn packages() -> Vec<Package> {
    cargo::metadata(root()).unwrap().packages
}

#[test]
fn the_workspace_is_the_one_in_b4() {
    let mut expected: Vec<(String, &str)> = LIBRARIES
        .iter()
        .map(|(name, ..)| (name.to_string(), "lib"))
        .chain(BINARIES.iter().map(|name| (name.to_string(), "bin")))
        .chain([("xtask".into(), "bin")])
        .collect();
    expected.sort();
    let mut actual: Vec<(String, String)> = packages()
        .iter()
        .flat_map(|package| {
            let shipped = package
                .targets
                .iter()
                .filter(|target| target.kind != ["test"]);
            shipped.map(|target| (package.name.clone(), target.kind.join("+")))
        })
        .collect();
    actual.sort();
    let actual: Vec<(String, &str)> = actual
        .iter()
        .map(|(name, kind)| (name.clone(), kind.as_str()))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn the_shared_crates_are_the_starred_ones() {
    let starred: Vec<&str> = LIBRARIES
        .iter()
        .filter(|(_, star, _)| *star)
        .map(|(name, ..)| *name)
        .collect();
    assert_eq!(STAR_CRATES[..], starred[..]);
}

/// The first line, so that a comment around the attribute cannot hide its absence.
fn forbids_unsafe(source: &str) -> bool {
    source.lines().next() == Some("#![forbid(unsafe_code)]")
}

#[test]
fn every_crate_root_starts_by_forbidding_unsafe() {
    assert!(forbids_unsafe("#![forbid(unsafe_code)]\nfn main() {}\n"));
    for bad in [
        "",
        "fn main() {}\n",
        "// #![forbid(unsafe_code)]\n",
        "#![deny(unsafe_code)]\n",
    ] {
        assert!(!forbids_unsafe(bad), "{bad:?}");
    }
    for target in packages().iter().flat_map(|package| &package.targets) {
        let source = fs::read_to_string(&target.src_path).unwrap();
        assert!(forbids_unsafe(&source), "{}", target.src_path.display());
    }
}

#[test]
fn every_crate_is_private_and_takes_the_workspace_lints() {
    for package in packages() {
        assert_eq!(
            package.publish,
            Some(Vec::new()),
            "{} can be published",
            package.name
        );
        let manifest = fs::read_to_string(&package.manifest_path).unwrap();
        assert!(
            manifest.contains("\n[lints]\nworkspace = true\n"),
            "{} lints",
            package.name
        );
    }
}

#[test]
fn every_binary_has_a_sandbox_module() {
    for name in BINARIES {
        assert!(
            root()
                .join("crates")
                .join(name)
                .join("src/sandbox.rs")
                .is_file(),
            "{name}"
        );
    }
}

#[test]
fn codeowners_gives_every_path_in_b4_its_owner() {
    let text = fs::read_to_string(root().join("CODEOWNERS")).unwrap();
    let owners: BTreeMap<&str, &str> = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split_once(' ').unwrap())
        .map(|(path, owner)| (path, owner.trim()))
        .collect();
    for (name, _, workstream) in LIBRARIES {
        let path = format!("/crates/{name}/");
        let team = format!("@Inkfoldmail/{workstream}");
        assert_eq!(owners.get(path.as_str()), Some(&team.as_str()), "{path}");
    }
    let binaries = BINARIES.map(|name| format!("/crates/{name}/"));
    let human = ["/spec/", "/vectors/", "/deploy/", "/CLAUDE.md"].map(String::from);
    for path in binaries.iter().chain(&human) {
        assert_eq!(
            owners.get(path.as_str()),
            Some(&"@Inkfoldmail/owners"),
            "{path}"
        );
    }
}
