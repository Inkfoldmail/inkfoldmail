//! Tests of this repository itself: the crates, their first line, their lints and their owners.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::cargo::{self, Package};
use crate::gates::STAR_CRATES;
use crate::git;
use crate::layers::{Source, product_sources};
use crate::rust::{group, product, tokens};

/// Copied from the table in spec B4, with the rows that SCR-089 and SCR-067 add: crate, marked ★, workstream.
const LIBRARIES: [(&str, bool, &str); 28] = [
    ("inkfold-wire", true, "ws1"),
    ("inkfold-crypto", true, "ws1"),
    ("inkfold-envelope", true, "ws1"),
    ("inkfold-pgp", true, "ws1"),
    ("inkfold-keybundle", true, "ws1"),
    ("inkfold-relay-proto", true, "ws14"),
    ("inkfold-signed", true, "ws1"),
    ("inkfold-client", true, "ws17"),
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

/// Whether a `main` of `source` has nothing between its braces, or there is none to see. A comment is nothing.
fn starts_nothing(source: &str) -> bool {
    let tokens = tokens(source);
    let mut mains = (0..tokens.len()).filter(|at| tokens[*at..].starts_with(&["fn", "main"]));
    let empty = |at: usize| {
        let body = tokens[at..].iter().position(|token| *token == "{");
        body.is_none_or(|open| group(&tokens[at + open..]).is_empty())
    };
    mains.next().is_none_or(empty) || mains.any(empty)
}

/// A service manager takes the end of an empty program for a success (card T01g).
#[test]
fn no_program_has_an_empty_main() {
    for bad in [
        "",
        "// fn main() { run() }",
        "fn main() {}",
        "fn main() -> () { /* later */ }",
        "async fn main() {\n    // later\n}",
        "fn main() { run() } mod m { fn main() {} }",
    ] {
        assert!(starts_nothing(bad), "{bad:?}");
    }
    assert!(!starts_nothing(
        "fn a() {} fn main() -> ExitCode { run() } fn b() {}"
    ));

    let mut programs = 0;
    for target in packages().iter().flat_map(|package| &package.targets) {
        if target.kind == ["bin"] {
            let source = fs::read_to_string(&target.src_path).unwrap();
            assert!(!starts_nothing(&source), "{}", target.src_path.display());
            programs += 1;
        }
    }
    // With `xtask`.
    assert_eq!(programs, BINARIES.len() + 1);
}

/// Here and not in the four packages, which have no test of their own program yet (card T01g).
#[test]
fn a_program_with_no_function_yet_says_so_and_fails() {
    for (name, lacks) in [
        ("edge-out", "nothing to serve"),
        ("edge-public", "nothing to serve"),
        ("inkfold-relay", "nothing to serve"),
        ("inkfoldmail-admin", "no command"),
    ] {
        let output = Command::new("cargo")
            .args(["run", "--quiet", "--locked", "--package", name])
            .current_dir(root())
            .output()
            .unwrap();
        let said = format!("{name}: refusing to start: this version has {lacks}\n");
        assert_eq!(String::from_utf8_lossy(&output.stderr), said);
        assert_eq!(output.stdout, b"", "{name}");
        // Cargo's own failures end with 101.
        assert_eq!(output.status.code(), Some(1), "{name}");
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

/// The two ends of the link, and what tests the pins: the crate itself and the testkit, which never ships.
const MAY_HAVE_THE_PINS: [&str; 4] = ["edge-spool", "vault-core", "inkfold-evp", "inkfold-testkit"];

/// The other packages that turn on the feature `tls` of `inkfold-evp`: at the dependency, for tests too, or by a
/// feature of their own.
fn wrongly_with_the_pins(packages: &[Package]) -> Vec<&str> {
    let turns_on = |package: &&Package| {
        let mut own = package.features.values().flatten();
        let mut evp = package.dependencies.iter();
        evp.any(|d| d.name == "inkfold-evp" && d.features.iter().any(|f| f == "tls"))
            || own.any(|value| value.ends_with("/tls"))
    };
    let names = packages.iter().filter(turns_on).map(|p| p.name.as_str());
    names.filter(|n| !MAY_HAVE_THE_PINS.contains(n)).collect()
}

/// `check-layers` sees no features, so this holds SCR-083's "only `edge-spool` and `vault-core`".
#[test]
fn inv_9_only_the_two_ends_of_the_link_turn_the_pins_on() {
    let named = |name: &str, kind: &str, on: &str, own: &str| -> Package {
        let text = format!(
            r#"{{"name": "{name}", "manifest_path": "", "publish": [], "targets": [],
                "features": {{"own": [{own}]}}, "dependencies": [
                {{"name": "inkfold-evp", "source": null, "path": "", "kind": {kind}, "features": [{on}]}}]}}"#
        );
        serde_json::from_str(&text).unwrap()
    };
    let package = |kind: &str, on: &str, own: &str| named("edge-keyd", kind, on, own);
    for bad in [
        package("null", r#""tls""#, ""),
        package(r#""dev""#, r#""tls""#, ""),
        package("null", "", r#""inkfold-evp/tls""#),
        package("null", "", r#""inkfold-evp?/tls""#),
        package("null", "", r#""renamed/tls""#),
    ] {
        assert_eq!(wrongly_with_the_pins(&[bad]), ["edge-keyd"]);
    }
    assert_eq!(wrongly_with_the_pins(&[package("null", "", "")]), [""; 0]);
    for name in MAY_HAVE_THE_PINS {
        let fine = named(name, r#""dev""#, r#""tls""#, "");
        assert_eq!(wrongly_with_the_pins(&[fine]), [""; 0]);
    }
    let packages = packages();
    assert_eq!(wrongly_with_the_pins(&packages), [""; 0]);
    // Off unless somebody asks for it.
    let evp = packages.iter().find(|p| p.name == "inkfold-evp").unwrap();
    assert!(evp.features.contains_key("tls") && !evp.features.contains_key("default"));
}

/// The product code that builds a configuration of `rustls` with the versions that the library has by itself.
fn takes_the_default_versions(sources: &[Source]) -> Vec<&str> {
    let takes = |source: &&Source| {
        let tokens = product(&tokens(&source.text));
        tokens.contains(&"with_safe_default_protocol_versions")
            || tokens.windows(4).any(|words| {
                matches!(
                    words,
                    ["ClientConfig" | "ServerConfig", ":", ":", "builder"]
                )
            })
    };
    let found = sources.iter().filter(takes);
    found.map(|source| source.path.as_str()).collect()
}

/// SCR-109, section 3: outgoing mail turns `tls12` of `rustls` on, and cargo then builds it into every program. What
/// holds the link and the listeners at TLS 1.3 is the list of versions that each configuration names. This is a
/// tripwire for a new configuration and no more: the tests of each configuration are what hold its versions.
#[test]
fn inv_9_every_configuration_of_rustls_names_its_versions() {
    let source = |text: &str| Source {
        package: "made-up".into(),
        path: "crates/made-up/src/lib.rs".into(),
        text: text.into(),
    };
    for bad in [
        "fn a() { ClientConfig::builder_with_provider(p).with_safe_default_protocol_versions(); }",
        "fn a() { rustls::ClientConfig::builder().with_root_certificates(r); }",
        "fn a() { ServerConfig :: builder () ; }",
    ] {
        let found = [source(bad)];
        assert_eq!(
            takes_the_default_versions(&found),
            ["crates/made-up/src/lib.rs"],
            "{bad}"
        );
    }
    let fine = [source(
        "// ClientConfig::builder()
        fn a() { ClientConfig::builder_with_provider(p).with_protocol_versions(&[&TLS13]); }
        #[cfg(test)] mod tests { fn b() { ClientConfig::builder(); } }",
    )];
    assert_eq!(takes_the_default_versions(&fine), [""; 0]);

    let (product, doubts) = product_sources(root(), &packages()).unwrap();
    assert_eq!(doubts, [""; 0]);
    assert_eq!(takes_the_default_versions(&product), [""; 0]);
    // A client of a test takes them, and its file is no product code.
    let helper = "crates/vault-core/src/http/tls/tests.rs";
    let text = fs::read_to_string(root().join(helper)).unwrap();
    assert!(text.contains(".with_safe_default_protocol_versions()"));
    assert!(product.iter().all(|source| source.path != helper));
}

/// The files of `edge-out` but `tls.rs` that call `dangerous()` of `rustls`.
fn dangerous_outside_tls(sources: &[(String, String)]) -> Vec<&str> {
    let calls = |(path, text): &&(String, String)| {
        path.starts_with("crates/edge-out/")
            && path != "crates/edge-out/src/tls.rs"
            && tokens(text).contains(&"dangerous")
    };
    let found = sources.iter().filter(calls);
    found.map(|(path, _)| path.as_str()).collect()
}

/// Card T23b4b: one file of `edge-out` decides what is not checked.
#[test]
fn only_tls_rs_of_edge_out_calls_dangerous() {
    let call = "fn a() { builder.dangerous().with_custom_certificate_verifier(v); }";
    let file = |path: &str, text: &str| (path.to_owned(), text.to_owned());
    let made_up = [
        file("crates/edge-out/src/connect.rs", call),
        file("crates/edge-out/src/tls/tests.rs", call),
        file("crates/edge-out/src/tls.rs", call),
        file("crates/inkfold-evp/src/pinned.rs", call),
        file("crates/edge-out/src/main.rs", "// dangerous()"),
    ];
    assert_eq!(
        dangerous_outside_tls(&made_up),
        [
            "crates/edge-out/src/connect.rs",
            "crates/edge-out/src/tls/tests.rs"
        ]
    );
    assert_eq!(dangerous_outside_tls(&sources()), [""; 0]);
}

/// The product files of `edge-out` but `attempt.rs` that begin a conversation on port 25: they call `transact`, or
/// connect with `mail` or `mail_by`. The files that define them are left their own.
fn port_25_outside_attempt(sources: &[Source]) -> Vec<&str> {
    let begins = |source: &&Source| {
        let path = source.path.as_str();
        if !path.starts_with("crates/edge-out/src/") || path == "crates/edge-out/src/attempt.rs" {
            return false;
        }
        let tokens = product(&tokens(&source.text));
        // A glob or another name for the module would hide the call.
        let imported = (0..tokens.len()).any(|at| match tokens[at..] {
            ["connect", ":", ":", "mail" | "*", ..] | ["connect", "as", ..] => true,
            ["connect", ":", ":", "{", ..] => {
                let group = group(&tokens[at + 3..]);
                group.contains(&"mail")
                    || group.contains(&"*")
                    || group.windows(2).any(|two| two == ["self", "as"])
            }
            _ => false,
        });
        (path != "crates/edge-out/src/client.rs" && tokens.contains(&"transact"))
            || (path != "crates/edge-out/src/connect.rs"
                && (imported || tokens.contains(&"mail_by")))
    };
    let found = sources.iter().filter(begins);
    found.map(|source| source.path.as_str()).collect()
}

/// Card T24f2a: one file of `edge-out` holds what may go to port 25, so that no stream of port 443 reaches it.
#[test]
fn only_attempt_rs_of_edge_out_begins_a_conversation_on_port_25() {
    let source = |path: &str, text: &str| Source {
        package: "edge-out".into(),
        path: path.into(),
        text: text.into(),
    };
    let transacts = "fn a() { transact(&t, &l, s, h, b); }";
    let connects = "fn a() { connect::mail(address, own, &state); }";
    let made_up = [
        source("crates/edge-out/src/service.rs", transacts),
        source("crates/edge-out/src/steps.rs", connects),
        source(
            "crates/edge-out/src/a.rs",
            "use crate::connect::{self, mail};",
        ),
        source(
            "crates/edge-out/src/b.rs",
            "fn a() { connect::mail_by(a, o, s, f); }",
        ),
        source("crates/edge-out/src/e.rs", "use crate::connect::*;"),
        source("crates/edge-out/src/f.rs", "use crate::connect as c;"),
        source(
            "crates/edge-out/src/g.rs",
            "use crate::connect::{self as c};",
        ),
        source("crates/edge-out/src/client.rs", connects),
        source("crates/edge-out/src/connect.rs", transacts),
        source("crates/edge-out/src/attempt.rs", transacts),
        source(
            "crates/edge-out/src/c.rs",
            "#[cfg(test)] mod tests { fn a() { transact(); } }",
        ),
        source(
            "crates/edge-out/src/d.rs",
            "// transact\nfn mail() { Mailing::mail(); }",
        ),
    ];
    assert_eq!(
        port_25_outside_attempt(&made_up),
        [
            "crates/edge-out/src/service.rs",
            "crates/edge-out/src/steps.rs",
            "crates/edge-out/src/a.rs",
            "crates/edge-out/src/b.rs",
            "crates/edge-out/src/e.rs",
            "crates/edge-out/src/f.rs",
            "crates/edge-out/src/g.rs",
            "crates/edge-out/src/client.rs",
            "crates/edge-out/src/connect.rs",
        ]
    );
    let (product, doubts) = product_sources(root(), &packages()).unwrap();
    assert_eq!(doubts, [""; 0]);
    assert_eq!(port_25_outside_attempt(&product), [""; 0]);
    // The tests of the client call `transact`, and their file is no product code.
    let tests = "crates/edge-out/src/client/tests.rs";
    assert!(
        fs::read_to_string(root().join(tests))
            .unwrap()
            .contains("transact(")
    );
    assert!(product.iter().all(|source| source.path != tests));
}

/// The features that cargo resolves for `rustls` in a build of the whole workspace, over these kinds of edges.
fn features_of_rustls(edges: &str) -> Vec<String> {
    let output = Command::new("cargo")
        .args(["tree", "--locked", "--workspace", "--all-features"])
        .args(["--edges", edges, "--invert", "rustls", "--depth", "0"])
        // Bare output omits dependency-kind headings such as [dev-dependencies].
        .args(["--prefix", "none", "--format", "{f}"])
        .current_dir(root())
        .output()
        .unwrap();
    assert!(output.status.success(), "cargo tree");
    let features = String::from_utf8(output.stdout).unwrap();
    features.trim().split(',').map(str::to_owned).collect()
}

/// SCR-109, test 7. With `logging` the library writes log lines of its own (INV-7).
#[test]
fn rustls_has_tls12_and_not_logging() {
    // What ships, and what the tests are built with.
    for edges in ["normal", "normal,build,dev"] {
        let features = features_of_rustls(edges);
        assert!(
            features.iter().any(|f| f == "tls12"),
            "{edges}: {features:?}"
        );
        assert!(
            features.iter().all(|f| f != "logging"),
            "{edges}: {features:?}"
        );
    }
}

/// The packages but `vault-core` that turn on the feature `rand` of `rustix`.
fn wrongly_with_random(packages: &[Package]) -> Vec<&str> {
    let turns_on = |package: &&Package| {
        let mut own = package.features.values().flatten();
        let mut rustix = package.dependencies.iter();
        rustix.any(|d| d.name == "rustix" && d.features.iter().any(|f| f == "rand"))
            || own.any(|value| value.starts_with("rustix") && value.ends_with("/rand"))
    };
    let names = packages.iter().filter(turns_on).map(|p| p.name.as_str());
    names.filter(|name| *name != "vault-core").collect()
}

/// Whether a source names the module, also inside a group: `use rustix::{process, rand as _};`.
fn names_random(text: &str) -> bool {
    let grouped = text.split(concat!("rustix::", "{")).skip(1).any(|rest| {
        let mut depth = 1;
        let end = rest.find(|c| {
            depth += match c {
                '{' => 1,
                '}' => -1,
                _ => 0,
            };
            depth == 0
        });
        rest[..end.unwrap_or(rest.len())]
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|word| word == "rand")
    });
    grouped || text.contains(concat!("rustix::", "rand"))
}

/// `check-layers` sees no features, and cargo builds one `rustix` with every feature that any crate asks for
/// (SCR-110, decision 2).
#[test]
fn only_vault_core_has_the_source_of_random_bytes() {
    let named = |name: &str, on: &str, own: &str| -> Package {
        let text = format!(
            r#"{{"name": "{name}", "manifest_path": "", "publish": [], "targets": [],
                "features": {{"own": [{own}]}}, "dependencies": [
                {{"name": "rustix", "source": null, "path": "", "kind": null, "features": [{on}]}}]}}"#
        );
        serde_json::from_str(&text).unwrap()
    };
    for bad in [
        named("edge-keyd", r#""rand""#, ""),
        named("edge-keyd", "", r#""rustix/rand""#),
    ] {
        assert_eq!(wrongly_with_random(&[bad]), ["edge-keyd"]);
    }
    let fine = named("vault-core", r#""rand""#, "");
    assert_eq!(wrongly_with_random(&[fine]), [""; 0]);
    assert_eq!(wrongly_with_random(&packages()), [""; 0]);
    // The one file that draws them.
    for text in [
        "use rustix::rand::getrandom;",
        "use rustix::{process, rand as _};",
        "use rustix::{\n    fs::{self, File},\n    rand::getrandom,\n};",
    ] {
        assert!(names_random(text), "{text}");
    }
    assert!(!names_random(
        "use rustix::{process, fs::{random}}; let rand = 1;"
    ));
    let naming = sources().into_iter();
    let naming: Vec<_> = naming
        .filter(|(_, text)| names_random(text))
        .map(|(path, _)| path)
        .collect();
    assert_eq!(naming, ["crates/vault-core/src/reserve.rs"]);
}

/// The source files under `crates/`, the fuzz crates included, with the ones not yet in git.
fn sources() -> Vec<(String, String)> {
    let args = [
        "--cached",
        "--others",
        "--exclude-standard",
        "--",
        "crates/*.rs",
    ];
    let files = git::files(root(), &args).unwrap().into_iter();
    let files = files.filter(|path| root().join(path).exists());
    files
        .map(|path| (path.clone(), fs::read_to_string(root().join(path)).unwrap()))
        .collect()
}

/// The inside of every `#[…]` and `#![…]`, also of those inside a macro call.
fn attributes<'t, 'a>(tokens: &'t [&'a str]) -> Vec<&'t [&'a str]> {
    (0..tokens.len())
        .filter_map(|at| match tokens[at..] {
            ["#", "[", ..] => Some(group(&tokens[at + 1..])),
            ["#", "!", "[", ..] => Some(group(&tokens[at + 2..])),
            _ => None,
        })
        .collect()
}

/// The lints that no crate may turn off: the banned calls of B10.1, and every group they are in.
const FIXED_LINTS: [&str; 16] = [
    "unwrap_used",
    "expect_used",
    "panic",
    "todo",
    "unimplemented",
    "let_underscore_must_use",
    "all",
    "cargo",
    "complexity",
    "correctness",
    "nursery",
    "pedantic",
    "perf",
    "restriction",
    "style",
    "suspicious",
];

/// The same outside clippy. Without the two in the middle, a lint can be named by an old name that is not
/// in `FIXED_LINTS`. Without the last, a test inside a function never runs and nothing says so.
const BARE_LINTS: [&str; 4] = [
    "warnings",
    "renamed_and_removed_lints",
    "unknown_lints",
    "unnameable_test_items",
];

/// The fixed lints that an attribute in `source` allows or expects.
fn lints_turned_off(source: &str) -> Vec<String> {
    let tokens = tokens(source);
    let mut found = Vec::new();
    for attribute in attributes(&tokens) {
        for at in 0..attribute.len() {
            if let ["allow" | "expect", "(", ..] = attribute[at..] {
                let lints = group(&attribute[at + 1..]);
                found.extend(
                    lints
                        .iter()
                        .filter(|l| BARE_LINTS.contains(l))
                        .map(ToString::to_string),
                );
                found.extend(lints.windows(4).filter_map(|words| match words {
                    ["clippy", ":", ":", lint] if FIXED_LINTS.contains(lint) => {
                        Some(format!("clippy::{lint}"))
                    }
                    _ => None,
                }));
            }
        }
    }
    found
}

#[test]
fn no_attribute_turns_a_banned_call_lint_off() {
    for (source, expected) in [
        ("#![allow(clippy::unwrap_used)]", "clippy::unwrap_used"),
        (
            "fn a() {\n  #[expect(\n  dead_code, // x\n  clippy::todo,\n)]\n b() }",
            "clippy::todo",
        ),
        (
            "#[cfg_attr(all(), allow(clippy :: panic))]",
            "clippy::panic",
        ),
        ("m! { #[allow(warnings)] fn a() {} }", "warnings"),
        // With these a lint can be turned off under its old name.
        (
            "#[allow(renamed_and_removed_lints)] #[allow(clippy::option_unwrap_used)]",
            "renamed_and_removed_lints",
        ),
        ("#![allow(unknown_lints)]", "unknown_lints"),
        // It hides that a `#[test]` inside a function never runs.
        (
            "#[allow(unnameable_test_items)] fn a() { #[test] fn b() {} }",
            "unnameable_test_items",
        ),
        (
            "#[allow(clippy::pedantic, reason = \"x\")]",
            "clippy::pedantic",
        ),
    ] {
        assert_eq!(lints_turned_off(source), [expected], "{source}");
    }
    let fine =
        "// #[allow(clippy::todo)]\n#[allow(clippy::cast_lossless, dead_code)] #[deny(warnings)]";
    assert_eq!(lints_turned_off(fine), [""; 0]);
    for (path, source) in sources() {
        assert_eq!(lints_turned_off(&source), [""; 0], "{path}");
    }
}

/// The ways around the door of `inkfold-obs` that its macros cannot close themselves.
fn ways_around_the_log_door(source: &str) -> Vec<&'static str> {
    let tokens = tokens(source);
    let mut found = Vec::new();
    for at in 0..tokens.len() {
        match tokens[at..] {
            ["__private", ..] => found.push("__private"),
            // `text.leak()`, `Box::leak(text)`, or the bare word, which a macro can put after `String::`.
            ["leak", ..] => found.push("leak"),
            ["macro_rules", "!", _, ..]
                if group(&tokens[at + 3..]).contains(&"claim_carries_no_mail_data") =>
            {
                found.push("macro in a macro");
            }
            ["extern", "crate", _, "as", "core" | "std", ..] => found.push("extern crate"),
            // Under another name the next arm would not see the macro.
            ["claim_carries_no_mail_data", "as", ..] => found.push("renamed macro"),
            ["claim_carries_no_mail_data", "!", ..] => {
                let mut inside = attributes(group(&tokens[at + 2..])).into_iter();
                if !inside.all(|a| matches!(a, ["derive" | "doc", ..])) {
                    found.push("attribute in the macro");
                }
            }
            _ => {}
        }
    }
    found
}

#[test]
fn inv_7_no_crate_goes_around_the_log_door() {
    for (source, expected) in [
        ("use inkfold_obs::__private::event;", "__private"),
        ("inkfold_obs::\n  r#__private::metric()", "__private"),
        ("info!(name.leak())", "leak"),
        ("text\n    .leak()", "leak"),
        ("Box::leak(text)", "leak"),
        ("Box::<str>::leak(text)", "leak"),
        (
            "macro_rules! m { ($f:ident) => { String::$f } } m!(leak)(s)",
            "leak",
        ),
        ("fn leak() {}", "leak"),
        (
            "macro_rules! w { ($($t:tt)*) => { inkfold_obs::claim_carries_no_mail_data! { $($t)* } } }",
            "macro in a macro",
        ),
        ("extern crate other as core;", "extern crate"),
        ("extern crate other as std;", "extern crate"),
        (
            "use inkfold_obs::claim_carries_no_mail_data as c;",
            "renamed macro",
        ),
        (
            "claim_carries_no_mail_data! { #[pm::vecify] pub struct Id(pub [u8; 4]); }",
            "attribute in the macro",
        ),
        (
            "inkfold_obs::claim_carries_no_mail_data!(enum E { #[cfg(x)] A });",
            "attribute in the macro",
        ),
    ] {
        assert_eq!(ways_around_the_log_door(source), [expected], "{source}");
    }
    let fine =
        "claim_carries_no_mail_data! { /// Doc.\n #[doc = \"x\"] #[derive(Clone)] enum E { A } }
                #[inline] fn leaks() {} // __private, leak\n extern crate core as c;";
    assert_eq!(ways_around_the_log_door(fine), [""; 0]);
    for (path, source) in sources() {
        if !path.starts_with("crates/inkfold-obs/") {
            assert_eq!(ways_around_the_log_door(&source), [""; 0], "{path}");
        }
    }
}

/// The ways to bring in text that `sources` does not read.
fn text_from_elsewhere(source: &str) -> Vec<&'static str> {
    let tokens = tokens(source);
    let mut found = Vec::new();
    for at in 0..tokens.len() {
        if let ["include", "!", "(" | "[" | "{", ..] | ["include", "as", ..] = tokens[at..] {
            found.push("include!");
        }
    }
    for attribute in attributes(&tokens) {
        let names_another = attribute.windows(3).any(|words| match words {
            ["path", "=", file] => {
                let file = Path::new(file.trim_end_matches(['"', '#']));
                file.extension().is_none_or(|e| e != "rs")
            }
            _ => false,
        });
        if matches!(attribute, ["path" | "cfg_attr", ..]) && names_another {
            found.push("#[path]");
        }
    }
    found
}

#[test]
fn every_line_of_rust_is_in_a_file_that_these_tests_read() {
    for (source, expected) in [
        ("include!(\"door.inc\");", "include!"),
        ("m! { core::include ! [\"door.rs\"] }", "include!"),
        ("use std::include as text;", "include!"),
        ("#[path = \"door.txt\"] mod door;", "#[path]"),
        ("#[cfg_attr(all(), path = r\"door\")] mod door;", "#[path]"),
    ] {
        assert_eq!(text_from_elsewhere(source), [expected], "{source}");
    }
    let fine = "#[path = \"../a.rs\"] mod a; #[path = r#\"b.rs\"#] mod b; include_str!(\"c.txt\");
        // include!(\"d\")\n if include != (e) {}";
    assert_eq!(text_from_elsewhere(fine), [""; 0]);
    for (path, source) in sources() {
        assert_eq!(text_from_elsewhere(&source), [""; 0], "{path}");
    }
}

#[test]
fn deny_checks_the_targets_this_project_builds() {
    let text = fs::read_to_string(root().join("deny.toml")).unwrap();
    assert!(text.contains("\nmultiple-versions = \"deny\"\n"));
    let list = text.split_once("\ntargets = [\n").unwrap().1;
    let list = list.split_once(']').unwrap().0;
    let targets: Vec<&str> = list
        .lines()
        .map(|line| line.trim().trim_matches(['"', ',']))
        .collect();
    assert_eq!(
        targets,
        [
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
            "wasm32-unknown-unknown",
            "aarch64-apple-ios",
        ]
    );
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
