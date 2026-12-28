#![forbid(unsafe_code)]
//! Runs the real `xtask` binary against small throw-away repositories.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

type Test = Result<(), Box<dyn Error>>;

/// An empty directory under `target/tmp`, unique to the test that names it.
fn repo(name: &str, files: &[(&str, &str)]) -> Result<PathBuf, Box<dyn Error>> {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    if root.exists() {
        fs::remove_dir_all(&root)?;
    }
    for (path, text) in files {
        write(&root, path, text)?;
    }
    Ok(root)
}

fn write(root: &Path, path: &str, text: &str) -> Test {
    let path = root.join(path);
    fs::create_dir_all(path.parent().ok_or("no parent")?)?;
    fs::write(path, text)?;
    Ok(())
}

/// Exit code and everything printed. `cargo xtask` sets `CARGO_MANIFEST_DIR`, which is how the binary
/// finds the repository; setting it here points the same code at the fixture.
fn xtask(root: &Path, args: &[&str]) -> Result<(Option<i32>, String), Box<dyn Error>> {
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .env("CARGO_MANIFEST_DIR", root.join("xtask"))
        .current_dir(root)
        .output()?;
    let text = [out.stdout, out.stderr].concat();
    Ok((out.status.code(), String::from_utf8(text)?))
}

const GATE_CRATE: &str = "[package]\nname = \"edge-gate\"\nedition = \"2024\"\n";

#[test]
fn check_layers_fails_on_a_forbidden_dependency() -> Test {
    let root = repo(
        "layers",
        &[
            ("Cargo.toml", "[workspace]\nmembers = [\"gate\"]\n"),
            ("gate/Cargo.toml", GATE_CRATE),
            ("gate/src/lib.rs", ""),
            ("xtask/layers.txt", "allow edge-gate rustix tokio\n"),
        ],
    )?;
    let (code, text) = xtask(&root, &["check-layers"])?;
    assert_eq!(code, Some(0), "{text}");

    let bad = format!("{GATE_CRATE}[dependencies]\nrustls = \"1\"\n");
    write(&root, "gate/Cargo.toml", &bad)?;
    let (code, text) = xtask(&root, &["check-layers"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("edge-gate may not depend on rustls"),
        "{text}"
    );
    Ok(())
}

#[test]
fn spec_trace_skips_then_fails_on_an_id_with_no_running_test() -> Test {
    let root = repo(
        "trace",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"traced\"\nedition = \"2024\"\n[workspace]\n",
            ),
            (
                "src/lib.rs",
                "#[test]\nfn inv_1_holds() {}\n\
                 #[test]\n#[ignore]\nfn inv_2_holds() {}\n\
                 // #[test]\n// fn inv_3_holds() {}\n",
            ),
        ],
    )?;
    let (code, text) = xtask(&root, &["spec-trace"])?;
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("SKIP: spec/requirements.md not found"),
        "{text}"
    );
    assert!(!text.contains("PASS"), "{text}");

    write(
        &root,
        "spec/requirements.md",
        "- INV-1: a\n- INV-2: b\n- INV-3: c\n",
    )?;
    let (code, text) = xtask(&root, &["spec-trace"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(!text.contains("INV-1 has no test"), "{text}");
    assert!(
        text.contains("INV-2 has no test"),
        "an ignored test counted: {text}"
    );
    assert!(
        text.contains("INV-3 has no test"),
        "a commented-out test counted: {text}"
    );

    write(&root, "spec/requirements.md", "- INV-1: a\n")?;
    let (code, text) = xtask(&root, &["spec-trace"])?;
    assert_eq!(code, Some(0), "{text}");
    Ok(())
}

#[test]
fn contract_hash_names_every_changed_file_until_the_lock_is_updated() -> Test {
    let root = repo(
        "contract",
        &[
            ("contracts.lock", ""),
            ("vectors/kdf/a.json", "1"),
            ("spec/wire/frame.md", "1"),
            ("spec/jmap/mail.json", "1"),
            ("spec/system.sql", "1"),
            ("spec/notes.md", "not a contract"),
        ],
    )?;
    let (code, text) = xtask(&root, &["contract-hash", "--update"])?;
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("SCR"), "{text}");
    let (code, text) = xtask(&root, &["contract-hash"])?;
    assert_eq!(code, Some(0), "{text}");

    write(&root, "vectors/kdf/a.json", "2")?;
    write(&root, "vectors/kdf/b.json", "1")?;
    write(&root, "spec/notes.md", "still not a contract")?;
    fs::remove_file(root.join("spec/system.sql"))?;
    let (code, text) = xtask(&root, &["contract-hash"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("changed: vectors/kdf/a.json"), "{text}");
    assert!(text.contains("added: vectors/kdf/b.json"), "{text}");
    assert!(text.contains("removed: spec/system.sql"), "{text}");
    assert!(
        !text.contains("frame.md") && !text.contains("notes.md"),
        "{text}"
    );
    Ok(())
}

#[test]
fn an_unknown_command_is_an_error() -> Test {
    let root = repo("usage", &[("contracts.lock", "")])?;
    for args in [&["check-layer"][..], &[], &["contract-hash", "--upgrade"]] {
        assert_eq!(xtask(&root, args)?.0, Some(2), "{args:?}");
    }
    Ok(())
}

/// Each banned construct, linted with the lint tables and `clippy.toml` of this repository.
#[test]
fn the_workspace_lints_fire() -> Test {
    let real = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let manifest = fs::read_to_string(real.join("Cargo.toml"))?;
    let lints = &manifest[manifest.find("[workspace.lints").ok_or("no lint tables")?..];
    let root = repo(
        "lints",
        &[
            (
                "Cargo.toml",
                &format!(
                    "[package]\nname = \"canary\"\nedition = \"2024\"\n\
                     [lints]\nworkspace = true\n[workspace]\n{lints}"
                ),
            ),
            (
                "clippy.toml",
                &fs::read_to_string(real.join("clippy.toml"))?,
            ),
            (
                "src/lib.rs",
                "//! Canary.\n\
                 pub fn a(x: Option<u8>) -> u8 { x.unwrap() }\n\
                 pub fn b(x: Option<u8>) -> u8 { x.expect(\"b\") }\n\
                 pub fn c() { panic!() }\n\
                 pub fn d() { todo!() }\n\
                 pub fn e() { let _ = std::fs::remove_file(\"e\"); }\n\
                 pub fn f() { std::fs::remove_file(\"f\"); }\n\
                 pub fn g(p: *const u8) -> u8 { unsafe { *p } }\n\
                 pub fn h(x: u64) -> u8 { x as u8 }\n",
            ),
        ],
    )?;
    let out = Command::new("cargo")
        .args(["clippy", "--offline", "--message-format", "json"])
        .current_dir(&root)
        .output()?;
    assert!(!out.status.success());
    let text = String::from_utf8(out.stdout)?;
    for lint in [
        "clippy::unwrap_used",
        "clippy::expect_used",
        "clippy::panic",
        "clippy::todo",
        "clippy::let_underscore_must_use",
        "unused_must_use",
        "unsafe_code",
        // One lint that only the pedantic group turns on.
        "clippy::cast_possible_truncation",
    ] {
        let code = format!("\"code\":{{\"code\":\"{lint}\"");
        assert!(text.contains(&code), "{lint} did not fire: {text}");
    }
    Ok(())
}
