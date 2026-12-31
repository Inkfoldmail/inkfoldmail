#![forbid(unsafe_code)]
//! The program itself.

use std::collections::BTreeSet;
use std::process::Command;

/// Without a signed configuration it does not start (INV-8). No machine that runs this test has one.
#[test]
fn the_program_says_why_and_fails() {
    let output = Command::new(env!("CARGO_BIN_EXE_edge-gate"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(output.stdout, b"");
    let said = "edge-gate: refusing to start: a file of the configuration is missing or is not as it must be\n";
    assert_eq!(String::from_utf8_lossy(&output.stderr), said);
}

/// Every crate in the Linux binary, and those that only build it. None is a TLS library. `check-layers` sees the direct dependencies only, so a
/// new crate below them fails here until a person has added it.
#[test]
fn inv_13_the_gate_links_no_tls_library() {
    // Most came with `inkfold-config`, which checks a signature and reads TOML; `tracing` with `inkfold-obs` (card T39b).
    // The sandbox (card T28f): `landlock` brings `enumflags2`, `enumflags2_derive`, `thiserror` and `thiserror-impl`;
    // `seccompiler` and the two crates use `libc`.
    let known = [
        "arrayvec",
        "bitflags",
        "blake3",
        "block-buffer",
        "bytes",
        "cc",
        "cfg-if",
        "cmov",
        "constant_time_eq",
        "cpufeatures",
        "crypto-common",
        "ctutils",
        "curve25519-dalek",
        "digest",
        "ed25519",
        "ed25519-dalek",
        "edge-gate",
        "enumflags2",
        "enumflags2_derive",
        "find-msvc-tools",
        "hmac",
        "hybrid-array",
        "inkfold-config",
        "inkfold-obs",
        "inkfold-signed",
        "landlock",
        "libc",
        "linux-raw-sys",
        "mio",
        "pin-project-lite",
        "proc-macro2",
        "quote",
        "rustc_version",
        "rustix",
        "rustversion",
        "seccompiler",
        "semver",
        "serde",
        "serde_core",
        "serde_derive",
        "serde_spanned",
        "sha2",
        "shlex",
        "signature",
        "socket2",
        "subtle",
        "syn",
        "thiserror",
        "thiserror-impl",
        "tokio",
        "toml",
        "toml_datetime",
        "toml_parser",
        "tracing",
        "tracing-core",
        "typenum",
        "unicode-ident",
        "winnow",
        "zeroize",
    ];
    for target in ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"] {
        let output = Command::new(env!("CARGO"))
            .args([
                "tree",
                "--locked",
                "--package",
                "edge-gate",
                "--target",
                target,
            ])
            .args(["--edges", "no-dev", "--prefix", "none", "--format", "{p}"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let tree = String::from_utf8(output.stdout).unwrap();
        let linked: BTreeSet<_> = tree
            .lines()
            .filter_map(|line| line.split(' ').next())
            .collect();
        let mut known = BTreeSet::from(known);
        if target.starts_with("x86_64") {
            known.insert("curve25519-dalek-derive");
        }
        assert_eq!(linked, known, "{target}");
    }
}
