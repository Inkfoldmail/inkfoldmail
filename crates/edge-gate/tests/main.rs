#![forbid(unsafe_code)]
//! The program itself.

use std::collections::BTreeSet;
use std::process::Command;

/// It cannot verify a configuration yet, so it does not start (INV-8).
#[test]
fn the_program_says_why_and_fails() {
    let output = Command::new(env!("CARGO_BIN_EXE_edge-gate"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(output.stdout, b"");
    let said = "edge-gate: refusing to start: this version cannot read a signed configuration\n";
    assert_eq!(String::from_utf8_lossy(&output.stderr), said);
}

/// Every crate in the Linux binary. None is a TLS library. `check-layers` sees the direct dependencies only, so a
/// new crate below them fails here until a person has added it.
#[test]
fn inv_13_the_gate_links_no_tls_library() {
    let known = [
        "bitflags",
        "bytes",
        "edge-gate",
        "libc",
        "linux-raw-sys",
        "mio",
        "pin-project-lite",
        "rustix",
        "socket2",
        "tokio",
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
        assert_eq!(linked, BTreeSet::from(known), "{target}");
    }
}
