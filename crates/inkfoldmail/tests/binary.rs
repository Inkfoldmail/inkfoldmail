#![forbid(unsafe_code)]
//! The binary as a process. Never `doctor` with a right command line: that would open a socket.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStringExt;
use std::process::{Command, Output};

const USAGE: &str = "usage: inkfoldmail doctor --domain <name> --edge-ipv4 <addr> [--edge-ipv6 <addr>] --resolver <addr> [--dnsbl-zen <zone>] [--dnsbl-barracuda <zone>] [--dnsbl-spamcop <zone>]\n       inkfoldmail doctor --vault <dir> [--web-name <name> --ca-account <uri> --edge-ipv4 <addr> [--edge-ipv6 <addr>] --resolver <addr>]\n";

fn run(words: &[&OsStr]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_inkfoldmail"))
        .args(words)
        .output()
}

#[test]
fn init_is_not_built_yet() {
    let output = run(&["init".as_ref()]).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert_eq!(output.stderr, b"inkfoldmail: init is not built yet\n");
}

/// Without a web name nothing is asked, so no socket is opened.
#[test]
fn the_vault_form_without_a_web_name_ends_with_the_two_web_lines() {
    let output = run(&[
        "doctor".as_ref(),
        "--vault".as_ref(),
        "/nonexistent".as_ref(),
    ])
    .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.ends_with(
        b"\nNOT CHECKED  web address: no web name was given\nNOT CHECKED  CAA: no web name was given\n"
    ));
}

#[test]
fn a_wrong_command_line_prints_the_usage() {
    let not_unicode = OsString::from_vec(vec![b'x', 0xff]);
    let wrong: [&[&OsStr]; 5] = [
        &[],
        &["secret-word".as_ref()],
        &["doctor".as_ref()],
        &[
            "doctor".as_ref(),
            "--domain".as_ref(),
            "secret-word".as_ref(),
        ],
        &["doctor".as_ref(), "--domain".as_ref(), &not_unicode],
    ];
    for words in wrong {
        let output = run(words).unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stdout, b"");
        assert_eq!(output.stderr, USAGE.as_bytes());
    }
}

#[test]
fn the_old_option_data_is_a_wrong_command_line() {
    let output = run(&[
        "doctor".as_ref(),
        "--data".as_ref(),
        "/nonexistent".as_ref(),
    ])
    .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout, b"");
    assert_eq!(output.stderr, USAGE.as_bytes());
}

/// The folder that `--vault` names is the one looked at, and not one below it.
#[test]
fn the_vault_form_finds_auth_in_the_given_folder() {
    let vault = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("vault-{}", std::process::id()));
    std::fs::create_dir_all(vault.join("auth")).unwrap();
    let output = run(&["doctor".as_ref(), "--vault".as_ref(), vault.as_ref()]).unwrap();
    std::fs::remove_dir_all(&vault).unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("  rights of auth: "), "{text}");
    assert!(!text.contains("the directory auth is missing"), "{text}");
}
