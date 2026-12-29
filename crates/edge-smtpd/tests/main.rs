#![forbid(unsafe_code)]
//! The program itself: it cannot verify a configuration yet, so it does not start (INV-8, card T12a, OP-5).

use std::process::Command;

#[test]
fn the_program_says_why_and_fails() {
    let output = Command::new(env!("CARGO_BIN_EXE_edge-smtpd"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(output.stdout, b"");
    let said = "edge-smtpd: refusing to start: this version cannot read a signed configuration\n";
    assert_eq!(String::from_utf8_lossy(&output.stderr), said);
}
