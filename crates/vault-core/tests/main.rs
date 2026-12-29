#![forbid(unsafe_code)]
//! The program itself: it cannot verify a configuration yet, so it does not start (card T20a, OP-4).

use std::process::Command;

#[test]
fn the_program_says_why_and_fails_whatever_its_arguments() {
    for arguments in [&[][..], &["--help"], &["--config", "/dev/null"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_vault-core"))
            .args(arguments)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{arguments:?}");
        assert_eq!(output.stdout, b"", "{arguments:?}");
        let said =
            "vault-core: refusing to start: this version cannot read a signed configuration\n";
        assert_eq!(String::from_utf8_lossy(&output.stderr), said);
    }
}
