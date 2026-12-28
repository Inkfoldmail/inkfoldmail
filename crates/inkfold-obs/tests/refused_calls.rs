#![forbid(unsafe_code)]
//! Runs the doc tests of this crate, which nextest does not. The `compile_fail` ones are the proof
//! that the compiler refuses mail data.

use std::process::Command;

#[test]
fn inv_7_the_compiler_refuses_mail_data() {
    let output = Command::new(env!("CARGO"))
        .args(["test", "--doc", "--locked", "--offline"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        // rustdoc compares the error code in `compile_fail,E0277` on a nightly compiler only. Without
        // this, an example that fails for another reason, such as a typing error, would pass.
        .env("RUSTC_BOOTSTRAP", "1")
        // Another compiler environment, so another build directory: it does not disturb the main one.
        .env(
            "CARGO_TARGET_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/doc"),
        )
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    // An example that is ignored, or no longer marked `compile_fail`, proves nothing.
    let refused = stdout
        .lines()
        .filter(|line| line.ends_with(" - compile fail ... ok"))
        .count();
    assert_eq!(refused, 22, "{stdout}");
}
