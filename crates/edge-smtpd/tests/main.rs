#![forbid(unsafe_code)]
//! The program itself, without root. With a configuration: `start.rs`.

use std::process::Command;

/// So little locked memory that the first step is refused everywhere, whatever the host allows (SCR-058).
#[test]
fn the_program_says_why_and_fails() {
    let output = Command::new("sh")
        .args(["-c", "ulimit -l 64 && exec \"$0\""])
        .arg(env!("CARGO_BIN_EXE_edge-smtpd"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    let said = if cfg!(target_os = "linux") {
        "edge-smtpd: refusing to start: step 3, locked memory: the limit on locked memory (RLIMIT_MEMLOCK) is too low; \
         raise it in the unit (LimitMEMLOCK=) or in the container's settings (memlock)\n"
    } else {
        "edge-smtpd: refusing to start: only Linux can lock the memory of this process\n"
    };
    assert_eq!(String::from_utf8_lossy(&output.stderr), said);
}
