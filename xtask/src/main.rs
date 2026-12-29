#![forbid(unsafe_code)]
//! Repository checks: see `README.md` next to this crate.

mod cargo;
mod contract;
mod deletion;
mod error;
mod gates;
mod git;
mod layers;
mod owners;
#[cfg(test)]
mod repository;
mod rust;
mod sha256;
mod trace;

use std::path::PathBuf;
use std::process::ExitCode;

use gates::{Mode, Outcome};

const USAGE: &str = "\
usage: cargo xtask <command>
  ci-local                   run every gate; a missing tool skips its gate
  ci                         run every gate; a missing tool fails its gate
  check-layers               dependencies and guarded names against xtask/layers.txt
  spec-trace                 every id in spec/requirements.md has a test, or is on the pending list
  codeowners-paths           what this branch changed, against CODEOWNERS
  test-deletion              what this branch changed loses no test
  contract-hash [--update]   contract files against contracts.lock";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // Cargo sets this to the directory of `xtask/`, wherever `cargo xtask` is called from.
    let Some(root) = std::env::var_os("CARGO_MANIFEST_DIR")
        .and_then(|xtask| PathBuf::from(xtask).parent().map(PathBuf::from))
    else {
        eprintln!("run this as `cargo xtask`");
        return ExitCode::from(2);
    };
    if let Some(mode) = mode(&args) {
        let report = std::env::var_os("GITHUB_STEP_SUMMARY").map(PathBuf::from);
        return exit(gates::run(&root, mode, &gates::GATES, report.as_deref()));
    }
    let outcome = if args == ["contract-hash", "--update"] {
        gates::contract_update(&root)
    } else if let [name] = args[..]
        && let Some(check) = gates::check(name)
    {
        check(&root)
    } else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    println!("{outcome}");
    exit(!matches!(outcome, Outcome::Fail(_)))
}

/// How strictly to run the gates, if `args` ask for all of them.
fn mode(args: &[&str]) -> Option<Mode> {
    match args {
        ["ci-local"] => Some(Mode::Local),
        ["ci"] => Some(Mode::Ci),
        _ => None,
    }
}

fn exit(success: bool) -> ExitCode {
    if success {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ci_is_strict() {
        assert!(mode(&["ci"]) == Some(Mode::Ci));
        assert!(mode(&["ci-local"]) == Some(Mode::Local));
        assert!(mode(&["ci", "x"]).is_none() && mode(&[]).is_none());
    }
}
