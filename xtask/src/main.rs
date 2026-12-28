#![forbid(unsafe_code)]
//! Repository checks: see `README.md` next to this crate.

mod cargo;
mod contract;
mod error;
mod gates;
mod layers;
#[cfg(test)]
mod repository;
mod sha256;
mod trace;

use std::path::PathBuf;
use std::process::ExitCode;

use gates::{Mode, Outcome};

const USAGE: &str = "\
usage: cargo xtask <command>
  ci-local                   run every gate; a missing tool skips its gate
  ci                         run every gate; a missing tool fails its gate
  check-layers               dependencies against xtask/layers.txt
  spec-trace                 every id in spec/requirements.md has a test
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
    let outcome = match args[..] {
        ["ci-local"] => return exit(gates::run(&root, Mode::Local)),
        ["ci"] => return exit(gates::run(&root, Mode::Ci)),
        ["check-layers"] => gates::check_layers(&root),
        ["spec-trace"] => gates::spec_trace(&root),
        ["contract-hash"] => gates::contract_hash(&root),
        ["contract-hash", "--update"] => gates::contract_update(&root),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    println!("{outcome}");
    exit(!matches!(outcome, Outcome::Fail(_)))
}

fn exit(success: bool) -> ExitCode {
    if success {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
