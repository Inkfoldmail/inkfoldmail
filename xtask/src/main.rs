#![forbid(unsafe_code)]
//! Repository checks: see `README.md` next to this crate.

mod cargo;
mod contract;
mod deletion;
mod error;
mod gates;
mod git;
mod guard;
mod image;
mod layers;
mod owners;
mod release;
#[cfg(test)]
mod repository;
mod rust;
mod sha256;
mod trace;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use gates::{Gate, Mode, Outcome};

const USAGE: &str = "\
usage: cargo xtask <command>
  ci-local                   run every gate; a missing tool skips its gate
  ci                         run every gate; a missing tool fails its gate
  ci <gate>                  only this one
  ci --without <gate>...     all but these
  check-layers               dependencies and guarded names against xtask/layers.txt
  spec-trace                 every id in spec/requirements.md has a test, or is on the pending list
  codeowners-paths           what this branch changed, against CODEOWNERS
  test-deletion              what this branch changed loses no test
  test-install-guard         the feature test-install cannot get into a release build
  contract-hash [--update]   contract files against contracts.lock
  release --target <target> --out <folder>
                             every program, static, checked, with SHA256SUMS
  image-check <image id> <release folder> <program>...
                             every layer: no test marker, only programs of the release
  image-check --expect-marker <image id>
                             a test image: the search must find the marker";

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
    if let Some((mode, gates)) = selected(&args) {
        let report = std::env::var_os("GITHUB_STEP_SUMMARY").map(PathBuf::from);
        return exit(gates::run(&root, mode, &gates, report.as_deref()));
    }
    let outcome = if args == ["contract-hash", "--update"] {
        gates::contract_update(&root)
    } else if let ["release", "--target", target, "--out", out] = args[..] {
        release::release(&root, target, Path::new(out))
    } else if let ["image-check", "--expect-marker", image] = args[..] {
        image::expect_marker(&root, image)
    } else if let ["image-check", image, release, ref programs @ ..] = args[..]
        && !programs.is_empty()
    {
        image::image_check(&root, image, Path::new(release), programs)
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

/// The gates that `args` ask for, and how strictly to run them. `None` for a gate that does not exist.
fn selected(args: &[&str]) -> Option<(Mode, Vec<(&'static str, Gate)>)> {
    let (names, only) = match args {
        [_] => return mode(args).map(|mode| (mode, gates::GATES.to_vec())),
        ["ci", "--without", names @ ..] if !names.is_empty() => (names, false),
        ["ci", _] => (&args[1..], true),
        _ => return None,
    };
    let mut gates = gates::GATES.to_vec();
    if !names
        .iter()
        .all(|name| gates.iter().any(|(gate, _)| gate == name))
    {
        return None;
    }
    gates.retain(|(gate, _)| names.contains(gate) == only);
    Some((Mode::Ci, gates))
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

    #[test]
    fn one_gate_can_run_alone_or_be_left_out() {
        let names = |args: &[&str]| -> Option<Vec<&str>> {
            Some(selected(args)?.1.iter().map(|(name, _)| *name).collect())
        };
        assert_eq!(names(&["ci", "vet"]), Some(vec!["vet"]));
        let rest = names(&["ci", "--without", "vet"]).unwrap();
        assert!(rest.len() == gates::GATES.len() - 1 && !rest.contains(&"vet"));
        let rest = names(&["ci", "--without", "vet", "fmt"]).unwrap();
        assert!(rest.len() == gates::GATES.len() - 2 && !rest.contains(&"fmt"));
        for all in ["ci", "ci-local"] {
            assert_eq!(names(&[all]).unwrap().len(), gates::GATES.len());
        }
        for wrong in [
            &["ci", "no-such-gate"][..],
            &["ci", "--without", "no-such-gate"],
            &["ci", "--without", "vet", "no-such-gate"],
            &["ci", "--without"],
            &["ci-local", "vet"],
        ] {
            assert!(names(wrong).is_none(), "{wrong:?}");
        }
    }

    /// Reads the `run` lines of the workflow the way `main` does. A gate in two jobs fails too.
    #[test]
    fn every_gate_runs_in_one_job_of_the_workflow() {
        let workflow = include_str!("../../.github/workflows/ci.yml");
        let lines = workflow.lines().map(str::trim);
        let mut run: Vec<&str> = lines
            .clone()
            .filter_map(|line| line.strip_prefix("run: cargo xtask "))
            .flat_map(|args| {
                let (mode, gates) = selected(&args.split(' ').collect::<Vec<_>>()).unwrap();
                assert!(mode == Mode::Ci, "{args}");
                gates
            })
            .map(|(name, _)| name)
            .collect();
        run.sort_unstable();
        let mut all = gates::GATES.map(|(name, _)| name);
        all.sort_unstable();
        assert_eq!(run[..], all[..]);
        // Ruled by the CTO on 2026-12-29: these two jobs run after the merge only. No other job may have an `if:`.
        let on_push = "if: github.event_name == 'push'";
        let all: Vec<&str> = workflow.lines().collect();
        let jobs: Vec<&str> = all
            .windows(2)
            .filter(|pair| pair[1] == format!("    {on_push}"))
            .map(|pair| pair[0])
            .collect();
        assert_eq!(jobs, ["  release:", "  reproducible-builds:"]);
        let lines = lines.filter(|line| *line != on_push);
        assert_eq!(lines.clone().count(), all.len() - jobs.len());
        // Either would let a job pass without its gates.
        for key in ["if:", "continue-on-error:"] {
            let mut keys = lines.clone().map(|line| line.trim_start_matches("- "));
            assert!(!keys.any(|line| line.starts_with(key)), "{key}");
        }
    }
}
