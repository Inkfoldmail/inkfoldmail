//! The gates of spec B10.4 and the summary that `ci` and `ci-local` print.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;

use crate::cargo;
use crate::contract;
use crate::error::{Error, Result};
use crate::layers::{self, Layers};
use crate::trace;

/// The crates marked ★ in B4, which clients share.
pub const STAR_CRATES: [&str; 6] = [
    "inkfold-wire",
    "inkfold-crypto",
    "inkfold-envelope",
    "inkfold-pgp",
    "inkfold-keybundle",
    "inkfold-relay-proto",
];

/// The dated nightly toolchain that cargo-fuzz needs. `ci.yml` installs it from the same file.
const FUZZ_TOOLCHAIN: &str = include_str!("../fuzz-toolchain").trim_ascii();

/// The fuzz targets of the smoke test (B10.2), by crate. Each crate has them in `fuzz/`, with a
/// dictionary in `fuzz/words.dict` and the inputs to start from in `fuzz/seeds`.
const FUZZ_TARGETS: [(&str, &str); 9] = [
    ("inkfold-smtp-codec", "smtp_command"),
    ("inkfold-smtp-codec", "smtp_data_framer"),
    ("inkfold-smtp-codec", "smtp_bdat"),
    ("inkfold-smtp-codec", "starttls_boundary"),
    ("inkfold-mime-guard", "mime_guard"),
    ("inkfold-pgp", "pgp_import"),
    ("inkfold-authcheck", "authcheck_headers"),
    ("inkfold-authcheck", "dkim_sig_parse"),
    ("inkfold-wire", "strict_json"),
];

/// The crates that B10.3 holds to `MUTATION_SCORE`. The other ones it names join with their first logic.
const MUTATED_CRATES: [&str; 1] = ["inkfold-smtp-codec"];

/// The percentage of mutants that the tests must notice.
const MUTATION_SCORE: usize = 85;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `ci-local`: a tool that is not installed skips its gate.
    Local,
    /// `ci`: a tool that is not installed fails its gate.
    Ci,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// What was checked.
    Pass(String),
    Fail(String),
    Skip(String),
    /// The card that brings the gate to life.
    Pending(&'static str),
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass(what) => write!(f, "PASS: {what}"),
            Self::Fail(why) => write!(f, "FAIL: {why}"),
            Self::Skip(why) => write!(f, "SKIP: {why}"),
            Self::Pending(card) => write!(f, "PENDING ({card})"),
        }
    }
}

#[derive(Clone, Copy)]
enum Gate {
    /// `cargo <arguments>`; the first argument is the tool that must be installed.
    Cargo(&'static [&'static str]),
    /// Build the ★ crates for this target.
    Star(&'static str),
    Check(fn(&Path) -> Outcome),
    /// `cargo deny check advisories`, which needs a database from outside crates.io.
    Advisories,
    /// The smoke test of `FUZZ_TARGETS`, on `FUZZ_TOOLCHAIN`.
    Fuzz,
    /// `cargo mutants` on `MUTATED_CRATES`.
    Mutants,
    Pending(&'static str),
}

const GATES: [(&str, Gate); 18] = [
    ("fmt", Gate::Cargo(&["fmt", "--all", "--check"])),
    (
        "clippy",
        Gate::Cargo(&[
            "clippy",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--locked",
            "--",
            "-D",
            "warnings",
        ]),
    ),
    (
        "nextest",
        Gate::Cargo(&[
            "nextest",
            "run",
            "--workspace",
            "--all-features",
            "--locked",
        ]),
    ),
    ("build-wasm", Gate::Star("wasm32-unknown-unknown")),
    ("build-ios", Gate::Star("aarch64-apple-ios")),
    (
        "deny",
        Gate::Cargo(&["deny", "--locked", "check", "bans", "licenses", "sources"]),
    ),
    ("advisories", Gate::Advisories),
    ("vet", Gate::Cargo(&["vet", "--locked"])),
    ("check-layers", Gate::Check(check_layers)),
    ("spec-trace", Gate::Check(spec_trace)),
    ("contract-hash", Gate::Check(contract_hash)),
    ("geiger-delta", Gate::Pending("no card named yet")),
    ("fuzz-smoke", Gate::Fuzz),
    ("mutation-tests", Gate::Mutants),
    ("codeowners-paths", Gate::Pending("T01b")),
    ("test-deletion", Gate::Pending("T01b")),
    ("sbom", Gate::Pending("T45")),
    ("reproducible-builds", Gate::Pending("T45")),
];

/// Runs every gate, also after a failure, and prints one summary line for each. True if none failed.
pub fn run(root: &Path, mode: Mode) -> bool {
    let mut outcomes = Vec::new();
    for (name, gate) in GATES {
        if !matches!(gate, Gate::Pending(_)) {
            eprintln!("\n== {name}");
        }
        outcomes.push((name, judge(root, mode, gate)));
    }
    println!("\nSummary");
    for (name, outcome) in &outcomes {
        match outcome {
            Outcome::Skip(why) => println!("  {name:<20} SKIP ({why})"),
            _ => println!("  {name:<20} {outcome}"),
        }
    }
    succeeded(outcomes.iter().map(|(_, outcome)| outcome))
}

fn succeeded<'a>(mut outcomes: impl Iterator<Item = &'a Outcome>) -> bool {
    !outcomes.any(|outcome| matches!(outcome, Outcome::Fail(_)))
}

fn judge(root: &Path, mode: Mode, gate: Gate) -> Outcome {
    match gate {
        Gate::Cargo(args) => {
            let tool = format!("cargo {}", args[0]);
            if !succeeds_quietly(root, "cargo", &[args[0], "--version"]) {
                return missing(mode, &tool);
            }
            cargo_gate(root, args)
        }
        Gate::Advisories => {
            if !succeeds_quietly(root, "cargo", &["deny", "--version"]) {
                return missing(mode, "cargo deny");
            }
            match advisories_command(mode, advisory_database_present()) {
                Some(args) => cargo_gate(root, args),
                None => Outcome::Skip(
                    "not run locally: no advisory database on this machine, and ci-local does not \
                     download one. CI does"
                        .into(),
                ),
            }
        }
        Gate::Star(target) => {
            if !target_installed(root, target) {
                return missing(mode, &format!("target {target}"));
            }
            let mut args = vec!["build", "--lib", "--locked", "--target", target];
            args.extend(STAR_CRATES.iter().flat_map(|name| ["--package", name]));
            match cargo_gate(root, &args) {
                Outcome::Pass(_) => {
                    Outcome::Pass(format!("{} shared crates for {target}", STAR_CRATES.len()))
                }
                failed => failed,
            }
        }
        Gate::Fuzz => fuzz(root, mode),
        Gate::Mutants => {
            if !succeeds_quietly(root, "cargo", &["mutants", "--version"]) {
                return missing(mode, "cargo mutants");
            }
            verdict(mutants(root))
        }
        Gate::Check(check) => {
            let outcome = check(root);
            eprintln!("{outcome}");
            outcome
        }
        Gate::Pending(card) => Outcome::Pending(card),
    }
}

/// Only `ci` downloads the database. `ci-local` uses the copy that is there, or cannot run the check.
fn advisories_command(mode: Mode, present: bool) -> Option<&'static [&'static str]> {
    match (mode, present) {
        (Mode::Ci, _) => Some(&["deny", "--locked", "check", "advisories"]),
        (Mode::Local, true) => Some(&["deny", "--locked", "--offline", "check", "advisories"]),
        (Mode::Local, false) => None,
    }
}

/// Whether cargo-deny has downloaded a database before, to its default place.
fn advisory_database_present() -> bool {
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|home| home.join(".cargo")));
    let entries = home.and_then(|home| std::fs::read_dir(home.join("advisory-dbs")).ok());
    entries.is_some_and(|mut entries| {
        entries.any(|entry| entry.is_ok_and(|entry| entry.path().is_dir()))
    })
}

/// Ten minutes for all targets together in `ci` (B10.4), and a quick look in `ci-local`.
fn fuzz_seconds(mode: Mode) -> usize {
    match mode {
        Mode::Ci => 600usize.div_ceil(FUZZ_TARGETS.len()),
        Mode::Local => 10,
    }
}

fn fuzz(root: &Path, mode: Mode) -> Outcome {
    // Unlike `cargo +nightly`, `rustup run` never downloads a toolchain.
    let nightly = ["run", FUZZ_TOOLCHAIN, "cargo", "fuzz"];
    if !succeeds_quietly(root, "rustup", &[&nightly[..], &["--version"]].concat()) {
        return missing(mode, &format!("cargo fuzz on {FUZZ_TOOLCHAIN}"));
    }
    let seconds = fuzz_seconds(mode);
    let limit = format!("-max_total_time={seconds}");
    for (package, target) in FUZZ_TARGETS {
        let folder = format!("crates/{package}/fuzz");
        let words = format!("-dict={folder}/words.dict");
        // libFuzzer writes what it finds to the first folder, which is ignored by git, and only reads the
        // second.
        let (corpus, seeds) = (
            format!("{folder}/corpus/{target}"),
            format!("{folder}/seeds"),
        );
        if let Err(error) = std::fs::create_dir_all(root.join(&corpus)) {
            return Outcome::Fail(format!("{corpus}: {error}"));
        }
        let run = [
            "run",
            "--fuzz-dir",
            &folder,
            target,
            &corpus,
            &seeds,
            "--",
            &limit,
            &words,
            // An allocation above this fails the run: a parser that blows up shows here, not in the
            // resident-memory limit. Inputs stay small enough for many runs in the time.
            "-malloc_limit_mb=64",
            "-max_len=16384",
        ];
        match command_gate(root, "rustup", &[&nightly[..], &run].concat()) {
            Outcome::Pass(_) => {}
            failed => return failed,
        }
    }
    Outcome::Pass(format!("{} targets, {seconds} s each", FUZZ_TARGETS.len()))
}

/// The totals in the `outcomes.json` of cargo-mutants.
#[derive(Deserialize)]
struct Mutants {
    caught: usize,
    missed: usize,
    timeout: usize,
}

impl Mutants {
    /// A mutant that never ends has been noticed too.
    fn judge(&self) -> Outcome {
        let noticed = self.caught + self.timeout;
        let all = noticed + self.missed;
        let text = format!("{noticed} of {all} mutants noticed, at least {MUTATION_SCORE}% needed");
        if all > 0 && noticed * 100 >= all * MUTATION_SCORE {
            Outcome::Pass(text)
        } else {
            Outcome::Fail(text)
        }
    }
}

fn mutants(root: &Path) -> Result<Outcome> {
    let output = "target/mutants";
    let folder = root.join(output);
    std::fs::create_dir_all(&folder).map_err(Error::io(&folder))?;
    let mut args = vec!["mutants", "--jobs", "2", "--output", output];
    args.extend(MUTATED_CRATES.iter().flat_map(|name| ["--package", name]));
    let status = Command::new("cargo").args(&args).current_dir(root).status();
    let status = status.map_err(|error| Error::Command(args.join(" "), error.to_string()))?;
    // 2 and 3 say that mutants were missed or timed out, and then the score decides. With any other
    // code the run was not completed.
    if !matches!(status.code(), Some(0 | 2 | 3)) {
        let why = format!("cargo {} ({status})", args.join(" "));
        return Ok(Outcome::Fail(why));
    }
    let results = folder.join("mutants.out/outcomes.json");
    let text = std::fs::read(&results).map_err(Error::io(&results))?;
    let totals: Mutants = serde_json::from_slice(&text)
        .map_err(|error| Error::Json("cargo mutants".into(), error))?;
    Ok(totals.judge())
}

fn missing(mode: Mode, what: &str) -> Outcome {
    let why = format!("{what} is not installed");
    match mode {
        Mode::Local => Outcome::Skip(why),
        Mode::Ci => Outcome::Fail(why),
    }
}

fn cargo_gate(root: &Path, args: &[&str]) -> Outcome {
    command_gate(root, "cargo", args)
}

fn command_gate(root: &Path, program: &str, args: &[&str]) -> Outcome {
    let command = format!("{program} {}", args.join(" "));
    match Command::new(program).args(args).current_dir(root).status() {
        Ok(status) if status.success() => Outcome::Pass(command),
        Ok(status) => Outcome::Fail(format!("{command} ({status})")),
        Err(error) => Outcome::Fail(format!("{command} ({error})")),
    }
}

fn succeeds_quietly(root: &Path, program: &str, args: &[&str]) -> bool {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(root)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command.status().is_ok_and(|status| status.success())
}

/// Whether the standard library for `target` is there. Asks rustc, so it works without rustup too.
fn target_installed(root: &Path, target: &str) -> bool {
    let args = ["--print", "target-libdir", "--target", target];
    let out = Command::new("rustc").args(args).current_dir(root).output();
    out.is_ok_and(|out| {
        out.status.success() && Path::new(String::from_utf8_lossy(&out.stdout).trim()).is_dir()
    })
}

/// A check that could not reach a verdict has failed.
fn verdict(result: Result<Outcome>) -> Outcome {
    result.unwrap_or_else(|error| Outcome::Fail(error.to_string()))
}

fn findings(found: &[String], passed: String) -> Outcome {
    if found.is_empty() {
        Outcome::Pass(passed)
    } else {
        Outcome::Fail(found.join("; "))
    }
}

pub fn check_layers(root: &Path) -> Outcome {
    let check = || {
        let path = root.join(layers::FILE);
        let text = std::fs::read_to_string(&path).map_err(Error::io(&path))?;
        let packages = cargo::metadata(root)?.packages;
        let found = Layers::parse(&text)?.violations(&packages);
        let edges: usize = packages
            .iter()
            .map(|package| package.dependencies.len())
            .sum();
        let passed = format!("{} crates, {edges} dependencies", packages.len());
        Ok(findings(&found, passed))
    };
    verdict(check())
}

pub fn spec_trace(root: &Path) -> Outcome {
    let check = || {
        let path = root.join(trace::FILE);
        if !path.exists() {
            return Ok(Outcome::Skip(format!("{} not found", trace::FILE)));
        }
        let text = std::fs::read_to_string(&path).map_err(Error::io(&path))?;
        let ids = trace::ids(&text);
        if ids.is_empty() {
            return Err(Error::Input(format!(
                "{} holds no REQ, FR or INV id",
                trace::FILE
            )));
        }
        let untested = trace::untested(&ids, &cargo::running_tests(root)?);
        let found: Vec<String> = untested
            .iter()
            .map(|id| format!("{id} has no test"))
            .collect();
        Ok(findings(
            &found,
            format!("{} ids, each named by a test", ids.len()),
        ))
    };
    verdict(check())
}

pub fn contract_hash(root: &Path) -> Outcome {
    let check = || {
        let actual = contract::hashes(root)?;
        let found = contract::differences(&contract::read_lock(root)?, &actual);
        let passed = match actual.len() {
            0 => "no contract file exists yet, and the lock lists none".into(),
            n => format!("{n} contract files match the lock"),
        };
        Ok(findings(&found, passed))
    };
    verdict(check())
}

/// `contract-hash --update`: rewrites the lock and says what changed.
pub fn contract_update(root: &Path) -> Outcome {
    let update = || {
        let actual = contract::hashes(root)?;
        let changes = contract::differences(&contract::read_lock(root)?, &actual);
        contract::write_lock(root, &actual)?;
        for change in &changes {
            println!("{change}");
        }
        println!(
            "Reminder: a contract changes only with an accepted SCR (spec B11.4). Commit {} together \
             with scr/NNN-*.md.",
            contract::LOCK
        );
        Ok(Outcome::Pass(format!(
            "{} paths updated in {}",
            changes.len(),
            contract::LOCK
        )))
    };
    verdict(update())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_list_is_the_one_in_the_repository() {
        let listed = GATES.map(|(name, gate)| match gate {
            Gate::Pending(card) => format!("pending {name} ({card})"),
            _ => format!("live {name}"),
        });
        let pinned: Vec<&str> = include_str!("../gates.txt")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(listed[..], pinned[..]);
    }

    #[test]
    fn a_missing_tool_fails_only_in_ci() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        for gate in [Gate::Cargo(&["no-such-tool"]), Gate::Star("no-such-target")] {
            assert!(matches!(judge(root, Mode::Local, gate), Outcome::Skip(_)));
            assert!(matches!(judge(root, Mode::Ci, gate), Outcome::Fail(_)));
        }
    }

    #[test]
    fn only_ci_downloads_the_advisory_database() {
        assert_eq!(advisories_command(Mode::Local, false), None);
        let offline = |mode, present| {
            advisories_command(mode, present).map(|args| args.contains(&"--offline"))
        };
        assert_eq!(offline(Mode::Local, true), Some(true));
        assert_eq!(offline(Mode::Ci, false), Some(false));
        assert_eq!(offline(Mode::Ci, true), Some(false));
    }

    #[test]
    fn ci_fuzzes_for_ten_minutes_in_all() {
        assert!(
            (600..600 + FUZZ_TARGETS.len())
                .contains(&(fuzz_seconds(Mode::Ci) * FUZZ_TARGETS.len()))
        );
        assert_eq!(fuzz_seconds(Mode::Local), 10);
    }

    #[test]
    fn the_fuzz_toolchain_has_a_date() {
        let date = FUZZ_TOOLCHAIN.strip_prefix("nightly-").unwrap();
        assert_eq!(date.len(), "2026-12-28".len());
        assert!(
            date.bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'-')
        );
    }

    #[test]
    fn every_fuzz_target_in_the_repository_is_in_the_smoke_test() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates");
        let mut found = Vec::new();
        for package in std::fs::read_dir(root).unwrap().map(|entry| entry.unwrap()) {
            let targets = std::fs::read_dir(package.path().join("fuzz/fuzz_targets"));
            for target in targets.into_iter().flatten() {
                let file = target.unwrap().path();
                let name = file.file_stem().unwrap().to_str().unwrap().to_owned();
                found.push((package.file_name().into_string().unwrap(), name));
            }
        }
        found.sort();
        let mut listed = FUZZ_TARGETS.map(|(package, name)| (package.into(), name.into()));
        listed.sort();
        assert_eq!(found[..], listed[..]);
    }

    #[test]
    fn the_mutation_score_is_at_least_85_percent() {
        let judge = |caught, missed, timeout| {
            Mutants {
                caught,
                missed,
                timeout,
            }
            .judge()
        };
        assert!(matches!(judge(85, 15, 0), Outcome::Pass(_)));
        assert!(matches!(judge(80, 15, 5), Outcome::Pass(_)));
        assert!(matches!(judge(84, 16, 0), Outcome::Fail(_)));
        assert!(matches!(judge(0, 0, 0), Outcome::Fail(_)));
    }

    #[test]
    fn a_failing_command_fails_its_gate_and_the_run() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let failed = judge(root, Mode::Local, Gate::Cargo(&["tree", "--no-such-flag"]));
        assert!(matches!(failed, Outcome::Fail(_)), "{failed}");

        let fine = [
            Outcome::Pass(String::new()),
            Outcome::Skip(String::new()),
            Outcome::Pending("T"),
        ];
        assert!(succeeded(fine.iter()));
        assert!(!succeeded(fine.iter().chain([&failed])));
    }
}
