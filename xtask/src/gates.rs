//! The gates of spec B10.4 and the summary that `ci` and `ci-local` print.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;

use crate::cargo;
use crate::contract;
use crate::deletion;
use crate::error::{Error, Result};
use crate::git;
use crate::guard;
use crate::layers::{self, Layers};
use crate::owners::{self, Owners};
use crate::release;
use crate::trace;

/// The crates marked ★ in B4, which clients share.
pub const STAR_CRATES: [&str; 8] = [
    "inkfold-wire",
    "inkfold-crypto",
    "inkfold-envelope",
    "inkfold-pgp",
    "inkfold-keybundle",
    "inkfold-relay-proto",
    "inkfold-signed",
    "inkfold-client",
];

/// The dated nightly toolchain that cargo-fuzz needs. `ci.yml` installs it from the same file.
const FUZZ_TOOLCHAIN: &str = include_str!("../fuzz-toolchain").trim_ascii();

/// The fuzz targets of the smoke test (B10.2), by crate. Each crate has them in `fuzz/`, with a
/// dictionary in `fuzz/words.dict` and the inputs to start from in `fuzz/seeds`.
const FUZZ_TARGETS: [(&str, &str); 32] = [
    ("inkfold-smtp-codec", "smtp_command"),
    ("inkfold-smtp-codec", "smtp_data_framer"),
    ("inkfold-smtp-codec", "smtp_bdat"),
    ("inkfold-smtp-codec", "starttls_boundary"),
    ("inkfold-smtp-codec", "smtp_reply"),
    ("inkfold-smtp-codec", "mailbox_addr"),
    ("inkfold-mime-guard", "mime_guard"),
    ("inkfold-pgp", "pgp_import"),
    ("inkfold-authcheck", "authcheck_headers"),
    ("inkfold-authcheck", "dkim_sig_parse"),
    ("inkfold-wire", "strict_json"),
    ("inkfold-wire", "routing_decode"),
    ("inkfold-wire", "joining_decode"),
    ("inkfold-spool", "spool_file"),
    ("inkfold-spool", "spool_list"),
    ("inkfold-envelope", "envelope_decode"),
    ("inkfold-authsvc", "dpop_proof"),
    ("inkfold-evp", "evp_frame"),
    ("inkfold-crypto", "wrap_decode"),
    ("inkfold-keybundle", "keybundle_decode"),
    ("inkfold-authsvc", "opaque_messages"),
    ("inkfold-jmap", "jmap_request"),
    ("inkfold-jmap", "jmap_set_args"),
    ("inkfold-client", "client_answer"),
    ("edge-gate", "sni_peek"),
    ("inkfold-signed", "directory_decode"),
    ("inkfold-keybundle", "device_list_decode"),
    ("inkfold-mta", "edge_out_journal"),
    ("inkfold-config", "config_toml"),
    ("inkfold-admin-api", "admin_set_args"),
    ("inkfold-mta", "mta_sts_txt"),
    ("inkfold-mta", "mta_sts_policy"),
];

/// The crates that B10.3 holds to `MUTATION_SCORE`. The other ones it names join with their first logic.
const MUTATED_CRATES: [&str; 3] = ["inkfold-smtp-codec", "inkfold-jmap", "inkfold-admin-api"];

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
pub enum Gate {
    /// `cargo <arguments>`; the first argument is the tool that must be installed.
    Cargo(&'static [&'static str]),
    /// Build the ★ crates for this target.
    Star(&'static str),
    Check(fn(&Path) -> Outcome),
    /// `cargo deny check advisories`, which needs a database from outside crates.io.
    Advisories,
    /// `cargo fmt` on the workspace and on each fuzz crate, which is a workspace of its own.
    Format,
    /// The smoke test of `FUZZ_TARGETS`, on `FUZZ_TOOLCHAIN`.
    Fuzz,
    /// `cargo mutants` on `MUTATED_CRATES`.
    Mutants,
    Pending(&'static str),
}

pub const GATES: [(&str, Gate); 20] = [
    ("fmt", Gate::Format),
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
    // B11.4 also wants a human to have approved the change to the lock.
    ("contract-lock-approval", Gate::Pending("no card named yet")),
    ("geiger-delta", Gate::Pending("no card named yet")),
    ("fuzz-smoke", Gate::Fuzz),
    ("mutation-tests", Gate::Mutants),
    ("codeowners-paths", Gate::Check(codeowners_paths)),
    ("test-deletion", Gate::Check(test_deletion)),
    ("test-install-guard", Gate::Check(guard::test_install_guard)),
    ("sbom", Gate::Pending("T45")),
    (
        "reproducible-builds",
        Gate::Check(release::reproducible_builds),
    ),
];

/// The one reason for which each of these gates may skip in `ci`.
const MAY_SKIP: [(&str, &str); 1] = [("spec-trace", "spec/requirements.md not found")];

/// The check behind the command `cargo xtask <name>`.
pub fn check(name: &str) -> Option<fn(&Path) -> Outcome> {
    GATES.iter().find_map(|(gate, what)| match what {
        Gate::Check(check) if *gate == name => Some(*check),
        _ => None,
    })
}

/// Runs every gate, also after a failure, and prints one summary line for each. The summary is added to
/// the file `report` too. True if none failed.
pub fn run(root: &Path, mode: Mode, gates: &[(&str, Gate)], report: Option<&Path>) -> bool {
    let mut outcomes = Vec::new();
    for &(name, gate) in gates {
        if !matches!(gate, Gate::Pending(_)) {
            eprintln!("\n== {name}");
        }
        let outcome = match judge(root, mode, gate) {
            Outcome::Skip(why) if mode == Mode::Ci && !MAY_SKIP.contains(&(name, &why)) => {
                Outcome::Fail(format!("skipped, which ci does not allow: {why}"))
            }
            outcome => outcome,
        };
        outcomes.push((name, outcome));
    }
    let lines = outcomes.iter().map(|(name, outcome)| match outcome {
        Outcome::Skip(why) => format!("  {name:<22} SKIP ({why})\n"),
        _ => format!("  {name:<22} {outcome}\n"),
    });
    let summary = format!("Summary\n{}", lines.collect::<String>());
    print!("\n{summary}");
    if let Some(path) = report {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path);
        let written = file.and_then(|mut file| write!(file, "```text\n{summary}```\n"));
        if let Err(error) = written {
            // The gates have their verdict, and the log has the summary.
            eprintln!("{}: {error}", path.display());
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
            match cargo_gate(root, &star_command(target)) {
                Outcome::Pass(_) => {
                    Outcome::Pass(format!("{} shared crates for {target}", STAR_CRATES.len()))
                }
                failed => failed,
            }
        }
        Gate::Format => format(root, mode),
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

fn star_command(target: &str) -> Vec<&str> {
    let mut args = vec!["build", "--lib", "--locked", "--target", target];
    args.extend(STAR_CRATES.iter().flat_map(|name| ["--package", name]));
    args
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
    let entries = cargo_home().and_then(|home| std::fs::read_dir(home.join("advisory-dbs")).ok());
    entries.is_some_and(|mut entries| {
        entries.any(|entry| entry.is_ok_and(|entry| entry.path().is_dir()))
    })
}

pub fn cargo_home() -> Option<PathBuf> {
    std::env::var_os("CARGO_HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|home| home.join(".cargo")))
}

/// The crates of `FUZZ_TARGETS`, each once.
fn fuzz_packages() -> Vec<&'static str> {
    let mut packages: Vec<&str> = Vec::new();
    for (package, _) in FUZZ_TARGETS {
        if !packages.contains(&package) {
            packages.push(package);
        }
    }
    packages
}

fn format(root: &Path, mode: Mode) -> Outcome {
    if !succeeds_quietly(root, "cargo", &["fmt", "--version"]) {
        return missing(mode, "cargo fmt");
    }
    let mut outcome = cargo_gate(root, &["fmt", "--all", "--check"]);
    let packages = fuzz_packages();
    for package in &packages {
        if !matches!(outcome, Outcome::Pass(_)) {
            return outcome;
        }
        let manifest = format!("crates/{package}/fuzz/Cargo.toml");
        // Without `--all`, which follows path dependencies into the workspace again.
        outcome = cargo_gate(root, &["fmt", "--check", "--manifest-path", &manifest]);
    }
    match outcome {
        Outcome::Pass(_) => {
            Outcome::Pass(format!("the workspace and {} fuzz crates", packages.len()))
        }
        failed => failed,
    }
}

/// Resolves one fuzz crate and builds nothing. It fails if the lock would have to change.
const FUZZ_LOCK: [&str; 4] = ["metadata", "--locked", "--format-version", "1"];

/// The smoke test resolves again when a lock no longer fits, and goes on. This fails instead, on the
/// pinned toolchain, so `ci-local` can run it without the nightly one.
fn fuzz_locks(root: &Path) -> Outcome {
    let packages = fuzz_packages();
    let folders = match std::fs::read_dir(root.join("crates")) {
        Ok(folders) => folders,
        Err(error) => return Outcome::Fail(format!("crates: {error}")),
    };
    for entry in folders {
        let folder = match entry {
            Ok(entry) => entry.file_name(),
            Err(error) => return Outcome::Fail(format!("crates: {error}")),
        };
        let name = folder.to_string_lossy();
        let manifest = format!("crates/{name}/fuzz/Cargo.toml");
        if root.join(&manifest).exists() && !packages.contains(&name.as_ref()) {
            return Outcome::Fail(format!(
                "{manifest}: this fuzz crate has no target in `FUZZ_TARGETS`"
            ));
        }
    }
    for package in &packages {
        let folder = format!("crates/{package}/fuzz");
        let refused = |why: String| {
            Outcome::Fail(format!(
                "{folder}/Cargo.lock: {why}; write the lock again and commit it"
            ))
        };
        if !root.join(&folder).join("Cargo.lock").is_file() {
            return refused("missing".into());
        }
        let manifest = format!("{folder}/Cargo.toml");
        // What it prints is the whole dependency graph. Its errors go to the log.
        let status = Command::new("cargo")
            .args(FUZZ_LOCK)
            .args(["--manifest-path", &manifest])
            .current_dir(root)
            .stdout(Stdio::null())
            .status();
        match status {
            Ok(status) if status.success() => {}
            Ok(status) => return refused(format!("cargo {} ({status})", FUZZ_LOCK.join(" "))),
            Err(error) => return refused(error.to_string()),
        }
    }
    Outcome::Pass(format!("the locks of {} fuzz crates", packages.len()))
}

/// Ten minutes for all targets together in `ci` (B10.4), and a quick look in `ci-local`.
fn fuzz_seconds(mode: Mode) -> usize {
    match mode {
        Mode::Ci => 600usize.div_ceil(FUZZ_TARGETS.len()),
        Mode::Local => 10,
    }
}

fn fuzz(root: &Path, mode: Mode) -> Outcome {
    // First: it needs no nightly toolchain, and a stale lock fails before a target is built.
    match fuzz_locks(root) {
        Outcome::Pass(_) => {}
        failed => return failed,
    }
    // Unlike `cargo +nightly`, `rustup run` never downloads a toolchain.
    let nightly = ["run", FUZZ_TOOLCHAIN, "cargo", "fuzz"];
    if !succeeds_quietly(root, "rustup", &[&nightly[..], &["--version"]].concat()) {
        return missing(mode, &format!("cargo fuzz on {FUZZ_TOOLCHAIN}"));
    }
    let seconds = fuzz_seconds(mode);
    let limit = format!("-max_total_time={seconds}");
    // One build folder for all fuzz crates: a dependency that several lock files name in one version is
    // built once.
    let builds = root.join("target/fuzz").display().to_string();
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
            "--target-dir",
            &builds,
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

/// Where cargo-mutants writes its results.
const MUTANTS: &str = "target/mutants";

fn mutants_command(root: &Path) -> Command {
    let mut command = Command::new("cargo");
    command
        // Each copy has its own build folder. In a shared one the last mutant would stay behind.
        .env_remove("CARGO_TARGET_DIR")
        .args(["mutants", "--jobs", "2", "--output", MUTANTS])
        .args(MUTATED_CRATES.iter().flat_map(|name| ["--package", name]))
        .current_dir(root);
    command
}

fn mutants(root: &Path) -> Result<Outcome> {
    let folder = root.join(MUTANTS);
    std::fs::create_dir_all(&folder).map_err(Error::io(&folder))?;
    let status = mutants_command(root).status();
    let status =
        status.map_err(|error| Error::Command("cargo mutants".into(), error.to_string()))?;
    // 2 and 3 say that mutants were missed or timed out, and then the score decides. With any other
    // code the run was not completed.
    if !matches!(status.code(), Some(0 | 2 | 3)) {
        let why = format!("cargo mutants ({status})");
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

pub fn cargo_gate(root: &Path, args: &[&str]) -> Outcome {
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

pub fn succeeds_quietly(root: &Path, program: &str, args: &[&str]) -> bool {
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
pub fn verdict(result: Result<Outcome>) -> Outcome {
    result.unwrap_or_else(|error| match error {
        // `run` turns this into a failure in `ci`.
        Error::NoBase(why) => Outcome::Skip(why),
        error => Outcome::Fail(error.to_string()),
    })
}

pub fn findings(found: &[String], passed: String) -> Outcome {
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
        let layers = Layers::parse(&text)?;
        let mut found = layers.violations(&packages);
        let edges: usize = packages
            .iter()
            .map(|package| package.dependencies.len())
            .sum();
        let mut passed = format!("{} crates, {edges} dependencies", packages.len());
        if layers.reads_sources() {
            let (sources, doubts) = layers::product_sources(root, &packages)?;
            found.extend(doubts);
            found.extend(layers.name_violations(&sources));
            passed = format!("{passed}, {} files of product code", sources.len());
        }
        Ok(findings(&found, passed))
    };
    verdict(check())
}

pub fn spec_trace(root: &Path) -> Outcome {
    let check = || {
        let path = root.join(trace::FILE);
        let list = root.join(trace::PENDING);
        if !path.exists() {
            return Ok(if list.exists() {
                Outcome::Fail(format!("{} without {}", trace::PENDING, trace::FILE))
            } else {
                Outcome::Skip(format!("{} not found", trace::FILE))
            });
        }
        let text = std::fs::read_to_string(&path).map_err(Error::io(&path))?;
        if trace::ids(&text).is_empty() {
            return Err(Error::Input(format!(
                "{} holds no REQ, FR or INV id",
                trace::FILE
            )));
        }
        let list = if list.exists() {
            std::fs::read_to_string(&list).map_err(Error::io(&list))?
        } else {
            String::new()
        };
        let pending = trace::pending(&list)?;
        let (counts, found) = trace::judge(&text, &pending, &cargo::running_tests(root)?);
        Ok(match findings(&found, counts.clone()) {
            Outcome::Fail(why) => Outcome::Fail(format!("{counts}: {why}")),
            passed => passed,
        })
    };
    verdict(check())
}

pub fn codeowners_paths(root: &Path) -> Outcome {
    let check = || {
        let change = git::change(root)?;
        let path = root.join(owners::FILE);
        let text = std::fs::read_to_string(&path).map_err(Error::io(&path))?;
        let owners = Owners::parse(&text)?;
        let card = owners::is_card_branch(&change.branch);
        let mut by_owner: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        let mut found = Vec::new();
        let mut humans = Vec::new();
        for path in change.files.iter().map(|file| file.path.as_str()) {
            let names = owners.of(path);
            if names.is_empty() {
                found.push(format!("{path} has no owner in {}", owners::FILE));
            }
            if owners::is_the_humans(path) {
                humans.push(path);
            }
            by_owner.entry(names.join(" ")).or_default().push(path);
        }
        for (owner, paths) in by_owner.iter().filter(|(owner, _)| !owner.is_empty()) {
            println!("{owner}\n  {}", paths.join("\n  "));
        }
        let mut passed = change.describe();
        // The branch chose its name, so whoever merges has to see what it touches.
        if card {
            let branch = &change.branch;
            let refuse = |path| format!("{path} is not for a task card to change ({branch})");
            found.extend(humans.into_iter().map(refuse));
        } else if !humans.is_empty() {
            passed = format!(
                "{passed}; not a card's branch, and it changes the human's files: {}",
                humans.join(", ")
            );
        }
        Ok(findings(&found, passed))
    };
    verdict(check())
}

pub fn test_deletion(root: &Path) -> Outcome {
    let check = || {
        let change = git::change(root)?;
        let losses = deletion::losses(root, &change)?;
        let excused = deletion::excused(root, &change)?;
        let mut found = Vec::new();
        // Whoever merges reads the request, so the line says which one, and what it excuses.
        let mut passed = vec![change.describe()];
        for (path, lost) in &losses {
            let lost = format!("{path}: {}", lost.join(", "));
            match excused.get(path) {
                Some(request) => passed.push(format!("an SCR ({request}) names {lost}")),
                None => found.push(lost),
            }
        }
        let passed = passed.join("; ");
        Ok(findings(&found, passed))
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
        let cargo = |args: &[&str]| format!("cargo {}", args.join(" "));
        let listed = GATES.map(|(name, gate)| {
            let command = match gate {
                Gate::Pending(card) => return format!("pending {name} ({card})"),
                Gate::Cargo(args) => cargo(args),
                Gate::Star(target) => cargo(&star_command(target)),
                Gate::Advisories => cargo(advisories_command(Mode::Ci, false).unwrap()),
                Gate::Check(_) => cargo(&["xtask", name]),
                Gate::Format => format!(
                    "cargo fmt --all --check, and in the fuzz folder of each: {}",
                    fuzz_packages().join(" ")
                ),
                Gate::Fuzz => {
                    let targets =
                        FUZZ_TARGETS.map(|(package, target)| format!("{package}/{target}"));
                    let seconds = fuzz_seconds(Mode::Ci);
                    let lock = cargo(&FUZZ_LOCK);
                    let targets = targets.join(" ");
                    format!(
                        "{lock} in the fuzz folder of each, then cargo fuzz run, {seconds} s each: \
                         {targets}"
                    )
                }
                Gate::Mutants => {
                    format!(
                        "cargo mutants, {MUTATION_SCORE}%: {}",
                        MUTATED_CRATES.join(" ")
                    )
                }
            };
            let skip = MAY_SKIP.iter().find(|(gate, _)| *gate == name);
            let skip = skip.map_or(String::new(), |(_, why)| format!(" (may skip: {why})"));
            format!("live {name}: {command}{skip}")
        });
        let pinned: Vec<&str> = include_str!("../gates.txt")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(listed[..], pinned[..]);
    }

    #[test]
    fn one_failing_check_fails_the_run_and_the_report_says_so() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let pass = ("fine", Gate::Check(|_| Outcome::Pass("a".into())));
        let fail = ("broken", Gate::Check(|_| Outcome::Fail("b".into())));
        let report = std::env::temp_dir().join(format!("xtask-report-{}", std::process::id()));
        for mode in [Mode::Local, Mode::Ci] {
            assert!(run(root, mode, &[pass], None));
            assert!(!run(root, mode, &[fail, pass], Some(&report)));
        }
        let text = std::fs::read_to_string(&report).unwrap();
        std::fs::remove_file(&report).unwrap();
        // Both runs: GitHub gives every step one file to add to.
        assert_eq!(text.matches("FAIL: b").count(), 2, "{text}");
        assert_eq!(text.matches("PASS: a").count(), 2, "{text}");
    }

    #[test]
    fn a_skip_fails_in_ci_unless_the_list_allows_it() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let allowed = Gate::Check(|_| Outcome::Skip("spec/requirements.md not found".into()));
        let other = Gate::Check(|_| Outcome::Skip("no time".into()));
        for (gate, expected) in [
            (("spec-trace", allowed), true),
            (("spec-trace", other), false),
            (("vet", allowed), false),
        ] {
            assert!(run(root, Mode::Local, &[gate], None));
            assert_eq!(run(root, Mode::Ci, &[gate], None), expected, "{}", gate.0);
        }
    }

    #[test]
    fn a_missing_tool_fails_only_in_ci() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        for gate in [Gate::Cargo(&["no-such-tool"]), Gate::Star("no-such-target")] {
            assert!(matches!(judge(root, Mode::Local, gate), Outcome::Skip(_)));
            assert!(matches!(judge(root, Mode::Ci, gate), Outcome::Fail(_)));
        }
    }

    /// Removes its folder also when a test fails midway.
    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    /// A small repository with the crates of `FUZZ_TARGETS`. One file at a time is not formatted: that of
    /// the workspace, then that of each fuzz crate.
    #[test]
    fn a_fuzz_crate_that_is_not_formatted_fails_the_format_gate() {
        let folder = format!("xtask-format-{}", std::process::id());
        let folder = Folder(std::env::temp_dir().join(folder));
        let root = &folder.0;
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        let package = "[package]\nname = \"a\"\nedition = \"2024\"\n[workspace]\n";
        write("Cargo.toml", package);
        write("src/lib.rs", "fn a() {}\n");
        for name in fuzz_packages() {
            write(&format!("crates/{name}/fuzz/Cargo.toml"), package);
            write(&format!("crates/{name}/fuzz/src/main.rs"), "fn main() {}\n");
        }
        let formatted = judge(root, Mode::Ci, Gate::Format);
        assert!(matches!(formatted, Outcome::Pass(_)), "{formatted}");

        let workspace = ("src/lib.rs".to_owned(), "fn a() {}\n", "fmt --all --check");
        let fuzz = fuzz_packages().into_iter().map(|name| {
            let file = format!("crates/{name}/fuzz/src/main.rs");
            (file, "fn main() {}\n", name)
        });
        let mut missed = Vec::new();
        for (file, text, named) in std::iter::once(workspace).chain(fuzz) {
            write(&file, &text.replace("fn ", "fn  "));
            let outcome = judge(root, Mode::Ci, Gate::Format);
            if !matches!(outcome, Outcome::Fail(why) if why.contains(named)) {
                missed.push(file.clone());
            }
            write(&file, text);
        }
        assert_eq!(missed, [""; 0]);
    }

    /// A library `a`, a second one `b`, and for each crate of `FUZZ_TARGETS` a fuzz crate that depends on
    /// `a`, with a lock that fits. All dependencies are paths, so nothing is downloaded.
    struct Locked(Folder);

    impl Locked {
        fn new(name: &str) -> Self {
            let folder = format!("xtask-locks-{name}-{}", std::process::id());
            let repository = Self(Folder(std::env::temp_dir().join(folder)));
            for library in ["a", "b"] {
                repository.library(library, "");
                repository.write(&format!("{library}/src/lib.rs"), "");
            }
            for name in fuzz_packages() {
                repository.fuzz_crate(name, "");
            }
            let first = repository.lock(fuzz_packages()[0]);
            let manifest = first.with_file_name("Cargo.toml");
            let status = Command::new("cargo")
                .args(["generate-lockfile", "--offline", "--manifest-path"])
                .arg(&manifest)
                .status()
                .unwrap();
            assert!(status.success());
            // The fuzz crates are alike, so their locks are too.
            for name in &fuzz_packages()[1..] {
                std::fs::copy(&first, repository.lock(name)).unwrap();
            }
            repository
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.0.0.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }

        fn library(&self, name: &str, dependencies: &str) {
            let text = format!(
                "[package]\nname = \"{name}\"\nedition = \"2024\"\n[dependencies]\n{dependencies}"
            );
            self.write(&format!("{name}/Cargo.toml"), &text);
        }

        fn fuzz_crate(&self, name: &str, more: &str) {
            let text = format!(
                "[package]\nname = \"f\"\nedition = \"2024\"\n[workspace]\n[dependencies]\n\
                 a = {{ path = \"../../../a\" }}\n{more}"
            );
            self.write(&format!("crates/{name}/fuzz/Cargo.toml"), &text);
            self.write(&format!("crates/{name}/fuzz/src/main.rs"), "fn main() {}\n");
        }

        fn lock(&self, name: &str) -> PathBuf {
            self.0.0.join(format!("crates/{name}/fuzz/Cargo.lock"))
        }

        /// The check, which must leave every lock as it was.
        fn check(&self) -> Outcome {
            let locks = || {
                fuzz_packages()
                    .iter()
                    .map(|name| std::fs::read(self.lock(name)).ok())
                    .collect::<Vec<_>>()
            };
            let before = locks();
            let outcome = fuzz_locks(&self.0.0);
            assert!(before == locks(), "the check wrote a lock: {outcome}");
            outcome
        }

        fn refused(&self, named: &str) {
            let outcome = self.check();
            let named = format!("crates/{named}/fuzz/");
            assert!(
                matches!(&outcome, Outcome::Fail(why) if why.contains(&named)),
                "{outcome}"
            );
        }
    }

    #[test]
    fn a_stale_fuzz_lock_fails_and_the_first_crate_is_named() {
        let repository = Locked::new("stale");
        let fresh = repository.check();
        assert!(matches!(fresh, Outcome::Pass(_)), "{fresh}");

        repository.library("a", "b = { path = \"../b\" }\n");
        repository.refused(fuzz_packages()[0]);
        // And through the gate, which must ask before it looks for the nightly toolchain.
        let gate = judge(&repository.0.0, Mode::Local, Gate::Fuzz);
        let lock = format!("crates/{}/fuzz/Cargo.lock", fuzz_packages()[0]);
        assert!(
            matches!(&gate, Outcome::Fail(why) if why.contains(&lock)),
            "{gate}"
        );
    }

    #[test]
    fn a_missing_fuzz_lock_fails() {
        let repository = Locked::new("missing");
        let name = fuzz_packages()[1];
        std::fs::remove_file(repository.lock(name)).unwrap();
        repository.refused(name);
    }

    #[test]
    fn a_stale_fuzz_lock_of_the_last_crate_is_found() {
        let repository = Locked::new("last");
        let name = *fuzz_packages().last().unwrap();
        repository.fuzz_crate(name, "b = { path = \"../../../b\" }\n");
        repository.refused(name);
    }

    #[test]
    fn a_fuzz_crate_outside_the_list_fails() {
        let repository = Locked::new("unknown");
        repository.fuzz_crate("zz", "");
        repository.refused("zz");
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
        // The crates share a build folder, where two programs of one name would overwrite each other.
        let names: std::collections::BTreeSet<_> = FUZZ_TARGETS.iter().map(|t| t.1).collect();
        assert_eq!(names.len(), FUZZ_TARGETS.len());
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

    /// With a shared folder the last mutant would stay in the build cache of the real crate.
    #[test]
    fn mutants_are_built_in_a_folder_of_their_own() {
        let command = mutants_command(Path::new("."));
        let removed = ("CARGO_TARGET_DIR".as_ref(), None);
        assert!(command.get_envs().any(|variable| variable == removed));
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
