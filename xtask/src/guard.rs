//! `test-install-guard`: the feature `test-install` cannot get into a release by a plain mistake (SCR-074, part 2,
//! rule 4; card T01h). The search for the marker in the finished programs is the wall that holds, not this.

use std::path::Path;
use std::process::Command;

use crate::cargo::{self, Package};
use crate::error::{Error, Result};
use crate::gates::{self, Outcome};

const FEATURE: &str = "test-install";

/// The crate with the compile error and the marker.
const CONFIG: &str = "inkfold-config";

/// The programs that may have the feature, which then turns on that of `CONFIG`.
const PROGRAMS: [&str; 3] = ["edge-keyd", "vault-auth", "vault-core"];
const FORWARD: &str = "inkfold-config/test-install";

/// How rustc prints the compile error. A source line that it quotes starts otherwise.
const REFUSAL: &str = "error: SCR-074: the feature test-install must not be in a release";

/// `inkfold_config::TEST_MARKER`, a second time: xtask does not link the crates of the programs.
const MARKER: &str = "inkfoldmail test-install: disposable keys, never real mail";

/// Whether a finished program comes from a test build.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the release build calls it from card T01h2 on")
)]
pub fn has_marker(file: &[u8]) -> bool {
    file.windows(MARKER.len()).any(|w| w == MARKER.as_bytes())
}

pub fn test_install_guard(root: &Path) -> Outcome {
    gates::verdict(check(root))
}

fn check(root: &Path) -> Result<Outcome> {
    let packages = cargo::metadata(root)?.packages;
    let mut found = feature_faults(&packages);
    for file in ["Cargo.toml", ".cargo/config.toml"] {
        let path = root.join(file);
        let text = std::fs::read_to_string(&path).map_err(Error::io(&path))?;
        found.extend(
            profile_faults(&text)
                .iter()
                .map(|why| format!("{file} {why}")),
        );
    }
    if !found.is_empty() {
        return Ok(Outcome::Fail(found.join("; ")));
    }
    let guarded = packages
        .iter()
        .filter(|package| package.features.contains_key(FEATURE));
    let guarded: Vec<&str> = guarded.map(|package| package.name.as_str()).collect();
    for name in &guarded {
        if let Some(why) = release_fault(root, name)? {
            return Ok(Outcome::Fail(why));
        }
    }
    for tool in ["clippy", "nextest"] {
        if !gates::succeeds_quietly(root, "cargo", &[tool, "--version"]) {
            return Ok(Outcome::Skip(format!("cargo {tool} is not installed")));
        }
    }
    // One package at a time: in one call cargo would join the features that they ask of a shared crate.
    for name in &guarded {
        let clippy = [
            "clippy",
            "--package",
            name,
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ];
        let nextest = ["nextest", "run", "--package", name, "--locked"];
        for args in [&clippy[..], &nextest] {
            let outcome = gates::cargo_gate(root, args);
            if !matches!(outcome, Outcome::Pass(_)) {
                return Ok(outcome);
            }
        }
    }
    Ok(Outcome::Pass(format!(
        "no release build with {FEATURE}: {}",
        guarded.join(" ")
    )))
}

/// Who has the feature, and who turns it on.
fn feature_faults(packages: &[Package]) -> Vec<String> {
    let mut found = Vec::new();
    // Else the gate would pass and have checked nothing.
    if !packages
        .iter()
        .any(|package| package.name == CONFIG && package.features.contains_key(FEATURE))
    {
        found.push(format!("{CONFIG} has no feature {FEATURE}"));
    }
    for package in packages {
        let name = package.name.as_str();
        let program = PROGRAMS.contains(&name);
        if let Some(on) = package.features.get(FEATURE) {
            if !program && name != CONFIG {
                found.push(format!("{name} may not have the feature {FEATURE}"));
            }
            if program && !on.iter().any(|on| on == FORWARD) {
                found.push(format!("{FEATURE} of {name} does not turn on {FORWARD}"));
            }
        }
        for (feature, on) in &package.features {
            for on in on
                .iter()
                .filter(|on| on.rsplit('/').next() == Some(FEATURE))
            {
                if !(program && feature == FEATURE && on == FORWARD) {
                    found.push(format!("the feature {feature} of {name} turns on {on}"));
                }
            }
        }
        for dependency in &package.dependencies {
            if dependency.features.iter().any(|on| on == FEATURE) {
                let to = &dependency.name;
                found.push(format!("{name} turns on {FEATURE} in its dependency {to}"));
            }
        }
    }
    found
}

/// Refuses every line that names debug assertions, but the one of `profile.test-install`, every `opt-level` that is
/// not a key of a profile, and every profile that inherits from another one than `release`.
// shortcut: reads lines, not TOML, so it refuses the spellings that it could misread. Use a TOML parser if xtask
// gets one.
fn profile_faults(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut table = "";
    for (number, line) in (1..).zip(text.lines().map(str::trim)) {
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            table = line;
        }
        let allowed = table == "[profile.test-install]" && line == "debug-assertions = true";
        // As in a key, in a flag of rustc, or in a variable under `[env]`.
        let words = line.to_lowercase().replace('_', "-");
        if words.contains("debug-assertions") && !allowed {
            found.push(format!("line {number} sets debug assertions: {line}"));
        }
        // rustc turns debug assertions on at level 0. In a profile, where the word starts the line, cargo does not.
        if words.contains("opt-level") && !line.starts_with("opt-level") {
            found.push(format!(
                "line {number} sets opt-level outside a profile: {line}"
            ));
        }
        if words.contains("inherits") && line != "inherits = \"release\"" {
            found.push(format!(
                "line {number} inherits from another profile than release: {line}"
            ));
        }
        if ["\\", "\"\"\"", "'''"]
            .iter()
            .any(|form| line.contains(form))
        {
            found.push(format!(
                "line {number} has an escape or a text of several lines: {line}"
            ));
        }
    }
    found
}

/// Why the compile error of `package`, in the workspace at `root`, does not hold.
fn release_fault(root: &Path, package: &str) -> Result<Option<String>> {
    let out = Command::new("cargo")
        .args(["build", "--release", "--locked", "--color", "never"])
        .args(["--package", package, "--features", FEATURE])
        .current_dir(root)
        .output()
        .map_err(|error| Error::Command("cargo build".into(), error.to_string()))?;
    if out.status.success() {
        return Ok(Some(format!(
            "{package} builds as a release with {FEATURE}"
        )));
    }
    let text = String::from_utf8_lossy(&out.stderr);
    if text.lines().any(|line| line == REFUSAL) {
        return Ok(None);
    }
    eprintln!("{text}");
    Ok(Some(format!(
        "the release build of {package} with {FEATURE} failed without the message of SCR-074"
    )))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// A package with these features and one dependency, `inkfold-config`, with these.
    fn package(name: &str, features: &str, dependency: &str) -> Package {
        serde_json::from_str(&format!(
            r#"{{"name": "{name}", "manifest_path": "", "targets": [], "features": {{{features}}},
                "dependencies": [{{"name": "inkfold-config", "source": null, "path": "", "kind": null,
                "features": [{dependency}]}}]}}"#
        ))
        .unwrap()
    }

    fn faults_beside_config(name: &str, features: &str, dependency: &str) -> Vec<String> {
        let config = package(CONFIG, r#""test-install": []"#, "");
        feature_faults(&[config, package(name, features, dependency)])
    }

    #[test]
    fn a_program_that_forwards_the_feature_is_accepted() {
        let forwards = r#""default": [], "test-install": ["inkfold-config/test-install", "dep:x"]"#;
        for program in ["edge-keyd", "vault-auth", "vault-core"] {
            assert_eq!(faults_beside_config(program, forwards, ""), [""; 0]);
        }
        assert_eq!(faults_beside_config("edge-out", "", r#""other""#), [""; 0]);
    }

    #[test]
    fn every_other_way_to_the_feature_is_refused() {
        let forwards = r#""test-install": ["inkfold-config/test-install"]"#;
        for (name, features, dependency, expected) in [
            (
                "edge-out",
                r#""test-install": []"#,
                "",
                "edge-out may not have the feature test-install",
            ),
            (
                "vault-core",
                r#""test-install": []"#,
                "",
                "test-install of vault-core does not turn on inkfold-config/test-install",
            ),
            (
                "vault-core",
                r#""test-install": ["inkfold-config?/test-install"]"#,
                "",
                "test-install of vault-core does not turn on inkfold-config/test-install",
            ),
            (
                "vault-core",
                &format!(r#"{forwards}, "default": ["test-install"]"#),
                "",
                "the feature default of vault-core turns on test-install",
            ),
            (
                "vault-core",
                &format!(r#"{forwards}, "x": ["inkfold-config/test-install"]"#),
                "",
                "the feature x of vault-core turns on inkfold-config/test-install",
            ),
            (
                "edge-out",
                r#""x": ["edge-keyd/test-install"]"#,
                "",
                "the feature x of edge-out turns on edge-keyd/test-install",
            ),
            (
                "edge-out",
                "",
                r#""test-install""#,
                "edge-out turns on test-install in its dependency inkfold-config",
            ),
        ] {
            let found = faults_beside_config(name, features, dependency);
            assert!(found.iter().any(|why| why == expected), "{found:?}");
        }
        let default = r#""default": ["test-install"], "test-install": []"#;
        assert_eq!(
            feature_faults(&[package(CONFIG, default, "")]),
            ["the feature default of inkfold-config turns on test-install"]
        );
    }

    #[test]
    fn without_the_feature_in_inkfold_config_there_is_nothing_to_guard() {
        let expected = ["inkfold-config has no feature test-install"];
        assert_eq!(feature_faults(&[]), expected);
        assert_eq!(feature_faults(&[package(CONFIG, "", "")]), expected);
    }

    const PROFILE: &str =
        "[profile.test-install]\ninherits = \"release\"\ndebug-assertions = true\n";

    #[test]
    fn only_the_profile_test_install_may_set_debug_assertions() {
        let fine = format!("# debug-assertions\n[profile.release]\nopt-level = 3\n{PROFILE}[x]\n");
        assert_eq!(profile_faults(&fine), [""; 0]);
        for wrong in [
            "[profile.release]\ndebug-assertions = true",
            "[profile.release.package.x]\ndebug-assertions = true",
            "[profile.other]\ninherits = \"release\"\ndebug-assertions = true",
            "[profile.test-install.package.x]\ndebug-assertions = true",
            "package.x.debug-assertions = true",
            "[profile]\nrelease = { debug-assertions = true }",
            "[profile.release]\n\"debug-assertions\" = true",
            "[profile.release]\ndebug-assertions = true # x",
            "[env]\nCARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS = \"true\"",
            "[env]\nCARGO_PROFILE_RELEASE_OPT_LEVEL = \"0\"",
            "[build]\nrustflags = [\"-C\", \"opt-level=0\"]",
            "[target.x86_64-unknown-linux-musl]\nrustflags = [\n\"-Copt-level=0\",\n]",
            "[build]\nrustflags = [\"-C\", \"debug-assertions\"]",
            "[build]\nrustflags = [\n\"-Cdebug_assertions=yes\",\n]",
            "[profile.other]\ninherits = \"test-install\"",
            "[profile.other]\ninherits = \"dev\"",
            r#""debug\u002dassertions" = true"#,
            "a = \"\"\"",
            "a = '''",
        ] {
            let found = profile_faults(&format!("{PROFILE}{wrong}\n"));
            assert_eq!(found.len(), 1, "{wrong}: {found:?}");
        }
    }

    /// Removes its folder also when a test fails midway.
    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    /// A workspace of one package with this source, in a folder that no other test may name.
    fn made(folder: &str, name: &str, source: &str) -> Folder {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
        let folder = Folder(target.join(format!("xtask-{folder}-{}", std::process::id())));
        let manifest = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
             [features]\ntest-install = []\n[workspace]\n"
        );
        let lock = format!("version = 4\n\n[[package]]\nname = \"{name}\"\nversion = \"0.0.0\"\n");
        for sub in ["src", ".cargo"] {
            std::fs::create_dir_all(folder.0.join(sub)).unwrap();
        }
        for (file, text) in [
            ("Cargo.toml", manifest.as_str()),
            ("Cargo.lock", &lock),
            (".cargo/config.toml", ""),
            ("src/lib.rs", source),
        ] {
            std::fs::write(folder.0.join(file), text).unwrap();
        }
        folder
    }

    /// What the building step says of a package with this source.
    fn built(name: &str, source: &str) -> Option<String> {
        release_fault(&made(name, name, source).0, name).unwrap()
    }

    const GUARD: &str = "#[cfg(all(feature = \"test-install\", not(debug_assertions)))] \
         compile_error!(\"SCR-074: the feature test-install must not be in a release\");";

    #[test]
    fn a_release_that_the_guard_stops_is_accepted() {
        assert_eq!(built("guarded", GUARD), None);
    }

    #[test]
    fn a_guard_in_a_comment_fails_the_gate() {
        assert_eq!(
            built("commented", &format!("// {GUARD}\n")).as_deref(),
            Some("commented builds as a release with test-install")
        );
    }

    /// rustc quotes the line with the error, and the message in it.
    #[test]
    fn a_build_that_fails_for_another_reason_fails_the_gate() {
        assert_eq!(
            built("broken", &format!("fn a( {{}} // {GUARD}\n")).as_deref(),
            Some(
                "the release build of broken with test-install failed without the message of SCR-074"
            )
        );
    }

    /// The whole gate on an `inkfold-config` with this source and this `.cargo/config.toml`.
    fn gate(folder: &str, source: &str, config: &str) -> String {
        let folder = made(folder, CONFIG, source);
        std::fs::write(folder.0.join(".cargo/config.toml"), config).unwrap();
        test_install_guard(&folder.0).to_string()
    }

    const TEST: &str = "#[test] fn a() {}";

    #[test]
    fn the_gate_passes_a_guarded_workspace() {
        assert_eq!(
            gate("gate-fine", &format!("{GUARD}\n{TEST}\n"), ""),
            "PASS: no release build with test-install: inkfold-config"
        );
    }

    #[test]
    fn the_gate_reads_the_configuration_of_cargo() {
        let config = "[profile.release]\ndebug-assertions = true\n";
        assert_eq!(
            gate("gate-config", &format!("{GUARD}\n{TEST}\n"), config),
            "FAIL: .cargo/config.toml line 2 sets debug assertions: debug-assertions = true"
        );
    }

    #[test]
    fn the_gate_fails_if_a_release_builds() {
        assert_eq!(
            gate("gate-comment", &format!("// {GUARD}\n{TEST}\n"), ""),
            "FAIL: inkfold-config builds as a release with test-install"
        );
    }

    /// Each fault is in the code without the feature, which the gates with every feature never see.
    #[test]
    fn the_gate_runs_clippy_and_the_tests_without_the_feature() {
        let without = "#[cfg(not(feature = \"test-install\"))]";
        for (folder, fault, command) in [
            ("gate-clippy", "fn unused() {}", "cargo clippy"),
            (
                "gate-nextest",
                "#[test] fn b() { assert_eq!(\"a\", \"b\"); }",
                "cargo nextest run",
            ),
        ] {
            let said = gate(folder, &format!("{GUARD}\n{TEST}\n{without} {fault}\n"), "");
            let expected = format!("FAIL: {command} --package inkfold-config");
            assert!(said.starts_with(&expected), "{said}");
        }
    }

    #[test]
    fn the_marker_is_found_wherever_it_stands() {
        let marker = MARKER.as_bytes();
        // Also across the edges of the usual read buffers, should the file ever be read in pieces.
        for before in [0, 1, 8 * 1024 - 20, 64 * 1024 - 20] {
            for after in [0, 1, 100] {
                let mut file = vec![b'i'; before];
                file.extend(marker);
                file.resize(file.len() + after, b'i');
                assert!(has_marker(&file), "{before} {after}");
                for at in 0..marker.len() {
                    file[before + at] ^= 1;
                    assert!(!has_marker(&file), "{before} {after} {at}");
                    file[before + at] ^= 1;
                }
            }
        }
        assert!(!has_marker(b"") && !has_marker(&marker[1..]) && !has_marker(&[b'i'; 1000]));
    }

    #[test]
    fn the_marker_is_the_one_of_inkfold_config() {
        let source = include_str!("../../crates/inkfold-config/src/lib.rs");
        assert_eq!(source.matches(MARKER).count(), 1);
        // The constant, and not a comment.
        assert!(source.contains(&format!("Some(\"{MARKER}\")")));
        // SCR-074, rule 4.
        assert_eq!(
            MARKER,
            "inkfoldmail test-install: disposable keys, never real mail"
        );
    }
}
