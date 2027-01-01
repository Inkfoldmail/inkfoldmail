//! `release`: every program as B1.3 asks, checked, with `SHA256SUMS` (card T45a). `reproducible-builds`
//! compares the sums of two builders.

use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::gates::{self, Outcome};
use crate::guard;
use crate::sha256;

/// The programs of B4.
pub(crate) const PROGRAMS: [&str; 11] = [
    "edge-gate",
    "edge-keyd",
    "edge-out",
    "edge-public",
    "edge-smtpd",
    "edge-spool",
    "inkfold-relay",
    "inkfoldmail",
    "inkfoldmail-admin",
    "vault-auth",
    "vault-core",
];

/// Each target with the number of its processor in an ELF header.
const TARGETS: [(&str, u16); 2] = [
    ("x86_64-unknown-linux-musl", 62),
    ("aarch64-unknown-linux-musl", 183),
];

/// B1.3: under 25 MB.
const LIMIT: usize = 25_000_000;

pub(crate) const SUMS: &str = "SHA256SUMS";

/// `target` is one of `TARGETS`, or nothing is built. The C compiler for musl is `TARGET_CC`'s.
pub fn release(root: &Path, target: &str, out: &Path) -> Outcome {
    gates::verdict(build(root, target, out))
}

fn build(root: &Path, target: &str, out: &Path) -> Result<Outcome> {
    let Some((_, machine)) = TARGETS.iter().find(|(name, _)| *name == target) else {
        let known = TARGETS.map(|(name, _)| name).join(", ");
        return Err(Error::Input(format!("{target} is not one of {known}")));
    };
    // A failed run must not leave the sums of an earlier one, which still verify.
    for name in PROGRAMS.into_iter().chain([SUMS]) {
        let old = out.join(name);
        match std::fs::remove_file(&old) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(Error::Io(old, error)),
            _ => {}
        }
    }
    let cargo_home = gates::cargo_home()
        .ok_or_else(|| Error::Input("neither CARGO_HOME nor a home folder is known".into()))?;
    let places = [(text(root)?, "/build"), (text(&cargo_home)?, "/cargo")];
    let variables = std::env::vars_os().map(|(name, _)| name);
    let run = command(root, target, &places, variables)?
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| Error::Command("cargo build".into(), error.to_string()))?;
    let mut found = run_faults(&run)?;

    let built = root.join("target").join(target).join("release");
    let secret = places.map(|(place, _)| place);
    let (mut sums, mut files) = (Vec::new(), Vec::new());
    for name in PROGRAMS {
        let path = built.join(name);
        let file = std::fs::read(&path).map_err(Error::io(&path))?;
        println!("{name}: {} bytes", file.len());
        let faults = faults(&file, *machine, &secret);
        found.extend(faults.into_iter().map(|why| format!("{name}: {why}")));
        sums.push(format!("{}  {name}\n", sha256::hex(&file)));
        files.push((name, path));
    }
    if found.is_empty() {
        std::fs::create_dir_all(out).map_err(Error::io(out))?;
        for (name, path) in files {
            let to = out.join(name);
            std::fs::copy(&path, &to).map_err(Error::io(&to))?;
        }
        let (to, sums) = (out.join(SUMS), sums.concat());
        std::fs::write(&to, &sums).map_err(Error::io(&to))?;
        print!("{sums}");
    }
    let passed = format!("{} programs for {target}", PROGRAMS.len());
    Ok(gates::findings(&found, passed))
}

/// Refuses a space too: the flags for C are split at spaces.
fn text(path: &Path) -> Result<&str> {
    path.to_str()
        .filter(|text| !text.contains(char::is_whitespace))
        .ok_or_else(|| Error::Input(format!("{} is not UTF-8 or has a space", path.display())))
}

/// The build, with every path below `places` written as its second name, in Rust and in C. `variables` are the
/// names in the caller's environment.
fn command(
    root: &Path,
    target: &str,
    places: &[(&str, &str)],
    variables: impl Iterator<Item = OsString>,
) -> Result<Command> {
    let rust: Vec<String> = places
        .iter()
        .map(|(from, to)| format!("--remap-path-prefix={from}={to}"))
        .collect();
    let c: Vec<String> = places
        .iter()
        .map(|(from, to)| format!("-ffile-prefix-map={from}={to}"))
        .collect();
    // An array of strings is the same in JSON and in TOML.
    let rust = serde_json::to_string(&rust).map_err(|e| Error::Json("rustflags".into(), e))?;
    let mut command = Command::new("cargo");
    command
        .args(["build", "--release", "--locked", "--bins"])
        // `json`, but the compiler's own messages stay readable on standard error.
        .arg("--message-format=json-render-diagnostics")
        .args(["--target", target, "--target-dir"])
        .arg(root.join("target"))
        // Joins the flags of `.cargo/config.toml`, where `RUSTFLAGS` in either form replaces them.
        .args(["--config", &format!("target.{target}.rustflags={rust}")])
        .env(format!("CFLAGS_{}", target.replace('-', "_")), c.join(" "))
        .args(PROGRAMS.iter().flat_map(|name| ["--package", name]))
        .current_dir(root);
    for name in variables.filter(|name| changes_the_build(&name.to_string_lossy())) {
        command.env_remove(name);
    }
    Ok(command)
}

/// The variables of SCR-074, part 2, rule 4: each can turn debug assertions on in a release.
fn changes_the_build(name: &str) -> bool {
    [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
    ]
    .contains(&name)
        || (name.starts_with("CARGO_TARGET_") && name.ends_with("_RUSTFLAGS"))
        || name.starts_with("CARGO_PROFILE_")
}

/// Why what cargo's `run` built may not be released. An error if the build failed.
fn run_faults(run: &Output) -> Result<Vec<String>> {
    if !run.status.success() {
        return Err(Error::Command("cargo build".into(), run.status.to_string()));
    }
    unit_faults(&run.stdout)
}

/// One line of cargo's `--message-format=json`.
#[derive(Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
enum Message {
    CompilerArtifact(Unit),
    #[serde(other)]
    Other,
}

/// What cargo built, or found built.
#[derive(Deserialize)]
struct Unit {
    target: Named,
    profile: Profile,
    features: Vec<String>,
    /// Only a program has one.
    executable: Option<String>,
}

#[derive(Deserialize)]
struct Named {
    name: String,
}

#[derive(Deserialize)]
struct Profile {
    debug_assertions: bool,
}

/// Why the units in cargo's `output` may not be in a release. It holds what cargo turned on itself. Flags for rustc
/// from a configuration file or from `RUSTC_WRAPPER` can add the feature's code and debug assertions, and no unit says
/// so; nor does a fresh unit say how it was built. Then only the search for the marker refuses the program.
fn unit_faults(output: &[u8]) -> Result<Vec<String>> {
    let (mut found, mut programs) = (Vec::new(), Vec::new());
    for message in serde_json::Deserializer::from_slice(output).into_iter() {
        let message = message.map_err(|e| Error::Json("cargo build".into(), e))?;
        let Message::CompilerArtifact(unit) = message else {
            continue;
        };
        let name = unit.target.name;
        if unit.features.iter().any(|on| on == guard::FEATURE) {
            found.push(format!("{name} is built with {}", guard::FEATURE));
        }
        if unit.profile.debug_assertions {
            found.push(format!("{name} is built with debug assertions"));
        }
        if unit.executable.is_some() {
            programs.push(name);
        }
    }
    // Else a change in cargo's output could pass and have checked nothing.
    for name in PROGRAMS {
        if !programs.iter().any(|program| program == name) {
            found.push(format!("cargo did not report {name}"));
        }
    }
    Ok(found)
}

/// Why `file` may not be released.
fn faults(file: &[u8], machine: u16, secret: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    match elf(file) {
        None => found.push("not a whole 64-bit little-endian ELF program".into()),
        Some(elf) => {
            if elf.interpreter {
                found.push("not static: it names an interpreter".into());
            }
            if elf.kind != DYN {
                found.push(format!(
                    "not position-independent: type {}, not DYN",
                    elf.kind
                ));
            }
            if elf.machine != machine {
                found.push(format!("for processor {}, not for {machine}", elf.machine));
            }
        }
    }
    if file.len() >= LIMIT {
        found.push(format!("{} bytes, not under {LIMIT}", file.len()));
    }
    if guard::has_marker(file) {
        found.push("it holds the marker of a test build".into());
    }
    for place in secret {
        if file.windows(place.len()).any(|w| w == place.as_bytes()) {
            found.push(format!("it holds the path {place} of the build machine"));
        }
    }
    found
}

/// `ET_DYN`: a program that runs at any address.
const DYN: u16 = 3;

struct Elf {
    kind: u16,
    machine: u16,
    /// Whether a program header is `PT_INTERP`.
    interpreter: bool,
}

/// The ELF header and the program headers. `None` if one is missing or cut short.
fn elf(file: &[u8]) -> Option<Elf> {
    // The magic number, 64-bit, little-endian.
    if !file.starts_with(b"\x7fELF\x02\x01") {
        return None;
    }
    let start = usize::try_from(u64::from_le_bytes(bytes(file, 32)?)).ok()?;
    let size = usize::from(u16::from_le_bytes(bytes(file, 54)?));
    let count = usize::from(u16::from_le_bytes(bytes(file, 56)?));
    if size != 56 || count == 0 {
        return None;
    }
    let headers = file.get(start..)?.get(..size * count)?;
    Some(Elf {
        kind: u16::from_le_bytes(bytes(file, 16)?),
        machine: u16::from_le_bytes(bytes(file, 18)?),
        interpreter: headers
            .chunks_exact(size)
            .any(|header| header.starts_with(&3u32.to_le_bytes())),
    })
}

fn bytes<const N: usize>(file: &[u8], at: usize) -> Option<[u8; N]> {
    file.get(at..)?.first_chunk().copied()
}

/// The gate: `ci.yml` hands over the sums that builders `a` and `b` printed for each target.
pub fn reproducible_builds(_: &Path) -> Outcome {
    judge(|name| std::env::var(name).unwrap_or_default())
}

fn judge(sums: impl Fn(&str) -> String) -> Outcome {
    let mut found = Vec::new();
    for (target, _) in TARGETS {
        let name = target.replace('-', "_").to_uppercase();
        let [a, b] = ["A", "B"].map(|builder| sums(&format!("XTASK_SUMS_{name}_{builder}")));
        if a.is_empty() && b.is_empty() {
            return Outcome::Skip("only CI has the sums of two builders".into());
        }
        let (mut a, mut b) = (a.lines(), b.lines());
        for program in PROGRAMS {
            let (a, b) = (a.next(), b.next());
            let named = a.is_some_and(|line| line.ends_with(&format!("  {program}")));
            if a != b || !named {
                found.push(format!("{program} for {target}: {a:?} and {b:?}"));
            }
        }
    }
    let passed = format!(
        "{} programs, {} targets, two builders",
        PROGRAMS.len(),
        TARGETS.len()
    );
    gates::findings(&found, passed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A header with these program headers, for x86-64.
    fn made(kind: u16, headers: &[u32]) -> Vec<u8> {
        let mut file = vec![0; 64];
        file[..6].copy_from_slice(b"\x7fELF\x02\x01");
        file[16..18].copy_from_slice(&kind.to_le_bytes());
        file[18..20].copy_from_slice(&62u16.to_le_bytes());
        file[32..40].copy_from_slice(&64u64.to_le_bytes());
        file[54..56].copy_from_slice(&56u16.to_le_bytes());
        file[56..58].copy_from_slice(&u16::try_from(headers.len()).unwrap().to_le_bytes());
        for kind in headers {
            file.extend(kind.to_le_bytes());
            file.extend([0; 52]);
        }
        file
    }

    const LOAD: u32 = 1;
    const INTERP: u32 = 3;

    fn fault(file: &[u8]) -> String {
        faults(file, 62, &["/home/x/repo"]).join("; ")
    }

    #[test]
    fn a_static_position_independent_program_passes() {
        assert_eq!(fault(&made(3, &[LOAD, LOAD])), "");
    }

    #[test]
    fn a_program_at_a_fixed_address_is_refused() {
        assert_eq!(
            fault(&made(2, &[LOAD])),
            "not position-independent: type 2, not DYN"
        );
    }

    #[test]
    fn a_program_with_an_interpreter_is_refused_wherever_it_names_it() {
        for headers in [[INTERP, LOAD], [LOAD, INTERP]] {
            assert_eq!(
                fault(&made(3, &headers)),
                "not static: it names an interpreter"
            );
        }
    }

    #[test]
    fn a_program_for_another_processor_is_refused() {
        let found = faults(&made(3, &[LOAD]), 183, &[]);
        assert_eq!(found, ["for processor 62, not for 183"]);
    }

    #[test]
    fn a_header_that_is_cut_short_or_of_another_form_is_refused() {
        let whole = made(3, &[LOAD, LOAD]);
        for length in 0..whole.len() {
            assert!(
                fault(&whole[..length]).starts_with("not a whole"),
                "{length}"
            );
        }
        assert!(fault(&made(3, &[])).starts_with("not a whole"));
        // 32-bit, big-endian, another size of program header, and headers behind the end of the file.
        for (at, byte) in [(4, 1), (5, 2), (54, 32), (39, 0xff)] {
            let mut file = whole.clone();
            file[at] = byte;
            assert!(fault(&file).starts_with("not a whole"), "{at}");
        }
    }

    #[test]
    fn a_program_of_25_megabytes_is_refused() {
        let mut file = made(3, &[LOAD]);
        file.resize(24_999_999, 0);
        assert_eq!(fault(&file), "");
        file.push(0);
        assert_eq!(fault(&file), "25000000 bytes, not under 25000000");
    }

    #[test]
    fn a_path_of_the_build_machine_is_refused() {
        let mut file = made(3, &[LOAD]);
        file.extend(b"at /home/x/repo/src/main.rs");
        assert_eq!(
            fault(&file),
            "it holds the path /home/x/repo of the build machine"
        );
    }

    #[test]
    fn the_list_is_every_program_of_the_workspace() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut found = Vec::new();
        for package in crate::cargo::metadata(&root).unwrap().packages {
            let programs = package.targets.iter().filter(|t| t.kind == ["bin"]);
            found.extend(programs.map(|_| package.name.clone()));
        }
        found.retain(|name| name != "xtask");
        found.sort();
        assert_eq!(found, PROGRAMS);
    }

    #[test]
    fn rust_and_c_both_forget_where_they_were_built() {
        let places = [("/home/x/repo", "/build"), ("/home/x/.cargo", "/cargo")];
        let root = Path::new("/home/x/repo");
        let command = command(root, TARGETS[0].0, &places, std::iter::empty()).unwrap();
        let format = "--message-format=json-render-diagnostics";
        assert!(command.get_args().any(|arg| arg == format), "{command:?}");
        let flags = "target.x86_64-unknown-linux-musl.rustflags=[\"--remap-path-prefix=/home/x/repo=/build\",\
                     \"--remap-path-prefix=/home/x/.cargo=/cargo\"]";
        assert!(command.get_args().any(|arg| arg == flags), "{command:?}");
        let c = "-ffile-prefix-map=/home/x/repo=/build -ffile-prefix-map=/home/x/.cargo=/cargo";
        let variable = "CFLAGS_x86_64_unknown_linux_musl".as_ref();
        assert!(
            command
                .get_envs()
                .any(|v| v == (variable, Some(c.as_ref())))
        );
    }

    #[test]
    fn a_variable_that_can_turn_debug_assertions_on_is_removed_and_no_other() {
        let removed = [
            // Each of the first two would also replace the flags of `.cargo/config.toml`.
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS",
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS",
            "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS",
            "CARGO_PROFILE_RELEASE_OPT_LEVEL",
        ];
        let kept = [
            "PATH",
            "CARGO_HOME",
            "TARGET_CC",
            "MY_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER",
        ];
        let variables = removed.into_iter().chain(kept).map(OsString::from);
        let command = command(Path::new("/x"), TARGETS[0].0, &[], variables).unwrap();
        let mut found: Vec<_> = command
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .map(|(name, _)| name)
            .collect();
        let mut expected = removed.map(std::ffi::OsStr::new);
        found.sort();
        expected.sort();
        assert_eq!(found, expected);
    }

    /// Cargo's line for one program, in the form that cargo 1.100.1 prints.
    fn line(name: &str, features: &str, debug_assertions: bool) -> String {
        format!(
            r#"{{"reason":"compiler-artifact","package_id":"path+file:///x/{name}#0.0.0","manifest_path":"/x/Cargo.toml","target":{{"kind":["bin"],"crate_types":["bin"],"name":"{name}","src_path":"/x/main.rs","edition":"2024","doc":true,"doctest":false,"test":true}},"profile":{{"opt_level":"3","debuginfo":0,"debug_assertions":{debug_assertions},"overflow_checks":true,"test":false}},"features":[{features}],"filenames":["/x/{name}"],"executable":"/x/{name}","fresh":false}}"#
        ) + "\n"
    }

    /// A whole build, and then `more`.
    fn units(more: &str) -> Vec<String> {
        let programs = PROGRAMS.map(|name| line(name, r#""default""#, false));
        let other = "{\"reason\":\"build-script-executed\",\"env\":[]}\n";
        let end = "{\"reason\":\"build-finished\",\"success\":true}\n";
        unit_faults([&programs.concat(), other, more, end].concat().as_bytes()).unwrap()
    }

    #[test]
    fn a_unit_with_the_feature_or_with_debug_assertions_is_refused() {
        assert_eq!(units(""), [""; 0]);
        assert_eq!(units(&line("x", r#""test-install-2""#, false)), [""; 0]);
        let feature = line("inkfold-config", r#""a","test-install""#, false);
        assert_eq!(
            units(&feature),
            ["inkfold-config is built with test-install"]
        );
        assert_eq!(
            units(&line("x", "", true)),
            ["x is built with debug assertions"]
        );
    }

    #[test]
    fn a_failed_build_and_a_faulty_unit_both_stop_the_release() {
        use std::os::unix::process::ExitStatusExt;
        let run = |code: i32, more: &str| {
            let programs = PROGRAMS.map(|name| line(name, "", false)).concat();
            run_faults(&Output {
                status: std::process::ExitStatus::from_raw(code << 8),
                stdout: (programs + more).into_bytes(),
                stderr: Vec::new(),
            })
        };
        assert_eq!(run(0, "").unwrap(), [""; 0]);
        assert_eq!(
            run(0, &line("x", r#""test-install""#, false)).unwrap(),
            ["x is built with test-install"]
        );
        // Also if cargo reported every program before it failed.
        let failed = run(101, "").unwrap_err().to_string();
        assert_eq!(failed, "`cargo build`: exit status: 101");
    }

    #[test]
    fn output_that_does_not_show_every_program_is_refused() {
        assert_eq!(unit_faults(b"").unwrap().len(), PROGRAMS.len());
        let all = PROGRAMS.map(|name| line(name, "", false)).concat();
        // A library of the same name is not the program.
        let library = all.replace(r#""executable":"/x/vault-core""#, r#""executable":null"#);
        assert_eq!(
            unit_faults(library.as_bytes()).unwrap(),
            ["cargo did not report vault-core"]
        );
        for (from, to) in [
            (r#""features":[],"#, ""),
            (r#""debug_assertions":false,"#, ""),
            (r#"{"reason""#, r#"x{"reason""#),
        ] {
            assert!(unit_faults(all.replace(from, to).as_bytes()).is_err());
        }
    }

    #[test]
    fn a_program_with_the_marker_is_refused() {
        let mut file = made(3, &[LOAD]);
        file.extend(b"..inkfoldmail test-install: disposable keys, never real mail..");
        assert_eq!(fault(&file), "it holds the marker of a test build");
    }

    /// The other way round: the checks see a real test build. It uses `inkfold-config` and the profiles of the
    /// workspace, so it also fails if the profile `test-install` no longer builds with the feature.
    #[test]
    fn a_real_test_build_has_the_marker_and_the_feature_and_a_release_has_neither() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let workspace = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
        let profiles = &workspace[workspace.find("[profile.release]").unwrap()
            ..workspace.find("[workspace.lints.rust]").unwrap()];
        let config = root.join("crates/inkfold-config");
        let folder = root.join(format!("target/xtask-marker-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("src")).unwrap();
        let manifest = format!(
            "[package]\nname = \"prints\"\nedition = \"2024\"\n[dependencies]\n\
             inkfold-config.path = {config:?}\n[workspace]\n{profiles}"
        );
        std::fs::write(folder.join("Cargo.toml"), manifest).unwrap();
        let source = "fn main() { println!(\"{:?}\", inkfold_config::TEST_MARKER); }";
        std::fs::write(folder.join("src/main.rs"), source).unwrap();
        // SCR-074, part 2, rule 3: the feature of the dependency, on the command line.
        let feature = ["--features", "inkfold-config/test-install"];
        let builds = [("release", &[][..]), ("test-install", &feature)].map(|(profile, more)| {
            let out = Command::new("cargo")
                .args(["build", "--offline", "--message-format=json"])
                .args(["--profile", profile, "--target-dir", "target"])
                .args(more)
                .current_dir(&folder)
                .output()
                .unwrap();
            let program = std::fs::read(folder.join("target").join(profile).join("prints"));
            (out, program)
        });
        // What `inkfold-config` depends on: one package on each line, its name first.
        let tree = Command::new("cargo")
            .args(["tree", "--offline", "--package", "inkfold-config"])
            .args(["--edges", "normal,build", "--prefix", "none"])
            .current_dir(&folder)
            .output()
            .unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        let below = targets_below_config(&builds[1].0.stdout, &tree.stdout);
        let [release, test] = builds.map(|(out, program)| {
            let errors = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{errors}");
            let mut units = unit_faults(&out.stdout).unwrap();
            units.retain(|why| !why.starts_with("cargo did not report"));
            (guard::has_marker(&program.unwrap()), units)
        });
        assert_eq!(release, (false, vec![]));
        let units = [
            "inkfold_config is built with test-install",
            "inkfold_config is built with debug assertions",
            "prints is built with debug assertions",
        ];
        let (marker, mut found) = test;
        assert!(marker);
        for unit in units {
            let at = found.iter().position(|line| line == unit);
            found.remove(at.expect(unit));
        }
        // The packages below `inkfold-config` have debug assertions too, and nothing else has.
        for line in found {
            let name = line.strip_suffix(" is built with debug assertions");
            assert!(below.iter().any(|b| Some(&b[..]) == name), "{line}");
        }
    }

    /// The names of the targets in cargo's `output` that belong to a package of `tree`, without `inkfold-config` itself.
    /// Every other target is of `inkfold-config` or of the program `prints`.
    fn targets_below_config(output: &[u8], tree: &[u8]) -> Vec<String> {
        let tree = std::str::from_utf8(tree).unwrap().lines();
        let packages: Vec<_> = tree.filter_map(|line| line.split(' ').next()).collect();
        let mut names = Vec::new();
        for message in serde_json::Deserializer::from_slice(output).into_iter() {
            let message: serde_json::Value = message.unwrap();
            if message["reason"] != "compiler-artifact" {
                continue;
            }
            // `…#name@version`, or `…/name#version` for a folder of that name.
            let id = message["package_id"].as_str().unwrap();
            let (place, end) = id.rsplit_once('#').unwrap();
            let folder = place.rsplit('/').next().unwrap();
            let package = end.split_once('@').map_or(folder, |(name, _)| name);
            if ["prints", "inkfold-config"].contains(&package) {
                continue;
            }
            assert!(packages.contains(&package), "{package}");
            names.push(message["target"]["name"].as_str().unwrap().to_owned());
        }
        names
    }

    /// The C compiler would get such a path as two arguments.
    #[test]
    fn a_path_with_a_space_is_refused() {
        assert!(text(Path::new("/a b")).is_err());
        assert_eq!(text(Path::new("/a-b")).unwrap(), "/a-b");
    }

    #[test]
    fn a_failed_build_leaves_no_older_result() {
        let out = std::env::temp_dir().join(format!("xtask-release-{}", std::process::id()));
        std::fs::create_dir_all(&out).unwrap();
        for name in PROGRAMS.into_iter().chain([SUMS, "notes"]) {
            std::fs::write(out.join(name), name).unwrap();
        }
        // The build cannot start in a folder that does not exist. The second time there is nothing to remove.
        let outcomes = [(); 2].map(|()| release(Path::new("/nowhere"), TARGETS[0].0, &out));
        let left: Vec<_> = std::fs::read_dir(&out)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        std::fs::remove_dir_all(&out).unwrap();
        for outcome in outcomes {
            assert!(outcome.to_string().contains("cargo build"), "{outcome}");
        }
        assert_eq!(left, ["notes"]);
    }

    #[test]
    fn an_unknown_target_builds_nothing() {
        let outcome = release(
            Path::new("/nowhere"),
            "x86_64-unknown-linux-gnu",
            Path::new("/x"),
        );
        let Outcome::Fail(why) = outcome else {
            panic!("{outcome}")
        };
        assert!(
            why.starts_with("x86_64-unknown-linux-gnu is not one of"),
            "{why}"
        );
    }

    #[test]
    fn two_builders_must_print_the_same_sums_for_every_program() {
        let sums = |sum: &str| PROGRAMS.map(|name| format!("{sum}  {name}\n")).concat();
        let good = |_: &str| sums("ab");
        assert_eq!(
            judge(good),
            Outcome::Pass("11 programs, 2 targets, two builders".into())
        );
        assert!(matches!(judge(|_| String::new()), Outcome::Skip(_)));

        let last = "XTASK_SUMS_AARCH64_UNKNOWN_LINUX_MUSL_B";
        let short = sums("ab").replace("ab  vault-core\n", "");
        for other in [sums("cd"), short.clone(), String::new()] {
            let judged = judge(|name| {
                if name == last {
                    other.clone()
                } else {
                    good(name)
                }
            });
            assert!(matches!(judged, Outcome::Fail(_)), "{judged}");
        }
        // The same gap in both is a gap.
        assert!(matches!(judge(|_| short.clone()), Outcome::Fail(_)));
    }
}
