//! `release`: every program as B1.3 asks, checked, with `SHA256SUMS` (card T45a). `reproducible-builds`
//! compares the sums of two builders.

use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use crate::error::{Error, Result};
use crate::gates::{self, Outcome};
use crate::sha256;

/// The programs of B4.
const PROGRAMS: [&str; 11] = [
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

const SUMS: &str = "SHA256SUMS";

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
    let status = command(root, target, &places)?
        .status()
        .map_err(|error| Error::Command("cargo build".into(), error.to_string()))?;
    if !status.success() {
        return Err(Error::Command("cargo build".into(), status.to_string()));
    }

    let built = root.join("target").join(target).join("release");
    let secret = places.map(|(place, _)| place);
    let (mut found, mut sums, mut files) = (Vec::new(), Vec::new(), Vec::new());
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

/// The build, with every path below `places` written as its second name, in Rust and in C.
fn command(root: &Path, target: &str, places: &[(&str, &str)]) -> Result<Command> {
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
        .args(["--target", target, "--target-dir"])
        .arg(root.join("target"))
        // Joins the flags of `.cargo/config.toml`, where either of these two variables replaces them.
        .args(["--config", &format!("target.{target}.rustflags={rust}")])
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env(format!("CFLAGS_{}", target.replace('-', "_")), c.join(" "))
        .args(PROGRAMS.iter().flat_map(|name| ["--package", name]))
        .current_dir(root);
    Ok(command)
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
        let command = command(Path::new("/home/x/repo"), TARGETS[0].0, &places).unwrap();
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
        // Either would replace the flags of `.cargo/config.toml`.
        for name in ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"] {
            assert!(command.get_envs().any(|v| v == (name.as_ref(), None)));
        }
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
