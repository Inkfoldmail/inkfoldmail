#![forbid(unsafe_code)]
//! Runs the real `xtask` binary against small throw-away repositories.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

type Test = Result<(), Box<dyn Error>>;

/// An empty directory under `target/tmp`, unique to the test that names it.
fn repo(name: &str, files: &[(&str, &str)]) -> Result<PathBuf, Box<dyn Error>> {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    if root.exists() {
        fs::remove_dir_all(&root)?;
    }
    for (path, text) in files {
        write(&root, path, text)?;
    }
    Ok(root)
}

fn write(root: &Path, path: &str, text: &str) -> Test {
    let path = root.join(path);
    fs::create_dir_all(path.parent().ok_or("no parent")?)?;
    fs::write(path, text)?;
    Ok(())
}

/// Exit code and everything printed. `cargo xtask` sets `CARGO_MANIFEST_DIR`, which is how the binary
/// finds the repository; setting it here points the same code at the fixture.
fn xtask(root: &Path, args: &[&str]) -> Result<(Option<i32>, String), Box<dyn Error>> {
    xtask_with(root, args, &[])
}

fn xtask_with(
    root: &Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> Result<(Option<i32>, String), Box<dyn Error>> {
    let out = command(root, args, env).output()?;
    let text = [out.stdout, out.stderr].concat();
    Ok((out.status.code(), String::from_utf8(text)?))
}

fn command(root: &Path, args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
    command
        .args(args)
        .env("CARGO_MANIFEST_DIR", root.join("xtask"))
        // In CI these speak of the real pull request.
        .env_remove("GITHUB_BASE_REF")
        .env_remove("GITHUB_HEAD_REF")
        .env_remove("XTASK_PUSH_BASE")
        .env_remove("CARGO_TARGET_DIR")
        .envs(env.iter().copied())
        .current_dir(root);
    command
}

/// Fixtures share crate names, so in one shared folder they would find each other's builds.
#[test]
fn a_fixture_builds_in_its_own_folder() {
    let command = command(Path::new("."), &[], &[]);
    let removed = ("CARGO_TARGET_DIR".as_ref(), None);
    assert!(command.get_envs().any(|variable| variable == removed));
}

/// Runs git in a fixture, without the configuration of the machine.
fn git(root: &Path, args: &[&str]) -> Test {
    let out = Command::new("git")
        .args(["-c", "user.name=fixture", "-c", "user.email=fixture"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(root)
        .output()?;
    let why = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("git {args:?}: {why}").into())
    }
}

const GATE_CRATE: &str = "[package]\nname = \"edge-gate\"\nedition = \"2024\"\n";

#[test]
fn check_layers_fails_on_a_forbidden_dependency() -> Test {
    let root = repo(
        "layers",
        &[
            ("Cargo.toml", "[workspace]\nmembers = [\"gate\"]\n"),
            ("gate/Cargo.toml", GATE_CRATE),
            ("gate/src/lib.rs", ""),
            ("xtask/layers.txt", "allow edge-gate rustix tokio\n"),
        ],
    )?;
    let (code, text) = xtask(&root, &["check-layers"])?;
    assert_eq!(code, Some(0), "{text}");

    let bad = format!("{GATE_CRATE}[dependencies]\nrustls = \"1\"\n");
    write(&root, "gate/Cargo.toml", &bad)?;
    let (code, text) = xtask(&root, &["check-layers"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("edge-gate may not depend on rustls"),
        "{text}"
    );
    Ok(())
}

/// A second crate with the name of a workspace crate, at a path that the workspace leaves out.
#[test]
fn check_layers_fails_on_a_look_alike_of_a_workspace_crate() -> Test {
    let root = repo(
        "look-alike",
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"gate\", \"wire\"]\nexclude = [\"third_party\"]\n",
            ),
            (
                "gate/Cargo.toml",
                &format!("{GATE_CRATE}[dependencies]\nwire = {{ path = \"../wire\" }}\n"),
            ),
            ("gate/src/lib.rs", ""),
            ("wire/Cargo.toml", "[package]\nname = \"wire\"\n"),
            ("wire/src/lib.rs", ""),
            (
                "third_party/wire/Cargo.toml",
                "[package]\nname = \"wire\"\nversion = \"99.0.0\"\n",
            ),
            ("third_party/wire/src/lib.rs", ""),
            ("xtask/layers.txt", "allow edge-gate wire\n"),
        ],
    )?;
    let (code, text) = xtask(&root, &["check-layers"])?;
    assert_eq!(code, Some(0), "{text}");

    let bad = format!("{GATE_CRATE}[dependencies]\nwire = {{ path = \"../third_party/wire\" }}\n");
    write(&root, "gate/Cargo.toml", &bad)?;
    let (code, text) = xtask(&root, &["check-layers"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("edge-gate takes wire from "), "{text}");
    Ok(())
}

const USE: &str = "fn f(a: Door) {}\n";

/// Three crates and a type of the first that `jmap` may name in its tests only.
fn doors(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    const RULES: &str = "names store Door core\nsealed store Door\n";
    let package = |name: &str| format!("[package]\nname = \"{name}\"\nedition = \"2024\"\n");
    let root = repo(
        name,
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"store\", \"core\", \"jmap\"]\n",
            ),
            ("store/Cargo.toml", &package("store")),
            ("store/src/lib.rs", "pub struct Door {}\n"),
            ("core/Cargo.toml", &package("core")),
            ("core/src/lib.rs", USE),
            ("jmap/Cargo.toml", &package("jmap")),
            (
                "jmap/src/lib.rs",
                "mod a;\n#[cfg(test)]\nmod unit;\n#[cfg(test)]\nmod a { mod more; }\n",
            ),
            ("jmap/src/a.rs", "#[path = \"c.rs\"]\nmod b;\n"),
            ("jmap/src/c.rs", ""),
            ("jmap/src/unit.rs", "mod deep;\nfn f(a: Door) {}\n"),
            ("jmap/src/unit/deep.rs", USE),
            ("jmap/tests/it.rs", USE),
            ("xtask/layers.txt", RULES),
        ],
    )?;
    git(&root, &["init", "-q"])?;
    git(&root, &["add", "."])?;
    Ok(root)
}

/// A file, its text, a second file that names the type (or none), and what the check then says.
type Hidden<'a> = (&'a str, &'a str, &'a str, String);

/// `root` passes without the files of each case and fails with them.
fn assert_found(root: &Path, cases: &[Hidden]) -> Test {
    for (path, source, target, expected) in cases {
        write(root, path, source)?;
        if !target.is_empty() {
            write(root, target, USE)?;
        }
        git(root, &["add", "."])?;
        let (code, text) = xtask(root, &["check-layers"])?;
        assert_eq!(code, Some(1), "{source}: {text}");
        assert!(text.contains(expected), "{source}: {text}");
        for path in [path, target].into_iter().filter(|path| !path.is_empty()) {
            fs::remove_file(root.join(path))?;
        }
        git(root, &["add", "."])?;
        let (code, text) = xtask(root, &["check-layers"])?;
        assert_eq!(code, Some(0), "after {source}: {text}");
        assert!(text.contains("5 files of product code"), "{text}");
    }
    Ok(())
}

fn door_named_in(path: &str) -> String {
    format!("{path}: jmap may not name Door")
}

/// Which files are product code: `names` and `sealed` hang on it.
#[test]
fn inv_11_check_layers_reads_every_file_of_product_code() -> Test {
    let root = doors("names")?;
    let named = door_named_in;
    assert_found(
        &root,
        &[
            ("jmap/src/dead.rs", USE, "", named("jmap/src/dead.rs")),
            ("jmap/build.rs", USE, "", named("jmap/build.rs")),
            ("jmap/examples/e.rs", USE, "", named("jmap/examples/e.rs")),
            ("jmap/benches/b.rs", USE, "", named("jmap/benches/b.rs")),
            (
                "jmap/fuzz/fuzz_targets/z.rs",
                USE,
                "",
                named("jmap/fuzz/fuzz_targets/z.rs"),
            ),
            (
                "jmap/fuzz/tests/z.rs",
                USE,
                "",
                named("jmap/fuzz/tests/z.rs"),
            ),
            ("jmap/src/tests/z.rs", USE, "", named("jmap/src/tests/z.rs")),
            // A file of tests that a product file takes in too.
            (
                "jmap/src/dead.rs",
                "mod unit;",
                "jmap/src/dead/unit.rs",
                named("jmap/src/dead/unit.rs"),
            ),
            (
                "jmap/src/dead.rs",
                "#[path = \"../tests/it.rs\"] mod it;",
                "",
                named("jmap/tests/it.rs"),
            ),
            (
                "jmap/src/dead.rs",
                "#[path = \"unit.rs\"] mod it;",
                "",
                named("jmap/src/unit.rs"),
            ),
            // A target of Cargo that a line for tests names.
            (
                "jmap/src/dead.rs",
                "#[cfg(test)] #[path = \"main.rs\"] mod m;",
                "jmap/src/main.rs",
                named("jmap/src/main.rs"),
            ),
            (
                "jmap/src/dead.rs",
                "#[cfg(test)] #[path = \"bin/m.rs\"] mod m;",
                "jmap/src/bin/m.rs",
                named("jmap/src/bin/m.rs"),
            ),
            (
                "jmap/src/dead.rs",
                "#[cfg(test)] #[path = \"../build.rs\"] mod m;",
                "jmap/build.rs",
                named("jmap/build.rs"),
            ),
            (
                "jmap/src/dead.rs",
                "#[cfg(test)] #[path = \"../fuzz/fuzz_targets/z.rs\"] mod m;",
                "jmap/fuzz/fuzz_targets/z.rs",
                named("jmap/fuzz/fuzz_targets/z.rs"),
            ),
            // Another crate's line does not make a file one of tests.
            (
                "core/src/x.rs",
                "#[cfg(test)] #[path = \"../../jmap/src/dead.rs\"] mod m;",
                "jmap/src/dead.rs",
                named("jmap/src/dead.rs"),
            ),
        ],
    )
}

#[test]
fn inv_11_check_layers_follows_a_mod_line_or_refuses_it() -> Test {
    let root = doors("names-mod")?;
    let named = door_named_in;
    let door = "mod door;\n";
    assert_found(
        &root,
        &[
            // Conditions that are not `#[cfg(test)]`.
            (
                "jmap/src/dead.rs",
                "#[cfg(any(test, feature = \"x\"))] mod door;",
                "jmap/src/dead/door.rs",
                named("jmap/src/dead/door.rs"),
            ),
            (
                "jmap/src/dead.rs",
                "#[cfg_attr(nightly, cfg(test))] mod door;",
                "jmap/src/dead/door.rs",
                named("jmap/src/dead/door.rs"),
            ),
            // A file that would be read as another crate's, or not at all.
            (
                "jmap/src/dead.rs",
                "#[path = \"../../core/src/lib.rs\"] mod door;",
                "",
                "jmap/src/dead.rs: `mod door;` is outside its crate: core/src/lib.rs".into(),
            ),
            (
                "jmap/src/dead.rs",
                "#[path = \"../../door.rs\"] mod door;",
                "door.rs",
                "jmap/src/dead.rs: `mod door;` is outside its crate: door.rs".into(),
            ),
            (
                "jmap/src/dead.rs",
                door,
                "",
                "jmap/src/dead.rs: cannot tell which file `mod door;` is".into(),
            ),
            (
                "jmap/src/dead.rs",
                "#[cfg_attr(all(), path = \"../../core/src/lib.rs\")] mod c;",
                "jmap/src/dead/c.rs",
                "jmap/src/dead.rs: cannot tell which file `mod c;` is".into(),
            ),
            (
                "jmap/src/dead.rs",
                "mod a { #[path = \"c.rs\"] mod c; }",
                "",
                "jmap/src/dead.rs: cannot tell which file `mod c;` is".into(),
            ),
            (
                "jmap/src/dead.rs",
                "m! { mod door; }",
                "",
                "jmap/src/dead.rs: a `mod` line in a macro may be any file".into(),
            ),
        ],
    )
}

/// A target of Cargo is product code wherever it lies, and so is what it takes in.
#[test]
fn inv_11_check_layers_reads_every_target_of_cargo() -> Test {
    let start = "[package]\nname = \"jmap\"\nedition = \"2024\"\n";
    let bin = |path: &str| format!("{start}[[bin]]\nname = \"j\"\npath = \"{path}\"\n");
    let manifest = "jmap/Cargo.toml";
    for (name, files, expected) in [
        (
            "names-bin",
            [
                (manifest, bin("tests/j.rs")),
                ("jmap/tests/j.rs", USE.into()),
            ],
            door_named_in("jmap/tests/j.rs"),
        ),
        (
            "names-bin-module",
            [
                (manifest, bin("tests/j.rs")),
                ("jmap/tests/j.rs", "mod it;".into()),
            ],
            door_named_in("jmap/tests/it.rs"),
        ),
        (
            "names-bin-unit",
            [
                (manifest, bin("src/unit.rs")),
                ("jmap/src/deep.rs", String::new()),
            ],
            door_named_in("jmap/src/unit.rs"),
        ),
        (
            "names-lib",
            [
                (manifest, format!("{start}[lib]\npath = \"tests/it.rs\"\n")),
                ("jmap/src/dead.rs", String::new()),
            ],
            door_named_in("jmap/tests/it.rs"),
        ),
        (
            "names-bench",
            [
                (
                    manifest,
                    format!("{start}[[bench]]\nname = \"b\"\npath = \"tests/it.rs\"\n"),
                ),
                ("jmap/src/dead.rs", String::new()),
            ],
            door_named_in("jmap/tests/it.rs"),
        ),
        (
            "names-bin-text",
            [(manifest, bin("src/j.txt")), ("jmap/src/j.txt", USE.into())],
            door_named_in("jmap/src/j.txt"),
        ),
        (
            "names-bin-outside",
            [
                (manifest, bin("../core/src/j.rs")),
                ("core/src/j.rs", USE.into()),
            ],
            "jmap has a target outside its folder: core/src/j.rs".into(),
        ),
    ] {
        let root = doors(name)?;
        for (path, text) in &files {
            write(&root, path, text)?;
        }
        git(&root, &["add", "."])?;
        let (code, text) = xtask(&root, &["check-layers"])?;
        assert_eq!(code, Some(1), "{name}: {text}");
        assert!(text.contains(&expected), "{name}: {text}");
    }
    // A target for tests stays one.
    let root = doors("names-test")?;
    let unit = format!("{start}[[test]]\nname = \"t\"\npath = \"tests/it.rs\"\n");
    write(&root, manifest, &unit)?;
    let (code, text) = xtask(&root, &["check-layers"])?;
    assert_eq!(code, Some(0), "{text}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn inv_11_check_layers_refuses_a_link_below_a_crate() -> Test {
    let root = doors("names-link")?;
    // Outside of the crates a link is free.
    std::os::unix::fs::symlink("xtask", root.join("link"))?;
    git(&root, &["add", "."])?;
    let (code, text) = xtask(&root, &["check-layers"])?;
    assert_eq!(code, Some(0), "{text}");
    std::os::unix::fs::symlink("../tests", root.join("jmap/src/bin"))?;
    git(&root, &["add", "."])?;
    let (code, text) = xtask(&root, &["check-layers"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("jmap/src/bin: a link below a crate is not followed"),
        "{text}"
    );
    Ok(())
}

/// Each file starts so that a reader of text can lose its place, and the compiler does not.
#[test]
fn inv_11_check_layers_reads_a_file_from_its_first_byte() -> Test {
    let root = doors("names-start")?;
    let dead = "jmap/src/dead.rs";
    let start = || format!("{dead}: a byte order mark or a `#!` line at the start cannot be read");
    assert_found(
        &root,
        &[
            (dead, &format!("\u{feff}#!/*\n{USE}"), "", start()),
            (dead, &format!("#!\u{a0}[/*\n{USE}"), "", start()),
            (dead, &format!("#!/*\n{USE}"), "", start()),
            (
                dead,
                &format!("m!{{'r\"\\\"\"}}\n{USE}const A: &str = \"x\";"),
                "",
                door_named_in(dead),
            ),
            (
                dead,
                "#[path = \"dead/x.rs\"] mod\u{200e}x; #[cfg(test)] #[path = \"dead/x.rs\"] mod t;",
                "jmap/src/dead/x.rs",
                door_named_in("jmap/src/dead/x.rs"),
            ),
        ],
    )
}

#[test]
fn inv_11_check_layers_refuses_the_word_include() -> Test {
    let root = doors("names-include")?;
    let dead = "jmap/src/dead.rs";
    let door = "jmap/src/door.inc";
    let refused = || format!("{dead}: `include!` brings in text that is not read");
    assert_found(
        &root,
        &[
            (
                dead,
                "macro_rules! c { ($m:ident, $f:literal) => { $m!($f); } } c!(include, \"door.inc\");",
                door,
                refused(),
            ),
            (dead, "include!(\"door.inc\");", door, refused()),
            (
                dead,
                "use std::include as text; text!(\"door.inc\");",
                door,
                refused(),
            ),
        ],
    )
}

/// A macro can make a `mod` line of what it is given, so no word `mod` may stand in one.
#[test]
fn inv_11_check_layers_refuses_a_mod_line_in_a_macro() -> Test {
    let root = doors("names-macro")?;
    let dead = "jmap/src/dead.rs";
    let refused = || format!("{dead}: a `mod` line in a macro may be any file");
    assert_found(
        &root,
        &[
            (
                dead,
                "macro_rules! m { ($n:ident) => { #[path = \"../tests/c.rs\"] pub mod $n; } } m!(c);",
                "jmap/tests/c.rs",
                refused(),
            ),
            (
                dead,
                "macro_rules! m { ($n:ident) => { pub mod $n; } }
                 #[cfg(not(test))] m!(c); #[cfg(test)] #[path = \"dead/c.rs\"] mod c;",
                "jmap/src/dead/c.rs",
                refused(),
            ),
            (
                dead,
                "macro_rules! m { ($k:ident $n:ident {}) => { $k $n; } }
                 #[cfg(not(test))] m!(mod c {}); #[cfg(test)] #[path = \"dead/c.rs\"] mod c;",
                "jmap/src/dead/c.rs",
                refused(),
            ),
        ],
    )
}

/// The compiler looks beside a file that a `#[path]` named, and below the folder of its name for others.
/// Each layout has an empty file in the other place, and a line for tests that names the real one.
#[test]
fn inv_11_check_layers_is_not_led_to_another_file() -> Test {
    for (name, files, expected) in [
        (
            "names-beside",
            [
                ("jmap/src/c.rs", "#[path = \"d/door.rs\"] mod door; mod d;"),
                ("jmap/src/c/d.rs", ""),
                ("jmap/src/d.rs", "#[cfg(test)] mod inner;"),
                ("jmap/src/d/door.rs", "mod inner;"),
                ("jmap/src/d/door/inner.rs", ""),
                ("jmap/src/d/inner.rs", USE),
            ],
            door_named_in("jmap/src/d/inner.rs"),
        ),
        (
            "names-review",
            [
                ("jmap/src/lib.rs", "mod a; #[cfg(test)] mod new;"),
                ("jmap/src/c.rs", "mod new;"),
                ("jmap/src/new.rs", USE),
                ("jmap/src/c/new.rs", ""),
                ("jmap/src/dead.rs", ""),
                ("jmap/src/dead2.rs", ""),
            ],
            door_named_in("jmap/src/new.rs"),
        ),
        (
            "names-review-folder",
            [
                (
                    "jmap/src/dead.rs",
                    "#[path = \"../tests\"] mod a { mod it; }",
                ),
                ("jmap/src/dead/a/it.rs", ""),
                ("jmap/src/a/it.rs", ""),
                ("jmap/src/dead2.rs", ""),
                ("jmap/src/dead3.rs", ""),
                ("jmap/src/dead4.rs", ""),
            ],
            "jmap/src/dead.rs: cannot tell which file `mod it;` is".into(),
        ),
        (
            "names-root-name",
            [
                (
                    "jmap/src/a.rs",
                    "mod main; #[cfg(test)] #[path = \"a/main/x.rs\"] mod t;",
                ),
                ("jmap/src/a/main.rs", "mod x;"),
                ("jmap/src/a/x.rs", ""),
                ("jmap/src/a/main/x.rs", USE),
                ("jmap/src/dead.rs", ""),
                ("jmap/src/dead2.rs", ""),
            ],
            door_named_in("jmap/src/a/main/x.rs"),
        ),
        (
            "names-folder",
            [
                (
                    "jmap/src/c.rs",
                    "#[path = \"x\"] mod d { mod b; } #[cfg(test)] #[path = \"x/b.rs\"] mod t;",
                ),
                ("jmap/src/c/d/b.rs", ""),
                ("jmap/src/d/b.rs", ""),
                ("jmap/src/x/b.rs", USE),
                ("jmap/src/dead.rs", ""),
                ("jmap/src/dead2.rs", ""),
            ],
            "jmap/src/c.rs: cannot tell which file `mod b;` is".into(),
        ),
    ] {
        let root = doors(name)?;
        for (path, text) in files {
            write(&root, path, text)?;
        }
        git(&root, &["add", "."])?;
        let (code, text) = xtask(&root, &["check-layers"])?;
        assert_eq!(code, Some(1), "{name}: {text}");
        assert!(text.contains(&expected), "{name}: {text}");
    }
    Ok(())
}

#[test]
fn inv_11_check_layers_reads_what_the_compiler_would() -> Test {
    let root = doors("names-git")?;
    // Not in git, and a module of a file that is. A `#[path]` named that file, so it lies beside it.
    write(&root, "jmap/src/c.rs", "mod new;\n")?;
    write(&root, "jmap/src/new.rs", USE)?;
    let (code, text) = xtask(&root, &["check-layers"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains(&door_named_in("jmap/src/new.rs")), "{text}");
    // In git, and not there any more.
    write(&root, "jmap/src/c.rs", "")?;
    fs::remove_file(root.join("jmap/tests/it.rs"))?;
    let (code, text) = xtask(&root, &["check-layers"])?;
    assert_eq!(code, Some(0), "{text}");
    Ok(())
}

#[test]
fn spec_trace_skips_then_fails_on_an_id_with_no_running_test() -> Test {
    let root = repo(
        "trace",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"traced\"\nedition = \"2024\"\n[workspace]\n",
            ),
            (
                "src/lib.rs",
                "#[test]\nfn inv_1_holds() {}\n\
                 #[test]\n#[ignore]\nfn inv_2_holds() {}\n\
                 // #[test]\n// fn inv_3_holds() {}\n",
            ),
        ],
    )?;
    let (code, text) = xtask(&root, &["spec-trace"])?;
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("SKIP: spec/requirements.md not found"),
        "{text}"
    );
    assert!(!text.contains("PASS"), "{text}");

    write(
        &root,
        "spec/requirements.md",
        "- INV-1: a\n- INV-2: b\n- INV-3: c\n",
    )?;
    let (code, text) = xtask(&root, &["spec-trace"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(!text.contains("INV-1 has no test"), "{text}");
    assert!(
        text.contains("INV-2 has no test"),
        "an ignored test counted: {text}"
    );
    assert!(
        text.contains("INV-3 has no test"),
        "a commented-out test counted: {text}"
    );

    write(&root, "spec/requirements.md", "- INV-1: a\n")?;
    let (code, text) = xtask(&root, &["spec-trace"])?;
    assert_eq!(code, Some(0), "{text}");
    Ok(())
}

#[test]
fn contract_hash_names_every_changed_file_until_the_lock_is_updated() -> Test {
    let root = repo(
        "contract",
        &[
            ("contracts.lock", ""),
            ("vectors/kdf/a.json", "1"),
            ("spec/wire/frame.md", "1"),
            ("spec/jmap/mail.json", "1"),
            ("spec/system.sql", "1"),
            ("spec/notes.md", "not a contract"),
        ],
    )?;
    git(&root, &["init", "--quiet"])?;
    git(&root, &["add", "."])?;
    let (code, text) = xtask(&root, &["contract-hash", "--update"])?;
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("SCR"), "{text}");
    let (code, text) = xtask(&root, &["contract-hash"])?;
    assert_eq!(code, Some(0), "{text}");

    write(&root, "vectors/kdf/a.json", "2")?;
    write(&root, "vectors/kdf/b.json", "1")?;
    write(&root, "spec/notes.md", "still not a contract")?;
    git(&root, &["add", "."])?;
    fs::remove_file(root.join("spec/system.sql"))?;
    let (code, text) = xtask(&root, &["contract-hash"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("changed: vectors/kdf/a.json"), "{text}");
    assert!(text.contains("added: vectors/kdf/b.json"), "{text}");
    assert!(text.contains("removed: spec/system.sql"), "{text}");
    assert!(
        !text.contains("frame.md") && !text.contains("notes.md"),
        "{text}"
    );
    Ok(())
}

#[test]
fn contract_hash_refuses_a_symlink() -> Test {
    let root = repo("contract-link", &[("contracts.lock", ""), ("a.json", "1")])?;
    fs::create_dir_all(root.join("vectors"))?;
    std::os::unix::fs::symlink("../a.json", root.join("vectors/a.json"))?;
    git(&root, &["init", "--quiet"])?;
    git(&root, &["add", "."])?;
    for args in [&["contract-hash"][..], &["contract-hash", "--update"]] {
        let (code, text) = xtask(&root, args)?;
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("vectors/a.json: a symlink"), "{text}");
    }
    Ok(())
}

#[test]
fn contract_hash_sees_what_git_tracks_and_no_line_ending_of_a_checkout() -> Test {
    let real = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.gitattributes");
    let files = [
        "vectors/kdf/a.txt",
        "spec/wire/a.md",
        "spec/jmap/a.json",
        "spec/a.sql",
    ];
    let root = repo(
        "contract-git",
        &[
            ("contracts.lock", ""),
            (".gitattributes", &fs::read_to_string(real)?),
            (files[0], "1\n2\n"),
            (files[1], "1\n2\n"),
            (files[2], "1\n2\n"),
            (files[3], "1\n2\n"),
        ],
    )?;
    git(&root, &["init", "--quiet"])?;
    git(&root, &["add", "."])?;
    assert_eq!(xtask(&root, &["contract-hash", "--update"])?.0, Some(0));
    assert_eq!(
        fs::read_to_string(root.join("contracts.lock"))?
            .matches("  ")
            .count(),
        4
    );

    write(&root, "vectors/.DS_Store", "not in git")?;
    let (code, text) = xtask(&root, &["contract-hash"])?;
    assert_eq!(code, Some(0), "{text}");

    // A checkout on a machine that wants CRLF.
    git(&root, &["config", "core.autocrlf", "true"])?;
    for file in files {
        fs::remove_file(root.join(file))?;
    }
    git(
        &root,
        &[&["checkout", "--quiet", "--"], &files[..]].concat(),
    )?;
    let (code, text) = xtask(&root, &["contract-hash"])?;
    assert_eq!(code, Some(0), "{text}");
    Ok(())
}

#[test]
fn spec_trace_counts_no_test_that_nextest_leaves_out() -> Test {
    let root = repo(
        "trace-filter",
        &[
            ("Cargo.toml", TRACED),
            (
                "src/lib.rs",
                "#[test]\nfn inv_1_holds() {}\n#[test]\nfn inv_2_holds() {}\n",
            ),
            (
                ".config/nextest.toml",
                "[profile.default]\ndefault-filter = \"not test(inv_2)\"\n",
            ),
            ("spec/requirements.md", "INV-1 INV-2\n"),
        ],
    )?;
    let (code, text) = xtask(&root, &["spec-trace"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("INV-2 has no test"), "{text}");
    assert!(!text.contains("INV-1 has no test"), "{text}");
    Ok(())
}

const TRACED: &str = "[package]\nname = \"traced\"\nedition = \"2024\"\n[workspace]\n";

#[test]
fn spec_trace_tells_not_built_yet_from_forgotten() -> Test {
    let requirements = "spec/requirements.md";
    let pending = "plan/requirements-pending.txt";
    let root = repo(
        "trace-pending",
        &[
            ("Cargo.toml", TRACED),
            ("src/lib.rs", "#[test]\nfn inv_1_holds() {}\n"),
            (requirements, "- INV-1: a\n- INV-5: b\n"),
            (pending, "# Not built yet.\nINV-5 T08 T09\n"),
        ],
    )?;
    // INV-1 is covered and INV-5 is pending.
    let (code, text) = xtask(&root, &["spec-trace"])?;
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("1 covered, 1 pending, 0 without a test"),
        "{text}"
    );

    for (ids, list, expected) in [
        (
            "INV-1 INV-5 FR-2",
            "INV-5 T08",
            "FR-2 has no test and is not in",
        ),
        (
            "INV-1 INV-5",
            "INV-5 T08\nINV-1 T08",
            "INV-1 has a test now: remove its line",
        ),
        (
            "INV-1 INV-5",
            "INV-5 T08\nFR-9 T08",
            "FR-9 is in plan/requirements-pending.txt but not",
        ),
        ("INV-1 INV-5", "INV-5", "line 1: expected"),
        ("INV-1..INV-5", "INV-5 T08", "INV-1 is followed by `..`"),
    ] {
        write(&root, requirements, ids)?;
        write(&root, pending, list)?;
        let (code, text) = xtask(&root, &["spec-trace"])?;
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains(expected), "{expected}: {text}");
    }

    fs::remove_file(root.join(requirements))?;
    let (code, text) = xtask(&root, &["spec-trace"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("requirements-pending.txt without spec/requirements.md"),
        "{text}"
    );
    Ok(())
}

const TESTS: &str = "\
mod more;
#[test]
fn kept() {}
#[test]
fn lost() {}
proptest! { #[test] fn property(x in 0..1) {} }
";

/// A repository with a base on `origin/main` and `branch` checked out, which knows its base the way
/// `gh` writes it down.
fn branch(name: &str, branch: &str) -> Result<PathBuf, Box<dyn Error>> {
    let root = repo(
        name,
        &[
            ("CODEOWNERS", "* @all\n/a/ @ws1\n/free/\n"),
            ("a/tests/t.rs", TESTS),
            ("a/tests/more.rs", "#[test]\nfn more() {}\n"),
            ("a/tests/data.bin", "1"),
            ("a/src/proofs.rs", "#[kani::proof]\nfn proof() {}\n"),
            ("a/src/lib.rs", "#[cfg(kani)]\nmod proofs;\n"),
            ("a/fuzz/fuzz_targets/f.rs", "fuzz_target!(|d: &[u8]| {});\n"),
            ("a/fuzz/seeds/one", "1"),
            ("spec/SPEC.md", "1"),
        ],
    )?;
    git(&root, &["init", "--quiet", "--initial-branch", "main"])?;
    git(&root, &["add", "."])?;
    git(&root, &["commit", "--quiet", "--message", "base"])?;
    git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"])?;
    git(&root, &["checkout", "--quiet", "-b", branch])?;
    git(
        &root,
        &["config", &format!("branch.{branch}.gh-merge-base"), "main"],
    )?;
    Ok(root)
}

#[test]
fn test_deletion_names_every_lost_test_until_a_request_does() -> Test {
    let root = branch("deletion", "01-work")?;
    let run = |expected: Option<i32>| -> Result<String, Box<dyn Error>> {
        let (code, text) = xtask(&root, &["test-deletion"])?;
        assert_eq!(code, expected, "{text}");
        Ok(text)
    };
    run(Some(0))?;

    for (path, text, expected) in [
        ("a/tests/data.bin", None, "a/tests/data.bin: deleted"),
        ("a/fuzz/seeds/one", None, "a/fuzz/seeds/one: deleted"),
        (
            "a/fuzz/fuzz_targets/f.rs",
            None,
            "f.rs: fuzz target fuzz_target! removed",
        ),
        (
            "a/src/proofs.rs",
            Some("fn proof() {}"),
            "a/src/proofs.rs: proof proof removed",
        ),
        (
            "a/src/lib.rs",
            Some(""),
            "a/src/proofs.rs: no proof here is built",
        ),
        (
            "a/tests/t.rs",
            Some(&*TESTS.replace("#[test]\nfn lost", "fn lost")),
            "a/tests/t.rs: test lost removed",
        ),
        (
            "a/tests/t.rs",
            Some(&*TESTS.replace("fn property", "fn renamed")),
            "a/tests/t.rs: test property removed",
        ),
        (
            "a/tests/t.rs",
            Some(&*TESTS.replace("fn lost", "#[ignore]\nfn lost")),
            "a/tests/t.rs: test lost switched off by #[ignore]",
        ),
        (
            "a/tests/t.rs",
            Some(&*TESTS.replace("fn lost", "#[cfg(windows)]\nfn lost")),
            "a/tests/t.rs: test lost switched off by #[cfg(windows)]",
        ),
        (
            "a/tests/t.rs",
            Some(&*TESTS.replace("mod more", "#[cfg(any())] mod more")),
            "a/tests/more.rs: no test here is built: a/tests/t.rs has #[cfg(any())]",
        ),
        (
            "a/tests/t.rs",
            Some(&*TESTS.replace("mod more;", "")),
            "a/tests/more.rs: no test here is built: a/tests/t.rs has no `mod more;`",
        ),
    ] {
        match text {
            Some(text) => write(&root, path, text)?,
            None => fs::remove_file(root.join(path))?,
        }
        let text = run(Some(1))?;
        assert!(text.contains(expected), "{expected}: {text}");
        git(&root, &["checkout", "--quiet", "--", "."])?;
    }

    // Two paths are lost, in a commit this time, and a request has to name both.
    git(&root, &["rm", "--quiet", "a/tests/data.bin"])?;
    write(&root, "a/tests/t.rs", "mod more;\n")?;
    write(
        &root,
        "scr/018-x.md",
        "Drops `a/tests/data.bin`, and not a/tests/t.rs.old.\n",
    )?;
    git(&root, &["add", "."])?;
    git(&root, &["commit", "--quiet", "--message", "work"])?;
    let text = run(Some(1))?;
    assert!(
        text.contains("test kept removed, test lost removed"),
        "{text}"
    );
    assert!(!text.contains("data.bin"), "{text}");
    write(
        &root,
        "scr/018-x.md",
        "Drops `a/tests/data.bin` and a/tests/t.rs.\n",
    )?;
    let text = run(Some(0))?;
    assert!(
        text.contains(
            "an SCR (scr/018-x.md) names a/tests/data.bin: deleted; \
             an SCR (scr/018-x.md) names a/tests/t.rs: test kept removed, test lost removed"
        ),
        "{text}"
    );

    // A request that was there before the change excuses nothing.
    git(&root, &["add", "."])?;
    git(&root, &["commit", "--quiet", "--message", "request"])?;
    git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"])?;
    git(&root, &["rm", "--quiet", "a/tests/more.rs"])?;
    run(Some(1))?;
    Ok(())
}

#[test]
fn only_what_the_change_writes_in_a_request_excuses_a_lost_test() -> Test {
    let root = branch("request", "01-work")?;
    let old = "# Old\n\nAbout a/tests/data.bin, for another reason.\n\n<!--\nA note.\n-->\n";
    write(&root, "scr/011-old.md", old)?;
    write(&root, "scr/README.md", "1\n2\n3\n")?;
    git(&root, &["add", "."])?;
    git(&root, &["commit", "--quiet", "--message", "request"])?;
    git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"])?;
    git(&root, &["rm", "--quiet", "a/tests/data.bin"])?;
    git(&root, &["commit", "--quiet", "--message", "work"])?;

    let renamed = "scr/012-new.md";
    let path = "a/tests/data.bin";
    for (file, text, expected) in [
        ("scr/011-old.md", format!("{old}\n"), 1),
        (renamed, old.into(), 1),
        (renamed, format!("{old}\n"), 1),
        ("scr/011-old.md", format!("{old}<!-- {path} -->\n"), 1),
        ("scr/011-old.md", format!("{old}<!--\n{path}\n"), 1),
        // An added line that looks like the header of the old request, whose line 3 names the path.
        (
            "scr/README.md",
            "++ b/scr/011-old.md\n1\nnew\n2\n3\n".into(),
            1,
        ),
        // The added line stands inside a comment that was there before.
        (
            "scr/011-old.md",
            old.replace("A note.", &format!("A note.\n{path}")),
            1,
        ),
        ("scr/011-old.md", format!("{old}Drops `{path}`.\n"), 0),
        (renamed, format!("{old}<!-- why --> Drops {path}.\n"), 0),
        ("scr/013-other.md", format!("Drops\n\n{path}.\n"), 0),
    ] {
        if file == renamed {
            git(&root, &["mv", "scr/011-old.md", renamed])?;
        }
        write(&root, file, &text)?;
        git(&root, &["add", "."])?;
        let (code, output) = xtask(&root, &["test-deletion"])?;
        assert_eq!(code, Some(expected), "{file}: {text}\n{output}");
        git(&root, &["reset", "--quiet", "--hard"])?;
    }
    Ok(())
}

#[test]
fn a_test_behind_an_unknown_cfg_attr_is_not_lost_unseen() -> Test {
    let root = branch("unknown", "01-work")?;
    let file = "a/tests/sse.rs";
    let test = "#[cfg_attr(target_feature = \"sse2\", test)]\nfn alpha() {}\n";
    write(&root, file, test)?;
    git(&root, &["add", "."])?;
    git(&root, &["commit", "--quiet", "--message", "base"])?;
    git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"])?;

    for (path, text, expected) in [
        // Unchanged, next to a new function.
        (file, format!("{test}fn beta() {{}}\n"), None),
        (file, String::new(), Some("sse.rs: test alpha removed")),
        (
            file,
            "fn alpha() {}\n".into(),
            Some("sse.rs: test alpha removed"),
        ),
        (
            "a/tests/t.rs",
            TESTS.replace("#[test]\nfn lost", "#[cfg_attr(nightly, test)]\nfn lost"),
            Some("t.rs: test lost switched off by #[cfg_attr(nightly,test)]"),
        ),
    ] {
        write(&root, path, &text)?;
        let (code, output) = xtask(&root, &["test-deletion"])?;
        assert_eq!(code, Some(i32::from(expected.is_some())), "{output}");
        assert!(output.contains(expected.unwrap_or("PASS")), "{output}");
        git(&root, &["checkout", "--quiet", "--", "."])?;
    }
    Ok(())
}

/// `text` in place of `a/tests/t.rs`, which holds the test `lost`.
fn deletion_after(name: &str, text: &str) -> Result<(Option<i32>, String), Box<dyn Error>> {
    let root = branch(name, "01-work")?;
    write(&root, "a/tests/t.rs", text)?;
    xtask(&root, &["test-deletion"])
}

#[test]
fn an_attribute_of_a_tool_makes_no_test() -> Test {
    for tool in ["rustfmt", "clippy", "rust_analyzer", "miri", "diagnostic"] {
        let marker = format!("#[{tool}::test]\nfn lost");
        let text = TESTS.replace("#[test]\nfn lost", &marker);
        let (code, output) = deletion_after("tool", &text)?;
        assert_eq!(code, Some(1), "{tool}: {output}");
        assert!(output.contains("t.rs: test lost removed"), "{output}");
    }
    // The one of a crate does.
    let text = TESTS.replace("#[test]\nfn lost", "#[tokio::test]\nfn lost");
    let (code, output) = deletion_after("tool", &text)?;
    assert_eq!(code, Some(0), "{output}");
    Ok(())
}

#[test]
fn a_semicolon_inside_a_type_ends_no_item() -> Test {
    let lost = "#[test]\nfn lost() {}\n";
    for of in ["[u8; 0] = {", "([u8; 0], u8) = {"] {
        let moved = format!("#[cfg(windows)]\nconst _: {of} {lost} todo!() }};\n");
        let (code, output) = deletion_after("semicolon", &TESTS.replace(lost, &moved))?;
        assert_eq!(code, Some(1), "{of}: {output}");
        let expected = "t.rs: test lost switched off by #[cfg(windows)]";
        assert!(output.contains(expected), "{of}: {output}");
    }
    // The one that ends an item still does.
    let ended = format!("#[cfg(windows)]\nconst X: [u8; 1] = [0; 1];\n{lost}");
    let (code, output) = deletion_after("semicolon", &TESTS.replace(lost, &ended))?;
    assert_eq!(code, Some(0), "{output}");
    Ok(())
}

#[test]
fn a_second_file_of_the_modules_name_hides_no_test() -> Test {
    let root = branch("second-file", "01-work")?;
    write(&root, "a/src/unit/mod.rs", "#[test]\nfn unit() {}\n")?;
    write(&root, "a/src/lib.rs", "mod unit;\n")?;
    git(&root, &["add", "."])?;
    git(&root, &["commit", "--quiet", "--message", "base"])?;
    git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"])?;

    write(&root, "a/src/unit.rs", "")?;
    for (lib, why) in [
        ("", "has no `mod unit;`"),
        (
            "#[cfg(all(test, nightly))]\nmod unit;\n",
            "has #[cfg(all(test,nightly))]",
        ),
    ] {
        write(&root, "a/src/lib.rs", lib)?;
        git(&root, &["add", "."])?;
        let (code, text) = xtask(&root, &["test-deletion"])?;
        assert_eq!(code, Some(1), "{text}");
        let expected = format!("a/src/unit/mod.rs: no test here is built: a/src/lib.rs {why}");
        assert!(text.contains(&expected), "{text}");
    }
    Ok(())
}

#[test]
fn a_new_test_may_arrive_behind_a_cfg_of_its_own() -> Test {
    let text = format!("{TESTS}#[cfg(nightly)]\n#[test]\nfn fresh() {{}}\n");
    let (code, output) = deletion_after("arrives-cfg", &text)?;
    assert_eq!(code, Some(0), "{output}");
    assert!(output.contains("PASS: 1 paths"), "{output}");
    Ok(())
}

#[test]
fn a_new_test_that_arrives_switched_off_is_no_loss() -> Test {
    let root = branch("arrives", "01-work")?;
    let ignored = "#[test]\n#[ignore = \"by hand\"]\nfn fresh() {}\n";
    write(&root, "a/tests/t.rs", &format!("{TESTS}{ignored}"))?;
    write(&root, "a/tests/new.rs", ignored)?;
    write(&root, "a/src/unit.rs", "#[test]\nfn unit() {}\n")?;
    let lib = "#[cfg(kani)]\nmod proofs;\n#[cfg(windows)]\nmod unit;\n";
    write(&root, "a/src/lib.rs", lib)?;
    git(&root, &["add", "."])?;
    let (code, text) = xtask(&root, &["test-deletion"])?;
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("PASS: 4 paths"), "{text}");

    // Once it is there, it is known by its name, and a test that ran before may not be switched off.
    git(&root, &["commit", "--quiet", "--message", "base"])?;
    git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"])?;
    write(&root, "a/tests/new.rs", "")?;
    let old = TESTS.replace("fn lost", "#[ignore]\nfn lost");
    write(&root, "a/tests/t.rs", &format!("{old}{ignored}"))?;
    let (code, text) = xtask(&root, &["test-deletion"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("new.rs: test fresh removed"), "{text}");
    assert!(
        text.contains("t.rs: test lost switched off by #[ignore]"),
        "{text}"
    );
    assert!(!text.contains("fresh switched off"), "{text}");
    Ok(())
}

#[test]
fn a_renamed_test_file_counts_as_deleted() -> Test {
    let root = branch("rename", "01-work")?;
    git(&root, &["mv", "a/tests/data.bin", "a/tests/moved.bin"])?;
    let (code, text) = xtask(&root, &["test-deletion"])?;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("a/tests/data.bin: deleted"), "{text}");
    Ok(())
}

#[test]
fn codeowners_paths_keeps_a_card_out_of_the_humans_files() -> Test {
    let root = branch("owners", "04-t08-x")?;
    let paths = &["codeowners-paths"][..];
    write(&root, "a/src/lib.rs", "")?;
    write(&root, "plan/x", "")?;
    git(&root, &["add", "."])?;
    let (code, text) = xtask(&root, paths)?;
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("@all\n  plan/x\n@ws1\n  a/src/lib.rs\n"),
        "{text}"
    );

    write(&root, "spec/SPEC.md", "2")?;
    let (code, text) = xtask(&root, paths)?;
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("spec/SPEC.md is not for a task card to change"),
        "{text}"
    );
    // Another branch may, and in CI GitHub says which branch it is.
    let ci = |head| [("GITHUB_BASE_REF", "main"), ("GITHUB_HEAD_REF", head)];
    git(&root, &["checkout", "--quiet", "--detach"])?;
    let (code, text) = xtask_with(&root, paths, &ci("09-requirements"))?;
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("not a card's branch, and it changes the human's files: spec/SPEC.md"),
        "{text}"
    );
    assert_eq!(xtask_with(&root, paths, &ci("04-t08-x"))?.0, Some(1));

    write(&root, "free/x", "")?;
    git(&root, &["add", "."])?;
    let (code, text) = xtask_with(&root, paths, &ci("09-requirements"))?;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("free/x has no owner"), "{text}");
    Ok(())
}

#[test]
fn a_base_is_read_and_never_guessed() -> Test {
    let root = branch("base", "01-work")?;
    fs::remove_file(root.join("a/tests/more.rs"))?;
    let gate = &["test-deletion"][..];
    assert_eq!(xtask(&root, gate)?.0, Some(1));

    git(
        &root,
        &["config", "--unset", "branch.01-work.gh-merge-base"],
    )?;
    let (code, text) = xtask(&root, gate)?;
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("SKIP: the base of 01-work is not known"),
        "{text}"
    );

    // The branch tracks its base.
    git(&root, &["remote", "add", "origin", "."])?;
    git(
        &root,
        &["branch", "--quiet", "--set-upstream-to", "origin/main"],
    )?;
    let (code, text) = xtask(&root, gate)?;
    assert_eq!(code, Some(1), "{text}");

    // Pushed: it tracks its own copy, which holds the same change.
    git(
        &root,
        &["update-ref", "refs/remotes/origin/01-work", "HEAD"],
    )?;
    git(
        &root,
        &["branch", "--quiet", "--set-upstream-to", "origin/01-work"],
    )?;
    let (_, text) = xtask(&root, gate)?;
    assert!(
        text.contains("SKIP: the base of 01-work is not known"),
        "{text}"
    );

    let (_, text) = xtask_with(&root, gate, &[("GITHUB_BASE_REF", "gone")])?;
    assert!(
        text.contains("SKIP: origin/gone and HEAD have no common commit"),
        "{text}"
    );
    Ok(())
}

#[test]
fn a_branch_is_not_its_own_base_and_no_change_is_no_pass() -> Test {
    let root = branch("own-base", "01-work")?;
    for gate in ["test-deletion", "codeowners-paths"] {
        let (code, text) = xtask(&root, &[gate])?;
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains("SKIP: nothing changed since "), "{text}");
    }

    git(
        &root,
        &["update-ref", "refs/remotes/origin/01-work", "HEAD"],
    )?;
    fs::remove_file(root.join("a/tests/more.rs"))?;
    let own = [
        ("GITHUB_BASE_REF", "01-work"),
        ("GITHUB_HEAD_REF", "01-work"),
    ];
    let (_, text) = xtask_with(&root, &["test-deletion"], &own)?;
    assert!(
        text.contains("SKIP: 01-work names itself as its base"),
        "{text}"
    );
    Ok(())
}

/// A clone as `actions/checkout` leaves it after a push: `main` tracks `origin/main`, which is `HEAD`.
#[test]
fn a_push_is_compared_with_the_commit_before_it() -> Test {
    let root = branch("push", "01-work")?;
    let head = || -> Result<String, Box<dyn Error>> {
        let out = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&root)
            .output()?;
        Ok(String::from_utf8(out.stdout)?.trim().to_owned())
    };
    let before = head()?;
    git(
        &root,
        &["commit", "--quiet", "--allow-empty", "--message", "aside"],
    )?;
    let aside = head()?;

    git(&root, &["checkout", "--quiet", "main"])?;
    git(&root, &["rm", "--quiet", "a/tests/more.rs"])?;
    git(&root, &["commit", "--quiet", "--message", "one"])?;
    write(&root, "plan/x", "")?;
    git(&root, &["add", "."])?;
    git(&root, &["commit", "--quiet", "--message", "two"])?;
    git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"])?;
    git(&root, &["remote", "add", "origin", "."])?;
    git(
        &root,
        &["branch", "--quiet", "--set-upstream-to", "origin/main"],
    )?;

    let gate = &["test-deletion"][..];
    let push = |before: &str| xtask_with(&root, gate, &[("XTASK_PUSH_BASE", before)]);
    // Both commits of the push are in the change.
    let (code, text) = push(&before)?;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("a/tests/more.rs: deleted"), "{text}");
    let (code, text) = xtask_with(
        &root,
        &["codeowners-paths"],
        &[("XTASK_PUSH_BASE", &before)],
    )?;
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("2 paths changed since"), "{text}");

    // An empty commit: the base is checked, so that nothing changed is an answer and not a doubt.
    let tip = head()?;
    git(
        &root,
        &["commit", "--quiet", "--allow-empty", "--message", "three"],
    )?;
    for gate in ["test-deletion", "codeowners-paths"] {
        let (code, text) = xtask_with(&root, &[gate], &[("XTASK_PUSH_BASE", &tip)])?;
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains("PASS: 0 paths changed since"), "{text}");
    }

    let zeros = "0".repeat(40);
    let gone = "1".repeat(40);
    for (value, expected) in [
        ("", "the base of main is not known"),
        (&zeros, "is not the id of a commit"),
        (&before[..39], "is not the id of a commit"),
        ("HEAD", "is not the id of a commit"),
        ("--output=pwned", "is not the id of a commit"),
        (&gone, "is not in this clone"),
        // After a force push the old tip is not below the new one.
        (&aside, "is not an ancestor of HEAD"),
    ] {
        let (code, text) = push(value)?;
        assert_eq!(code, Some(0), "{text}");
        assert!(
            text.contains("SKIP: ") && text.contains(expected),
            "{value}: {text}"
        );
    }

    // A value of the wrong form is refused before git is asked anything.
    let bare = repo("push-no-git", &[("x", "")])?;
    fs::write(bare.join(".git"), "not a repository")?;
    let (_, text) = xtask_with(&bare, gate, &[("XTASK_PUSH_BASE", "HEAD")])?;
    assert!(text.contains("is not the id of a commit"), "{text}");
    // For a pull request GitHub's own variable decides.
    let both = [("GITHUB_BASE_REF", "gone"), ("XTASK_PUSH_BASE", &*before)];
    let (_, text) = xtask_with(&root, gate, &both)?;
    assert!(text.contains("origin/gone and HEAD"), "{text}");
    Ok(())
}

/// The workflow gives the commit for a push only: some events of a pull request have one too.
#[test]
fn the_workflow_names_the_commit_before_a_push() -> Test {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/ci.yml");
    let line = "XTASK_PUSH_BASE: ${{ github.event_name == 'push' && github.event.before || '' }}";
    assert!(fs::read_to_string(file)?.contains(line));
    Ok(())
}

#[test]
fn an_unknown_command_is_an_error() -> Test {
    let root = repo("usage", &[("contracts.lock", "")])?;
    for args in [&["check-layer"][..], &[], &["contract-hash", "--upgrade"]] {
        assert_eq!(xtask(&root, args)?.0, Some(2), "{args:?}");
    }
    Ok(())
}

/// Each banned construct, linted with the lint tables and `clippy.toml` of this repository.
#[test]
fn the_workspace_lints_fire() -> Test {
    let real = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let manifest = fs::read_to_string(real.join("Cargo.toml"))?;
    let lints = &manifest[manifest.find("[workspace.lints").ok_or("no lint tables")?..];
    let root = repo(
        "lints",
        &[
            (
                "Cargo.toml",
                &format!(
                    "[package]\nname = \"canary\"\nedition = \"2024\"\n\
                     [lints]\nworkspace = true\n[workspace]\n{lints}"
                ),
            ),
            (
                "clippy.toml",
                &fs::read_to_string(real.join("clippy.toml"))?,
            ),
            (
                "src/lib.rs",
                "//! Canary.\n\
                 pub fn a(x: Option<u8>) -> u8 { x.unwrap() }\n\
                 pub fn b(x: Option<u8>) -> u8 { x.expect(\"b\") }\n\
                 pub fn c() { panic!() }\n\
                 pub fn d() { todo!() }\n\
                 pub fn e() { let _ = std::fs::remove_file(\"e\"); }\n\
                 pub fn f() { std::fs::remove_file(\"f\"); }\n\
                 pub fn g(p: *const u8) -> u8 { unsafe { *p } }\n\
                 pub fn h(x: u64) -> u8 { x as u8 }\n",
            ),
        ],
    )?;
    let out = Command::new("cargo")
        .args(["clippy", "--offline", "--message-format", "json"])
        .current_dir(&root)
        .output()?;
    assert!(!out.status.success());
    let text = String::from_utf8(out.stdout)?;
    for lint in [
        "clippy::unwrap_used",
        "clippy::expect_used",
        "clippy::panic",
        "clippy::todo",
        "clippy::let_underscore_must_use",
        "unused_must_use",
        "unsafe_code",
        // One lint that only the pedantic group turns on.
        "clippy::cast_possible_truncation",
    ] {
        let code = format!("\"code\":{{\"code\":\"{lint}\"");
        assert!(text.contains(&code), "{lint} did not fire: {text}");
    }
    Ok(())
}

/// `image-check` with a stand-in for the container engine, to reach what a real build does not make. Its `save` copies
/// a made archive and its `inspect` reports `reported` layers.
struct Engine {
    root: PathBuf,
    path: String,
    reported: String,
}

/// A marked file in a layer.
const MARKED: &str = "inkfoldmail test-install: disposable keys, never real mail";

impl Engine {
    fn new(name: &str, reported: usize) -> Result<Engine, Box<dyn Error>> {
        let script = "#!/bin/sh\ncase $2 in\nsave) cp \"$ARCHIVE\" \"$4\" ;;\ninspect) echo \"$REPORTED\" ;;\nesac\n";
        let root = repo(name, &[("script", script), ("target/keep", "")])?;
        fs::create_dir_all(root.join("bin"))?;
        // Another process writes the program: a test beside this one that forks now would hold it open for writing.
        let mut install = Command::new("install");
        install.args(["-m", "755", "script", "bin/docker"]);
        assert!(install.current_dir(&root).status()?.success());
        let path = std::env::var("PATH")?;
        let path = format!("{}:{path}", root.join("bin").display());
        let layers = vec![""; reported];
        let reported = format!("{layers:?}");
        Ok(Engine {
            root,
            path,
            reported,
        })
    }

    /// A layer archive `file` below the root that holds `data/f` with `content`.
    fn layer(&self, file: &str, content: &str) -> Test {
        write(&self.root, "made/data/f", content)?;
        self.tar(file, "made", "data")
    }

    fn tar(&self, file: &str, folder: &str, what: &str) -> Test {
        fs::create_dir_all(self.root.join(file).parent().ok_or("no parent")?)?;
        let mut tar = Command::new("tar");
        tar.args(["-cf", file, "-C", folder, what]);
        assert!(tar.current_dir(&self.root).status()?.success());
        Ok(())
    }

    /// The archive that `save` gives: these images, each with these layer paths.
    fn saves(&self, images: &[&[&str]]) -> Test {
        let images: Vec<String> = images
            .iter()
            .map(|layers| format!("{{\"Layers\":{layers:?}}}"))
            .collect();
        let manifest = format!("[{}]", images.join(","));
        write(&self.root, "saved/manifest.json", &manifest)?;
        self.tar("image.tar", "saved", ".")
    }

    fn env(&self) -> [(&str, String); 3] {
        let archive = self.root.join("image.tar").display().to_string();
        [
            ("PATH", self.path.clone()),
            ("ARCHIVE", archive),
            ("REPORTED", self.reported.clone()),
        ]
    }

    /// `image-check --expect-marker`.
    fn control(&self) -> Result<(Option<i32>, String), Box<dyn Error>> {
        let env = self.env();
        let env: Vec<_> = env
            .iter()
            .map(|(name, value)| (*name, &value[..]))
            .collect();
        xtask_with(&self.root, &["image-check", "--expect-marker", "id"], &env)
    }
}

#[test]
fn a_layer_count_that_is_not_the_engines_fails_the_command() -> Test {
    for (reported, code) in [(1, 0), (2, 1)] {
        let engine = Engine::new(&format!("image-count-{reported}"), reported)?;
        engine.layer("saved/0.tar", MARKED)?;
        engine.saves(&[&["0.tar"]])?;
        let (status, text) = engine.control()?;
        assert_eq!(status, Some(code), "{text}");
        let why = "1 layers unpacked, the engine reports 2";
        assert_eq!(text.contains(why), code == 1, "{text}");
    }
    Ok(())
}

#[test]
fn a_layer_path_out_of_the_saved_image_is_refused() -> Test {
    for (name, outside) in [("image-absolute", true), ("image-parent", false)] {
        let engine = Engine::new(name, 1)?;
        // A whole layer with the marker is there: a check that reads it passes.
        engine.layer("outside.tar", MARKED)?;
        let path = if outside {
            engine.root.join("outside.tar").display().to_string()
        } else {
            // From `target/image-check-*/saved` to the root.
            "../../../outside.tar".into()
        };
        engine.saves(&[&[&path]])?;
        let (status, text) = engine.control()?;
        assert_eq!(status, Some(1), "{text}");
        assert!(
            text.contains("is not a path inside the saved image"),
            "{text}"
        );
    }
    Ok(())
}

#[test]
fn what_an_earlier_run_left_is_not_searched() -> Test {
    let engine = Engine::new("image-leftover", 1)?;
    engine.layer("saved/0.tar", "clean")?;
    engine.saves(&[&["0.tar"]])?;
    write(&engine.root, "leftover", MARKED)?;
    // `exec` keeps the process id, which names the work folder.
    let script =
        "d=target/image-check-$$-0/layers/999; mkdir -p $d && cp leftover $d && exec \"$0\" \"$@\"";
    let env = engine.env();
    let out = Command::new("sh")
        .args(["-c", script, env!("CARGO_BIN_EXE_xtask")])
        .args(["image-check", "--expect-marker", "id"])
        .env("CARGO_MANIFEST_DIR", engine.root.join("xtask"))
        .envs(env.iter().map(|(name, value)| (name, value)))
        .current_dir(&engine.root)
        .output()?;
    let text = String::from_utf8(out.stdout)?;
    assert!(text.contains("no marker in the 1 files"), "{text}");
    Ok(())
}

#[test]
fn a_saved_archive_with_two_images_is_refused() -> Test {
    let engine = Engine::new("image-two", 1)?;
    engine.layer("saved/0.tar", MARKED)?;
    engine.saves(&[&["0.tar"], &["0.tar"]])?;
    let (status, text) = engine.control()?;
    assert_eq!(status, Some(1), "{text}");
    assert!(text.contains("2 images were saved, not 1"), "{text}");
    Ok(())
}

#[test]
fn a_folder_that_a_layer_locks_does_not_stay_behind() -> Test {
    use std::os::unix::fs::PermissionsExt;
    let engine = Engine::new("image-locked", 1)?;
    write(&engine.root, "made/data/f", MARKED)?;
    let data = engine.root.join("made/data");
    fs::set_permissions(&data, fs::Permissions::from_mode(0o555))?;
    let made = engine.tar("saved/0.tar", "made", "data");
    fs::set_permissions(&data, fs::Permissions::from_mode(0o755))?;
    made?;
    engine.saves(&[&["0.tar"]])?;
    let (status, text) = engine.control()?;
    assert_eq!(status, Some(0), "{text}");
    let left: Vec<_> = fs::read_dir(engine.root.join("target"))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<_, _>>()?;
    assert_eq!(left, ["keep"]);
    Ok(())
}

#[test]
fn image_check_without_a_program_is_a_usage_error() -> Test {
    let root = repo("image-no-program", &[("out/SHA256SUMS", "")])?;
    let (status, text) = xtask(&root, &["image-check", "id", "out"])?;
    assert_eq!(status, Some(2), "{text}");
    assert!(text.starts_with("usage:"), "{text}");
    Ok(())
}
