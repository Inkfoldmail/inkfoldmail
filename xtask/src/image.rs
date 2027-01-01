//! `image-check`: an image that is built to be shipped is searched layer by layer for the marker of a test build and
//! for programs that the release did not build (SCR-074, part 2, rule 4; card T01h3). The tests below also hold that
//! no workflow can send an image or a file out of CI.

use std::fs::FileType;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::gates::{self, Outcome};
use crate::release::{PROGRAMS, SUMS};
use crate::{guard, sha256};

pub fn image_check(root: &Path, image: &str, release: &Path, programs: &[&str]) -> Outcome {
    gates::verdict(check(root, image, release, programs))
}

pub fn expect_marker(root: &Path, image: &str) -> Outcome {
    gates::verdict(control(root, image))
}

fn check(root: &Path, image: &str, release: &Path, programs: &[&str]) -> Result<Outcome> {
    let path = release.join(SUMS);
    let sums = std::fs::read_to_string(&path).map_err(Error::io(&path))?;
    unpacked(root, image, |folder, layers| {
        let mut found = search(folder)?;
        found.extend(image_faults(layers, &sums, programs)?);
        let passed = format!(
            "{} layers, no marker, {}",
            layers.len(),
            programs.join(", ")
        );
        Ok(gates::findings(&found, passed))
    })
}

/// The positive control: a search that finds nothing proves nothing until it has found the marker where it is.
fn control(root: &Path, image: &str) -> Result<Outcome> {
    unpacked(root, image, |folder, layers| {
        let (marked, files) = marked(folder)?;
        Ok(if marked.is_empty() {
            Outcome::Fail(format!(
                "no marker in the {files} files of {} layers",
                layers.len()
            ))
        } else {
            Outcome::Pass(format!(
                "the marker is in {} of {files} files",
                marked.len()
            ))
        })
    })
}

/// Unpacks the image below `target/`, each layer into a folder of its own so that none hides a file of another, and
/// removes it after `then`. `then` gets the folder that holds all layers and nothing else, and the layers, lowest first.
fn unpacked(
    root: &Path,
    image: &str,
    then: impl FnOnce(&Path, &[PathBuf]) -> Result<Outcome>,
) -> Result<Outcome> {
    static RUNS: AtomicUsize = AtomicUsize::new(0);
    let run = RUNS.fetch_add(1, Ordering::Relaxed);
    let work = root.join(format!("target/image-check-{}-{run}", std::process::id()));
    let outcome = unpack(&work, image).and_then(|layers| then(&work.join("layers"), &layers));
    // It may not exist. A folder that stays costs disk and nothing else.
    drop(std::fs::remove_dir_all(&work));
    outcome
}

/// One image of the `manifest.json` that the engine saves.
#[derive(Deserialize)]
struct Saved {
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

fn unpack(work: &Path, image: &str) -> Result<Vec<PathBuf>> {
    // What an earlier run left under this name would be searched as part of the image.
    match std::fs::remove_dir_all(work) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            return Err(Error::Io(work.to_path_buf(), error));
        }
        _ => {}
    }
    let saved = work.join("saved");
    std::fs::create_dir_all(&saved).map_err(Error::io(&saved))?;
    let archive = work.join("image.tar");
    run(
        "docker",
        &["image", "save", "--output"],
        &[&archive, Path::new(image)],
    )?;
    run("tar", &["-xf"], &[&archive, Path::new("-C"), &saved])?;
    let path = saved.join("manifest.json");
    let manifest = std::fs::read(&path).map_err(Error::io(&path))?;
    let manifest: Vec<Saved> =
        serde_json::from_slice(&manifest).map_err(|e| Error::Json("manifest.json".into(), e))?;
    let [one] = &manifest[..] else {
        return Err(Error::Input(format!(
            "{} images were saved, not 1",
            manifest.len()
        )));
    };
    for layer in &one.layers {
        let mut parts = Path::new(layer).components();
        if parts.any(|part| matches!(part, Component::RootDir | Component::ParentDir)) {
            return Err(Error::Input(format!(
                "{layer} is not a path inside the saved image"
            )));
        }
    }
    let mut layers = Vec::new();
    for (number, layer) in one.layers.iter().enumerate() {
        let folder = work.join(format!("layers/{number:03}"));
        std::fs::create_dir_all(&folder).map_err(Error::io(&folder))?;
        // `tar` sees for itself whether the layer is compressed.
        run(
            "tar",
            &["-xf"],
            &[&saved.join(layer), Path::new("-C"), &folder],
        )?;
        // A layer may hold a file that its owner cannot read, and a folder that its owner cannot empty.
        run("chmod", &["-R", "u+rwX"], &[&folder])?;
        layers.push(folder);
    }
    let format = ["image", "inspect", "--format", "{{json .RootFS.Layers}}"];
    let reported = run("docker", &format, &[Path::new(image)])?;
    let reported: Vec<String> = serde_json::from_slice(&reported)
        .map_err(|e| Error::Json("docker image inspect".into(), e))?;
    all_unpacked(&layers, reported.len())?;
    Ok(layers)
}

/// Its standard output, if it succeeds.
fn run(program: &str, args: &[&str], paths: &[&Path]) -> Result<Vec<u8>> {
    let command = || format!("{program} {}", args.join(" "));
    let out = Command::new(program)
        .args(args)
        .args(paths)
        .output()
        .map_err(|error| Error::Command(command(), error.to_string()))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        let why = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        Err(Error::Command(command(), why))
    }
}

fn all_unpacked(layers: &[PathBuf], reported: usize) -> Result<()> {
    if layers.len() == reported {
        Ok(())
    } else {
        let unpacked = layers.len();
        Err(Error::Input(format!(
            "{unpacked} layers unpacked, the engine reports {reported}"
        )))
    }
}

/// Everything below `folder` that is not a folder, in order. No link is followed.
fn walk(folder: &Path) -> Result<Vec<(PathBuf, FileType)>> {
    let mut found = Vec::new();
    let mut folders = vec![folder.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).map_err(Error::io(&folder))? {
            let entry = entry.map_err(Error::io(&folder))?;
            let kind = entry.file_type().map_err(Error::io(&folder))?;
            if kind.is_dir() {
                folders.push(entry.path());
            } else {
                found.push((entry.path(), kind));
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found)
}

/// The path as a message names it: without the place of the build machine.
fn below(folder: &Path, path: &Path) -> String {
    path.strip_prefix(folder)
        .unwrap_or(path)
        .display()
        .to_string()
}

/// The regular files below `folder` that hold the marker, and how many regular files there are.
fn marked(folder: &Path) -> Result<(Vec<String>, usize)> {
    let (mut marked, mut files) = (Vec::new(), 0);
    for (path, kind) in walk(folder)? {
        if kind.is_file() {
            files += 1;
            if guard::has_marker(&std::fs::read(&path).map_err(Error::io(&path))?) {
                marked.push(below(folder, &path));
            }
        }
    }
    Ok((marked, files))
}

/// Every regular file below `folder`, no link followed. A file with the marker is a fault; so is no file at all.
fn search(folder: &Path) -> Result<Vec<String>> {
    let (marked, files) = marked(folder)?;
    let mut found: Vec<String> = marked
        .iter()
        .map(|path| format!("{path} holds the marker of a test build"))
        .collect();
    if files == 0 {
        found.push("there is no file to search".into());
    }
    Ok(found)
}

/// `layers` are the unpacked layers, each in a folder of its own, lowest first. `sums` is the text of `SHA256SUMS`.
fn image_faults(layers: &[PathBuf], sums: &str, programs: &[&str]) -> Result<Vec<String>> {
    let mut found = Vec::new();
    let mut present = Vec::new();
    for (number, layer) in layers.iter().enumerate() {
        for (path, kind) in walk(layer)? {
            if !kind.is_file() {
                continue;
            }
            let file = std::fs::read(&path).map_err(Error::io(&path))?;
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if !file.starts_with(b"\x7fELF") && !PROGRAMS.contains(&name) {
                continue;
            }
            let line = format!("{}  {name}", sha256::hex(&file));
            if sums.lines().any(|sum| sum == line) {
                present.push(name.to_owned());
            } else {
                let path = below(layer, &path);
                found.push(format!(
                    "layer {number}: {path} is not the {name} of {SUMS}"
                ));
            }
        }
    }
    for program in programs {
        if !present.iter().any(|name| name == program) {
            found.push(format!("no layer has the {program} of {SUMS}"));
        }
    }
    Ok(found)
}

/// The only lines with `push` that a workflow may have, as they stand.
#[cfg(test)]
const TRIGGERS: [&str; 3] = [
    "  push:",
    "    if: github.event_name == 'push'",
    "          XTASK_PUSH_BASE: ${{ github.event_name == 'push' && github.event.before || '' }}",
];

/// What no line may hold, `push` and the permissions apart. In lower case.
#[cfg(test)]
const SENDS: [&str; 11] = [
    "docker tag",
    "docker login",
    "login-action",
    "gh release",
    "gh api",
    "upload",
    "registry",
    "secrets.",
    "github.token",
    "write-all",
    ": write",
];

/// The lines that are no comment, with their numbers.
#[cfg(test)]
fn code(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let lines = text.lines().enumerate().map(|(at, line)| (at + 1, line));
    lines.filter(|(_, line)| !line.trim_start().starts_with('#'))
}

/// One workflow file, or one file under `deploy/`: why it could send something out.
// shortcut: it reads lines, not YAML, and no script outside `deploy/`; the token without write rights and the lack of
// secrets are the second wall.
#[cfg(test)]
fn leaves_ci(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    // The one permissions block: at the top, with `contents: read` and nothing else.
    let mut block: Option<(usize, Vec<&str>)> = None;
    let mut open = false;
    for (number, line) in code(text) {
        let mut fault = |rule: &str| found.push(format!("line {number}: {rule}"));
        let low = line
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        if low.contains("push") && !TRIGGERS.contains(&line.trim_end()) {
            fault("push");
        }
        for rule in SENDS.iter().filter(|rule| low.contains(**rule)) {
            fault(rule);
        }
        // A key may be quoted and may have spaces before its colon.
        let key = low.replace(['"', '\''], "").replace(" :", ":");
        if key.contains("uses:") {
            let used = key.strip_prefix("- ").unwrap_or(&key);
            let allowed = ["uses: actions/checkout@", "uses: actions/cache@"];
            if !allowed.iter().any(|action| used.starts_with(action)) {
                fault("uses");
            }
        }
        open &= line.is_empty() || line.starts_with(' ');
        if open && !low.is_empty() {
            if let Some((_, inside)) = &mut block {
                inside.push(line.trim());
            }
        } else if line.trim_end() == "permissions:" && block.is_none() {
            block = Some((number, Vec::new()));
            open = true;
        } else if low.contains("permissions") {
            fault("permissions");
        }
    }
    if let Some((number, inside)) = block
        && inside != ["contents: read"]
    {
        found.push(format!("line {number}: permissions"));
    }
    found
}

/// A workflow that names the vault's image checks it, and runs the positive control.
#[cfg(test)]
fn call_faults(text: &str) -> Vec<String> {
    if !code(text).any(|(_, line)| line.contains("deploy/vault")) {
        return Vec::new();
    }
    let calls: Vec<&str> = code(text)
        .filter_map(|(_, line)| line.split_once("cargo xtask image-check "))
        .map(|(_, args)| args.trim_start())
        .collect();
    let mut found = Vec::new();
    if !calls
        .iter()
        .any(|args| !args.is_empty() && !args.starts_with("--expect-marker"))
    {
        found.push("deploy/vault without `image-check <image id>`".into());
    }
    if !calls.iter().any(|args| args.starts_with("--expect-marker")) {
        found.push("deploy/vault without `image-check --expect-marker`".into());
    }
    found
}

/// Deliverables 4 and 5 over every workflow and every file under `deploy/` but `*.md`.
#[cfg(test)]
fn repository_faults(root: &Path) -> Result<Vec<String>> {
    let mut found = Vec::new();
    let mut workflows = 0;
    for (folder, workflow) in [(".github/workflows", true), ("deploy", false)] {
        let folder = root.join(folder);
        if !folder.exists() {
            continue;
        }
        for (path, kind) in walk(&folder)? {
            let name = below(root, &path);
            if !workflow && path.extension().is_some_and(|end| end == "md") {
                continue;
            }
            // A link would be a file that nothing here has read.
            if !kind.is_file() {
                found.push(format!("{name}: not a regular file"));
                continue;
            }
            let text = std::fs::read(&path).map_err(Error::io(&path))?;
            let text = String::from_utf8_lossy(&text);
            let mut faults = leaves_ci(&text);
            if workflow {
                workflows += 1;
                if !code(&text).any(|(_, line)| line.trim_end() == "permissions:") {
                    faults.push("no permissions block".into());
                }
                faults.extend(call_faults(&text));
            }
            found.extend(faults.iter().map(|why| format!("{name}: {why}")));
        }
    }
    if workflows == 0 {
        found.push("there is no workflow file".into());
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use super::*;

    const MARKED: &str = "inkfoldmail test-install: disposable keys, never real mail";

    /// A new folder under `target/`, removed when dropped.
    struct Folder(PathBuf);

    impl Folder {
        fn new(files: &[(&str, &str)]) -> Folder {
            static MADE: AtomicUsize = AtomicUsize::new(0);
            let number = MADE.fetch_add(1, Ordering::Relaxed);
            let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
                "../target/xtask-image-{}-{number}",
                std::process::id()
            ));
            std::fs::create_dir_all(&folder).unwrap();
            for (name, text) in files {
                let path = folder.join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            Folder(folder)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    #[test]
    fn a_release_folder_with_the_marker_in_any_file_fails() {
        let programs = [("vault-core", "\x7fELF core"), ("SHA256SUMS", "sums")];
        let clean = Folder::new(&[programs[0], programs[1], ("web/page.js", "clean")]);
        assert_eq!(search(&clean.0).unwrap(), [""; 0]);
        let text = format!("..{MARKED}..");
        let dirty = Folder::new(&[programs[0], programs[1], ("web/page.js", &text)]);
        assert_eq!(
            search(&dirty.0).unwrap(),
            ["web/page.js holds the marker of a test build"]
        );
    }

    #[test]
    fn a_search_that_reads_no_file_fails() {
        let empty = Folder::new(&[]);
        std::fs::create_dir(empty.0.join("sub")).unwrap();
        assert_eq!(search(&empty.0).unwrap(), ["there is no file to search"]);
        let target = Folder::new(&[("clean", "clean")]);
        let linked = Folder::new(&[]);
        std::os::unix::fs::symlink(target.0.join("clean"), linked.0.join("link")).unwrap();
        std::os::unix::fs::symlink(&target.0, linked.0.join("folder")).unwrap();
        assert_eq!(search(&linked.0).unwrap(), ["there is no file to search"]);
        assert!(search(&empty.0.join("absent")).is_err());
    }

    #[test]
    fn a_layer_that_was_not_unpacked_fails() {
        let layers = [PathBuf::from("000"), PathBuf::from("001")];
        assert!(all_unpacked(&layers, 2).is_ok());
        for reported in [3, 1] {
            let why = all_unpacked(&layers, reported).unwrap_err().to_string();
            assert_eq!(
                why,
                format!("2 layers unpacked, the engine reports {reported}")
            );
        }
    }

    #[test]
    fn a_program_that_fails_is_an_error() {
        let why = run("sh", &["-c", "echo why >&2; exit 3"], &[]).unwrap_err();
        assert_eq!(why.to_string(), "`sh -c echo why >&2; exit 3`: why");
        assert!(run("no-such-program", &[], &[]).is_err());
        assert_eq!(run("echo", &["a"], &[]).unwrap(), b"a\n");
    }

    const CORE: &str = "\x7fELF core";
    const AUTH: &str = "\x7fELF auth";
    const BOTH: [&str; 2] = ["vault-core", "vault-auth"];

    fn sums() -> String {
        let line = |name, file: &str| format!("{}  {name}\n", sha256::hex(file.as_bytes()));
        line("vault-core", CORE) + &line("vault-auth", AUTH)
    }

    /// Layers of made files, and what `image_faults` says of them.
    fn faults(layers: &[&[(&str, &str)]]) -> Vec<String> {
        let layers: Vec<Folder> = layers.iter().map(|files| Folder::new(files)).collect();
        let folders: Vec<PathBuf> = layers.iter().map(|layer| layer.0.clone()).collect();
        image_faults(&folders, &sums(), &BOTH).unwrap()
    }

    #[test]
    fn only_the_programs_of_the_release_pass() {
        let core = ("bin/vault-core", CORE);
        let auth = ("bin/vault-auth", AUTH);
        let other = ("etc/passwd", "not a program");
        assert_eq!(faults(&[&[core, other], &[auth]]), [""; 0]);
        let changed = "is not the vault-core of SHA256SUMS";
        // One byte.
        assert_eq!(
            faults(&[&[("bin/vault-core", "\x7fELF corf")], &[core, auth]]),
            [format!("layer 0: bin/vault-core {changed}")]
        );
        // Not an ELF file, under a program's name.
        assert_eq!(
            faults(&[&[core, auth], &[("x/vault-core", "#!/bin/sh")]]),
            [format!("layer 1: x/vault-core {changed}")]
        );
        assert_eq!(
            faults(&[&[core]]),
            ["no layer has the vault-auth of SHA256SUMS"]
        );
        assert_eq!(
            faults(&[&[core, auth, ("bin/sh", CORE)]]),
            ["layer 0: bin/sh is not the sh of SHA256SUMS"]
        );
        assert_eq!(
            faults(&[&[core, auth], &[("bin/vault-core", AUTH)]]),
            [format!("layer 1: bin/vault-core {changed}")]
        );
    }

    #[test]
    fn each_way_out_of_ci_is_refused() {
        let cases = [
            ("      - run: docker push inkfoldmail-test-install", "push"),
            ("docker compose PUSH", "push"),
            ("docker buildx build --push .", "push"),
            ("          push: true", "push"),
            ("  if: github.event_name == 'push'", "push"),
            ("push:", "push"),
            (
                "docker  tag inkfoldmail-test-install example.org/x",
                "docker tag",
            ),
            ("docker login example.org", "docker login"),
            ("x: some/login-action", "login-action"),
            ("gh release create v1", "gh release"),
            ("gh api repos/x/y", "gh api"),
            ("curl --upload-file image.tar example.org", "upload"),
            ("--output type=registry", "registry"),
            ("TOKEN: ${{ SECRETS.TOKEN }}", "secrets."),
            ("TOKEN: ${{ github.token }}", "github.token"),
            ("grant write-all", "write-all"),
            ("  packages: write", ": write"),
            ("    permissions:", "permissions"),
            ("permissions: read-all", "permissions"),
            (
                "permissions:\n  contents: read\n\n  id-token: none",
                "permissions",
            ),
            ("permissions:\n  packages: read", "permissions"),
            (
                "permissions:\n  contents: read\npermissions:\n  contents: read",
                "permissions",
            ),
            ("      - uses: actions/setup-node@abc", "uses"),
            ("      - { uses: actions/checkout@abc }", "uses"),
            ("      - 'uses': x/y@v1", "uses"),
            ("      - \"uses\": x/y@v1", "uses"),
            ("      - uses : x/y@v1", "uses"),
            ("        uses: actions/cache-extra@abc", "uses"),
        ];
        for (text, rule) in cases {
            let found = leaves_ci(text);
            assert_eq!(found.len(), 1, "{text:?}: {found:?}");
            assert!(
                found[0].ends_with(&format!(": {rule}")),
                "{text:?}: {found:?}"
            );
        }
        let action = leaves_ci("      - uses: actions/upload-artifact@abc");
        assert_eq!(action, ["line 1: upload", "line 1: uses"]);
    }

    #[test]
    fn what_ci_does_today_passes_and_comments_are_not_read() {
        assert_eq!(
            leaves_ci(include_str!("../../.github/workflows/ci.yml")),
            [""; 0]
        );
        assert_eq!(
            leaves_ci("  # docker push x, secrets.X\n# permissions:"),
            [""; 0]
        );
    }

    #[test]
    fn a_workflow_that_builds_the_vaults_image_must_check_it() {
        let build = "run: |\n  docker build deploy/vault\n";
        let plain = "  cargo xtask image-check \"$id\" out vault-core\n";
        let control = "  cargo xtask image-check --expect-marker \"$test\"\n";
        assert_eq!(call_faults(&format!("{build}{plain}{control}")), [""; 0]);
        assert_eq!(call_faults("docker build ."), [""; 0]);
        assert_eq!(
            call_faults(&format!("{build}{control}  # {plain}")),
            ["deploy/vault without `image-check <image id>`"]
        );
        assert_eq!(
            call_faults(&format!("{build}{plain}  # {control}")),
            ["deploy/vault without `image-check --expect-marker`"]
        );
        assert_eq!(call_faults(build).len(), 2);
        // Nothing after the command is not an image id.
        assert_eq!(
            call_faults(&format!("{build}  cargo xtask image-check \n{control}")),
            ["deploy/vault without `image-check <image id>`"]
        );
    }

    /// The test of deliverables 4 and 5 over this repository.
    #[test]
    fn nothing_leaves_ci() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        assert_eq!(repository_faults(&root).unwrap(), [""; 0]);
    }

    #[test]
    fn every_workflow_and_every_file_under_deploy_is_read() {
        let top = ".github/workflows/a.yml";
        let good = "permissions:\n  contents: read\njobs:\n";
        let faults = |files: &[(&str, &str)]| repository_faults(&Folder::new(files).0).unwrap();
        assert_eq!(faults(&[(top, good)]), [""; 0]);
        assert_eq!(
            faults(&[(top, good), ("deploy/README.md", "docker push x")]),
            [""; 0]
        );
        assert_eq!(faults(&[]), ["there is no workflow file"]);
        assert_eq!(
            faults(&[("deploy/x.sh", "true")]),
            ["there is no workflow file"]
        );
        assert_eq!(
            faults(&[(top, "jobs:\n")]),
            [".github/workflows/a.yml: no permissions block"]
        );
        assert_eq!(
            faults(&[
                (top, good),
                (".github/workflows/b.yaml", &format!("{good}docker push x"))
            ]),
            [".github/workflows/b.yaml: line 4: push"]
        );
        assert_eq!(
            faults(&[(top, good), ("deploy/vault/x.sh", "set -e\ndocker push x")]),
            ["deploy/vault/x.sh: line 2: push"]
        );
        assert_eq!(faults(&[(top, &format!("{good}deploy/vault"))]).len(), 2);
        // Only below `deploy/` is a `.md` file a text for people.
        assert_eq!(
            faults(&[(top, good), (".github/workflows/b.md", "docker push x")]).len(),
            2
        );
        let linked = Folder::new(&[(top, good)]);
        std::fs::create_dir(linked.0.join("deploy")).unwrap();
        std::os::unix::fs::symlink("../x", linked.0.join("deploy/x.sh")).unwrap();
        assert_eq!(
            repository_faults(&linked.0).unwrap(),
            ["deploy/x.sh: not a regular file"]
        );
    }

    /// An image from nothing, one layer for each list of files, under a made-up name. Removed when dropped.
    struct Image {
        name: String,
        id: String,
    }

    impl Image {
        fn new(layers: &[&[(&str, &str)]]) -> Image {
            let context = Folder::new(&[]);
            let mut text = String::from("FROM scratch\n");
            for (number, files) in layers.iter().enumerate() {
                for (name, content) in *files {
                    let path = context.0.join(format!("{number}/{name}"));
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::fs::write(path, content).unwrap();
                }
                writeln!(text, "COPY {number}/ /").unwrap();
            }
            std::fs::write(context.0.join("Dockerfile"), text).unwrap();
            let name = context.0.file_name().unwrap().to_str().unwrap().to_owned();
            let id = run(
                "docker",
                &["build", "--quiet", "--tag", &name],
                &[&context.0],
            )
            .unwrap();
            let id = String::from_utf8(id).unwrap().trim().to_owned();
            Image { name, id }
        }
    }

    impl Drop for Image {
        fn drop(&mut self) {
            drop(run("docker", &["image", "rm", &self.name], &[]));
        }
    }

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
    }

    /// Tests 1 and 2: the same two layers, but for what the lower one holds. The upper one hides it.
    fn hidden(lower: &str) -> Image {
        let lower = [("bin/vault-core", CORE), ("data/file", lower)];
        Image::new(&[&lower, &[("data/file", "clean"), ("bin/vault-auth", AUTH)]])
    }

    fn checked(image: &Image) -> Outcome {
        let release = Folder::new(&[("SHA256SUMS", &sums())]);
        image_check(&root(), &image.id, &release.0, &BOTH)
    }

    #[test]
    #[ignore = "needs a container engine; the job image-check runs it"]
    fn a_marker_in_a_hidden_lower_layer_fails() {
        let why = "000/data/file holds the marker of a test build";
        assert_eq!(checked(&hidden(MARKED)), Outcome::Fail(why.into()));
    }

    #[test]
    #[ignore = "needs a container engine; the job image-check runs it"]
    fn the_same_image_with_a_clean_lower_layer_passes() {
        let passed = "2 layers, no marker, vault-core, vault-auth";
        assert_eq!(checked(&hidden("tidy")), Outcome::Pass(passed.into()));
    }

    #[test]
    #[ignore = "needs a container engine; the job image-check runs it"]
    fn an_image_with_a_program_of_another_build_fails() {
        let core = ("bin/vault-core", CORE);
        let auth = ("bin/vault-auth", AUTH);
        for files in [
            &[("bin/vault-core", "\x7fELF corf"), auth][..],
            &[core],
            &[core, auth, ("bin/sh", CORE)],
            &[("bin/vault-core", AUTH), auth],
        ] {
            let outcome = checked(&Image::new(&[files]));
            assert!(matches!(outcome, Outcome::Fail(_)), "{files:?}: {outcome}");
        }
    }

    #[test]
    #[ignore = "needs a container engine; the job image-check runs it"]
    fn the_positive_control_finds_the_marker_and_only_then_passes() {
        let marked = expect_marker(&root(), &hidden(MARKED).id);
        assert_eq!(
            marked,
            Outcome::Pass("the marker is in 1 of 4 files".into())
        );
        let clean = expect_marker(&root(), &hidden("tidy").id);
        let why = "no marker in the 4 files of 2 layers";
        assert_eq!(clean, Outcome::Fail(why.into()));
        let absent = expect_marker(&root(), "sha256:0000");
        assert!(matches!(absent, Outcome::Fail(_)), "{absent}");
    }
}
