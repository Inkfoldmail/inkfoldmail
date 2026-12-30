//! What the checks need from `cargo metadata` and `cargo nextest list`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::error::{Error, Result};

#[derive(Deserialize)]
pub struct Metadata {
    /// The first-party crates: `--no-deps` leaves every other package out.
    pub packages: Vec<Package>,
}

#[derive(Deserialize)]
pub struct Package {
    pub name: String,
    pub dependencies: Vec<Dependency>,
    pub manifest_path: PathBuf,
    #[cfg(test)]
    pub publish: Option<Vec<String>>,
    pub targets: Vec<Target>,
    /// The package's own features, each with what it turns on.
    #[cfg(test)]
    pub features: BTreeMap<String, Vec<String>>,
}

/// A dependency as declared, so optional and target-specific ones are here too.
#[derive(Deserialize)]
pub struct Dependency {
    /// The crate's real name, also when the manifest renames it.
    pub name: String,
    /// `None` for a path dependency.
    pub source: Option<String>,
    /// The folder of a path dependency.
    pub path: Option<PathBuf>,
    /// `None` for a normal dependency, else `dev` or `build`.
    pub kind: Option<String>,
    /// The features that the manifest turns on in it.
    #[cfg(test)]
    pub features: Vec<String>,
}

#[derive(Deserialize)]
pub struct Target {
    pub kind: Vec<String>,
    pub src_path: PathBuf,
}

pub fn metadata(root: &Path) -> Result<Metadata> {
    json(root, &["metadata", "--format-version", "1", "--no-deps"])
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct TestList {
    rust_suites: BTreeMap<String, Suite>,
}

#[derive(Deserialize)]
struct Suite {
    testcases: BTreeMap<String, TestCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct TestCase {
    ignored: bool,
    filter_match: FilterMatch,
}

#[derive(Deserialize)]
struct FilterMatch {
    /// `matches`, or `mismatch` for a test that the configuration of nextest leaves out.
    status: String,
}

/// The full names of the tests that `cargo nextest run` would run, without the ignored ones.
pub fn running_tests(root: &Path) -> Result<Vec<String>> {
    let args = [
        "nextest",
        "list",
        "--workspace",
        "--all-features",
        "--message-format",
        "json",
    ];
    let list: TestList = json(root, &args)?;
    let cases = list
        .rust_suites
        .into_values()
        .flat_map(|suite| suite.testcases);
    Ok(cases
        .filter(|(_, case)| !case.ignored && case.filter_match.status == "matches")
        .map(|(name, _)| name)
        .collect())
}

fn json<T: DeserializeOwned>(root: &Path, args: &[&str]) -> Result<T> {
    let command = format!("cargo {}", args.join(" "));
    let out = Command::new("cargo")
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| Error::Command(command.clone(), e.to_string()))?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr).into_owned();
        return Err(Error::Command(command, why));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| Error::Json(command, e))
}
