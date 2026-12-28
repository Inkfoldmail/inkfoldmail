//! What the checks need from `git`: the tracked files, and what a branch changed.

use std::path::Path;
use std::process::Command;

use crate::error::{Error, Result};

/// What the current branch changed since it left its base, as far as git tracks it.
pub struct Change {
    /// The commit where the branch left its base.
    pub base: String,
    /// The base as a person knows it.
    pub against: String,
    pub branch: String,
    pub files: Vec<File>,
}

pub struct File {
    pub path: String,
    pub deleted: bool,
}

/// Standard output of a git command that has to succeed.
pub fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let command = format!("git {}", args.join(" "));
    let out = Command::new("git").args(args).current_dir(root).output();
    let out = out.map_err(|error| Error::Command(command.clone(), error.to_string()))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        let why = String::from_utf8_lossy(&out.stderr).into_owned();
        Err(Error::Command(command, why))
    }
}

fn text(bytes: Vec<u8>) -> Result<String> {
    String::from_utf8(bytes)
        .map_err(|_| Error::Input("git printed a name that is not UTF-8".into()))
}

/// The answer to a question that git may answer with nothing.
fn ask(root: &Path, args: &[&str]) -> Option<String> {
    let answer = text(git(root, args).ok()?).ok()?.trim().to_owned();
    (!answer.is_empty()).then_some(answer)
}

/// Fails when `root` is not the top of a repository: git would answer for the one around it.
fn check_root(root: &Path) -> Result<()> {
    match text(git(root, &["rev-parse", "--show-prefix"])?)?.trim() {
        "" => Ok(()),
        _ => Err(Error::Input(format!(
            "{} is not the top of a git repository",
            root.display()
        ))),
    }
}

/// `git ls-files -z` with `args`, one entry per item.
pub fn files(root: &Path, args: &[&str]) -> Result<Vec<String>> {
    check_root(root)?;
    let list = text(git(root, &[&["ls-files", "-z"], args].concat())?)?;
    Ok(list.split_terminator('\0').map(String::from).collect())
}

/// GitHub leaves its variables empty where they do not apply.
fn variable(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// The branch that `branch` goes to, if that is written down somewhere. Never a guess.
fn target(root: &Path, branch: &str) -> Option<String> {
    let setting = |key: &str| ask(root, &["config", &format!("branch.{branch}.{key}")]);
    // GitHub sets the first for a pull request; `gh` reads the second as the base of a new one.
    let opened = variable("GITHUB_BASE_REF").or_else(|| setting("gh-merge-base"));
    if let Some(name) = opened {
        return Some(format!("origin/{name}"));
    }
    // A pushed branch usually tracks its own copy, and compared with that it has changed nothing.
    if setting("merge")? == format!("refs/heads/{branch}") {
        return None;
    }
    let upstream = format!("{branch}@{{upstream}}");
    ask(root, &["rev-parse", "--abbrev-ref", &upstream])
}

pub fn change(root: &Path) -> Result<Change> {
    check_root(root)?;
    let branch = variable("GITHUB_HEAD_REF").or_else(|| ask(root, &["branch", "--show-current"]));
    let Some(branch) = branch else {
        return Err(Error::NoBase("no branch is checked out".into()));
    };
    let Some(against) = target(root, &branch) else {
        return Err(Error::NoBase(format!(
            "the base of {branch} is not known: xtask/README.md says how to name it"
        )));
    };
    if against == format!("origin/{branch}") {
        return Err(Error::NoBase(format!("{branch} names itself as its base")));
    }
    let Some(base) = ask(root, &["merge-base", &against, "HEAD"]) else {
        return Err(Error::NoBase(format!(
            "{against} and HEAD have no common commit here"
        )));
    };
    // The working tree, so that a change is judged before it is committed too.
    let list = text(git(
        root,
        &["diff", "--name-status", "--no-renames", "-z", &base, "--"],
    )?)?;
    let words: Vec<&str> = list.split_terminator('\0').collect();
    let files = words.as_chunks().0.iter().map(|[status, path]| File {
        deleted: *status == "D",
        path: (*path).into(),
    });
    let files = files.collect();
    Ok(Change {
        base,
        against,
        branch,
        files,
    })
}

impl Change {
    /// For the summary: what was compared with what.
    pub fn describe(&self) -> String {
        let base = &self.base[..12.min(self.base.len())];
        format!(
            "{} paths changed since {base} ({})",
            self.files.len(),
            self.against
        )
    }
}
