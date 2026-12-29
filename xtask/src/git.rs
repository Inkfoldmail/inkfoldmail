//! What the checks need from `git`: the tracked files, and what a branch changed.

use std::collections::BTreeMap;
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

/// The commit that `main` was on before the push that this run is for. `ci.yml` gives it.
const PUSH: &str = "XTASK_PUSH_BASE";

/// `before`, if it can be the base of what was pushed.
fn pushed_from(root: &Path, before: &str) -> Result<String> {
    let no = |why: &str| Err(Error::NoBase(format!("{PUSH} {before} {why}")));
    // The value comes from outside, so git sees it only in this form. GitHub gives zeros for a new branch.
    let is_id = before.len() == 40 && before.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_id || before.bytes().all(|b| b == b'0') {
        return no("is not the id of a commit");
    }
    check_root(root)?;
    if ask(root, &["cat-file", "-t", before]).as_deref() != Some("commit") {
        return no("is not in this clone");
    }
    if git(root, &["merge-base", "--is-ancestor", before, "HEAD"]).is_err() {
        return no("is not an ancestor of HEAD: was this a force push?");
    }
    Ok(before.into())
}

pub fn change(root: &Path) -> Result<Change> {
    let pushed = match variable(PUSH) {
        Some(before) if variable("GITHUB_BASE_REF").is_none() => Some(pushed_from(root, &before)?),
        _ => None,
    };
    check_root(root)?;
    let branch = variable("GITHUB_HEAD_REF").or_else(|| ask(root, &["branch", "--show-current"]));
    let Some(branch) = branch else {
        return Err(Error::NoBase("no branch is checked out".into()));
    };
    let checked = pushed.is_some();
    let (base, against) = match pushed {
        Some(before) => (before, format!("{branch} before the push")),
        None => left_base(root, &branch)?,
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
    let change = Change {
        files: files.collect(),
        base,
        against,
        branch,
    };
    // Against a base that was only looked up, this may mean that it is the wrong one.
    if change.files.is_empty() && !checked {
        let why = format!("nothing changed since {}", change.since());
        return Err(Error::NoBase(why));
    }
    Ok(change)
}

/// The commit where `branch` left its base, and the base.
fn left_base(root: &Path, branch: &str) -> Result<(String, String)> {
    let Some(against) = target(root, branch) else {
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
    Ok((base, against))
}

/// The lines that the working tree adds to each file in `folder` since `base`, by number from 1. A file
/// that only got another name adds none.
pub fn added_lines(root: &Path, base: &str, folder: &str) -> Result<BTreeMap<String, Vec<usize>>> {
    let prefixes = ["--src-prefix=a/", "--dst-prefix=b/"];
    let plain = ["--no-ext-diff", "--no-textconv", "--no-color"];
    let how = [
        "diff",
        "--unified=0",
        "--inter-hunk-context=0",
        "--find-renames",
    ];
    let args = [&how[..], &prefixes, &plain, &[base, "--", folder]].concat();
    let diff = String::from_utf8_lossy(&git(root, &args)?).into_owned();
    let mut found: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut path = None;
    // Inside a hunk every line starts with `+`, `-` or `\`, and an added `++ b/x` looks like a header.
    let mut header = false;
    for line in diff.lines() {
        if line.starts_with("diff --git ") {
            (header, path) = (true, None);
        } else if let (true, Some(name)) = (header, line.strip_prefix("+++ b/")) {
            path = Some(name.trim_end_matches('\t').to_owned());
        } else if let Some(hunk) = line.strip_prefix("@@ ") {
            header = false;
            // Git quotes an unusual name, which is no request's.
            let Some(path) = &path else { continue };
            // `-<line>,<count> +<line>,<count> @@`, without `,<count>` for one line.
            let new = hunk.split(' ').nth(1).unwrap_or_default();
            let new = new.trim_start_matches('+');
            let (start, count) = new.split_once(',').unwrap_or((new, "1"));
            let (Ok(start), Ok(count)) = (start.parse::<usize>(), count.parse::<usize>()) else {
                return Err(Error::Input(format!("git diff printed `{line}`")));
            };
            let lines = found.entry(path.clone()).or_default();
            lines.extend(start..start + count);
        }
    }
    Ok(found)
}

impl Change {
    /// For the summary: what was compared with what.
    pub fn describe(&self) -> String {
        format!("{} paths changed since {}", self.files.len(), self.since())
    }

    fn since(&self) -> String {
        let base = &self.base[..12.min(self.base.len())];
        format!("{base} ({})", self.against)
    }
}
