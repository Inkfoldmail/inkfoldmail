//! `check-layers`: the allow-matrix of spec B4 and the names of SCR-038, kept in `xtask/layers.txt`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::cargo::Package;
use crate::deletion::module_files;
use crate::error::{Error, Result};
use crate::git;
use crate::rust::{self, Module};

pub const FILE: &str = "xtask/layers.txt";

/// How cargo names crates.io as the source of a dependency.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// The one function that may hand out a sealed type.
const MAKER: &str = "made_by_vault_core";

#[derive(Default)]
pub struct Layers<'a> {
    allow: BTreeMap<&'a str, BTreeSet<&'a str>>,
    dev_allow: BTreeMap<&'a str, BTreeSet<&'a str>>,
    dev_only: BTreeSet<&'a str>,
    never: Vec<(&'a str, &'a str)>,
    /// The defining crate and the word, with the other crates that may name it.
    names: BTreeMap<(&'a str, &'a str), BTreeSet<&'a str>>,
    sealed: BTreeMap<&'a str, BTreeSet<&'a str>>,
}

/// A file of product code.
pub struct Source {
    pub package: String,
    pub path: String,
    pub text: String,
}

impl<'a> Layers<'a> {
    pub fn parse(text: &'a str) -> Result<Self> {
        let mut layers = Self::default();
        for (index, line) in text.lines().enumerate() {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words[..] {
                [] => {}
                [first, ..] if first.starts_with('#') => {}
                // The words of a comment at the end of a line would be allowed as crates.
                _ if words.iter().any(|word| word.starts_with('#')) => {
                    let why = "a comment needs a line of its own".into();
                    return Err(Error::Line(FILE, index + 1, why));
                }
                ["allow", name, ref dependencies @ ..] if !dependencies.is_empty() => {
                    layers.allow.entry(name).or_default().extend(dependencies);
                }
                ["dev-allow", name, ref dependencies @ ..] if !dependencies.is_empty() => {
                    let allowed = layers.dev_allow.entry(name).or_default();
                    allowed.extend(dependencies);
                }
                ["dev-only", name] => {
                    layers.dev_only.insert(name);
                }
                ["never", name, target] => layers.never.push((name, target)),
                ["names", name, word, ref others @ ..] if !others.is_empty() => {
                    layers.names.entry((name, word)).or_default().extend(others);
                }
                ["sealed", name, ref types @ ..] if !types.is_empty() => {
                    layers.sealed.entry(name).or_default().extend(types);
                }
                _ => {
                    return Err(Error::Line(
                        FILE,
                        index + 1,
                        format!("cannot read `{line}`"),
                    ));
                }
            }
        }
        Ok(layers)
    }

    /// Every way in which `packages`, the first-party crates, break the matrix.
    pub fn violations(&self, packages: &[Package]) -> Vec<String> {
        let first_party: BTreeMap<&str, Option<&Path>> = packages
            .iter()
            .map(|p| (p.name.as_str(), p.manifest_path.parent()))
            .collect();
        let mut found = Vec::new();

        // A misspelt crate name would otherwise be a rule that silently never applies.
        let never = self.never.iter().flat_map(|(name, target)| [name, target]);
        let names = self.names.iter();
        let names = names.flat_map(|((name, _), others)| others.iter().chain([name]));
        for name in (self.allow.keys().chain(self.dev_allow.keys()))
            .chain(&self.dev_only)
            .chain(never)
            .chain(names)
            .chain(self.sealed.keys())
        {
            if !first_party.contains_key(name) {
                found.push(format!(
                    "{FILE} names {name}, which is not a crate of this workspace"
                ));
            }
        }

        for package in packages {
            let name = package.name.as_str();
            for dependency in &package.dependencies {
                let on = dependency.name.as_str();
                let is_in = |lines: &BTreeMap<_, BTreeSet<_>>| {
                    lines.get(name).is_some_and(|allowed| allowed.contains(on))
                };
                let dev_only = self.dev_only.contains(on);
                if dev_only || (is_in(&self.dev_allow) && !is_in(&self.allow)) {
                    if dependency.kind.as_deref() != Some("dev") {
                        found.push(format!("{name} may use {on} as a dev-dependency only"));
                    }
                } else if !is_in(&self.allow) {
                    found.push(format!("{name} may not depend on {on}"));
                }
                let source = dependency.source.as_deref();
                if let Some(folder) = first_party.get(on) {
                    if source.is_some() {
                        found.push(format!(
                            "{name} takes {on} from a registry, not from this workspace"
                        ));
                    } else if dependency.path.is_none() || dependency.path.as_deref() != *folder {
                        let path = dependency.path.as_deref().unwrap_or(Path::new("no path"));
                        found.push(format!(
                            "{name} takes {on} from {}, which is not the crate of this workspace",
                            path.display()
                        ));
                    }
                } else if source != Some(CRATES_IO) {
                    let source = source.unwrap_or("a path");
                    found.push(format!(
                        "{name} takes {on} from {source}, not from crates.io"
                    ));
                }
            }
        }

        for (name, target) in &self.never {
            if let Some(chain) = chain(packages, name, target) {
                found.push(format!(
                    "{name} must never reach {target}: {}",
                    chain.join(" -> ")
                ));
            }
        }
        found
    }

    /// Whether a statement needs the source files.
    pub fn reads_sources(&self) -> bool {
        !self.names.is_empty() || !self.sealed.is_empty()
    }

    /// Every way in which `sources`, the product code of all crates, break `names` and `sealed`.
    pub fn name_violations(&self, sources: &[Source]) -> Vec<String> {
        let sources: Vec<(&Source, Vec<&str>)> = sources
            .iter()
            .map(|source| (source, rust::product(&rust::tokens(&source.text))))
            .collect();
        let defines = |package: &str, word: &str, keywords: &[&str]| {
            let mut own = sources.iter().filter(|(s, _)| s.package == package);
            own.any(|(_, tokens)| {
                tokens
                    .windows(2)
                    .any(|w| w[1] == word && keywords.contains(&w[0]))
                    || (keywords.contains(&"macro_rules"))
                        && tokens.windows(3).any(|w| w == ["macro_rules", "!", word])
            })
        };
        let mut found = Vec::new();
        // A renamed word would otherwise be a rule that silently never applies.
        for ((owner, word), others) in &self.names {
            let keywords = [
                "struct",
                "enum",
                "union",
                "trait",
                "type",
                "fn",
                "const",
                "static",
                "mod",
                "macro_rules",
            ];
            if !defines(owner, word, &keywords) {
                found.push(format!(
                    "{FILE} names {word}, which {owner} does not define"
                ));
            }
            for (source, tokens) in &sources {
                let package = source.package.as_str();
                if package != *owner && !others.contains(package) && tokens.contains(word) {
                    found.push(format!("{}: {package} may not name {word}", source.path));
                }
            }
        }
        for (owner, types) in &self.sealed {
            for word in types
                .iter()
                .filter(|word| !defines(owner, word, &["struct"]))
            {
                found.push(format!(
                    "{FILE} seals {word}, which is no struct of {owner}"
                ));
            }
            for (source, tokens) in sources.iter().filter(|(s, _)| s.package == *owner) {
                let ways = handed_out(tokens, types);
                found.extend(ways.iter().map(|way| format!("{}: {way}", source.path)));
            }
        }
        found
    }
}

/// Every place in the product code `tokens` of the defining crate where one of the sealed `types` stands
/// and may not, or where `Self` does in its `impl`.
fn handed_out(tokens: &[&str], types: &BTreeSet<&str>) -> BTreeSet<String> {
    let mut found = said_anywhere(tokens);
    let mut attributes: Vec<&[&str]> = Vec::new();
    let sealed = |tokens: &[&str]| -> Vec<String> {
        let named = tokens.iter().filter(|token| types.contains(*token));
        named.map(ToString::to_string).collect()
    };
    let mut at = 0;
    while at < tokens.len() {
        let rest = &tokens[at..];
        let before = at.checked_sub(1).map_or("", |before| tokens[before]);
        if let Some(length) = rust::macro_length(rest) {
            // What a macro makes of it is not known here.
            let named = sealed(&rest[..length]).into_iter();
            found.extend(named.map(|name| format!("{name} is sealed and stands in a macro")));
            at += length;
            continue;
        }
        match *rest {
            ["#", "[", ..] => {
                let attribute = rust::group(&rest[1..]);
                let named = sealed(attribute).into_iter();
                found.extend(
                    named.map(|name| format!("{name} is sealed and stands in an attribute")),
                );
                attributes.push(attribute);
                at += attribute.len() + 2;
            }
            // `use<T>` in a type is no import.
            ["use", next, ..] if next != "<" => {
                let end = rest
                    .iter()
                    .position(|token| *token == ";")
                    .unwrap_or(rest.len());
                for (index, name) in rest[..end].iter().enumerate() {
                    let next = rest.get(index + 1);
                    let plain = next.is_none_or(|next| [";", ",", "}"].contains(next));
                    if types.contains(name) && !(before == "pub" && plain) {
                        found.insert(format!(
                            "{name} is sealed and may only stand in a plain `pub use`"
                        ));
                    }
                }
                // `derive(Debug)` would then be another derive.
                if rest[..end].windows(2).any(|w| w == ["as", "Debug"]) {
                    found.insert("another name becomes Debug in a crate with sealed types".into());
                }
                at += end;
            }
            ["struct", name, ..] if types.contains(name) => {
                let mut derives = attributes.iter().filter(|a| a.contains(&"derive"));
                if derives.any(|a| *a != ["derive", "(", "Debug", ")"]) {
                    found.insert(format!("{name} is sealed and may derive Debug only"));
                }
                let body = rest.get(2).filter(|open| **open == "{");
                if body.is_none() || rust::group(&rest[2..]).contains(&"pub") {
                    found.insert(format!(
                        "{name} is sealed and needs a body in braces without a `pub` field"
                    ));
                }
                at += 1;
            }
            [name, ..] if types.contains(name) => {
                if ["impl", "for"].contains(&before) {
                    let head = tokens[..at].iter().rposition(|token| *token == "impl");
                    let block = &tokens[head.unwrap_or(at)..block_end(tokens, at)];
                    // The macro could write the type of a function with it.
                    let given = |at| {
                        let length = rust::macro_length(&block[at..]);
                        length.is_some_and(|length| block[at..at + length].contains(&"Self"))
                    };
                    if (0..block.len()).any(given) {
                        found.insert(format!(
                            "`Self` stands in a macro call in an impl of {name}, which is sealed"
                        ));
                    }
                    if self_escapes(block) {
                        found.insert(format!(
                            "`Self` in an impl of {name}, which is sealed, stands outside {MAKER}"
                        ));
                    }
                } else {
                    found.insert(format!(
                        "{name} is sealed and may not stand after `{before}`"
                    ));
                }
            }
            [";" | "{" | "}", ..] => attributes.clear(),
            _ => {}
        }
        at += 1;
    }
    found
}

/// What no product code of a crate with sealed types may say, wherever it stands.
fn said_anywhere(tokens: &[&str]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    // Whoever calls the maker can hide what it gives behind a trait, a generic type or a closure.
    if (0..tokens.len()).any(|at| tokens[at] == MAKER && (at == 0 || tokens[at - 1] != "fn")) {
        found.insert(format!(
            "{MAKER} may only stand after `fn` in a crate with sealed types"
        ));
    }
    if tokens.windows(2).any(|w| w == ["derive", "as"]) {
        found.insert("derive gets another name in a crate with sealed types".into());
    }
    // In the `impl` of a sealed type it would be that type.
    if (0..tokens.len()).any(|at| match tokens[at..] {
        ["macro_rules", "!", _, ..] => rust::group(&tokens[at + 3..]).contains(&"Self"),
        _ => false,
    }) {
        found.insert("`Self` stands in a `macro_rules!` of a crate with sealed types".into());
    }
    found
}

/// Whether the `impl` in `block` says `Self` outside the maker, but for a call: `Self::Name` can be the type
/// itself.
fn self_escapes(block: &[&str]) -> bool {
    let mut at = 0;
    while at < block.len() {
        match block[at..] {
            ["fn", MAKER, ..] => at = block_end(block, at),
            ["Self", ":", ":", _, "(", ..] => at += 4,
            ["Self", ..] => return true,
            _ => at += 1,
        }
    }
    false
}

/// Where the item at `at` ends, by its braces or a `;`. Braces before a `>` or a `,` are a value in a type.
fn block_end(tokens: &[&str], mut at: usize) -> usize {
    while at < tokens.len() {
        let brace = tokens[at] == "{";
        let end = tokens[at] == ";";
        at += match tokens[at] {
            "(" | "[" | "{" => rust::group(&tokens[at..]).len() + 2,
            _ => 1,
        };
        if end || (brace && !matches!(tokens.get(at), Some(&("," | ">")))) {
            break;
        }
    }
    at.min(tokens.len())
}

/// The folder of each crate, from the root of the repository.
struct Folders<'a>(Vec<(&'a str, PathBuf)>);

impl<'a> Folders<'a> {
    fn of(root: &Path, packages: &'a [Package]) -> Result<Self> {
        let real = root.canonicalize().map_err(Error::io(root))?;
        let mut folders = Vec::new();
        for package in packages {
            let folder = package.manifest_path.parent().unwrap_or(root);
            let folder = folder.canonicalize().map_err(Error::io(folder))?;
            let folder = folder
                .strip_prefix(&real)
                .map_err(|_| Error::Input(format!("{} is outside the repository", package.name)))?;
            folders.push((package.name.as_str(), folder.to_owned()));
        }
        Ok(Self(folders))
    }

    /// The crate of the file at `path`, and the path inside it. A fuzz crate is no package of this
    /// workspace, and belongs to the crate around it.
    fn owner<'p>(&self, path: &'p str) -> Option<(&'a str, &'p str)> {
        let path = Path::new(path);
        let around = self.0.iter().filter(|(_, folder)| path.starts_with(folder));
        let (name, folder) = around.max_by_key(|(_, folder)| folder.components().count())?;
        Some((name, path.strip_prefix(folder).ok()?.to_str()?))
    }

    fn same(&self, a: &str, b: &str) -> bool {
        self.owner(a).map(|(name, _)| name) == self.owner(b).map(|(name, _)| name)
    }

    /// Whether a line for tests may take the file at `path` out of the product. The targets of a fuzz crate
    /// are in no list of Cargo's; those of `src/` are.
    fn may_be_a_test(&self, path: &str) -> bool {
        self.owner(path).is_some_and(|(_, inside)| {
            ["tests/", "src/"]
                .iter()
                .any(|folder| inside.starts_with(folder))
        })
    }
}

/// The product code of `packages` that git tracks, and every reason why that may not be all of it.
pub fn product_sources(root: &Path, packages: &[Package]) -> Result<(Vec<Source>, Vec<String>)> {
    let folders = Folders::of(root, packages)?;
    let mut files = BTreeMap::new();
    for path in git::files(root, &["--", "*.rs"])? {
        if folders.owner(&path).is_some() && root.join(&path).is_file() {
            let file = File::read(root, &path)?;
            files.insert(path, file);
        }
    }
    // Product code wins: what a product file names as a module is product code, wherever it lies.
    let tests = only_tests(root, &folders, &files);
    let mut open: Vec<String> = files.keys().cloned().collect();
    open.retain(|path| !tests.contains(path));
    let mut product = BTreeSet::new();
    let mut doubts = Vec::new();
    // Cargo builds a target wherever its manifest puts it.
    let real = root.canonicalize().map_err(Error::io(root))?;
    for package in packages {
        for target in &package.targets {
            if target.kind == ["test"] {
                continue;
            }
            let path = target
                .src_path
                .strip_prefix(&real)
                .unwrap_or(&target.src_path);
            let path = without_dots(path);
            if folders
                .owner(&path)
                .is_some_and(|(name, _)| name == package.name)
            {
                open.push(path);
            } else {
                doubts.push(format!(
                    "{} has a target outside its folder: {path}",
                    package.name
                ));
            }
        }
    }
    // The compiler would find a file under a second path.
    for entry in git::files(root, &["--stage"])? {
        let path = entry
            .strip_prefix("120000 ")
            .and_then(|rest| rest.split_once('\t'));
        if let Some((_, path)) = path.filter(|(_, path)| folders.owner(path).is_some()) {
            doubts.push(format!("{path}: a link below a crate is not followed"));
        }
    }
    while let Some(path) = open.pop() {
        if !product.insert(path.clone()) {
            continue;
        }
        if !files.contains_key(&path) {
            files.insert(path.clone(), File::read(root, &path)?);
        }
        let file = &files[&path];
        doubts.extend(file.doubts.iter().map(|doubt| format!("{path}: {doubt}")));
        for module in &file.product {
            let name = &module.name;
            let targets = either_place(root, &path, module);
            let nested = module.path.is_some() && !module.inside.is_empty();
            if targets.is_empty() || module.path_in_doubt || nested {
                doubts.push(format!("{path}: cannot tell which file `mod {name};` is"));
            }
            for target in targets {
                if folders.same(&target, &path) {
                    open.push(target);
                } else {
                    doubts.push(format!(
                        "{path}: `mod {name};` is outside its crate: {target}"
                    ));
                }
            }
        }
    }
    let sources = product.into_iter().filter_map(|path| {
        let package = folders.owner(&path)?.0.into();
        let text = files.remove(&path)?.text;
        Some(Source {
            package,
            path,
            text,
        })
    });
    Ok((sources.collect(), doubts))
}

/// The files under `tests/`, those of a `#[cfg(test)] mod x;`, and those of every `mod` in one of them.
fn only_tests(root: &Path, folders: &Folders, files: &BTreeMap<String, File>) -> BTreeSet<String> {
    let mut open = Vec::new();
    for (path, file) in files {
        if folders
            .owner(path)
            .is_some_and(|(_, inside)| inside.starts_with("tests/"))
        {
            open.push(path.clone());
        }
        let is_product = |module: &Module| file.product.iter().any(|other| other.is_same(module));
        for module in file.modules.iter().filter(|module| !is_product(module)) {
            let targets = reached(root, path, module).into_iter();
            open.extend(targets.filter(|target| folders.same(target, path)));
        }
    }
    let mut found = BTreeSet::new();
    while let Some(path) = open.pop() {
        if folders.may_be_a_test(&path) && found.insert(path.clone()) {
            for module in files.get(&path).iter().flat_map(|file| &file.modules) {
                let targets = reached(root, &path, module).into_iter();
                open.extend(targets.filter(|target| folders.same(target, &path)));
            }
        }
    }
    found
}

struct File {
    text: String,
    modules: Vec<Module>,
    /// Those of `modules` that are not marked `#[cfg(test)]`.
    product: Vec<Module>,
    doubts: Vec<&'static str>,
}

impl File {
    fn read(root: &Path, path: &str) -> Result<Self> {
        let full = root.join(path);
        let bytes = fs::read(&full).map_err(Error::io(&full))?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let tokens = rust::tokens(&text);
        let kept = rust::product(&tokens);
        let product = rust::contents_of(&kept).modules;
        let mut doubts = Vec::new();
        let mut at = 0;
        while at < kept.len() {
            let length = rust::macro_length(&kept[at..]);
            // `mod $n;`, and also `mod a {}`, which a macro can write as `mod a;`.
            if length.is_some_and(|length| kept[at..at + length].contains(&"mod")) {
                doubts.push("a `mod` line in a macro may be any file");
            }
            at += length.unwrap_or(1);
        }
        // The compiler drops such a line whole, so a `/*` in it opens no comment.
        // The word alone, because a macro can be given it.
        if kept.contains(&"include") {
            doubts.push("`include!` brings in text that is not read");
        }
        let line = text.starts_with("#!") && !text.starts_with("#![");
        if line || text.starts_with('\u{feff}') {
            doubts.push("a byte order mark or a `#!` line at the start cannot be read");
        }
        let modules = rust::contents_of(&tokens).modules;
        Ok(Self {
            text,
            modules,
            product,
            doubts,
        })
    }
}

/// The files that `module` of the file at `path` can be. The compiler looks beside that file or in the folder
/// of its name, by the way it came to it, which its name does not tell.
fn either_place(root: &Path, path: &str, module: &Module) -> Vec<String> {
    let beside = Path::new(path).with_file_name("mod.rs");
    let below = Path::new(path).with_extension("").join("mod.rs");
    let places = [Some(beside), module.path.is_none().then_some(below)];
    let places = places.iter().flatten().filter_map(|place| place.to_str());
    places
        .flat_map(|place| reached(root, place, module))
        .collect()
}

/// The files of `module`, which the file at `path` declares, without `..` in their paths.
fn reached(root: &Path, path: &str, module: &Module) -> Vec<String> {
    let files = module_files(root, path, module).into_iter();
    files.map(|file| without_dots(Path::new(&file))).collect()
}

fn without_dots(path: &Path) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.components() {
        match part {
            Component::ParentDir if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            part => parts.extend(part.as_os_str().to_str()),
        }
    }
    parts.join("/")
}

/// How `from` reaches `to` through dependencies that end up in a binary, if it does.
fn chain<'a>(packages: &'a [Package], from: &'a str, to: &str) -> Option<Vec<&'a str>> {
    let mut seen = BTreeSet::from([from]);
    let mut open = vec![vec![from]];
    while let Some(path) = open.pop() {
        let last = path.last().copied()?;
        if last == to {
            return Some(path);
        }
        for package in packages.iter().filter(|p| p.name == last) {
            for dependency in &package.dependencies {
                if dependency.kind.as_deref() != Some("dev") && seen.insert(&dependency.name) {
                    open.push([path.as_slice(), &[dependency.name.as_str()]].concat());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cargo::Dependency;

    /// `("a", &["b", "dev:c", "build:d", "registry:e", "path:f"])`. Without `registry` or `path` the
    /// dependency has the source it should have: none for a crate in `first_party`, else crates.io.
    fn package((name, dependencies): (&str, &[&str]), first_party: &[&str]) -> Package {
        let dependencies = dependencies
            .iter()
            .map(|text| {
                let (kind, name) = text.split_once(':').unwrap_or(("", text));
                Dependency {
                    name: name.into(),
                    source: match kind {
                        "registry" => Some("registry+x".into()),
                        "path" => None,
                        _ => (!first_party.contains(&name)).then(|| CRATES_IO.into()),
                    },
                    path: first_party
                        .contains(&name)
                        .then(|| format!("/{name}").into()),
                    kind: matches!(kind, "dev" | "build").then(|| kind.into()),
                    features: Vec::new(),
                }
            })
            .collect();
        Package {
            name: name.into(),
            dependencies,
            manifest_path: format!("/{name}/Cargo.toml").into(),
            publish: None,
            targets: Vec::new(),
            features: BTreeMap::new(),
        }
    }

    fn violations(rules: &str, packages: &[(&str, &[&str])]) -> Vec<String> {
        let names: Vec<&str> = packages.iter().map(|(name, _)| *name).collect();
        let packages = packages.iter().map(|p| package(*p, &names));
        let packages: Vec<Package> = packages.collect();
        Layers::parse(rules).unwrap().violations(&packages)
    }

    #[test]
    fn a_crate_with_no_line_may_depend_on_nothing() {
        assert_eq!(
            violations("", &[("a", &["serde"])]),
            ["a may not depend on serde"]
        );
        assert_eq!(violations("", &[("a", &[])]), [""; 0]);
    }

    #[test]
    fn every_kind_of_dependency_needs_a_line() {
        let rules = "allow a x\nallow a y";
        assert_eq!(violations(rules, &[("a", &["x", "dev:y"])]), [""; 0]);
        assert_eq!(
            violations(rules, &[("a", &["dev:p", "build:q"])]),
            ["a may not depend on p", "a may not depend on q"]
        );
    }

    #[test]
    fn a_dev_only_crate_never_ships() {
        let kit: (&str, &[&str]) = ("kit", &[]);
        assert_eq!(
            violations("dev-only kit", &[("a", &["dev:kit"]), kit]),
            [""; 0]
        );
        assert_eq!(
            violations("dev-only kit\nallow a kit", &[("a", &["kit"]), kit]),
            ["a may use kit as a dev-dependency only"]
        );
    }

    #[test]
    fn a_never_rule_sees_through_allowed_crates() {
        let rules = "allow a b\nallow b c\nallow d b\nnever a c\nnever d c";
        let packages: &[(&str, &[&str])] =
            &[("a", &["b"]), ("b", &["c"]), ("c", &[]), ("d", &["dev:b"])];
        assert_eq!(
            violations(rules, packages),
            ["a must never reach c: a -> b -> c"]
        );
    }

    #[test]
    fn a_first_party_name_from_a_registry_is_refused() {
        assert_eq!(
            violations("allow a b", &[("a", &["registry:b"]), ("b", &[])]),
            ["a takes b from a registry, not from this workspace"]
        );
    }

    #[test]
    fn mistakes_in_the_file_are_errors() {
        assert_eq!(
            violations("allow aa x", &[("a", &[])]),
            ["xtask/layers.txt names aa, which is not a crate of this workspace"]
        );
        for line in ["names aa b a", "names a b aa", "sealed aa b"] {
            assert_eq!(
                violations(line, &[("a", &[])]),
                ["xtask/layers.txt names aa, which is not a crate of this workspace"],
                "{line}"
            );
        }
        for line in [
            "alow a b",
            "allow a",
            "never a",
            "dev-only a b",
            "dev-allow a",
            "names a",
            "names a b",
            "sealed a",
        ] {
            assert!(Layers::parse(line).is_err(), "{line}");
        }
    }

    #[test]
    fn a_comment_after_a_statement_is_refused() {
        for line in ["allow a b # c", "allow a b #c", "dev-allow a b # c"] {
            assert!(Layers::parse(line).is_err(), "{line}");
        }
        assert!(Layers::parse("# c\n  # allow a b\nallow a b").is_ok());
    }

    #[test]
    fn a_third_party_crate_comes_from_crates_io_only() {
        assert_eq!(violations("allow a x", &[("a", &["x"])]), [""; 0]);
        assert_eq!(
            violations("allow a x y", &[("a", &["path:x", "registry:y"])]),
            [
                "a takes x from a path, not from crates.io",
                "a takes y from registry+x, not from crates.io"
            ]
        );
    }

    #[test]
    fn dev_allow_allows_a_dev_dependency_only() {
        let rules = "dev-allow a x";
        assert_eq!(violations(rules, &[("a", &["dev:x"])]), [""; 0]);
        assert_eq!(
            violations(rules, &[("a", &["x", "build:x"])]),
            ["a may use x as a dev-dependency only"; 2]
        );
        assert_eq!(
            violations("allow a x\ndev-allow a x", &[("a", &["x"])]),
            [""; 0]
        );
        assert_eq!(
            violations("dev-allow aa x", &[("a", &[])]),
            ["xtask/layers.txt names aa, which is not a crate of this workspace"]
        );
    }

    /// The lines that card T16b5 adds.
    const NAMES: &str = "
        names inkfold-store made_by_vault_core vault-core
        names inkfold-store InsertDelivery vault-core inkfold-ingest
        names inkfold-store CreateAccount vault-core
        names inkfold-store SweepAccount vault-core
        names inkfold-store SetQuotaLimit vault-core
        names inkfold-store AuthContext vault-core inkfold-jmap
        sealed inkfold-store InsertDelivery CreateAccount SweepAccount SetQuotaLimit";

    const STORE: &str = "
        pub use self::calls::{CreateAccount, SweepAccount};
        pub struct AuthContext(u128);
        impl AuthContext { pub fn made_by_vault_core(a: u128) -> Self { Self(a) } }
        /// Not a `Clone`: InsertDelivery
        #[derive(Debug)] #[must_use] pub struct InsertDelivery { ids: fn() -> u128 }
        const MOST: [u8; { 2 }] = [0; 2];
        impl InsertDelivery {
            fn check(a: u8) -> u8 { a }
            pub fn made_by_vault_core(ids: fn() -> u128) -> Self { let made = Self { ids }; made }
            pub fn insert(&self) -> u8 { Self::check(MOST[0]) }
        }
        pub struct CreateAccount { a: () } pub struct SweepAccount {} pub struct SetQuotaLimit {}
        impl Drop for SetQuotaLimit { fn drop(&mut self) {} }
        #[derive(Clone)] pub struct Outcome;
        impl Outcome { pub fn new() -> Self { Self } }
        #[cfg(test)] mod tests { fn lend() -> super::InsertDelivery { m!(SweepAccount) } }";

    /// What `NAMES` finds in the store of above and in one more file, `text` in `package`.
    fn named(package: &str, text: &str) -> Vec<String> {
        let source = |package: &str, text: &str| Source {
            package: package.into(),
            path: package.into(),
            text: text.into(),
        };
        let sources = [source("inkfold-store", STORE), source(package, text)];
        Layers::parse(NAMES).unwrap().name_violations(&sources)
    }

    #[test]
    fn inv_11_only_the_crates_of_a_line_may_name_its_word() {
        for (package, text, words) in [
            (
                "inkfold-ingest",
                "fn f() { InsertDelivery::made_by_vault_core(g) }",
                &["made_by_vault_core"][..],
            ),
            (
                "inkfold-jmap",
                "use inkfold_store::*; fn f() { g(<_>::made_by_vault_core(1)) }",
                &["made_by_vault_core"],
            ),
            (
                "inkfold-jmap",
                "fn f(a: &InsertDelivery) {}",
                &["InsertDelivery"],
            ),
            (
                "inkfold-jmap",
                "use inkfold_store::InsertDelivery as Mail;",
                &["InsertDelivery"],
            ),
            (
                "inkfold-ingest",
                "fn f(a: SweepAccount) {}",
                &["SweepAccount"],
            ),
            (
                "inkfold-admin-api",
                "fn f(a: CreateAccount) {}",
                &["CreateAccount"],
            ),
            (
                "inkfoldmail-admin",
                "fn f(a: SetQuotaLimit) {}",
                &["SetQuotaLimit"],
            ),
            (
                "inkfold-ingest",
                "fn f(a: AuthContext) {}",
                &["AuthContext"],
            ),
            (
                "inkfold-jmap",
                "#[cfg(any(test, feature = \"x\"))] fn f(a: SweepAccount) {}",
                &["SweepAccount"],
            ),
            // The ways around it that the card does not name.
            (
                "inkfold-jmap",
                "pub use inkfold_store::SweepAccount;",
                &["SweepAccount"],
            ),
            (
                "inkfold-jmap",
                "fn f(a: r#SweepAccount) {}",
                &["SweepAccount"],
            ),
            (
                "inkfold-jmap",
                "use inkfold_store /* a */ :: // b\n { self,\n SweepAccount };",
                &["SweepAccount"],
            ),
            ("inkfold-jmap", "m! { f(SweepAccount) }", &["SweepAccount"]),
            (
                "inkfold-jmap",
                "macro_rules! m { () => { SweepAccount } }",
                &["SweepAccount"],
            ),
            (
                "inkfold-jmap",
                "fn f<#[cfg(test)] const N: usize>(a: SweepAccount) {}",
                &["SweepAccount"],
            ),
            (
                "inkfold-jmap",
                "struct A { #[cfg(test)] r#fn: u8, b: SweepAccount }",
                &["SweepAccount"],
            ),
        ] {
            let expected = words
                .iter()
                .map(|word| format!("{package}: {package} may not name {word}"));
            assert_eq!(
                named(package, text),
                Vec::from_iter(expected),
                "{package}: {text}"
            );
        }
    }

    #[test]
    fn inv_11_names_are_free_where_a_line_allows_them_and_in_tests() {
        let all = "use inkfold_store::*; fn f(a: InsertDelivery, b: CreateAccount, c: SweepAccount,
            d: SetQuotaLimit, e: AuthContext) { InsertDelivery::made_by_vault_core(g) }";
        for (package, text) in [
            ("vault-core", all),
            ("inkfold-ingest", "fn f(a: &InsertDelivery) {}"),
            ("inkfold-jmap", "fn f(a: &AuthContext) {}"),
            (
                "inkfold-jmap",
                "// SweepAccount\n/* CreateAccount /* */ InsertDelivery */ /// SetQuotaLimit\n fn f() {}",
            ),
            (
                "inkfold-jmap",
                "const A: [&str; 2] = [\"SweepAccount\", r#\"a\"CreateAccount\"#];",
            ),
            ("inkfold-jmap", "fn f() { SweepAccounts(sweep_account) }"),
            (
                "inkfold-jmap",
                &format!("#[cfg(test)] mod tests {{ {all} }} fn f() {{}}"),
            ),
        ] {
            assert_eq!(named(package, text), [""; 0], "{package}: {text}");
        }
    }

    fn after(name: &str, before: &str) -> String {
        format!("{name} is sealed and may not stand after `{before}`")
    }

    fn own(name: &str) -> String {
        format!("`Self` in an impl of {name}, which is sealed, stands outside made_by_vault_core")
    }

    fn derives(name: &str) -> String {
        format!("{name} is sealed and may derive Debug only")
    }

    /// Each text, added to the store, breaks one rule, and the message says which.
    fn assert_refused(cases: &[(&str, String)]) {
        for (text, expected) in cases {
            let expected = format!("inkfold-store: {expected}");
            assert_eq!(named("inkfold-store", text), [expected], "{text}");
        }
    }

    #[test]
    fn inv_11_the_store_hands_no_sealed_type_out() {
        assert_refused(&[
            (
                "impl A { pub fn lend(&self) -> InsertDelivery { x } }",
                after("InsertDelivery", ">"),
            ),
            (
                "fn f() -> Option<&SweepAccount> { None }",
                after("SweepAccount", "&"),
            ),
            (
                "pub type Mail = InsertDelivery;",
                after("InsertDelivery", "="),
            ),
            (
                "impl CreateAccount { fn made_by_vault_core() -> Self { x } fn b() -> Self { x } }",
                own("CreateAccount"),
            ),
            (
                "#[derive(Clone)] pub struct SweepAccount {}",
                derives("SweepAccount"),
            ),
            (
                "impl A for SweepAccount { type Out = Self; }",
                own("SweepAccount"),
            ),
            (
                "impl SweepAccount { fn f(&self, out: &mut Option<Self>) {} }",
                own("SweepAccount"),
            ),
        ]);
        assert_eq!(named("inkfold-store", "impl SweepAccount"), [""; 0]);
        // Another type of the store is free, and another crate is not asked.
        for (package, text) in [
            (
                "inkfold-store",
                "#[derive(Clone)] struct A; impl A { fn b() -> Self { c } }",
            ),
            (
                "inkfold-store",
                "#[derive(Debug,)] struct A; pub struct SweepAccount {}",
            ),
            ("vault-core", "fn a() -> SweepAccount { b }"),
        ] {
            assert_eq!(named(package, text), [""; 0], "{text}");
        }
    }

    /// The ways around it that the card does not name.
    #[test]
    fn inv_11_no_other_spelling_hands_a_sealed_type_out() {
        let plain =
            |name: &str| format!("{name} is sealed and may only stand in a plain `pub use`");
        let in_macro = |name: &str| format!("{name} is sealed and stands in a macro");
        assert_refused(&[
            ("static A: SweepAccount = b;", after("SweepAccount", ":")),
            (
                "struct A { b: Vec<SweepAccount> }",
                after("SweepAccount", "<"),
            ),
            (
                "struct A(pub (SweepAccount, u8));",
                after("SweepAccount", "("),
            ),
            ("impl crate::SweepAccount { }", after("SweepAccount", ":")),
            ("impl<T> SweepAccount { }", after("SweepAccount", ">")),
            ("type r#SweepAccount = B;", after("SweepAccount", "type")),
            ("pub use a::{SweepAccount as B};", plain("SweepAccount")),
            (
                "pub use a::SweepAccount::{self as B};",
                plain("SweepAccount"),
            ),
            ("pub(crate) use a::SweepAccount;", plain("SweepAccount")),
            ("use a::SweepAccount;", plain("SweepAccount")),
            (
                "#[derive(Debug, Clone)] #[must_use] pub(crate) struct SweepAccount {}",
                derives("SweepAccount"),
            ),
            (
                "#[cfg_attr(a, derive(Clone))] struct SweepAccount {}",
                derives("SweepAccount"),
            ),
            (
                "use std::clone::Clone as Debug; #[derive(Debug)] struct SweepAccount {}",
                "another name becomes Debug in a crate with sealed types".into(),
            ),
            (
                "use core::prelude::v1::derive as make; #[make(Clone)] pub struct SweepAccount {}",
                "derive gets another name in a crate with sealed types".into(),
            ),
            (
                "use core::prelude::v1::{a, derive as make}; #[make(Clone)] struct SweepAccount {}",
                "derive gets another name in a crate with sealed types".into(),
            ),
            (
                "m! { use core::prelude::v1::derive as make; }",
                "derive gets another name in a crate with sealed types".into(),
            ),
            ("m! { impl SweepAccount { } }", in_macro("SweepAccount")),
            (
                "macro_rules! m { () => { struct SweepAccount {} } }",
                in_macro("SweepAccount"),
            ),
            (
                "#[a(SweepAccount)] struct B;",
                "SweepAccount is sealed and stands in an attribute".into(),
            ),
            (
                "impl Clone for SweepAccount { fn clone(&self) -> Self { m() } }",
                own("SweepAccount"),
            ),
            ("impl Give<Self> for SweepAccount { }", own("SweepAccount")),
            (
                "impl A for SweepAccount where B<{ 1 }>: C, D<{ 2 }, 3>: E { type Out = Self; }",
                own("SweepAccount"),
            ),
            (
                "impl SweepAccount { fn made_by_vault_core() -> A<{ 1 }> { b } fn c() -> Self { d } }",
                own("SweepAccount"),
            ),
        ]);
    }

    /// The probes of the review: each of them compiles.
    #[test]
    fn inv_11_the_store_does_not_call_the_maker() {
        let called = "made_by_vault_core may only stand after `fn` in a crate with sealed types";
        for text in [
            "impl InsertDelivery { fn a(b: B) -> impl Door { Self::made_by_vault_core(b) } }",
            "trait M { fn made_by_vault_core() -> Self; } fn a<T: M>() -> T { T::made_by_vault_core() }",
            "impl InsertDelivery { fn a() -> Box<dyn Door> { Box::new(Self::made_by_vault_core(b)) } }",
            "impl InsertDelivery { fn a() -> impl Fn() -> u8 { || Self::made_by_vault_core(b).n() } }",
            "macro_rules! a { ($t:ty) => { <$t>::made_by_vault_core(b) } }",
        ] {
            assert_refused(&[(text, called.into())]);
        }
        let ruled = "`Self` stands in a `macro_rules!` of a crate with sealed types";
        assert_refused(&[
            (
                "macro_rules! a { () => { fn b() -> Self { Self { c } } } } impl InsertDelivery { a!(); }",
                ruled.into(),
            ),
            ("m! { macro_rules! a { () => { Self } } }", ruled.into()),
        ]);
        let both = "impl Give for InsertDelivery {
            fn a(b: B) -> Self::Me { Self::made_by_vault_core(b) } }";
        let expected = [&own("InsertDelivery"), called].map(|why| format!("inkfold-store: {why}"));
        assert_eq!(named("inkfold-store", both), expected);
        let given = "`Self` stands in a macro call in an impl of InsertDelivery, which is sealed";
        for text in [
            "macro_rules! giver { ($s:ident ::) => { pub fn give(b: B) -> $s { $s { b } } } }
             impl InsertDelivery { giver!(Self::); }",
            "impl Give for InsertDelivery { fn a(&self) { b::m! { c [Self::d()] } } }",
            "impl InsertDelivery { fn made_by_vault_core() -> Self { m!(Self::A) } }",
        ] {
            let found = named("inkfold-store", text);
            assert!(found.contains(&format!("inkfold-store: {given}")), "{text}");
        }
        let free =
            "impl InsertDelivery { fn a(&self) { m!(self); Self::b() } } impl A { m!(Self::); }";
        assert_eq!(named("inkfold-store", free), [""; 0]);
        // Another crate, and a macro without `Self`, are free.
        assert_eq!(
            named(
                "vault-core",
                "macro_rules! a { () => { Self::made_by_vault_core() } }"
            ),
            [""; 0]
        );
        assert_eq!(
            named(
                "inkfold-store",
                "struct A; struct B; struct C; macro_rules! a { () => { b } } impl A { fn c() -> Self { d } }"
            ),
            [""; 0]
        );
    }

    /// `Self::Me` can be the type itself, through a trait that says so.
    #[test]
    fn inv_11_self_is_only_called_outside_the_maker() {
        for text in [
            "impl Give for InsertDelivery { fn give(b: B) -> Self::Me { c } }",
            "impl InsertDelivery { fn give(&self) { d(Self::Me { b }) } }",
            "impl A for InsertDelivery { const ONE: B = Self::ONE; }",
            "impl G<m!(Self::)> for InsertDelivery {}",
            "impl InsertDelivery { fn a(&self) { Self::b(c) } fn d() -> Self { e } }",
        ] {
            let found = named("inkfold-store", text);
            assert!(
                found.contains(&format!("inkfold-store: {}", own("InsertDelivery"))),
                "{text}"
            );
        }
    }

    #[test]
    fn inv_11_a_maker_without_a_body_hides_nothing_after_it() {
        for text in [
            "impl InsertDelivery { fn x() { trait T { fn made_by_vault_core(); } }
             fn give(b: B) -> Self { c } }",
            "impl InsertDelivery { #[cfg(any())] fn made_by_vault_core(a: [u8; 2]);
             fn give(b: B) -> Self { c } }",
        ] {
            assert_refused(&[(text, own("InsertDelivery"))]);
        }
    }

    #[test]
    fn inv_11_a_sealed_struct_has_private_fields_in_braces() {
        for text in [
            "pub struct SweepAccount { pub a: u8 }",
            "pub struct SweepAccount { a: u8, pub(crate) b: u8 }",
            "pub struct SweepAccount;",
            "pub struct SweepAccount(());",
        ] {
            let why = "SweepAccount is sealed and needs a body in braces without a `pub` field";
            assert_refused(&[(text, why.into())]);
        }
    }

    /// `use<T>` says what a returned type captures. It has no `;` of its own.
    #[test]
    fn inv_11_a_capture_is_no_import() {
        let captures = "fn a<T>(b: T) -> impl C + use<T> { b }";
        let text = format!("{captures} impl SweepAccount {{ fn d(&self) {{ e(); }} }}");
        assert_eq!(named("inkfold-store", &text), [""; 0]);
        assert_refused(&[
            (
                &format!("{captures} pub type Mail = InsertDelivery;"),
                after("InsertDelivery", "="),
            ),
            (
                "fn a() -> impl C + use<SweepAccount> { b }",
                after("SweepAccount", "<"),
            ),
        ]);
    }

    #[test]
    fn one_statement_is_enough_to_read_the_sources() {
        for (line, reads) in [
            ("names a B c", true),
            ("sealed a B", true),
            ("allow a b", false),
        ] {
            assert_eq!(
                Layers::parse(line).unwrap().reads_sources(),
                reads,
                "{line}"
            );
        }
    }

    #[test]
    fn a_line_for_a_word_that_is_not_there_is_refused() {
        let found = |rules: &str, text: &str| {
            let source = Source {
                package: "a".into(),
                path: "a.rs".into(),
                text: text.into(),
            };
            Layers::parse(rules).unwrap().name_violations(&[source])
        };
        let renamed = ["xtask/layers.txt names B, which a does not define"];
        for text in [
            "struct C;",
            "// struct B;",
            "#[cfg(test)] struct B;",
            "fn f(b: B) {}",
        ] {
            assert_eq!(found("names a B c", text), renamed, "{text}");
        }
        for text in [
            "pub struct B;",
            "fn B() {}",
            "trait B {}",
            "macro_rules! B { () => {} }",
        ] {
            assert_eq!(found("names a B c", text), [""; 0], "{text}");
        }
        assert_eq!(
            found("sealed a B", "enum C {}"),
            ["xtask/layers.txt seals B, which is no struct of a"]
        );
        // Another crate that has the word does not define it for the first.
        assert_eq!(
            found("names b B a", "struct B;"),
            ["xtask/layers.txt names B, which b does not define"]
        );
    }

    /// Card T16b5: the lines of the real file, each with one bad example, against the real files of the store.
    #[test]
    fn inv_11_the_real_file_guards_the_doors() {
        let real = Layers::parse(include_str!("../layers.txt")).unwrap();
        let source = |package: &str, text: &str| Source {
            package: package.into(),
            path: package.into(),
            text: text.into(),
        };
        let found = |package: &str, text: &str| {
            let mut sources = vec![
                source(
                    "inkfold-store",
                    include_str!("../../crates/inkfold-store/src/doors.rs"),
                ),
                source(
                    "inkfold-store",
                    include_str!("../../crates/inkfold-store/src/lib.rs"),
                ),
                // Card T26c1: `PushHandles` is defined here.
                source(
                    "inkfold-store",
                    include_str!("../../crates/inkfold-store/src/database/push.rs"),
                ),
                source(package, text),
            ];
            // Every other owner defines its words, so that a new `names` line of another crate cannot break this test.
            let others = real
                .names
                .keys()
                .filter(|(owner, _)| *owner != "inkfold-store");
            sources.extend(others.map(|(owner, word)| source(owner, &format!("fn {word}() {{}}"))));
            real.name_violations(&sources)
        };
        for (word, allowed, refused) in [
            ("made_by_vault_core", "vault-core", "inkfold-ingest"),
            ("InsertDelivery", "inkfold-ingest", "inkfold-jmap"),
            ("CreateAccount", "vault-core", "inkfold-admin-api"),
            ("SweepAccount", "vault-core", "inkfold-ingest"),
            ("SetQuotaLimit", "vault-core", "inkfoldmail-admin"),
            ("AuthContext", "inkfold-jmap", "inkfold-ingest"),
            ("AccountDbPool", "vault-core", "inkfold-jmap"),
            // The third exception to the account-data rule: `inkfold-ingest` hands the handles on and cannot open them.
            ("PushHandles", "vault-core", "inkfold-ingest"),
        ] {
            let text = format!("fn f() {{ {word} }}");
            assert_eq!(found(allowed, &text), [""; 0], "{word}");
            let expected = format!("{refused}: {refused} may not name {word}");
            assert_eq!(found(refused, &text), [expected]);
        }
        // Card T32d: only the owner of a file opens it.
        for word in ["open_database", "create_database", "migrate", "SystemDb"] {
            let text = format!("use inkfold_tenancy::{word} as c;");
            for refused in ["inkfold-jmap", "inkfold-admin-api"] {
                let expected = format!("{refused}: {refused} may not name {word}");
                assert_eq!(found(refused, &text), [expected]);
            }
            assert_eq!(found("vault-core", &text), [""; 0], "{word}");
            let owner = found("inkfold-authsvc", &text);
            assert_eq!(owner.is_empty(), word != "SystemDb", "{word}");
        }
        for name in [
            "InsertDelivery",
            "CreateAccount",
            "SweepAccount",
            "SetQuotaLimit",
        ] {
            let lent = found("inkfold-store", &format!("fn lend() -> {name} {{ a }}"));
            assert_eq!(lent, [format!("inkfold-store: {}", after(name, ">"))]);
        }
    }

    /// The three layering rules under the table in B4, against the real file.
    #[test]
    fn the_real_file_holds_the_layering_rules() {
        let real = include_str!("../layers.txt");
        let found = |extra: &str, packages: &[(&str, &[&str])]| {
            violations(&format!("{real}\n{extra}"), packages).join("\n")
        };
        assert!(
            found(
                "allow inkfold-tenancy inkfold-store",
                &[
                    ("inkfold-admin-api", &["inkfold-tenancy"]),
                    ("inkfold-tenancy", &["inkfold-store"]),
                ]
            )
            .contains("inkfold-admin-api must never reach inkfold-store")
        );
        assert!(
            found("", &[("edge-gate", &["rustix", "tokio", "rustls"])])
                .contains("edge-gate may not depend on rustls")
        );
        for vault in ["vault-core", "vault-auth"] {
            let extra = format!("allow {vault} inkfold-envelope");
            let packages: &[(&str, &[&str])] = &[
                (vault, &["inkfold-envelope"]),
                ("inkfold-envelope", &["inkfold-crypto"]),
            ];
            assert!(
                found(&extra, packages)
                    .contains(&format!("{vault} must never reach inkfold-crypto")),
                "{vault}"
            );
        }
    }
}
