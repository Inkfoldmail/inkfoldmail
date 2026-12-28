//! `check-layers`: the allow-matrix of spec B4, kept in `xtask/layers.txt`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::cargo::Package;
use crate::error::{Error, Result};

pub const FILE: &str = "xtask/layers.txt";

/// How cargo names crates.io as the source of a dependency.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

#[derive(Default)]
pub struct Layers<'a> {
    allow: BTreeMap<&'a str, BTreeSet<&'a str>>,
    dev_allow: BTreeMap<&'a str, BTreeSet<&'a str>>,
    dev_only: BTreeSet<&'a str>,
    never: Vec<(&'a str, &'a str)>,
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
        for name in (self.allow.keys().chain(self.dev_allow.keys()))
            .chain(&self.dev_only)
            .chain(never)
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
                }
            })
            .collect();
        Package {
            name: name.into(),
            dependencies,
            manifest_path: format!("/{name}/Cargo.toml").into(),
            publish: None,
            targets: Vec::new(),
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
        for line in [
            "alow a b",
            "allow a",
            "never a",
            "dev-only a b",
            "dev-allow a",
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
