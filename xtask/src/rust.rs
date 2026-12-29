//! Just enough of Rust's syntax for the checks that read source text: words, attributes, and the tests
//! and modules of one file.

use std::collections::{BTreeMap, BTreeSet};

/// The words of `source`: names, literals and single signs, without comments. A name written `r#name`
/// loses its `r#`, and a string stays one word that starts with its quote or its prefix.
pub fn tokens(source: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = source;
    while let Some(first) = rest.chars().next() {
        let comment = rest.starts_with("//") || rest.starts_with("/*");
        let (word, after) = rest.split_at(length(rest, first));
        if !comment && !first.is_whitespace() {
            found.push(word.strip_prefix("r#").unwrap_or(word));
        }
        rest = after;
    }
    found
}

/// How many bytes the word, comment or space at the start of `text` takes.
fn length(text: &str, first: char) -> usize {
    let name = |text: &str| {
        text.find(|c: char| !c.is_alphanumeric() && c != '_')
            .unwrap_or(text.len())
    };
    if text.starts_with("//") {
        return text.find('\n').unwrap_or(text.len());
    }
    if text.starts_with("/*") {
        return block_comment(text);
    }
    if first.is_alphanumeric() || first == '_' {
        let end = name(text);
        let hashes = text[end..].bytes().take_while(|b| *b == b'#').count();
        let raw = matches!(&text[..end], "r" | "br" | "cr");
        if raw && text[end + hashes..].starts_with('"') {
            let start = end + hashes + 1;
            let quote = format!("\"{}", "#".repeat(hashes));
            return text[start..]
                .find(&quote)
                .map_or(text.len(), |at| start + at + quote.len());
        }
        if raw && hashes == 1 {
            return end + 1 + name(&text[end + 1..]);
        }
        return end;
    }
    match first {
        '"' => quoted(text, '"'),
        '\'' if text[1..].starts_with('\\') => quoted(text, '\''),
        '\'' => {
            // `'a'` is a character, `'a` a lifetime.
            let mut next = text[1..].chars();
            let inside = next.next().map_or(0, char::len_utf8);
            if next.next() == Some('\'') {
                inside + 2
            } else {
                1
            }
        }
        _ => first.len_utf8(),
    }
}

fn block_comment(text: &str) -> usize {
    let mut depth = 0;
    let mut at = 0;
    while at < text.len() {
        let bytes = &text.as_bytes()[at..];
        if bytes.starts_with(b"/*") {
            depth += 1;
            at += 2;
        } else if bytes.starts_with(b"*/") {
            depth -= 1;
            at += 2;
            if depth == 0 {
                return at;
            }
        } else {
            at += 1;
        }
    }
    text.len()
}

fn quoted(text: &str, quote: char) -> usize {
    let mut escaped = false;
    for (at, c) in text.char_indices().skip(1) {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == quote {
            return at + 1;
        }
    }
    text.len()
}

/// What stands between the bracket at the start of `tokens` and the one that closes it.
pub fn group<'t, 'a>(tokens: &'t [&'a str]) -> &'t [&'a str] {
    let mut depth = 0_usize;
    for (at, token) in tokens.iter().enumerate() {
        match *token {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return &tokens[1..at];
                }
            }
            _ => {}
        }
    }
    tokens.get(1..).unwrap_or_default()
}

/// `a, b(c, d)` gives `a` and `b(c, d)`.
fn arguments<'t, 'a>(tokens: &'t [&'a str]) -> Vec<&'t [&'a str]> {
    let mut depth = 0_usize;
    tokens
        .split(|token| {
            match *token {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth = depth.saturating_sub(1),
                _ => {}
            }
            depth == 0 && *token == ","
        })
        .filter(|argument| !argument.is_empty())
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Test,
    Proof,
    FuzzTarget,
}

impl Kind {
    pub const ALL: [Self; 3] = [Self::Test, Self::Proof, Self::FuzzTarget];

    /// The switch that is on in the build that runs this kind, besides those of the CI build.
    fn switch(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Proof => "kani",
            Self::FuzzTarget => "fuzzing",
        }
    }

    fn is_marked_by(self, attribute: &[&str]) -> bool {
        match self {
            // The compiler leaves an attribute of a tool alone, whatever its name.
            Self::Test => {
                let tools = ["rustfmt", "clippy", "rust_analyzer", "miri", "diagnostic"];
                if attribute.first().is_some_and(|first| tools.contains(first)) {
                    return false;
                }
                let path = attribute.split(|token| *token == "(").next();
                path.and_then(<[&str]>::last) == Some(&"test")
            }
            Self::Proof => matches!(
                attribute,
                ["kani", ":", ":", "proof" | "proof_for_contract", ..]
            ),
            Self::FuzzTarget => false,
        }
    }

    pub fn noun(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Proof => "proof",
            Self::FuzzTarget => "fuzz target",
        }
    }
}

/// Whether a `cfg` condition holds in the build that CI makes: Linux on x86-64, every feature on. `None`
/// for a condition that this table does not know.
fn holds(condition: &[&str], kind: Kind) -> Option<bool> {
    // The answer `settling` of one part decides; else one unknown part leaves the whole unknown.
    let combine = |parts: &[&str], settling: bool| {
        let answers: Vec<_> = arguments(parts).iter().map(|c| holds(c, kind)).collect();
        if answers.contains(&Some(settling)) {
            Some(settling)
        } else if answers.contains(&None) {
            None
        } else {
            Some(!settling)
        }
    };
    match condition {
        [which @ ("all" | "any"), "(", inner @ .., ")"] => combine(inner, *which == "any"),
        ["not", "(", inner @ .., ")"] => combine(inner, false).map(|all| !all),
        // A feature that the crate does not have is a warning, which the clippy gate refuses.
        ["feature", "=", _] | ["true" | "unix" | "debug_assertions"] => Some(true),
        [name, "=", value] => {
            let set: &[&str] = match *name {
                "target_os" => &["linux"],
                "target_arch" => &["x86_64"],
                "target_family" => &["unix"],
                "target_env" => &["gnu"],
                "target_vendor" => &["unknown"],
                "target_endian" => &["little"],
                "target_pointer_width" => &["64"],
                "target_has_atomic" => &["8", "16", "32", "64", "ptr"],
                "panic" => &["unwind"],
                _ => return None,
            };
            Some(set.contains(&value.trim_matches('"')))
        }
        ["false" | "windows" | "miri"] => Some(false),
        [name @ ("test" | "kani" | "fuzzing")] => Some(*name == kind.switch()),
        _ => None,
    }
}

/// `attribute`, or what its `cfg_attr` turns into in the CI build, where a condition that nobody knows is
/// taken as `unknown`.
fn expand<'t, 'a>(attribute: &'t [&'a str], kind: Kind, unknown: bool) -> Vec<&'t [&'a str]> {
    let ["cfg_attr", inner @ ..] = attribute else {
        return vec![attribute];
    };
    match arguments(group(inner))[..] {
        [condition, ref then @ ..] if holds(condition, kind).unwrap_or(unknown) => {
            then.iter().flat_map(|a| expand(a, kind, unknown)).collect()
        }
        _ => Vec::new(),
    }
}

/// Why the CI build leaves out what carries `attributes`; empty if it does not.
fn off(attributes: &[&[&str]], kind: Kind) -> BTreeSet<String> {
    let expanded = attributes.iter().flat_map(|a| expand(a, kind, true));
    expanded
        .filter(|attribute| match attribute {
            ["cfg", "(", condition @ .., ")"] => holds(condition, kind) != Some(true),
            _ => false,
        })
        .map(|attribute| format!("#[{}]", attribute.concat()))
        .collect()
}

/// If a function with the attributes `own` is a test, why the CI build does not run it. `all` are its
/// attributes and those around it.
fn as_a_test(own: &[&[&str]], all: &[&[&str]], kind: Kind) -> Option<BTreeSet<String>> {
    let marking = |unknown| {
        own.iter().find(|attribute| {
            let expanded = expand(attribute, kind, unknown);
            expanded.iter().any(|a| kind.is_marked_by(a))
        })
    };
    let mut reasons = off(all, kind);
    if marking(false).is_none() {
        // What only an unknown condition makes a test is known by its name, and is off.
        reasons.insert(format!("#[{}]", marking(true)?.concat()));
    }
    let mut expanded = own.iter().flat_map(|a| expand(a, kind, true));
    if expanded.any(|attribute| attribute.first() == Some(&"ignore")) {
        reasons.insert("#[ignore]".into());
    }
    Some(reasons)
}

/// A `mod name;`, whose text is in another file.
pub struct Module {
    /// The names of the modules around it in this file.
    pub inside: Vec<String>,
    pub name: String,
    /// The file that a `#[path]` attribute names.
    pub path: Option<String>,
    off: BTreeMap<Kind, BTreeSet<String>>,
}

impl Module {
    pub fn is_same(&self, other: &Self) -> bool {
        (&self.inside, &self.name, &self.path) == (&other.inside, &other.name, &other.path)
    }

    pub fn off(&self, kind: Kind) -> Option<&BTreeSet<String>> {
        self.off.get(&kind).filter(|reasons| !reasons.is_empty())
    }
}

/// The tests and the out-of-line modules of one file.
#[derive(Default)]
pub struct Contents {
    /// Kind and name, with the attributes that keep it from running in CI.
    pub tests: BTreeMap<(Kind, String), BTreeSet<String>>,
    pub modules: Vec<Module>,
}

/// One pair of braces.
#[derive(Default)]
struct Scope<'t, 'a> {
    name: &'a str,
    attributes: Vec<&'t [&'a str]>,
    /// How many `(` and `[` are open directly inside it.
    open: usize,
}

pub fn contents(source: &str) -> Contents {
    let tokens = tokens(source);
    // A macro that this file calls `proptest` may be any macro.
    let other_proptest = (tokens.windows(3)).any(|w| w == ["macro_rules", "!", "proptest"])
        || tokens.windows(2).any(|w| w == ["as", "proptest"]);
    let mut found = Contents::default();
    let mut scopes = vec![Scope::default()];
    // What stands before the next item.
    let mut pending: Vec<&[&str]> = Vec::new();
    let mut module = "";
    let mut at = 0;
    while at < tokens.len() {
        let around = |pending: &[_]| {
            let outer = scopes.iter().flat_map(|scope: &Scope| &scope.attributes);
            outer.chain(pending).copied().collect::<Vec<&[&str]>>()
        };
        let path = || {
            let names = scopes.iter().map(|scope| scope.name);
            names.filter(|name| !name.is_empty()).map(String::from)
        };
        match tokens[at..] {
            ["#", "[", ..] => {
                let attribute = group(&tokens[at + 1..]);
                pending.push(attribute);
                at += attribute.len() + 2;
            }
            ["#", "!", "[", ..] => {
                let attribute = group(&tokens[at + 2..]);
                if let Some(scope) = scopes.last_mut() {
                    scope.attributes.push(attribute);
                }
                at += attribute.len() + 3;
            }
            ["mod", name, ";", ..] => {
                let attributes = around(&pending);
                let file = pending.iter().find_map(|attribute| match attribute {
                    ["path", "=", file] => Some(file.trim_matches('"').into()),
                    _ => None,
                });
                found.modules.push(Module {
                    inside: path().collect(),
                    name: name.into(),
                    path: file,
                    off: Kind::ALL.map(|kind| (kind, off(&attributes, kind))).into(),
                });
            }
            ["mod", name, "{", ..] => module = name,
            ["fn", name, ..] if name != "(" && name != "$" => {
                let name = path().chain([name.into()]).collect::<Vec<_>>().join("::");
                for kind in Kind::ALL {
                    if let Some(reasons) = as_a_test(&pending, &around(&pending), kind) {
                        found.add((kind, name.clone()), reasons);
                    }
                }
            }
            ["fuzz_target", "!", ..] => {
                let reasons = off(&around(&pending), Kind::FuzzTarget);
                found.add((Kind::FuzzTarget, "fuzz_target!".into()), reasons);
            }
            // What a macro does with its text is not known here, so no test in it counts.
            ["macro_rules", "!", _, open @ ("(" | "[" | "{"), ..] => {
                at += group(&tokens[at + 3..]).len() + 4;
                if open == "{" {
                    pending.clear();
                }
            }
            [name, "!", open @ ("(" | "[" | "{"), ..]
                if (name != "proptest" || other_proptest)
                    && name.starts_with(|c: char| c.is_alphabetic() || c == '_') =>
            {
                at += group(&tokens[at + 2..]).len() + 3;
                if open == "{" {
                    pending.clear();
                }
            }
            ["{", ..] => scopes.push(Scope {
                name: std::mem::take(&mut module),
                attributes: std::mem::take(&mut pending),
                open: 0,
            }),
            ["}", ..] => {
                if scopes.len() > 1 {
                    scopes.pop();
                }
                pending.clear();
            }
            // In `[u8; 0]` it ends no item.
            [";", ..] if scopes.last().is_none_or(|scope| scope.open == 0) => pending.clear(),
            ["(" | "[", ..] => {
                if let Some(scope) = scopes.last_mut() {
                    scope.open += 1;
                }
            }
            [")" | "]", ..] => {
                if let Some(scope) = scopes.last_mut() {
                    scope.open = scope.open.saturating_sub(1);
                }
            }
            _ => {}
        }
        at += 1;
    }
    found
}

impl Contents {
    /// Two tests of one name stand behind opposite conditions, so the one that runs counts.
    fn add(&mut self, key: (Kind, String), reasons: BTreeSet<String>) {
        let known = self.tests.entry(key).or_insert_with(|| reasons.clone());
        if reasons.len() < known.len() {
            *known = reasons;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_and_strings_hide_nothing_and_add_nothing() {
        let source =
            "a /* b /* c */ d */ 'e' 'f \"g // h\" r#\"i\"j\"# r#k '\\'' b\"l\\\"m\" // n\no";
        assert_eq!(
            tokens(source),
            [
                "a",
                "'e'",
                "'",
                "f",
                "\"g // h\"",
                "\"i\"j\"#",
                "k",
                "'\\''",
                "b",
                "\"l\\\"m\"",
                "o"
            ]
        );
    }

    /// Each test as `name` or `name off-reasons`.
    fn tests_in(source: &str) -> Vec<String> {
        let tests = contents(source).tests;
        tests
            .iter()
            .map(|((_, name), off)| [&[name.clone()][..], &Vec::from_iter(off.clone())].concat())
            .map(|words| words.join(" "))
            .collect()
    }

    #[test]
    fn every_form_of_a_test_is_found() {
        let source = "
            fn helper() {}
            // #[test] fn commented_out() {}
            #[tokio::test(flavor = \"x\")] async fn a() {}
            mod tests { mod inner { #[test] #[should_panic] fn b() { if x {} } } #[test] fn c() {} }
            proptest! { #![config(y)] #[test] fn d(x in 0..1) {} }
            #[kani::proof] #[kani::unwind(3)] fn e() {}
            fuzz_target!(|data: &[u8]| {});";
        assert_eq!(
            tests_in(source),
            ["a", "d", "tests::c", "tests::inner::b", "e", "fuzz_target!"]
        );
    }

    #[test]
    fn a_test_is_off_when_ci_does_not_run_it() {
        for (source, expected) in [
            ("#[test]\n#[ignore = \"slow\"] fn a() {}", "a #[ignore]"),
            (
                "#[cfg_attr(all(), ignore)] #[test] fn a() {}",
                "a #[ignore]",
            ),
            ("#[cfg_attr(miri, ignore)] #[test] fn a() {}", "a"),
            ("#[cfg(any())] #[test] fn a() {}", "a #[cfg(any())]"),
            (
                "#[cfg(windows)] mod m { #[test] fn a() {} }",
                "m::a #[cfg(windows)]",
            ),
            (
                "#![cfg(not(test))] #[test] fn a() {}",
                "a #[cfg(not(test))]",
            ),
            (
                "#[cfg(all(test, unix, feature = \"x\"))] mod m { #[test] fn a() {} }",
                "m::a",
            ),
            (
                "#[cfg(not(any(windows, target_os = \"macos\")))] #[test] fn a() {}",
                "a",
            ),
            // Kani itself sets `kani`, so a proof is on behind it and a test is not.
            ("#[cfg(kani)] mod m { #[kani::proof] fn a() {} }", "m::a"),
            (
                "#[cfg(kani)] mod m { #[test] fn a() {} }",
                "m::a #[cfg(kani)]",
            ),
            // One of the two is always built.
            (
                "#[cfg(unix)] #[test] fn a() {} #[cfg(not(unix))] #[test] fn a() {}",
                "a",
            ),
        ] {
            assert_eq!(tests_in(source), [expected], "{source}");
        }
        assert_eq!(tests_in("#[cfg_attr(any(), test)] fn a() {}"), [""; 0]);
    }

    /// CI builds with `target_feature = "sse2"` and `target_abi = ""`, which no table here lists.
    #[test]
    fn an_unknown_condition_never_counts_as_a_test_that_runs() {
        for (source, expected) in [
            (
                "#[cfg(not(target_feature = \"sse2\"))] #[test] fn a() {}",
                "a #[cfg(not(target_feature=\"sse2\"))]",
            ),
            (
                "#[cfg(not(target_abi = \"\"))] #[test] fn a() {}",
                "a #[cfg(not(target_abi=\"\"))]",
            ),
            (
                "#[cfg_attr(target_feature = \"sse2\", ignore)] #[test] fn a() {}",
                "a #[ignore]",
            ),
            (
                "#[cfg_attr(not(nightly), cfg(any()))] #[test] fn a() {}",
                "a #[cfg(any())]",
            ),
            // One known part can settle the answer.
            (
                "#[cfg(any(nightly, unix))] #[cfg(not(all(nightly, windows)))] #[test] fn a() {}",
                "a",
            ),
        ] {
            assert_eq!(tests_in(source), [expected], "{source}");
        }
        // It may be a test, so it is known by its name, and it does not count as one that runs.
        assert_eq!(
            tests_in("#[cfg_attr(nightly, test)] fn a() {}"),
            ["a #[cfg_attr(nightly,test)]"]
        );
        assert_eq!(tests_in("#[cfg_attr(windows, test)] fn a() {}"), [""; 0]);
        let source = "#[cfg(all(test, not(target_feature = \"sse2\")))] mod unit;";
        assert!(contents(source).modules[0].off(Kind::Test).is_some());
    }

    #[test]
    fn a_test_inside_another_macro_is_not_a_test() {
        for source in [
            "macro_rules! later { ($($t:tt)*) => {}; } later! { #[test] fn a() {} }",
            "macro_rules! off { (never) => { #[test] fn a() {} }; () => {}; } off!();",
            "later!(mod m { #[test] fn a() {} });",
            "x::later![ #[test] fn a() {} ];",
        ] {
            assert_eq!(tests_in(source), [""; 0], "{source}");
        }
        // A macro of this file that only has the name of the real one.
        for source in [
            "macro_rules! proptest { ($($t:tt)*) => {}; } proptest! { #[test] fn a() {} }",
            "use later as proptest; proptest! { #[test] fn a() {} }",
        ] {
            assert_eq!(tests_in(source), [""; 0], "{source}");
        }
        // What stands around such a macro is read as before.
        let source = "#[cfg(any())] later! { { } mod x; } #[test] fn a() { if b != (c) {} }
            mod m { later!(); proptest::proptest! { #[test] fn d(x in 0..1) {} } }";
        assert_eq!(tests_in(source), ["a", "m::d"]);
        assert!(contents(source).modules.is_empty());
        // A block between parentheses has items of its own, which end as elsewhere.
        let source = "fn f() { g(|| { #[cfg(windows)] h(); #[test] fn a() {} }); }";
        assert_eq!(tests_in(source), ["a"]);
    }
}
