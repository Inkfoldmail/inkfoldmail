//! The first point of the rule on types (SCR-048), for the sources of this crate. The keys stand apart from
//! the attributes in this file, so that a search of the workspace finds none here.

use std::path::Path;

const KEYS: [&str; 4] = ["tag", "content", "untagged", "flatten"];

/// The names and signs of `source`, without comments and without what stands in quotes.
pub fn words(source: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = source;
    while let Some(first) = rest.chars().next() {
        let end = if rest.starts_with("//") {
            rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            block_comment(rest)
        } else if let Some(end) = quoted(rest) {
            end
        } else {
            let name = |c: char| c.is_alphanumeric() || c == '_';
            let end = rest.find(|c| !name(c)).unwrap_or(rest.len());
            let end = end.max(first.len_utf8());
            if !first.is_whitespace() {
                found.push(&rest[..end]);
            }
            end
        };
        rest = &rest[end..];
    }
    found
}

/// The length of the comment at the start. Comments nest.
fn block_comment(text: &str) -> usize {
    let mut depth = 0;
    let mut at = 0;
    while at < text.len() {
        let here = &text.as_bytes()[at..];
        let sign = here.starts_with(b"/*") || here.starts_with(b"*/");
        if here.starts_with(b"/*") {
            depth += 1;
        } else if sign {
            depth -= 1;
        }
        at += if sign { 2 } else { 1 };
        if depth == 0 {
            return at;
        }
    }
    text.len()
}

/// The length of the string or character at the start, if there is one. `'a` is a lifetime.
fn quoted(text: &str) -> Option<usize> {
    let raw = ["r", "br", "cr"].iter().find_map(|prefix| {
        let after = text.strip_prefix(prefix)?;
        let hashes = after.len() - after.trim_start_matches('#').len();
        after[hashes..].starts_with('"').then(|| {
            let start = prefix.len() + hashes + 1;
            let close = format!("\"{}", "#".repeat(hashes));
            let end = text[start..].find(&close);
            end.map_or(text.len(), |end| start + end + close.len())
        })
    });
    if raw.is_some() {
        return raw;
    }
    let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let mut inside = text[1..].chars();
    let character = inside.next() == Some('\\') || inside.next() == Some('\'');
    if quote == '\'' && !character {
        return None;
    }
    let mut escaped = false;
    let end = text[1..].find(|c| {
        let closes = c == quote && !escaped;
        escaped = c == '\\' && !escaped;
        closes
    });
    Some(end.map_or(text.len(), |end| end + 2))
}

/// The keys of the rule that stand in a `serde` attribute, one inside `cfg_attr` included. An attribute that
/// a macro puts together is not seen.
fn forbidden(source: &str) -> Vec<&str> {
    let words = words(source);
    let mut found = Vec::new();
    for (at, pair) in words.windows(2).enumerate() {
        if pair[0] != "serde" || !matches!(pair[1], "(" | "[" | "{") {
            continue;
        }
        let mut depth = 0;
        for word in &words[at + 1..] {
            match *word {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth -= 1,
                key if KEYS.contains(&key) => found.push(key),
                _ => {}
            }
            if depth == 0 {
                break;
            }
        }
    }
    found
}

pub fn sources(folder: &Path) -> std::io::Result<Vec<(String, String)>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            found.extend(sources(&path)?);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = std::fs::read_to_string(&path)?;
            found.push((path.display().to_string(), text));
        }
    }
    Ok(found)
}

#[test]
fn no_type_of_this_crate_uses_an_attribute_that_stores_a_value() {
    let sources = sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap();
    assert!(sources.iter().any(|(path, _)| path.ends_with("lib.rs")));
    for (path, text) in sources {
        assert_eq!(forbidden(&text), Vec::<&str>::new(), "{path}");
    }
}

#[test]
fn the_search_finds_each_key_in_every_form_of_the_attribute() {
    for key in KEYS {
        for planted in [
            // On a type, a variant and a field.
            "#[serde(KEY)] struct T;",
            r#"#[serde(KEY = "t")] enum T { A }"#,
            "enum T { A, #[serde(KEY)] B(u8) }",
            "struct T<'a> { a: &'a str, #[serde(KEY)] b: B }",
            // Beside other keys.
            r#"#[serde(deny_unknown_fields, rename(serialize = "a"), KEY = "t")] struct T;"#,
            // Over several lines, with comments between.
            "#[serde(\n    default,\n    // why )\n    KEY\n)]\nstruct T;",
            "# [ serde /* ( */ ( KEY ) ] struct T;",
            "#[serde{KEY}] struct T;",
            "#[cfg_attr(feature = \"a\", derive(D), serde(KEY))] struct T;",
            "#[cfg_attr(\n    all(),\n    serde(\n        KEY = \"t\",\n    ),\n)]\nstruct T;",
            // After what could be taken for the start of a comment or of a string.
            "const A: &str = \"/* // \\\"\"; #[serde(KEY)] struct T;",
            "const A: &str = r#\"\"/*\"#; #[serde(KEY)] struct T;",
            "const A: [char; 3] = ['\"', '\\'', '\\\\']; #[serde(KEY)] struct T;",
            "/* /* */ */ #[serde(KEY)] struct T;",
        ] {
            let planted = planted.replace("KEY", key);
            assert_eq!(forbidden(&planted), [key], "{planted}");
        }
    }
}

#[test]
fn the_search_passes_over_everything_else() {
    for key in KEYS {
        for planted in [
            "// #[serde(KEY)]\nstruct T;",
            "/// `#[serde(KEY)]`\nstruct T;",
            "//! `#[serde(KEY)]`",
            "/* a /* b */ #[serde(KEY)] */ struct T;",
            "#[serde(default, /* KEY */)] struct T;",
            "#[serde(rename = \"KEY\")] struct T;",
            "#[serde(rename = r#\"a\" KEY\"#)] struct T;",
            "const A: &str = \"#[serde(KEY)]\";",
            "#[serde(default)] struct T { KEY: u8 }",
            "#[other(KEY)] struct T;",
            "#[serde(KEY_id)] struct T;",
        ] {
            let planted = planted.replace("KEY", key);
            assert_eq!(forbidden(&planted), Vec::<&str>::new(), "{planted}");
        }
    }
}
