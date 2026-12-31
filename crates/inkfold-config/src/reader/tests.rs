use serde::Deserialize;
use serde::de::IgnoredAny;

use super::*;

/// The lists that SCR-033 names, for card T27c2.
const NAMED: Lists = Lists {
    arrays: &["edge_certificates"],
    tables: &[&["dkim"], &["edge", "seal_keys"], &["pins"]],
};

/// Reads any structure, so that the answer is that of the pass or of `toml`'s syntax.
fn read(text: &str) -> Option<Error> {
    parse::<IgnoredAny>(text.as_bytes(), &NAMED).err()
}

/// The pass alone.
fn pass(text: &str) -> Option<Error> {
    check(text, &NAMED).err()
}

/// `count` items: keys with a value, two items each, and for an odd count one key of two parts.
fn items(count: usize) -> String {
    let odd = if count % 2 == 1 { "a.b = 0\n" } else { "" };
    let pairs = (0..count / 2 - odd.len().min(1)).map(|number| format!("k{number} = 0\n"));
    pairs.chain([odd.into()]).collect()
}

#[test]
fn the_budget_has_2048_items() {
    assert_eq!(read(&items(2_048)), None);
    assert_eq!(read(&items(2_049)), Some(Error::Budget));
    assert_eq!(read(&items(2_050)), Some(Error::Budget));
}

/// SCR-033, decision 1: "330 items at its largest". Here each kind of item stands at the edge of the budget.
#[test]
fn every_part_header_value_and_element_is_an_item() {
    for (text, count) in [
        ("x = 1", 2),
        ("x.y = 1", 3),
        ("[x]", 2),
        ("[x.y]", 3),
        ("[[dkim]]", 2),
        ("[[edge.seal_keys]]\nepoch = 1\nkey = ''", 7),
        ("[[pins]]\naccount = ''\naik = ''", 6),
        ("x = {}", 2),
        ("x = {y = 1}", 4),
        ("edge_certificates = []", 2),
        ("edge_certificates = ['', '']", 4),
        ("edge_certificates = [{}, {}]", 4),
    ] {
        let fits = format!("{}{text}", items(2_048 - count));
        assert_eq!(read(&fits), None, "{text}");
        let over = format!("{}{text}", items(2_049 - count));
        assert_eq!(read(&over), Some(Error::Budget), "{text}");
    }
}

#[test]
fn a_key_or_a_header_has_4_parts() {
    for (four, five) in [
        ("a.b.c.d = 1", "a.b.c.d.e = 1"),
        ("[a.b.c.d]", "[a.b.c.d.e]"),
        ("x = {a.b.c.d = 1}", "x = {a.b.c.d.e = 1}"),
        ("a.'b'.\"c\".d = 1", "a.'b'.\"c\".d.'e' = 1"),
        ("[a.b.c.d]\na.b.c.d = 1", "[a]\na . b . c . d . e = 1"),
    ] {
        assert_eq!(read(four), None, "{four}");
        assert_eq!(read(five), Some(Error::Budget), "{five}");
    }
    // Two keys without a value are two keys: a syntax error, and none of the budget.
    assert_eq!(read("a.b.c\nd.e.f"), Some(Error::Shape));
    assert_eq!(pass("a.b.c\nd.e.f"), None);
}

#[test]
fn four_arrays_and_inline_tables_may_be_open_at_once() {
    let tables = |depth: usize| format!("x = {}1{}", "{a = ".repeat(depth), "}".repeat(depth));
    assert_eq!(read(&tables(4)), None);
    assert_eq!(read(&tables(5)), Some(Error::Budget));
    // A closed one no longer counts.
    let row = |count: usize| (0..count).map(|n| format!("k{n} = {{a = {{}}}}\n"));
    assert_eq!(read(&row(20).collect::<String>()), None);
    let lists = (0..20).map(|n| format!("[t{n}]\nedge_certificates = ['']\n"));
    assert_eq!(read(&lists.collect::<String>()), None);
    assert_eq!(read("edge_certificates = [{a = {b = {}}}]"), None);
    assert_eq!(
        read("edge_certificates = [{a = {b = {c = {}}}}]"),
        Some(Error::Budget)
    );
    // Five brackets are over the budget also where no array may be.
    assert_eq!(read("x = [[[[]]]]"), Some(Error::Shape));
    assert_eq!(read("x = [[[[[]]]]]"), Some(Error::Budget));
}

#[test]
fn a_syntax_error_does_not_hide_what_is_over_the_budget() {
    for over in [
        items(2_049),
        "a.b.c.d.e = 1\n".into(),
        "x = {a={a={a={a={}}}}}\n".into(),
        "x = [[[[[]]]]]\n".into(),
    ] {
        for text in [
            format!("{over}= ="),
            format!("{over}[[["),
            format!("= =\n{over}"),
        ] {
            assert_eq!(read(&text), Some(Error::Budget), "{text}");
        }
    }
}

/// `toml` alone goes through 80 levels of 80 parts. A file of `[` only is a list of tables that has no name.
#[test]
fn deep_and_wide_files_are_refused_by_the_pass() {
    let parts = vec!["a"; 80].join(".");
    let deep = format!("{parts} = {{").repeat(80) + &"}".repeat(80);
    assert_eq!(pass(&deep), Some(Error::Budget));

    let brackets = "[".repeat(65_536 - 64);
    assert_eq!(pass(&brackets), Some(Error::Shape));
    // As a value, where the parser would call itself for each.
    for start in ["x = ", "edge_certificates = ", "x = {a = "] {
        assert_eq!(pass(&format!("{start}{brackets}")), Some(Error::Budget));
    }
    let tables = "{a=".repeat(20_000);
    assert_eq!(pass(&format!("x = {tables}")), Some(Error::Budget));
}

#[test]
fn a_list_stands_only_where_the_schema_has_one() {
    for fine in [
        "edge_certificates = ['a', 'b']",
        "link.edge_certificates = ['a']",
        "[link]\nedge_certificates = [\n 'a', # one\n]",
        "link = {edge_certificates = []}",
        "[[dkim]]\n[[dkim]]\nx = 1",
        "[[edge.seal_keys]]",
        "[edge]\nx = 1\n[[edge.seal_keys]]",
    ] {
        assert_eq!(read(fine), None, "{fine}");
    }
    for bad in [
        "x = []",
        "edge_certificates.x = []",
        "\"edge_certificates\" = []",
        "'edge_certificates' = []",
        "edge_certificate = []",
        "edge_certificates = [[]]",
        "edge_certificates = ['a', []]",
        "edge_certificates = [{x = 1}, []]",
        // The element before ends with the listed key, and the array is still an element.
        "edge_certificates = [{edge_certificates = 1}, []]",
        "edge_certificates = [{edge_certificates = {}}, []]",
        "edge_certificates = {x = []}",
        "dkim = []",
        "dkim = [{x = 1}]",
        "edge.seal_keys = []",
        "[[link]]",
        "[[edge]]",
        "[[seal_keys]]",
        "[[edge.dkim]]",
        "[[dkim.edge]]",
        "[[dkim.x]]",
        "[['dkim']]",
        "[[edge.\"seal_keys\"]]",
        // A listed one before or behind does not make up for it.
        "[[link]]\n[[dkim]]\n[[dkim]]",
        "[[dkim]]\n[[dkim]]\n[[link]]",
    ] {
        assert_eq!(read(bad), Some(Error::Shape), "{bad}");
        assert_eq!(pass(bad), Some(Error::Shape), "{bad}");
        // It is TOML, so nothing but the pass refuses it.
        assert!(toml::from_str::<IgnoredAny>(bad).is_ok(), "{bad}");
    }
}

#[derive(Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct Outer {
    t: Table,
}

#[derive(Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct Table {
    #[serde(default)]
    a: Option<Inner>,
}

#[derive(Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct Inner {
    #[serde(default)]
    b: String,
}

/// A derived reader takes an array for a structure, by position (SCR-048). `toml` alone accepts each of these.
#[test]
fn inv_8_an_array_for_a_structure_is_refused() {
    let table = |b: &str| Outer {
        t: Table {
            a: Some(Inner { b: b.into() }),
        },
    };
    for (text, meant) in [
        ("t = [[\"x\"]]", table("x")),
        (
            "t = []",
            Outer {
                t: Table { a: None },
            },
        ),
        ("[[t]]\nb = \"x\"", table("x")),
        ("t = {a = [\"x\"]}", table("x")),
    ] {
        assert_eq!(toml::from_str::<Outer>(text).unwrap(), meant, "{text}");
        let refused = parse::<Outer>(text.as_bytes(), &NAMED);
        assert_eq!(refused, Err(Error::Shape), "{text}");
    }
    let written_out = parse::<Outer>(b"t = {a = {b = \"x\"}}", &NAMED);
    assert_eq!(written_out, Ok(table("x")));
}

/// Goes down as far as the text does, a frame for each level.
#[derive(Deserialize)]
struct Deep {
    #[serde(default)]
    a: Option<Box<Deep>>,
    #[serde(default)]
    end: i64,
}

impl Deep {
    fn levels(&self) -> usize {
        1 + self.a.as_ref().map_or(self.end_level(), |a| a.levels())
    }

    fn end_level(&self) -> usize {
        usize::from(self.end == 1)
    }
}

/// A header of 4 parts and five keys of 4: the 24 levels of SCR-033, decision 1. `load` runs on the main thread, which has
/// 8 MiB. A thread with a small part of it is enough. What is needed is measured in `plan/status/T27c1.md`.
#[test]
fn inv_5_the_deepest_file_of_the_budget_is_read_on_a_small_stack() {
    let tables = "a.a.a.a = {".repeat(4);
    let deepest = format!("[a.a.a.a]\n{tables}a.a.a.end = 1}}}}}}}}");
    let kib = std::env::var("T27C1_STACK_KIB").map_or(1024, |text| text.parse().unwrap());
    let read = move || parse::<Deep>(deepest.as_bytes(), &NAMED).map(|deep| deep.levels());
    let thread = std::thread::Builder::new().stack_size(kib << 10);
    // The root is one more.
    assert_eq!(thread.spawn(read).unwrap().join().unwrap(), Ok(1 + 24));
}
