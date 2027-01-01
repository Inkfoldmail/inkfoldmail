//! The tests of card T23b1. The examples are those of RFC 8461, without the page's indentation.

use proptest::prelude::*;

use super::*;

const RECORD: &str = "v=STSv1; id=20160831085700Z;";
const SECTION_3_2: &str = "version: STSv1\nmode: enforce\nmx: mail.example.com\nmx: *.example.net\n\
                           mx: backupmx.example.com\nmax_age: 604800\n";
const APPENDIX_A: &str = "version: STSv1\nmode: testing\nmx: mx1.example.com\nmx: mx2.example.com\n\
                          mx: mx.backup-example.com\nmax_age: 1296000\n";

fn txt(records: &[&[&str]]) -> Option<PolicyId> {
    let records: Vec<Vec<&[u8]>> = records
        .iter()
        .map(|strings| strings.iter().map(|s| s.as_bytes()).collect())
        .collect();
    let records: Vec<&[&[u8]]> = records.iter().map(Vec::as_slice).collect();
    read_txt(&records, &mut Budget::new(1 << 20)).unwrap()
}

fn one(record: &str) -> Option<PolicyId> {
    txt(&[&[record]])
}

fn id(text: &str) -> PolicyId {
    PolicyId(text.as_bytes().into())
}

fn policy(body: &str) -> Result<Policy, PolicyError> {
    read_policy(body.as_bytes(), &mut Budget::new(1 << 20))
}

fn error(body: &str) -> PolicyError {
    policy(body).unwrap_err()
}

/// A policy in mode `none` with one more line, so that only that line can be refused.
fn with_line(line: &str) -> Result<Policy, PolicyError> {
    policy(&format!("version: STSv1\nmode: none\nmax_age: 1\n{line}\n"))
}

fn with_mx(mx: &str) -> Result<Policy, PolicyError> {
    with_line(&format!("mx: {mx}"))
}

#[test]
fn the_examples_of_the_rfc_are_read_with_lf_and_with_crlf() {
    assert_eq!(one(RECORD), Some(id("20160831085700Z")));
    for (body, mode, age, host) in [
        (SECTION_3_2, Mode::Enforce, 604_800, "a.example.net"),
        (
            APPENDIX_A,
            Mode::Testing,
            1_296_000,
            "mx.backup-example.com",
        ),
    ] {
        for body in [body.to_owned(), body.replace('\n', "\r\n")] {
            let read = policy(&body).unwrap();
            assert_eq!(read.mode(), mode);
            assert_eq!(read.max_age(), age);
            assert!(read.allows(host));
            assert!(!read.allows("mail.example.org"));
        }
    }
}

#[test]
fn the_strings_of_a_record_are_joined_with_nothing_between() {
    assert_eq!(txt(&[&["v=STSv1; i", "d=ab", "c"]]), Some(id("abc")));
}

#[test]
fn of_more_records_exactly_one_must_begin_with_the_version() {
    assert_eq!(txt(&[]), None);
    assert_eq!(txt(&[&["v=STSv1; id=a"], &["v=STSv1; id=b"]]), None);
    assert_eq!(txt(&[&["v=spf1 -all"], &["v=STSv1; id=a"]]), Some(id("a")));
    assert_eq!(txt(&[&["v=spf1 -all"], &["v=spf1 ~all"]]), None);
    // The filter asks for `v=STSv1;`, the grammar also takes a space before the `;`.
    assert_eq!(one("v=STSv1 ; id=a"), Some(id("a")));
    assert_eq!(
        txt(&[&["v=STSv1 ; id=a"], &["v=STSv1; id=b"]]),
        Some(id("b"))
    );
}

#[test]
fn the_shape_of_a_record() {
    for record in [
        "v=STSv1;id=a",
        "v=STSv1 \t; \tid=a",
        "v=STSv1; id=a \t; ",
        "v=STSv1; x=y; id=a",
        "v=STSv1; 0_-.=!:<>~; id=a",
        &format!("v=STSv1; {}=y; id=a", "n".repeat(32)),
    ] {
        assert_eq!(one(record), Some(id("a")), "{record:?}");
    }
    for record in [
        "",
        "v=STSv1",
        "v=STSv1;",
        "v=STSv1 id=a",
        "v=STSv1x; id=a",
        " v=STSv1; id=a",
        "V=STSv1; id=a",
        "v=stsv1; id=a",
        "v=STSv1; ID=a",
        "v=STSv1; id=a ",
        "v=STSv1;; id=a",
        "v=STSv1; id=a;;",
        "v=STSv1; id=a; x",
        "v=STSv1; id=a; x=",
        "v=STSv1; id=a; =y",
        "v=STSv1; id=a; _x=y",
        "v=STSv1; id=a; x=y=z",
        "v=STSv1; id=a; x=y z",
        "v=STSv1; id=a; x =y",
        "v=STSv1; id=a; x=\u{7f}",
        "v=STSv1; id=a; x=é",
        &format!("v=STSv1; {}=y; id=a", "n".repeat(33)),
    ] {
        assert_eq!(one(record), None, "{record:?}");
    }
}

#[test]
fn only_the_first_id_counts() {
    let long = "a".repeat(32);
    assert_eq!(one(&format!("v=STSv1; id={long}")), Some(id(&long)));
    assert_eq!(one(&format!("v=STSv1; id={long}a")), None);
    assert_eq!(one("v=STSv1; id=a-b"), None);
    assert_eq!(one("v=STSv1; id=a; id=b"), Some(id("a")));
    assert_eq!(one("v=STSv1; id=a; id=a-b"), Some(id("a")));
    assert_eq!(one("v=STSv1; id=a-b; id=abc"), None);
    assert_eq!(one("v=STSv1; x=y"), None);
}

#[test]
fn each_error_of_a_policy_with_its_smallest_input() {
    assert_eq!(error("x"), PolicyError::Line);
    assert_eq!(error("version:x"), PolicyError::Version);
    assert_eq!(error("mode:x"), PolicyError::Mode);
    assert_eq!(error("max_age:x"), PolicyError::MaxAge);
    assert_eq!(error("mx:."), PolicyError::Mx);
    assert_eq!(error(""), PolicyError::Missing);
    assert_eq!(
        read_policy(b"x", &mut Budget::new(0)).unwrap_err(),
        PolicyError::OverBudget
    );
}

#[test]
fn every_part_that_is_required_is_asked_for() {
    for body in [
        "mode: none\nmax_age: 1",
        "version: STSv1\nmax_age: 1",
        "version: STSv1\nmode: none",
        "version: STSv1\nmode: enforce\nmax_age: 1",
        "version: STSv1\nmode: testing\nmax_age: 1",
    ] {
        assert_eq!(error(body), PolicyError::Missing, "{body:?}");
    }
    let none = policy("version: STSv1\nmode: none\nmax_age: 0").unwrap();
    assert_eq!((none.mode(), none.max_age()), (Mode::None, 0));
    assert!(!none.allows("mail.example.com"));
}

#[test]
fn the_shape_of_a_line() {
    let name = "n".repeat(32);
    for line in [
        "",
        " \t ",
        "x:y",
        "x:\t y \t",
        "x: y z",
        "x: é",
        "0_-.: y",
        &format!("{name}: y"),
    ] {
        assert!(with_line(line).is_ok(), "{line:?}");
    }
    for line in [
        "x",
        ":y",
        "x:",
        "x: \t",
        "x :y",
        " x: y",
        "_x: y",
        "x y: z",
        "x: a\tb",
        "x: a\u{1f}b",
        "x: a\u{7f}b",
        "x: a\rb",
        "x: y\r\r",
        &format!("{name}n: y"),
    ] {
        assert_eq!(with_line(line).unwrap_err(), PolicyError::Line, "{line:?}");
    }
    // The last line needs no end, and a CR there is not before an LF.
    assert!(policy("version: STSv1\nmode: none\nmax_age: 1").is_ok());
    assert_eq!(
        error("version: STSv1\nmode: none\nmax_age: 1\r"),
        PolicyError::Line
    );
    assert_eq!(
        read_policy(b"x: \xff", &mut Budget::new(9)).unwrap_err(),
        PolicyError::Line
    );
}

#[test]
fn version_and_mode_are_exact() {
    for value in ["STSv2", "stsv1", "STSv1x"] {
        assert_eq!(error(&format!("version: {value}")), PolicyError::Version);
    }
    for value in ["Enforce", "NONE", "enforced", "off"] {
        assert_eq!(error(&format!("mode: {value}")), PolicyError::Mode);
    }
    // The names are case-sensitive, so this is an unknown field.
    assert_eq!(
        error("Version: STSv1\nmode: none\nmax_age: 1"),
        PolicyError::Missing
    );
}

#[test]
fn the_first_of_a_field_counts_and_mx_repeats() {
    let read = policy(
        "version: STSv1\nversion: STSv2\nmode: enforce\nmode: none\nmode: bogus\nmax_age: 7\n\
         max_age: x\nmx: a.example.com\nmx: b.example.com\n",
    )
    .unwrap();
    assert_eq!((read.mode(), read.max_age()), (Mode::Enforce, 7));
    assert!(read.allows("a.example.com") && read.allows("b.example.com"));
}

#[test]
fn max_age_is_one_to_ten_digits_and_is_capped() {
    let age = |value: &str| {
        policy(&format!("version: STSv1\nmode: none\nmax_age: {value}")).map(|read| read.max_age())
    };
    assert_eq!(age("31557599"), Ok(31_557_599));
    assert_eq!(age("31557600"), Ok(31_557_600));
    assert_eq!(age("31557601"), Ok(31_557_600));
    assert_eq!(age("9999999999"), Ok(31_557_600));
    assert_eq!(age("0000000001"), Ok(1));
    for value in ["10000000000", "00000000001", "+5", "-5", "5s", "1.5"] {
        assert_eq!(age(value), Err(PolicyError::MaxAge), "{value}");
    }
}

#[test]
fn the_first_bad_line_gives_the_error() {
    assert_eq!(error("mode: x\nx"), PolicyError::Mode);
    assert_eq!(error("x\nmode: x"), PolicyError::Line);
}

#[test]
fn an_mx_pattern_is_a_domain_with_or_without_a_star() {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    assert_eq!(longest.len(), 253);
    let full = format!("{label}.{label}.{label}.{label}");
    assert_eq!(full.len(), 255);
    for mx in [
        "a",
        "A-1.example.com",
        "xn--bcher-kva.example",
        "*.a",
        &label,
        &full,
        &format!("*.{full}"),
    ] {
        assert!(with_mx(mx).is_ok(), "{mx:?}");
    }
    let too_long = format!("{label}.{label}.{label}.{}.a", "a".repeat(62));
    assert_eq!(too_long.len(), 256);
    for mx in [
        "a.",
        ".a",
        "a..b",
        "-a",
        "a-",
        "a.-b",
        "a_b",
        "é.example",
        "a b",
        "*",
        "*.",
        "a.*.b",
        "*a.b",
        "*.*.a",
        &format!("{label}a"),
        &too_long,
    ] {
        assert_eq!(with_mx(mx).unwrap_err(), PolicyError::Mx, "{mx:?}");
    }
}

#[test]
fn allows_compares_whole_labels() {
    let exact = with_mx("Mail.Example.com").unwrap();
    for host in ["mail.example.com", "MAIL.EXAMPLE.COM", "mail.example.com."] {
        assert!(exact.allows(host), "{host:?}");
    }
    for host in [
        "",
        ".",
        "mail.example.com..",
        "a.mail.example.com",
        "xmail.example.com",
        "mail_x.example.com",
    ] {
        assert!(!exact.allows(host), "{host:?}");
    }
    let star = with_mx("*.example.net").unwrap();
    for host in ["mail.example.net", "MAIL.Example.NET", "mail.example.net."] {
        assert!(star.allows(host), "{host:?}");
    }
    for host in [
        "example.net",
        "a.b.example.net",
        ".example.net",
        "xexample.net",
        "*example.net",
        "é.example.net",
    ] {
        assert!(!star.allows(host), "{host:?}");
    }
    let host = |label: usize| format!("{}.example.net", "a".repeat(label));
    assert_eq!(host(243).len(), 255);
    assert!(!star.allows(&host(243)));
    assert!(!star.allows(&format!("{}.", host(243))));
    assert!(!star.allows(&host(244)));
}

#[test]
fn allows_under_a_star_only_a_name_of_the_grammar() {
    let star = with_mx("*.example.net").unwrap();
    let longest = format!("{}.example.net", "a".repeat(63));
    assert!(star.allows(&longest));
    assert!(star.allows(&format!("{longest}.")));
    for host in [
        "a b.example.net",
        "*.example.net",
        "a\\.example.net",
        "a\0.example.net",
        "a\n.example.net",
        "a_b.example.net",
        "-a-.example.net",
        &format!("{}.example.net", "a".repeat(64)),
    ] {
        assert!(!star.allows(host), "{host:?}");
    }
}

#[test]
fn a_budget_one_byte_short_reads_nothing() {
    let strings: &[&[u8]] = &[b"v=STSv1; ", b"id=a"];
    let mut budget = Budget::new(13);
    assert_eq!(read_txt(&[strings], &mut budget), Ok(Some(id("a"))));
    assert_eq!(budget, Budget::new(0));
    let mut budget = Budget::new(12);
    assert_eq!(read_txt(&[strings], &mut budget), Err(OverBudget));
    // Nothing was taken, and two records are charged together.
    assert_eq!(budget, Budget::new(12));
    assert_eq!(
        read_txt(&[strings, strings], &mut Budget::new(25)),
        Err(OverBudget)
    );

    let body = SECTION_3_2.as_bytes();
    let mut budget = Budget::new(body.len());
    assert!(read_policy(body, &mut budget).is_ok());
    assert_eq!(budget, Budget::new(0));
    assert_eq!(
        read_policy(body, &mut Budget::new(body.len() - 1)).unwrap_err(),
        PolicyError::OverBudget
    );
    // The budget comes before the bytes are looked at.
    assert_eq!(
        read_policy(b"\xff\xff", &mut Budget::new(1)).unwrap_err(),
        PolicyError::OverBudget
    );
}

#[test]
fn inv_7_no_debug_text_has_a_byte_of_the_input() {
    let read = one(RECORD).unwrap();
    assert_eq!(format!("{read:?}"), "PolicyId(..)");
    let read = policy(SECTION_3_2).unwrap();
    assert_eq!(
        format!("{read:?}"),
        "Policy { mode: Enforce, max_age: 604800, patterns: 3 }"
    );
}

proptest! {
    #[test]
    fn any_bytes_give_a_result(
        records in prop::collection::vec(
            prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 0..4), 0..4),
        body in prop::collection::vec(any::<u8>(), 0..200),
        host in ".{0,40}",
    ) {
        let records: Vec<Vec<&[u8]>> =
            records.iter().map(|strings| strings.iter().map(Vec::as_slice).collect()).collect();
        let records: Vec<&[&[u8]]> = records.iter().map(Vec::as_slice).collect();
        // All of the input is inside the budget.
        prop_assert!(read_txt(&records, &mut Budget::new(1_000)).is_ok());
        let read = read_policy(&body, &mut Budget::new(1_000));
        prop_assert_ne!(read.err(), Some(PolicyError::OverBudget));
        let star = with_mx("*.example.net").unwrap();
        prop_assert_eq!(star.allows(&host), star.allows(&host.to_ascii_uppercase()));
    }

    #[test]
    fn an_accepted_pattern_allows_its_own_names(
        domain in prop::collection::vec("[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", 1..5)
            .prop_map(|labels| labels.join("."))
            .prop_filter("too long", |domain| domain.len() <= 253),
    ) {
        prop_assert!(with_mx(&domain).unwrap().allows(&domain));
        let star = with_mx(&format!("*.{domain}")).unwrap();
        let under = format!("a.{domain}");
        prop_assert!(star.allows(&under));
        prop_assert!(!star.allows(&domain));
    }
}
