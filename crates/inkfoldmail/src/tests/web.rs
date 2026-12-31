//! The two checks on the web name (card T44c1), on answers that DNS can give.

use super::*;
use crate::options::Web;
use crate::web::{judge, not_checked};

const ACCOUNT: &str = "https://ca.example.net/acct/1";
const RIGHT: &str =
    "ca.example.net; validationmethods=tls-alpn-01; accounturi=https://ca.example.net/acct/1";
const AT_NAME: &str = "CAA mail.example.org.";
const AT_PARENT: &str = "CAA example.org.";

const ADDRESS_PASS: &str = "PASS web address: the name leads to the edge and nowhere else";
const ADDRESS_FAIL: &str = "FAIL web address: the name does not lead to exactly the edge's addresses; point its A and AAAA records at the edge and remove the others";
const CAA_PASS: &str = "PASS CAA: the CAA set that counts for this name names this vault's account and method alone; DNSSEC was not checked";
const NONE: &str = "FAIL CAA: no CAA record at this name or above it, so any authority may issue; DNSSEC was not checked";
const NO_ANSWER: &str = "no usable answer; check the resolver and try again";
const LIMIT: &str = "there is more to look up than this check allows";

const ACCOUNT_WRONG: &str =
    "an issue record lets another account in: it has no accounturi, or another one";
const METHOD: &str = "an issue record does not limit validationmethods to tls-alpn-01 alone";
const FORM: &str =
    "an issue record is not an authority with accounturi and validationmethods alone";
const AUTHORITIES: &str = "two issue records name different authorities";
const NO_ISSUE: &str = "there is no issue record, so any authority may issue";
const NO_WILD: &str = "there is no issuewild record with the value \";\"";
const WILD: &str = "an issuewild record names somebody who may issue a wildcard certificate";
const CRITICAL: &str =
    "a record with an unknown tag is marked critical, so no certificate is issued";

fn web(ipv6: bool) -> Web {
    Web {
        name: domain("mail.example.org"),
        ca_account: ACCOUNT.to_owned(),
        edge_ipv4: "192.0.2.10".parse().unwrap(),
        edge_ipv6: ipv6.then(|| "2001:db8::10".parse().unwrap()),
        resolver: ip("192.0.2.53"),
    }
}

type Caa = (bool, &'static str, Vec<u8>);

fn issue(value: &str) -> Caa {
    (false, "issue", value.into())
}

fn wild() -> Caa {
    (false, "issuewild", ";".into())
}

fn right() -> Vec<Caa> {
    vec![issue(RIGHT), wild()]
}

/// The records of SCR-079, change 4.
fn zone() -> FakeDns {
    FakeDns::default()
        .with("A mail.example.org.", Reply::A(vec!["192.0.2.10"]))
        .with("AAAA mail.example.org.", Reply::Aaaa(vec!["2001:db8::10"]))
        .with(AT_NAME, Reply::Caa(right()))
}

/// The two lines, the outcome and the rest with one space between them.
fn lines(web: &Web, dns: &FakeDns) -> [String; 2] {
    let facts = wait(gather_web(web, dns, dns));
    judge(web, &facts).map(|line| format!("{} {}: {}", line.outcome.word(), line.name, line.text))
}

fn address_line(web: &Web, dns: &FakeDns) -> String {
    let [address, _] = lines(web, dns);
    address
}

fn caa_line(dns: &FakeDns) -> String {
    let [_, caa] = lines(&web(true), dns);
    caa
}

fn caa_of(records: Vec<Caa>) -> String {
    caa_line(&zone().with(AT_NAME, Reply::Caa(records)))
}

fn wrong(owner: &str, reason: &str) -> String {
    format!("FAIL CAA: at {owner}: {reason}; DNSSEC was not checked")
}

fn wrong_here(reason: &str) -> String {
    wrong("mail.example.org", reason)
}

#[test]
fn right_records_pass_and_these_are_the_questions() {
    let dns = zone();
    assert_eq!(lines(&web(true), &dns), [ADDRESS_PASS, CAA_PASS]);
    assert_eq!(
        dns.asked(),
        ["A mail.example.org.", "AAAA mail.example.org.", AT_NAME]
    );
}

#[test]
fn the_addresses_are_the_edges_and_no_other() {
    let too_many = zone().with(
        "A mail.example.org.",
        Reply::A(vec!["192.0.2.10", "198.51.100.7"]),
    );
    assert_eq!(address_line(&web(true), &too_many), ADDRESS_FAIL);
    let other_v6 = zone().with(
        "AAAA mail.example.org.",
        Reply::Aaaa(vec!["2001:db8::10", "2001:db8::11"]),
    );
    assert_eq!(address_line(&web(true), &other_v6), ADDRESS_FAIL);
    // An IPv6 address, and the edge has none.
    assert_eq!(address_line(&web(false), &zone()), ADDRESS_FAIL);
    let only_v4 = zone().with("AAAA mail.example.org.", Reply::NoData);
    assert_eq!(address_line(&web(false), &only_v4), ADDRESS_PASS);
    // The edge has an IPv6 address and the name does not lead there.
    assert_eq!(address_line(&web(true), &only_v4), ADDRESS_FAIL);
    let only_v6 = zone().with("A mail.example.org.", Reply::NoData);
    assert_eq!(address_line(&web(true), &only_v6), ADDRESS_FAIL);
    assert_eq!(address_line(&web(true), &FakeDns::default()), ADDRESS_FAIL);
}

#[test]
fn no_caa_record_anywhere_fails_and_the_root_is_not_asked() {
    let dns = zone().with(AT_NAME, Reply::NoData);
    assert_eq!(caa_line(&dns), NONE);
    assert_eq!(dns.asked()[2..], [AT_NAME, AT_PARENT, "CAA org."]);
    assert_eq!(caa_of(Vec::new()), NONE);
}

#[test]
fn a_set_at_a_parent_counts_when_there_is_none_below() {
    let parent = |records| {
        zone()
            .with(AT_NAME, Reply::NoData)
            .with(AT_PARENT, Reply::Caa(records))
    };
    let dns = parent(right());
    assert_eq!(caa_line(&dns), CAA_PASS);
    assert_eq!(dns.asked()[2..], [AT_NAME, AT_PARENT]);
    assert_eq!(
        caa_line(&parent(vec![issue("ca.example.net"), wild()])),
        wrong("example.org", ACCOUNT_WRONG)
    );
}

#[test]
fn the_first_set_counts_also_when_it_restricts_nothing() {
    let iodef = (false, "iodef", "mailto:security@example.org".into());
    let dns = zone()
        .with(AT_NAME, Reply::Caa(vec![iodef]))
        .with(AT_PARENT, Reply::Caa(right()));
    assert_eq!(caa_line(&dns), wrong_here(NO_ISSUE));
    assert_eq!(dns.asked()[2..], [AT_NAME]);
    assert_eq!(caa_of(vec![wild()]), wrong_here(NO_ISSUE));
}

#[test]
fn every_issue_record_lets_in_this_account_and_nobody_else() {
    let account = "accounturi=https://ca.example.net/acct/1";
    let method = "validationmethods=tls-alpn-01";
    for (value, reason) in [
        ("ca.example.net".to_owned(), ACCOUNT_WRONG),
        (format!("ca.example.net; {method}"), ACCOUNT_WRONG),
        (
            format!("ca.example.net; {method}; {account}0"),
            ACCOUNT_WRONG,
        ),
        (
            format!(
                "ca.example.net; {method}; {}",
                account.to_uppercase().replace("ACCOUNTURI", "accounturi")
            ),
            ACCOUNT_WRONG,
        ),
        (format!("ca.example.net; {account}"), METHOD),
        (
            format!("ca.example.net; {account}; validationmethods="),
            METHOD,
        ),
        (
            format!("ca.example.net; {account}; {method},http-01"),
            METHOD,
        ),
        (
            format!("ca.example.net; {account}; validationmethods=TLS-ALPN-01"),
            METHOD,
        ),
        (String::new(), FORM),
        (";".to_owned(), FORM),
        ("%%%%%".to_owned(), FORM),
        (format!("; {method}; {account}"), FORM),
        (format!("-ca.example.net; {method}; {account}"), FORM),
        (format!("ca-.example.net; {method}; {account}"), FORM),
        (format!("ca.example.net.; {method}; {account}"), FORM),
        (format!("ca example.net; {method}; {account}"), FORM),
        (format!("ca.example.net; {method}; {account};"), FORM),
        (format!("ca.example.net; {method} {account}"), FORM),
        (
            format!("ca.example.net; {method}; AccountURI=https://ca.example.net/acct/1"),
            FORM,
        ),
        (
            format!("ca.example.net; {method}; {account}; {account}"),
            FORM,
        ),
        (
            format!("ca.example.net; {method}; {method}; {account}"),
            FORM,
        ),
        (
            format!("ca.example.net; {method}; {account}; other=1"),
            FORM,
        ),
        (format!("ca.example.net; {method}; {account}; other"), FORM),
    ] {
        // Alone, and beside a right record: the records add up.
        assert_eq!(
            caa_of(vec![issue(&value), wild()]),
            wrong_here(reason),
            "{value}"
        );
        assert_eq!(
            caa_of(vec![issue(RIGHT), issue(&value), wild()]),
            wrong_here(reason),
            "{value}"
        );
    }
}

#[test]
fn a_right_value_may_be_written_with_spaces_and_in_the_other_order() {
    let value = "\tca.example.net ;accounturi = https://ca.example.net/acct/1\t; validationmethods=tls-alpn-01 ";
    assert_eq!(caa_of(vec![issue(value), wild()]), CAA_PASS);
}

#[test]
fn two_issue_records_name_one_authority() {
    let other = RIGHT.replacen("ca.example.net", "ca.example.org", 1);
    let upper = RIGHT.replacen("ca.example.net", "CA.Example.NET", 1);
    assert_eq!(caa_of(vec![issue(RIGHT), issue(&upper), wild()]), CAA_PASS);
    assert_eq!(
        caa_of(vec![issue(RIGHT), issue(&other), wild()]),
        wrong_here(AUTHORITIES)
    );
}

#[test]
fn tags_match_without_regard_to_case() {
    let tag = |tag, value: &str| (false, tag, value.into());
    assert_eq!(
        caa_of(vec![tag("ISSUE", RIGHT), tag("IssueWild", ";")]),
        CAA_PASS
    );
    assert_eq!(
        caa_of(vec![issue(RIGHT), tag("Issue", "ca.example.org"), wild()]),
        wrong_here(ACCOUNT_WRONG)
    );
}

#[test]
fn issuewild_is_there_and_names_nobody() {
    let wildcard = |value: &str| (false, "issuewild", value.into());
    assert_eq!(caa_of(vec![issue(RIGHT)]), wrong_here(NO_WILD));
    for value in ["", " ; "] {
        assert_eq!(caa_of(vec![issue(RIGHT), wildcard(value)]), CAA_PASS);
    }
    for value in [RIGHT, "ca.example.org", "%%%%%", "; a=b"] {
        assert_eq!(
            caa_of(vec![issue(RIGHT), wild(), wildcard(value)]),
            wrong_here(WILD),
            "{value}"
        );
    }
}

#[test]
fn white_space_is_space_and_tab_and_nothing_else() {
    for space in ["\n", "\r", "\x0c"] {
        for value in [format!("{space};"), format!(";{space}"), space.to_owned()] {
            let extra = (false, "issuewild", value.clone().into_bytes());
            assert_eq!(
                caa_of(vec![issue(RIGHT), wild(), extra]),
                wrong_here(WILD),
                "{value:?}"
            );
        }
        for value in [format!("{space}{RIGHT}"), format!("{RIGHT}{space}")] {
            assert_ne!(caa_of(vec![issue(&value), wild()]), CAA_PASS, "{value:?}");
        }
    }
}

#[test]
fn a_value_that_is_not_utf_8_is_not_the_form() {
    let mut value = RIGHT.as_bytes().to_vec();
    value.insert(0, 0xff);
    let odd = (false, "issue", value);
    assert_eq!(caa_of(vec![odd.clone(), wild()]), wrong_here(FORM));
    assert_eq!(caa_of(vec![issue(RIGHT), odd, wild()]), wrong_here(FORM));
    let odd = (false, "issuewild", vec![b';', 0xff]);
    assert_eq!(caa_of(vec![issue(RIGHT), wild(), odd]), wrong_here(WILD));
}

/// What `main` calls: with a web name the lines are judged on answers, without one nothing is made.
#[test]
fn a_web_name_is_asked_about_and_without_one_no_resolver_is_made() {
    let told = |lines: [crate::vault_files::Line; 2]| lines.map(|line| line.outcome);
    let clock = FakeDns::default();
    let web = web(true);
    let fake = |server| {
        assert_eq!(server, web.resolver);
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        Ok((runtime, zone()))
    };
    let lines = crate::web_lines(Some(&web), fake, &clock).unwrap();
    assert_eq!(told(lines), [Outcome::Pass; 2]);
    let none = |_| -> Result<(tokio::runtime::Runtime, FakeDns), Box<dyn std::error::Error>> {
        panic!("a resolver was made");
    };
    let lines = crate::web_lines(None, none, &clock).unwrap();
    assert_eq!(told(lines), [Outcome::NotChecked; 2]);
}

#[test]
fn an_unknown_tag_fails_only_when_it_is_critical() {
    let other = |critical, tag| (critical, tag, b"x".to_vec());
    let with = |extra| caa_of(vec![issue(RIGHT), wild(), extra]);
    assert_eq!(with(other(true, "tbs")), wrong_here(CRITICAL));
    assert_eq!(with(other(false, "tbs")), CAA_PASS);
    assert_eq!(with(other(true, "IODEF")), CAA_PASS);
    assert_eq!(
        caa_of(vec![
            (true, "issue", RIGHT.into()),
            (true, "issuewild", ";".into())
        ]),
        CAA_PASS
    );
}

#[test]
fn a_question_without_an_answer_is_a_fail_and_ends_the_climb() {
    let caa = format!("FAIL CAA: {NO_ANSWER}; DNSSEC was not checked");
    let address = format!("FAIL web address: {NO_ANSWER}");
    for reply in [
        Reply::Temporary,
        Reply::NoAnswer,
        Reply::A(vec!["192.0.2.1"]),
    ] {
        // At the name, with a right set above that must not be reached.
        let dns = zone()
            .with(AT_NAME, reply.clone())
            .with(AT_PARENT, Reply::Caa(right()));
        assert_eq!(caa_line(&dns), caa);
        assert_eq!(dns.asked()[2..], [AT_NAME]);
        // At the parent.
        let dns = zone().with(AT_NAME, Reply::NoData).with(AT_PARENT, reply);
        assert_eq!(caa_line(&dns), caa);
        assert_eq!(dns.asked()[2..], [AT_NAME, AT_PARENT]);
    }
    for reply in [Reply::Temporary, Reply::NoAnswer] {
        for question in ["A mail.example.org.", "AAAA mail.example.org."] {
            let dns = zone().with(question, reply.clone());
            assert_eq!(address_line(&web(true), &dns), address);
        }
    }
}

#[test]
fn a_flood_of_records_ends_on_the_budget() {
    let limit = format!("FAIL CAA: {LIMIT}; DNSSEC was not checked");
    let many = |count: usize| {
        let mut records = vec![issue(RIGHT); count - 1];
        records.push(wild());
        caa_of(records)
    };
    assert_eq!(many(100), CAA_PASS);
    assert_eq!(many(101), limit);
    assert_eq!(many(100_000), limit);
    // 65,536 bytes of tags and values pass, one more does not.
    let filled = |bytes: usize| {
        let others = "issue".len() + RIGHT.len() + "issuewild".len() + ";".len() + "tbs".len();
        let filler = (false, "tbs", vec![b'x'; bytes - others]);
        caa_of(vec![issue(RIGHT), wild(), filler])
    };
    assert_eq!(filled(65_536), CAA_PASS);
    assert_eq!(filled(65_537), limit);
}

#[test]
fn a_flood_of_addresses_ends_on_the_budget_too() {
    let many = |count: usize| {
        let dns = zone().with("A mail.example.org.", Reply::A(vec!["192.0.2.10"; count]));
        address_line(&web(true), &dns)
    };
    // One IPv6 address beside them.
    assert_eq!(many(99), ADDRESS_PASS);
    assert_eq!(many(100), format!("FAIL web address: {LIMIT}"));
}

#[test]
fn the_report_of_the_vault_ends_with_these_two_lines() {
    let report = |lines| {
        let mut out = Vec::new();
        let data = std::path::Path::new("/nonexistent");
        assert_eq!(
            crate::vault_files::doctor(data, lines, &mut out).unwrap(),
            1
        );
        String::from_utf8(out).unwrap()
    };
    assert!(report(not_checked()).ends_with(
        "\nNOT CHECKED  web address: no web name was given\nNOT CHECKED  CAA: no web name was given\n"
    ));
    let dns = zone();
    let web = web(true);
    let facts = wait(gather_web(&web, &dns, &dns));
    assert!(report(judge(&web, &facts)).ends_with(
        "\nPASS  web address: the name leads to the edge and nowhere else\n\
         PASS  CAA: the CAA set that counts for this name names this vault's account and method alone; DNSSEC was not checked\n"
    ));
}
