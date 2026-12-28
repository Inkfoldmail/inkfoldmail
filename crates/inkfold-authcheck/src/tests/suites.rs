//! The public suites, and the message of RFC 8463.

use super::*;
use serde_json::Value;

const SPF_SUITE: &str =
    include_str!("../../../../vectors/third-party/authcheck/rfc7208-tests.json");
const ARC_SUITE: &str =
    include_str!("../../../../vectors/third-party/authcheck/arc-validation-tests.json");

/// The suite wants `permerror`: each record breaks the grammar where neither of our two rules looks. The
/// library's word stands beside the name. This list may only get shorter.
const SPF_ACCEPTED: [(&str, SpfResult); 14] = [
    // A domain name with an empty label after macro expansion.
    ("invalid-domain", SpfResult::Fail),
    // A domain-spec that does not end in a valid top label.
    ("a-bad-domain", SpfResult::Neutral),
    ("a-numeric", SpfResult::Neutral),
    ("a-numeric-toplabel", SpfResult::Neutral),
    ("a-bad-toplabel", SpfResult::Neutral),
    ("a-only-toplabel", SpfResult::Neutral),
    ("a-only-toplabel-trailing-dot", SpfResult::Neutral),
    ("mx-bad-domain", SpfResult::Neutral),
    ("mx-numeric-top-label", SpfResult::Neutral),
    ("mx-bad-toplab", SpfResult::Neutral),
    // A modifier that breaks the grammar.
    ("redirect-syntax-error", SpfResult::Neutral),
    ("invalid-modifier", SpfResult::Neutral),
    ("empty-modifier-name", SpfResult::Neutral),
    ("exp-syntax-error", SpfResult::Neutral),
];

/// The suite wants `Pass`, and we say `fail`. This list may only get shorter.
const ARC_ACCEPTED: [&str; 2] = [
    // Signed as relaxed without a `c=`. The default is simple (RFC 6376, 3.5), so `fail` is right.
    "ams_fields_c_na",
    // An `h=` that names no field: the library calls the signature incomplete.
    "ams_fields_h_empty",
];

fn cases(suite: &str) -> Vec<(FakeDns, Value)> {
    let groups: Vec<Value> = serde_json::from_str(suite).unwrap();
    let mut cases = Vec::new();
    for group in groups {
        for case in group["tests"].as_array().unwrap() {
            cases.push((
                FakeDns {
                    zone: zone(&group["zone"]),
                    ..FakeDns::default()
                },
                case.clone(),
            ));
        }
    }
    cases
}

fn zone(names: &Value) -> Vec<(String, Reply)> {
    let mut zone = Vec::new();
    for (name, pairs) in names.as_object().unwrap() {
        for pair in pairs.as_array().unwrap() {
            let value = &pair[1];
            let text = || value.as_str().unwrap().to_owned();
            let reply = match pair[0].as_str().unwrap() {
                "TXT" => Reply::Txt(bytes(value)),
                "A" => Reply::A(text()),
                "AAAA" => Reply::Aaaa(text()),
                "PTR" => Reply::Ptr(text()),
                "CNAME" => Reply::Cname(text()),
                "MX" => {
                    let preference = value[0].as_u64().unwrap().try_into().unwrap();
                    Reply::Mx(preference, value[1].as_str().unwrap().to_owned())
                }
                "TIMEOUT" => Reply::Silent,
                other => panic!("the README names no type {other}"),
            };
            zone.push((name.clone(), reply));
        }
    }
    zone
}

/// A character of the suite is one byte. A list holds the pieces of one record.
fn bytes(value: &Value) -> Vec<u8> {
    match value {
        Value::Array(pieces) => pieces.iter().flat_map(bytes).collect(),
        text => text
            .as_str()
            .unwrap()
            .chars()
            .map(|c| u8::try_from(u32::from(c)).unwrap())
            .collect(),
    }
}

/// The word operation 3 writes for this method.
pub(crate) fn word<'a>(header: &'a str, method: &str) -> &'a str {
    let (_, rest) = header.split_once(&format!("\t{method}=")).unwrap();
    rest.split([' ', ';', '\r']).next().unwrap()
}

#[test]
fn spf_suite() {
    let mut wrong = Vec::new();
    let mut accepted = 0;
    let cases = cases(SPF_SUITE);
    assert_eq!(cases.len(), 203);
    for (dns, case) in cases {
        let text = |key: &str| case[key].as_str().unwrap();
        let name = text("name");
        let sender = envelope(text("host"), text("helo"), text("mailfrom"));
        let checker = Checker::new(&dns, &dns).unwrap();
        let first = wait(checker.check_envelope(sender, WIDE));
        let result = first.spf().result;
        let written = header(&wait(checker.start_message(first, NOW).finish()));
        let got = word(&written, "spf");
        let agrees = case["result"]
            .as_array()
            .unwrap()
            .iter()
            .any(|want| want == got);
        let listed = SPF_ACCEPTED.iter().find(|(known, _)| *known == name);
        if let Some((_, library)) = listed {
            accepted += 1;
            if agrees || result != *library {
                wrong.push(format!("{name}: on the list, but says {got}"));
            }
        } else if !agrees {
            wrong.push(format!("{name}: says {got}, want {}", case["result"]));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
    assert_eq!(accepted, SPF_ACCEPTED.len());
}

#[test]
fn spf_records_that_must_never_pass() {
    let never = [
        "control-char-policy",
        "badip4",
        "a-dual-cidr-ip4-err",
        "cidr4-33",
        "cidr4-032",
        "multitxt1",
        "multitxt2",
        "non-ascii-policy",
        "a-null",
        "mx-null",
        "a-bad-cidr4",
        "a-bad-cidr6",
        "mx-bad-cidr4",
        "mx-bad-cidr6",
        "cidr6-129",
    ];
    let mut seen = 0;
    for (dns, case) in cases(SPF_SUITE) {
        let text = |key: &str| case[key].as_str().unwrap();
        if never.contains(&text("name")) {
            let result = spf(&dns, text("host"), text("helo"), text("mailfrom"), WIDE).result;
            assert_eq!(result, SpfResult::PermError, "{}", text("name"));
            seen += 1;
        }
    }
    assert_eq!(seen, never.len());
}

#[test]
fn arc_suite() {
    let mut wrong = Vec::new();
    let mut accepted = 0;
    let cases = cases(ARC_SUITE);
    assert_eq!(cases.len(), 171);
    for (dns, case) in cases {
        let name = case["name"].as_str().unwrap();
        let message = case["message"].as_str().unwrap().replace('\n', "\r\n");
        let results = check(&dns, message.as_bytes());
        // Three cases have no expected value; the library, and so this crate, says `fail`.
        let want = match case["cv"].as_str().unwrap() {
            "" => "fail".to_owned(),
            word => word.to_lowercase(),
        };
        let written = header(&results);
        let got = word(&written, "arc");
        if ARC_ACCEPTED.contains(&name) {
            accepted += 1;
            if got != "fail" {
                wrong.push(format!("{name}: on the list, but says {got}"));
            }
        } else if got != want {
            wrong.push(format!("{name}: says {got}, want {want}"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
    assert_eq!(accepted, ARC_ACCEPTED.len());
}

#[test]
fn arc_cases_that_must_never_pass() {
    let never = [
        "ams_fields_a_na",
        "as_fields_a_na",
        "ams_fields_h_includes_as",
        "as_format_inv_tag_key",
        "as_format_tags_key_case",
        "as_format_tags_sc",
        "as_fields_b_512",
    ];
    let mut seen = 0;
    for (dns, case) in cases(ARC_SUITE) {
        let name = case["name"].as_str().unwrap();
        if never.contains(&name) {
            let message = case["message"].as_str().unwrap().replace('\n', "\r\n");
            assert_eq!(
                check(&dns, message.as_bytes()).arc,
                crate::Arc::Fail,
                "{name}"
            );
            seen += 1;
        }
    }
    assert_eq!(seen, never.len());
}

/// The message of RFC 8463, A.3, as the README says to read it.
pub(crate) fn rfc_8463_message() -> String {
    let lines = rfc_lines("A.3.  Signed Message", "Author's Address");
    let start = lines
        .iter()
        .position(|line| line.starts_with("   DKIM-Signature:"))
        .unwrap();
    let mut message = String::new();
    for line in &lines[start..] {
        let line = line.strip_prefix("   ").unwrap_or(line);
        message.push_str(line);
        message.push_str("\r\n");
        if line == "Joe." {
            break;
        }
    }
    message
}

/// The two key records of RFC 8463, A.2.
pub(crate) fn rfc_8463_zone() -> FakeDns {
    let text = rfc_lines("A.2.  Public Key DNS Records", "A.3.  Signed Message").concat();
    let quoted: Vec<&str> = text.split('"').skip(1).step_by(2).collect();
    let rsa = quoted
        .iter()
        .position(|piece| piece.contains("k=rsa"))
        .unwrap();
    let ed25519 = quoted
        .iter()
        .position(|piece| piece.contains("k=ed25519"))
        .unwrap();
    assert!(ed25519 < rsa);
    FakeDns::new([
        (
            "brisbane._domainkey.football.example.com",
            txt(&quoted[ed25519..rsa].concat()),
        ),
        (
            "test._domainkey.football.example.com",
            txt(&quoted[rsa..].concat()),
        ),
    ])
}

#[test]
fn rfc_8463_message_passes_with_both_keys() {
    let message = rfc_8463_message();
    assert_eq!(message.len(), 1088);
    let results = check(&rfc_8463_zone(), message.as_bytes());
    let found: Vec<_> = results
        .dkim
        .iter()
        .map(|dkim| (dkim.selector.as_str(), dkim.result))
        .collect();
    assert_eq!(
        found,
        [("brisbane", DkimResult::Pass), ("test", DkimResult::Pass)]
    );
    assert!(
        results
            .dkim
            .iter()
            .all(|dkim| dkim.domain.as_str() == "football.example.com")
    );
}

/// A valid chain of one set, with its key at `dummy._domainkey.example.org`.
pub(crate) fn arc_chain() -> (FakeDns, String) {
    let mut cases = cases(ARC_SUITE).into_iter();
    let (dns, case) = cases
        .find(|(_, case)| case["name"] == "cv_pass_i1_1")
        .unwrap();
    (dns, case["message"].as_str().unwrap().replace('\n', "\r\n"))
}

#[test]
fn a_changed_body_breaks_an_arc_chain() {
    let (dns, message) = arc_chain();
    assert_eq!(check(&dns, message.as_bytes()).arc, crate::Arc::Pass);
    assert_eq!(
        check(&dns, (message + "more\r\n").as_bytes()).arc,
        crate::Arc::Fail
    );
}
