//! Each check on answers that DNS can give.

use super::*;

const LISTED: [&str; 1] = ["127.0.0.2"];
/// The edge's IPv6 address in the zone of the first list, written out by hand.
const EDGE_6_IN_ZEN: &str =
    "A 5.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.zen.example.";
const ELEVEN: [&str; 11] = [
    "h1.example.",
    "h2.example.",
    "h3.example.",
    "h4.example.",
    "h5.example.",
    "h6.example.",
    "h7.example.",
    "h8.example.",
    "h9.example.",
    "h10.example.",
    "h11.example.",
];

/// Runs the zone and compares: these lines change and no other.
#[track_caller]
fn assert_zone(zone: &FakeDns, changes: &[(usize, &str)]) -> Vec<String> {
    assert_changes(&report(&passing_options(), zone), changes);
    zone.asked()
}

#[test]
fn the_questions_are_these() {
    let expected = PASSING_QUESTIONS.map(|(question, _)| question);
    assert_eq!(assert_zone(&passing_zone(), &[]), expected);
}

#[test]
fn mx_without_a_host() {
    for nothing in [Reply::NoData, Reply::Mx(vec![])] {
        assert_zone(
            &passing_zone().with("MX home.example.", nothing),
            &[(MX, MX_FAILS)],
        );
    }
}

#[test]
fn mx_host_without_an_address() {
    let zone = passing_zone()
        .with(
            "MX home.example.",
            Reply::Mx(vec!["mx.home.example.", "empty.example."]),
        )
        .with("AAAA empty.example.", Reply::NoData);
    assert_zone(&zone, &[(MX, MX_FAILS)]);
}

#[test]
fn mx_host_that_is_a_dot_is_not_asked_for() {
    for hosts in [vec!["."], vec![".", "mx.home.example."]] {
        let zone = passing_zone().with("MX home.example.", Reply::Mx(hosts));
        let asked = assert_zone(&zone, &[(MX, MX_FAILS)]);
        assert!(!asked.iter().any(|question| question.ends_with(" .")));
    }
}

#[test]
fn mx_with_a_second_host_elsewhere() {
    let zone = passing_zone()
        .with(
            "MX home.example.",
            Reply::Mx(vec!["mx.home.example.", "other.example."]),
        )
        .with("A other.example.", Reply::A(vec![STRANGER_4]));
    assert_zone(&zone, &[(MX, MX_FAILS)]);
}

#[test]
fn mx_host_with_an_address_of_a_stranger_too() {
    let zone = passing_zone().with("A mx.home.example.", Reply::A(vec![EDGE_4, STRANGER_4]));
    assert_zone(&zone, &[(MX, MX_FAILS)]);
}

#[test]
fn mx_host_in_upper_case_without_the_final_dot() {
    let zone = passing_zone().with("MX home.example.", Reply::Mx(vec!["MX.Home.Example"]));
    assert_zone(&zone, &[]);
}

#[test]
fn ten_mx_hosts_are_asked_about_and_eleven_are_not() {
    let mut ten = passing_zone().with("MX home.example.", Reply::Mx(ELEVEN[..10].to_vec()));
    for host in &ELEVEN[..10] {
        ten = ten.with(&format!("A {host}"), Reply::A(vec![EDGE_4]));
    }
    assert_zone(&ten, &[]);

    let zone = passing_zone().with("MX home.example.", Reply::Mx(ELEVEN.to_vec()));
    let asked = assert_zone(&zone, &[(MX, &limit(MX))]);
    assert_eq!(asked[1], "PTR 192.0.2.25");
}

#[test]
fn reverse_dns_without_a_name() {
    for nothing in [Reply::NoData, Reply::Ptr(vec![])] {
        assert_zone(
            &passing_zone().with("PTR 192.0.2.25", nothing),
            &[(REVERSE_4, REVERSE_4_FAILS)],
        );
    }
}

#[test]
fn reverse_dns_with_two_names_of_which_the_second_confirms() {
    let zone = passing_zone()
        .with(
            "PTR 192.0.2.25",
            Reply::Ptr(vec!["other.example.", "Edge.home.example"]),
        )
        .with("A other.example.", Reply::A(vec![STRANGER_4]));
    assert_zone(&zone, &[]);
}

#[test]
fn ten_names_of_an_address_are_asked_about_and_eleven_are_not() {
    let ten = passing_zone()
        .with("PTR 192.0.2.25", Reply::Ptr(ELEVEN[..10].to_vec()))
        .with("A h10.example.", Reply::A(vec![EDGE_4]));
    assert_zone(&ten, &[]);

    let zone = passing_zone().with("PTR 192.0.2.25", Reply::Ptr(ELEVEN.to_vec()));
    let asked = assert_zone(&zone, &[(REVERSE_4, &limit(REVERSE_4))]);
    assert_eq!(asked[4], "PTR 2001:db8::25");
}

#[test]
fn no_ipv6_address_of_the_edge() {
    let without = without_ipv6();
    let asks_ipv6_name = |zone: &FakeDns| zone.asked().contains(&"PTR 2001:db8::25".to_owned());

    let no_mx_ipv6 = || passing_zone().with("AAAA mx.home.example.", Reply::NoData);
    assert_zone(&no_mx_ipv6(), &[]);
    let zone = no_mx_ipv6();
    assert_changes(&report(&without, &zone), &[(REVERSE_6, NO_IPV6)]);
    assert!(!asks_ipv6_name(&zone));

    let zone = passing_zone();
    assert_changes(
        &report(&without, &zone),
        &[(MX, MX_FAILS), (REVERSE_6, NO_IPV6)],
    );
    assert!(!asks_ipv6_name(&zone));
}

/// `terms` lookups of which the last one matches.
fn spf_with_lookups(terms: usize) -> FakeDns {
    let mut zone = passing_zone();
    let mut record = "v=spf1".to_owned();
    for host in &ELEVEN[..terms - 1] {
        let host = host.trim_end_matches('.');
        record = record + " a:" + host;
        zone = zone
            .with(&format!("A {host}."), Reply::A(vec![STRANGER_4]))
            .with(&format!("AAAA {host}."), Reply::Aaaa(vec![STRANGER_6]));
    }
    zone.with(
        "TXT home.example.",
        txt(&(record + " a:out.home.example -all")),
    )
}

#[test]
fn spf_with_ten_lookups_passes_and_with_eleven_fails() {
    assert_zone(&spf_with_lookups(10), &[]);
    assert_zone(&spf_with_lookups(11), &[(SPF, SPF_FAILS)]);
}

#[test]
fn spf_that_passes_for_one_address_only() {
    for record in ["v=spf1 ip4:192.0.2.25 -all", "v=spf1 ip6:2001:db8::25 -all"] {
        assert_zone(
            &passing_zone().with("TXT home.example.", txt(record)),
            &[(SPF, SPF_FAILS)],
        );
    }
}

#[test]
fn spf_answer_with_more_records_than_allowed() {
    let records = |others: usize| {
        let mut records = vec!["other".to_owned(); others];
        records.push("v=spf1 a:out.home.example -all".to_owned());
        passing_zone().with("TXT home.example.", Reply::Txt(records))
    };
    assert_zone(&records(99), &[]);
    assert_zone(&records(100), &[(SPF, &limit(SPF))]);
}

#[test]
fn dmarc_record_that_counts() {
    assert_zone(
        &passing_zone().with("TXT _dmarc.home.example.", txt("v=DMARC1; p=none")),
        &[],
    );
    let at_the_parent = passing_zone()
        .with("TXT _dmarc.home.example.", Reply::NoData)
        .with("TXT _dmarc.example.", txt("v=DMARC1; p=reject"));
    assert_zone(&at_the_parent, &[]);
    let spf_fails = passing_zone().with("TXT home.example.", txt("v=spf1 -all"));
    assert_zone(&spf_fails, &[(SPF, SPF_FAILS)]);
}

#[test]
fn dmarc_with_an_invalid_policy_and_no_report_address() {
    let zone = passing_zone().with("TXT _dmarc.home.example.", txt("v=DMARC1; p=maybe"));
    assert_zone(&zone, &[(DMARC, DMARC_FAILS)]);
}

#[test]
fn dmarc_lookup_that_fails_below_a_record_at_the_parent() {
    for failure in [Reply::Temporary, Reply::NoAnswer] {
        let zone = passing_zone()
            .with("TXT _dmarc.home.example.", failure)
            .with("TXT _dmarc.example.", txt("v=DMARC1; p=reject"));
        assert_zone(&zone, &[(DMARC, &no_answer(DMARC))]);
    }
}

#[test]
fn dmarc_for_the_longest_domain() {
    let label = "a".repeat(63);
    let parent = format!("{label}.{label}.{}", "a".repeat(61));
    let zone = FakeDns::default().with(&format!("TXT _dmarc.{parent}."), txt("v=DMARC1; p=reject"));
    let options = Options {
        domain: domain(&format!("{label}.{parent}")),
        ..passing_options()
    };
    let facts = wait(gather(&options, &zone, &zone)).unwrap();
    assert_eq!(facts.dmarc, Ok(true));
}

#[test]
fn block_list_with_an_entry_for_ipv6_only() {
    let zone = passing_zone().with(EDGE_6_IN_ZEN, Reply::A(LISTED.to_vec()));
    assert_zone(&zone, &[(ZEN, ZEN_FAILS)]);
}

#[test]
fn block_list_entry_with_any_value() {
    for value in ["127.0.0.11", "203.0.113.9"] {
        let zone = passing_zone().with("A 25.2.0.192.zen.example.", Reply::A(vec![value]));
        assert_zone(&zone, &[(ZEN, ZEN_FAILS)]);
    }
}

#[test]
fn block_list_without_its_test_entries() {
    let lacks_entry = passing_zone().with("A 2.0.0.127.zen.example.", Reply::NoData);
    let mut answers_all = passing_zone();
    for question in [
        "A 2.0.0.127.zen.example.",
        "A 1.0.0.127.zen.example.",
        "A 25.2.0.192.zen.example.",
        EDGE_6_IN_ZEN,
    ] {
        answers_all = answers_all.with(question, Reply::A(vec!["203.0.113.9"]));
    }
    for zone in [lacks_entry, answers_all] {
        let asked = assert_zone(&zone, &[(ZEN, &bad_list(ZEN))]);
        assert_eq!(
            asked[13..16],
            [
                "A 2.0.0.127.zen.example.",
                "A 1.0.0.127.zen.example.",
                "A 2.0.0.127.barracuda.example.",
            ]
        );
    }
}

#[test]
fn block_list_that_does_not_answer_for_a_test_address() {
    for question in ["A 2.0.0.127.zen.example.", "A 1.0.0.127.zen.example."] {
        for failure in [Reply::Temporary, Reply::NoAnswer] {
            let asked = assert_zone(
                &passing_zone().with(question, failure),
                &[(ZEN, &no_answer(ZEN))],
            );
            assert!(!asked.contains(&"A 25.2.0.192.zen.example.".to_owned()));
        }
    }
    // The other test address is wrong as well: no answer outweighs it.
    let zone = passing_zone()
        .with("A 2.0.0.127.zen.example.", Reply::NoData)
        .with("A 1.0.0.127.zen.example.", Reply::NoAnswer);
    assert_zone(&zone, &[(ZEN, &no_answer(ZEN))]);
}

#[test]
fn no_zone_each_zone_alone_and_all_three() {
    let lists = [ZEN, BARRACUDA, SPAMCOP];
    let names = ["zen.example.", "barracuda.example.", "spamcop.example."];
    for given in [
        [false, false, false],
        [true, false, false],
        [false, true, false],
        [false, false, true],
        [true, true, true],
    ] {
        let mut options = passing_options();
        options.dnsbl_zen = options.dnsbl_zen.filter(|_| given[0]);
        options.dnsbl_barracuda = options.dnsbl_barracuda.filter(|_| given[1]);
        options.dnsbl_spamcop = options.dnsbl_spamcop.filter(|_| given[2]);
        let absent: Vec<(usize, String)> = (0..3)
            .filter(|&list| !given[list])
            .map(|list| (lists[list], no_zone(lists[list])))
            .collect();
        let changes: Vec<(usize, &str)> = absent
            .iter()
            .map(|(line, text)| (*line, text.as_str()))
            .collect();
        let zone = passing_zone();
        assert_changes(&report(&options, &zone), &changes);
        for (name, given) in names.into_iter().zip(given) {
            let questions = zone.asked().iter().filter(|q| q.ends_with(name)).count();
            assert_eq!(questions, if given { 4 } else { 0 }, "{name}");
        }
    }
}
