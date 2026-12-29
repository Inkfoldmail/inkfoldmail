//! Facts that are missing: never a PASS, and a NOT CHECKED only where nothing was given.

use super::*;
use std::time::Duration;

const MISSING: [Missing; 4] = [
    Missing::NoAnswer,
    Missing::Limit,
    Missing::BadList,
    Missing::NotGiven,
];

/// The passing facts, with the fact behind this line missing.
fn facts_without(line: usize, missing: Missing) -> Facts {
    let mut facts = passing_facts();
    match line {
        MX => facts.mx = Err(missing),
        REVERSE_4 => facts.reverse_ipv4 = Err(missing),
        REVERSE_6 => facts.reverse_ipv6 = Err(missing),
        SPF => facts.spf = Err(missing),
        DMARC => facts.dmarc = Err(missing),
        _ => facts.listed[line - ZEN] = Err(missing),
    }
    facts
}

#[test]
fn each_fact_that_is_missing_changes_its_own_line() {
    let options = passing_options();
    for line in WITH_FACTS {
        for missing in MISSING {
            let expected = match (missing, line) {
                (Missing::Limit, _) => limit(line),
                (Missing::BadList, ZEN | BARRACUDA | SPAMCOP) => bad_list(line),
                (Missing::NotGiven, ZEN | BARRACUDA | SPAMCOP) => no_zone(line),
                (Missing::NotGiven, REVERSE_6) => NO_IPV6.to_owned(),
                _ => no_answer(line),
            };
            let report = judged(&options, &facts_without(line, missing));
            assert_changes(&report, &[(line, &expected)]);
        }
    }
}

#[test]
fn only_four_lines_can_say_not_checked() {
    fn all<T: Clone>(known: &[T]) -> Vec<Fact<T>> {
        let known = known.iter().cloned().map(Ok);
        known.chain(MISSING.map(Err)).collect()
    }
    let lists = [
        vec![],
        vec![ip(EDGE_4)],
        vec![ip(EDGE_6)],
        vec![ip(STRANGER_4)],
    ];
    let mut hosts: Vec<Vec<Vec<IpAddr>>> = vec![vec![]];
    hosts.extend(lists.iter().map(|host| vec![host.clone()]));

    let mut every = Vec::new();
    for mx in all(&hosts) {
        every.push(Facts {
            mx,
            ..passing_facts()
        });
    }
    for found in all(&lists) {
        every.push(Facts {
            reverse_ipv4: found.clone(),
            ..passing_facts()
        });
        every.push(Facts {
            reverse_ipv6: found,
            ..passing_facts()
        });
    }
    for value in all(&[true, false]) {
        every.push(Facts {
            spf: value,
            ..passing_facts()
        });
        every.push(Facts {
            dmarc: value,
            ..passing_facts()
        });
        every.push(Facts {
            listed: [value; 3],
            ..passing_facts()
        });
    }
    for options in [passing_options(), without_ipv6()] {
        for facts in &every {
            for line in judge(&options, facts) {
                let given = match line.check {
                    Check::ReverseIpv6 => facts.reverse_ipv6 != Err(Missing::NotGiven),
                    Check::SpamhausZen | Check::Barracuda | Check::SpamCop => {
                        facts.listed[0] != Err(Missing::NotGiven)
                    }
                    _ => true,
                };
                assert_eq!(line.outcome == Outcome::NotChecked, !given, "{line:?}");
            }
        }
    }
}

#[test]
fn each_question_that_fails_fails_its_check() {
    // The last is an answer with records of another type.
    for failure in [
        Reply::Temporary,
        Reply::NoAnswer,
        Reply::Mx(vec!["a.example."]),
    ] {
        for (question, line) in &PASSING_QUESTIONS[1..] {
            let zone = passing_zone().with(question, failure.clone());
            assert_changes(
                &report(&passing_options(), &zone),
                &[(*line, &no_answer(*line))],
            );
        }
    }
    for failure in [Reply::Temporary, Reply::NoAnswer, Reply::A(vec![EDGE_4])] {
        let zone = passing_zone().with("MX home.example.", failure);
        assert_changes(&report(&passing_options(), &zone), &[(MX, &no_answer(MX))]);
    }
}

const RUN: Duration = Duration::from_secs(120);

#[test]
fn with_the_time_over_at_the_first_question_nothing_is_asked() {
    let zone = passing_zone().late(0, RUN);
    let expected = WITH_FACTS.map(|line| (line, no_answer(line)));
    let expected = expected
        .each_ref()
        .map(|(line, text)| (*line, text.as_str()));
    assert_changes(&report(&passing_options(), &zone), &expected);
    assert_eq!(zone.asked().len(), 0);
}

#[test]
fn with_the_time_over_in_the_middle_no_later_question_is_asked() {
    for questions in 1..PASSING_QUESTIONS.len() {
        let zone = passing_zone().late(questions, RUN);
        let report = report(&passing_options(), &zone);
        assert_eq!(zone.asked().len(), questions);
        // The facts that were complete stay, and all others got no answer.
        let open: Vec<(usize, String)> = WITH_FACTS
            .into_iter()
            .filter(|line| {
                PASSING_QUESTIONS[questions..]
                    .iter()
                    .any(|(_, asks)| asks == line)
            })
            .map(|line| (line, no_answer(line)))
            .collect();
        let open: Vec<(usize, &str)> = open.iter().map(|(l, text)| (*l, text.as_str())).collect();
        assert_changes(&report, &open);
    }
}

#[test]
fn a_question_gets_five_seconds_and_never_more_than_the_run_has_left() {
    let zone = passing_zone().late(3, RUN.checked_sub(Duration::from_secs(2)).unwrap());
    assert_eq!(report(&passing_options(), &zone), PASSING);
    let limits = zone.limits();
    assert_eq!(limits[..3], [Duration::from_secs(5); 3]);
    assert_eq!(limits[3..], [Duration::from_secs(2); 22]);
}

/// The doctor's bound on all answers of one check, from both sides.
#[test]
fn inv_5_all_answers_of_a_check_are_bounded_at_1_048_576() {
    for (weight, spf) in [(1_048_576, Ok(true)), (1_048_577, Err(Missing::Limit))] {
        // The data, 96 for the record, and 96 for each of its spaces.
        let own = "v=spf1 ip4:192.0.2.25 x=";
        let room = weight - own.len() - 3 * 96;
        let record = own.to_owned() + &"z".repeat(room % 98) + &" a".repeat(room / 98);
        let dns = FakeDns::default().with("TXT home.example.", txt(&record));
        let facts = wait(gather(&without_ipv6(), &dns, &dns)).unwrap();
        assert_eq!(facts.spf, spf, "{weight}");
    }
}
