//! What a result of the sender checks means, the exit code and the writer.

use super::*;
use crate::{doctor, settle};
use inkfold_authcheck::{DmarcResult, Policy, SpfResult, Stop};
use std::io::{self, Write};

const STOPS: [(Stop, Missing); 8] = [
    (Stop::Queries, Missing::Limit),
    (Stop::AnswerSize, Missing::Limit),
    (Stop::Signatures, Missing::Limit),
    (Stop::HeaderBytes, Missing::Limit),
    (Stop::FromBytes, Missing::Limit),
    (Stop::Time, Missing::NoAnswer),
    (Stop::NoAnswer, Missing::NoAnswer),
    (Stop::Internal, Missing::NoAnswer),
];

/// The line for a missing fact, for the two reasons a stopped check can have.
fn missing_line(line: usize, missing: Missing) -> String {
    match missing {
        Missing::Limit => limit(line),
        _ => no_answer(line),
    }
}

#[test]
fn every_spf_result_leads_to_its_line() {
    let line_for = |result| {
        let facts = Facts {
            spf: spf_fact(result),
            ..passing_facts()
        };
        judged(&passing_options(), &facts)
    };
    assert_changes(&line_for(SpfResult::Pass), &[]);
    for result in [
        SpfResult::None,
        SpfResult::Neutral,
        SpfResult::Fail,
        SpfResult::SoftFail,
        SpfResult::PermError,
    ] {
        assert_changes(&line_for(result), &[(SPF, SPF_FAILS)]);
    }
    assert_changes(&line_for(SpfResult::TempError), &[(SPF, &no_answer(SPF))]);
    for (stop, missing) in STOPS {
        let expected = missing_line(SPF, missing);
        assert_changes(&line_for(SpfResult::Stopped(stop)), &[(SPF, &expected)]);
    }
}

#[test]
fn every_dmarc_result_leads_to_its_line() {
    let line_for = |result, in_effect| {
        let facts = Facts {
            dmarc: dmarc_fact(result, in_effect),
            ..passing_facts()
        };
        judged(&passing_options(), &facts)
    };
    for result in [
        DmarcResult::Pass,
        DmarcResult::Fail,
        DmarcResult::TempError,
        DmarcResult::Stopped(Stop::NoAnswer),
    ] {
        assert_changes(&line_for(result, Some(Policy::None)), &[]);
    }
    for result in [
        DmarcResult::None,
        DmarcResult::Pass,
        DmarcResult::Fail,
        DmarcResult::PermError,
        DmarcResult::RefusedFrom,
    ] {
        assert_changes(&line_for(result, None), &[(DMARC, DMARC_FAILS)]);
    }
    let temporary = line_for(DmarcResult::TempError, None);
    assert_changes(&temporary, &[(DMARC, &no_answer(DMARC))]);
    for (stop, missing) in STOPS {
        let expected = missing_line(DMARC, missing);
        let report = line_for(DmarcResult::Stopped(stop), None);
        assert_changes(&report, &[(DMARC, &expected)]);
    }
}

#[test]
fn no_answer_for_one_address_outweighs_the_other() {
    let (no_answer, limit) = (Err(Missing::NoAnswer), Err(Missing::Limit));
    for (one, other, expected) in [
        (Ok(true), Ok(true), Ok(true)),
        (Ok(true), Ok(false), Ok(false)),
        (no_answer, limit, no_answer),
        (no_answer, Ok(false), no_answer),
        (no_answer, Ok(true), no_answer),
        (limit, Ok(false), limit),
        (limit, Ok(true), limit),
    ] {
        assert_eq!(both(one, other), expected);
        assert_eq!(both(other, one), expected);
    }
}

fn made_by_hand(outcome: impl Fn(Check) -> Outcome) -> Vec<Line> {
    ALL.map(|check| Line {
        check,
        outcome: outcome(check),
        text: "made by hand",
    })
    .to_vec()
}

fn all_pass() -> Vec<Line> {
    made_by_hand(|_| Outcome::Pass)
}

#[test]
fn exit_code_0_when_every_line_is_pass_or_not_checked() {
    assert_eq!(exit_code(&all_pass()), 0);
    let skipped = [
        Check::ReverseIpv6,
        Check::SpamhausZen,
        Check::Barracuda,
        Check::SpamCop,
    ];
    let lines = made_by_hand(|check| {
        if skipped.contains(&check) {
            Outcome::NotChecked
        } else {
            Outcome::Pass
        }
    });
    assert_eq!(exit_code(&lines), 0);
}

#[test]
fn exit_code_1_for_one_line_that_failed_or_cannot_be_made_yet() {
    for outcome in [Outcome::Fail, Outcome::NotCheckedYet] {
        for place in [0, 9, 18] {
            let mut lines = all_pass();
            lines[place].outcome = outcome;
            assert_eq!(exit_code(&lines), 1);
        }
    }
}

#[test]
fn exit_code_1_for_a_report_that_is_not_complete() {
    assert_eq!(exit_code(&[]), 1);
    for place in 0..19 {
        let mut lines = all_pass();
        lines.remove(place);
        assert_eq!(exit_code(&lines), 1);
        // As many lines as there are checks, but one check twice.
        lines.push(lines[0]);
        assert_eq!(exit_code(&lines), 1);
    }
}

#[test]
fn exit_code_1_for_the_best_report_of_this_version() {
    let lines = judge(&passing_options(), &passing_facts());
    let count = |outcome| lines.iter().filter(|line| line.outcome == outcome).count();
    assert_eq!(count(Outcome::Pass), 8);
    assert_eq!(count(Outcome::NotCheckedYet), 11);
    assert_eq!(exit_code(&lines), 1);
}

#[test]
fn the_report_holds_no_address_and_no_zone() {
    let listed = Facts {
        mx: Ok(vec![vec![ip(STRANGER_4)]]),
        reverse_ipv4: Ok(vec![]),
        reverse_ipv6: Ok(vec![]),
        spf: Ok(false),
        dmarc: Ok(false),
        listed: [Ok(true), Err(Missing::BadList), Err(Missing::Limit)],
    };
    for facts in [passing_facts(), listed] {
        let report = judged(&passing_options(), &facts);
        assert_eq!(report.lines().count(), 19);
        for hidden in [
            EDGE_4,
            EDGE_6,
            STRANGER_4,
            "192.0.2.53",
            "zen.example",
            "barracuda.example",
            "spamcop.example",
        ] {
            assert!(!report.contains(hidden), "{hidden}");
        }
    }
}

struct Broken {
    on_write: bool,
}

impl Write for Broken {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.on_write {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

#[test]
fn a_writer_that_fails_gives_an_error() {
    for on_write in [true, false] {
        let mut broken = Broken { on_write };
        assert!(write_report(&mut broken, &domain("home.example"), &all_pass()).is_err());
    }
}

#[test]
fn doctor_writes_the_report_and_gives_the_exit_code_of_its_lines() {
    let (zone, mut out) = (passing_zone(), Vec::new());
    let code = wait(doctor(&passing_options(), &zone, &zone, &mut out)).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), PASSING);
    assert_eq!(code, 1);
}

#[test]
fn doctor_that_cannot_write_its_report_says_so_and_exits_with_1() {
    for on_write in [true, false] {
        let (zone, mut errors) = (passing_zone(), Vec::new());
        let result = wait(doctor(
            &passing_options(),
            &zone,
            &zone,
            &mut Broken { on_write },
        ));
        assert!(result.is_err());
        assert_eq!(settle(result, &mut errors), 1);
        assert_eq!(errors, b"broken pipe\n");
    }
}

#[test]
fn only_a_result_without_an_error_keeps_its_exit_code() {
    for code in [0, 1] {
        let mut errors = Vec::new();
        assert_eq!(settle(Ok(code), &mut errors), code);
        assert_eq!(errors, b"");
    }
    // Also when the line about the error cannot be written.
    let mut broken = Broken { on_write: true };
    assert_eq!(settle(Err("no resolver".into()), &mut broken), 1);
}
