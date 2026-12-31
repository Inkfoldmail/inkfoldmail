//! Each test names its row of card T24f1: `verdict_*` and `unfit_*` of those tables, `hosts_row_*` of `after_hosts`.

use std::cmp::Reverse;

use inkfold_mta::queue::Outcome;
use proptest::prelude::*;

use super::HostFailure::{Permanent, Temporary};
use super::Verdict::{Again, LastHost, NextHost, Record};
use super::{HostFailure, Unfitness, Verdict, after_hosts, unfit, verdict};
use crate::client::{Cause, Code, Extension, NoTls, Sent, Stage, Unfit};

const STAGES: [Stage; 8] = [
    Stage::Greeting,
    Stage::Ehlo,
    Stage::StartTls,
    Stage::Mail,
    Stage::Rcpt,
    Stage::Data,
    Stage::Body,
    Stage::FinalDot,
];

const BOTH: [bool; 2] = [false, true];

fn code(number: u16) -> Code {
    Code {
        number,
        enhanced: None,
    }
}

/// The verdict is the same whatever the two flags say.
fn whatever(sent: Sent) -> Verdict {
    let first = verdict(&sent, false, false);
    for others in BOTH {
        for dot in BOTH {
            assert_eq!(
                verdict(&sent, others, dot),
                first,
                "{sent:?} {others} {dot}"
            );
        }
    }
    first
}

/// What a host adds to `tried`.
fn failure(verdict: Verdict) -> HostFailure {
    match verdict {
        NextHost(failure) | LastHost(failure) => failure,
        Record(_) | Again => panic!("{verdict:?} adds nothing"),
    }
}

#[test]
fn verdict_delivered() {
    assert_eq!(
        whatever(Sent::Delivered(code(250))),
        Record(Outcome::Delivered(250))
    );
}

#[test]
fn verdict_refused_at_every_stage() {
    let rows = [
        (Stage::Rcpt, LastHost(Permanent(Some(550)))),
        (Stage::FinalDot, Record(Outcome::Failed(Some(550)))),
        (Stage::Greeting, NextHost(Temporary(Some(550)))),
        (Stage::Ehlo, NextHost(Temporary(Some(550)))),
        (Stage::Mail, NextHost(Permanent(Some(550)))),
        (Stage::Data, NextHost(Permanent(Some(550)))),
        (Stage::StartTls, NextHost(Temporary(Some(550)))),
        (Stage::Body, NextHost(Temporary(Some(550)))),
    ];
    assert!(STAGES.iter().all(|s| rows.iter().any(|(r, _)| r == s)));
    for (stage, expected) in rows {
        assert_eq!(
            whatever(Sent::Refused(stage, code(550))),
            expected,
            "{stage:?}"
        );
    }
}

#[test]
fn verdict_later_mail_without_a_code_with_others_lacking_is_again() {
    for dot in BOTH {
        assert_eq!(verdict(&Sent::Later(Stage::Mail, None), true, dot), Again);
    }
    // A code, or another stage, is not that row.
    assert_eq!(
        verdict(&Sent::Later(Stage::Mail, Some(code(451))), true, false),
        NextHost(Temporary(Some(451)))
    );
    assert_eq!(
        verdict(&Sent::Later(Stage::Data, None), true, false),
        NextHost(Temporary(None))
    );
}

#[test]
fn verdict_later_at_every_stage() {
    for stage in STAGES {
        for (sent_code, kept) in [(None, None), (Some(code(450)), Some(450))] {
            let sent = Sent::Later(stage, sent_code);
            let without = if stage == Stage::FinalDot {
                LastHost(Temporary(kept))
            } else {
                NextHost(Temporary(kept))
            };
            assert_eq!(verdict(&sent, false, false), without, "{stage:?}");
            assert_eq!(
                verdict(&sent, false, true),
                LastHost(Temporary(kept)),
                "{stage:?}"
            );
        }
    }
}

#[test]
fn verdict_later_body_without_a_code_ends_the_hosts_only_behind_the_line_before_the_dot() {
    let sent = Sent::Later(Stage::Body, None);
    assert_eq!(verdict(&sent, false, false), NextHost(Temporary(None)));
    assert_eq!(verdict(&sent, false, true), LastHost(Temporary(None)));
}

#[test]
fn verdict_later_final_dot_450_is_never_the_next_host() {
    let sent = Sent::Later(Stage::FinalDot, Some(code(450)));
    assert_eq!(whatever(sent), LastHost(Temporary(Some(450))));
}

#[test]
fn verdict_unanswered_is_never_failed_or_deferred() {
    assert_eq!(whatever(Sent::Unanswered), Record(Outcome::Unanswered));
}

#[test]
fn verdict_every_no_tls() {
    assert_eq!(
        whatever(Sent::NoTls(NoTls::Refused(code(454)))),
        NextHost(Temporary(Some(454)))
    );
    for why in [NoTls::NotOffered, NoTls::Handshake] {
        assert_eq!(
            whatever(Sent::NoTls(why)),
            NextHost(Temporary(None)),
            "{why:?}"
        );
    }
}

#[test]
fn verdict_lacks() {
    for extension in [Extension::EightBitMime, Extension::SmtpUtf8] {
        for cause in [Cause::Message, Cause::Sender, Cause::ThisRecipient] {
            assert_eq!(
                whatever(Sent::Lacks(extension, cause)),
                NextHost(Permanent(None))
            );
        }
    }
}

#[test]
fn verdict_a_lacks_call_of_three_recipients_is_one_next_host_and_two_again() {
    let sent = [
        Sent::Later(Stage::Mail, None),
        Sent::Lacks(Extension::SmtpUtf8, Cause::ThisRecipient),
        Sent::Later(Stage::Mail, None),
    ];
    let verdicts = sent.map(|sent| verdict(&sent, true, false));
    assert_eq!(verdicts, [Again, NextHost(Permanent(None)), Again]);
}

#[test]
fn verdict_only_delivered_gives_delivered() {
    let mut others = vec![
        Sent::Unanswered,
        Sent::NoTls(NoTls::NotOffered),
        Sent::NoTls(NoTls::Handshake),
        Sent::NoTls(NoTls::Refused(code(454))),
        Sent::Lacks(Extension::SmtpUtf8, Cause::Message),
    ];
    for stage in STAGES {
        others.push(Sent::Refused(stage, code(550)));
        others.push(Sent::Later(stage, None));
        others.push(Sent::Later(stage, Some(code(451))));
    }
    for sent in others {
        for lack in BOTH {
            for dot in BOTH {
                let got = verdict(&sent, lack, dot);
                assert!(!matches!(got, Record(Outcome::Delivered(_))), "{sent:?}");
            }
        }
    }
}

macro_rules! hosts_rows {
    ($($name:ident: $tried:expr => $expected:expr;)*) => {$(
        #[test]
        fn $name() {
            assert_eq!(after_hosts(&$tried), $expected);
        }
    )*};
}

const A: Option<u16> = Some(501);
const B: Option<u16> = Some(502);

hosts_rows! {
    hosts_row_1_empty: [] => Outcome::Deferred(None);
    hosts_row_2_t: [(10, Temporary(A))] => Outcome::Deferred(A);
    hosts_row_3_p: [(10, Permanent(A))] => Outcome::Failed(A);
    hosts_row_4_t_then_worse_t: [(10, Temporary(A)), (20, Temporary(B))] => Outcome::Deferred(A);
    hosts_row_5_t_then_worse_p: [(10, Temporary(A)), (20, Permanent(B))] => Outcome::Deferred(A);
    hosts_row_6_p_then_worse_t: [(10, Permanent(A)), (20, Temporary(B))] => Outcome::Failed(A);
    hosts_row_7_p_then_worse_p: [(10, Permanent(A)), (20, Permanent(B))] => Outcome::Failed(A);
    hosts_row_8_t_then_equal_t: [(10, Temporary(A)), (10, Temporary(B))] => Outcome::Deferred(A);
    hosts_row_9_t_then_equal_p: [(10, Temporary(A)), (10, Permanent(B))] => Outcome::Failed(B);
    hosts_row_10_p_then_equal_t: [(10, Permanent(A)), (10, Temporary(B))] => Outcome::Failed(A);
    hosts_row_11_p_then_equal_p: [(10, Permanent(A)), (10, Permanent(B))] => Outcome::Failed(A);
}

/// One recipient through hosts of preference 10, 20, 30: what each said, and what is recorded in the end.
fn attempt(hosts: &[(Sent, bool)]) -> Outcome {
    let tried: Vec<_> = hosts
        .iter()
        .zip([10, 20, 30])
        .map(|((sent, dot), preference)| (preference, failure(verdict(sent, false, *dot))))
        .collect();
    after_hosts(&tried)
}

#[test]
fn a_skipped_better_host_keeps_a_worse_hosts_5yz_at_mail_from_bouncing() {
    let at_mail = failure(verdict(
        &Sent::Refused(Stage::Mail, code(550)),
        false,
        false,
    ));
    let tried = [(10, Temporary(None)), (20, at_mail)];
    assert_eq!(after_hosts(&tried), Outcome::Deferred(None));
}

#[test]
fn a_451_at_rcpt_of_the_better_host_and_550_of_the_worse_is_deferred() {
    let better = verdict(&Sent::Later(Stage::Rcpt, Some(code(451))), false, false);
    let worse = verdict(&Sent::Refused(Stage::Rcpt, code(550)), false, false);
    assert_eq!(better, NextHost(Temporary(Some(451))));
    assert_eq!(worse, LastHost(Permanent(Some(550))));
    let tried = [(10, failure(better)), (20, failure(worse))];
    assert_eq!(after_hosts(&tried), Outcome::Deferred(Some(451)));
}

#[test]
fn a_550_at_rcpt_of_the_best_host_is_failed_and_asks_no_further_host() {
    let got = whatever(Sent::Refused(Stage::Rcpt, code(550)));
    assert_eq!(got, LastHost(Permanent(Some(550))));
    assert_eq!(
        after_hosts(&[(10, failure(got))]),
        Outcome::Failed(Some(550))
    );
}

#[test]
fn a_554_at_the_greeting_of_the_primary_is_not_for_good() {
    let outcome = attempt(&[
        (Sent::Refused(Stage::Greeting, code(554)), false),
        (Sent::Refused(Stage::Rcpt, code(550)), false),
    ]);
    assert_eq!(outcome, Outcome::Deferred(Some(554)));
}

#[test]
fn a_primarys_5yz_at_mail_survives_a_later_4yz_and_5yz() {
    let outcome = attempt(&[
        (Sent::Refused(Stage::Mail, code(553)), false),
        (Sent::Later(Stage::Mail, Some(code(451))), false),
        (Sent::Refused(Stage::Rcpt, code(550)), false),
    ]);
    assert_eq!(outcome, Outcome::Failed(Some(553)));
}

#[test]
fn a_best_hosts_5yz_then_a_4yz_behind_the_dot_is_failed() {
    let outcome = attempt(&[
        (Sent::Refused(Stage::Mail, code(554)), false),
        (Sent::Later(Stage::FinalDot, Some(code(451))), true),
    ]);
    assert_eq!(outcome, Outcome::Failed(Some(554)));
}

/// The rule of `after_hosts` as the card says it, one entry at a time.
fn rule(tried: &[(u16, HostFailure)]) -> Outcome {
    let mut ordered = tried.to_vec();
    ordered.sort_by_key(|entry| entry.0);
    for &(preference, failure) in &ordered {
        let demoted = tried
            .iter()
            .any(|&(p, f)| p < preference && matches!(f, Temporary(_)));
        if let Permanent(code) = failure
            && !demoted
        {
            return Outcome::Failed(code);
        }
    }
    for (_, failure) in ordered {
        if let Temporary(code) = failure {
            return Outcome::Deferred(code);
        }
    }
    Outcome::Deferred(None)
}

fn any_tried() -> impl Strategy<Value = Vec<(u16, HostFailure)>> {
    let code = proptest::option::of(400..600_u16);
    let failure = (any::<bool>(), code).prop_map(|(permanent, code)| {
        if permanent {
            Permanent(code)
        } else {
            Temporary(code)
        }
    });
    proptest::collection::vec((0..4_u16, failure), 0..12)
}

proptest! {
    #[test]
    fn after_hosts_is_the_rule_and_only_equal_preferences_keep_their_order(tried in any_tried()) {
        prop_assert_eq!(after_hosts(&tried), rule(&tried));
        // Both sorts are stable: they move only entries of different preferences.
        let mut moved = tried.clone();
        moved.sort_by_key(|entry| entry.0);
        prop_assert_eq!(after_hosts(&moved), after_hosts(&tried));
        moved.sort_by_key(|entry| Reverse(entry.0));
        prop_assert_eq!(after_hosts(&moved), after_hosts(&tried));
    }
}

#[test]
fn unfit_each_value() {
    assert_eq!(unfit(Unfit::Recipient(3)), Unfitness::ForThis(3));
    assert_eq!(unfit(Unfit::Sender), Unfitness::ForAll);
    assert_eq!(unfit(Unfit::Message), Unfitness::ForAll);
    assert_eq!(unfit(Unfit::Name), Unfitness::Install);
    assert_eq!(unfit(Unfit::NoRecipient), Unfitness::Caller);
}
