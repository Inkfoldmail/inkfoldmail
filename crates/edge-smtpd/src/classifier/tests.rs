//! Every weight in these tests is made up. None is a proposal for the product.

use inkfold_authcheck::{Dkim, Dmarc, HeaderCounts, Name, Spf, Stop, Used};
use inkfold_mime_guard::{Limits, Part};

use super::*;

const ENOUGH: Budget = Budget {
    block_lists: 100,
    signatures: 100,
    leaves: 100,
    steps: 10_000,
};

/// Every reason why a check does not finish.
const STOPS: [Stop; 8] = [
    Stop::Time,
    Stop::NoAnswer,
    Stop::Queries,
    Stop::AnswerSize,
    Stop::Signatures,
    Stop::HeaderBytes,
    Stop::FromBytes,
    Stop::Internal,
];

/// Results on which no rule fires.
fn passed() -> Results {
    Results {
        spf: Spf {
            result: SpfResult::Pass,
            domain: Name::default(),
        },
        dkim: vec![signature(DkimResult::Pass)],
        arc: authcheck::Arc::None,
        dmarc: Dmarc {
            result: DmarcResult::Pass,
            domain: Name::default(),
            spf_aligned: true,
            dkim_aligned: true,
            published: Some(authcheck::Policy::Reject),
            in_effect: Some(authcheck::Policy::Reject),
        },
        header_counts: Some(HeaderCounts {
            date: 1,
            from: 1,
            message_id: 1,
            subject: 1,
        }),
        used: Used::default(),
    }
}

fn signature(result: DkimResult) -> Dkim {
    Dkim {
        result,
        domain: Name::default(),
        selector: Name::default(),
    }
}

/// [`passed`] with one change.
fn but(change: impl FnOnce(&mut Results)) -> Authentication {
    let mut results = passed();
    change(&mut results);
    Authentication::Checked(Box::new(results))
}

fn holds(leaves: Vec<guard::Leaf>) -> Structure {
    Structure {
        parts: leaves.len(),
        depth: 0,
        damaged: false,
        leaves,
    }
}

fn part(file_name: guard::FileName) -> Part {
    Part {
        content_type: None,
        file_name,
        bytes: 0,
    }
}

fn named(name: &str) -> guard::Leaf {
    guard::Leaf::Content(part(guard::FileName::Named(name.into())))
}

/// The rules that fire, with one made-up point for each.
fn fired(authentication: &Authentication, structure: &Structure) -> Vec<Reason> {
    let given = classify(authentication, structure, &[], |_| 1, ENOUGH, &[]);
    assert!(!given.outcome.cut);
    let reasons = given.outcome.reasons.into_iter();
    reasons.map(|(reason, _)| reason).collect()
}

fn fired_by_results(change: impl FnOnce(&mut Results)) -> Vec<Reason> {
    fired(&but(change), &holds(vec![]))
}

fn fired_by_leaf(leaf: guard::Leaf) -> Vec<Reason> {
    fired(&but(|_| ()), &holds(vec![leaf]))
}

#[test]
fn a_message_that_passes_everything_fires_nothing() {
    assert_eq!(fired_by_results(|_| ()), []);
}

#[test]
fn each_spf_result_goes_over_by_its_name() {
    for (result, reason) in [
        (SpfResult::None, Reason::SpfNone),
        (SpfResult::Neutral, Reason::SpfNeutral),
        (SpfResult::Fail, Reason::SpfFail),
        (SpfResult::SoftFail, Reason::SpfSoftFail),
        (SpfResult::TempError, Reason::SpfTempError),
        (SpfResult::PermError, Reason::SpfPermError),
    ] {
        assert_eq!(fired_by_results(|to| to.spf.result = result), [reason]);
    }
}

#[test]
fn each_dkim_result_goes_over_by_its_name() {
    for (result, reason) in [
        (DkimResult::Fail, Reason::DkimFail),
        (DkimResult::Neutral, Reason::DkimNeutral),
        (DkimResult::TempError, Reason::DkimTempError),
        (DkimResult::PermError, Reason::DkimPermError),
    ] {
        let dkim = vec![signature(result)];
        assert_eq!(fired_by_results(|to| to.dkim = dkim), [reason]);
    }
}

#[test]
fn every_signature_goes_over() {
    let two = vec![signature(DkimResult::Fail), signature(DkimResult::Neutral)];
    let reasons = fired_by_results(|to| to.dkim = two);
    assert_eq!(reasons, [Reason::DkimFail, Reason::DkimNeutral]);
}

#[test]
fn each_dmarc_result_goes_over_by_its_name() {
    for (result, reason) in [
        (DmarcResult::None, Reason::DmarcNone),
        (DmarcResult::TempError, Reason::DmarcTempError),
        (DmarcResult::PermError, Reason::DmarcPermError),
        (DmarcResult::RefusedFrom, Reason::DmarcRefusedFrom),
    ] {
        assert_eq!(fired_by_results(|to| to.dmarc.result = result), [reason]);
    }
}

/// `published` is `Reject` all the time, so it is not what is read.
#[test]
fn a_dmarc_failure_goes_over_with_the_policy_in_effect() {
    use authcheck::Policy;
    for (in_effect, reason) in [
        (Some(Policy::None), Reason::DmarcFailPolicyNone),
        (Some(Policy::Quarantine), Reason::DmarcFailPolicyQuarantine),
        (Some(Policy::Reject), Reason::DmarcFailPolicyReject),
        (None, Reason::DmarcFailPolicyNotKnown),
    ] {
        let reasons = fired_by_results(|to| {
            to.dmarc.result = DmarcResult::Fail;
            to.dmarc.in_effect = in_effect;
        });
        assert_eq!(reasons, [reason]);
    }
}

/// Not a pass, not "none" and not "neutral", whatever the cause.
#[test]
fn a_stopped_check_goes_over_as_stopped() {
    for stop in STOPS {
        let spf = fired_by_results(|to| to.spf.result = SpfResult::Stopped(stop));
        assert_eq!(spf, [Reason::SpfStopped]);
        let dkim = vec![signature(DkimResult::Stopped(stop))];
        let dkim = fired_by_results(|to| to.dkim = dkim);
        assert_eq!(dkim, [Reason::DkimStopped]);
        let dmarc = fired_by_results(|to| to.dmarc.result = DmarcResult::Stopped(stop));
        assert_eq!(dmarc, [Reason::DmarcStopped]);
    }
}

/// No rule reads the chain, so only this shows how it goes over.
#[test]
fn each_arc_result_goes_over_by_its_name() {
    for (result, given) in [
        (authcheck::Arc::None, rules::Arc::None),
        (authcheck::Arc::Pass, rules::Arc::Pass),
        (authcheck::Arc::Fail, rules::Arc::Fail),
        (authcheck::Arc::Stopped(Stop::Time), rules::Arc::Stopped),
    ] {
        assert_eq!(arc(result), given);
    }
}

#[test]
fn a_message_that_was_not_checked_counts_as_stopped_in_every_check() {
    assert_eq!(
        fired(&Authentication::NotChecked, &holds(vec![])),
        [
            Reason::SpfStopped,
            Reason::DkimStopped,
            Reason::DmarcStopped,
            Reason::HeaderCountsNotKnown,
        ]
    );
}

#[test]
fn header_counts_that_are_not_known_stay_so() {
    let reasons = fired_by_results(|to| to.header_counts = None);
    assert_eq!(reasons, [Reason::HeaderCountsNotKnown]);
}

#[test]
fn each_header_count_goes_over_in_its_own_place() {
    let counts = |date, from, message_id, subject| {
        fired_by_results(|to| {
            to.header_counts = Some(HeaderCounts {
                date,
                from,
                message_id,
                subject,
            });
        })
    };
    assert_eq!(counts(2, 1, 1, 1), [Reason::SeveralDates]);
    assert_eq!(counts(1, 2, 1, 1), [Reason::SeveralFroms]);
    assert_eq!(counts(1, 1, 2, 1), [Reason::SeveralMessageIds]);
    assert_eq!(counts(1, 1, 1, 2), [Reason::SeveralSubjects]);
    assert_eq!(
        counts(0, 0, 0, 0),
        [Reason::NoDate, Reason::NoFrom, Reason::NoMessageId]
    );
}

/// Nothing here looks for macros, so no part is ever said to be free of them.
#[test]
fn macros_are_not_checked() {
    let leaf = guard::Leaf::Content(part(guard::FileName::Absent));
    assert_eq!(fired_by_leaf(leaf), [Reason::MacrosNotChecked]);
}

#[test]
fn a_part_that_is_still_closed_goes_over_as_closed() {
    let absent = || part(guard::FileName::Absent);
    assert_eq!(
        fired_by_leaf(guard::Leaf::EncodedMessage(absent())),
        [Reason::EncodedMessage]
    );
    assert_eq!(
        fired_by_leaf(guard::Leaf::UnopenedMultipart(absent())),
        [Reason::UnopenedMultipart]
    );
}

#[test]
fn a_file_name_that_is_not_known_stays_so() {
    let leaf = guard::Leaf::Content(part(guard::FileName::Undetermined));
    assert_eq!(
        fired_by_leaf(leaf),
        [Reason::FileNameUndetermined, Reason::MacrosNotChecked]
    );
}

#[test]
fn damage_goes_over() {
    let structure = Structure {
        damaged: true,
        ..holds(vec![])
    };
    assert_eq!(fired(&but(|_| ()), &structure), [Reason::Damaged]);
}

#[test]
fn the_content_type_goes_over() {
    let mut part = part(guard::FileName::Absent);
    part.content_type = Some(b"text/plain".to_vec());
    let leaf = guard::Leaf::Content(part);
    assert_eq!(super::leaf(&leaf).content_type, Some(&b"text/plain"[..]));
}

#[test]
fn no_block_list_switched_on_gives_no_answer_of_any_kind() {
    let given = classify(
        &but(|_| ()),
        &holds(vec![]),
        &[],
        |_| 1,
        ENOUGH,
        &[JunkThreshold::DEFAULT],
    );
    assert_eq!(given.outcome.reasons, []);
    assert_eq!(given.outcome.used.block_lists, 0);
}

#[test]
fn the_answers_of_block_lists_go_over_in_their_order() {
    let lists = [BlockList::NotListed, BlockList::Listed, BlockList::NoAnswer];
    let given = classify(&but(|_| ()), &holds(vec![]), &lists, |_| 1, ENOUGH, &[]);
    assert_eq!(
        given.outcome.reasons,
        [(Reason::BlockListed(1), 1), (Reason::BlockListNoAnswer, 1)]
    );
}

/// The verdicts for a message whose only rule, a DMARC check that stopped, has these points.
fn judged(points: u32, junk: &[u64]) -> (u64, Vec<Verdict>) {
    let junk: Vec<_> = junk
        .iter()
        .map(|&points| JunkThreshold::new(points).unwrap())
        .collect();
    let given = classify(
        &but(|to| to.dmarc.result = DmarcResult::Stopped(Stop::HeaderBytes)),
        &holds(vec![]),
        &[],
        |reason| {
            if reason == Reason::DmarcStopped {
                points
            } else {
                1_000
            }
        },
        ENOUGH,
        &junk,
    );
    (given.outcome.score, given.verdicts)
}

#[test]
fn a_score_just_below_and_at_each_level() {
    assert_eq!(judged(5, &[6]), (5, vec![Verdict::Inbox]));
    assert_eq!(judged(6, &[6]), (6, vec![Verdict::Junk]));
    assert_eq!(judged(14, &[6]), (14, vec![Verdict::Junk]));
    assert_eq!(judged(15, &[6]), (15, vec![Verdict::Reject]));
}

#[test]
fn one_score_has_a_verdict_for_each_threshold_in_their_order() {
    let inbox_and_junk = vec![Verdict::Inbox, Verdict::Junk];
    assert_eq!(judged(7, &[10, 4]), (7, inbox_and_junk));
    assert_eq!(judged(7, &[]), (7, vec![]));
}

/// The parts come from the real guard here.
#[test]
fn a_blocked_attachment_is_a_value() {
    let message = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n\
        --b\r\n\r\nhi\r\n\
        --b\r\nContent-Disposition: attachment; filename=\"a.exe\"\r\n\r\nx\r\n\
        --b--\r\n";
    let limits = Limits::default();
    let mut budget = guard::Budget::for_limits(&limits);
    let structure = crate::mime::guard(message, &limits, &mut budget).unwrap();
    let given = classify(&but(|_| ()), &structure, &[], |_| 0, ENOUGH, &[]);
    assert!(given.outcome.blocked_attachment);
    assert_eq!(
        given.outcome.reasons,
        [
            (Reason::BlockedAttachment, 0),
            (Reason::MacrosNotChecked, 0)
        ]
    );
}

#[test]
fn inv_5_the_budget_is_the_callers_and_what_it_cuts_is_said() {
    let structure = holds(vec![named("a.txt"), named("b.exe")]);
    let steps = |steps| {
        let budget = Budget { steps, ..ENOUGH };
        let outcome = classify(&but(|_| ()), &structure, &[], |_| 1, budget, &[]).outcome;
        (outcome.cut, outcome.blocked_attachment, outcome.used.steps)
    };
    // One signature, two parts and ten bytes of names.
    assert_eq!(steps(13), (false, true, 13));
    assert_eq!(steps(12), (true, false, 8));
}

/// The formula that `plan/status/T12b3.md` gives to T12c4, on a message as large as the guard lets through.
#[test]
fn inv_5_a_budget_worked_out_from_the_limits_cuts_nothing() {
    let limits = Limits::default();
    let part = format!(
        "--b\r\nContent-Disposition: attachment; filename=\"{}\"\r\n\r\nx\r\n",
        "a".repeat(limits.name_bytes)
    );
    // The multipart itself is a part too.
    let message = "Content-Type: multipart/mixed; boundary=b\r\n\r\n".to_owned()
        + &part.repeat(limits.parts - 1)
        + "--b--\r\n";
    let mut budget = guard::Budget::for_limits(&limits);
    let structure = crate::mime::guard(message.as_bytes(), &limits, &mut budget).unwrap();
    // 16 signatures at most, and one result for all others together.
    let signatures = 17;
    let dkim = vec![signature(DkimResult::Fail); signatures];
    let budget = Budget {
        block_lists: 0,
        signatures,
        leaves: limits.parts,
        steps: signatures + limits.parts * (1 + limits.name_bytes),
    };
    let given = classify(
        &but(|to| to.dkim = dkim),
        &structure,
        &[],
        |_| 1,
        budget,
        &[],
    );
    assert!(!given.outcome.cut);
    assert_eq!(given.outcome.used.leaves, 499);
    assert_eq!(given.outcome.used.steps, 17 + 499 * 1_025);
}

/// The name and the type of a part are the sender's.
#[test]
fn inv_7_the_result_shows_no_message_data() {
    let mut part = part(guard::FileName::Named(b"marker.exe".to_vec()));
    part.content_type = Some(b"marker/marker".to_vec());
    let structure = holds(vec![guard::Leaf::Content(part)]);
    let given = classify(
        &but(|_| ()),
        &structure,
        &[],
        |_| 1,
        ENOUGH,
        &[JunkThreshold::DEFAULT],
    );
    assert!(!format!("{given:?}").contains("marker"));
}
