use inkfold_classify::{BlockList, Budget, Content, Dkim, Facts, FileName, Reason, Spf};

use crate::{CLEAN, ENOUGH, content, leaf, one_each};

fn fired(facts: &Facts<'_>, budget: Budget) -> (Vec<Reason>, bool, Budget) {
    let outcome = one_each(facts, budget);
    let reasons = outcome.reasons.iter().map(|(reason, _)| *reason).collect();
    (reasons, outcome.cut, outcome.used)
}

#[test]
fn inv_5_each_cap_lets_its_number_through_and_cuts_the_next() {
    let leaves = [leaf(FileName::Absent), content(Content::EncodedMessage)];
    let facts = Facts {
        block_lists: &[BlockList::NotListed, BlockList::Listed],
        dkim: &[Dkim::Neutral, Dkim::Stopped],
        leaves: &leaves,
        ..CLEAN
    };
    let exact = Budget {
        block_lists: 2,
        signatures: 2,
        leaves: 2,
        steps: 6,
    };
    let list = Reason::BlockListed(1);
    let first = Reason::DkimNeutral;
    let (signature, part) = (Reason::DkimStopped, Reason::EncodedMessage);
    assert_eq!(
        fired(&facts, exact),
        (vec![list, first, signature, part], false, exact)
    );
    assert_eq!(fired(&facts, ENOUGH).2, exact);

    let one_less = |budget: Budget| Budget { steps: 5, ..budget };
    let budget = Budget {
        block_lists: 1,
        ..exact
    };
    assert_eq!(
        fired(&facts, budget),
        (vec![first, signature, part], true, one_less(budget))
    );
    let budget = Budget {
        signatures: 1,
        ..exact
    };
    assert_eq!(
        fired(&facts, budget),
        (vec![list, first, part], true, one_less(budget))
    );
    let budget = Budget { leaves: 1, ..exact };
    assert_eq!(
        fired(&facts, budget),
        (vec![list, first, signature], true, one_less(budget))
    );
    // Too few steps cut the last leaf.
    assert_eq!(
        fired(&facts, one_less(exact)),
        (vec![list, first, signature], true, one_less(budget))
    );
}

#[test]
fn inv_5_a_name_is_read_only_when_it_fits_in_the_steps_left() {
    let leaves = [leaf(FileName::Named(b"a.exe"))];
    let facts = Facts {
        leaves: &leaves,
        ..CLEAN
    };
    // One answer, one signature, one leaf and five bytes.
    let exact = Budget {
        block_lists: 1,
        signatures: 1,
        leaves: 1,
        steps: 8,
    };
    assert_eq!(
        fired(&facts, exact),
        (vec![Reason::BlockedAttachment], false, exact)
    );
    let short = Budget { steps: 7, ..exact };
    let used = Budget { steps: 3, ..exact };
    assert_eq!(fired(&facts, short), (vec![], true, used));
}

#[test]
fn inv_5_a_name_that_does_not_fit_hides_no_other_part() {
    let long = [b'.'; 50];
    let leaves = [
        leaf(FileName::Named(&long)),
        leaf(FileName::Named(b"a.exe")),
        content(Content::EncodedMessage),
    ];
    let facts = Facts {
        leaves: &leaves,
        ..CLEAN
    };
    let budget = Budget {
        steps: 40,
        ..ENOUGH
    };
    let (reasons, cut, _) = fired(&facts, budget);
    assert_eq!(reasons, [Reason::BlockedAttachment, Reason::EncodedMessage]);
    assert!(cut);
}

#[test]
fn inv_5_with_no_budget_the_facts_that_are_no_list_still_count() {
    let nothing = Budget {
        block_lists: 0,
        signatures: 0,
        leaves: 0,
        steps: 0,
    };
    let facts = Facts {
        block_lists: &[BlockList::NoAnswer],
        spf: Spf::Fail,
        dkim: &[Dkim::Stopped],
        leaves: &[content(Content::EncodedMessage)],
        ..CLEAN
    };
    assert_eq!(
        fired(&facts, nothing),
        (vec![Reason::SpfFail], true, nothing)
    );
}

#[test]
fn inv_5_header_counts_that_are_not_known_cost_no_step() {
    let nothing = Budget {
        block_lists: 0,
        signatures: 0,
        leaves: 0,
        steps: 0,
    };
    let facts = Facts {
        block_lists: &[],
        dkim: &[],
        leaves: &[],
        headers: None,
        ..CLEAN
    };
    assert_eq!(
        fired(&facts, nothing),
        (vec![Reason::HeaderCountsNotKnown], false, nothing)
    );
}
