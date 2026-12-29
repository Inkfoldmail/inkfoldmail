#![forbid(unsafe_code)]
//! The rules, the score and the verdict, through the public interface.
//!
//! Every weight in these tests is made up. None is a proposal for the product.

mod budget;
mod properties;
mod rules;
mod verdict;

use inkfold_classify::{
    Arc, BlockList, Budget, Content, Dkim, Dmarc, Facts, FileName, HeaderCounts, Leaf, Macros,
    Outcome, Reason, Spf, classify,
};

const ENOUGH: Budget = Budget {
    block_lists: 100,
    signatures: 100,
    leaves: 100,
    steps: 10_000,
};

const COUNTS: HeaderCounts = HeaderCounts {
    date: 1,
    from: 1,
    message_id: 1,
    subject: 1,
};

/// A message on which no rule fires.
const CLEAN: Facts<'static> = Facts {
    block_lists: &[BlockList::NotListed],
    spf: Spf::Pass,
    dkim: &[Dkim::Pass],
    arc: Arc::None,
    dmarc: Dmarc::Pass,
    headers: Some(COUNTS),
    damaged: false,
    leaves: &[leaf(FileName::Absent)],
};

const fn leaf(name: FileName<'_>) -> Leaf<'_> {
    Leaf {
        content_type: None,
        name,
        content: Content::Opened(Macros::NotFound),
    }
}

const fn content(content: Content) -> Leaf<'static> {
    Leaf {
        content_type: None,
        name: FileName::Absent,
        content,
    }
}

/// Classifies with one made-up point for each rule.
fn one_each(facts: &Facts<'_>, budget: Budget) -> Outcome {
    classify(facts, |_| 1, budget)
}

fn reasons(facts: &Facts<'_>) -> Vec<Reason> {
    let outcome = one_each(facts, ENOUGH);
    assert!(!outcome.cut);
    outcome.reasons.iter().map(|(reason, _)| *reason).collect()
}
