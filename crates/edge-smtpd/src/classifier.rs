//! The classifier as a function over values (spec B5.1, card T12b3). Pure: it asks nothing, logs nothing and
//! chooses no reply.

use inkfold_authcheck::{self as authcheck, DkimResult, DmarcResult, Results, SpfResult};
use inkfold_classify::{
    self as rules, BlockList, Budget, Content, Facts, JunkThreshold, Macros, Outcome, Reason,
    Verdict,
};
use inkfold_mime_guard::{self as guard, Structure};

use crate::authentication::Authentication;

/// What the classifier says of one message. It holds no message data (INV-7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classified {
    /// If it is `cut`, a `blocked_attachment` that is false means "not known", never clean.
    pub outcome: Outcome,
    /// One for each threshold given, in their order.
    pub verdicts: Vec<Verdict>,
}

/// Scores a message once, and judges the score for each threshold.
///
/// `block_lists` has one answer for each list that is switched on, `NoAnswer` for one that was not asked. `points`,
/// `budget` and `junk` are the caller's: nothing here has a default.
pub fn classify(
    authentication: &Authentication,
    structure: &Structure,
    block_lists: &[BlockList],
    points: impl Fn(Reason) -> u32,
    budget: Budget,
    junk: &[JunkThreshold],
) -> Classified {
    let leaves: Vec<_> = structure.leaves.iter().map(leaf).collect();
    let dkim: Vec<_>;
    // Without results: every check counts as stopped, DKIM too. No signature at all would fire no rule.
    let unchecked = Facts {
        block_lists,
        spf: rules::Spf::Stopped,
        dkim: &[rules::Dkim::Stopped],
        arc: rules::Arc::Stopped,
        dmarc: rules::Dmarc::Stopped,
        headers: None,
        damaged: structure.damaged,
        leaves: &leaves,
    };
    let facts = match authentication {
        Authentication::NotChecked => unchecked,
        Authentication::Checked(results) => {
            dkim = results
                .dkim
                .iter()
                .map(|one| signature(one.result))
                .collect();
            Facts {
                spf: spf(results.spf.result),
                dkim: &dkim,
                arc: arc(results.arc),
                dmarc: dmarc(results),
                headers: results.header_counts.map(counts),
                ..unchecked
            }
        }
    };
    let outcome = rules::classify(&facts, points, budget);
    let verdicts = junk
        .iter()
        .map(|&junk| rules::verdict(outcome.score, junk))
        .collect();
    Classified { outcome, verdicts }
}

fn spf(result: SpfResult) -> rules::Spf {
    match result {
        SpfResult::None => rules::Spf::None,
        SpfResult::Neutral => rules::Spf::Neutral,
        SpfResult::Pass => rules::Spf::Pass,
        SpfResult::Fail => rules::Spf::Fail,
        SpfResult::SoftFail => rules::Spf::SoftFail,
        SpfResult::TempError => rules::Spf::TempError,
        SpfResult::PermError => rules::Spf::PermError,
        SpfResult::Stopped(_) => rules::Spf::Stopped,
    }
}

fn signature(result: DkimResult) -> rules::Dkim {
    match result {
        DkimResult::Pass => rules::Dkim::Pass,
        DkimResult::Fail => rules::Dkim::Fail,
        DkimResult::Neutral => rules::Dkim::Neutral,
        DkimResult::TempError => rules::Dkim::TempError,
        DkimResult::PermError => rules::Dkim::PermError,
        DkimResult::Stopped(_) => rules::Dkim::Stopped,
    }
}

fn arc(result: authcheck::Arc) -> rules::Arc {
    match result {
        authcheck::Arc::None => rules::Arc::None,
        authcheck::Arc::Pass => rules::Arc::Pass,
        authcheck::Arc::Fail => rules::Arc::Fail,
        authcheck::Arc::Stopped(_) => rules::Arc::Stopped,
    }
}

fn dmarc(results: &Results) -> rules::Dmarc {
    match results.dmarc.result {
        DmarcResult::None => rules::Dmarc::None,
        DmarcResult::Pass => rules::Dmarc::Pass,
        DmarcResult::Fail => rules::Dmarc::Fail(match results.dmarc.in_effect {
            None => rules::Policy::NotKnown,
            Some(authcheck::Policy::None) => rules::Policy::None,
            Some(authcheck::Policy::Quarantine) => rules::Policy::Quarantine,
            Some(authcheck::Policy::Reject) => rules::Policy::Reject,
        }),
        DmarcResult::TempError => rules::Dmarc::TempError,
        DmarcResult::PermError => rules::Dmarc::PermError,
        DmarcResult::RefusedFrom => rules::Dmarc::RefusedFrom,
        DmarcResult::Stopped(_) => rules::Dmarc::Stopped,
    }
}

fn counts(counts: authcheck::HeaderCounts) -> rules::HeaderCounts {
    let authcheck::HeaderCounts {
        date,
        from,
        message_id,
        subject,
    } = counts;
    rules::HeaderCounts {
        date,
        from,
        message_id,
        subject,
    }
}

fn leaf(leaf: &guard::Leaf) -> rules::Leaf<'_> {
    let (part, content) = match leaf {
        // Nothing looks for macros yet (card T11, OP-8).
        guard::Leaf::Content(part) => (part, Content::Opened(Macros::NotChecked)),
        guard::Leaf::EncodedMessage(part) => (part, Content::EncodedMessage),
        guard::Leaf::UnopenedMultipart(part) => (part, Content::UnopenedMultipart),
    };
    rules::Leaf {
        content_type: part.content_type.as_deref(),
        name: match &part.file_name {
            guard::FileName::Absent => rules::FileName::Absent,
            guard::FileName::Undetermined => rules::FileName::Undetermined,
            guard::FileName::Named(name) => rules::FileName::Named(name),
        },
        content,
    }
}

#[cfg(test)]
mod tests;
