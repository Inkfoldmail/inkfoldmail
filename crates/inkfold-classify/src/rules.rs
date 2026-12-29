use crate::{BlockList, Content, Dkim, Dmarc, Facts, FileName, HeaderCounts, Macros, Policy, Spf};

/// Why a message got points. A closed set of kinds that holds no message data (INV-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The block list at this place in [`Facts::block_lists`] lists the sender. The only reason that can
    /// be there more than once: once for each list.
    BlockListed(usize),
    BlockListNoAnswer,
    SpfNone,
    SpfNeutral,
    SpfFail,
    SpfSoftFail,
    SpfTempError,
    SpfPermError,
    SpfStopped,
    /// This and the other DKIM reasons: a signature has this result, and none passes.
    DkimFail,
    DkimNeutral,
    DkimTempError,
    DkimPermError,
    DkimStopped,
    DmarcNone,
    DmarcFailPolicyNone,
    DmarcFailPolicyQuarantine,
    DmarcFailPolicyReject,
    DmarcFailPolicyNotKnown,
    DmarcTempError,
    DmarcPermError,
    DmarcRefusedFrom,
    DmarcStopped,
    /// The name of a part ends in one of the ten extensions of spec B5.1.
    BlockedAttachment,
    FileNameUndetermined,
    MacrosFound,
    MacrosNotChecked,
    EncodedMessage,
    UnopenedMultipart,
    Damaged,
    /// Then none of the seven rules on header counts below fires.
    HeaderCountsNotKnown,
    NoDate,
    NoFrom,
    NoMessageId,
    SeveralDates,
    SeveralFroms,
    SeveralMessageIds,
    SeveralSubjects,
}

/// The most of each thing that one call may look at (INV-5), or how much it did look at. The crate has no
/// numbers of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub block_lists: usize,
    pub signatures: usize,
    pub leaves: usize,
    /// One for each answer, signature and leaf, and one for each byte of a file name. The crate has no
    /// clock, so this is its bound on time.
    pub steps: usize,
}

/// What the rules say about one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The sum of the points in `reasons`.
    pub score: u64,
    /// Each rule that fired, with its points, in the order of the table. A rule with 0 points is here too.
    pub reasons: Vec<(Reason, u32)>,
    /// The name of a part ends in one of the ten extensions of spec B5.1.
    pub blocked_attachment: bool,
    /// The budget ran out, so some facts were not looked at. **A blocked attachment may be among them.**
    pub cut: bool,
    /// Never more than the budget given.
    pub used: Budget,
}

/// Works out the score of one message.
///
/// `points` gives the points of each rule. The crate has no weight of its own.
///
/// Past the budget the facts are cut, and [`Outcome::cut`] says so. It is not an error: a sender could
/// otherwise switch the classifier off by adding parts.
#[must_use]
pub fn classify(facts: &Facts<'_>, points: impl Fn(Reason) -> u32, budget: Budget) -> Outcome {
    let mut steps = Steps {
        left: budget.steps,
        cut: false,
    };
    let block_lists = steps.take(facts.block_lists, budget.block_lists);
    let dkim = steps.take(facts.dkim, budget.signatures);
    let leaves = steps.take(facts.leaves, budget.leaves);
    // Names come last, so that no name takes the steps of another fact.
    let mut blocked_attachment = false;
    for leaf in leaves {
        if let FileName::Named(name) = leaf.name
            && steps.pay(name.len())
        {
            blocked_attachment |= is_blocked(name);
        }
    }

    let seen = Facts {
        block_lists,
        dkim,
        leaves,
        ..*facts
    };
    let listed = block_lists
        .iter()
        .enumerate()
        .filter(|(_, answer)| **answer == BlockList::Listed)
        .map(|(list, _)| Reason::BlockListed(list));
    let others = rules(&seen, blocked_attachment)
        .into_iter()
        .filter_map(|(reason, fires)| fires.then_some(reason));
    let reasons: Vec<_> = listed
        .chain(others)
        .map(|reason| (reason, points(reason)))
        .collect();
    Outcome {
        score: reasons.iter().map(|(_, points)| u64::from(*points)).sum(),
        reasons,
        blocked_attachment,
        cut: steps.cut,
        used: Budget {
            block_lists: block_lists.len(),
            signatures: dkim.len(),
            leaves: leaves.len(),
            steps: budget.steps - steps.left,
        },
    }
}

/// The rule table: each reason, and the input that fires it. Only [`Reason::BlockListed`] is not here,
/// because it has a row for each list.
fn rules(facts: &Facts<'_>, blocked_attachment: bool) -> [(Reason, bool); 37] {
    let Facts {
        spf,
        dmarc,
        headers,
        ..
    } = *facts;
    // One signature that passes is enough, whatever the others say.
    let dkim = |result| facts.dkim.contains(&result) && !facts.dkim.contains(&Dkim::Pass);
    let counts = |rule: fn(HeaderCounts) -> bool| headers.is_some_and(rule);
    let content = |content| facts.leaves.iter().any(|leaf| leaf.content == content);
    [
        (
            Reason::BlockListNoAnswer,
            facts.block_lists.contains(&BlockList::NoAnswer),
        ),
        (Reason::SpfNone, spf == Spf::None),
        (Reason::SpfNeutral, spf == Spf::Neutral),
        (Reason::SpfFail, spf == Spf::Fail),
        (Reason::SpfSoftFail, spf == Spf::SoftFail),
        (Reason::SpfTempError, spf == Spf::TempError),
        (Reason::SpfPermError, spf == Spf::PermError),
        (Reason::SpfStopped, spf == Spf::Stopped),
        (Reason::DkimFail, dkim(Dkim::Fail)),
        (Reason::DkimNeutral, dkim(Dkim::Neutral)),
        (Reason::DkimTempError, dkim(Dkim::TempError)),
        (Reason::DkimPermError, dkim(Dkim::PermError)),
        (Reason::DkimStopped, dkim(Dkim::Stopped)),
        (Reason::DmarcNone, dmarc == Dmarc::None),
        (
            Reason::DmarcFailPolicyNone,
            dmarc == Dmarc::Fail(Policy::None),
        ),
        (
            Reason::DmarcFailPolicyQuarantine,
            dmarc == Dmarc::Fail(Policy::Quarantine),
        ),
        (
            Reason::DmarcFailPolicyReject,
            dmarc == Dmarc::Fail(Policy::Reject),
        ),
        (
            Reason::DmarcFailPolicyNotKnown,
            dmarc == Dmarc::Fail(Policy::NotKnown),
        ),
        (Reason::DmarcTempError, dmarc == Dmarc::TempError),
        (Reason::DmarcPermError, dmarc == Dmarc::PermError),
        (Reason::DmarcRefusedFrom, dmarc == Dmarc::RefusedFrom),
        (Reason::DmarcStopped, dmarc == Dmarc::Stopped),
        (Reason::BlockedAttachment, blocked_attachment),
        (
            Reason::FileNameUndetermined,
            facts
                .leaves
                .iter()
                .any(|leaf| leaf.name == FileName::Undetermined),
        ),
        (Reason::MacrosFound, content(Content::Opened(Macros::Found))),
        (
            Reason::MacrosNotChecked,
            content(Content::Opened(Macros::NotChecked)),
        ),
        (Reason::EncodedMessage, content(Content::EncodedMessage)),
        (
            Reason::UnopenedMultipart,
            content(Content::UnopenedMultipart),
        ),
        (Reason::Damaged, facts.damaged),
        (Reason::HeaderCountsNotKnown, headers.is_none()),
        (Reason::NoDate, counts(|headers| headers.date == 0)),
        (Reason::NoFrom, counts(|headers| headers.from == 0)),
        (
            Reason::NoMessageId,
            counts(|headers| headers.message_id == 0),
        ),
        (Reason::SeveralDates, counts(|headers| headers.date > 1)),
        (Reason::SeveralFroms, counts(|headers| headers.from > 1)),
        (
            Reason::SeveralMessageIds,
            counts(|headers| headers.message_id > 1),
        ),
        (
            Reason::SeveralSubjects,
            counts(|headers| headers.subject > 1),
        ),
    ]
}

/// The blocked attachments of spec B5.1.
const BLOCKED: [&str; 10] = [
    ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar", ".iso", ".img",
];

/// Whether any piece of the name has a blocked extension. Some systems end a name at a `:` or a control
/// character, so it is split at each of them. Bytes that are not valid text count as U+FFFD.
fn is_blocked(name: &[u8]) -> bool {
    String::from_utf8_lossy(name)
        .split(|c: char| c == ':' || c.is_ascii_control())
        .any(has_blocked_extension)
}

/// Looks at the last extension only. What stands behind the last letter or digit, of any script, does not
/// hide it.
fn has_blocked_extension(name: &str) -> bool {
    let name = name.trim_end_matches(|c: char| !c.is_alphanumeric());
    name.rfind('.').is_some_and(|dot| {
        BLOCKED
            .iter()
            .any(|blocked| blocked.eq_ignore_ascii_case(&name[dot..]))
    })
}

/// The steps of the budget that are left, and whether anything did not fit.
struct Steps {
    left: usize,
    cut: bool,
}

impl Steps {
    /// The first of `all`, as many as `cap` and the steps allow.
    fn take<'a, T>(&mut self, all: &'a [T], cap: usize) -> &'a [T] {
        let fit = all.len().min(cap).min(self.left);
        self.cut |= fit < all.len();
        self.left -= fit;
        &all[..fit]
    }

    /// Whether `cost` fits. If not, nothing is charged.
    fn pay(&mut self, cost: usize) -> bool {
        let left = self.left.checked_sub(cost);
        self.cut |= left.is_none();
        self.left = left.unwrap_or(self.left);
        left.is_some()
    }
}
