use inkfold_classify::{
    Arc, BlockList, Budget, Content, Dkim, Dmarc, Facts, FileName, HeaderCounts, Leaf, Macros,
    Policy, Reason, Spf, classify,
};
use proptest::{collection::vec, option, prelude::*, sample::select};

use crate::{CLEAN, ENOUGH};

type OwnedLeaf = (Option<Option<Vec<u8>>>, Content);

fn block_list() -> impl Strategy<Value = BlockList> {
    select(vec![
        BlockList::Listed,
        BlockList::NotListed,
        BlockList::NoAnswer,
    ])
}

fn spf() -> impl Strategy<Value = Spf> {
    select(vec![
        Spf::None,
        Spf::Neutral,
        Spf::Pass,
        Spf::Fail,
        Spf::SoftFail,
        Spf::TempError,
        Spf::PermError,
        Spf::Stopped,
    ])
}

fn dkim() -> impl Strategy<Value = Dkim> {
    select(vec![
        Dkim::Pass,
        Dkim::Fail,
        Dkim::Neutral,
        Dkim::TempError,
        Dkim::PermError,
        Dkim::Stopped,
    ])
}

fn dmarc() -> impl Strategy<Value = Dmarc> {
    select(vec![
        Dmarc::None,
        Dmarc::Pass,
        Dmarc::Fail(Policy::None),
        Dmarc::Fail(Policy::Quarantine),
        Dmarc::Fail(Policy::Reject),
        Dmarc::Fail(Policy::NotKnown),
        Dmarc::TempError,
        Dmarc::PermError,
        Dmarc::RefusedFrom,
        Dmarc::Stopped,
    ])
}

fn headers() -> impl Strategy<Value = HeaderCounts> {
    (0..4usize, 0..4usize, 0..4usize, 0..4usize).prop_map(|(date, from, message_id, subject)| {
        HeaderCounts {
            date,
            from,
            message_id,
            subject,
        }
    })
}

/// No name, an undetermined one, or bytes of which many end in an extension.
fn owned_leaf() -> impl Strategy<Value = OwnedLeaf> {
    let name = prop_oneof![
        vec(any::<u8>(), 0..12),
        "[a-z]{0,3}\\.(exe|JS|txt)[ .]{0,3}".prop_map(String::into_bytes),
    ];
    let content = select(vec![
        Content::Opened(Macros::Found),
        Content::Opened(Macros::NotFound),
        Content::Opened(Macros::NotChecked),
        Content::EncodedMessage,
        Content::UnopenedMultipart,
    ]);
    (option::of(option::of(name)), content)
}

fn borrow(leaves: &[OwnedLeaf]) -> Vec<Leaf<'_>> {
    leaves
        .iter()
        .map(|(name, content)| Leaf {
            content_type: None,
            name: match name {
                None => FileName::Absent,
                Some(None) => FileName::Undetermined,
                Some(Some(name)) => FileName::Named(name),
            },
            content: *content,
        })
        .collect()
}

fn budget() -> impl Strategy<Value = Budget> {
    (0..6usize, 0..6usize, 0..6usize, 0..60usize).prop_map(
        |(block_lists, signatures, leaves, steps)| Budget {
            block_lists,
            signatures,
            leaves,
            steps,
        },
    )
}

proptest! {
    #[test]
    fn inv_5_no_input_goes_over_its_budget(
        block_lists in vec(block_list(), 0..8),
        spf in spf(),
        dkim in vec(dkim(), 0..8),
        dmarc in dmarc(),
        headers in headers(),
        damaged in any::<bool>(),
        leaves in vec(owned_leaf(), 0..8),
        budget in budget(),
        points in 0..1_000u32,
    ) {
        let leaves = borrow(&leaves);
        let facts = Facts { block_lists: &block_lists, spf, dkim: &dkim, arc: Arc::Pass, dmarc, headers: Some(headers), damaged, leaves: &leaves };
        let outcome = classify(&facts, |_| points, budget);
        prop_assert!(outcome.used.block_lists <= budget.block_lists);
        prop_assert!(outcome.used.signatures <= budget.signatures);
        prop_assert!(outcome.used.leaves <= budget.leaves);
        prop_assert!(outcome.used.steps <= budget.steps);
        let fired = u64::try_from(outcome.reasons.len()).expect("a short list");
        prop_assert_eq!(outcome.score, fired * u64::from(points));
        // Not cut means the same as with all the budget there is.
        if !outcome.cut {
            prop_assert_eq!(outcome, classify(&facts, |_| points, ENOUGH));
        }
    }

    #[test]
    fn header_counts_are_either_not_known_or_judged(headers in option::of(headers())) {
        let outcome = classify(&Facts { headers, ..CLEAN }, |_| 1, ENOUGH);
        let fired: Vec<_> = outcome.reasons.iter().map(|(reason, _)| *reason).collect();
        if headers.is_none() {
            prop_assert_eq!(fired, [Reason::HeaderCountsNotKnown]);
        } else {
            prop_assert!(!fired.contains(&Reason::HeaderCountsNotKnown));
        }
    }

    #[test]
    fn the_order_of_the_parts_changes_nothing(
        (leaves, shuffled) in vec(owned_leaf(), 0..8)
            .prop_flat_map(|leaves| (Just(leaves.clone()), Just(leaves).prop_shuffle())),
    ) {
        let (leaves, shuffled) = (borrow(&leaves), borrow(&shuffled));
        let of = |leaves| classify(&Facts { leaves, ..crate::CLEAN }, |_| 1, ENOUGH);
        prop_assert_eq!(of(&leaves), of(&shuffled));
    }
}
