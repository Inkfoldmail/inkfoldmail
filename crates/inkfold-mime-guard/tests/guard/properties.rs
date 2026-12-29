//! For any bytes, the guard returns and stays within the budget it was given.

use inkfold_mime_guard::{Amounts, Budget, Limits, Refusal, check};
use proptest::{collection::vec, prelude::*};

/// The pieces that decide the structure of a message, and some noise between them.
fn piece() -> impl Strategy<Value = Vec<u8>> {
    let fixed = prop::sample::select(vec![
        "\r\n",
        "\n",
        "\r",
        " ",
        ":",
        "\r\n\r\n",
        "--a\r\n",
        "--b\r\n",
        "--a--\r\n",
        "--b--\r\n",
        "x--a",
        "Subject: x\r\n",
        "Content-Type: multipart/mixed; boundary=a\r\n\r\n",
        "Content-Type: multipart/digest;\r\n boundary=\"b\"\r\n\r\n",
        "Content-Type: multipart/mixed; boundary=c\r\n\r\n--c\r\n",
        "Content-Type: multipart/mixed\r\n\r\n",
        "Content-Type: message/rfc822\r\n\r\n",
        "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n",
        "Content-Disposition: attachment; filename=a.txt\r\n",
        "Content-Type: text/plain; name*0=a; name*1=b\r\n",
    ])
    .prop_map(|text| text.as_bytes().to_vec());
    prop_oneof![8 => fixed, 1 => vec(any::<u8>(), 0..20)]
}

fn message() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => vec(piece(), 0..60).prop_map(|pieces| pieces.concat()),
        1 => vec(any::<u8>(), 0..2_000),
    ]
}

fn limits() -> impl Strategy<Value = Limits> {
    let small = (
        0..3_000_usize,
        0..80_usize,
        0..6_usize,
        0..5_usize,
        0..12_usize,
        0..20_usize,
        0..100_000_usize,
    )
        .prop_map(
            |(
                message_bytes,
                header_line_bytes,
                header_fields,
                depth,
                parts,
                name_bytes,
                decoding_bytes,
            )| Limits {
                message_bytes,
                header_line_bytes,
                header_fields,
                depth,
                parts,
                name_bytes,
                decoding_bytes,
            },
        );
    prop_oneof![Just(Limits::default()), small]
}

fn within(used: Amounts, given: Amounts) -> bool {
    used.bytes <= given.bytes
        && used.items <= given.items
        && used.depth <= given.depth
        && used.steps <= given.steps
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4_096, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn inv_5_the_budget_used_never_exceeds_the_budget_given(
        message in message(),
        limits in limits(),
        (bytes, items, depth, steps) in (0..200_000_u64, 0..40_u64, 0..12_u64, 0..10_000_u64),
    ) {
        let given = Amounts { bytes, items, depth, steps };
        let mut budget = Budget::new(given);
        let _outcome = check(&message, &limits, &mut budget);
        prop_assert!(within(budget.used(), given));
    }

    #[test]
    fn inv_5_an_accepted_message_is_within_the_limits(message in message(), limits in limits()) {
        let mut budget = Budget::for_limits(&limits);
        let outcome = check(&message, &limits, &mut budget);
        prop_assert!(!matches!(
            outcome,
            Err(Refusal::BudgetSpent(_) | Refusal::StructureUnreadable)
        ));
        if let Ok(found) = outcome {
            prop_assert!(message.len() <= limits.message_bytes);
            prop_assert!(found.depth <= limits.depth);
            prop_assert!(found.parts <= limits.parts);
            prop_assert!(!found.leaves.is_empty() && found.leaves.len() <= found.parts);
        }
    }
}
