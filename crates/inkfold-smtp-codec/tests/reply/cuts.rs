//! How the bytes were cut never changes what the reader says, and it says what the rules say.

use proptest::collection::vec;
use proptest::prelude::*;

use crate::run::{expected, run};

/// Pieces that reach every rule often. Plain random bytes would hardly ever form a line.
fn token() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        12 => prop::sample::select(vec![
            "250-a\r\n", "250-SIZE 9\r\n", "250-2.1.0 ok\r\n", "250-\r\n", "250 ok\r\n", "250\r\n",
            "250-", "250", "251 b\r\n", "550 5.1.1 c\r\n", "\r\n", "\r", "\n", "5.", "1", ".", " ", "-",
        ])
        .prop_map(|text| text.as_bytes().to_vec()),
        1 => vec(any::<u8>(), 0..9),
        1 => (500_usize..515).prop_map(|length| vec![b'x'; length]),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(4_000) })]

    #[test]
    fn any_cut_gives_what_the_rules_say(
        tokens in vec(token(), 0..8),
        sizes in vec(1_usize..40, 1..8),
        bytes in prop_oneof![0_usize..60, 500_usize..530, Just(1 << 16)],
        lines in 0_usize..6,
    ) {
        let input = tokens.concat();
        let log = expected(bytes, lines, &input);
        prop_assert_eq!(run(bytes, lines, &input, &[]), &log[..]);
        prop_assert_eq!(run(bytes, lines, &input, &sizes), &log[..]);
        prop_assert_eq!(run(bytes, lines, &input, &[1]), &log[..]);
    }
}
