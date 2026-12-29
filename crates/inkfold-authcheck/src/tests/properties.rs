//! Any bytes in: the crate returns, keeps to its budget and passes nothing it could not read.

use super::*;
use proptest::collection::vec;
use proptest::prelude::*;

const TIGHT: Limits = Limits {
    queries: 12,
    signatures: 3,
    query_time: Duration::from_millis(50),
    total_time: Duration::from_millis(400),
    answer_bytes: 200,
    answer_records: 3,
    all_answers: 700,
    header_bytes: 1500,
    from_bytes: 60,
};

/// Pieces that get past the first checks more often than random bytes do.
fn line() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(signed().into_bytes()),
        Just(PLAIN.as_bytes().to_vec()),
        Just(sign("bank.example", PLAIN).into_bytes()),
        Just(b"\r\n".to_vec()),
        Just(b"\n".to_vec()),
        Just(b"\r".to_vec()),
        Just(b" folded\r\n".to_vec()),
        Just(b"From: a@b.c.d.e.f.g.h.bank.example\r\n".to_vec()),
        "(From|DKIM-Signature|ARC-Seal|arc-message-signature|X) ?:[ -~]{0,60}(\r\n)?"
            .prop_map(String::into_bytes),
        "DKIM-Signature: ([abdhsvxt]=[a-z0-9:.]{0,8};){0,9}\r\n".prop_map(String::into_bytes),
        vec(any::<u8>(), 0..40),
    ]
}

fn reply() -> impl Strategy<Value = Reply> {
    prop_oneof![
        Just(SERVFAIL),
        Just(REFUSED),
        Just(Reply::Silent),
        Just(Reply::Empty),
        Just(txt(ED25519_RECORD)),
        Just(txt("v=DMARC1; p=none; sp=reject; np=quarantine")),
        Just(Reply::Ptr("h.bank.example".into())),
        "v=spf1( [+?~-]?(a|mx|ptr|exists|include|ip4|all)(:[a-z%{}./0-9]{0,12})?){0,6}"
            .prop_map(|record| txt(&record)),
        vec(any::<u8>(), 0..300).prop_map(Reply::Txt),
        (any::<u16>(), ".{0,20}").prop_map(|(preference, host)| Reply::Mx(preference, host)),
        ".{0,20}".prop_map(Reply::Ptr),
    ]
}

fn zone() -> impl Strategy<Value = Vec<(String, Reply)>> {
    let name = prop_oneof![
        Just("bank.example"),
        Just("_dmarc.bank.example"),
        Just("s._domainkey.bank.example"),
        Just("h.bank.example"),
        Just("1.2.0.192.in-addr.arpa"),
    ];
    vec((name.prop_map(str::to_owned), reply()), 0..8)
}

/// What follows `Authentication-Results:`. The first two can spell `a1.a`.
fn value() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        "([ ()\"\\\\;.1a\u{fc}]|\r\n ){0,12}".prop_map(String::into_bytes),
        "[ \"]?a(\\(a\\))?1?[.]a[ \"]?1?;?".prop_map(String::into_bytes),
        vec(any::<u8>(), 0..40),
    ]
}

proptest! {
    #[test]
    fn inv_5_anything_in_keeps_to_the_budget(
        message in vec(line(), 0..6),
        helo in prop_oneof![Just("bank.example".to_owned()), ".{0,30}"],
        sender in prop_oneof![Just("joe@bank.example".to_owned()), ".{0,30}"],
        zone in zone(),
        delay in 0u64..60,
    ) {
        let dns = FakeDns { zone, delay, ..FakeDns::default() };
        let checker = Checker::new(&dns, &dns).unwrap();
        let first = wait(checker.check_envelope(envelope(CLIENT, &helo, &sender), TIGHT));
        let mut second = checker.start_message(first, NOW);
        second.write(&message.concat());
        let results = wait(second.finish());

        let used = results.used;
        if results.header_counts.is_some() {
            let message = message.concat();
            let end = message.windows(4).position(|four| four == b"\r\n\r\n");
            let size = end.map_or(message.len(), |at| at + 4);
            prop_assert!(size <= TIGHT.header_bytes && used.header_bytes == size);
        }
        let one_from = results.header_counts.is_some_and(|counts| counts.from == 1);
        prop_assert!(one_from || results.dmarc.result != DmarcResult::Pass);
        prop_assert!(used.queries <= TIGHT.queries && used.queries == dns.asked().len());
        prop_assert!(used.signatures <= TIGHT.signatures);
        prop_assert!(used.time < TIGHT.total_time + TIGHT.query_time);
        prop_assert!(used.answer_bytes <= TIGHT.answer_bytes);
        prop_assert!(used.answer_records <= TIGHT.answer_records);
        prop_assert!(used.all_answers <= TIGHT.all_answers);
        prop_assert!(used.header_bytes <= TIGHT.header_bytes);
        prop_assert!(used.from_bytes <= TIGHT.from_bytes);
        prop_assert!(dns.walk_questions() <= 8 * walked_domains(&results));
        prop_assert!(results.dkim.len() <= TIGHT.signatures + 1);
        super::header::assert_one_field(&header(&results));
    }

    /// Our list of fields is the library's, or nothing passes.
    #[test]
    fn our_fields_are_those_of_the_library(before in vec(line(), 0..4), after in vec(line(), 0..2)) {
        let message = [before.concat(), signed().into_bytes(), after.concat()].concat();
        let results = check(&bank(), &message);
        let passes = results.dkim.iter().any(|dkim| dkim.result == DkimResult::Pass);
        let end = message.windows(4).position(|four| four == b"\r\n\r\n");
        let block = &message[..end.map_or(message.len(), |at| at + 4)];
        let ours = crate::fields::split(block);
        let same = mail_auth::AuthenticatedMessage::parse(&message).is_some_and(|library| {
            let ours = ours.list.iter().map(|field| (field.raw_name(block), field.value(block)));
            library.headers().iter().copied().eq(ours)
        });
        prop_assert!((ours.readable && same) || !passes);
    }

    #[test]
    fn the_search_returns_fields_of_the_block(rest in vec(any::<u8>(), 0..200)) {
        // Clean, or the search is refused.
        let value: Vec<u8> =
            rest.into_iter().map(|byte| if b"\r\n".contains(&byte) { b' ' } else { byte }).collect();
        let block = [b"Authentication-Results:", &value[..], b"\r\n"].concat();
        let limits = TextLimits { bytes: 100, items: 3, depth: 2 };
        for found in find_own_headers(&block, "mx.example", limits).unwrap() {
            let field = &block[found.range];
            prop_assert!(field.to_ascii_lowercase().starts_with(b"authentication-results"));
        }
    }

    /// Whatever the bytes, there is an answer: the fields, or that the block is not clean.
    #[test]
    fn the_search_answers_for_any_bytes(
        fields in vec(value(), 0..4),
        junk in prop_oneof![3 => Just(Vec::new()), 1 => line()],
        bytes in 0usize..100,
        items in 0usize..4,
        depth in 0usize..3,
    ) {
        let fields = fields.iter().map(|value| [b"Authentication-Results:", &value[..], b"\r\n"].concat());
        let block = [fields.collect::<Vec<_>>().concat(), junk].concat();
        match find_own_headers(&block, "a1.a", TextLimits { bytes, items, depth }) {
            Ok(found) => prop_assert!(found.iter().all(|found| block.get(found.range.clone()).is_some())),
            Err(error) => prop_assert_eq!(error, HeaderRefused::Block),
        }
    }
}
