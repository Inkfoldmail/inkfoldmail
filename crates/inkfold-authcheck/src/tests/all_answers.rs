//! The one bound for all DNS answers of a message (INV-5, card T10c).

use super::*;

/// SPF for `bounce.example`, with this bound, and what it used.
fn mail(dns: &FakeDns, client: &str, all_answers: usize) -> (SpfResult, Used) {
    let checker = Checker::new(dns, dns).unwrap();
    let limits = Limits {
        all_answers,
        ..WIDE
    };
    let envelope = envelope(client, "mx.example", "joe@bounce.example");
    let checked = wait(checker.check_envelope(envelope, limits));
    (checked.spf().result, checked.used())
}

const TOO_LARGE: SpfResult = SpfResult::Stopped(Stop::AnswerSize);

#[test]
fn inv_5_an_answer_of_each_type_that_fills_the_bound_is_used() {
    use SpfResult::{Neutral, Pass};
    const CLIENT_6: &str = "2001:db8::1";
    let ptr = "1.2.0.192.in-addr.arpa";
    // The data, and 96 for each record and mark. First the record of `bounce.example`, then the other answer.
    let rows = [
        // Its bytes, one record, one space.
        ("v=spf1 +all", None, CLIENT, 11 + 2 * 96, Pass),
        (
            "v=spf1 a:h.example -all",
            Some(("h.example", a(CLIENT))),
            CLIENT,
            (23 + 3 * 96) + (4 + 96),
            Pass,
        ),
        (
            "v=spf1 a:h.example -all",
            Some(("h.example", Reply::Aaaa(CLIENT_6.into()))),
            CLIENT_6,
            (23 + 3 * 96) + (16 + 96),
            Pass,
        ),
        // The two hosts do not exist, and that weighs nothing. A mark counts in a TXT record only.
        (
            "v=spf1 -mx:h.example ?all",
            Some(("h.example", Reply::Mx(1, "a,%.example".into()))),
            CLIENT,
            (25 + 3 * 96) + (2 + 11 + 96),
            Neutral,
        ),
        (
            "v=spf1 -ptr ?all",
            Some((ptr, Reply::Ptr("a,%.bounce.example".into()))),
            CLIENT,
            (16 + 3 * 96) + (18 + 96),
            Neutral,
        ),
    ];
    for (record, other, client, weight, want) in rows {
        let mut dns = FakeDns::new([("bounce.example", txt(record))]);
        dns.zone
            .extend(other.map(|(name, reply)| (name.to_owned(), reply)));
        let (result, used) = mail(&dns, client, weight);
        assert_eq!((result, used.all_answers), (want, weight), "{record}");
        let (result, used) = mail(&dns, client, weight - 1);
        assert_eq!(result, TOO_LARGE, "{record}");
        assert!(used.all_answers < weight - 1, "{record}");
    }
}

#[test]
fn inv_5_records_and_marks_count_and_not_only_bytes() {
    let own = 11 + 2 * 96;
    for (texts, weight) in [
        (vec!["x"; 100], 100 * (1 + 96)),
        // Two marks each, and none in the last.
        (vec!["a b c", "a%b%c", "a,b,c"], 3 * (5 + 3 * 96)),
        (vec!["a:b;c=d\t"], 8 + 96),
        (vec![""], 96),
    ] {
        let mut dns = FakeDns::new([("bounce.example", txt("v=spf1 +all"))]);
        let texts = texts
            .iter()
            .map(|text| ("bounce.example".to_owned(), txt(text)));
        dns.zone.extend(texts);
        let (result, used) = mail(&dns, CLIENT, own + weight);
        assert_eq!(
            (result, used.all_answers),
            (SpfResult::Pass, own + weight)
        );
        assert_eq!(
            mail(&dns, CLIENT, own + weight - 1),
            (
                TOO_LARGE,
                Used {
                    queries: 1,
                    ..Used::default()
                }
            )
        );
    }
}
