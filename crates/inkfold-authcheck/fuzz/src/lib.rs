#![forbid(unsafe_code)]
//! The fuzz targets run the public operations on the resolver of the tests: a table in memory, no DNS and
//! no socket. Both start from `seeds/`, which come from the tests.
//!
//! In this directory, with the toolchain that the smoke test uses:
//! `cargo +nightly-2026-12-28 fuzz run authcheck_headers corpus/authcheck_headers seeds -- -dict=words.dict`,
//! after `mkdir -p corpus/authcheck_headers`.

#[path = "../../src/tests/fake.rs"]
#[expect(dead_code, reason = "the tests use more of it")]
mod fake;

use fake::*;
// `fake.rs` finds the crate under test at the root, as it does among the tests.
pub(crate) use inkfold_authcheck::*;
use std::time::Duration;

/// The error codes that `fake.rs` needs.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ResponseCode {
    ServFail,
    Refused,
}

pub(crate) fn refusal(code: ResponseCode) -> Answer {
    match code {
        ResponseCode::ServFail | ResponseCode::Refused => Answer::Temporary,
    }
}

const LIMITS: Limits = Limits {
    queries: 40,
    signatures: 6,
    query_time: Duration::from_secs(5),
    total_time: Duration::from_secs(100),
    answer_bytes: 4096,
    answer_records: 10,
    all_answers: 800,
    header_bytes: 1 << 16,
    from_bytes: 1 << 10,
};

/// The key of the ARC suite, which its chain in `seeds/` needs.
const ARC_RECORD: &str = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3id\
    Y6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvH\
    O9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB";

/// Checks this message whole and in pieces, and what holds for any message.
fn judged(dns: &FakeDns, message: &[u8]) -> Results {
    let results = check_with(dns, message, LIMITS);
    let used = &results.used;
    assert!(used.queries <= LIMITS.queries);
    assert!(used.signatures <= LIMITS.signatures);
    assert!(used.answer_bytes <= LIMITS.answer_bytes);
    assert!(used.answer_records <= LIMITS.answer_records);
    assert!(used.all_answers <= LIMITS.all_answers);
    assert!(used.header_bytes <= LIMITS.header_bytes);
    assert!(used.from_bytes <= LIMITS.from_bytes);

    // `bank.example` is the one domain with a key for DKIM.
    let of_the_bank = |name: &Name| {
        let name = name.as_str().to_ascii_lowercase();
        name == "bank.example" || name.ends_with(".bank.example")
    };
    for dkim in &results.dkim {
        assert!(dkim.result != DkimResult::Pass || of_the_bank(&dkim.domain));
    }
    assert!(results.dmarc.result != DmarcResult::Pass || of_the_bank(&results.dmarc.domain));

    // What we write is one field, and ours.
    let written = header(&results);
    let found = find_own_headers(written.as_bytes(), "mx.inkfold.example", TEXT).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].range, 0..written.len());
    assert!(!found[0].unreadable);

    let checker = Checker::new(dns, dns).unwrap();
    let from = envelope(CLIENT, "mx.example", "sender@bounce.example");
    let mut pieces = checker.start_message(wait(checker.check_envelope(from, LIMITS)), NOW);
    for piece in message.chunks(message.len() % 61 + 1) {
        pieces.write(piece);
    }
    assert_eq!(wait(pieces.finish()), results);
    results
}

/// A message, and the same bytes as a header block and as one `Authentication-Results` value.
pub fn headers(data: &[u8]) {
    let mut dns = bank();
    dns.zone
        .push(("dummy._domainkey.example.org".into(), txt(ARC_RECORD)));
    // No key. With it, the answers for the seed of two signatures are more than `all_answers`.
    dns.zone
        .push(("s._domainkey.other.example".into(), txt("not a key record")));
    judged(&dns, data);

    // One field: a line end can only be a fold.
    let mut value = Vec::new();
    for &byte in data {
        match byte {
            b'\n' => value.extend(b"\r\n "),
            b'\r' => {}
            _ => value.push(byte),
        }
    }
    let field = [b"Authentication-Results:", &value[..], b"\r\n"].concat();
    for ours in ["mx.example", "mx.example1", "mx1.example"] {
        match find_own_headers(data, ours, TEXT) {
            Ok(found) => assert!(
                found
                    .iter()
                    .all(|found| data.get(found.range.clone()).is_some())
            ),
            Err(error) => assert_eq!(error, HeaderRefused::Block),
        }
        if careless(&value).contains(&ours.as_bytes().to_vec()) {
            // An error is as good: then the message is not taken.
            assert!(find_own_headers(&field, ours, TEXT).map_or(true, |found| found.len() == 1));
        }
    }
}

/// The identifier as readers that ignore the grammar may see it: without comments, quotes and backslashes,
/// up to the ";", in lower case. Once without any space, once up to the first, and once with that first word,
/// less its final dot, joined to the rest.
fn careless(value: &[u8]) -> [Vec<u8>; 3] {
    let mut text = Vec::new();
    let mut depth = 0;
    let mut bytes = value.iter();
    while let Some(&byte) = bytes.next() {
        match byte {
            b'\\' if depth > 0 => {
                bytes.next();
            }
            b'(' => depth += 1,
            b')' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            b';' => break,
            b'"' | b'\\' => {}
            _ => text.push(byte.to_ascii_lowercase()),
        }
    }
    let undotted = |name: &[u8]| name.strip_suffix(b".").unwrap_or(name).to_vec();
    let mut words = text
        .split(|byte| *byte <= b' ')
        .filter(|word| !word.is_empty());
    let first = words.next().unwrap_or_default();
    let rest = words.collect::<Vec<_>>().concat();
    [
        undotted(&[first, &rest].concat()),
        undotted(first),
        undotted(&[undotted(first), rest].concat()),
    ]
}

/// The value of a signature field on a fixed message. After the last NUL, if there is one, comes the key
/// record. The same value then stands in both signed fields of an ARC set.
pub fn signature(data: &[u8]) {
    let (value, record) = match data.iter().rposition(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, ED25519_RECORD.as_bytes()),
    };
    let zone = [("s._domainkey.bank.example", Reply::Txt(record.to_vec()))];
    let dns = FakeDns::new(zone);
    let end = &b"\r\n"[..];
    let signed = [b"DKIM-Signature:", value, end, PLAIN.as_bytes()];
    judged(&dns, &signed.concat());
    let sealed = [
        b"ARC-Seal:",
        value,
        end,
        b"ARC-Message-Signature:",
        value,
        end,
        b"ARC-Authentication-Results: i=1; mx.example; none\r\n",
        PLAIN.as_bytes(),
    ];
    // A seal and a signature are made over different bytes: one value cannot be both.
    assert_ne!(judged(&dns, &sealed.concat()).arc, Arc::Pass);
}
