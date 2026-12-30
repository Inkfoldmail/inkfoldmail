//! The plaintext of SCR-004, part a. Every byte here is written by hand or by the few lines of `num`, `text`
//! and `list` below, never by the crate or by `postcard`. The numbers of the tests are those of card T05d.

use std::net::{IpAddr, Ipv4Addr};

use inkfold_envelope::{
    Address, Attachment, AuthResults, Budget, CheckResult, Cut, LARGEST_PLAINTEXT, Marks,
    Plaintext, PlaintextError, Policy, Signature, ip_net, seal,
};
use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use proptest::sample::{Index, select};

use crate::support::{ROUTING, keys};

/// SCR-004, "Worked example": where each field starts, and its bytes.
const EXAMPLE: [(usize, &str); 17] = [
    (0, "0103426f620f626f62406578616d706c652e6e6574"),
    (21, "01000d61406578616d706c652e636f6d"),
    (37, "00"),
    (38, "024869"),
    (41, "0180a4a7da06"),
    (47, "0d31406578616d706c652e6e6574"),
    (61, "00"),
    (62, "00"),
    (63, "0548656c6c6f"),
    (69, "00"),
    (
        70,
        "01020b6578616d706c652e6e657401020b6578616d706c652e6e657400020b6578616d706c652e6e65740303",
    ),
    (114, "0101"),
    (116, "0f626f62406578616d706c652e6e6574"),
    (132, "010d61406578616d706c652e636f6d"),
    (147, "03c00002"),
    (
        151,
        "02a976b8044821d09b8bbb709e5a8e18c1c19ace10b6f07de157aae3e32b3a14",
    ),
    (183, "00"),
];

/// Card T05d: no two fields of one type are alike.
const SECOND: [(usize, &str); 17] = [
    (0, "0103416e6e0d616e6e40612e6578616d706c65"),
    (
        19,
        "0202426f0c626f40622e6578616d706c65000b6340632e6578616d706c65",
    ),
    (49, "010244690c646940642e6578616d706c65"),
    (66, "0353c3a9"),
    (70, "0180e2cfaa06"),
    (76, "0b6d40652e6578616d706c65"),
    (88, "010b7240662e6578616d706c65"),
    (101, "020b7840672e6578616d706c650b7940682e6578616d706c65"),
    (126, "03e697a5"),
    (
        130,
        "020105612e7064660f6170706c69636174696f6e2f706466ac0200008001",
    ),
    (
        160,
        "01040b7370662e6578616d706c6503020a6b312e6578616d706c65030a6b322e6578616d706c650500030709612e6578616d706c652201",
    ),
    (215, "018101"),
    (218, "0c6d6640692e6578616d706c65"),
    (
        231,
        "020c7231406a2e6578616d706c650c7232406a2e6578616d706c65",
    ),
    (258, "0820010db800010002"),
    (
        267,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    ),
    (299, "50"),
];

/// One attachment each, without a count.
const PDF: &str = "0105612e7064660f6170706c69636174696f6e2f706466ac02";
const UNDETERMINED: &str = "0000ac02";

const HASH: [u8; 32] = [0xab; 32];

fn hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn vector(fields: &[(usize, &str)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (at, field) in fields {
        assert_eq!(bytes.len(), *at);
        bytes.extend(hex(field));
    }
    bytes
}

fn example() -> Plaintext<'static> {
    Plaintext {
        from: vec![address("Bob", "bob@example.net")],
        to: vec![address("", "a@example.com")],
        cc: vec![],
        subject: "Hi",
        date: Some(1_800_000_000),
        message_id: "1@example.net",
        in_reply_to: vec![],
        references: vec![],
        snippet: "Hello",
        attachments: vec![],
        auth_summary: Some(AuthResults {
            spf: CheckResult(2),
            spf_domain: "example.net",
            dkim: vec![signature(2, "example.net")],
            arc: CheckResult(0),
            dmarc: CheckResult(2),
            from_domain: "example.net",
            marks: Marks(3),
            policy: Policy(3),
        }),
        spam_score: Some(1),
        mail_from: "bob@example.net",
        rcpt_to: vec!["a@example.com"],
        ip_net: &[0xc0, 0x00, 0x02],
        content_sha256: [
            0x02, 0xa9, 0x76, 0xb8, 0x04, 0x48, 0x21, 0xd0, 0x9b, 0x8b, 0xbb, 0x70, 0x9e, 0x5a,
            0x8e, 0x18, 0xc1, 0xc1, 0x9a, 0xce, 0x10, 0xb6, 0xf0, 0x7d, 0xe1, 0x57, 0xaa, 0xe3,
            0xe3, 0x2b, 0x3a, 0x14,
        ],
        cut: Cut(0),
    }
}

fn second() -> Plaintext<'static> {
    Plaintext {
        from: vec![address("Ann", "ann@a.example")],
        to: vec![address("Bo", "bo@b.example"), address("", "c@c.example")],
        cc: vec![address("Di", "di@d.example")],
        subject: "S\u{e9}",
        date: Some(1_700_000_000),
        message_id: "m@e.example",
        in_reply_to: vec!["r@f.example"],
        references: vec!["x@g.example", "y@h.example"],
        snippet: "\u{65e5}",
        attachments: vec![
            attachment(Some("a.pdf"), "application/pdf", 300),
            attachment(None, "", 128),
        ],
        auth_summary: Some(AuthResults {
            spf: CheckResult(4),
            spf_domain: "spf.example",
            dkim: vec![
                signature(2, "k1.example"),
                signature(3, "k2.example"),
                signature(5, ""),
            ],
            arc: CheckResult(3),
            dmarc: CheckResult(7),
            from_domain: "a.example",
            marks: Marks(0x22),
            policy: Policy(1),
        }),
        spam_score: Some(129),
        mail_from: "mf@i.example",
        rcpt_to: vec!["r1@j.example", "r2@j.example"],
        ip_net: &[0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2],
        content_sha256: std::array::from_fn(|i| u8::try_from(i).unwrap()),
        cut: Cut(0x50),
    }
}

/// Everything empty but the hash, and then what `set` changes.
fn plaintext<'a>(set: impl FnOnce(&mut Plaintext<'a>)) -> Plaintext<'a> {
    let mut plaintext = Plaintext {
        from: vec![],
        to: vec![],
        cc: vec![],
        subject: "",
        date: None,
        message_id: "",
        in_reply_to: vec![],
        references: vec![],
        snippet: "",
        attachments: vec![],
        auth_summary: None,
        spam_score: None,
        mail_from: "",
        rcpt_to: vec![],
        ip_net: &[],
        content_sha256: HASH,
        cut: Cut(0),
    };
    set(&mut plaintext);
    plaintext
}

/// Results that say nothing, and then what `set` changes.
fn results<'a>(set: impl FnOnce(&mut AuthResults<'a>)) -> Plaintext<'a> {
    let mut results = AuthResults {
        spf: CheckResult(0),
        spf_domain: "",
        dkim: vec![],
        arc: CheckResult(0),
        dmarc: CheckResult(0),
        from_domain: "",
        marks: Marks(0),
        policy: Policy(0),
    };
    set(&mut results);
    plaintext(|p| p.auth_summary = Some(results))
}

fn address<'a>(name: &'a str, addr: &'a str) -> Address<'a> {
    Address { name, addr }
}

fn attachment<'a>(name: Option<&'a str>, mime: &'a str, size: u32) -> Attachment<'a> {
    Attachment { name, mime, size }
}

fn signature(result: u8, domain: &str) -> Signature<'_> {
    let result = CheckResult(result);
    Signature { result, domain }
}

/// The bytes of [`plaintext`] with those of one field, counted from 1, replaced.
fn with(field: usize, bytes: &[u8]) -> Vec<u8> {
    let mut fields = vec![vec![0]; 17];
    fields[15] = HASH.to_vec();
    fields[field - 1] = bytes.to_vec();
    fields.concat()
}

/// The bytes of [`results`] with those of one of its eight fields, counted from 1, replaced.
fn with_result(field: usize, bytes: &[u8]) -> Vec<u8> {
    let mut fields = vec![vec![0]; 8];
    fields[field - 1] = bytes.to_vec();
    with(11, &[vec![1], fields.concat()].concat())
}

/// SCR-036, decision 5: seven bits to a byte, the lowest part first.
fn num(mut number: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let low = u8::try_from(number % 128).unwrap();
        number /= 128;
        if number == 0 {
            bytes.push(low);
            return bytes;
        }
        bytes.push(low + 128);
    }
}

fn count(items: usize) -> Vec<u8> {
    num(u64::try_from(items).unwrap())
}

fn text(text: &str) -> Vec<u8> {
    [count(text.len()), text.as_bytes().to_vec()].concat()
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    [count(items.len()), items.concat()].concat()
}

fn texts(items: &[&str]) -> Vec<u8> {
    list(&items.iter().map(|item| text(item)).collect::<Vec<_>>())
}

const LETTERS: [u8; 1_100] = [b'x'; 1_100];

/// A text of so many bytes.
fn x(bytes: usize) -> &'static str {
    std::str::from_utf8(&LETTERS[..bytes]).unwrap()
}

/// Texts that differ: of 1 byte, of 2 bytes, and so on.
fn xs(items: usize) -> Vec<&'static str> {
    (1..=items).map(x).collect()
}

fn read(bytes: &[u8]) -> Result<Plaintext<'_>, PlaintextError> {
    Plaintext::read(bytes, &mut Budget { bytes: usize::MAX })
}

fn write(plaintext: &Plaintext) -> Result<Vec<u8>, PlaintextError> {
    let mut out = vec![0; LARGEST_PLAINTEXT];
    let written = plaintext.write(&mut out)?;
    assert_eq!(plaintext.size(), Ok(written));
    out.truncate(written);
    Ok(out)
}

fn assert_both_ways(value: &Plaintext, bytes: &[u8]) {
    assert_eq!(write(value).unwrap(), bytes);
    assert_eq!(read(bytes).unwrap(), *value);
}

fn assert_malformed(bytes: &[u8], what: &str) {
    assert_eq!(read(bytes).err(), Some(PlaintextError::Malformed), "{what}");
}

/// The bytes with `raw` in the place of one text, for each of the 18 texts.
fn text_places(raw: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let around = |before: &[u8], after: &[u8]| [before, raw, after].concat();
    let mut places = Vec::new();
    for field in 1..=3 {
        places.push(("a name", with(field, &around(&[1], &[0]))));
        places.push(("an addr", with(field, &around(&[1, 0], &[]))));
    }
    places.extend([
        ("subject", with(4, raw)),
        ("message_id", with(6, raw)),
        ("in_reply_to", with(7, &around(&[1], &[]))),
        ("references", with(8, &around(&[1], &[]))),
        ("snippet", with(9, raw)),
        ("the name of a part", with(10, &around(&[1, 1], &[0, 0]))),
        ("mime", with(10, &around(&[1, 0], &[0]))),
        ("spf_domain", with_result(2, raw)),
        ("a domain in dkim", with_result(3, &around(&[1, 2], &[]))),
        ("from_domain", with_result(6, raw)),
        ("mail_from", with(13, raw)),
        ("rcpt_to", with(14, &around(&[1], &[]))),
    ]);
    places
}

/// The bytes with `raw` in the place of one list, and where `raw` ends, for each of the eight lists.
fn list_places(raw: impl Fn(usize) -> Vec<u8>) -> Vec<(&'static str, Vec<u8>, usize)> {
    let mut places = Vec::new();
    for (name, field, limit) in [
        ("from", 1, 4),
        ("to", 2, 32),
        ("cc", 3, 32),
        ("in_reply_to", 7, 4),
        ("references", 8, 16),
        ("attachments", 10, 32),
        ("rcpt_to", 14, 16),
    ] {
        // Every field before one of these has one byte.
        let raw = raw(limit);
        places.push((name, with(field, &raw), field - 1 + raw.len()));
    }
    let raw = raw(8);
    places.push(("dkim", with_result(3, &raw), 10 + 3 + raw.len()));
    places
}

// Test 1.

#[test]
fn the_example_of_the_scr_has_its_184_bytes() {
    let bytes = vector(&EXAMPLE);
    assert_eq!(bytes.len(), 184);
    assert_both_ways(&example(), &bytes);
}

#[test]
fn the_second_vector_has_its_300_bytes() {
    let bytes = vector(&SECOND);
    assert_eq!(bytes.len(), 300);
    assert_both_ways(&second(), &bytes);
}

#[test]
fn the_smallest_plaintext_has_48_bytes() {
    let bytes = [&[0; 15][..], &HASH, &[0]].concat();
    assert_eq!(bytes.len(), 48);
    assert_both_ways(&plaintext(|_| {}), &bytes);
}

#[test]
fn the_two_attachments_have_their_bytes() {
    let pdf = attachment(Some("a.pdf"), "application/pdf", 300);
    let undetermined = attachment(None, "", 300);
    for (attachments, bytes) in [
        (vec![pdf], ["01", PDF].concat()),
        (vec![undetermined], ["01", UNDETERMINED].concat()),
        (vec![pdf, undetermined], ["02", PDF, UNDETERMINED].concat()),
    ] {
        let value = plaintext(|p| p.attachments = attachments);
        assert_both_ways(&value, &with(10, &hex(&bytes)));
    }
}

#[test]
fn the_example_goes_through_a_container_of_each_suite() {
    let bytes = write(&example()).unwrap();
    for key in keys() {
        let container = seal(key.suite, &key.public, ROUTING, &bytes).unwrap();
        let opened = key.open(ROUTING, &container).unwrap();
        assert_eq!(read(&opened).unwrap(), example());
    }
}

// Test 2.

/// One limit: a value that just keeps it, one just above it, and what `fit` makes of that. The bytes are those of
/// the whole plaintext.
fn assert_limit(
    what: &str,
    (fits, fits_bytes): (Plaintext, Vec<u8>),
    (over, over_bytes): (Plaintext, Vec<u8>),
    fitted: &Plaintext,
) {
    assert!(fits.clone().fit() == fits, "{what}: unchanged at its limit");
    assert_eq!(write(&fits).unwrap(), fits_bytes, "{what}");
    assert!(read(&fits_bytes).unwrap() == fits, "{what}");

    assert_eq!(write(&over), Err(PlaintextError::Malformed), "{what}");
    assert_malformed(&over_bytes, what);
    let made = over.fit();
    assert_eq!(made.cut, fitted.cut, "{what}");
    assert!(made == *fitted, "{what}");
}

#[test]
fn addresses_at_their_limits_and_one_above() {
    for (field, bit, most) in [(1, 0x01, 4), (2, 0x02, 32), (3, 0x04, 32)] {
        let value = |addresses: Vec<Address<'static>>, cut| {
            plaintext(|p| {
                *match field {
                    1 => &mut p.from,
                    2 => &mut p.to,
                    _ => &mut p.cc,
                } = addresses;
                p.cut = Cut(cut);
            })
        };
        let both = |addresses: Vec<Address<'static>>| {
            let items = addresses
                .iter()
                .map(|one| [text(one.name), text(one.addr)].concat());
            let bytes = with(field, &list(&items.collect::<Vec<_>>()));
            (value(addresses, 0), bytes)
        };
        let many = |items| xs(items).into_iter().map(|name| address(name, "a@b"));
        assert_limit(
            "the number of addresses",
            both(many(most).collect()),
            both(many(most + 1).collect()),
            &value(many(most).collect(), bit),
        );
        assert_limit(
            "a name",
            both(vec![address(x(128), "a@b")]),
            both(vec![address(x(129), "a@b")]),
            &value(vec![address(x(128), "a@b")], bit),
        );
        assert_limit(
            "an addr",
            both(vec![address("A", x(320))]),
            both(vec![address("A", x(321))]),
            &value(vec![address("A", "")], bit),
        );
    }
}

#[test]
fn single_texts_at_their_limits_and_one_above() {
    let subject = |bytes| {
        (
            plaintext(|p| p.subject = x(bytes)),
            with(4, &text(x(bytes))),
        )
    };
    let fitted = plaintext(|p| (p.subject, p.cut) = (x(1_000), Cut(0x08)));
    assert_limit("subject", subject(1_000), subject(1_001), &fitted);

    let id = |bytes| {
        let bytes_of = with(6, &text(x(bytes)));
        (plaintext(|p| p.message_id = x(bytes)), bytes_of)
    };
    let fitted = plaintext(|p| p.cut = Cut(0x10));
    assert_limit("message_id", id(512), id(513), &fitted);

    let snippet = |bytes| {
        (
            plaintext(|p| p.snippet = x(bytes)),
            with(9, &text(x(bytes))),
        )
    };
    let fitted = plaintext(|p| p.snippet = x(200));
    assert_limit("snippet", snippet(200), snippet(201), &fitted);

    let sender = |bytes| {
        let bytes_of = with(13, &text(x(bytes)));
        (plaintext(|p| p.mail_from = x(bytes)), bytes_of)
    };
    let fitted = plaintext(|p| p.cut = Cut(0x80));
    assert_limit("mail_from", sender(320), sender(321), &fitted);
}

#[test]
fn lists_of_text_at_their_limits_and_one_above() {
    for (field, bit, most, longest) in [(7, 0x10, 4, 512), (8, 0x10, 16, 512), (14, 0x40, 16, 320)]
    {
        let value = |items: Vec<&'static str>, cut| {
            plaintext(|p| {
                *match field {
                    7 => &mut p.in_reply_to,
                    8 => &mut p.references,
                    _ => &mut p.rcpt_to,
                } = items;
                p.cut = Cut(cut);
            })
        };
        let both = |items: Vec<&'static str>| {
            let bytes = with(field, &texts(&items));
            (value(items, 0), bytes)
        };
        let mut kept = xs(most + 1);
        // `references` keeps its first and its newest.
        kept.remove(if field == 8 { 1 } else { most });
        assert_limit(
            "the number of texts",
            both(xs(most)),
            both(xs(most + 1)),
            &value(kept, bit),
        );
        assert_limit(
            "a text in a list",
            both(vec!["a", x(longest)]),
            both(vec!["a", x(longest + 1)]),
            &value(vec!["a"], bit),
        );
    }
}

#[test]
fn attachments_at_their_limits_and_one_above() {
    let value = |attachments: Vec<Attachment<'static>>, cut| {
        plaintext(|p| (p.attachments, p.cut) = (attachments, Cut(cut)))
    };
    let both = |attachments: Vec<Attachment<'static>>| {
        let items = attachments.iter().map(|one| {
            let name = one
                .name
                .map_or(vec![0], |name| [vec![1], text(name)].concat());
            [name, text(one.mime), num(one.size.into())].concat()
        });
        let bytes = with(10, &list(&items.collect::<Vec<_>>()));
        (value(attachments, 0), bytes)
    };
    let many = |items| (0..items).map(|size| attachment(Some("a"), "b/c", size));
    assert_limit(
        "the number of attachments",
        both(many(32).collect()),
        both(many(33).collect()),
        &value(many(32).collect(), 0x20),
    );
    assert_limit(
        "the name of an attachment",
        both(vec![attachment(Some(x(255)), "b/c", 1)]),
        both(vec![attachment(Some(x(256)), "b/c", 1)]),
        &value(vec![attachment(Some(x(255)), "b/c", 1)], 0x20),
    );
    assert_limit(
        "mime",
        both(vec![attachment(None, x(127), 1)]),
        both(vec![attachment(None, x(128), 1)]),
        &value(vec![attachment(None, "", 1)], 0x20),
    );
}

#[test]
fn results_at_their_limits_and_one_above() {
    let spf = |bytes| {
        let value = results(|r| r.spf_domain = x(bytes));
        (value, with_result(2, &text(x(bytes))))
    };
    let fitted = results(|r| r.marks = Marks(0x08));
    assert_limit("spf_domain", spf(253), spf(254), &fitted);

    let from = |bytes| {
        let value = results(|r| r.from_domain = x(bytes));
        (value, with_result(6, &text(x(bytes))))
    };
    let fitted = results(|r| r.marks = Marks(0x10));
    assert_limit("from_domain", from(253), from(254), &fitted);

    let dkim = |signatures: Vec<Signature<'static>>| {
        let items = signatures
            .iter()
            .map(|one| [vec![one.result.0], text(one.domain)].concat());
        let bytes = with_result(3, &list(&items.collect::<Vec<_>>()));
        (results(|r| r.dkim = signatures), bytes)
    };
    let fitted = results(|r| (r.dkim, r.marks) = (vec![signature(2, "")], Marks(0x20)));
    assert_limit(
        "a domain in dkim",
        dkim(vec![signature(2, x(253))]),
        dkim(vec![signature(2, x(254))]),
        &fitted,
    );

    let many = |items| xs(items).into_iter().map(|domain| signature(3, domain));
    let fitted = results(|r| (r.dkim, r.marks) = (many(8).collect(), Marks(0x04)));
    assert_limit(
        "the number of signatures",
        dkim(many(8).collect()),
        dkim(many(9).collect()),
        &fitted,
    );
}

// Test 3.

fn largest(snippet: &str) -> Plaintext<'_> {
    let person = address(x(128), x(320));
    Plaintext {
        from: vec![person; 4],
        to: vec![person; 32],
        cc: vec![person; 32],
        subject: x(1_000),
        date: Some(u64::MAX),
        message_id: x(512),
        in_reply_to: vec![x(512); 4],
        references: vec![x(512); 16],
        snippet,
        attachments: vec![attachment(Some(x(255)), x(127), u32::MAX); 32],
        auth_summary: Some(AuthResults {
            spf: CheckResult(7),
            spf_domain: x(253),
            dkim: vec![signature(7, x(253)); 8],
            arc: CheckResult(7),
            dmarc: CheckResult(8),
            from_domain: x(253),
            marks: Marks(0x3f),
            policy: Policy(3),
        }),
        spam_score: Some(u32::MAX),
        mail_from: x(320),
        rcpt_to: vec![x(320); 16],
        ip_net: &[0xff; 8],
        content_sha256: [0xff; 32],
        cut: Cut(0xff),
    }
}

#[test]
fn the_largest_plaintext_has_63_951_bytes_and_is_read() {
    let snippet = "\u{1f4e7}".repeat(200);
    let value = largest(&snippet);
    assert_eq!(LARGEST_PLAINTEXT, 63_951);
    assert_eq!(value.size(), Ok(63_951));
    assert_eq!(value.clone().fit(), value);

    let mut out = vec![0xee; 63_951];
    assert_eq!(value.write(&mut out), Ok(63_951));
    assert_eq!(read(&out).unwrap(), value);
    for (key, container) in keys().iter().zip([64_006, 65_094]) {
        let sealed = seal(key.suite, &key.public, ROUTING, &out).unwrap();
        assert_eq!(sealed.len(), container);
    }

    let mut short = vec![0xee; 63_950];
    assert_eq!(value.write(&mut short), Err(PlaintextError::NoRoom));
    assert!(short.iter().all(|byte| *byte == 0xee), "nothing is written");
}

#[test]
fn a_refused_value_writes_nothing_and_a_longer_buffer_keeps_its_end() {
    let mut out = [0xee; 60];
    let refused = plaintext(|p| p.ip_net = &[1]);
    assert_eq!(refused.write(&mut out), Err(PlaintextError::Malformed));
    assert_eq!(out, [0xee; 60]);
    assert_eq!(plaintext(|_| {}).write(&mut out), Ok(48));
    assert_eq!(out[48..], [0xee; 12]);
}

// Test 4.

#[test]
fn text_for_people_is_cut_at_the_end_of_a_character() {
    for character in ["\u{e9}", "\u{65e5}", "\u{1f4e7}"] {
        let across = |longest: usize| {
            let whole = x(longest - 1);
            ([whole, character].concat(), whole)
        };
        let (subject, subject_kept) = across(1_000);
        let (person, person_kept) = across(128);
        let (file, file_kept) = across(255);
        let made = plaintext(|p| {
            p.subject = &subject;
            p.from = vec![address(&person, "a@b")];
            p.attachments = vec![attachment(Some(&file), "b/c", 1)];
        });
        let expected = plaintext(|p| {
            p.subject = subject_kept;
            p.from = vec![address(person_kept, "a@b")];
            p.attachments = vec![attachment(Some(file_kept), "b/c", 1)];
            p.cut = Cut(0x29);
        });
        assert!(made.fit() == expected, "{character}");
    }
}

#[test]
fn a_snippet_counts_characters_and_not_bytes() {
    for character in ["x", "\u{1f4e7}"] {
        let [kept, over] = [200, 201].map(|count| character.repeat(count));
        assert_limit(
            character,
            (plaintext(|p| p.snippet = &kept), with(9, &text(&kept))),
            (plaintext(|p| p.snippet = &over), with(9, &text(&over))),
            &plaintext(|p| p.snippet = &kept),
        );
    }
}

// Test 5.

/// `xs(items)` with the one at `long`, counted from 1, made longer than any limit.
fn with_a_long_one(items: usize, long: usize) -> Vec<&'static str> {
    let mut list = xs(items);
    list[long - 1] = x(513);
    list
}

#[test]
fn a_long_item_is_dropped_before_the_list_is_shortened() {
    let items = |numbers: &[usize]| numbers.iter().map(|n| x(*n)).collect::<Vec<_>>();
    let range = |numbers: std::ops::RangeInclusive<usize>| numbers.map(x).collect::<Vec<_>>();

    let made = plaintext(|p| p.references = with_a_long_one(17, 1)).fit();
    assert_eq!((made.references, made.cut), (range(2..=17), Cut(0x10)));

    let made = plaintext(|p| p.references = with_a_long_one(18, 3)).fit();
    let expected = [items(&[1]), range(4..=18)].concat();
    assert_eq!((made.references, made.cut), (expected, Cut(0x10)));

    let made = plaintext(|p| p.in_reply_to = with_a_long_one(5, 2)).fit();
    assert_eq!(
        (made.in_reply_to, made.cut),
        (items(&[1, 3, 4, 5]), Cut(0x10))
    );

    let made = plaintext(|p| p.rcpt_to = with_a_long_one(17, 1)).fit();
    assert_eq!((made.rcpt_to, made.cut), (range(2..=17), Cut(0x40)));
}

// Test 6.

#[test]
fn a_bounce_and_a_sender_too_long_to_write_differ_in_bit_7() {
    assert_eq!(plaintext(|_| {}).fit().cut, Cut(0));
    let made = plaintext(|p| p.mail_from = x(321)).fit();
    assert_eq!((made.mail_from, made.cut), ("", Cut(0x80)));
}

#[test]
fn bits_that_the_caller_set_stay() {
    for bits in [0x1f, 0x80, 0xff] {
        assert_eq!(plaintext(|p| p.cut = Cut(bits)).fit().cut, Cut(bits));
    }
    let made = plaintext(|p| (p.mail_from, p.cut) = (x(321), Cut(0x1f))).fit();
    assert_eq!(made.cut, Cut(0x9f));
}

// Test 7.

fn fitted_results(set: impl FnOnce(&mut AuthResults<'static>)) -> AuthResults<'static> {
    results(set).fit().auth_summary.unwrap()
}

#[test]
fn the_signature_that_passes_comes_first() {
    let failing = (1..=8).map(|n| signature(3, x(n))).collect::<Vec<_>>();
    let mut nine = failing.clone();
    nine.push(signature(2, "passes"));
    let made = fitted_results(|r| r.dkim = nine);
    let expected = [&[signature(2, "passes")][..], &failing[..7]].concat();
    assert_eq!((made.dkim, made.marks), (expected, Marks(0x04)));
}

#[test]
fn each_group_of_signatures_keeps_its_order_and_no_mark_is_set_for_that() {
    let made = fitted_results(|r| {
        r.dkim = [(3, "a"), (2, "b"), (1, "c"), (2, "d")]
            .map(|(n, d)| signature(n, d))
            .into();
    });
    let expected = [(2, "b"), (2, "d"), (3, "a"), (1, "c")].map(|(n, d)| signature(n, d));
    assert_eq!((made.dkim, made.marks), (expected.into(), Marks(0)));
}

#[test]
fn the_marks_of_the_caller_stay() {
    for marks in 0..=3 {
        assert_eq!(
            fitted_results(|r| r.marks = Marks(marks)).marks,
            Marks(marks)
        );
        let made = fitted_results(|r| (r.spf_domain, r.marks) = (x(254), Marks(marks)));
        assert_eq!(made.marks, Marks(marks | 0x08));
    }
}

/// OP-23: a signature that was left out writes no domain, so it has no empty one to explain.
#[test]
fn a_long_domain_sets_its_mark_only_if_the_signature_stayed() {
    for (long, marks) in [(8, 0x04), (0, 0x24)] {
        let mut nine = vec![signature(2, "k.example"); 9];
        nine[long].domain = x(254);
        let made = fitted_results(|r| r.dkim = nine);
        assert_eq!((made.dkim.len(), made.marks), (8, Marks(marks)));
    }
}

// Test 8.

#[test]
fn every_wrong_form_of_a_plaintext_is_malformed() {
    // Each of these is valid but for the one thing named.
    assert!(read(&with(5, &[1, 0])).is_ok());
    assert!(read(&with(4, b"\x02Hi")).is_ok());
    assert!(read(&with(10, &[1, 0, 0, 0])).is_ok());

    let above_u32 = num(1 << 32);
    // 2^64: the largest number of 64 bits is `ff` nine times and then `01`.
    let above_u64 = [&[0x80; 9][..], &[0x02]].concat();
    for (what, bytes) in [
        ("a longer date", with(5, &[1, 0x80, 0])),
        ("a longer score", with(12, &[1, 0x81, 0])),
        ("a longer size", with(10, &[1, 0, 0, 0x80, 0])),
        ("a longer length of ip_net", with(15, &[0x83, 0, 1, 2, 3])),
        (
            "a size above u32",
            with(10, &[&[1, 0, 0][..], &above_u32].concat()),
        ),
        (
            "a score above u32",
            with(12, &[&[1][..], &above_u32].concat()),
        ),
        (
            "a date above u64",
            with(5, &[&[1][..], &above_u64].concat()),
        ),
        ("option byte of date", with(5, &[2, 0])),
        ("option byte of spam_score", with(12, &[2, 0])),
        ("option byte of a name", with(10, &[1, 2, 0, 0, 0])),
        (
            "first byte of auth_summary",
            with(11, &[2, 0, 0, 0, 0, 0, 0, 0, 0]),
        ),
        ("a byte left over", [with(17, &[0]), vec![0]].concat()),
    ] {
        assert_malformed(&bytes, what);
    }
    for (what, bytes, _) in list_places(|_| vec![0x80, 0]) {
        assert_malformed(&bytes, what);
    }
}

#[test]
fn ip_net_has_0_3_or_8_bytes_and_no_other_length() {
    for length in 0..=16 {
        let net = vec![1; length];
        let bytes = with(15, &[count(length), net.clone()].concat());
        let value = plaintext(|p| p.ip_net = &net);
        assert_eq!(value.clone().fit(), value, "it is not repaired");
        if [0, 3, 8].contains(&length) {
            assert_both_ways(&value, &bytes);
        } else {
            assert_malformed(&bytes, &format!("ip_net of {length} bytes"));
            assert_eq!(write(&value), Err(PlaintextError::Malformed), "{length}");
        }
    }
}

#[test]
fn every_text_is_utf_8_with_the_shortest_length() {
    for (what, bytes) in text_places(b"\x01a") {
        assert!(read(&bytes).is_ok(), "{what}");
    }
    for raw in [&b"\x81\x00a"[..], b"\x80\x00", b"\x01\xff", b"\x02\xe6\x97"] {
        for (what, bytes) in text_places(raw) {
            assert_malformed(&bytes, what);
        }
    }
}

#[test]
fn a_vector_cut_at_any_length_is_malformed() {
    for bytes in [vector(&EXAMPLE), vector(&SECOND)] {
        for length in 0..bytes.len() {
            assert_malformed(&bytes[..length], &length.to_string());
        }
    }
}

type SetNumber = fn(&mut AuthResults, u8);

#[test]
fn each_number_of_a_closed_list_is_read_as_itself_and_every_other_is_malformed() {
    let fields: [(usize, &[u8], SetNumber); 5] = [
        (161, &[0, 1, 2, 3, 4, 5, 6, 7], |r, n| r.spf.0 = n),
        (175, &[1, 2, 3, 5, 6, 7], |r, n| r.dkim[0].result.0 = n),
        (201, &[0, 2, 3, 7], |r, n| r.arc.0 = n),
        (202, &[0, 2, 3, 5, 6, 7, 8], |r, n| r.dmarc.0 = n),
        (214, &[0, 1, 2, 3], |r, n| r.policy.0 = n),
    ];
    let marks: Vec<u8> = (0..=63).collect();
    let marks: (usize, &[u8], SetNumber) = (213, &marks, |r, n| r.marks.0 = n);
    for (at, taken, set) in fields.into_iter().chain([marks]) {
        for number in 0..=255 {
            let mut bytes = vector(&SECOND);
            bytes[at] = number;
            let mut value = second();
            set(value.auth_summary.as_mut().unwrap(), number);
            if taken.contains(&number) {
                assert_both_ways(&value, &bytes);
            } else {
                assert_malformed(&bytes, &format!("{number} at {at}"));
                assert_eq!(write(&value), Err(PlaintextError::Malformed));
            }
        }
    }
}

#[test]
fn the_named_results_and_policies_have_their_numbers() {
    let results = [
        CheckResult::NONE,
        CheckResult::NEUTRAL,
        CheckResult::PASS,
        CheckResult::FAIL,
        CheckResult::SOFTFAIL,
        CheckResult::TEMPERROR,
        CheckResult::PERMERROR,
        CheckResult::STOPPED,
        CheckResult::NO_SINGLE_FROM,
    ];
    assert_eq!(results.map(|result| result.0), [0, 1, 2, 3, 4, 5, 6, 7, 8]);
    let policies = [
        Policy::NOT_KNOWN,
        Policy::NONE,
        Policy::QUARANTINE,
        Policy::REJECT,
    ];
    assert_eq!(policies.map(|policy| policy.0), [0, 1, 2, 3]);
}

// Test 9.

#[test]
fn content_is_not_judged() {
    for (what, bytes) in text_places(b"\x03\x00\x1b\n") {
        let value = read(&bytes).unwrap();
        assert_eq!(write(&value).unwrap(), bytes, "{what}");
        assert!(value.clone().fit() == value, "{what}");
    }
    for date in [0, u64::MAX] {
        let bytes = with(5, &[vec![1], num(date)].concat());
        assert_both_ways(&plaintext(|p| p.date = Some(date)), &bytes);
    }
    for cut in 0..=255 {
        assert_both_ways(&plaintext(|p| p.cut = Cut(cut)), &with(17, &[cut]));
    }
}

// Test 10.

/// Of any length up to about 1,500 bytes, so on both sides of every limit.
fn any_text() -> impl Strategy<Value = String> {
    (vec(any::<char>(), 0..4), 0..130_usize)
        .prop_map(|(few, times)| few.iter().collect::<String>().repeat(times))
}

fn any_texts() -> impl Strategy<Value = Vec<String>> {
    vec(any_text(), 0..20)
}

fn any_people() -> impl Strategy<Value = Vec<(String, String)>> {
    vec((any_text(), any_text()), 0..36)
}

type Results = (u8, String, Vec<(u8, String)>, u8, u8, String, u8, u8);

fn any_results() -> impl Strategy<Value = Results> {
    (
        0..=7_u8,
        any_text(),
        vec((select(&[1, 2, 3, 5, 6, 7][..]), any_text()), 0..12),
        select(&[0, 2, 3, 7][..]),
        select(&[0, 2, 3, 5, 6, 7, 8][..]),
        any_text(),
        0..64_u8,
        0..=3_u8,
    )
}

/// The values of a plaintext, which the plaintext borrows.
#[derive(Clone, Debug)]
struct Values {
    people: [Vec<(String, String)>; 3],
    texts: [String; 4],
    lists: [Vec<String>; 3],
    attachments: Vec<(Option<String>, String, u32)>,
    results: Option<Results>,
    numbers: (Option<u64>, Option<u32>, u8),
    net: Vec<u8>,
    hash: [u8; 32],
}

fn any_values() -> impl Strategy<Value = Values> {
    (
        [any_people(), any_people(), any_people()],
        [any_text(), any_text(), any_text(), any_text()],
        [any_texts(), any_texts(), any_texts()],
        vec((option::of(any_text()), any_text(), any::<u32>()), 0..36),
        option::of(any_results()),
        any::<(Option<u64>, Option<u32>, u8)>(),
        prop_oneof![
            vec(any::<u8>(), 0),
            vec(any::<u8>(), 3),
            vec(any::<u8>(), 8)
        ],
        any::<[u8; 32]>(),
    )
        .prop_map(
            |(people, texts, lists, attachments, results, numbers, net, hash)| Values {
                people,
                texts,
                lists,
                attachments,
                results,
                numbers,
                net,
                hash,
            },
        )
}

impl Values {
    fn plaintext(&self) -> Plaintext<'_> {
        let [from, to, cc] = self.people.each_ref().map(|people| {
            let people = people.iter();
            people.map(|(name, addr)| address(name, addr)).collect()
        });
        let [subject, message_id, snippet, mail_from] = self.texts.each_ref().map(String::as_str);
        let [in_reply_to, references, rcpt_to] = self
            .lists
            .each_ref()
            .map(|list| list.iter().map(String::as_str).collect());
        let (date, spam_score, cut) = self.numbers;
        let attachments = self.attachments.iter();
        let results = self.results.as_ref();
        Plaintext {
            from,
            to,
            cc,
            subject,
            date,
            message_id,
            in_reply_to,
            references,
            snippet,
            attachments: attachments
                .map(|(name, mime, size)| attachment(name.as_deref(), mime, *size))
                .collect(),
            auth_summary: results.map(
                |(spf, spf_domain, dkim, arc, dmarc, from, marks, policy)| AuthResults {
                    spf: CheckResult(*spf),
                    spf_domain,
                    dkim: dkim.iter().map(|(n, d)| signature(*n, d)).collect(),
                    arc: CheckResult(*arc),
                    dmarc: CheckResult(*dmarc),
                    from_domain: from,
                    marks: Marks(*marks),
                    policy: Policy(*policy),
                },
            ),
            spam_score,
            mail_from,
            rcpt_to,
            ip_net: &self.net,
            content_sha256: self.hash,
            cut: Cut(cut),
        }
    }
}

proptest! {
    #[test]
    fn what_fit_gives_is_written_and_read_back_equal(
        values in any_values(),
        at in any::<Index>(),
        byte in any::<u8>(),
    ) {
        let fitted = values.plaintext().fit();
        prop_assert!(fitted.clone().fit() == fitted, "a second fit changes nothing");
        let mut bytes = write(&fitted).unwrap();
        prop_assert!(read(&bytes).unwrap() == fitted);

        let at = at.index(bytes.len());
        bytes[at] = byte;
        if let Ok(changed) = read(&bytes) {
            prop_assert!(write(&changed).unwrap() == bytes);
        }
    }

    #[test]
    fn a_short_plaintext_with_one_byte_changed_is_refused_or_written_back_the_same(
        at in 0..300_usize,
        byte in any::<u8>(),
    ) {
        let mut bytes = vector(&SECOND);
        bytes[at] = byte;
        if let Ok(changed) = read(&bytes) {
            prop_assert_eq!(write(&changed).unwrap(), bytes);
        }
    }

    #[test]
    fn any_bytes_get_an_answer(bytes in vec(any::<u8>(), 0..2048)) {
        if let Ok(value) = read(&bytes) {
            prop_assert_eq!(write(&value).unwrap(), bytes);
        }
    }
}

// Test 11.

#[test]
fn inv_5_a_budget_of_the_exact_length_is_enough_and_one_byte_less_takes_nothing() {
    let bytes = vector(&EXAMPLE);
    let mut budget = Budget { bytes: 184 };
    assert!(Plaintext::read(&bytes, &mut budget).is_ok());
    assert_eq!(budget.bytes, 0);

    let mut budget = Budget { bytes: 183 };
    let refusal = Plaintext::read(&bytes, &mut budget).err();
    assert_eq!(refusal, Some(PlaintextError::OverBudget));
    assert_eq!(budget.bytes, 183);
}

#[test]
fn inv_5_a_plaintext_longer_than_the_largest_is_over_any_budget_and_takes_nothing() {
    let bytes = vec![0; 63_952];
    let mut budget = Budget { bytes: usize::MAX };
    let refusal = Plaintext::read(&bytes, &mut budget).err();
    assert_eq!(refusal, Some(PlaintextError::OverBudget));
    assert_eq!(budget.bytes, usize::MAX);
}

#[test]
fn inv_5_a_refused_input_is_charged() {
    for bytes in [vec![0xff; 100], vec![0; 63_951]] {
        let mut budget = Budget { bytes: 70_000 };
        let refusal = Plaintext::read(&bytes, &mut budget).err();
        assert_eq!(refusal, Some(PlaintextError::Malformed));
        assert_eq!(budget.bytes, 70_000 - bytes.len());
    }
}

#[test]
fn inv_5_a_count_with_no_items_behind_it_is_malformed() {
    let counts: [fn(usize) -> Vec<u8>; 3] = [
        |_| num(u64::MAX),
        |limit| count(limit + 1),
        |limit| count(limit),
    ];
    for announced in counts {
        for (what, bytes, end) in list_places(announced) {
            assert_malformed(&bytes[..end], what);
        }
    }
}

// Test 12.

#[test]
fn inv_7_no_debug_shows_a_field() {
    const MARKER: &str = "inkfold-marker";
    let person = address(MARKER, MARKER);
    let part = attachment(Some(MARKER), MARKER, 1);
    let one = signature(2, MARKER);
    let value = Plaintext {
        from: vec![person],
        to: vec![person],
        cc: vec![person],
        subject: MARKER,
        message_id: MARKER,
        in_reply_to: vec![MARKER],
        references: vec![MARKER],
        snippet: MARKER,
        attachments: vec![part],
        auth_summary: results(|r| {
            (r.spf_domain, r.from_domain, r.dkim) = (MARKER, MARKER, vec![one]);
        })
        .auth_summary,
        mail_from: MARKER,
        rcpt_to: vec![MARKER],
        ip_net: &MARKER.as_bytes()[..8],
        content_sha256: [0xab; 32],
        ..plaintext(|_| {})
    };
    let checks = value.auth_summary.clone().unwrap();
    assert_eq!(format!("{value:?}"), "Plaintext { .. }");
    assert_eq!(format!("{person:?}"), "Address { .. }");
    assert_eq!(format!("{part:?}"), "Attachment { .. }");
    assert_eq!(format!("{checks:?}"), "AuthResults { .. }");
    assert_eq!(format!("{one:?}"), "Signature { .. }");
}

#[test]
fn inv_7_no_error_shows_anything_from_the_input() {
    let shown = |error: PlaintextError| {
        let text = format!("{error} {error:?}");
        assert!(
            !text.contains("marker") && !text.contains("109, 97"),
            "{text}"
        );
        text
    };
    let malformed = "the plaintext is malformed Malformed";
    for (what, bytes) in text_places(b"\x07marker\xff") {
        assert_eq!(shown(read(&bytes).unwrap_err()), malformed, "{what}");
    }
    for field in [15, 16] {
        let bytes = with(field, b"marker");
        assert_eq!(shown(read(&bytes).unwrap_err()), malformed);
    }
    let long = "marker".repeat(200);
    let value = plaintext(|p| p.subject = &long);
    assert_eq!(shown(value.write(&mut []).unwrap_err()), malformed);
    let over = Plaintext::read(b"marker", &mut Budget { bytes: 0 });
    assert_eq!(
        shown(over.unwrap_err()),
        "the plaintext is longer than the budget allows OverBudget"
    );
    let value = plaintext(|p| p.subject = "marker");
    assert_eq!(
        shown(value.write(&mut []).unwrap_err()),
        "the buffer is too short for the plaintext NoRoom"
    );
}

// Test 13.

#[test]
fn each_bit_of_cut_has_its_literal_value_and_its_name() {
    let person = || vec![address("", x(321))];
    let cases = [
        (0x01, Cut::FROM, plaintext(|p| p.from = person())),
        (0x02, Cut::TO, plaintext(|p| p.to = person())),
        (0x04, Cut::CC, plaintext(|p| p.cc = person())),
        (0x08, Cut::SUBJECT, plaintext(|p| p.subject = x(1_001))),
        (0x10, Cut::IDS, plaintext(|p| p.message_id = x(513))),
        (0x10, Cut::IDS, plaintext(|p| p.in_reply_to = vec![x(513)])),
        (0x10, Cut::IDS, plaintext(|p| p.references = vec![x(513)])),
        (
            0x20,
            Cut::ATTACHMENTS,
            plaintext(|p| p.attachments = vec![attachment(None, x(128), 0)]),
        ),
        (0x40, Cut::RCPT_TO, plaintext(|p| p.rcpt_to = vec![x(321)])),
        (0x80, Cut::MAIL_FROM, plaintext(|p| p.mail_from = x(321))),
    ];
    for (literal, name, value) in cases {
        let bytes = write(&value.fit()).unwrap();
        assert_eq!(bytes.last(), Some(&literal));
        assert_eq!(read(&with(17, &[literal])).unwrap().cut, name);
    }
    assert_eq!(Cut::NO_HEADER_FIELDS, Cut(0x1f));
}

#[test]
fn each_mark_has_its_literal_value_and_its_name() {
    let long = || signature(2, x(254));
    let cases = [
        (
            0x01,
            Marks::SPF_ALIGNED,
            results(|r| r.marks = Marks::SPF_ALIGNED),
        ),
        (
            0x02,
            Marks::DKIM_ALIGNED,
            results(|r| r.marks = Marks::DKIM_ALIGNED),
        ),
        (
            0x04,
            Marks::DKIM_LEFT_OUT,
            results(|r| r.dkim = vec![signature(2, ""); 9]),
        ),
        (0x08, Marks::SPF_DOMAIN, results(|r| r.spf_domain = x(254))),
        (
            0x10,
            Marks::FROM_DOMAIN,
            results(|r| r.from_domain = x(254)),
        ),
        (0x20, Marks::DKIM_DOMAIN, results(|r| r.dkim = vec![long()])),
    ];
    for (literal, name, value) in cases {
        let bytes = write(&value.fit()).unwrap();
        // Behind `marks` come `policy`, four fields of one byte, the hash and `cut`.
        assert_eq!(bytes[bytes.len() - 1 - 32 - 4 - 1 - 1], literal);
        let bytes = with_result(7, &[literal]);
        assert_eq!(read(&bytes).unwrap().auth_summary.unwrap().marks, name);
    }
}

// Test 15.

#[test]
fn the_network_of_an_address_has_its_literal_bytes() {
    for (from, expected) in [
        ("192.0.2.7", &[0xc0, 0x00, 0x02][..]),
        ("2001:db8:1:2::1", &[0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2]),
        ("::ffff:192.0.2.7", &[0xc0, 0x00, 0x02]),
        // Only `::ffff:0:0/96` holds IPv4 addresses.
        ("::192.0.2.7", &[0; 8]),
    ] {
        let mut room = [0xee; 8];
        let net = ip_net(from.parse().unwrap(), &mut room);
        assert_eq!(net, expected, "{from}");
        assert!(write(&plaintext(|p| p.ip_net = net)).is_ok());
    }
}

proptest! {
    #[test]
    fn an_ipv4_address_inside_an_ipv6_one_has_the_network_of_the_ipv4_one(
        octets in any::<[u8; 4]>(),
    ) {
        let address = Ipv4Addr::from(octets);
        let [mut one, mut other] = [[0xee; 8]; 2];
        let inside = IpAddr::V6(address.to_ipv6_mapped());
        prop_assert_eq!(ip_net(address.into(), &mut one), &octets[..3]);
        prop_assert_eq!(ip_net(inside, &mut other), &octets[..3]);
    }
}

// The fuzz seeds of the plaintext.

macro_rules! seed {
    ($name:literal) => {
        include_bytes!(concat!("../../fuzz/seeds/envelope_decode/", $name)).to_vec()
    };
}

#[test]
fn the_seeds_hold_the_bytes_of_the_vectors_and_three_refusals() {
    let zeros = |count| "00".repeat(count);
    let hash = "00".repeat(32);
    let two = [
        &zeros(9)[..],
        "02",
        PDF,
        UNDETERMINED,
        &zeros(5),
        &hash,
        "00",
    ]
    .concat();
    assert_eq!(seed!("plaintext-example"), vector(&EXAMPLE));
    assert_eq!(seed!("plaintext-second"), vector(&SECOND));
    assert_eq!(seed!("plaintext-smallest"), [0; 48]);
    assert_eq!(seed!("plaintext-two-attachments"), hex(&two));
    for bytes in [
        seed!("plaintext-smallest"),
        seed!("plaintext-two-attachments"),
    ] {
        assert!(read(&bytes).is_ok());
    }

    let mut free_bit = vector(&SECOND);
    free_bit[213] = 0x62;
    // The score 1 of the example in two bytes.
    let mut longer = vector(&EXAMPLE);
    longer.splice(114..116, [0x01, 0x81, 0x00]);
    let mut left_over = vector(&EXAMPLE);
    left_over.push(0);
    for (seed, expected) in [
        (seed!("plaintext-longer-number"), longer),
        (seed!("plaintext-free-bit"), free_bit),
        (seed!("plaintext-left-over"), left_over),
    ] {
        assert_eq!(seed, expected);
        assert_malformed(&seed, "a seed");
    }
}
