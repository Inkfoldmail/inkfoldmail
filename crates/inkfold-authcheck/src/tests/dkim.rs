//! Operation 2: signatures, and the end of the header block.

use super::fixtures::{NO_ALGORITHM, RSA_1024_INNER, RSA_SIZES};
use super::*;

fn dkim(dns: &FakeDns, message: &str) -> Vec<DkimResult> {
    check(dns, message.as_bytes())
        .dkim
        .iter()
        .map(|dkim| dkim.result)
        .collect()
}

/// `message` against this key record.
fn with_key(record: &str, message: &str) -> DkimResult {
    let dns = FakeDns::new([("s._domainkey.bank.example", txt(record))]);
    dkim(&dns, message)[0]
}

fn asked_for_a_key(dns: &FakeDns) -> bool {
    dns.asked().iter().any(|name| name.contains("_domainkey"))
}

const PUBLIC: &str = "p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

#[test]
fn a_changed_message_does_not_pass() {
    let dns = bank();
    assert_eq!(dkim(&dns, &signed()), [DkimResult::Pass]);
    assert_eq!(
        dkim(&dns, &signed().replace("Hi.", "Ho.")),
        [DkimResult::Neutral]
    );
    assert_eq!(
        dkim(&dns, &signed().replace("hello", "hallo")),
        [DkimResult::Fail]
    );
}

#[test]
fn a_signature_without_an_algorithm_does_not_pass() {
    let dns = FakeDns::new([("s._domainkey.bank.example", txt(&rsa_record()))]);
    let message = NO_ALGORITHM.to_owned() + PLAIN;
    assert_eq!(dkim(&dns, &message), [DkimResult::Neutral]);
    assert!(!asked_for_a_key(&dns));
    // The library alone passes it: the refusal is ours.
    let parsed = mail_auth::AuthenticatedMessage::parse(message.as_bytes()).unwrap();
    let checker = Checker::new(&dns, &dns).unwrap();
    let client = CLIENT.parse().unwrap();
    let mut answers = crate::seam::Dns::new(WIDE);
    let outcome = wait(
        checker.replay(&mut answers, crate::seam::Expect::Key, client, |seam| {
            let parameters = mail_auth::Parameters::new(&parsed).with_cache(seam);
            crate::checker::poll_now(checker.library.verify_dkim(parameters))
                .map(|outputs| *outputs[0].result() == mail_auth::DkimResult::Pass)
        }),
    );
    assert!(outcome.is_ok_and(|(passed, _)| passed));
}

#[test]
fn a_key_for_another_hash_or_service_does_not_pass() {
    let run = |tag| with_key(&format!("v=DKIM1; k=ed25519; {PUBLIC}; {tag}"), &signed());
    for tag in [
        "h=sha256",
        "h=sha1:sha256",
        "h= sha1 : sha256 ",
        "s=*",
        "s=email",
        "s=x:email",
    ] {
        assert_eq!(run(tag), DkimResult::Pass, "{tag}");
    }
    for tag in ["h=sha1", "h=", "s=tlsrpt", "s=", "s=emails"] {
        assert_eq!(run(tag), DkimResult::PermError, "{tag}");
    }
}

#[test]
fn a_key_record_that_is_broken_revoked_or_of_another_type_does_not_pass() {
    for record in [
        format!("v=DKIM1; k=ed25519; {PUBLIC}; {PUBLIC}"),
        format!("v=DKIM1; k=ed25519;; {PUBLIC}"),
        format!("v=DKIM1; k=ed25519; {PUBLIC}; junk"),
        format!("v=DKIM1; {PUBLIC}"),
        "v=DKIM1; k=ed25519".to_owned(),
        "v=DKIM1; k=ed25519; p=".to_owned(),
        "v=DKIM1; p=".to_owned(),
    ] {
        assert_eq!(
            with_key(&record, &signed()),
            DkimResult::PermError,
            "{record}"
        );
    }
    assert_ne!(with_key(&rsa_record(), &signed()), DkimResult::Pass);
}

#[test]
fn only_an_rsa_key_of_1024_bits_or_more_passes() {
    for (bits, field, key) in RSA_SIZES {
        for start in ["v=DKIM1; k=rsa; p=", "v=DKIM1; p=", "p="] {
            let want = if bits == 1024 {
                DkimResult::Pass
            } else {
                DkimResult::PermError
            };
            let got = with_key(&(start.to_owned() + key), &(field.to_owned() + PLAIN));
            assert_eq!(got, want, "{bits}");
        }
    }
    let (_, field, key) = RSA_SIZES[3];
    for (key, want) in [
        (RSA_1024_INNER.to_owned(), DkimResult::Pass),
        (
            format!("{} \r\n {}", &key[..10], &key[10..]),
            DkimResult::Pass,
        ),
        // A size that cannot be read.
        (key[..key.len() - 8].to_owned(), DkimResult::PermError),
        (format!("{key}AAAA"), DkimResult::PermError),
        (format!("!{key}"), DkimResult::PermError),
    ] {
        let got = with_key(&format!("p={key}"), &(field.to_owned() + PLAIN));
        assert_eq!(got, want, "{key}");
    }
}

#[test]
fn rsa_sizes_are_counted_from_the_highest_bit() {
    let bits = |modulus: &[u8]| {
        let mut key = vec![0x30, u8::try_from(modulus.len() + 5).unwrap(), 2];
        key.push(u8::try_from(modulus.len()).unwrap());
        key.extend(modulus);
        key.extend([2, 1, 3]);
        crate::tags::rsa_bits(&key)
    };
    assert_eq!(bits(&[0x00, 0x80, 0x00]), Some(16));
    assert_eq!(bits(&[0x7f, 0xff]), Some(15));
    assert_eq!(bits(&[0x01]), Some(1));
    assert_eq!(bits(&[0x00]), None);
    assert_eq!(bits(&[]), None);
}

#[test]
fn an_rsa_key_has_one_of_two_forms() {
    let inner = decode(RSA_1024_INNER);
    let outer = decode(RSA_SIZES[3].2);
    let bits = crate::tags::rsa_bits;
    assert_eq!((bits(&inner), bits(&outer)), (Some(1024), Some(1024)));
    // Another algorithm.
    let at = outer.iter().position(|&byte| byte == 0x2a).unwrap();
    let mut other = outer.clone();
    other[at] = 0x2b;
    assert_eq!(bits(&other), None);
    // Something behind a part, with every length around it made to fit.
    let wrap = |tag: u8, content: &[u8]| {
        let length = u16::try_from(content.len()).unwrap().to_be_bytes();
        [&[tag, 0x82][..], &length, content].concat()
    };
    let algorithm = &outer[3..18];
    let key = |inside: &[u8], after: &[u8]| {
        let bit_string = wrap(3, &[&[0], &inner[..], inside].concat());
        bits(&wrap(0x30, &[algorithm, &bit_string, after].concat()))
    };
    assert_eq!(key(&[], &[]), Some(1024));
    assert_eq!(key(&[5, 0], &[]), None);
    assert_eq!(key(&[], &[5, 0]), None);
    assert_eq!(bits(&[&outer[..], &[5, 0]].concat()), None);
}

#[test]
fn a_tag_name_is_letters_digits_and_underscores() {
    let read = |list: &str| crate::tags::Tags::parse(list.as_bytes()).is_some();
    for good in ["a=", "a_1=x", "a9 = x ; b=y;", "a=;\r\n b=;  "] {
        assert!(read(good), "{good:?}");
    }
    for bad in [
        "", ";", "a", "1a=", "_=", "a-b=", "A=", "aB=", "a b=", "=x", "a=;;b=", "a=;a=", "a=;;",
    ] {
        assert!(!read(bad), "{bad:?}");
    }
}

#[test]
fn base64_is_read_strictly() {
    let read = |text: &str| crate::tags::base64(text.as_bytes());
    let good = [
        ("", ""),
        ("Zg==", "f"),
        ("Zm8=", "fo"),
        ("Zm9v", "foo"),
        ("Z\t m\r\n9v", "foo"),
    ];
    for (text, want) in good {
        assert_eq!(read(text).unwrap(), want.as_bytes(), "{text:?}");
    }
    assert_eq!(read("+/+/").unwrap(), [0xfb, 0xff, 0xbf]);
    assert_eq!(read("09az").unwrap(), [0xd3, 0xd6, 0xb3]);
    for text in ["Z", "Zg===", "Zg==Zg==", "Z-==", "Zm9vZ", "Zg=g"] {
        assert_eq!(read(text), None, "{text:?}");
    }
}

#[test]
fn an_expired_signature_is_neutral() {
    // The library knows only the clock of the machine, so the signature lives for a year on it.
    let year = Duration::from_hours(365 * 24);
    let signer = DkimSigner::from_key(ed25519_key())
        .domain("bank.example")
        .selector("s");
    let signer = signer.headers(["From"]).expiration(year);
    let message = signer.sign(PLAIN.as_bytes()).unwrap().to_header() + PLAIN;
    let (_, expires) = message.split_once(" x=").unwrap();
    let expires: u64 = expires.split(';').next().unwrap().trim().parse().unwrap();
    let dns = bank();
    let at = |now| {
        let checker = Checker::new(&dns, &dns).unwrap();
        let first = wait(checker.check_envelope(envelope(CLIENT, "mx.example", ""), WIDE));
        let mut second = checker.start_message(first, now);
        second.write(message.as_bytes());
        wait(second.finish()).dkim[0].result
    };
    assert_eq!(at(expires - 1), DkimResult::Pass);
    assert_eq!(at(expires), DkimResult::Neutral);
    assert_eq!(at(expires + 1), DkimResult::Neutral);
}

/// The library reads `X=` as `x=`, but knows only its own clock.
#[test]
fn an_expiry_in_upper_case_is_refused() {
    let signer = DkimSigner::from_key(ed25519_key())
        .domain("bank.example")
        .selector("s");
    let signer = signer
        .headers(["From"])
        .expiration(Duration::from_hours(365 * 24));
    let field = signer.sign(PLAIN.as_bytes()).unwrap().to_header();
    let message = field.replace(" x=", " X=") + PLAIN;
    assert!(message.contains(" X="));
    let dns = bank();
    assert_eq!(dkim(&dns, &message), [DkimResult::Neutral]);
    assert!(!asked_for_a_key(&dns));
}

#[test]
fn a_key_record_with_a_tag_in_upper_case_is_refused() {
    let record = ED25519_RECORD.replace("p=", "P=");
    assert_eq!(with_key(&record, &signed()), DkimResult::PermError);
}

/// The library reads both as if they were in lower case.
fn assert_arc_refused(from: &str, to: &str) {
    let (dns, message) = suites::arc_chain();
    let changed = message.replacen(from, to, 1);
    assert_ne!(changed, message);
    assert_eq!(check(&dns, changed.as_bytes()).arc, crate::Arc::Fail);
    assert!(!asked_for_a_key(&dns));
}

#[test]
fn an_arc_signature_with_a_tag_in_upper_case_is_refused() {
    assert_arc_refused("h=from:to", "H=arc-seal:from:to");
}

#[test]
fn an_arc_seal_with_a_tag_in_upper_case_is_refused() {
    assert_arc_refused("cv=none", "CV=none");
}

/// The library stops reading such a value in the middle, and takes what follows for the next tag.
#[test]
fn a_tag_hidden_in_a_number_of_a_signature_is_refused() {
    // Long past, and far away: the library has its own clock and refuses only the first.
    for x in ["1", "99999999999"] {
        let dns = bank();
        let message = signed().replace(" t=", &format!(" t=zx={x}; y="));
        assert!(message.contains(" t=zx="));
        assert_eq!(dkim(&dns, &message), [DkimResult::Neutral], "{x}");
        assert!(!asked_for_a_key(&dns), "{x}");
    }

    let refused = |more: &str| {
        let list = format!("a=;b=;bh=;d=;h=;s=;v=;{more}");
        let tags = crate::tags::Tags::parse(list.as_bytes());
        crate::keys::refuse_signature(tags.as_ref(), 0).is_some()
    };
    for tag in ["t", "x", "l"] {
        for value in ["", "zh=from", "1h=from", "1 2"] {
            assert!(refused(&format!("{tag}={value}")), "{tag}={value}");
        }
        assert!(!refused(&format!("{tag}=\r\n 12 ")), "{tag}");
    }
    // An identity here, not a number.
    assert!(!refused("i=joe@bank.example"));
}

fn assert_arc_hides_nothing(changes: [(&str, &str); 2]) {
    let (dns, mut message) = suites::arc_chain();
    for (from, to) in changes {
        assert!(message.contains(from), "{from}");
        message = message.replacen(from, to, 1);
    }
    assert_eq!(check(&dns, message.as_bytes()).arc, crate::Arc::Fail);
    assert!(!asked_for_a_key(&dns));
}

#[test]
fn a_tag_hidden_in_a_number_of_an_arc_signature_is_refused() {
    assert_arc_hides_nothing([
        (
            "h=from:to:date:subject:mime-version:arc-authentication-results;",
            "",
        ),
        ("i=1; s=dummy; t=12345", "i=1; s=dummy; t=zh=arc-seal:from"),
    ]);
}

#[test]
fn a_tag_hidden_in_a_number_of_an_arc_seal_is_refused() {
    assert_arc_hides_nothing([("t=12345", "t=zcv=none"), (" cv=none;", "")]);
}

#[test]
fn every_number_of_an_arc_field_is_digits() {
    for refuse in [
        crate::keys::refuse_seal as fn(&[u8]) -> bool,
        crate::keys::refuse_arc_signature,
    ] {
        for tag in ["t", "x", "l", "i"] {
            for value in ["", "zh=arc-seal", "1h=arc-seal", "1 2"] {
                let field = format!("a=;s=;{tag}={value}");
                assert!(refuse(field.as_bytes()), "{field}");
            }
            let field = format!("a=;s=;{tag}=\r\n 12 ");
            assert!(!refuse(field.as_bytes()), "{field}");
        }
    }
}

#[test]
fn an_expiry_that_is_no_number_is_refused() {
    for x in ["", "soon", "-1", "1"] {
        let dns = bank();
        let message = signed().replace("v=1;", &format!("v=1; x={x};"));
        assert_eq!(dkim(&dns, &message), [DkimResult::Neutral], "{x}");
        assert!(!asked_for_a_key(&dns), "{x}");
    }
    // Too large for the type is far away.
    let tags = crate::tags::Tags::parse(b"a=;b=;bh=;d=;h=;s=;v=;x=99999999999999999999999");
    assert_eq!(crate::keys::refuse_signature(tags.as_ref(), NOW), None);
}

#[test]
fn a_field_with_a_defect_of_its_own_is_neutral() {
    let field = sign("bank.example", PLAIN);
    let (_, value) = field.split_once(": ").unwrap();
    for tag in ["v", "a", "s", "d", "h", "bh", "b"] {
        // A tag under another name is a missing tag.
        let renamed = value.split(';').map(|spec| {
            let is_it = spec.trim_start().starts_with(&format!("{tag}="));
            if is_it {
                spec.replacen(tag, &format!("x{tag}"), 1)
            } else {
                spec.to_owned()
            }
        });
        let broken = format!("DKIM-Signature: {}", renamed.collect::<Vec<_>>().join(";"));
        assert_ne!(broken, field, "{tag}");
        let dns = bank();
        assert_eq!(
            dkim(&dns, &(broken + PLAIN)),
            [DkimResult::Neutral],
            "{tag}"
        );
        assert!(!asked_for_a_key(&dns), "{tag}");
    }
    for broken in [
        field.replace("v=1;", "v=1;;"),
        field.replace("v=1;", "v=1; v=1;"),
        field.replace("v=1;", "v=1; _=1;"),
        field.replace("v=1;", "v=2;"),
        "DKIM-Signature: junk\r\n".to_owned(),
        "DKIM-Signature:\r\n".to_owned(),
    ] {
        assert_ne!(broken, field);
        assert_eq!(dkim(&bank(), &(broken + PLAIN)), [DkimResult::Neutral]);
    }
}

#[test]
fn results_keep_the_order_of_the_fields() {
    use DkimResult::{Fail, Neutral, Pass};
    let good = sign("bank.example", PLAIN);
    let refused = good.replace("v=1;", "");
    let unreadable = good.replace("a=ed25519-sha256", "a=rot13");
    let failing = sign("bank.example", &PLAIN.replace("hello", "other"));
    let order = [
        refused.clone(),
        good.clone(),
        unreadable,
        failing,
        good,
        refused,
    ];
    let dns = bank();
    let results = check(&dns, (order.concat() + PLAIN).as_bytes());
    // One key for three signatures is one question.
    let keys = dns
        .asked()
        .iter()
        .filter(|name| name.contains("_domainkey"))
        .count();
    assert_eq!(keys, 1);
    let found: Vec<_> = results.dkim.iter().map(|dkim| dkim.result).collect();
    assert_eq!(found, [Neutral, Pass, Neutral, Fail, Pass, Neutral]);
    assert!(
        results
            .dkim
            .iter()
            .all(|dkim| dkim.domain.as_str() == "bank.example")
    );
    assert!(
        results
            .dkim
            .iter()
            .all(|dkim| dkim.selector.as_str() == "s")
    );
    assert_eq!(results.used.signatures, 6);
    assert_eq!(results.dmarc.result, DmarcResult::Pass);
}

/// `l=` lets anyone add to the body. It would also cost one hash of the body for each length.
#[test]
fn a_signature_over_part_of_the_body_does_not_pass() {
    let signer = DkimSigner::from_key(ed25519_key())
        .domain("bank.example")
        .selector("s");
    let signer = signer.headers(["From"]).body_length(true);
    let field = signer.sign(PLAIN.as_bytes()).unwrap().to_header();
    assert!(field.contains(" l="));
    assert_eq!(dkim(&bank(), &(field + PLAIN)), [DkimResult::Neutral]);
}

#[test]
fn rsa_sha1_never_passes() {
    let field = sign_rsa("bank.example", PLAIN);
    assert_eq!(
        with_key(&rsa_record(), &(field.clone() + PLAIN)),
        DkimResult::Pass
    );
    let field = field.replace("rsa-sha256", "rsa-sha1");
    assert_ne!(with_key(&rsa_record(), &(field + PLAIN)), DkimResult::Pass);
}

/// The library would ask where to report a failure, and whether a third party may sign (OP-21).
#[test]
fn no_question_about_reports_or_third_parties_is_sent() {
    let sign = |atps: bool| {
        let signer = DkimSigner::from_key(ed25519_key())
            .domain("other.example")
            .selector("s");
        let signer = signer.headers(["From"]).reporting(true);
        let signer = if atps {
            signer.atps("bank.example")
        } else {
            signer
        };
        signer.sign(PLAIN.as_bytes()).unwrap().to_header()
    };
    let dns = FakeDns::new([
        ("s._domainkey.other.example", txt(ED25519_RECORD)),
        (
            "_report._domainkey.other.example",
            txt("ra=x; rp=100; rr=all"),
        ),
        ("other.example._atps.bank.example", txt("v=ATPS1")),
    ]);
    for (message, want) in [
        (sign(false) + PLAIN, DkimResult::Pass),
        (sign(false) + &PLAIN.replace("joe", "jim"), DkimResult::Fail),
        (sign(true) + PLAIN, DkimResult::PermError),
    ] {
        dns.asked.lock().unwrap().clear();
        assert_eq!(dkim(&dns, &message), [want]);
        let asked = dns.asked();
        assert!(asked.contains(&"TXT s._domainkey.other.example.".to_owned()));
        assert!(
            !asked
                .iter()
                .any(|name| name.contains("_report") || name.contains("_atps"))
        );
    }
}

#[test]
fn a_header_block_without_a_clean_end_does_not_pass() {
    let (head, _) = PLAIN.split_once("\r\n\r\n").unwrap();
    for message in [
        signed().replace("\r\n\r\n", "\n\n"),
        signed().replace("\r\n\r\n", "\r\r"),
        signed().replace("\r\n\r\n", "\r\n\n"),
        signed().replace("\r\n\r\n", "\r\n\r"),
        signed().replace("\r\n", "\n"),
        signed().replace("hello", "hel\nlo"),
        signed().replace("hello", "hel\rlo"),
        // The last field has no line end.
        sign("bank.example", &format!("{head}\r\n\r\n")) + head,
        // A line that belongs to no field.
        format!(" folded\r\n{}", signed()),
        format!("junk\r\n{}", signed()),
        format!(": x\r\n{}", signed()),
        format!("a b: x\r\n{}", signed()),
        format!("\r\n{}", signed()),
        String::new(),
        "\r\n".to_owned(),
    ] {
        let results = check(&bank(), message.as_bytes());
        assert!(
            !results
                .dkim
                .iter()
                .any(|dkim| dkim.result == DkimResult::Pass),
            "{message:?}"
        );
        assert_eq!(
            suites::word(&header(&results), "dmarc"),
            "permerror",
            "{message:?}"
        );
        assert_eq!(results.arc, crate::Arc::None);
    }
}

#[test]
fn an_unreadable_block_with_an_arc_field_fails_its_chain() {
    let (dns, message) = suites::arc_chain();
    let results = check(&dns, message.replacen("\r\n", "\n", 1).as_bytes());
    assert_eq!(results.arc, crate::Arc::Fail);
}

#[test]
fn a_message_without_an_empty_line_has_an_empty_body() {
    let head = "From: Joe <joe@bank.example>\r\nSubject: hello\r\n";
    let empty = sign("bank.example", &format!("{head}\r\n")) + head;
    assert_eq!(dkim(&bank(), &empty), [DkimResult::Pass]);
    let other = sign("bank.example", PLAIN) + head;
    assert_eq!(dkim(&bank(), &other), [DkimResult::Neutral]);
}

#[test]
fn the_size_of_the_pieces_does_not_matter() {
    let message = signed();
    let dns = bank();
    let whole = check(&dns, message.as_bytes());
    assert_eq!(whole.dmarc.result, DmarcResult::Pass);
    for size in 1..=message.len() {
        let checker = Checker::new(&dns, &dns).unwrap();
        let first = envelope(CLIENT, "mx.example", "sender@bounce.example");
        let mut check = checker.start_message(wait(checker.check_envelope(first, WIDE)), NOW);
        message
            .as_bytes()
            .chunks(size)
            .for_each(|piece| check.write(piece));
        assert_eq!(wait(check.finish()), whole, "{size}");
    }
}

#[test]
fn an_arc_chain_with_a_field_we_refuse_fails() {
    let (dns, message) = suites::arc_chain();
    for (from, to) in [
        (
            "cv=none; d=example.org; i=1; s=dummy",
            "cv=none; d=example.org; i=1",
        ),
        ("h=from:to", "h=ARC-SEAL:from:to"),
        ("h=from:to", "h= arc-Seal :from:to"),
        ("ARC-Seal: a=rsa-sha256;", "ARC-Seal:"),
        (
            "ARC-Message-Signature: a=rsa-sha256;",
            "ARC-Message-Signature:",
        ),
        // The library takes any name that starts so for a seal.
        ("ARC-Seal:", "ARC-Sealed:"),
    ] {
        let changed = message.replacen(from, to, 1);
        assert_ne!(changed, message);
        dns.asked.lock().unwrap().clear();
        assert_eq!(check(&dns, changed.as_bytes()).arc, crate::Arc::Fail);
        // Refused before the library: no key was asked for.
        assert!(!asked_for_a_key(&dns), "{to}");
    }
}

/// No block that we accept is known to be split otherwise by the library, so this asks the guard itself.
#[test]
fn a_block_the_library_splits_otherwise_is_noticed() {
    let plan = crate::message::plan(
        PLAIN.split_inclusive("\r\n\r\n").next().unwrap().into(),
        WIDE,
        NOW,
    );
    let plan = plan.ok().unwrap();
    let same = |message: &str| {
        let library = mail_auth::AuthenticatedMessage::parse(message.as_bytes()).unwrap();
        crate::message::same_fields(&library, &plan)
    };
    assert!(same(PLAIN));
    assert!(!same(&PLAIN.replace("hello", "hallo")));
    assert!(!same(&PLAIN.replace("Subject", "SUBJECT")));
    assert!(!same(&format!("X: y\r\n{PLAIN}")));
    assert!(!same("From: Joe <joe@bank.example>\r\n\r\n"));
}
