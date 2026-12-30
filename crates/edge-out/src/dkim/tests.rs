//! The example of SCR-057 and the published test keys behind it: Ed25519 from RFC 8463, A.1, RSA from RFC 7515, A.2.1.

use std::cell::Cell;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use inkfold_authcheck::{
    Answer, Checker, DkimResult, Envelope, Limits, MonotonicClock, Records, Resolver,
};
use inkfold_evp::OutToKeyd;
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::TestRunner;

use super::*;

/// The message of RFC 8463, A.3, without its signatures.
const MESSAGE: &str = concat!(
    "From: Joe SixPack <joe@football.example.com>\r\n",
    "To: Suzie Q <suzie@shopping.example.net>\r\n",
    "Subject: Is dinner ready?\r\n",
    "Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n",
    "Message-ID: <20030712040037.46341.5F8J@football.example.com>\r\n",
    "\r\n",
    "Hi.\r\n\r\nWe lost the game.  Are you hungry yet?\r\n\r\nJoe.\r\n",
);
/// Other bytes with the same relaxed form.
const UNTIDY: &str = concat!(
    "message-id:<20030712040037.46341.5F8J@football.example.com> \r\n",
    "X-Other: not signed\r\n",
    "SUBJECT:\tIs  dinner\r\n\t ready?\t\r\n",
    "Date: Fri, 11 Jul 2003 21:00:37\r\n -0700 (PDT)\r\n",
    "From:   Joe SixPack\r\n  <joe@football.example.com>\r\n",
    "To: Suzie Q <suzie@shopping.example.net>\r\n",
    "\r\n",
    "Hi. \t\r\n \r\nWe lost\tthe game. Are  you hungry yet?\r\n\r\nJoe.\r\n\r\n \t\r\n\r\n",
);
/// Copied from SCR-057, "Worked example".
const FIELDS: &str = concat!(
    "from:Joe SixPack <joe@football.example.com>\r\n",
    "to:Suzie Q <suzie@shopping.example.net>\r\n",
    "subject:Is dinner ready?\r\n",
    "date:Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n",
    "message-id:<20030712040037.46341.5F8J@football.example.com>\r\n",
);
const ANSWER: &str = concat!(
    "DKIM-Signature: v=1;\r\n",
    " a=ed25519-sha256;\r\n",
    " c=relaxed/relaxed;\r\n",
    " d=football.example.com;\r\n",
    " s=brisbane;\r\n",
    " t=1528637909;\r\n",
    " x=1529069909;\r\n",
    " h=from:from:to:to:cc:cc:subject:subject:date:date:message-id:message-id:reply-to:reply-to:in-reply-to:in-reply-to:references:references:mime-version:mime-version:content-type:content-type:content-transfer-encoding:content-transfer-encoding;\r\n",
    " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n",
    " b=nb6ITcnOqLpDfb+hd0sWW7FWNr/fRpA7pi55kM8BF5YPkg0L0DJItryeR3VzE8GReySF/ct/Yx7LHxjVYQfpAw==\r\n",
    "DKIM-Signature: v=1;\r\n",
    " a=rsa-sha256;\r\n",
    " c=relaxed/relaxed;\r\n",
    " d=football.example.com;\r\n",
    " s=test;\r\n",
    " t=1528637909;\r\n",
    " x=1529069909;\r\n",
    " h=from:from:to:to:cc:cc:subject:subject:date:date:message-id:message-id:reply-to:reply-to:in-reply-to:in-reply-to:references:references:mime-version:mime-version:content-type:content-type:content-transfer-encoding:content-transfer-encoding;\r\n",
    " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n",
    " b=LdNVPzB1wZPhL5b99fE01JneAxLdWNrFJBkzhPXfMUww2+GOwSnFLLq6ieO6WZvCrh0x08EsSm9dFIoKU6mAaVRrhTpw5EhGJFhEBbE6Z4Z/eNmXlZ04Mt0E+E0XneNJO9wLo7gHKW1GmveQgUyni0+BacySMbH+LoY6kv/wSUsbQfBJp/1emCjOY5K+G+uAGnlef1B39kGYoptA3ZhNtetTFiGmRdclyrIDScI1QJHDe1LPJ6l5bE9OY+m6pmvCfUJ/brDjzFTOtbm0GOBkxtEPn9oT7whhwooWYiPPgFgX8xshG+BVtShjK8lRs74cxVOqRNaQ8xCLeCWPd2pHsg==\r\n",
);

fn read(message: &str) -> Result<Question<'_>, Unfit> {
    Question::read(message.as_bytes(), &mut Budget::new(1 << 20))
}

fn unfit(message: &str) -> Option<Unfit> {
    read(message).err()
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::new(), |text, byte| text + &format!("{byte:02x}"))
}

fn signed(message: &str, answer: &str) -> String {
    let fields = answer.as_bytes();
    let answer = KeydToOut::DkimSignatures(DkimSignatures { fields });
    let parts = read(message).ok().unwrap().signed(&answer).ok().unwrap();
    String::from_utf8(parts.concat()).unwrap()
}

#[test]
fn the_example_of_scr_057_byte_for_byte() {
    for message in [MESSAGE, UNTIDY] {
        let question = read(message).ok().unwrap();
        let mut frame = Vec::new();
        OutToKeyd::SignDkim(question.request())
            .write(&mut frame)
            .unwrap();
        let expected = [
            b"\x00\x00\x01\x11\x13\x14football.example.com",
            &b"\xda\x35\x12\x38\x7f\x4d\x86\xd5\x46\x09\x05\x8d\xaf\xd0\x6b\x20"[..],
            b"\x03\xeb\x78\xa4\x23\x3b\xa4\xa7\xed\x72\x24\x7c\x95\x4e\xce\xff\xd9\x01",
            FIELDS.as_bytes(),
        ]
        .concat();
        assert_eq!(expected.len(), 277);
        assert_eq!(frame, expected);
        assert_eq!(
            hex(&Sha256::digest(&frame)),
            "052d0e113c25a750f74f0ea0bb9e622e897bd84919b2d3d5da244ecff281b8f8"
        );
        // Neither the message nor the answer is changed.
        assert_eq!(signed(message, ANSWER), format!("{ANSWER}{message}"));
    }
}

/// The two key records of the example's domain, and nothing else.
struct Zone;

impl Resolver for Zone {
    fn resolve(
        &self,
        question: inkfold_authcheck::Question<'_>,
        _: Duration,
    ) -> impl Future<Output = Answer> + Send {
        use inkfold_authcheck::Question::Txt;
        let record = match question {
            Txt("brisbane._domainkey.football.example.com.") => {
                "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
            }
            Txt("test._domainkey.football.example.com.") => RSA_RECORD,
            _ => return std::future::ready(Answer::NoSuchName),
        };
        let records = Records::Txt(vec![record.as_bytes().to_vec()]);
        std::future::ready(Answer::Records(records))
    }
}

const RSA_RECORD: &str = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd/wWJcyQoTbji9k0l8W26mPddxHmfHQp+Vaw+4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL+yRT+SFd2lZS+pCgNMsD1W/YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb/7OMg0LOL+bSf63kpaSHSXndS5z5rexMdbBYUsLA9e+KXBdQOS+UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6/I5IhlJH7aGhyxXFvUK+DWNmoudF8NAco9/h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQIDAQAB";

/// The resolver answers at once, so nothing ever waits.
fn at_once<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("it waits"),
    }
}

/// What a verifier that we did not write for this says of each signature.
fn verified(message: &str) -> Vec<DkimResult> {
    const LONG: Duration = Duration::from_mins(1);
    let limits = Limits {
        queries: 100,
        signatures: 10,
        query_time: LONG,
        total_time: LONG,
        answer_bytes: 65_536,
        answer_records: 100,
        all_answers: 1 << 20,
        header_bytes: 1 << 20,
        from_bytes: 1 << 16,
    };
    let envelope = Envelope {
        client: "192.0.2.1".parse().unwrap(),
        helo: "mx.example",
        sender: "",
        receiver: "receiver.example",
    };
    let checker = Checker::new(Zone, MonotonicClock::new()).unwrap();
    let first = at_once(checker.check_envelope(envelope, limits));
    // The time of the example. The library compares `x=` with the clock of the machine as well.
    let mut second = checker.start_message(first, 1_528_637_909);
    second.write(message.as_bytes());
    let results = at_once(second.finish()).dkim;
    results.iter().map(|dkim| dkim.result).collect()
}

/// The published signatures ended in 2018, and the library reads the clock of the machine, so it can no longer pass
/// them. These two were made outside the repository, and anybody can make them again, because both algorithms are
/// deterministic:
///
/// - The input is that of SCR-057, decision 4: `FIELDS`, then `dkim-signature:`, then the text `V` of each key, with the
///   domain, selectors and body hash of its worked example.
/// - `t` is 999999567999 and `x` = `t` + 432,000 = 999999999999, the last time with 12 digits.
/// - The keys are the published test keys: Ed25519 of RFC 8463, A.1 (it signs the SHA-256 of the input), and RSA of
///   RFC 7515, A.2.1 (PKCS #1 v1.5 with SHA-256).
///
/// With `t` = 1528637909 the same steps give the published answer, bit for bit.
#[test]
fn another_verifier_accepts_the_signed_message() {
    let answer = [
        ("t=1528637909", "t=999999567999"),
        ("x=1529069909", "x=999999999999"),
        (
            "nb6ITcnOqLpDfb+hd0sWW7FWNr/fRpA7pi55kM8BF5YPkg0L0DJItryeR3VzE8GReySF/ct/Yx7LHxjVYQfpAw==",
            "BlU25Uz0XfwwrI6BcchyJ6Gy405f7qXcY/ugLAQiUC6NYZsYbb1g7JXOUr96WW4p1BNoyH+qLIygk8HgxHBHBg==",
        ),
        (
            "LdNVPzB1wZPhL5b99fE01JneAxLdWNrFJBkzhPXfMUww2+GOwSnFLLq6ieO6WZvCrh0x08EsSm9dFIoKU6mAaVRrhTpw5EhGJFhEBbE6Z4Z/eNmXlZ04Mt0E+E0XneNJO9wLo7gHKW1GmveQgUyni0+BacySMbH+LoY6kv/wSUsbQfBJp/1emCjOY5K+G+uAGnlef1B39kGYoptA3ZhNtetTFiGmRdclyrIDScI1QJHDe1LPJ6l5bE9OY+m6pmvCfUJ/brDjzFTOtbm0GOBkxtEPn9oT7whhwooWYiPPgFgX8xshG+BVtShjK8lRs74cxVOqRNaQ8xCLeCWPd2pHsg==",
            "HhFAOg1HtVxkSd3GdpaBy+BgVh1AEpug+qGKUxuid1POq44dkehJ6gx6l9M+Fc2NRhtfk9w8MtZzt1L+Ovgvl1Li22+/1M5HzOdcIykaGP6cCtMK1OMB1YkHZPIQ1S99zy64NQnPp1d3l3BQOyo1jVdM+sPERTYKHw4Ia6FMZoZhvBesz1rpDvN6iYNjSseY2SkyRq3B6IqdPy2HJKVCH1a+KW8/TPx0YZg4hDHND24z4Bk2OFoeYXeJeU8RP8r/CqCxHBHdv1N4P0CdbTxfIZIK5a9W7/RdwdOzls95vfRT3ZwFc+7CGb8rQker7ajfIJbq08o2a69avF/fC11XIw==",
        ),
    ]
    .iter()
    .fold(ANSWER.to_owned(), |answer, (old, new)| {
        assert!(answer.contains(old));
        answer.replace(old, new)
    });
    for message in [MESSAGE, UNTIDY] {
        let message = signed(message, &answer);
        assert_eq!(verified(&message), [DkimResult::Pass; 2]);
        for (old, new) in [("dinner", "supper"), ("hungry", "thirsty")] {
            let results = verified(&message.replace(old, new));
            assert_eq!(results.len(), 2);
            assert!(!results.contains(&DkimResult::Pass), "{new}");
        }
    }
}

#[test]
fn without_signatures_there_is_no_message() {
    let question = read(MESSAGE).ok().unwrap();
    for code in [
        Refusal::NotAllowed,
        Refusal::OverLimit,
        Refusal::WrongValue,
        Refusal::Failed,
    ] {
        let result = question.signed(&KeydToOut::Refused(code));
        assert!(result == Err(NotSigned::Refused(code)));
    }
    let is_bad = |fields: &str| {
        let fields = fields.as_bytes();
        let result = question.signed(&KeydToOut::DkimSignatures(DkimSignatures { fields }));
        result == Err(NotSigned::BadAnswer)
    };
    assert!(!is_bad(ANSWER));
    let ed = "DKIM-Signature: v=1;\r\n a=ed25519-sha256;\r\n b=x\r\n";
    let rsa = "DKIM-Signature: v=1;\r\n a=rsa-sha256;\r\n b=x\r\n";
    let from = "From: x@y.example\r\n";
    assert!(!is_bad(&format!("{ed}{rsa}")));
    for (what, fields) in [
        ("nothing", String::new()),
        ("the first only", ed.into()),
        ("the second only", rsa.into()),
        ("RSA first", format!("{rsa}{ed}")),
        ("Ed25519 twice", format!("{ed}{ed}")),
        ("RSA twice", format!("{rsa}{rsa}")),
        ("three signatures", format!("{ed}{rsa}{rsa}")),
        (
            "another algorithm",
            format!("{ed}{rsa}").replace("rsa-sha256", "rsa-sha1"),
        ),
        (
            "no algorithm",
            format!("{ed}{rsa}").replace(" a=rsa-sha256;\r\n", ""),
        ),
        ("no CRLF at the end", format!("{ed}{rsa} c=x")),
        ("an empty line at the end", format!("{ed}{rsa}\r\n")),
        ("an empty line between", format!("{ed}\r\n{rsa}")),
        ("an empty line in front", format!("\r\n{ed}{rsa}")),
        ("a line of spaces", format!("{ed}  \r\n{rsa}")),
        ("a bare LF", format!("{ed}{rsa} c=x;\n d=x\r\n")),
        ("a bare CR", format!("{ed}{rsa} c=x;\r d=x\r\n")),
        ("a CR more", format!("{ed}{rsa} c=x\r\r\n")),
        ("another field behind", format!("{ed}{rsa}{from}")),
        ("another field between", format!("{ed}{from}{rsa}")),
        ("another field in front", format!("{from}{ed}{rsa}")),
        ("a folded line in front", format!(" x\r\n{ed}{rsa}")),
    ] {
        assert!(is_bad(&fields), "{what}");
    }
}

#[test]
fn all_twelve_fields_go_out_in_the_order_of_the_request() {
    let message = "Content-Transfer-Encoding: 1\r\nContent-Type: 2\r\nMIME-Version: 3\r\nReferences: 4\r\n\
                   In-Reply-To: 5\r\nReply-To: 6\r\nMessage-ID: 7\r\nDate: 8\r\nSubject:\r\nCc: 10\r\nTo: 11\r\n\
                   Sender: no\r\nSender: no\r\nDKIM-Signature: no\r\nFrom: a@b.example\r\n";
    let fields = "from:a@b.example\r\nto:11\r\ncc:10\r\nsubject:\r\ndate:8\r\nmessage-id:7\r\nreply-to:6\r\n\
                  in-reply-to:5\r\nreferences:4\r\nmime-version:3\r\ncontent-type:2\r\ncontent-transfer-encoding:1\r\n";
    // With and without the empty line, which a message without a body need not have.
    for end in ["", "\r\n"] {
        let message = format!("{message}{end}");
        let question = read(&message).ok().unwrap();
        assert_eq!(
            std::str::from_utf8(question.request().fields).unwrap(),
            fields
        );
        // RFC 6376, 3.4.4: the hash of an empty body.
        assert_eq!(
            hex(&question.body_hash),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}

fn body_hash(pieces: &[&[u8]]) -> Result<String, Unfit> {
    let mut body = BodyHash::default();
    for piece in pieces {
        body.write(piece)?;
    }
    Ok(hex(&body.finish()?))
}

/// RFC 6376, 3.4.5, example 1. The hash is that of its result, " C\r\nD E\r\n", by `shasum`.
#[test]
fn the_example_of_rfc_6376() {
    let message =
        "From: a@b.example\r\nTo: X\r\nCc : Y\t\r\n\tZ  \r\n\r\n C \r\nD \t E\r\n\r\n\r\n";
    let question = read(message).ok().unwrap();
    assert_eq!(question.fields, b"from:a@b.example\r\nto:X\r\ncc:Y Z\r\n");
    assert_eq!(
        hex(&question.body_hash),
        "ba76a4e891ead302fe4351cfedd5b5b63071f452c0e837dfa19d2aacbc1b6e9a"
    );
}

/// No dot is doubled or taken away, neither in the hash nor in the message. That the dots are doubled only after this is
/// for the card that sends (T24f), and nothing here shows it. The hash is by `shasum`, of the body as it stands.
#[test]
fn dots_at_the_start_of_a_line_stay_as_they_are() {
    let message = "From: a@b.example\r\n\r\n.x\r\n..y\r\n";
    assert_eq!(
        hex(&read(message).ok().unwrap().body_hash),
        "d4bb122e479ba82af18e56eef709e86d1c6969cb86bf41045a110f342f7d0254"
    );
    assert_eq!(signed(message, ANSWER), format!("{ANSWER}{message}"));
}

/// It stays where it is, behind ours, and is not signed.
#[test]
fn a_signature_that_the_message_carries_already_stays() {
    let message = format!("DKIM-Signature: v=1; d=other.example;\r\n b=x\r\n{MESSAGE}");
    let question = read(&message).ok().unwrap();
    assert_eq!(question.fields, FIELDS.as_bytes());
    assert_eq!(signed(&message, ANSWER), format!("{ANSWER}{message}"));
}

/// The hashes are by `shasum`, of nothing, of "a\r\n" and of "\r\n a\r\n".
#[test]
fn the_relaxed_body() {
    for (body, hash) in [
        (
            "\r\n \t\r\n ",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "a",
            "8e4621379786ef42a4fec155cd525c291dd7db3c1fde3478522f4f61c03fd1bd",
        ),
        (
            " \r\n\t a \r\n",
            "722e56279fa1ffa600ada5e42e65b88fda087fcd5510ff56f17c0707b581eee5",
        ),
    ] {
        assert_eq!(body_hash(&[body.as_bytes()]).unwrap(), hash, "{body:?}");
    }
}

#[test]
fn a_line_end_that_is_not_crlf_is_refused() {
    for message in [
        "From: a@b.example\n\r\n",
        "From: a@b.example\rTo: x\r\n\r\n",
        "From: a@b.example\r\r\n\r\n",
        "From: a@b.example\r\n\n",
        "From: a@b.example",
        "From: a@b.example\r",
        "From: a@b.example\r\n\r\nx\n",
        "From: a@b.example\r\n\r\n\n",
        "From: a@b.example\r\n\r\nx\ry\r\n",
        "From: a@b.example\r\n\r\nx\r\r\n",
        "From: a@b.example\r\n\r\nx\r",
        "X: a\nb\r\nFrom: a@b.example\r\n\r\n",
    ] {
        assert_eq!(unfit(message), Some(Unfit::LineEnd), "{message:?}");
    }
}

#[test]
fn each_of_the_twelve_twice_is_refused() {
    for name in NAMES {
        let from = if name == "from" {
            ""
        } else {
            "From: a@b.example\r\n"
        };
        let once = format!("{from}{name}: c@d.example\r\n");
        assert_eq!(unfit(&format!("{once}\r\n")), None, "{name}");
        let again = name.to_uppercase();
        let twice = format!("{once}{again} : c@d.example\r\n\r\n");
        assert_eq!(unfit(&twice), Some(Unfit::Repeated), "{name}");
    }
}

#[test]
fn a_broken_field_is_refused() {
    for field in [
        " x: folded, and nothing before it",
        "no colon",
        ": no name",
        "From someone: x",
        "Fr\0om: x",
        "Subject: a\0b",
        // Only spaces and tabs may stand in front of the colon.
        "Subject\r\n : x",
        "Subject \r\n\t: x",
        "X-Other\r\n : x",
    ] {
        let message = format!("{field}\r\nFrom: a@b.example\r\n\r\n");
        assert_eq!(unfit(&message), Some(Unfit::Field), "{field:?}");
    }
    assert_eq!(unfit("From\r\n : a@b.example\r\n\r\n"), Some(Unfit::Field));
    // The daemon never sees a field that is not signed.
    assert_eq!(unfit("From \t: a@b.example\r\nX: a\0b\r\n\r\n"), None);
}

#[test]
fn fields_have_a_largest_size_in_the_relaxed_form() {
    let message = |count| {
        let subject = "x".repeat(count);
        let space = " ".repeat(500);
        format!(
            "From: a@b.example\r\nSubject:{space}{subject}\r\nX: {}\r\n\r\n",
            "y".repeat(70_000)
        )
    };
    // "from:a@b.example" and "subject:" with their line ends are 28 bytes.
    let most = message(65_536 - 28);
    assert_eq!(read(&most).ok().unwrap().fields.len(), 65_536);
    assert_eq!(unfit(&message(65_536 - 27)), Some(Unfit::TooLong));
}

#[test]
fn the_budget_pays_for_the_header() {
    let header = "X-Not-Signed: x\r\n y\r\nFrom: a\r\n <a@b.example>\r\nX: z\r\n\r\n";
    let message = format!("{header}body\r\n");
    let mut budget = Budget::new(header.len() + 3);
    assert!(Question::read(message.as_bytes(), &mut budget).is_ok());
    assert_eq!(budget.remaining(), 3);
    let mut budget = Budget::new(header.len() - 1);
    let result = Question::read(message.as_bytes(), &mut budget);
    assert_eq!(result.err(), Some(Unfit::OverBudget));
}

fn domain(from: &str) -> Result<String, Unfit> {
    let message = format!("From: {from}\r\n\r\n");
    read(&message).map(|question| String::from_utf8(question.domain).unwrap())
}

#[test]
fn the_domain_of_the_one_address() {
    let label = "a".repeat(63);
    for (from, expected) in [
        ("u@good.example", "good.example"),
        ("a.b+c@GOOD.Example", "good.example"),
        ("Joe <u@good.example>", "good.example"),
        ("<u@good.example>", "good.example"),
        ("<u@GOOD.example> ", "good.example"),
        ("<\"x@evil.example\"@good.example>", "good.example"),
        ("Joe Q. Public<u@good.example> \t", "good.example"),
        ("Joe\r\n\t<u@good.example>", "good.example"),
        (
            "=?utf-8?Q?a=40evil.example?= <u@good.example>",
            "good.example",
        ),
        ("J\u{f6}rg <u@good.example>", "good.example"),
        ("\"x@evil.example\" <u@good.example>", "good.example"),
        ("\"<x@evil.example>\" <u@good.example>", "good.example"),
        ("\"Public, Joe (x)\" <u@good.example>", "good.example"),
        (r#""a\" <x@evil.example>" <u@good.example>"#, "good.example"),
        (r#""a\\" <u@good.example>"#, "good.example"),
        (
            "Joe \"a\r\n <x@evil.example>\" Q. <u@good.example>",
            "good.example",
        ),
        ("\"x@evil.example\"@good.example", "good.example"),
        ("Joe <\"x> <y@evil.example\"@good.example>", "good.example"),
        ("u@xn--bcher-kva.example", "xn--bcher-kva.example"),
        (&*format!("u@{label}.example"), &*format!("{label}.example")),
    ] {
        assert_eq!(domain(from).as_deref(), Ok(expected), "{from:?}");
    }
}

#[test]
fn any_other_from_is_refused() {
    let label = "a".repeat(63);
    let name = |last: usize| format!("u@{label}.{label}.{label}.{}", "a".repeat(last));
    assert_eq!(domain(&name(61)).unwrap().len(), 253);
    for from in [
        // Not one address.
        "",
        "Joe",
        "u@good.example, v@good.example",
        "Joe <u@good.example>, Ann <v@good.example>",
        // A group.
        "Friends: u@good.example;",
        "Friends: Joe <u@good.example>;",
        "undisclosed:;",
        // A comment.
        "u@good.example (Joe)",
        "(Joe) u@good.example",
        "Joe (x) <u@good.example>",
        "Joe <u@good.example(x)>",
        "Joe <u(x)@good.example>",
        // A second `<` or `@` outside quotes.
        "Joe <x@evil.example> <u@good.example>",
        "Joe <<u@good.example>",
        "Joe <<u@good.example>>",
        "x@evil.example <u@good.example>",
        "u@evil.example@good.example",
        "Joe <u@evil.example@good.example>",
        "Joe <@evil.example:u@good.example>",
        // An address literal.
        "u@[1.2.3.4]",
        "Joe <u@[1.2.3.4]>",
        // A domain outside ASCII, or of other bytes.
        "u@b\u{fc}cher.example",
        "Joe <u@g\u{43e}od.example>",
        "u@good_.example",
        "u@-good.example",
        "u@good-.example",
        // Something behind `>`.
        "Joe <u@good.example> x",
        "Joe <u@good.example>>",
        "Joe <u@good.example> <",
        // An empty part.
        "@good.example",
        "Joe <@good.example>",
        "u@",
        "Joe <u@>",
        "Joe <>",
        "u@.example",
        "u@good..example",
        ".u@good.example",
        "u.@good.example",
        "a..b@good.example",
        // The same without text.
        "<u@good.example> x",
        "<u@good.example> (x)",
        "<u@good.example>, <v@good.example>",
        "<u@good.example>, v@good.example",
        "<u@good.example> <v@evil.example>",
        "<<u@good.example>>",
        "<u@good.example",
        "<>",
        // A final dot.
        "u@good.example.",
        "Joe <u@good.example.>",
        // White space in the address.
        "u @good.example",
        "u@ good.example",
        "Joe <u@good.example >",
        "Joe <u@good.\r\n example>",
        // A string that does not end, and a backslash outside one.
        "\"Joe <u@good.example>",
        r#""Joe\" <u@good.example>"#,
        r"Joe\ <u@good.example>",
        "Joe <\"u@good.example>",
        "Joe <\"u\"x@good.example>",
        "Joe <u@good.example",
        "Joe\u{7f} <u@good.example>",
        "\"Joe\u{1}\" <u@good.example>",
        "\"Joe\\\u{1}\" <u@good.example>",
        &format!("u@{label}a.example"),
        &name(62),
    ] {
        assert_eq!(domain(from), Err(Unfit::From), "{from:?}");
    }
    assert_eq!(unfit("To: a@b.example\r\n\r\nx\r\n"), Some(Unfit::From));
    assert_eq!(unfit(""), Some(Unfit::From));
}

/// The relaxed body by whole lines, as RFC 6376, 3.4.4, describes it.
fn by_lines(body: &str) -> String {
    let lines = body.split("\r\n").map(|line| {
        let start = if line.starts_with([' ', '\t']) {
            " "
        } else {
            ""
        };
        let words: Vec<_> = line
            .split([' ', '\t'])
            .filter(|word| !word.is_empty())
            .collect();
        format!("{start}{}", words.join(" ")).trim_end().to_owned()
    });
    let text = lines.collect::<Vec<_>>().join("\r\n");
    match text.trim_end_matches("\r\n") {
        "" => String::new(),
        text => format!("{text}\r\n"),
    }
}

fn body_of(parts: &'static [&'static str]) -> impl Strategy<Value = String> {
    vec(select(parts), 0..40).prop_map(|parts| parts.concat())
}

proptest! {
    #[test]
    fn a_body_cut_anywhere_has_the_same_hash(
        body in body_of(&["\r\n", " ", "\t", "a", ".", "bc", "\r", "\n"]),
        cuts in vec(any::<proptest::sample::Index>(), 0..5),
    ) {
        let body = body.as_bytes();
        let whole = body_hash(&[body]);
        for at in 0..=body.len() {
            let (one, two) = body.split_at(at);
            prop_assert_eq!(&body_hash(&[one, two]), &whole);
        }
        let mut cuts: Vec<_> = cuts.iter().map(|cut| cut.index(body.len() + 1)).collect();
        cuts.extend([0, body.len()]);
        cuts.sort_unstable();
        let pieces: Vec<_> = cuts.windows(2).map(|pair| &body[pair[0]..pair[1]]).collect();
        prop_assert_eq!(&body_hash(&pieces), &whole);
    }

    #[test]
    fn the_relaxed_body_is_that_of_the_rfc(body in body_of(&["\r\n", " ", "\t", "a", ".", "bc"])) {
        let expected = hex(&Sha256::digest(by_lines(&body)));
        prop_assert_eq!(body_hash(&[body.as_bytes()]), Ok(expected));
    }
}

/// Whatever stands in front of the address, the domain is that of the address or there is none.
#[test]
fn text_never_gives_another_domain() {
    let good = |text: &str| domain(&format!("{text} <u@good.example>"));
    assert_eq!(
        good(r#"a. "\"<x@evil.example>,(:" a"#).as_deref(),
        Ok("good.example")
    );
    let parts = [
        "a",
        " ",
        "\"",
        "\\",
        "<",
        ">",
        "@evil.example",
        ",",
        "(",
        ")",
        ":",
        ".",
    ];
    let accepted = Cell::new(0);
    let result = TestRunner::default().run(&vec(select(parts.to_vec()), 0..12), |text| {
        if let Ok(domain) = good(&text.concat()) {
            prop_assert_eq!(domain, "good.example");
            accepted.set(accepted.get() + 1);
        }
        Ok(())
    });
    assert_eq!(result, Ok(()));
    // One text in twelve is empty, and that one is always accepted.
    assert!(accepted.get() > 0);
}
