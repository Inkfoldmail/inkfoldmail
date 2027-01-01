use super::*;
use crate::dkim::Question;

const HEADER: &[u8] = b"From: A <a@B.example>\r\nSubject: hi\r\n\r\n";

fn assert_same(left: SignDkim<'_>, right: SignDkim<'_>) {
    assert_eq!(left.domain, right.domain);
    assert_eq!(left.body_hash, right.body_hash);
    assert_eq!(left.fields, right.fields);
}

#[test]
fn agrees_with_both_slice_paths_at_every_body_cut() {
    for body in [&b""[..], b".\xc3\xa9 \t\r\n\r\na\r\n", b"\r\n\r\n"] {
        let message = [HEADER, body].concat();
        let mut slice_budget = Budget::new(HEADER.len() + 3);
        let expected = Question::read(&message, &mut slice_budget).ok().unwrap();
        for cut in 0..=body.len() {
            let split = HEADER.len() + cut;
            let transaction = client::Transaction {
                name: b"mail.example",
                sender: b"a@example",
                recipients: &[b"b@example"],
                message: [&message[..split], &message[split..]],
                needs_smtputf8: false,
                tls: client::Tls::IfOffered,
            };
            let mut budget = Budget::new(HEADER.len() + 3);
            let result = Inspection::read(&message[..split], &mut budget)
                .unwrap()
                .write(b"")
                .unwrap()
                .write(&message[split..])
                .unwrap()
                .finish()
                .unwrap();
            assert_same(result.request(), expected.request());
            assert_eq!(result.smtp.bytes(), message.len());
            assert_eq!(result.smtp.has_8bit(), client::check(&transaction).unwrap());
            assert_eq!(budget.remaining(), slice_budget.remaining());
        }
    }
}

#[test]
fn separator_allows_later_body_data() {
    let without_separator = &HEADER[..HEADER.len() - 2];
    for input in [HEADER, without_separator] {
        let mut budget = Budget::new(HEADER.len());
        let empty = Inspection::read(input, &mut budget)
            .unwrap()
            .write(b"")
            .unwrap()
            .finish()
            .unwrap();
        let expect = Question::read(input, &mut Budget::new(input.len()))
            .ok()
            .unwrap();
        assert_same(empty.request(), expect.request());
        assert_eq!(empty.smtp.bytes(), input.len());
    }
    let inspected = Inspection::read(HEADER, &mut Budget::new(HEADER.len()))
        .unwrap()
        .write(b"data\r")
        .unwrap()
        .write(b"\n")
        .unwrap()
        .finish()
        .unwrap();
    let message = [HEADER, b"data\r\n"].concat();
    let expect = Question::read(&message, &mut Budget::new(HEADER.len()))
        .ok()
        .unwrap();
    assert_same(inspected.request(), expect.request());
    assert_eq!(inspected.smtp.bytes(), message.len());

    let rejected = Inspection::read(without_separator, &mut Budget::new(HEADER.len()))
        .unwrap()
        .write(b"")
        .unwrap()
        .write(b"data\r\n");
    assert_eq!(rejected.err(), Some(Error::BodyWithoutSeparator));
}

#[test]
fn refuses_invalid_headers_budgets_and_body_endings() {
    let short = Inspection::read(HEADER, &mut Budget::new(HEADER.len() - 1));
    assert_eq!(short.err(), Some(Error::Dkim(Unfit::OverBudget)));
    let broken = Inspection::read(b"Broken\r\n\r\n", &mut Budget::new(100));
    assert_eq!(broken.err(), Some(Error::Dkim(Unfit::Field)));
    for piece in [&b"body\n"[..], b"body\rX"] {
        let invalid = Inspection::read(HEADER, &mut Budget::new(HEADER.len()))
            .unwrap()
            .write(piece);
        assert_eq!(invalid.err(), Some(Error::Dkim(Unfit::LineEnd)));
    }
    for (piece, error) in [
        (&b"body\r"[..], Error::Dkim(Unfit::LineEnd)),
        (b"body", Error::Smtp(client::Unfit::Message)),
    ] {
        let invalid = Inspection::read(HEADER, &mut Budget::new(HEADER.len()))
            .unwrap()
            .write(piece)
            .unwrap()
            .finish();
        assert_eq!(invalid.err(), Some(error));
    }
}

#[test]
fn inspects_a_large_body_from_a_reused_buffer() {
    let mut budget = Budget::new(HEADER.len() + 1);
    let mut check = Inspection::read(HEADER, &mut budget).unwrap();
    let mut piece = [b'x'; 257];
    for _ in 0..16_384 {
        piece[253..].copy_from_slice(b" \t\r\n");
        check = check.write(&piece).unwrap();
        piece[253..].fill(0);
    }
    let inspected = check.finish().unwrap();
    assert_eq!(budget.remaining(), 1);
    assert_eq!(inspected.smtp.bytes(), HEADER.len() + 4_210_688);
    assert!(!inspected.smtp.has_8bit());
    // Independently computed over 16,384 repetitions of 253 x bytes and CRLF.
    assert_eq!(
        inspected.request().body_hash,
        *b"\xa2\x59\x95\x90\x19\x8f\xda\x90\x49\x37\xfd\x49\x07\xb1\x2b\xc2\
           \xf9\x6a\xcd\x95\x10\x04\x27\x5f\x56\xf7\x8d\x67\xf0\x64\x26\x51",
    );
}
