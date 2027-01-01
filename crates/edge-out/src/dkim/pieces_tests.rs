//! T24e6a: the slice and split paths produce the same DKIM request.

use super::{BodyHash, Budget, Header, Question, Unfit};

const HEADER: &[u8] = b"From: A <a@B.Example>\r\nSubject: a\t\r\n\t b\r\nX-Other: ignored\r\n\r\n";

fn compare_splits(header: &[u8], body: &[u8], allowance: usize, refused: Option<Unfit>) {
    let message = [header, body].concat();
    let mut slice_budget = Budget::new(allowance);
    let slice = Question::read(&message, &mut slice_budget);
    assert_eq!(slice.as_ref().err().copied(), refused);

    for split in 0..=body.len() {
        let mut pieces_budget = Budget::new(allowance);
        let pieces = (|| {
            let (header, rest) = Header::read(header, &mut pieces_budget)?;
            assert_eq!(rest, b"");
            let mut hash = BodyHash::default();
            hash.write(&body[..split])?;
            hash.write(b"")?;
            hash.write(&body[split..])?;
            header.finish(hash)
        })();

        assert_eq!(
            pieces_budget.remaining(),
            slice_budget.remaining(),
            "split {split}"
        );
        assert_eq!(pieces.as_ref().err().copied(), refused, "split {split}");
        if let (Ok(pieces), Ok(slice)) = (pieces, &slice) {
            let request = slice.request();
            assert_eq!(pieces.domain, request.domain, "split {split}");
            assert_eq!(pieces.fields, request.fields, "split {split}");
            assert_eq!(pieces.body_hash, request.body_hash, "split {split}");
        }
    }
}

#[test]
fn the_same_request_at_every_body_split() {
    for body in [
        &b""[..],
        b"\r\n \t\r\n",
        b"\t.x \t y \t\r\n\r\n next\r\n \t\r\n\r\n",
        b"body without a final line break\t",
    ] {
        compare_splits(HEADER, body, HEADER.len(), None);
    }
    let without_separator = &HEADER[..HEADER.len() - 2];
    compare_splits(without_separator, b"", without_separator.len(), None);
}

#[test]
fn the_same_refusals_at_every_body_split() {
    for body in [&b"x\n"[..], b"x\ry", b"x\r"] {
        compare_splits(HEADER, body, HEADER.len() + 3, Some(Unfit::LineEnd));
    }
    compare_splits(HEADER, b"x\n", HEADER.len() - 1, Some(Unfit::OverBudget));

    let missing_from = b"Subject: a\r\n\r\n";
    compare_splits(missing_from, b"x\r", 100, Some(Unfit::From));
    compare_splits(missing_from, b"x\n", 100, Some(Unfit::LineEnd));
    let repeated = b"From: a@b.example\r\nFrom: a@b.example\r\n\r\n";
    compare_splits(repeated, b"x\n", 100, Some(Unfit::Repeated));
    let malformed = b"Broken field\r\n\r\n";
    compare_splits(malformed, b"x\n", 100, Some(Unfit::Field));

    let large_header = format!(
        "From: a@b.example\r\nSubject:{}\r\n\r\n",
        "x".repeat(65_536)
    );
    let header = large_header.as_bytes();
    compare_splits(header, b"x\r", header.len(), Some(Unfit::TooLong));
    compare_splits(header, b"x\n", header.len(), Some(Unfit::LineEnd));
}

#[test]
fn a_large_body_is_fed_without_collecting_it() {
    let mut budget = Budget::new(HEADER.len() + 1);
    let (header, rest) = Header::read(HEADER, &mut budget).unwrap();
    assert_eq!(rest, b"");
    let content = [b'x'; 253];
    let mut body = BodyHash::default();
    for _ in 0..16_384 {
        body.write(&content).unwrap();
        body.write(b" \t\r").unwrap();
        body.write(b"\n").unwrap();
    }
    let request = header.finish(body).unwrap();
    assert_eq!(request.domain, b"b.example");
    assert_eq!(request.fields, b"from:A <a@B.Example>\r\nsubject:a b\r\n");
    // hashlib.sha256 of 16,384 copies of 253 x bytes and a CRLF.
    assert_eq!(
        request.body_hash,
        *b"\xa2\x59\x95\x90\x19\x8f\xda\x90\x49\x37\xfd\x49\x07\xb1\x2b\xc2\
           \xf9\x6a\xcd\x95\x10\x04\x27\x5f\x56\xf7\x8d\x67\xf0\x64\x26\x51",
    );
    assert_eq!(budget.remaining(), 1);
}
