use std::cell::Cell;
use std::future::{Future, ready};
use std::num::NonZeroUsize;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, duplex};

use super::*;
use crate::client::{self, Envelope, Limits, Sent, Stage, Step, Tls};
use crate::dkim::{Budget, message_checks::Inspection};

const MESSAGE: &[u8] = concat!(
    "From: Joe SixPack <joe@football.example.com>\r\n",
    "To: Suzie Q <suzie@shopping.example.net>\r\n",
    "Subject: Is dinner ready?\r\n",
    "Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n",
    "Message-ID: <20030712040037.46341.5F8J@football.example.com>\r\n",
    "\r\n",
    "Hi.\r\n\r\nWe lost the game.  Are you hungry yet?\r\n\r\nJoe.\r\n",
)
.as_bytes();

fn answer() -> String {
    let scr = include_str!("../../../../../../scr/057-dkim-request.md");
    let start = scr
        .find("DKIM-Signature: v=1;\n a=ed25519-sha256;")
        .unwrap();
    scr[start..]
        .split_once("```")
        .unwrap()
        .0
        .replace('\n', "\r\n")
}

fn inspect(message: &[u8]) -> InspectedMessage {
    Inspection::read(message, &mut Budget::new(1_000))
        .unwrap()
        .finish()
        .unwrap()
}

fn bind(inspected: InspectedMessage, prefix: &[u8]) -> Result<SignedMessage<'_>, NotSigned> {
    inspected.signed(&KeydToOut::DkimSignatures(DkimSignatures {
        fields: prefix,
    }))
}

struct Pieces<'a> {
    data: std::vec::IntoIter<&'a [u8]>,
    fault: Option<SourceFault>,
}

impl PieceSource for Pieces<'_> {
    fn next(&mut self) -> impl Future<Output = Result<Option<&[u8]>, SourceFault>> {
        ready(self.data.find(|piece| !piece.is_empty()).map_or_else(
            || self.fault.take().map_or(Ok(None), Err),
            |piece| Ok(Some(piece)),
        ))
    }
}

fn limits() -> Limits {
    let wait = Duration::from_secs(2);
    Limits {
        greeting: wait,
        ehlo: wait,
        starttls: wait,
        handshake: wait,
        mail: wait,
        rcpt: wait,
        data: wait,
        block: wait,
        quit: wait,
        block_bytes: NonZeroUsize::new(47).unwrap(),
        reply_bytes: 2_000,
        reply_lines: 10,
    }
}

async fn peer(peer: DuplexStream, terminal: &Cell<bool>) -> Vec<u8> {
    let mut peer = BufReader::new(peer);
    let mut wire = Vec::new();
    peer.write_all(b"220 peer\r\n").await.unwrap();
    for response in [
        &b"250-peer\r\n250-SIZE\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n"[..],
        b"250 ok\r\n",
        b"250 ok\r\n",
        b"550 no\r\n",
        b"354 data\r\n",
    ] {
        assert_ne!(peer.read_until(b'\n', &mut wire).await.unwrap(), 0);
        peer.write_all(response).await.unwrap();
    }
    loop {
        let at = wire.len();
        if peer.read_until(b'\n', &mut wire).await.unwrap() == 0 {
            return wire;
        }
        let response: &[u8] = match &wire[at..] {
            b".\r\n" => {
                assert!(terminal.get(), "dot preceded the hook");
                b"250 ok\r\n"
            }
            b"QUIT\r\n" => b"221 bye\r\n",
            _ => continue,
        };
        peer.write_all(response).await.unwrap();
    }
}

async fn exchange(
    signed: SignedMessage<'_>,
    original: impl PieceSource,
) -> (client::Dialogue, Vec<u8>, bool) {
    let (stream, server) = duplex(512);
    let (summary, mut source) = signed.pieces(original);
    let hook = Cell::new(false);
    let limits = limits();
    let (result, trace) = tokio::join!(
        client::transact_pieces(
            Envelope {
                name: b"edge.example.org",
                sender: b"joe@example.org",
                recipients: &[b"a@example.net", b"b@example.net"],
                needs_smtputf8: true,
                tls: Tls::IfOffered,
            },
            || Ok(summary),
            &mut source,
            &limits,
            stream,
            async |stream| Some(stream),
            async |accepted| {
                assert_eq!(accepted, [0]);
                assert!(!hook.replace(true));
                Step::Go
            },
        ),
        peer(server, &hook),
    );
    (result.unwrap(), trace, hook.get())
}

#[test]
fn both_worked_example_hashes_are_required() {
    let reply = answer();
    assert!(bind(inspect(MESSAGE), reply.as_bytes()).is_ok());
    let hash = " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n";
    for broken in [
        reply.replacen(hash, "", 1),
        reply.replacen(hash, &format!("{hash}{hash}"), 1),
        reply.replacen(" bh=", " bh =", 1),
        reply.replacen(hash, &hash.replace("2jUS", "3jUS"), 1),
        reply
            .rsplit_once(hash)
            .map(|(before, after)| format!("{before}{}{after}", hash.replace("2jUS", "3jUS")))
            .unwrap(),
        reply.replacen(" b=", " zz=", 1),
        reply.replacen(" a=ed25519-sha256;", " a=rsa-sha256;", 1),
        format!("{reply}{}", "x".repeat(1_881)),
    ] {
        assert!(bind(inspect(MESSAGE), broken.as_bytes()).is_err());
    }
    let code = inkfold_evp::Refusal::WrongValue;
    let refused = inspect(MESSAGE).signed(&KeydToOut::Refused(code));
    assert!(matches!(refused, Err(NotSigned::Refused(actual)) if actual == code));
}

#[test]
fn second_field_rejects_duplicate_and_malformed_hashes() {
    let reply = answer();
    let [first, second] = signature_fields(reply.as_bytes())
        .unwrap()
        .map(|field| std::str::from_utf8(field).unwrap());
    let start = second.find("\r\n bh=").unwrap() + 2;
    let (_, end) = second[start..].split_once(";\r\n").unwrap();
    let hash = &second[start..second.len() - end.len()];
    assert!(bind(inspect(MESSAGE), reply.as_bytes()).is_ok());
    for invalid in [
        format!("{hash}{hash}"),
        hash.replacen(" bh=", " bh =", 1),
        String::new(),
    ] {
        let malformed = format!("{first}{}{invalid}{end}", &second[..start]);
        assert!(matches!(
            bind(inspect(MESSAGE), malformed.as_bytes()),
            Err(NotSigned::BadAnswer)
        ));
    }
}

#[test]
fn each_signature_needs_its_canonical_base64_form() {
    let reply = answer();
    let fields = signature_fields(reply.as_bytes())
        .unwrap()
        .map(|field| std::str::from_utf8(field).unwrap());
    let [ed, rsa] = fields.map(|field| field.split_once("\r\n b=").unwrap().1);
    for (index, other_size) in [rsa, ed].into_iter().enumerate() {
        let (tags, canonical) = fields[index].split_once("\r\n b=").unwrap();
        let data = canonical.strip_suffix("==\r\n").unwrap();
        for replacement in [
            String::from(other_size),
            String::from("AA==\r\n"),
            format!("{data}=\r\n"),
            format!("{data}AA\r\n"),
            format!("={}==\r\n", &data[1..]),
            format!("{}B==\r\n", &data[..data.len() - 1]),
        ] {
            let mut changed = fields.map(String::from);
            changed[index] = format!("{tags}\r\n b={replacement}");
            let malformed = changed.concat();
            assert!(matches!(
                bind(inspect(MESSAGE), malformed.as_bytes()),
                Err(NotSigned::BadAnswer)
            ));
        }
    }
}

#[test]
fn answer_size_is_checked_independently_of_field_form() {
    let label = "x".repeat(63);
    let domain = format!("{label}.{label}.{label}.{}", "x".repeat(61));
    let reply = answer()
        .replace("d=football.example.com", &format!("d={domain}"))
        .replace("s=brisbane", &format!("s={label}"))
        .replace("s=test", &format!("s={label}"))
        .replace("t=1528637909", "t=999999567999")
        .replace("x=1529069909", "x=999999999999");
    assert_eq!(reply.len(), MAX_SIGNATURE_FIELDS);
    assert!(bind(inspect(MESSAGE), reply.as_bytes()).is_ok());

    let above = reply.replacen(&format!("d={domain}"), &format!("d={domain}x"), 1);
    assert_eq!(above.len(), MAX_SIGNATURE_FIELDS + 1);
    let [ed, rsa] = signature_fields(above.as_bytes()).unwrap();
    let expected = encode_body_hash(&inspect(MESSAGE).request().body_hash);
    assert!(matches_signature_field(
        ed,
        &expected,
        ED25519_SIGNATURE_BASE64_LEN
    ));
    assert!(matches_signature_field(
        rsa,
        &expected,
        RSA_SIGNATURE_BASE64_LEN
    ));
    assert!(matches!(
        bind(inspect(MESSAGE), above.as_bytes()),
        Err(NotSigned::BadAnswer)
    ));
}

#[tokio::test(start_paused = true)]
async fn fresh_sources_send_the_original_bytes_and_exact_size() {
    let reply = answer();
    for cut in 0..=MESSAGE.len() {
        let (left, right) = MESSAGE.split_at(cut);
        let source = Pieces {
            data: vec![left, right].into_iter(),
            fault: None,
        };
        let signed = bind(inspect(MESSAGE), reply.as_bytes()).ok().unwrap();
        let (result, wire, hook) = exchange(signed, source).await;
        assert!(hook);
        assert!(matches!(result.sent[0], Sent::Delivered(_)));
        assert!(matches!(result.sent[1], Sent::Refused(Stage::Rcpt, _)));
        assert_eq!(result.source_fault, None);
        let size = format!(" SIZE={} SMTPUTF8\r\n", reply.len() + MESSAGE.len());
        assert!(
            wire.windows(size.len())
                .any(|window| window == size.as_bytes())
        );
        let expected = [reply.as_bytes(), MESSAGE, b".\r\nQUIT\r\n"].concat();
        assert!(wire.ends_with(&expected));
    }
}

#[tokio::test(start_paused = true)]
async fn terminal_read_and_length_errors_preserve_the_recipient_refusal() {
    let reply = answer();
    for (pieces, fault, expected, body) in [
        (
            vec![],
            Some(SourceFault::Unavailable),
            SourceFault::Unavailable,
            &b""[..],
        ),
        (
            vec![MESSAGE],
            Some(SourceFault::Invalid),
            SourceFault::Invalid,
            MESSAGE,
        ),
        (
            vec![&MESSAGE[..3]],
            None,
            SourceFault::Length,
            &MESSAGE[..3],
        ),
        (vec![MESSAGE, b"extra"], None, SourceFault::Length, MESSAGE),
    ] {
        let source = Pieces {
            data: pieces.into_iter(),
            fault,
        };
        let signed = bind(inspect(MESSAGE), reply.as_bytes()).ok().unwrap();
        let (result, wire, hook) = exchange(signed, source).await;
        assert!(!hook);
        assert_eq!(result.source_fault, Some(expected));
        assert_eq!(result.sent[0], Sent::Later(Stage::Body, None));
        assert!(matches!(result.sent[1], Sent::Refused(Stage::Rcpt, _)));
        assert!(wire.ends_with(&[reply.as_bytes(), body].concat()));
    }
}

#[tokio::test(start_paused = true)]
async fn large_pieces_reuse_the_buffer_and_double_only_line_start_dots() {
    const HEADER: &[u8] = b"From: a@b.example\r\n\r\n";
    const COUNT: usize = 4_096;

    struct Repeated {
        first: bool,
        left: usize,
        line: [u8; 256],
    }

    impl PieceSource for Repeated {
        fn next(&mut self) -> impl Future<Output = Result<Option<&[u8]>, SourceFault>> {
            let next = if std::mem::take(&mut self.first) {
                Some(HEADER)
            } else if self.left == 0 {
                None
            } else {
                self.left -= 1;
                Some(&self.line[..])
            };
            ready(Ok(next))
        }
    }

    let mut line = [b'x'; 256];
    line[..3].copy_from_slice(b".\xc3\xa9");
    line[254..].copy_from_slice(b"\r\n");
    let mut inspection = Inspection::read(HEADER, &mut Budget::new(HEADER.len())).unwrap();
    for _ in 0..COUNT {
        inspection = inspection.write(&line).unwrap();
    }
    let inspected = inspection.finish().unwrap();
    let hash = encode_body_hash(&inspected.request().body_hash);
    let hash = std::str::from_utf8(&hash).unwrap();
    let reply = answer().replace("2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=", hash);
    let signed = bind(inspected, reply.as_bytes()).ok().unwrap();
    let (result, wire, hook) = exchange(
        signed,
        Repeated {
            first: true,
            left: COUNT,
            line,
        },
    )
    .await;
    assert!(hook);
    assert_eq!(result.source_fault, None);
    let expected_size = format!(
        " SIZE={} BODY=8BITMIME SMTPUTF8\r\n",
        reply.len() + HEADER.len() + COUNT * line.len()
    );
    assert!(
        wire.windows(expected_size.len())
            .any(|window| window == expected_size.as_bytes())
    );
    let suffix_bytes = b".\r\nQUIT\r\n".len();
    let marker = b"DATA\r\n";
    let data = wire
        .windows(marker.len())
        .position(|window| window == marker)
        .unwrap()
        + marker.len();
    assert_eq!(&wire[data..data + reply.len()], reply.as_bytes());
    let start = data + reply.len() + HEADER.len();
    let original = &wire[start..wire.len() - suffix_bytes];
    assert_eq!(original.len(), COUNT * (line.len() + 1));
    for chunk in original.chunks_exact(line.len() + 1) {
        assert_eq!(chunk[0], b'.');
        assert_eq!(&chunk[1..], &line);
    }
}
