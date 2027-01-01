//! A disposable SMTP peer and lending source for the two-pass dialogue.

use std::cell::Cell;
use std::collections::VecDeque;

use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream, duplex};

use super::*;

const MESSAGE: &[u8] = b"Subject: hi\r\n\r\n.\xc3\xa9\r\n";
const WIRE_BODY: &[u8] = b"Subject: hi\r\n\r\n..\xc3\xa9\r\n";

fn envelope() -> Envelope<'static> {
    Envelope {
        name: b"mail.example",
        sender: b"a@example",
        recipients: &[b"b@example", b"c@example"],
        needs_smtputf8: true,
        tls: Tls::IfOffered,
    }
}

fn limits(block_bytes: usize) -> Limits {
    let ordinary = Duration::from_secs(10);
    Limits {
        greeting: ordinary,
        ehlo: ordinary,
        starttls: ordinary,
        handshake: ordinary,
        mail: ordinary,
        rcpt: ordinary,
        data: ordinary,
        block: Duration::from_secs(2),
        quit: ordinary,
        block_bytes: NonZeroUsize::new(block_bytes).unwrap(),
        reply_bytes: 2_000,
        reply_lines: 10,
    }
}

type Piece<'a> = Result<&'a [u8], SourceFault>;

struct Pieces<'a> {
    todo: VecDeque<Piece<'a>>,
    buffer: [u8; 64],
    pulls: usize,
}

impl<'a> Pieces<'a> {
    fn new(todo: impl IntoIterator<Item = Piece<'a>>) -> Self {
        Self {
            todo: todo.into_iter().collect(),
            buffer: [0; 64],
            pulls: 0,
        }
    }
}

impl PieceSource for Pieces<'_> {
    fn next(&mut self) -> impl Future<Output = Result<Option<&[u8]>, SourceFault>> {
        self.pulls += 1;
        let piece = self.todo.pop_front().map(|result| {
            result.map(|piece| {
                self.buffer[..piece.len()].copy_from_slice(piece);
                &self.buffer[..piece.len()]
            })
        });
        ready(piece.transpose())
    }
}

async fn peer(stream: DuplexStream, hold: Option<Duration>) -> Vec<u8> {
    let mut stream = BufReader::new(stream);
    stream.write_all(b"220 peer\r\n").await.unwrap();
    let mut trace = Vec::new();
    for reply in [
        &b"250-peer\r\n250-SIZE\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n"[..],
        b"250 ok\r\n",
        b"250 ok\r\n",
        b"550 no\r\n",
        b"354 go\r\n",
    ] {
        assert_ne!(stream.read_until(b'\n', &mut trace).await.unwrap(), 0);
        stream.write_all(reply).await.unwrap();
    }
    if let Some(wait) = hold {
        tokio::time::sleep(wait).await;
    }
    loop {
        let start = trace.len();
        if stream.read_until(b'\n', &mut trace).await.unwrap() == 0 {
            return trace;
        }
        let response: &[u8] = match &trace[start..] {
            b".\r\n" => b"250 ok\r\n",
            b"QUIT\r\n" => b"221 bye\r\n",
            _ => continue,
        };
        stream.write_all(response).await.unwrap();
    }
}

fn checked(pieces: &[&[u8]]) -> Result<CheckedMessage, Unfit> {
    let mut check = MessageCheck::default();
    for piece in pieces {
        check = check.write(piece)?;
    }
    check.finish()
}

async fn run(
    source: &mut impl PieceSource,
    summary: CheckedMessage,
    limits: &Limits,
) -> (Dialogue, Vec<u8>, Option<usize>) {
    let (client, server) = duplex(512);
    let hook = Cell::new(None);
    let (result, wire) = tokio::join!(
        transact_pieces(
            envelope(),
            || Ok(summary),
            source,
            limits,
            client,
            async |stream| Some(stream),
            async |accepted| {
                assert_eq!(accepted, [0]);
                assert_eq!(hook.replace(Some(accepted.len())), None);
                Step::Go
            },
        ),
        peer(server, None),
    );
    (result.unwrap(), wire, hook.get())
}

#[tokio::test(start_paused = true)]
async fn lending_source_matches_the_slice_at_every_cut() {
    for cut in 0..=MESSAGE.len() {
        let (left, right) = MESSAGE.split_at(cut);
        let check = checked(&[left, b"", right]).unwrap();
        let limits = limits(3);
        let (client, server) = duplex(512);
        let envelope = envelope();
        let transaction = Transaction {
            name: envelope.name,
            sender: envelope.sender,
            recipients: envelope.recipients,
            message: [left, right],
            needs_smtputf8: envelope.needs_smtputf8,
            tls: envelope.tls,
        };
        let (slice_result, slice_wire) = tokio::join!(
            transact(
                &transaction,
                &limits,
                client,
                async |stream| Some(stream),
                async |_| Step::Go,
            ),
            peer(server, None),
        );
        let mut source = Pieces::new(
            [left, right]
                .into_iter()
                .filter(|piece| !piece.is_empty())
                .map(Ok),
        );
        let (result, wire, hook) = run(&mut source, check, &limits).await;
        assert_eq!(result.sent, slice_result.unwrap());
        assert_eq!(wire, slice_wire);
        assert_eq!(hook, Some(1));
        assert_eq!(result.source_fault, None);
        assert!(
            wire.windows(WIRE_BODY.len())
                .any(|bytes| bytes == WIRE_BODY)
        );
        assert!(
            wire.windows(b"SIZE=20 BODY=8BITMIME SMTPUTF8".len())
                .any(|bytes| bytes == b"SIZE=20 BODY=8BITMIME SMTPUTF8")
        );
        assert!(wire.ends_with(b".\r\nQUIT\r\n"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_source_fault_prevents_the_hook_and_dot_even_after_the_whole_body() {
    let refused = Sent::Refused(
        Stage::Rcpt,
        Code {
            number: 550,
            enhanced: None,
        },
    );
    for (pieces, fault, suffix) in [
        (
            vec![Err(SourceFault::Unavailable)],
            SourceFault::Unavailable,
            &b"DATA\r\n"[..],
        ),
        (
            vec![Ok(&MESSAGE[..3]), Err(SourceFault::Invalid)],
            SourceFault::Invalid,
            &MESSAGE[..3],
        ),
        (
            vec![Ok(MESSAGE), Err(SourceFault::Invalid)],
            SourceFault::Invalid,
            WIRE_BODY,
        ),
        (vec![Ok(&MESSAGE[..3])], SourceFault::Length, &MESSAGE[..3]),
        (
            vec![Ok(MESSAGE), Ok(b"extra")],
            SourceFault::Length,
            WIRE_BODY,
        ),
        (vec![Ok(b"")], SourceFault::Invalid, b"DATA\r\n"),
    ] {
        let mut source = Pieces::new(pieces);
        let (result, wire, hook) = run(&mut source, checked(&[MESSAGE]).unwrap(), &limits(3)).await;
        assert_eq!(result.sent, [Sent::Later(Stage::Body, None), refused]);
        assert_eq!(result.source_fault, Some(fault));
        assert_eq!(hook, None);
        assert!(wire.ends_with(suffix));
    }
}

#[tokio::test(start_paused = true)]
async fn envelope_errors_precede_message_errors_and_nothing_is_written() {
    let mut fields = envelope();
    fields.name = b"";
    fields.sender = b"<";
    fields.recipients = &[];
    for expected in [
        Unfit::Name,
        Unfit::NoRecipient,
        Unfit::Sender,
        Unfit::Recipient(1),
        Unfit::Message,
    ] {
        let (client, mut server) = duplex(64);
        let mut source = Pieces::new([Ok(MESSAGE)]);
        let began = Cell::new(false);
        let result = transact_pieces(
            fields,
            || {
                began.set(true);
                checked(&[b"incomplete\r", b""])
            },
            &mut source,
            &limits(3),
            client,
            async |stream| Some(stream),
            async |_| panic!("invalid message reached the hook"),
        )
        .await;
        assert_eq!(result.err(), Some(expected));
        assert_eq!(began.get(), expected == Unfit::Message);
        assert_eq!(source.pulls, 0);
        let mut wire = Vec::new();
        server.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire, b"");
        match expected {
            Unfit::Name => fields.name = envelope().name,
            Unfit::NoRecipient => fields.recipients = &[b"b@example", b"<"],
            Unfit::Sender => fields.sender = envelope().sender,
            Unfit::Recipient(_) => fields.recipients = envelope().recipients,
            Unfit::Message => {}
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_streamed_block_has_the_existing_write_deadline() {
    let (client, server) = duplex(64);
    let line = [b'x'; 63];
    let mut source = Pieces::new([Ok(&line[..]), Ok(b"xx\r\n")]);
    let start = tokio::time::Instant::now();
    let send = async {
        let result = transact_pieces(
            envelope(),
            || checked(&[&line, b"xx\r\n"]),
            &mut source,
            &limits(64),
            client,
            async |stream| Some(stream),
            async |_| panic!("blocked message reached the hook"),
        )
        .await
        .unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        result
    };
    let (result, wire) = tokio::join!(send, peer(server, Some(Duration::from_secs(4))));
    assert_eq!(result.sent[0], Sent::Later(Stage::Body, None));
    assert_eq!(result.source_fault, None);
    assert!(!wire.ends_with(b".\r\n"));
}

#[tokio::test(start_paused = true)]
async fn a_validated_prefix_contributes_to_size_and_eight_bit_mime() {
    let prefix = b"X-Fixture: \xc3\xa9\r\n";
    let message = b"Subject: plain\r\n\r\ntext\r\n";
    for invalid in [&b""[..], b"bad\n", b"bad\rX", b"bad\r", b"bad"] {
        assert_eq!(
            checked(&[message]).unwrap().with_prefix(invalid).err(),
            Some(Unfit::Message)
        );
    }
    let summary = checked(&[message]).unwrap().with_prefix(prefix).unwrap();
    let mut pieces = Pieces::new([Ok(&prefix[..]), Ok(&message[..])]);
    let (result, wire, hook) = run(&mut pieces, summary, &limits(7)).await;
    assert_eq!(result.source_fault, None);
    assert_eq!(hook, Some(1));
    let parameters = format!(
        "SIZE={} BODY=8BITMIME SMTPUTF8",
        prefix.len() + message.len()
    );
    assert!(
        wire.windows(parameters.len())
            .any(|bytes| bytes == parameters.as_bytes())
    );
    let tail = [&prefix[..], &message[..], b".\r\nQUIT\r\n"].concat();
    assert!(wire.ends_with(&tail));
}

#[tokio::test(start_paused = true)]
async fn a_large_source_reuses_its_piece_buffer() {
    const COUNT: usize = 16_384;
    struct Repeated {
        remaining: usize,
        line: [u8; 64],
    }
    impl PieceSource for Repeated {
        fn next(&mut self) -> impl Future<Output = Result<Option<&[u8]>, SourceFault>> {
            if self.remaining == 0 {
                return ready(Ok(None));
            }
            self.remaining -= 1;
            ready(Ok(Some(&self.line[..])))
        }
    }
    let mut line = [b'x'; 64];
    line[62..].copy_from_slice(b"\r\n");
    let mut check = MessageCheck::default();
    for _ in 0..COUNT {
        check = check.write(&line).unwrap();
    }
    let mut source = Repeated {
        remaining: COUNT,
        line,
    };
    let limits = limits(64);
    let (result, wire, hook) = run(&mut source, check.finish().unwrap(), &limits).await;
    assert_eq!(source.remaining, 0);
    assert_eq!(hook, Some(1));
    assert_eq!(result.source_fault, None);
    let marker = b"DATA\r\n";
    let data = wire
        .windows(marker.len())
        .position(|bytes| bytes == marker)
        .unwrap()
        + marker.len();
    assert_eq!(
        wire.len() - data,
        COUNT * line.len() + b".\r\nQUIT\r\n".len()
    );
}
