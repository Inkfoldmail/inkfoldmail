//! One SMTP transaction with one server, as the client (card T24b, SCR-098): one result for each recipient.
//!
//! Before the final dot a doubt means "not sent, try again". From the final dot on it means "it may have arrived",
//! and never "failed".
//!
//! Nothing here logs. An address, a server's text and the message are in no error and no `Debug` text (INV-7).

use core::fmt;
use core::future::poll_fn;
use core::num::NonZeroUsize;
use core::pin::Pin;
use core::task::Poll;
use std::time::Duration;

use inkfold_smtp_codec::{Budget, EnhancedCode, REPLY_LINE, ReplyReader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;

/// The wait for the answer to the final dot (SCR-005, section 5; RFC 5321, 4.5.3.2.6).
const FINAL_DOT: Duration = Duration::from_mins(10);

/// The longest path without its two brackets, and the longest name (RFC 5321, 4.5.3.1.3 and 4.5.3.1.2).
const LONGEST_PATH: usize = 254;
const LONGEST_NAME: usize = 255;

/// The extensions that the client uses, in the order of [`Offers`].
const EXTENSIONS: [&str; 4] = ["STARTTLS", "SIZE", "8BITMIME", "SMTPUTF8"];
type Offers = [bool; EXTENSIONS.len()];

pub trait Stream: AsyncRead + AsyncWrite + Unpin {}
impl<S: AsyncRead + AsyncWrite + Unpin> Stream for S {}

/// What to send, and to whom. No `Debug`, because it holds addresses.
pub struct Transaction<'a> {
    /// The name of this install, for `EHLO`.
    pub name: &'a [u8],
    /// Without brackets. Empty for a bounce.
    pub sender: &'a [u8],
    /// Without brackets. A result stands at the place of its recipient.
    pub recipients: &'a [&'a [u8]],
    /// The two pieces of `Question::signed`. No dot is doubled yet.
    pub message: [&'a [u8]; 2],
    /// Whether the message itself needs `SMTPUTF8`. The client looks at the addresses, not at the header.
    pub needs_smtputf8: bool,
    pub tls: Tls,
}

/// There is no value that says "do not ask for TLS": whether a message may go in plain text after a refused
/// `STARTTLS` or a failed handshake is the CEO's question (SCR-098, decision 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tls {
    Required,
    IfOffered,
}

/// The waits by their names (SCR-098, decision 6), and the other bounds. The wait after the final dot is no argument.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub greeting: Duration,
    /// For each of the two.
    pub ehlo: Duration,
    pub starttls: Duration,
    pub handshake: Duration,
    pub mail: Duration,
    /// For each recipient.
    pub rcpt: Duration,
    pub data: Duration,
    /// For the writing of each block.
    pub block: Duration,
    pub quit: Duration,
    /// How much of the message is written at once, without the doubled dots.
    pub block_bytes: NonZeroUsize,
    pub reply_bytes: usize,
    pub reply_lines: usize,
}

/// What the caller says when the whole message is written and the final dot is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Go,
    Stop,
}

/// What became of one recipient.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// The server took the message.
    Delivered(Code),
    /// A 5yz. At `Rcpt` and `FinalDot` it is for good. At another stage the caller decides, and may try another server.
    Refused(Stage, Code),
    /// Not sent, try again. Without a code after a fault.
    Later(Stage, Option<Code>),
    /// No answer after the final dot: the message may have arrived.
    Unanswered,
    NoTls(NoTls),
    /// The server does not offer what the message or an address needs.
    Lacks(Extension, Cause),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Greeting,
    Ehlo,
    StartTls,
    Mail,
    Rcpt,
    Data,
    /// The message, and the caller's step behind it.
    Body,
    FinalDot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoTls {
    /// TLS is required and the server does not offer it.
    NotOffered,
    /// A 4yz or a 5yz to `STARTTLS`.
    Refused(Code),
    /// The caller's function gave no stream, or its time ended.
    Handshake,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extension {
    EightBitMime,
    SmtpUtf8,
}

/// Who needs the extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Message,
    Sender,
    ThisRecipient,
}

/// The code of a reply, from 200 to 599.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Code {
    pub number: u16,
    /// The first one in the reply. Only `Redacted` may it go into a log, so `Debug` leaves it out.
    pub enhanced: Option<EnhancedCode>,
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.number.fmt(f)
    }
}

/// Why nothing was tried. It is an error of the call, and nobody has a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
    Name,
    NoRecipient,
    Sender,
    /// The place of the recipient.
    Recipient(usize),
    /// It does not end in CRLF, or a CR or an LF is not part of a CRLF.
    Message,
}

/// How a dialogue ended, for every recipient that has no result of its own.
struct End {
    sent: Sent,
    /// After a fault the client closes without `QUIT`.
    quit: bool,
}

impl End {
    const fn fault(stage: Stage) -> Self {
        Self {
            sent: Sent::Later(stage, None),
            quit: false,
        }
    }
}

struct Reply {
    code: Code,
    offers: Offers,
    /// The server sent more than this reply.
    bytes_behind: bool,
}

/// Sends one message over `stream` and closes it by dropping it. The results stand in the order of the recipients.
///
/// `handshake` gives a stream back only if the handshake completed and the host met what is required of it: the
/// client cannot see the difference. `before_dot` gets the places of the accepted recipients, once the whole
/// message is written. It has no wait.
///
/// If this call is dropped before `before_dot` said [`Step::Go`], no final dot was sent. After that, every accepted
/// recipient counts as [`Sent::Unanswered`].
///
/// # Errors
///
/// [`Unfit`], before a byte is sent.
pub async fn transact<S: Stream, T: Stream>(
    transaction: &Transaction<'_>,
    limits: &Limits,
    mut stream: S,
    handshake: impl AsyncFnOnce(S) -> Option<T>,
    before_dot: impl AsyncFnOnce(Vec<usize>) -> Step,
) -> Result<Vec<Sent>, Unfit> {
    let has_8bit = check(transaction)?;
    let mut mailing = Mailing {
        transaction,
        limits,
        has_8bit,
        own: vec![None; transaction.recipients.len()],
    };
    let end = match mailing.open(&mut stream).await {
        Err(end) => end,
        Ok(offers) if !offers[0] => mailing.mail(&mut stream, offers, before_dot).await,
        Ok(_) => match timeout(limits.handshake, handshake(stream)).await {
            Ok(Some(mut stream)) => {
                let end = match mailing.ehlo(&mut stream).await {
                    Err(end) => end,
                    Ok(offers) => mailing.mail(&mut stream, offers, before_dot).await,
                };
                return Ok(mailing.close(stream, &end).await);
            }
            Ok(None) | Err(_) => return Ok(mailing.results(Sent::NoTls(NoTls::Handshake))),
        },
    };
    Ok(mailing.close(stream, &end).await)
}

struct Mailing<'a> {
    transaction: &'a Transaction<'a>,
    limits: &'a Limits,
    has_8bit: bool,
    /// The results that recipients have of their own.
    own: Vec<Option<Sent>>,
}

impl Mailing<'_> {
    /// Up to the first `EHLO`, and to the `220` behind `STARTTLS` if that is offered.
    async fn open(&self, stream: &mut impl Stream) -> Result<Offers, End> {
        let greeting = self.exchange(stream, self.limits.greeting, b"").await;
        judge(Stage::Greeting, greeting)?;
        let offers = self.ehlo(stream).await?;
        if offers[0] {
            let reply = self.exchange(stream, self.limits.starttls, b"STARTTLS\r\n");
            judge(Stage::StartTls, reply.await)?;
        } else if self.transaction.tls == Tls::Required {
            return Err(End {
                sent: Sent::NoTls(NoTls::NotOffered),
                quit: true,
            });
        }
        Ok(offers)
    }

    /// There is no `HELO` behind a refusal: a departure from a SHOULD of RFC 5321, 3.2 (SCR-098, decision 5).
    async fn ehlo(&self, stream: &mut impl Stream) -> Result<Offers, End> {
        let line = [b"EHLO ", self.transaction.name, b"\r\n"].concat();
        let reply = self.exchange(stream, self.limits.ehlo, &line).await;
        judge(Stage::Ehlo, reply).map(|reply| reply.offers)
    }

    /// From `MAIL` to the answer to the final dot.
    async fn mail(
        &mut self,
        stream: &mut impl Stream,
        offers: Offers,
        before_dot: impl AsyncFnOnce(Vec<usize>) -> Step,
    ) -> End {
        match self.envelope_and_body(stream, offers, before_dot).await {
            Ok(end) | Err(end) => end,
        }
    }

    async fn envelope_and_body(
        &mut self,
        stream: &mut impl Stream,
        offers: Offers,
        before_dot: impl AsyncFnOnce(Vec<usize>) -> Step,
    ) -> Result<End, End> {
        let line = self.mail_line(offers)?;
        let reply = self.exchange(stream, self.limits.mail, &line).await;
        judge(Stage::Mail, reply)?;

        let accepted = self.recipients(stream).await?;

        let reply = self.exchange(stream, self.limits.data, b"DATA\r\n").await;
        judge(Stage::Data, reply)?;

        self.body(stream).await.ok_or(End::fault(Stage::Body))?;
        if before_dot(accepted).await == Step::Stop || spoke_or_left(stream).await {
            return Err(End::fault(Stage::Body));
        }
        let reply = self.exchange(stream, FINAL_DOT, b".\r\n").await;
        Ok(final_dot(reply.as_ref()))
    }

    /// The line for `MAIL`, or what the server lacks.
    fn mail_line(&mut self, [_, size, mime, utf8]: Offers) -> Result<Vec<u8>, End> {
        let Transaction {
            sender,
            recipients,
            message,
            needs_smtputf8,
            ..
        } = *self.transaction;
        let lacks = |extension, cause| End {
            sent: Sent::Lacks(extension, cause),
            quit: true,
        };
        if self.has_8bit && !mime {
            return Err(lacks(Extension::EightBitMime, Cause::Message));
        }
        let by_recipient = recipients.iter().any(|path| !path.is_ascii());
        if !utf8 {
            if needs_smtputf8 {
                return Err(lacks(Extension::SmtpUtf8, Cause::Message));
            }
            if !sender.is_ascii() {
                return Err(lacks(Extension::SmtpUtf8, Cause::Sender));
            }
            if by_recipient {
                for (own, path) in self.own.iter_mut().zip(recipients) {
                    if !path.is_ascii() {
                        *own = Some(Sent::Lacks(Extension::SmtpUtf8, Cause::ThisRecipient));
                    }
                }
                return Err(End {
                    sent: Sent::Later(Stage::Mail, None),
                    quit: true,
                });
            }
        }
        let mut line = [b"MAIL FROM:<", sender, b">"].concat();
        if size {
            let bytes: usize = message.iter().map(|piece| piece.len()).sum();
            line.extend_from_slice(format!(" SIZE={bytes}").as_bytes());
        }
        if self.has_8bit {
            line.extend_from_slice(b" BODY=8BITMIME");
        }
        if needs_smtputf8 || by_recipient || !sender.is_ascii() {
            line.extend_from_slice(b" SMTPUTF8");
        }
        line.extend_from_slice(b"\r\n");
        Ok(line)
    }

    /// The places of the recipients that the server accepted: one at least.
    async fn recipients(&mut self, stream: &mut impl Stream) -> Result<Vec<usize>, End> {
        let mut accepted = Vec::new();
        for (place, path) in self.transaction.recipients.iter().enumerate() {
            let line = [b"RCPT TO:<", *path, b">\r\n"].concat();
            let reply = self.exchange(stream, self.limits.rcpt, &line).await;
            let Err(end) = judge(Stage::Rcpt, reply) else {
                accepted.push(place);
                continue;
            };
            self.own[place] = Some(match end.sent {
                // Behind an accepted one it can mean "too many recipients" (RFC 5321, 4.5.3.1.10; SCR-098, O-1).
                Sent::Refused(stage, code) if code.number == 552 && !accepted.is_empty() => {
                    Sent::Later(stage, Some(code))
                }
                sent => sent,
            });
            if !end.quit {
                return Err(End::fault(Stage::Rcpt));
            }
        }
        if accepted.is_empty() {
            // Every recipient has a result of its own, so this one is for nobody.
            return Err(End {
                sent: Sent::Later(Stage::Rcpt, None),
                quit: true,
            });
        }
        Ok(accepted)
    }

    /// Writes the message, and changes nothing in it but the dots at the start of a line, which it doubles
    /// (RFC 5321, 4.5.2).
    async fn body(&self, stream: &mut impl Stream) -> Option<()> {
        let mut starts_line = true;
        let mut written = Vec::new();
        for piece in self.transaction.message {
            for block in piece.chunks(self.limits.block_bytes.get()) {
                written.clear();
                for &byte in block {
                    if starts_line && byte == b'.' {
                        written.push(b'.');
                    }
                    written.push(byte);
                    starts_line = byte == b'\n';
                }
                let write = write(stream, &written);
                timeout(self.limits.block, write).await.ok()??;
            }
        }
        Some(())
    }

    /// Writes `line` and reads the whole reply, both within `wait`. `None` for every fault.
    async fn exchange(
        &self,
        stream: &mut impl Stream,
        wait: Duration,
        line: &[u8],
    ) -> Option<Reply> {
        let work = async {
            write(stream, line).await?;
            self.reply(stream).await
        };
        timeout(wait, work).await.ok()?
    }

    async fn reply(&self, stream: &mut impl Stream) -> Option<Reply> {
        let mut reader = ReplyReader::new(
            Budget::new(self.limits.reply_bytes),
            Budget::new(self.limits.reply_lines),
        );
        let mut offers = Offers::default();
        let mut enhanced = None;
        let mut is_first = true;
        let mut buffer = [0; REPLY_LINE];
        loop {
            let length = stream.read(&mut buffer).await.ok()?;
            if length == 0 {
                return None;
            }
            let mut input = buffer.get(..length)?;
            while let Some(line) = reader.next(&mut input).ok()? {
                enhanced = enhanced.or(line.enhanced);
                // The first line of a reply to `EHLO` names the server.
                if !is_first {
                    let name = line.text.split(|byte| *byte == b' ').next()?;
                    for (offered, known) in offers.iter_mut().zip(EXTENSIONS) {
                        *offered |= known.as_bytes().eq_ignore_ascii_case(name);
                    }
                }
                is_first = false;
                let number = line.code;
                if !line.more {
                    return Some(Reply {
                        code: Code { number, enhanced },
                        offers,
                        bytes_behind: reader.next(&mut input).is_err(),
                    });
                }
            }
        }
    }

    /// The results are fixed before `QUIT` is sent, and its reply is not judged. Dropping the stream closes it: a
    /// shutdown could wait for the other side without an end.
    async fn close(self, mut stream: impl Stream, end: &End) -> Vec<Sent> {
        if end.quit {
            self.exchange(&mut stream, self.limits.quit, b"QUIT\r\n")
                .await;
        }
        self.results(end.sent)
    }

    fn results(self, others: Sent) -> Vec<Sent> {
        let own = self.own.into_iter();
        own.map(|own| own.unwrap_or(others)).collect()
    }
}

/// Whether the dialogue goes on after this reply. Every stage but the final dot.
fn judge(stage: Stage, reply: Option<Reply>) -> Result<Reply, End> {
    let mut reply = reply.ok_or(End::fault(stage))?;
    if matches!(stage, Stage::Greeting | Stage::Ehlo) {
        // A first word that looks like one means nothing there (RFC 2034, 3).
        reply.code.enhanced = None;
    }
    let code = reply.code;
    let sent = match (stage, code.number) {
        (Stage::StartTls, 400..) => Sent::NoTls(NoTls::Refused(code)),
        (_, 500..) => Sent::Refused(stage, code),
        (_, 400..) => Sent::Later(stage, Some(code)),
        (Stage::Data, 354) if !reply.bytes_behind => return Ok(reply),
        (Stage::Data, _) => return Err(End::fault(stage)),
        (_, ..300) if !reply.bytes_behind => return Ok(reply),
        _ => return Err(End::fault(stage)),
    };
    Err(End {
        sent,
        quit: !reply.bytes_behind,
    })
}

/// The answer to the final dot counts also when bytes stand behind it (SCR-098, O-6).
fn final_dot(reply: Option<&Reply>) -> End {
    let unanswered = End {
        sent: Sent::Unanswered,
        quit: false,
    };
    let Some(&Reply {
        code, bytes_behind, ..
    }) = reply
    else {
        return unanswered;
    };
    let sent = match code.number {
        ..300 => Sent::Delivered(code),
        300..400 => return unanswered,
        400..500 => Sent::Later(Stage::FinalDot, Some(code)),
        500.. => Sent::Refused(Stage::FinalDot, code),
    };
    End {
        sent,
        quit: !bytes_behind,
    }
}

/// Whether the server spoke, closed or failed before it was asked: one poll of the stream, which does not wait.
async fn spoke_or_left(stream: &mut impl Stream) -> bool {
    let mut is_fresh = false;
    poll_fn(|context| {
        if !is_fresh {
            // Tokio's streams say "nothing yet" to a task that has done much in one go. So the task is woken at
            // once and looks in its next turn.
            is_fresh = true;
            context.waker().wake_by_ref();
            return Poll::Pending;
        }
        let mut byte = [0];
        let read = Pin::new(&mut *stream).poll_read(context, &mut ReadBuf::new(&mut byte));
        Poll::Ready(read.is_ready())
    })
    .await
}

async fn write(stream: &mut impl Stream, bytes: &[u8]) -> Option<()> {
    stream.write_all(bytes).await.ok()?;
    stream.flush().await.ok()
}

/// What is refused before a byte is sent, in the order of SCR-098, decision 7. Gives whether the message has a byte
/// above `0x7F`.
fn check(transaction: &Transaction<'_>) -> Result<bool, Unfit> {
    let name = transaction.name;
    if !(1..=LONGEST_NAME).contains(&name.len()) || !name.iter().all(u8::is_ascii_graphic) {
        return Err(Unfit::Name);
    }
    if transaction.recipients.is_empty() {
        return Err(Unfit::NoRecipient);
    }
    if !is_path(transaction.sender) {
        return Err(Unfit::Sender);
    }
    let is_bad = |path: &&[u8]| path.is_empty() || !is_path(path);
    if let Some(place) = transaction.recipients.iter().position(is_bad) {
        return Err(Unfit::Recipient(place));
    }
    let mut has_8bit = false;
    let mut last = 0;
    for &byte in transaction.message.into_iter().flatten() {
        if (last == b'\r') != (byte == b'\n') {
            return Err(Unfit::Message);
        }
        has_8bit |= !byte.is_ascii();
        last = byte;
    }
    if last == b'\n' {
        Ok(has_8bit)
    } else {
        Err(Unfit::Message)
    }
}

/// Without this an address could carry a command of its own. The rest of the grammar is the server's to judge.
fn is_path(path: &[u8]) -> bool {
    let is_bad = |byte: &u8| byte.is_ascii_control() || matches!(byte, b'<' | b'>');
    path.len() <= LONGEST_PATH && !path.iter().any(is_bad) && core::str::from_utf8(path).is_ok()
}

#[cfg(test)]
mod tests;
