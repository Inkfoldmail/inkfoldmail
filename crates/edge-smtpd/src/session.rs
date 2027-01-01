//! One connection: reads commands, answers each, and hands on the bytes of a message (B5.1, SCR-029).

use std::future::{Future, poll_fn};
use std::net::IpAddr;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use inkfold_obs::{IpPrefix, claim_carries_no_mail_data, info};
use inkfold_smtp_codec::{Budget, Codec, Command, Error, Event};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::task::unconstrained;
use tokio::time::{Instant, timeout_at};

use crate::admission::Admission;
use crate::envelope::{self, Envelope, MESSAGE_BYTES};
use crate::order::{self, Decision, State, Transaction};
use crate::ports::{Message, Messages, Outcome, Recipient, Recipients, Stream, Upgrade};
use crate::reply::{self, Reply};

const RECIPIENTS: usize = 100;
/// The longest wait for the account of a recipient: the CTO's judgment, a starting value for test installs.
const LOOKUP_WAIT: Duration = Duration::from_secs(5);
const MESSAGES: u8 = 3;
/// From the start of the wait until the whole command line is there, the writing of the replies before it
/// included. The TLS handshake gets as long.
const COMMAND_WAIT: Duration = Duration::from_mins(5);
/// The longest wait for the next bytes of a message (SCR-029, rule 16).
const MESSAGE_WAIT: Duration = Duration::from_mins(10);

/// The read buffer.
const READ: usize = 4096;
/// Replies are written out before more bytes are awaited, right after each `250 2.6.0`, and at the latest when
/// there are this many bytes of them.
const UNWRITTEN: usize = 1024;

/// After the last reply: how long the client is still read, and how much of it, before the socket is closed.
/// Both are starting values (the CTO, 2026-12-29).
const LINGER: Duration = Duration::from_secs(1);
const LINGER_BYTES: u64 = 65_536;

/// The same for every session.
pub struct Settings {
    /// The edge's own host name. It goes into replies as it is, so the caller has checked it.
    pub name: String,
    pub admission: Admission,
}

claim_carries_no_mail_data! {
    /// How a session ended.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum End {
        Quit,
        /// The client closed the connection, or it broke.
        Closed,
        TimedOut,
        TooManySessions,
        TooManyMessages,
        TooMuchDropped,
        BareEnding,
        EarlyBytes,
        BadChunkSize,
        LineTooLong,
        TlsFailed,
        /// The caller dropped the session.
        Dropped,
        Defect,
    }
}

/// The log line of a session. It is written when this is dropped, so that no session goes without.
struct Record {
    end: End,
    stored: u32,
    started: Instant,
    peer: IpPrefix,
}

impl Drop for Record {
    fn drop(&mut self) {
        info!(
            "session ended",
            end = self.end,
            stored = self.stored,
            time = self.started.elapsed(),
            peer = self.peer
        );
    }
}

/// Serves one connection until it ends.
pub async fn serve<R: Recipients, M: Messages, U: Upgrade>(
    settings: &Settings,
    peer: IpAddr,
    mut stream: U::Plain,
    recipients: &mut R,
    messages: &mut M,
    upgrade: &mut U,
) {
    let mut record = Record {
        end: End::Dropped,
        stored: 0,
        started: Instant::now(),
        peer: peer.into(),
    };
    let Some(_place) = settings.admission.enter(peer) else {
        let mut out = Vec::new();
        reply::TOO_MANY_SESSIONS.write(&settings.name, &mut out);
        // One try for the write (SCR-029, rule 16), and no `linger`: this client has no place, so nothing would
        // bound the sockets that linger.
        within(record.started, close(&mut stream, &out)).await;
        record.end = End::TooManySessions;
        return;
    };
    let session = Session {
        settings,
        recipients,
        messages,
        upgrade,
        record: &mut record,
        peer,
        hello: Vec::new(),
        state: State::default(),
        envelope: Envelope::default(),
        message: None,
        no_byte: true,
        incoming: None,
        counted: 0,
        dropped: 0,
        out: Vec::new(),
        deadline: Instant::now() + COMMAND_WAIT,
    };
    let end = session.run(stream).await;
    record.end = end;
}

struct Session<'a, R, M: Messages, U> {
    settings: &'a Settings,
    recipients: &'a mut R,
    messages: &'a mut M,
    upgrade: &'a mut U,
    record: &'a mut Record,
    peer: IpAddr,
    /// The argument of the last `EHLO` or `HELO`: part of one command line, so under 512 bytes.
    hello: Vec<u8>,
    state: State,
    /// Of the transaction that is open, until its message begins.
    envelope: Envelope,
    /// The message that has begun. `None` again as soon as it is refused.
    message: Option<M::Message>,
    /// No byte of the message has been handed on, in any of its chunks.
    no_byte: bool,
    /// Set while the client sends the bytes of a message or of a chunk.
    incoming: Option<Incoming>,
    /// Messages that count toward the three.
    counted: u8,
    /// The bytes of refused messages and chunks, over the whole session (SCR-029, rule 7).
    dropped: usize,
    /// Replies not yet written.
    out: Vec<u8>,
    deadline: Instant,
}

struct Incoming {
    /// The reply to give at the end, if the bytes are only read to be dropped.
    refusal: Option<Reply>,
    /// The reply to give because the store took no more of it, in this `DATA` or this chunk (SCR-107, R4).
    failed: Option<Reply>,
    /// The bytes so far, as they were on the wire.
    read: usize,
    handed_on: usize,
}

impl Incoming {
    /// The bytes that were not handed on.
    // In `DATA`, the stuffed dots and the last line count.
    fn kept_back(&self) -> usize {
        // Less than nothing if the chunk before ended in the CR of a CRLF.
        self.read.saturating_sub(self.handed_on)
    }
}

/// The reply to a message that is not stored; `None` for `Stored`.
fn refusal(outcome: Outcome) -> Option<Reply> {
    match outcome {
        Outcome::Stored => None,
        Outcome::NoKey => Some(reply::NO_KEY),
        Outcome::NoRoom => Some(reply::NO_ROOM),
        Outcome::Refused => Some(reply::REFUSED_CONTENT),
        Outcome::Policy => Some(reply::REFUSED_BY_POLICY),
        Outcome::Failed => Some(reply::FAILED),
    }
}

/// Why the session ends, and the last reply.
struct Stop(End, Option<Reply>);

/// What the framer needs to hear after a command. It waits for an answer after `DATA` and `STARTTLS`.
enum Step {
    Next,
    Refuse(Reply),
    Data,
    Tls,
}

impl<R: Recipients, M: Messages, U: Upgrade> Session<'_, R, M, U> {
    async fn run(mut self, mut plain: U::Plain) -> End {
        let mut codec = Codec::new(Budget::new(MESSAGE_BYTES));
        self.say(reply::GREETING);
        if let Some(end) = self.talk(&mut plain, &mut codec).await {
            return end;
        }
        let Some(Some(mut secure)) = within(self.deadline, self.upgrade.upgrade(plain)).await
        else {
            return End::TlsFailed;
        };
        self.renew_deadline();
        // `STARTTLS` is refused after TLS, so there is no second time.
        self.talk(&mut secure, &mut codec)
            .await
            .unwrap_or(End::Defect)
    }

    /// Talks until the session ends, or until the client may begin with TLS: then it gives `None`.
    async fn talk(&mut self, stream: &mut impl Stream, codec: &mut Codec) -> Option<End> {
        let Stop(end, last) = self.exchange(stream, codec).await.err()?;
        // Abandoned now, not after the last reply.
        self.message = None;
        self.incoming = None;
        if let Some(last) = last {
            self.say(last);
            // A deadline that has passed leaves one try.
            if end != End::TimedOut {
                self.renew_deadline();
            }
            // Noted now: the caller may drop the session while it lingers.
            self.record.end = end;
            if let Some(Ok(())) = within(self.deadline, close(stream, &self.out)).await {
                linger(stream).await;
            }
        }
        Some(end)
    }

    async fn exchange(&mut self, stream: &mut impl Stream, codec: &mut Codec) -> Result<(), Stop> {
        let mut buffer = [0; READ];
        loop {
            self.write_out(stream).await?;
            let read = within(self.deadline, stream.read(&mut buffer)).await;
            let mut input = match read {
                Some(Ok(length @ 1..)) => buffer.get(..length).unwrap_or_default(),
                Some(_) => return Err(Stop(End::Closed, None)),
                None => return Err(Stop(End::TimedOut, Some(reply::TIMED_OUT))),
            };
            loop {
                let before = input.len();
                let event = codec.next(&mut input);
                self.count_dropped(before - input.len())?;
                let Some(event) = event.map_err(stop)? else {
                    break;
                };
                let stored = self.record.stored;
                let step = self.event(event).await?;
                let unread = match step {
                    Step::Next => &[],
                    _ if input.is_empty() => {
                        input = &[];
                        poll_once(stream, &mut buffer).await?
                    }
                    // The framer has failed by itself: one look more would change nothing.
                    _ => input,
                };
                match step {
                    Step::Next => {}
                    Step::Refuse(refusal) => {
                        codec.refuse(unread).map_err(stop)?;
                        self.say(refusal);
                    }
                    Step::Data => {
                        codec.accept(unread).map_err(stop)?;
                        self.say(reply::GO_AHEAD);
                    }
                    Step::Tls => {
                        codec.accept(unread).map_err(stop)?;
                        self.say(reply::READY_FOR_TLS);
                        self.renew_deadline();
                        return self.write_out(stream).await;
                    }
                }
                if !matches!(
                    self.state.transaction,
                    Transaction::Rcpt | Transaction::Chunks
                ) {
                    // At `EHLO`, `HELO` and `MAIL` above all (rule 6): no chunk so far counts for the next
                    // message.
                    codec.reset_message();
                }
                self.renew_deadline();
                // `250 2.6.0` does not wait for what the client sent behind the message.
                if self.record.stored > stored || self.out.len() >= UNWRITTEN {
                    self.write_out(stream).await?;
                }
            }
            if self.incoming.is_some() {
                self.renew_deadline();
            }
        }
    }

    /// `used` bytes were taken from the input.
    fn count_dropped(&mut self, used: usize) -> Result<(), Stop> {
        let Some(incoming) = &mut self.incoming else {
            return Ok(());
        };
        incoming.read = incoming.read.saturating_add(used);
        match incoming.refusal {
            Some(refusal) if incoming.kept_back() > MESSAGE_BYTES - self.dropped => {
                let last = if refusal == reply::TOO_LARGE {
                    refusal
                } else {
                    reply::TOO_MUCH_DROPPED
                };
                Err(Stop(End::TooMuchDropped, Some(last)))
            }
            _ => Ok(()),
        }
    }

    async fn event(&mut self, event: Event<'_>) -> Result<Step, Stop> {
        match event {
            Event::Command(command) => return self.command(&command).await,
            Event::Message(bytes) => {
                if let Some(incoming) = &mut self.incoming {
                    if let Some(message) = &mut self.message {
                        let ended = message.piece(bytes).await;
                        self.no_byte &= bytes.is_empty();
                        incoming.handed_on += bytes.len();
                        if let Some(outcome) = ended {
                            // `Stored` is no answer to a piece: never `250` for a message that did not end.
                            incoming.failed = Some(refusal(outcome).unwrap_or(reply::FAILED));
                            self.message = None;
                        }
                    } else if incoming.failed.is_some() {
                        // Dropped, and counted as the bytes before them (R8).
                        incoming.handed_on += bytes.len();
                    }
                }
            }
            Event::OverBudget => {
                self.message = None;
                if let Some(incoming) = &mut self.incoming {
                    incoming.refusal.get_or_insert(reply::TOO_LARGE);
                }
            }
            Event::EndOfData => {
                let reply = self.end_of_message().await?;
                self.say(reply);
            }
            Event::EndOfChunk { last } => {
                let refused = matches!(&self.incoming, Some(incoming)
                    if incoming.refusal.is_some() || incoming.failed.is_some());
                let reply = if last || refused {
                    self.end_of_message().await?
                } else {
                    self.incoming = None;
                    reply::DONE
                };
                if refused && self.state.transaction == Transaction::Chunks {
                    self.state.transaction = Transaction::Failed;
                }
                self.say(reply);
            }
        }
        Ok(Step::Next)
    }

    /// The last bytes of a message are there, or those of a refused chunk.
    async fn end_of_message(&mut self) -> Result<Reply, Stop> {
        let defect = Stop(End::Defect, Some(reply::DEFECT));
        let Some(incoming) = self.incoming.take() else {
            return Err(defect);
        };
        if let Some(refusal) = incoming.refusal {
            self.dropped += incoming.kept_back();
            return Ok(refusal);
        }
        if let Some(failed) = incoming.failed {
            return self.refused_at_end(failed, incoming.handed_on);
        }
        let Some(message) = self.message.take() else {
            return Err(defect);
        };
        // SCR-107, R8: dropped without `end`. Nothing was handed on, so nothing counts as dropped.
        if self.no_byte {
            return Ok(reply::EMPTY_MESSAGE);
        }
        let Some(refused) = refusal(message.end().await) else {
            self.record.stored += 1;
            return Ok(reply::STORED);
        };
        self.refused_at_end(refused, incoming.handed_on)
    }

    /// What was handed on has been dropped after all (rule 7).
    fn refused_at_end(&mut self, refusal: Reply, handed_on: usize) -> Result<Reply, Stop> {
        self.dropped += handed_on;
        if self.dropped > MESSAGE_BYTES {
            return Err(Stop(End::TooMuchDropped, Some(reply::TOO_MUCH_DROPPED)));
        }
        Ok(refusal)
    }

    async fn command(&mut self, command: &Command<'_>) -> Result<Step, Stop> {
        let next = match order::decide(self.state, command) {
            Decision::Go(next) => next,
            Decision::Refuse(next) => {
                self.state = next;
                if matches!(next.transaction, Transaction::None | Transaction::Failed) {
                    self.drop_transaction();
                }
                match command {
                    Command::Data | Command::StartTls => {
                        return Ok(Step::Refuse(reply::OUT_OF_ORDER));
                    }
                    // Its bytes come all the same, and the reply after them.
                    Command::Bdat { .. } => {
                        self.incoming = Some(Incoming {
                            refusal: Some(reply::OUT_OF_ORDER),
                            failed: None,
                            read: 0,
                            handed_on: 0,
                        });
                    }
                    _ => self.say(reply::OUT_OF_ORDER),
                }
                return Ok(Step::Next);
            }
        };
        match command {
            Command::Ehlo(name) => {
                self.drop_transaction();
                self.hello = name.to_vec();
                self.state = next;
                reply::write_ehlo(&self.settings.name, next.tls, &mut self.out);
            }
            Command::Helo(name) => {
                self.drop_transaction();
                self.hello = name.to_vec();
                self.state = next;
                self.say(reply::HELO);
            }
            Command::Rset => {
                self.drop_transaction();
                self.state = next;
                self.say(reply::DONE);
            }
            Command::Noop => self.say(reply::DONE),
            Command::Quit => return Err(Stop(End::Quit, Some(reply::BYE))),
            Command::Vrfy | Command::Expn => self.say(reply::NOT_VERIFIED),
            // Wherever it stands (rule 17): the framer does not say which verb it was.
            Command::Malformed => self.say(reply::MALFORMED),
            Command::Unknown => self.say(reply::UNKNOWN_COMMAND),
            Command::StartTls => {
                if !self.upgrade.ready().await {
                    return Ok(Step::Refuse(reply::NO_TLS_NOW));
                }
                self.drop_transaction();
                self.hello.clear();
                self.state = next;
                return Ok(Step::Tls);
            }
            Command::Mail(argument) => {
                if self.counted >= MESSAGES {
                    let last = Some(reply::TOO_MANY_MESSAGES);
                    return Err(Stop(End::TooManyMessages, last));
                }
                let reply = match envelope::sender(argument, self.state) {
                    Ok(envelope) => self.sender(envelope, next).await,
                    Err(refusal) => refusal,
                };
                self.say(reply);
            }
            Command::Rcpt(argument) => {
                let reply = match envelope::recipient(argument) {
                    Ok(path) => self.recipient(path, next).await,
                    Err(refusal) => refusal,
                };
                self.say(reply);
            }
            Command::Data => {
                self.state = next;
                self.begin().await;
                self.incoming = Some(Incoming {
                    refusal: None,
                    failed: None,
                    read: 0,
                    handed_on: 0,
                });
                return Ok(Step::Data);
            }
            Command::Bdat { .. } => {
                if self.state.transaction == Transaction::Rcpt {
                    self.begin().await;
                }
                self.state = next;
                self.incoming = Some(Incoming {
                    refusal: None,
                    failed: None,
                    read: 0,
                    handed_on: 0,
                });
            }
        }
        Ok(Step::Next)
    }

    async fn sender(&mut self, envelope: Envelope, next: State) -> Reply {
        self.messages
            .mail(self.peer, &self.hello, &envelope.sender)
            .await;
        self.envelope = envelope;
        self.state = next;
        reply::SENDER_OK
    }

    #[expect(
        clippy::match_same_arms,
        reason = "T12d, ruling 3: a later `501 5.1.3` for `Syntax` is a change of one line"
    )]
    async fn recipient(&mut self, path: &[u8], next: State) -> Reply {
        if self.envelope.recipients.len() >= RECIPIENTS {
            return reply::TOO_MANY_RECIPIENTS;
        }
        let deadline = Instant::now() + LOOKUP_WAIT;
        // `Postmaster` alone is always a recipient (rule 11), also without an account.
        let account = if path.eq_ignore_ascii_case(b"Postmaster") {
            within(deadline, self.recipients.postmaster())
                .await
                .flatten()
        } else {
            // A passed deadline is temporary (SCR-118, row 44), never "unknown".
            let answer = within(deadline, self.recipients.look_up(path)).await;
            match answer.unwrap_or(Recipient::NoKey) {
                Recipient::Accepted(account) => Some(account),
                Recipient::Unknown => return reply::NO_SUCH_RECIPIENT,
                Recipient::Syntax => return reply::NO_SUCH_RECIPIENT,
                Recipient::Expired | Recipient::NoKey => return reply::NO_KEY,
            }
        };
        self.envelope.recipients.push(path.to_vec());
        self.envelope.accounts.push(account);
        self.state = next;
        reply::RECIPIENT_OK
    }

    /// Abandons the message, if one has begun, and forgets the paths.
    fn drop_transaction(&mut self) {
        self.message = None;
        self.envelope = Envelope::default();
    }

    async fn begin(&mut self) {
        self.counted += 1;
        self.no_byte = true;
        let envelope = std::mem::take(&mut self.envelope);
        self.message = Some(self.messages.begin(envelope).await);
    }

    fn say(&mut self, reply: Reply) {
        reply.write(&self.settings.name, &mut self.out);
    }

    /// The session begins to wait for the client.
    fn renew_deadline(&mut self) {
        let wait = if self.incoming.is_some() {
            MESSAGE_WAIT
        } else {
            COMMAND_WAIT
        };
        self.deadline = Instant::now() + wait;
    }

    async fn write_out(&mut self, stream: &mut impl Stream) -> Result<(), Stop> {
        let written = within(self.deadline, send(stream, &self.out)).await;
        self.out.clear();
        match written {
            Some(Ok(())) => Ok(()),
            Some(Err(_)) => Err(Stop(End::Closed, None)),
            // Part of a reply may be out, so nothing can follow it.
            None => Err(Stop(End::TimedOut, None)),
        }
    }
}

/// The one place that knows the clock. `None` if `work` was not done by `deadline`. It gets one try even
/// when the deadline has passed.
async fn within<T>(deadline: Instant, work: impl Future<Output = T>) -> Option<T> {
    timeout_at(deadline, work).await.ok()
}

async fn send(stream: &mut impl Stream, bytes: &[u8]) -> io::Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await
}

async fn close(stream: &mut impl Stream, last: &[u8]) -> io::Result<()> {
    send(stream, last).await?;
    stream.shutdown().await
}

/// Reads what the client still sends, and drops it: a socket that is closed with unread bytes can take the
/// last reply with it. The session holds its place until this is over.
async fn linger(stream: &mut impl Stream) {
    let mut rest = stream.take(LINGER_BYTES);
    let mut nowhere = io::sink();
    let read = io::copy(&mut rest, &mut nowhere);
    // Whichever way it ends, the socket is closed now.
    within(Instant::now() + LINGER, read).await;
}

/// What the client has sent already, without waiting for more. Outside tokio's cooperative budget: with none
/// left, the stream would say that nothing is there.
async fn poll_once<'a>(stream: &mut impl Stream, unread: &'a mut [u8]) -> Result<&'a [u8], Stop> {
    let mut buffer = ReadBuf::new(unread);
    let read =
        poll_fn(|context| Poll::Ready(Pin::new(&mut *stream).poll_read(context, &mut buffer)));
    match unconstrained(read).await {
        Poll::Ready(Err(_)) => return Err(Stop(End::Closed, None)),
        // The end of the connection shows again at the next read.
        Poll::Ready(Ok(())) | Poll::Pending => {}
    }
    let length = buffer.filled().len();
    Ok(unread.get(..length).unwrap_or_default())
}

/// Rows 36 to 39 and 41.
fn stop(error: Error) -> Stop {
    let (end, last) = match error {
        Error::BareCr | Error::BareLf => (End::BareEnding, reply::BARE_ENDING),
        Error::EarlyBytes => (End::EarlyBytes, reply::EARLY_BYTES),
        Error::BadChunkSize => (End::BadChunkSize, reply::BAD_CHUNK_SIZE),
        Error::LineTooLong => (End::LineTooLong, reply::LINE_TOO_LONG),
        Error::NothingToAnswer => (End::Defect, reply::DEFECT),
    };
    Stop(end, Some(last))
}

#[cfg(test)]
pub mod tests;
