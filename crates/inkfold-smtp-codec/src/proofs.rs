//! The proofs of spec B10.3, run with `cargo kani -p inkfold-smtp-codec`.
//!
//! Each proof is one step of an induction. It starts the framer in every state that agrees with some
//! bytes received so far, gives it every input of up to `BYTES` bytes, lets it take one step, and
//! checks two things: the step was right, and the framer agrees with the bytes again. The first state of
//! a connection agrees with no bytes at all, so what is proved holds after any number of steps, for a
//! stream of any length that arrived in pieces of up to `BYTES` bytes. `accept`, `refuse`,
//! `reset_message` and what `next` does with a command are steps of the same induction.
//!
//! Not proved, and left to the tests and the fuzz targets:
//! - the command parser. A proof of `next` that went through it, with `BDAT` and any three bytes for the
//!   size, did not finish in 6 minutes;
//! - the rest of `next`: that its loop puts the steps together and ends, and that it takes over the state
//!   or the error of `follow`;
//! - pieces longer than `BYTES` in one step;
//! - which bytes are in a `Message` event, so also that the stuffed dot is taken out;
//! - of the reader of replies, everything but the step of one byte: what a complete line means;
//! - of the parser of addresses, which bytes the two halves hold, and everything but the split into them. Its
//!   two proofs are no induction and take short paths. They cover bounds and lengths, and for the quoted form
//!   that every byte of the local part is printable and was written by this call.
//!
//! `History` stands for the bytes received. It is worked out from them alone, never from the framer.

use super::{
    Budget, COMMAND_LINE, Codec, Command, Error, Event, Excess, Lines, Message, Position, State,
    Step,
};
use crate::mailbox::{quoted, unquoted};
use crate::reply::{LineBuffer, TEXT};
use crate::{Envelope, ReplyError};

const BYTES: usize = 32;

/// What matters about the bytes received so far: the last five, the newest last.
#[derive(Clone, Copy)]
struct History([u8; 5]);

impl History {
    /// A CRLF ended the line before.
    const LINE_START: Self = Self(*b"\0\0\0\r\n");

    /// Any bytes that the framer should have accepted without reporting anything.
    fn any() -> Self {
        let [a, b, c, d, e]: [u8; 5] = kani::any();
        let history = Self([a, b, c, d, e]);
        kani::assume(!Self([0, 0, 0, 0, a]).is_bare(b));
        kani::assume(!Self([0, 0, 0, 0, b]).is_bare(c));
        kani::assume(!Self([0, 0, 0, 0, c]).is_bare(d));
        kani::assume(!Self([0, 0, 0, 0, d]).is_bare(e));
        history
    }

    /// Whether `next` proves a bare CR before it, or is a bare LF itself.
    fn is_bare(self, next: u8) -> bool {
        (self.0[4] == b'\r') != (next == b'\n')
    }

    fn see(&mut self, next: u8) {
        let [_, a, b, c, d] = self.0;
        self.0 = [a, b, c, d, next];
    }

    fn after_cr(self) -> bool {
        self.0[4] == b'\r'
    }

    fn after_crlf(self) -> bool {
        matches!(self.0, [.., b'\r', b'\n'])
    }

    fn after_end_of_data(self) -> bool {
        matches!(self.0, [b'\r', b'\n', b'.', b'\r', b'\n'])
    }

    /// Where `DATA` must stand after these bytes, and whether a CR is held back.
    fn in_data(self) -> (Position, bool) {
        match self.0 {
            [.., b'\r', b'\n'] => (Position::Start, false),
            [.., b'\r', b'\n', b'.'] => (Position::Dot, false),
            [_, b'\r', b'\n', b'.', b'\r'] => (Position::DotCr, false),
            _ => (Position::Text, self.after_cr()),
        }
    }
}

/// An input of up to `BYTES` bytes, how far the framer got, and what the history became.
struct Taken {
    used: usize,
    history: History,
}

fn any_input<const N: usize>(bytes: &[u8; N]) -> &[u8] {
    let length: usize = kani::any();
    kani::assume(length <= N);
    &bytes[..length]
}

/// Checks that none of the bytes used was a bare CR or LF, and that `DATA` did not end before the last
/// of them.
fn take(mut history: History, input: &[u8], rest: &[u8], in_data: bool) -> Taken {
    let used = input.len() - rest.len();
    for byte in &input[..used] {
        assert!(!history.is_bare(*byte));
        assert!(!in_data || !history.after_end_of_data());
        history.see(*byte);
    }
    Taken { used, history }
}

fn assert_bare(error: Error, history: History, rest: &[u8]) {
    assert!(history.is_bare(rest[0]));
    let expected = if rest[0] == b'\n' && !history.after_cr() {
        Error::BareLf
    } else {
        Error::BareCr
    };
    assert!(error == expected);
}

/// A message of which `handed` bytes were handed out, in agreement with its budget.
fn any_message(limit: usize, handed: usize, cr: bool) -> Message {
    let left: usize = kani::any();
    let excess = match kani::any::<u8>() {
        0 => Excess::None,
        1 => Excess::Unsaid,
        _ => Excess::Said,
    };
    let message = Message {
        lines: Lines { cr },
        limit: Budget::new(limit),
        left: Budget::new(left),
        excess,
    };
    kani::assume(within_budget(&message, handed));
    message
}

/// What was handed out is within the budget, and so is what still may be.
fn within_budget(message: &Message, handed: usize) -> bool {
    let limit = message.limit.remaining();
    let left = message.left.remaining();
    handed <= limit && (message.excess != Excess::None || left <= limit - handed)
}

/// The next message starts with nothing handed out and no CR held back.
fn is_reset(message: &Message) -> bool {
    !message.lines.cr
        && message.excess == Excess::None
        && message.left.remaining() == message.limit.remaining()
}

fn codec(state: State, message: Message) -> Codec {
    Codec {
        state,
        line: [0; COMMAND_LINE],
        length: 0,
        command: Lines { cr: false },
        message,
    }
}

/// `DATA`: no bare CR or LF is accepted, the end is reported at `CRLF.CRLF` and nowhere else, and never
/// more than the budget is handed out.
#[kani::proof]
#[kani::unwind(33)]
fn data() {
    let (limit, handed) = (kani::any(), kani::any());
    let history = History::any();
    kani::assume(!history.after_end_of_data());
    let (position, cr) = history.in_data();
    let mut codec = codec(State::Data(position), any_message(limit, handed, cr));

    let bytes: [u8; BYTES] = kani::any();
    let input = any_input(&bytes);
    let mut rest = input;
    let step = codec.step(&mut rest);

    let Taken { used, history } = take(history, input, rest, true);
    let mut handed = handed;
    match step {
        Ok(Step::Event(Event::EndOfData)) => {
            assert!(history.after_end_of_data());
            assert!(matches!(codec.state, State::Command));
            return assert!(is_reset(&codec.message));
        }
        Err(error) => return assert_bare(error, history, rest),
        Ok(Step::Event(Event::Message(piece))) => {
            assert!(!piece.is_empty());
            handed += piece.len();
        }
        Ok(Step::Event(Event::OverBudget)) => assert!(used == 0),
        Ok(Step::Quiet) => assert!(used > 0),
        Ok(Step::Idle) => assert!(input.is_empty()),
        Ok(Step::Line(_) | Step::Event(_)) => unreachable!(),
    }
    assert!(!history.after_end_of_data());
    assert!(within_budget(&codec.message, handed));
    let State::Data(position) = codec.state else {
        unreachable!()
    };
    assert!((position, codec.message.lines.cr) == history.in_data());
}

/// `BDAT`: no bare CR or LF is accepted, the chunk ends after its last byte and nowhere else, and never
/// more than the budget is handed out.
#[kani::proof]
#[kani::unwind(33)]
fn chunk() {
    let (limit, handed) = (kani::any(), kani::any());
    let history = History::any();
    let (left, last) = (kani::any(), kani::any());
    let message = any_message(limit, handed, history.after_cr());
    let mut codec = codec(State::Chunk { left, last }, message);

    let bytes: [u8; BYTES] = kani::any();
    let input = any_input(&bytes);
    let mut rest = input;
    let step = codec.step(&mut rest);

    let Taken { used, history } = take(history, input, rest, false);
    let mut handed = handed;
    match step {
        Ok(Step::Event(Event::EndOfChunk { last: said })) => {
            assert!(left == 0 && used == 0 && said == last);
            assert!(!last || !history.after_cr());
            assert!(matches!(codec.state, State::Command));
            if last {
                return assert!(is_reset(&codec.message));
            }
            assert!(codec.message.lines.cr == history.after_cr());
            assert!(codec.message.excess != Excess::Unsaid);
            return assert!(within_budget(&codec.message, handed));
        }
        Err(Error::BareCr) if left == 0 => return assert!(last && history.after_cr()),
        Err(error) => return assert_bare(error, history, rest),
        Ok(Step::Event(Event::Message(piece))) => {
            assert!(!piece.is_empty());
            handed += piece.len();
        }
        Ok(Step::Event(Event::OverBudget)) => assert!(used == 0),
        Ok(Step::Quiet) => assert!(used > 0),
        Ok(Step::Idle) => assert!(input.is_empty() && left > 0),
        Ok(Step::Line(_) | Step::Event(_)) => unreachable!(),
    }
    assert!(within_budget(&codec.message, handed));
    assert!(codec.message.lines.cr == history.after_cr());
    assert!(
        matches!(codec.state, State::Chunk { left: now, last: l } if now == left - used && l == last)
    );
}

/// A command line: no bare CR or LF is accepted, it ends at a CRLF and nowhere else, and the buffer never
/// holds more than the 512 bytes that are its budget.
#[kani::proof]
#[kani::unwind(33)]
fn command_line() {
    let history = History::any();
    let length: usize = kani::any();
    // After a CRLF a new line starts, and before any other byte there is one.
    kani::assume(length <= COMMAND_LINE && (!history.after_crlf() || length == 0));
    let mut codec = codec(State::Command, any_message(0, 0, false));
    kani::assume(codec.message.excess != Excess::Unsaid);
    codec.length = length;
    codec.command.cr = history.after_cr();

    let bytes: [u8; BYTES] = kani::any();
    let input = any_input(&bytes);
    let mut rest = input;
    let step = codec.step(&mut rest);

    let Taken { used, history } = take(history, input, rest, false);
    match step {
        Ok(Step::Line(complete)) => {
            assert!(history.after_crlf() && complete == length && complete + 2 <= COMMAND_LINE);
            assert!(codec.length == 0);
        }
        Err(Error::LineTooLong) => {
            assert!(length + used + usize::from(history.after_crlf()) > COMMAND_LINE);
            return;
        }
        Err(error) => return assert_bare(error, history, rest),
        Ok(Step::Quiet) => {
            assert!(used > 0 && !history.after_crlf());
            // A held CR is not in the buffer.
            let taken = used - usize::from(history.after_cr());
            assert!(codec.length == length + taken && codec.length <= COMMAND_LINE);
        }
        Ok(Step::Idle) => assert!(input.is_empty()),
        Ok(Step::Event(_)) => unreachable!(),
    }
    assert!(codec.command.cr == history.after_cr());
    assert!(matches!(codec.state, State::Command));
}

/// The buffer holds the bytes of the command line, in their order. Not a property of B10.3, and slow:
/// at 32 bytes it did not finish in 15 minutes.
#[kani::proof]
#[kani::unwind(17)]
fn command_line_content() {
    let length: usize = kani::any();
    kani::assume(length <= COMMAND_LINE);
    let mut codec = codec(State::Command, Message::new(Budget::new(0)));
    codec.length = length;

    let bytes: [u8; 16] = kani::any();
    let input = any_input(&bytes);
    let mut rest = input;
    if codec.step(&mut rest).is_ok() && codec.length > length {
        let at: usize = kani::any();
        kani::assume(at < codec.length - length);
        assert!(codec.line[length + at] == input[at]);
    }
}

/// A line of a reply, one byte, from every state that agrees with the bytes before it: no bare CR or LF is
/// accepted, the line ends at a CRLF and nowhere else, no byte is taken without budget, and no index leaves
/// the buffer. One byte is the whole step, so this holds for replies of any length.
#[kani::proof]
fn reply_byte() {
    let mut history = History::any();
    let (length, budget): (usize, usize) = (kani::any(), kani::any());
    // After a CRLF a new line starts, and before any other byte there is one.
    kani::assume(length <= TEXT && (!history.after_crlf() || length == 0));
    let mut line = LineBuffer {
        text: [0; TEXT],
        length,
        cr: history.after_cr(),
        bytes: Budget::new(budget),
    };
    let byte: u8 = kani::any();

    let end = match line.take(byte) {
        Ok(end) => end,
        Err(ReplyError::OverBudget) => return assert!(budget == 0),
        Err(ReplyError::LineTooLong) => {
            return assert!(length == TEXT && byte != b'\r' && !history.is_bare(byte));
        }
        Err(ReplyError::BareLf) => return assert!(byte == b'\n' && !history.after_cr()),
        Err(ReplyError::BareCr) => return assert!(byte != b'\n' && history.after_cr()),
        Err(_) => unreachable!(),
    };

    assert!(!history.is_bare(byte));
    assert!(budget > 0 && line.bytes.remaining() == budget - 1);
    history.see(byte);
    assert!(line.cr == history.after_cr());
    if history.after_crlf() {
        // `length` is at most `TEXT`, so the line that is handed out is in the buffer.
        return assert!(end == Some(length) && line.length == 0);
    }
    assert!(end.is_none());
    if history.after_cr() {
        return assert!(line.length == length);
    }
    assert!(line.length == length + 1 && line.length <= TEXT && line.text[length] == byte);
}

/// A quoted local part, with any bytes behind the first quote and a `room` that may be too short: no index
/// leaves either, and every byte of the local part was written now and is one that may stand there.
#[kani::proof]
#[kani::unwind(18)]
fn quoted_local_part() {
    const STALE: u8 = 0xee;
    let bytes: [u8; 16] = kani::any();
    let rest = any_input(&bytes);
    let mut room = [STALE; 12];
    let size: usize = kani::any();
    kani::assume(size <= room.len());

    if let Some(mailbox) = quoted(rest, &mut room[..size]) {
        let (local, domain) = (mailbox.local.len(), mailbox.domain.len());
        assert!(local <= size && local + 2 + domain <= rest.len());
        let at: usize = kani::any();
        kani::assume(at < local);
        assert!(matches!(mailbox.local[at], b' '..=b'~'));
    }
}

/// An unquoted local part, with any path: no index leaves it, and the halves are all of it but the `@`.
#[kani::proof]
#[kani::unwind(23)]
fn unquoted_local_part() {
    let bytes: [u8; 4] = kani::any();
    let path = any_input(&bytes);

    if let Some(mailbox) = unquoted(path) {
        let local = mailbox.local.len();
        assert!(local > 0 && path[local] == b'@');
        assert!(local + 1 + mailbox.domain.len() == path.len());
    }
}

/// Where the inductions start.
#[kani::proof]
fn a_new_connection_agrees_with_no_bytes() {
    let limit = kani::any();
    let codec = Codec::new(Budget::new(limit));
    assert!(matches!(codec.state, State::Command) && codec.length == 0);
    assert!(codec.command.cr == History::LINE_START.after_cr());
    assert!(within_budget(&codec.message, 0));

    let reply = LineBuffer::new(Budget::new(limit));
    assert!(reply.length == 0 && reply.cr == History::LINE_START.after_cr());

    let mut codec = codec;
    codec.state = State::AfterData;
    assert!(codec.accept(b"").is_ok());
    let State::Data(position) = codec.state else {
        unreachable!()
    };
    assert!((position, codec.message.lines.cr) == History::LINE_START.in_data());
    assert!(within_budget(&codec.message, 0));
}

/// What a call must not change, or must change only as its proof says.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Held {
    cr: bool,
    left: usize,
    excess: Excess,
}

fn held(codec: &Codec) -> Held {
    Held {
        cr: codec.message.lines.cr,
        left: codec.message.left.remaining(),
        excess: codec.message.excess,
    }
}

fn any_error() -> Error {
    match kani::any::<u8>() {
        0 => Error::BareLf,
        1 => Error::BareCr,
        2 => Error::LineTooLong,
        3 => Error::BadChunkSize,
        4 => Error::EarlyBytes,
        _ => Error::NothingToAnswer,
    }
}

/// A framer in any state that agrees with the bytes of the message received so far.
fn any_codec(limit: usize, handed: usize, history: History) -> Codec {
    let (position, _) = history.in_data();
    let state = match kani::any::<u8>() {
        0 => State::Command,
        1 => State::AfterData,
        2 => State::AfterStartTls,
        3 => State::Data(position),
        4 => State::Chunk {
            left: kani::any(),
            last: kani::any(),
        },
        _ => State::Failed(any_error()),
    };
    let cr = match state {
        State::Data(_) => history.in_data().1,
        // `follow` proves this.
        State::AfterData | State::AfterStartTls => false,
        _ => history.after_cr(),
    };
    let codec = codec(state, any_message(limit, handed, cr));
    kani::assume(
        matches!(state, State::Data(_) | State::Chunk { .. })
            || codec.message.excess != Excess::Unsaid,
    );
    codec
}

/// Whether two states are the same, positions and errors included.
fn same(a: State, b: State) -> bool {
    match (a, b) {
        (State::Command, State::Command)
        | (State::AfterData, State::AfterData)
        | (State::AfterStartTls, State::AfterStartTls) => true,
        (State::Data(a), State::Data(b)) => a == b,
        (State::Chunk { left: a, last: c }, State::Chunk { left: b, last: d }) => a == b && c == d,
        (State::Failed(a), State::Failed(b)) => a == b,
        _ => false,
    }
}

/// Checks an answer that must fail, and says whether it had to.
fn must_fail(before: State, unread: &[u8], codec: &Codec, result: Result<(), Error>) -> bool {
    let error = match before {
        State::Failed(error) => error,
        State::AfterData | State::AfterStartTls if unread.is_empty() => return false,
        State::AfterData | State::AfterStartTls => Error::EarlyBytes,
        _ => Error::NothingToAnswer,
    };
    assert!(result == Err(error) && same(codec.state, State::Failed(error)));
    true
}

/// `accept`: only an open `DATA` or `STARTTLS` with nothing unread is accepted. `DATA` starts at the start
/// of a line and within what is left of the budget, and `STARTTLS` forgets the message.
#[kani::proof]
fn accept() {
    let (limit, handed) = (kani::any(), kani::any());
    let mut codec = any_codec(limit, handed, History::any());
    let (before, message) = (codec.state, held(&codec));
    let bytes: [u8; 2] = kani::any();
    let unread = any_input(&bytes);

    let result = codec.accept(unread);

    if must_fail(before, unread, &codec, result) {
        return;
    }
    assert!(result.is_ok());
    if matches!(before, State::AfterData) {
        let (position, cr) = History::LINE_START.in_data();
        assert!(same(codec.state, State::Data(position)) && codec.message.lines.cr == cr);
        assert!(within_budget(&codec.message, handed));
        assert!((codec.message.excess == Excess::None) == (message.excess == Excess::None));
    } else {
        assert!(same(codec.state, State::Command) && is_reset(&codec.message));
    }
}

/// `refuse`: the same, and it goes back to commands and changes nothing about the message.
#[kani::proof]
fn refuse() {
    let mut codec = any_codec(kani::any(), kani::any(), History::any());
    let (before, message) = (codec.state, held(&codec));
    let bytes: [u8; 2] = kani::any();
    let unread = any_input(&bytes);

    let result = codec.refuse(unread);

    assert!(held(&codec) == message);
    if !must_fail(before, unread, &codec, result) {
        assert!(result.is_ok() && same(codec.state, State::Command));
    }
}

/// `reset_message`: it never forgets a held CR, never changes the state, does nothing to a message that is
/// still arriving, and between commands renews the budget.
#[kani::proof]
fn reset_message() {
    let limit = kani::any();
    let mut codec = any_codec(limit, kani::any(), History::any());
    let (before, message) = (codec.state, held(&codec));

    codec.reset_message();

    assert!(same(codec.state, before));
    if matches!(before, State::Data(_) | State::Chunk { .. }) {
        assert!(held(&codec) == message);
    } else {
        assert!(codec.message.lines.cr == message.cr);
        assert!(codec.message.excess == Excess::None && codec.message.left.remaining() == limit);
    }
}

fn any_command() -> Command<'static> {
    let envelope = || Envelope {
        path: b"",
        parameters: b"",
    };
    match kani::any::<u8>() {
        0 => Command::Ehlo(b""),
        1 => Command::Helo(b""),
        2 => Command::StartTls,
        3 => Command::Mail(envelope()),
        4 => Command::Rcpt(envelope()),
        5 => Command::Data,
        6 => Command::Bdat {
            size: kani::any(),
            last: kani::any(),
        },
        7 => Command::Rset,
        8 => Command::Noop,
        9 => Command::Quit,
        10 => Command::Vrfy,
        11 => Command::Expn,
        12 => Command::Malformed,
        _ => Command::Unknown,
    }
}

/// What `next` does with a command once the parser has read it. `BDAT` opens a chunk of the size it said,
/// against the budget, and keeps a held CR. After a held CR anything else is an error. Bytes that came
/// with `DATA` or `STARTTLS` are too early.
#[kani::proof]
fn follow() {
    let (limit, handed) = (kani::any(), kani::any());
    let mut message = any_message(limit, handed, kani::any());
    kani::assume(message.excess != Excess::Unsaid);
    let (cr, left) = (message.lines.cr, message.left.remaining());
    let fine = message.excess == Excess::None;
    let (command, early) = (any_command(), kani::any());

    let state = message.follow(&command, early);

    assert!(message.lines.cr == cr);
    let Ok(state) = state else {
        assert!(matches!(state, Err(Error::BareCr)));
        return assert!(cr && !matches!(command, Command::Bdat { .. }));
    };
    assert!(!cr || matches!(command, Command::Bdat { .. }));
    if matches!(command, Command::Rset) {
        return assert!(same(state, State::Command) && is_reset(&message));
    }
    assert!(message.left.remaining() == left && within_budget(&message, handed));
    if let Command::Bdat { size, last } = command {
        let fits = fine && size <= left;
        assert!(message.excess == if fits { Excess::None } else { Excess::Unsaid });
        return assert!(same(state, State::Chunk { left: size, last }));
    }
    assert!((message.excess == Excess::None) == fine && message.excess != Excess::Unsaid);
    let expected = match command {
        Command::Data | Command::StartTls if early => State::Failed(Error::EarlyBytes),
        Command::Data => State::AfterData,
        Command::StartTls => State::AfterStartTls,
        _ => State::Command,
    };
    assert!(same(state, expected));
}
