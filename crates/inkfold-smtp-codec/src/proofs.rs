//! The proofs of spec B10.3, run with `cargo kani -p inkfold-smtp-codec`.
//!
//! Each proof is one step of an induction. It starts the framer in every state that agrees with some
//! bytes received so far, gives it every input of up to `BYTES` bytes, lets it take one step, and
//! checks two things: the step was right, and the framer agrees with the bytes again. The first state of
//! a connection agrees with no bytes at all, so what is proved holds after any number of steps, for a
//! stream of any length that arrived in pieces of up to `BYTES` bytes.
//!
//! `History` stands for the bytes received. It is worked out from them alone, never from the framer.

use super::{
    Budget, COMMAND_LINE, Codec, Error, Event, Excess, Lines, Message, Position, State, Step,
};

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
            return;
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
            assert!(last || codec.message.lines.cr == history.after_cr());
            assert!(last || within_budget(&codec.message, handed));
            return;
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

/// Where the inductions start.
#[kani::proof]
fn a_new_connection_agrees_with_no_bytes() {
    let limit = kani::any();
    let codec = Codec::new(Budget::new(limit));
    assert!(matches!(codec.state, State::Command) && codec.length == 0);
    assert!(codec.command.cr == History::LINE_START.after_cr());
    assert!(within_budget(&codec.message, 0));

    let mut codec = codec;
    codec.state = State::AfterData;
    assert!(codec.accept(b"").is_ok());
    let State::Data(position) = codec.state else {
        unreachable!()
    };
    assert!((position, codec.message.lines.cr) == History::LINE_START.in_data());
    assert!(within_budget(&codec.message, 0));
}
