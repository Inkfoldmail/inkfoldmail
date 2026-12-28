use crate::{Budget, Command, Error, command};

// `cargo mutants` reads this file but not `cfg(kani)`, and no test compiles the proofs. The attribute is
// for it alone and is never compiled: `false`, because no dependency defines `mutants::skip`.
#[cfg(kani)]
#[cfg_attr(false, mutants::skip)]
#[path = "proofs.rs"]
mod proofs;

/// The longest command line, its CRLF included (RFC 5321 section 4.5.3.1.4).
pub const COMMAND_LINE: usize = 512;

const CRLF: &[u8] = b"\r\n";

/// What the framer read. The bytes in it are borrowed until the next call.
pub enum Event<'a> {
    /// One command line. After `DATA` and `STARTTLS` the framer takes nothing more until the session
    /// calls [`Codec::accept`] or [`Codec::refuse`].
    Command(Command<'a>),
    /// The next bytes of the message, from `DATA` or from a `BDAT` chunk, never empty: either a run
    /// without any CR or LF, or exactly one CRLF.
    Message(&'a [u8]),
    /// The message is larger than its budget. Said once in `DATA`, and once in each chunk from the one
    /// that does not fit. No more of the message is handed out, but the framer follows it to its end, so
    /// the session can answer there and go on.
    OverBudget,
    /// The `CRLF.CRLF` that ends `DATA`.
    EndOfData,
    /// The end of a `BDAT` chunk, the last one of its message or not.
    EndOfChunk { last: bool },
}

/// The framer of one connection.
pub struct Codec {
    state: State,
    line: [u8; COMMAND_LINE],
    /// How much of `line` is filled.
    length: usize,
    command: Lines,
    message: Message,
}

#[derive(Clone, Copy)]
enum State {
    Command,
    AfterData,
    AfterStartTls,
    Data(Position),
    Chunk { left: usize, last: bool },
    Failed(Error),
}

/// Where in a line of `DATA` the next byte stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Position {
    Start,
    /// After a dot at the start.
    Dot,
    /// After a dot at the start and a CR.
    DotCr,
    Text,
}

/// What one step came to.
enum Step<'a> {
    /// All of the input is used, and nothing is due without more.
    Idle,
    /// Bytes were taken, or the state changed, and there is nothing to say about it.
    Quiet,
    /// The first bytes of `line` are a complete command line, without its CRLF.
    Line(usize),
    Event(Event<'a>),
}

impl Codec {
    /// `message` is what one message may hold, the chunks of a `BDAT` message taken together.
    #[must_use]
    pub const fn new(message: Budget) -> Self {
        Self {
            state: State::Command,
            line: [0; COMMAND_LINE],
            length: 0,
            command: Lines { cr: false },
            message: Message::new(message),
        }
    }

    /// Takes the next event from the front of `input` and moves `input` past the bytes it used. `None`
    /// means that all of `input` was used and more is needed. Call it until then, also with an empty
    /// `input`: an event may be due without another byte.
    ///
    /// # Errors
    ///
    /// Any [`Error`]. Each is final: every later call gives the same one.
    pub fn next<'a, 'i: 'a>(
        &'a mut self,
        input: &mut &'i [u8],
    ) -> Result<Option<Event<'a>>, Error> {
        let length = loop {
            match self.step(input) {
                Ok(Step::Idle) => return Ok(None),
                Ok(Step::Quiet) => {}
                Ok(Step::Line(length)) => break length,
                Ok(Step::Event(event)) => return Ok(Some(event)),
                Err(error) => return self.fail(error),
            }
        };
        let line = self.line.get(..length).unwrap_or_default();
        let command = command::parse(line).and_then(|command| {
            self.state = self.message.follow(&command, !input.is_empty())?;
            Ok(command)
        });
        match command {
            Ok(command) => Ok(Some(Event::Command(command))),
            Err(error) => {
                self.state = State::Failed(error);
                Err(error)
            }
        }
    }

    /// The session is about to reply `354` to `DATA` or `220` to `STARTTLS`. `unread` is everything
    /// that has arrived from the client and that the framer has not used.
    ///
    /// # Errors
    ///
    /// [`Error::EarlyBytes`] if `unread` is not empty: the client did not wait for the reply.
    pub fn accept(&mut self, unread: &[u8]) -> Result<(), Error> {
        if matches!(self.state, State::AfterData) {
            self.answer(unread, State::Data(Position::Start))?;
            if self.message.lines.cr {
                return self.fail(Error::BareCr);
            }
            self.message.begin(0);
        } else {
            self.answer(unread, State::Command)?;
            // What came before TLS is forgotten (RFC 3207 section 4.2).
            self.message.reset();
        }
        Ok(())
    }

    /// The session is about to refuse `DATA` or `STARTTLS`, and commands go on. `unread` is as in
    /// [`accept`](Self::accept).
    ///
    /// # Errors
    ///
    /// As [`accept`](Self::accept).
    pub fn refuse(&mut self, unread: &[u8]) -> Result<(), Error> {
        self.answer(unread, State::Command)
    }

    /// Forgets the chunks taken so far and gives the next message its full budget. The framer does this
    /// by itself after `RSET` and at the end of a message. The session calls it when it drops a message
    /// for another reason, such as a second `EHLO`. Inside `DATA` or a chunk it does nothing: the rest of
    /// the message still has to arrive. A CR at the end of the last chunk still needs its LF.
    pub fn reset_message(&mut self) {
        if !matches!(self.state, State::Data(_) | State::Chunk { .. }) {
            self.message.reset();
        }
    }

    fn answer(&mut self, unread: &[u8], next: State) -> Result<(), Error> {
        match self.state {
            State::Failed(error) => Err(error),
            State::AfterData | State::AfterStartTls if unread.is_empty() => {
                self.state = next;
                Ok(())
            }
            State::AfterData | State::AfterStartTls => self.fail(Error::EarlyBytes),
            _ => self.fail(Error::NothingToAnswer),
        }
    }

    fn fail<T>(&mut self, error: Error) -> Result<T, Error> {
        self.state = State::Failed(error);
        Err(error)
    }

    fn step<'a>(&mut self, input: &mut &'a [u8]) -> Result<Step<'a>, Error> {
        match self.state {
            State::Failed(error) => Err(error),
            _ if self.message.excess == Excess::Unsaid => {
                self.message.excess = Excess::Said;
                Ok(Step::Event(Event::OverBudget))
            }
            State::Chunk { left: 0, last } => {
                if last {
                    if self.message.lines.cr {
                        return Err(Error::BareCr);
                    }
                    self.message.reset();
                }
                self.state = State::Command;
                Ok(Step::Event(Event::EndOfChunk { last }))
            }
            _ if input.is_empty() => Ok(Step::Idle),
            State::AfterData | State::AfterStartTls => Err(Error::EarlyBytes),
            State::Command => {
                let piece = self.command.next(input)?;
                self.collect(piece)
            }
            State::Chunk { left, last } => {
                let mut chunk = input.get(..left).unwrap_or(input);
                let size = chunk.len();
                let piece = self.message.lines.next(&mut chunk)?;
                let used = size - chunk.len();
                *input = input.get(used..).unwrap_or_default();
                self.state = State::Chunk {
                    left: left - used,
                    last,
                };
                Ok(self.message.hand_out(piece))
            }
            State::Data(position) => self.data(position, input),
        }
    }

    /// Collects a command line, because it may arrive in pieces.
    fn collect<'a>(&mut self, piece: Piece) -> Result<Step<'a>, Error> {
        match piece {
            Piece::HalfCrlf => Ok(Step::Quiet),
            Piece::Crlf if self.length + CRLF.len() > COMMAND_LINE => Err(Error::LineTooLong),
            Piece::Crlf => Ok(Step::Line(core::mem::take(&mut self.length))),
            Piece::Text(text) => {
                let end = self.length + text.len();
                let free = self
                    .line
                    .get_mut(self.length..end)
                    .ok_or(Error::LineTooLong)?;
                // Not `copy_from_slice`: the proof of this function does not finish with it.
                for (to, from) in free.iter_mut().zip(text) {
                    *to = *from;
                }
                self.length = end;
                Ok(Step::Quiet)
            }
        }
    }

    /// Takes the dots out of `DATA` and finds its end.
    fn data<'a>(&mut self, position: Position, input: &mut &'a [u8]) -> Result<Step<'a>, Error> {
        let (position, rest) = match (position, *input) {
            (Position::Start, [b'.', rest @ ..]) => (Position::Dot, rest),
            (Position::Dot, [b'\r', rest @ ..]) => (Position::DotCr, rest),
            (Position::DotCr, [b'\n', rest @ ..]) => {
                *input = rest;
                self.message.reset();
                self.state = State::Command;
                return Ok(Step::Event(Event::EndOfData));
            }
            (Position::DotCr, _) => return Err(Error::BareCr),
            (Position::Start | Position::Dot | Position::Text, _) => {
                let piece = self.message.lines.next(input)?;
                self.state = State::Data(match piece {
                    Piece::Crlf => Position::Start,
                    Piece::HalfCrlf | Piece::Text(_) => Position::Text,
                });
                return Ok(self.message.hand_out(piece));
            }
        };
        *input = rest;
        self.state = State::Data(position);
        Ok(Step::Quiet)
    }
}

/// What the chunks or the data of one message have come to.
struct Message {
    lines: Lines,
    limit: Budget,
    left: Budget,
    excess: Excess,
}

/// Whether the message is larger than its budget, and whether the session knows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Excess {
    None,
    Unsaid,
    Said,
}

impl Message {
    const fn new(limit: Budget) -> Self {
        let left = Budget::new(limit.remaining());
        Self {
            lines: Lines { cr: false },
            limit,
            left,
            excess: Excess::None,
        }
    }

    /// Leaves `lines` alone: a CR that is held back is never forgotten.
    fn reset(&mut self) {
        self.left = self.limit.clone();
        self.excess = Excess::None;
    }

    /// The state after `command`. `early` says that more bytes came with it.
    fn follow(&mut self, command: &Command<'_>, early: bool) -> Result<State, Error> {
        Ok(match *command {
            Command::Bdat { size, last } => {
                self.begin(size);
                State::Chunk { left: size, last }
            }
            // The last chunk ended in a CR, and only another chunk could still bring its LF.
            _ if self.lines.cr => return Err(Error::BareCr),
            // The session gets the command, and the error at whatever it does next.
            Command::Data | Command::StartTls if early => State::Failed(Error::EarlyBytes),
            Command::Data => State::AfterData,
            Command::StartTls => State::AfterStartTls,
            Command::Rset => {
                self.reset();
                State::Command
            }
            _ => State::Command,
        })
    }

    /// `DATA`, or a chunk of `size` bytes, begins. If the budget cannot cover the chunk, or did not cover
    /// what came before it, none of it is handed out.
    fn begin(&mut self, size: usize) {
        if size > self.left.remaining() || self.excess != Excess::None {
            self.excess = Excess::Unsaid;
        }
    }

    /// As much of `piece` as the budget covers and the session still wants.
    fn hand_out<'a>(&mut self, piece: Piece<'a>) -> Step<'a> {
        let bytes = match piece {
            Piece::Text(text) => text,
            Piece::Crlf => CRLF,
            Piece::HalfCrlf => return Step::Quiet,
        };
        if self.excess != Excess::None {
            return Step::Quiet;
        }
        if self.left.charge(bytes.len()) {
            return Step::Event(Event::Message(bytes));
        }
        self.excess = Excess::Unsaid;
        match piece {
            // Up to the last byte that fits, so that it does not matter how the bytes arrived.
            Piece::Text(text) if self.left.remaining() > 0 => {
                let fits = text.get(..self.left.remaining()).unwrap_or(text);
                Step::Event(Event::Message(fits))
            }
            // A CRLF is never cut in half.
            _ => Step::Quiet,
        }
    }
}

/// The one place that decides what ends a line, for commands, `DATA` and `BDAT` alike.
struct Lines {
    /// A CR has been taken, and only a LF may follow.
    cr: bool,
}

#[derive(Clone, Copy)]
enum Piece<'a> {
    /// At least one byte, and no CR or LF among them.
    Text(&'a [u8]),
    /// The CR of a CRLF, held back until its LF arrives.
    HalfCrlf,
    Crlf,
}

impl Lines {
    /// The next piece of `input`, which must not be empty.
    fn next<'a>(&mut self, input: &mut &'a [u8]) -> Result<Piece<'a>, Error> {
        match (self.cr, *input) {
            (true, [b'\n', rest @ ..]) => {
                self.cr = false;
                *input = rest;
                Ok(Piece::Crlf)
            }
            (true, _) => Err(Error::BareCr),
            (false, [b'\n', ..]) => Err(Error::BareLf),
            (false, [b'\r', rest @ ..]) => {
                self.cr = true;
                *input = rest;
                Ok(Piece::HalfCrlf)
            }
            (false, text) => {
                let ending = text.iter().position(|byte| matches!(byte, b'\r' | b'\n'));
                let end = ending.unwrap_or(text.len());
                let (run, rest) = text.split_at_checked(end).unwrap_or((text, &[]));
                *input = rest;
                Ok(Piece::Text(run))
            }
        }
    }
}
