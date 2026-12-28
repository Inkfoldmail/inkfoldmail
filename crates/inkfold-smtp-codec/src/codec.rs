use crate::{Budget, Command, Error, command};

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
    command_limit: Budget,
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
#[derive(Clone, Copy)]
enum Position {
    Start,
    /// After a dot at the start.
    Dot,
    /// After a dot at the start and a CR.
    DotCr,
    Text,
}

/// What one step came to, before a command line is parsed.
enum Step<'a> {
    /// The first bytes of `line` are a complete command line, without its CRLF.
    Line(usize),
    Event(Event<'a>),
}

impl Codec {
    /// `message` is what one message may hold, the chunks of a `BDAT` message taken together.
    #[must_use]
    pub const fn new(message: Budget) -> Self {
        Self::with_command_limit(Budget::new(COMMAND_LINE), message)
    }

    const fn with_command_limit(command_limit: Budget, message: Budget) -> Self {
        Self {
            state: State::Command,
            line: [0; COMMAND_LINE],
            length: 0,
            command: Lines { cr: false },
            command_limit,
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
        let length = match self.step(input) {
            Ok(Some(Step::Line(length))) => length,
            Ok(Some(Step::Event(event))) => return Ok(Some(event)),
            Ok(None) => return Ok(None),
            Err(error) => return self.fail(error),
        };
        let line = self.line.get(..length).unwrap_or_default();
        let command = command::parse(line);
        match command {
            Ok(Command::Data) => self.state = State::AfterData,
            Ok(Command::StartTls) => self.state = State::AfterStartTls,
            Ok(Command::Bdat { size, last }) => {
                self.message.begin(size);
                self.state = State::Chunk { left: size, last };
            }
            Ok(Command::Rset) => self.message.reset(),
            Ok(_) => {}
            Err(error) => self.state = State::Failed(error),
        }
        command.map(|command| Some(Event::Command(command)))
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
    /// for another reason, such as a second `EHLO`.
    pub fn reset_message(&mut self) {
        self.message.reset();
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

    fn step<'a>(&mut self, input: &mut &'a [u8]) -> Result<Option<Step<'a>>, Error> {
        loop {
            let event = match self.state {
                State::Failed(error) => return Err(error),
                _ if self.message.excess == Excess::Unsaid => {
                    self.message.excess = Excess::Said;
                    Event::OverBudget
                }
                State::Command => return self.command_line(input),
                State::AfterData | State::AfterStartTls if input.is_empty() => return Ok(None),
                State::AfterData | State::AfterStartTls => return Err(Error::EarlyBytes),
                State::Chunk { left: 0, last } => {
                    if last {
                        if self.message.lines.cr {
                            return Err(Error::BareCr);
                        }
                        self.message.reset();
                    }
                    self.state = State::Command;
                    Event::EndOfChunk { last }
                }
                State::Chunk { .. } | State::Data(_) if input.is_empty() => return Ok(None),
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
                    match piece.and_then(|piece| self.message.fit(piece)) {
                        Some(piece) => Event::Message(piece),
                        None => continue,
                    }
                }
                State::Data(position) => match (position, *input) {
                    (Position::Start, [b'.', rest @ ..]) => {
                        *input = rest;
                        self.state = State::Data(Position::Dot);
                        continue;
                    }
                    (Position::Dot, [b'\r', rest @ ..]) => {
                        *input = rest;
                        self.state = State::Data(Position::DotCr);
                        continue;
                    }
                    (Position::DotCr, [b'\n', rest @ ..]) => {
                        *input = rest;
                        self.message.reset();
                        self.state = State::Command;
                        Event::EndOfData
                    }
                    (Position::DotCr, _) => return Err(Error::BareCr),
                    (Position::Start | Position::Dot | Position::Text, _) => {
                        let piece = self.message.lines.next(input)?;
                        let ended = piece == Some(CRLF);
                        self.state = State::Data(if ended {
                            Position::Start
                        } else {
                            Position::Text
                        });
                        match piece.and_then(|piece| self.message.fit(piece)) {
                            Some(piece) => Event::Message(piece),
                            None => continue,
                        }
                    }
                },
            };
            return Ok(Some(Step::Event(event)));
        }
    }

    /// Collects a command line, because it may arrive in pieces.
    fn command_line<'a>(&mut self, input: &mut &'a [u8]) -> Result<Option<Step<'a>>, Error> {
        while let Some(piece) = self.command.next(input)? {
            let end = self.length + piece.len();
            if end > self.command_limit.remaining() {
                return Err(Error::LineTooLong);
            }
            if piece == CRLF {
                return Ok(Some(Step::Line(core::mem::take(&mut self.length))));
            }
            let free = self
                .line
                .get_mut(self.length..end)
                .ok_or(Error::LineTooLong)?;
            free.copy_from_slice(piece);
            self.length = end;
        }
        Ok(None)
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

    fn reset(&mut self) {
        *self = Self::new(self.limit.clone());
    }

    /// `DATA`, or a chunk of `size` bytes, begins. If the budget cannot cover the chunk, or did not cover
    /// what came before it, none of it is handed out.
    fn begin(&mut self, size: usize) {
        if size > self.left.remaining() || self.excess != Excess::None {
            self.excess = Excess::Unsaid;
        }
    }

    /// As much of `piece` as the budget covers and the session still wants.
    fn fit<'a>(&mut self, piece: &'a [u8]) -> Option<&'a [u8]> {
        if self.excess != Excess::None {
            return None;
        }
        if self.left.charge(piece.len()) {
            return Some(piece);
        }
        self.excess = Excess::Unsaid;
        // Up to the last byte that fits, so that it does not matter how the bytes arrived. A CRLF is
        // never cut in half.
        let end = if piece == CRLF {
            0
        } else {
            self.left.remaining()
        };
        piece.get(..end).filter(|piece| !piece.is_empty())
    }
}

/// The one place that decides what ends a line, for commands, `DATA` and `BDAT` alike.
struct Lines {
    /// A CR has been taken, and only a LF may follow.
    cr: bool,
}

impl Lines {
    /// The next piece: a run without CR or LF, or one CRLF. A CR at the end of `input` is taken but not
    /// handed out until its LF arrives.
    fn next<'a>(&mut self, input: &mut &'a [u8]) -> Result<Option<&'a [u8]>, Error> {
        if let [b'\r', rest @ ..] = *input
            && !self.cr
        {
            self.cr = true;
            *input = rest;
        }
        match *input {
            [] => Ok(None),
            [b'\n', rest @ ..] if self.cr => {
                self.cr = false;
                *input = rest;
                Ok(Some(CRLF))
            }
            _ if self.cr => Err(Error::BareCr),
            [b'\n', ..] => Err(Error::BareLf),
            text => {
                let ending = text.iter().position(|byte| matches!(byte, b'\r' | b'\n'));
                let (run, rest) = text
                    .split_at_checked(ending.unwrap_or(text.len()))
                    .unwrap_or((text, &[]));
                *input = rest;
                Ok(Some(run))
            }
        }
    }
}
