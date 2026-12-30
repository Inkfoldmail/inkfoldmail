//! The replies of another mail server, when this project is the SMTP client (RFC 5321 section 4.2).
//!
//! One [`ReplyReader`] reads one reply, a line at a time, so that no reply is ever held whole. The bytes
//! come from a stranger's server: the reader holds one line at most, takes no more bytes and lines than
//! its budgets, and does a fixed amount of work for each byte. It has no clock: how long to wait for
//! bytes, and what an ended connection means, is the caller's.

use core::fmt;

use crate::Budget;

/// The longest reply line, its CRLF included (RFC 5321 section 4.5.3.1.5).
pub const REPLY_LINE: usize = 512;

/// The room for a line without its CRLF.
pub(crate) const TEXT: usize = REPLY_LINE - 2;

/// Why the reader stopped. Every error is final: the connection is out of step and must be closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyError {
    /// A LF without a CR before it.
    BareLf,
    /// A CR without a LF after it.
    BareCr,
    /// A line of more than [`REPLY_LINE`] bytes.
    LineTooLong,
    /// The reply has more bytes or more lines than its budgets.
    OverBudget,
    /// A line that does not begin with a code from 200 to 599 and then a space, a hyphen or its end.
    BadCode,
    /// A line with another code than the line before it.
    MixedCodes,
    /// Bytes after the last line of the reply. They are still in the input.
    BytesBehind,
}

/// The enhanced status code at the start of a text (RFC 2034 and RFC 3463), such as `5.1.1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnhancedCode {
    /// 2, 4 or 5: the first digit of the reply code.
    pub class: u16,
    pub subject: u16,
    pub detail: u16,
}

/// One line of a reply. It does not implement `Debug`, because the text can hold an address (INV-7).
pub struct ReplyLine<'a> {
    /// From 200 to 599.
    pub code: u16,
    /// Never in a 3xx line. In a reply to `EHLO` or `HELO`, and in a greeting, it means nothing: the text
    /// there has no such code (RFC 2034 section 3).
    pub enhanced: Option<EnhancedCode>,
    /// What stands behind the code and its space or hyphen, the enhanced code included. Any byte but CR
    /// and LF can be in it.
    pub text: &'a [u8],
    /// Whether another line of the same reply follows.
    pub more: bool,
}

/// The reader of one reply. Make a new one for each command.
pub struct ReplyReader {
    state: State,
    line: LineBuffer,
    /// The code of the first line.
    code: Option<u16>,
    lines: Budget,
}

#[derive(Clone, Copy)]
enum State {
    Reading,
    Complete,
    Failed(ReplyError),
}

impl ReplyReader {
    /// `bytes` and `lines` are what the whole reply may have. The bytes include each CRLF.
    #[must_use]
    pub const fn new(bytes: Budget, lines: Budget) -> Self {
        Self {
            state: State::Reading,
            line: LineBuffer::new(bytes),
            code: None,
            lines,
        }
    }

    /// Takes the next line from the front of `input` and moves `input` past the bytes it used. `None`
    /// means that all of `input` was used: more is needed, unless the last line gave `more: false`.
    ///
    /// Behind the last line nothing is taken. Bytes there stay in `input`, and a call with them is
    /// [`ReplyError::BytesBehind`]. A caller that sent several commands at once does not make that call,
    /// and gives those bytes to the reader of the next reply.
    ///
    /// # Errors
    ///
    /// Any [`ReplyError`]. Each is final: every later call gives the same one and takes nothing.
    pub fn next<'a>(&'a mut self, input: &mut &[u8]) -> Result<Option<ReplyLine<'a>>, ReplyError> {
        match self.state {
            State::Failed(error) => return Err(error),
            State::Complete if input.is_empty() => return Ok(None),
            State::Complete => return self.fail(ReplyError::BytesBehind),
            State::Reading => {}
        }
        let length = loop {
            let [byte, rest @ ..] = *input else {
                return Ok(None);
            };
            match self.line.take(*byte) {
                Err(error) => return self.fail(error),
                Ok(end) => {
                    *input = rest;
                    if let Some(length) = end {
                        break length;
                    }
                }
            }
        };
        let line = self.line.text.get(..length).and_then(parse);
        let line = match line {
            _ if !self.lines.charge(1) => Err(ReplyError::OverBudget),
            None => Err(ReplyError::BadCode),
            Some(line) if *self.code.get_or_insert(line.code) != line.code => {
                Err(ReplyError::MixedCodes)
            }
            Some(line) => Ok(line),
        };
        self.state = match &line {
            Err(error) => State::Failed(*error),
            Ok(line) if line.more => State::Reading,
            Ok(_) => State::Complete,
        };
        line.map(Some)
    }

    fn fail<T>(&mut self, error: ReplyError) -> Result<T, ReplyError> {
        self.state = State::Failed(error);
        Err(error)
    }
}

/// The line being read. The fields are open to the proof in `proofs.rs`, which starts from any of them.
pub(crate) struct LineBuffer {
    pub(crate) text: [u8; TEXT],
    /// How much of `text` is filled.
    pub(crate) length: usize,
    /// A CR has been taken, and only a LF may follow.
    pub(crate) cr: bool,
    pub(crate) bytes: Budget,
}

impl LineBuffer {
    pub(crate) const fn new(bytes: Budget) -> Self {
        Self {
            text: [0; TEXT],
            length: 0,
            cr: false,
            bytes,
        }
    }

    /// Takes one byte, so that it cannot matter how they were cut. At the end of a line it gives the
    /// length of its text and starts the next line.
    pub(crate) fn take(&mut self, byte: u8) -> Result<Option<usize>, ReplyError> {
        if !self.bytes.charge(1) {
            return Err(ReplyError::OverBudget);
        }
        match (self.cr, byte) {
            (true, b'\n') => {
                self.cr = false;
                return Ok(Some(core::mem::take(&mut self.length)));
            }
            (true, _) => return Err(ReplyError::BareCr),
            (false, b'\n') => return Err(ReplyError::BareLf),
            (false, b'\r') => self.cr = true,
            (false, _) => {
                let free = self.text.get_mut(self.length);
                *free.ok_or(ReplyError::LineTooLong)? = byte;
                self.length += 1;
            }
        }
        Ok(None)
    }
}

/// A line without its CRLF.
fn parse(line: &[u8]) -> Option<ReplyLine<'_>> {
    let (digits, rest) = line.split_at_checked(3)?;
    let code = number(digits).filter(|code| (200..600).contains(code))?;
    let (more, text) = match rest {
        [] => (false, rest),
        [b' ', text @ ..] => (false, text),
        [b'-', text @ ..] => (true, text),
        _ => return None,
    };
    Some(ReplyLine {
        code,
        enhanced: enhanced(code, text),
        text,
        more,
    })
}

/// The first word of `text`, if it is a status code of RFC 3463 that agrees with `code` (RFC 2034
/// section 4).
fn enhanced(code: u16, text: &[u8]) -> Option<EnhancedCode> {
    let word = text.split(|byte| *byte == b' ').next()?;
    let mut parts = word.split(|byte| *byte == b'.').map(number);
    let enhanced = EnhancedCode {
        class: parts.next()??,
        subject: parts.next()??,
        detail: parts.next()??,
    };
    let agrees = enhanced.class == code / 100 && enhanced.class != 3;
    (agrees && parts.next().is_none()).then_some(enhanced)
}

/// One to three digits without a leading zero.
fn number(digits: &[u8]) -> Option<u16> {
    if matches!(digits, [] | [b'0', _, ..] | [_, _, _, _, ..]) {
        return None;
    }
    digits.iter().try_fold(0, |number: u16, digit| {
        let digit = digit.is_ascii_digit().then(|| digit - b'0')?;
        Some(number * 10 + u16::from(digit))
    })
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BareLf => "bare LF",
            Self::BareCr => "bare CR",
            Self::LineTooLong => "reply line too long",
            Self::OverBudget => "reply over its budget",
            Self::BadCode => "reply line without a valid code",
            Self::MixedCodes => "reply with different codes",
            Self::BytesBehind => "bytes behind the reply",
        })
    }
}

impl core::error::Error for ReplyError {}
