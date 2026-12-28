use core::fmt;

/// Why the framer stopped. Every error is final: the bytes after it cannot be trusted to mean what they
/// seem to, so the session replies, disconnects and drops the codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A LF without a CR before it.
    BareLf,
    /// A CR without a LF after it.
    BareCr,
    /// A command line of more than [`COMMAND_LINE`](crate::COMMAND_LINE) bytes.
    LineTooLong,
    /// A `BDAT` that does not say how many bytes follow, so nobody can tell where they end.
    BadChunkSize,
    /// A message larger than its budget, or a `BDAT` that announces one.
    OverBudget,
    /// Bytes that the client sent after `DATA` or `STARTTLS` without waiting for the reply.
    EarlyBytes,
    /// The session answered a `DATA` or `STARTTLS` that is not open. A bug in the session.
    NothingToAnswer,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BareLf => "bare LF",
            Self::BareCr => "bare CR",
            Self::LineTooLong => "command line too long",
            Self::BadChunkSize => "BDAT without a valid size",
            Self::OverBudget => "message over its budget",
            Self::EarlyBytes => "bytes sent before the reply",
            Self::NothingToAnswer => "no DATA or STARTTLS is open",
        })
    }
}

impl core::error::Error for Error {}
