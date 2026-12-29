use crate::Error;

/// A command line. The verb is matched without regard to case; a slice is what the client sent.
pub enum Command<'a> {
    /// What stands after the space, not checked further.
    Ehlo(&'a [u8]),
    /// As for `EHLO`.
    Helo(&'a [u8]),
    StartTls,
    Mail(Envelope<'a>),
    Rcpt(Envelope<'a>),
    Data,
    /// The next `size` bytes are the chunk, also when the session refuses it.
    Bdat {
        size: usize,
        last: bool,
    },
    Rset,
    Noop,
    Quit,
    /// Recognised to be refused.
    Vrfy,
    /// Recognised to be refused.
    Expn,
    /// A known verb with arguments that its syntax does not allow.
    Malformed,
    Unknown,
}

/// The argument of `MAIL FROM` or `RCPT TO`.
pub struct Envelope<'a> {
    /// The bytes between `<` and `>`, not parsed and not checked. Empty for `<>`.
    pub path: &'a [u8],
    pub(crate) parameters: &'a [u8],
}

/// An ESMTP parameter. Its syntax is checked, its meaning is not.
pub struct Parameter<'a> {
    pub key: &'a [u8],
    pub value: Option<&'a [u8]>,
}

impl<'a> Envelope<'a> {
    /// Whether the path starts with a source route, as in `<@a,@b:user@c>`, which is refused
    /// (Appendix A).
    #[must_use]
    pub fn has_source_route(&self) -> bool {
        self.path.starts_with(b"@")
    }

    pub fn parameters(&self) -> impl Iterator<Item = Parameter<'a>> + use<'a> {
        // `envelope` has checked each of them, so only the empty piece of an empty list is left out.
        self.parameters
            .split(|byte| *byte == b' ')
            .filter_map(parameter)
    }
}

/// Reads a line without its CRLF. An error means that the bytes after the line cannot be understood.
pub fn parse(mut line: &[u8]) -> Result<Command<'_>, Error> {
    while let [rest @ .., b' ' | b'\t'] = line {
        line = rest;
    }
    // A laxer reader would take ` BDAT 5`, `BDAT5` or `BDATA 5` for a chunk, and commands for its bytes.
    let mut text = line;
    while let [0..=b' ' | 0x7f.., rest @ ..] = text {
        text = rest;
    }
    if let Some((verb, rest)) = text.split_at_checked(4)
        && verb.eq_ignore_ascii_case(b"BDAT")
        && (text.len() < line.len() || !matches!(rest, [] | [b' ', ..]))
    {
        return Err(Error::BadChunkSize);
    }
    let (verb, argument) = split_once(line, b' ');
    // As long as the longest verb, STARTTLS.
    let mut name = [0; 8];
    let Some(name) = name.get_mut(..verb.len()) else {
        return Ok(Command::Unknown);
    };
    name.copy_from_slice(verb);
    name.make_ascii_uppercase();
    Ok(match (&*name, argument) {
        (b"EHLO", Some(domain)) => Command::Ehlo(domain),
        (b"HELO", Some(domain)) => Command::Helo(domain),
        (b"STARTTLS", None) => Command::StartTls,
        (b"MAIL", Some(argument)) => {
            envelope(argument, b"FROM:").map_or(Command::Malformed, Command::Mail)
        }
        (b"RCPT", Some(argument)) => {
            envelope(argument, b"TO:").map_or(Command::Malformed, Command::Rcpt)
        }
        (b"DATA", None) => Command::Data,
        (b"BDAT", argument) => return chunk(argument.unwrap_or_default()),
        (b"RSET", None) => Command::Rset,
        (b"NOOP", _) => Command::Noop,
        (b"QUIT", None) => Command::Quit,
        (b"VRFY", _) => Command::Vrfy,
        (b"EXPN", _) => Command::Expn,
        (b"EHLO" | b"HELO" | b"STARTTLS" | b"MAIL" | b"RCPT" | b"DATA" | b"RSET" | b"QUIT", _) => {
            Command::Malformed
        }
        _ => Command::Unknown,
    })
}

/// What stands before the first `separator`, and what stands after it if there is one.
fn split_once(bytes: &[u8], separator: u8) -> (&[u8], Option<&[u8]>) {
    let mut parts = bytes.splitn(2, |byte| *byte == separator);
    (parts.next().unwrap_or_default(), parts.next())
}

/// `FROM:<path>`, or `TO:<path>`, and the parameters. No space is allowed around the colon
/// (RFC 5321 section 3.3).
fn envelope<'a>(argument: &'a [u8], keyword: &[u8]) -> Option<Envelope<'a>> {
    let (start, rest) = argument.split_at_checked(keyword.len())?;
    let rest = rest
        .strip_prefix(b"<")
        .filter(|_| start.eq_ignore_ascii_case(keyword))?;
    let (path, rest) = rest.split_at_checked(path_length(rest)?)?;
    let parameters = match rest {
        [b'>'] => &[],
        [b'>', b' ', parameters @ ..]
            if parameters
                .split(|byte| *byte == b' ')
                .all(|piece| parameter(piece).is_some()) =>
        {
            parameters
        }
        _ => return None,
    };
    Some(Envelope { path, parameters })
}

/// Where the first `>` stands that is not inside a quoted string.
fn path_length(bytes: &[u8]) -> Option<usize> {
    let mut quoted = false;
    let mut escaped = false;
    bytes.iter().position(|byte| {
        let literal = core::mem::take(&mut escaped);
        match byte {
            _ if literal => {}
            b'\\' => escaped = quoted,
            b'"' => quoted = !quoted,
            b'>' => return !quoted,
            _ => {}
        }
        false
    })
}

/// `esmtp-param` of RFC 5321 section 4.1.2, with the UTF-8 values of RFC 6531 section 3.3.
fn parameter(piece: &[u8]) -> Option<Parameter<'_>> {
    let (key, value) = split_once(piece, b'=');
    let key_ok = key.first().is_some_and(u8::is_ascii_alphanumeric)
        && key
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-');
    let value_ok = value.is_none_or(|value| {
        let allowed = |byte: &u8| *byte != b'=' && (byte.is_ascii_graphic() || !byte.is_ascii());
        !value.is_empty() && value.iter().all(allowed)
    });
    (key_ok && value_ok).then_some(Parameter { key, value })
}

/// `<size> [LAST]` of `BDAT` (RFC 3030).
fn chunk(argument: &[u8]) -> Result<Command<'_>, Error> {
    let (digits, last) = split_once(argument, b' ');
    let last_ok = last.is_none_or(|word| word.eq_ignore_ascii_case(b"LAST"));
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) || !last_ok {
        return Err(Error::BadChunkSize);
    }
    let size = digits.iter().try_fold(0_usize, |size, digit| {
        size.checked_mul(10)?.checked_add(usize::from(digit - b'0'))
    });
    // A chunk too large to count could not be followed to its end.
    let size = size.ok_or(Error::BadChunkSize)?;
    Ok(Command::Bdat {
        size,
        last: last.is_some(),
    })
}
