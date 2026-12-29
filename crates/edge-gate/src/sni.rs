//! Reads the server name out of a TLS `ClientHello` (RFC 8446, sections 4.1.2 and 5.1; RFC 6066, section 3) and
//! nothing else of it. No I/O and no clock, and only the standard library: the fuzz crate includes this file.

/// The first byte of a record, and of a handshake message.
const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const RECORD_HEADER: usize = 5;
const MESSAGE_HEADER: usize = 4;
/// The longest fragment of a record (RFC 8446, section 5.1).
const LONGEST_FRAGMENT: usize = 1 << 14;
/// The number of the extension `server_name`, and of its name type `host_name`.
const SERVER_NAME: usize = 0;
const HOST_NAME: usize = 0;

/// What one `ClientHello` may cost (INV-5). It only ever shrinks, and a charge it cannot cover is refused.
/// A type of this crate's own: layering rule 2 (spec B4) lets the gate use no other.
pub struct Budget {
    bytes: usize,
    items: usize,
}

impl Budget {
    /// `bytes` counts the record headers too. `items` counts extensions and server names.
    pub const fn new(bytes: usize, items: usize) -> Self {
        Self { bytes, items }
    }

    fn charge(left: &mut usize, cost: usize) -> Result<(), Answer> {
        *left = left.checked_sub(cost).ok_or(Answer::OverBudget)?;
        Ok(())
    }
}

/// What the bytes received so far are. No `Debug` outside tests: a server name goes into no output.
#[derive(PartialEq, Eq)]
#[cfg_attr(test, derive(Debug, Clone))]
pub enum Answer {
    /// The start of a `ClientHello`. More bytes are needed.
    More,
    /// The server name, as the client wrote it.
    Name(Vec<u8>),
    /// A whole `ClientHello` without a server name.
    NoName,
    /// Not the start of a TLS `ClientHello`.
    NotTls,
    Malformed,
    OverBudget,
}

/// Looks at each byte once, however they arrive.
pub struct Reader {
    budget: Budget,
    /// How many of the received bytes have been looked at.
    seen: usize,
    /// How many bytes of the current record's header have been looked at.
    header: usize,
    /// The bytes that the current record still has to bring.
    fragment: usize,
    /// How many bytes of the message's header have been looked at.
    message_header: usize,
    /// The bytes that the message still has to bring after its header.
    message: usize,
}

impl Reader {
    pub const fn new(budget: Budget) -> Self {
        Self {
            budget,
            seen: 0,
            header: 0,
            fragment: 0,
            message_header: 0,
            message: 0,
        }
    }

    /// `received` is everything since the start of the connection. After an answer other than `More` the
    /// reader is finished and must not be asked again.
    pub fn read(&mut self, received: &[u8]) -> Answer {
        while let Some(&byte) = received.get(self.seen) {
            self.seen += 1;
            match self.step(byte) {
                Ok(false) => {}
                Ok(true) => {
                    let hello = message(received.get(..self.seen).unwrap_or_default());
                    return server_name(&hello, &mut self.budget).map_or_else(
                        |refusal| refusal,
                        |name| name.map_or(Answer::NoName, Answer::Name),
                    );
                }
                Err(refusal) => return refusal,
            }
        }
        Answer::More
    }

    /// Whether the message is complete with this byte.
    fn step(&mut self, byte: u8) -> Result<bool, Answer> {
        if self.header < RECORD_HEADER {
            self.record_header(byte)?;
            return Ok(false);
        }
        self.fragment -= 1;
        if self.message_header < MESSAGE_HEADER {
            self.message_byte(byte)?;
        } else {
            self.message -= 1;
        }
        if self.fragment == 0 {
            self.header = 0;
        }
        Ok(self.message_header == MESSAGE_HEADER && self.message == 0)
    }

    fn record_header(&mut self, byte: u8) -> Result<(), Answer> {
        let expected = match self.header {
            0 => byte == HANDSHAKE,
            // The minor version means nothing (RFC 8446, section 5.1; RFC 5246, appendix E.1).
            1 => byte == 3,
            _ => true,
        };
        if !expected {
            // Nothing may stand between the records of one message.
            let first = self.seen <= RECORD_HEADER;
            return Err(if first {
                Answer::NotTls
            } else {
                Answer::Malformed
            });
        }
        if self.header >= 3 {
            self.fragment = self.fragment << 8 | usize::from(byte);
        }
        self.header += 1;
        if self.header < RECORD_HEADER {
            return Ok(());
        }
        if self.fragment == 0 || self.fragment > LONGEST_FRAGMENT {
            return Err(Answer::Malformed);
        }
        Budget::charge(&mut self.budget.bytes, RECORD_HEADER + self.fragment)?;
        self.fits()
    }

    fn message_byte(&mut self, byte: u8) -> Result<(), Answer> {
        if self.message_header == 0 {
            if byte != CLIENT_HELLO {
                return Err(Answer::NotTls);
            }
        } else {
            self.message = self.message << 8 | usize::from(byte);
        }
        self.message_header += 1;
        self.fits()
    }

    /// Whether this record, which is paid for, can belong to a message that the budget covers.
    fn fits(&self) -> Result<(), Answer> {
        if self.message_header < MESSAGE_HEADER {
            return Ok(());
        }
        // The message ends where its last record ends (RFC 8446, section 5.1). What this record does not bring
        // needs one more at least.
        match self.message.checked_sub(self.fragment) {
            None => Err(Answer::Malformed),
            Some(rest) if rest > 0 && RECORD_HEADER + rest > self.budget.bytes => {
                Err(Answer::OverBudget)
            }
            Some(_) => Ok(()),
        }
    }
}

/// The body of the message in `records`, which are whole: without its header and theirs.
fn message(mut records: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(records.len());
    while let Some((&[_, _, _, high, low], rest)) = records.split_first_chunk() {
        let (fragment, rest) = rest
            .split_at_checked(usize::from(u16::from_be_bytes([high, low])))
            .unwrap_or_default();
        message.extend_from_slice(fragment);
        records = rest;
    }
    message.drain(..MESSAGE_HEADER.min(message.len()));
    message
}

/// A part of the message, read from the front. Whatever it does not hold is malformed.
struct Part<'a>(&'a [u8]);

impl<'a> Part<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], Answer> {
        let (taken, rest) = self.0.split_at_checked(count).ok_or(Answer::Malformed)?;
        self.0 = rest;
        Ok(taken)
    }

    /// A number of `width` bytes.
    fn number(&mut self, width: usize) -> Result<usize, Answer> {
        let bytes = self.take(width)?;
        Ok(bytes
            .iter()
            .fold(0, |number, &byte| number << 8 | usize::from(byte)))
    }

    /// A part behind its length of `width` bytes.
    fn part(&mut self, width: usize) -> Result<Part<'a>, Answer> {
        let length = self.number(width)?;
        self.take(length).map(Part)
    }
}

fn server_name(hello: &[u8], budget: &mut Budget) -> Result<Option<Vec<u8>>, Answer> {
    let mut hello = Part(hello);
    // The version and the random bytes.
    hello.take(2 + 32)?;
    let _session_id = hello.part(1)?;
    let _cipher_suites = hello.part(2)?;
    let _compression_methods = hello.part(1)?;
    if hello.0.is_empty() {
        // TLS 1.2 allows a ClientHello without extensions.
        return Ok(None);
    }
    let mut extensions = hello.part(2)?;
    if !hello.0.is_empty() {
        return Err(Answer::Malformed);
    }
    let mut seen = false;
    let mut name = None;
    while !extensions.0.is_empty() {
        Budget::charge(&mut budget.items, 1)?;
        let kind = extensions.number(2)?;
        let data = extensions.part(2)?;
        if kind == SERVER_NAME {
            if seen {
                return Err(Answer::Malformed);
            }
            seen = true;
            name = host_name(data, budget)?;
        }
    }
    Ok(name)
}

fn host_name(mut extension: Part<'_>, budget: &mut Budget) -> Result<Option<Vec<u8>>, Answer> {
    let mut names = extension.part(2)?;
    if names.0.is_empty() || !extension.0.is_empty() {
        return Err(Answer::Malformed);
    }
    let mut host = None;
    while !names.0.is_empty() {
        Budget::charge(&mut budget.items, 1)?;
        let kind = names.number(1)?;
        // Every type of name starts with a length of two bytes (RFC 6066, section 3).
        let name = names.part(2)?;
        if kind == HOST_NAME {
            if name.0.is_empty() || host.is_some() {
                return Err(Answer::Malformed);
            }
            host = Some(name.0.to_vec());
        }
    }
    Ok(host)
}

#[cfg(test)]
// Named, so that rustfmt finds it from the fuzz crate too.
#[path = "sni/tests.rs"]
mod tests;
