//! Every reply that the session can send: the table of SCR-029, whose row numbers stand beside each.

/// A constant text. The one thing added to it is the edge's own name, never a byte of the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    text: &'static str,
    named: bool,
}

const fn plain(text: &'static str) -> Reply {
    Reply { text, named: false }
}

/// With the edge's name behind the text.
const fn named(text: &'static str) -> Reply {
    Reply { text, named: true }
}

pub const GREETING: Reply = named("220"); // 1
pub const TOO_MANY_SESSIONS: Reply = named("421 4.3.2"); // 2
pub const HELO: Reply = named("250"); // 4
pub const DONE: Reply = plain("250 2.0.0"); // 5, 6 and 31
pub const BYE: Reply = named("221 2.0.0"); // 7
pub const NOT_VERIFIED: Reply = plain("252 2.5.0"); // 8
pub const UNKNOWN_COMMAND: Reply = plain("500 5.5.2"); // 9
pub const MALFORMED: Reply = plain("501 5.5.4"); // 10
pub const OUT_OF_ORDER: Reply = plain("503 5.5.1"); // 11, 13 and 28 to 30
pub const READY_FOR_TLS: Reply = plain("220 Ready to start TLS"); // 12
pub const NO_TLS_NOW: Reply = plain("454 4.7.0"); // 14
pub const SENDER_OK: Reply = plain("250 2.1.0"); // 16
pub const RECIPIENT_OK: Reply = plain("250 2.1.5"); // 17
pub const BAD_RECIPIENT: Reply = plain("501 5.1.3"); // 19
pub const BAD_SENDER: Reply = plain("501 5.1.7"); // 19
pub const NO_SUCH_RECIPIENT: Reply = plain("550 5.1.1"); // 20
pub const NO_KEY: Reply = plain("451 4.7.0"); // 21
pub const TOO_MANY_RECIPIENTS: Reply = plain("452 4.5.3"); // 22
pub const UNKNOWN_PARAMETER: Reply = plain("555 5.5.4"); // 23
pub const BAD_PARAMETER: Reply = plain("501 5.5.4"); // 24
pub const TOO_LARGE: Reply = plain("552 5.3.4"); // 25, 33 and 35
pub const TOO_MANY_MESSAGES: Reply = named("421 4.3.2"); // 26
pub const GO_AHEAD: Reply = plain("354 Start mail input"); // 27
pub const STORED: Reply = plain("250 2.6.0"); // 32
pub const NO_ROOM: Reply = plain("452 4.3.1"); // 34
pub const REFUSED_CONTENT: Reply = plain("554 5.6.0"); // SCR-107, R8
pub const REFUSED_BY_POLICY: Reply = plain("550 5.7.1"); // SCR-107, R8
pub const FAILED: Reply = plain("451 4.3.0"); // SCR-107, R8
pub const EMPTY_MESSAGE: Reply = plain("554 5.6.0 message is empty"); // SCR-107, R8
pub const TOO_MUCH_DROPPED: Reply = named("421 4.3.0"); // 35
pub const BARE_ENDING: Reply = plain("554 5.5.2"); // 36
pub const EARLY_BYTES: Reply = plain("554 5.5.1"); // 37
pub const BAD_CHUNK_SIZE: Reply = plain("501 5.5.4"); // 38
pub const LINE_TOO_LONG: Reply = plain("500 5.5.2"); // 39
pub const TIMED_OUT: Reply = named("421 4.4.2"); // 40
pub const DEFECT: Reply = named("421 4.3.0"); // 41

impl Reply {
    /// Adds the reply to `out`, its CRLF included.
    pub fn write(self, name: &str, out: &mut Vec<u8>) {
        out.extend_from_slice(self.text.as_bytes());
        if self.named {
            out.push(b' ');
            out.extend_from_slice(name.as_bytes());
        }
        out.extend_from_slice(b"\r\n");
    }
}

/// The reply to `EHLO`, row 3. `STARTTLS` is there only before TLS and `REQUIRETLS` only after (rule 14).
pub fn write_ehlo(name: &str, tls: bool, out: &mut Vec<u8>) {
    let last = if tls { "REQUIRETLS" } else { "STARTTLS" };
    for line in [
        name,
        "PIPELINING",
        "SIZE 52428800",
        "8BITMIME",
        "SMTPUTF8",
        "ENHANCEDSTATUSCODES",
        "CHUNKING",
    ] {
        out.extend_from_slice(b"250-");
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"250 ");
    out.extend_from_slice(last.as_bytes());
    out.extend_from_slice(b"\r\n");
}
