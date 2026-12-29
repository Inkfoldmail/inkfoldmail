//! A session that accepts every `DATA` and `STARTTLS` and writes down each event as a line of text.

use inkfold_smtp_codec::{Budget, Codec, Command, Envelope, Event};

/// Feeds each flight, cut into pieces of these sizes, over and over. A flight is what the client sends
/// without waiting for a reply. Runs of message bytes are joined, because where they are cut depends on
/// how the bytes arrived. The first error ends the session. More events than the bytes can account for are
/// a bug of the framer, and would otherwise never end.
pub fn run(budget: usize, flights: &[&[u8]], sizes: &[usize]) -> Vec<String> {
    run_and(budget, flights, sizes, |_| {})
}

/// The same, and what the session does with the codec after each flight.
pub fn run_and(
    budget: usize,
    flights: &[&[u8]],
    sizes: &[usize],
    after_flight: fn(&mut Codec),
) -> Vec<String> {
    let mut codec = Codec::new(Budget::new(budget));
    let mut log = Log::default();
    let mut sizes = sizes.iter().copied().cycle();
    let bytes: usize = flights.iter().map(|flight| flight.len()).sum();
    let mut events_left = 2 * bytes + 2;
    for flight in flights {
        let mut rest = *flight;
        // At least once, also for an empty flight.
        loop {
            let size = sizes
                .next()
                .unwrap_or(rest.len())
                .clamp(1, rest.len().max(1));
            let (mut piece, after) = rest.split_at(size.min(rest.len()));
            loop {
                let gate = match codec.next(&mut piece) {
                    Ok(None) => break,
                    Ok(Some(event)) => {
                        assert!(events_left > 0, "events without end");
                        events_left -= 1;
                        let gate =
                            matches!(event, Event::Command(Command::Data | Command::StartTls));
                        log.event(&event);
                        gate
                    }
                    Err(error) => return log.error(error),
                };
                let unread = &rest[size - piece.len()..];
                if gate && let Err(error) = codec.accept(unread) {
                    return log.error(error);
                }
            }
            assert!(
                piece.is_empty(),
                "the framer asked for more and left bytes unread"
            );
            rest = after;
            if rest.is_empty() {
                break;
            }
        }
        after_flight(&mut codec);
    }
    log.lines()
}

/// The same with a large budget and nothing cut.
pub fn whole(flights: &[&[u8]]) -> Vec<String> {
    run(1 << 20, flights, &[])
}

#[derive(Default)]
struct Log {
    lines: Vec<String>,
    message: Vec<u8>,
}

impl Log {
    fn event(&mut self, event: &Event) {
        let line = match event {
            Event::Message(bytes) => {
                assert!(!bytes.is_empty(), "an empty piece of message");
                return self.message.extend_from_slice(bytes);
            }
            Event::Command(command) => describe(command),
            Event::OverBudget => "over budget".into(),
            Event::EndOfData => "end of data".into(),
            Event::EndOfChunk { last: false } => "end of chunk".into(),
            Event::EndOfChunk { last: true } => "end of last chunk".into(),
        };
        self.push(line);
    }

    fn error(mut self, error: inkfold_smtp_codec::Error) -> Vec<String> {
        self.push(format!("error: {error:?}"));
        self.lines
    }

    fn lines(mut self) -> Vec<String> {
        self.flush();
        self.lines
    }

    fn push(&mut self, line: String) {
        self.flush();
        self.lines.push(line);
    }

    fn flush(&mut self) {
        if !self.message.is_empty() {
            self.lines
                .push(format!("message {}", self.message.escape_ascii()));
            self.message.clear();
        }
    }
}

fn describe(command: &Command) -> String {
    match command {
        Command::Ehlo(domain) => format!("EHLO {}", domain.escape_ascii()),
        Command::Helo(domain) => format!("HELO {}", domain.escape_ascii()),
        Command::StartTls => "STARTTLS".into(),
        Command::Mail(envelope) => format!("MAIL {}", path(envelope)),
        Command::Rcpt(envelope) => format!("RCPT {}", path(envelope)),
        Command::Data => "DATA".into(),
        Command::Bdat { size, last: false } => format!("BDAT {size}"),
        Command::Bdat { size, last: true } => format!("BDAT {size} LAST"),
        Command::Rset => "RSET".into(),
        Command::Noop => "NOOP".into(),
        Command::Quit => "QUIT".into(),
        Command::Vrfy => "VRFY".into(),
        Command::Expn => "EXPN".into(),
        Command::Malformed => "malformed".into(),
        Command::Unknown => "unknown".into(),
    }
}

fn path(envelope: &Envelope) -> String {
    let route = if envelope.has_source_route() {
        "route "
    } else {
        ""
    };
    let mut text = format!("{route}[{}]", envelope.path.escape_ascii());
    for parameter in envelope.parameters() {
        text.push(' ');
        text.extend(parameter.key.escape_ascii().map(char::from));
        if let Some(value) = parameter.value {
            text.push('=');
            text.extend(value.escape_ascii().map(char::from));
        }
    }
    text
}
