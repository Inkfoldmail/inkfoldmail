//! Every three small chunks, with every thing between them, against rules worked out from the bytes alone.

use inkfold_smtp_codec::Codec;

use crate::session::run_and;

#[derive(Clone, Copy)]
enum Between {
    Nothing,
    /// The session calls `reset_message`.
    Reset,
    Command(&'static str),
    EmptyChunk,
}

const BETWEEN: [Between; 5] = [
    Between::Nothing,
    Between::Reset,
    Between::Command("NOOP"),
    Between::Command("RSET"),
    Between::EmptyChunk,
];

/// The chunks, what stands after the first two, and whether the third is the last of its message.
struct Case<'a> {
    chunks: [&'a [u8]; 3],
    between: [Between; 2],
    last: bool,
}

impl Case<'_> {
    fn announce(&self, at: usize) -> String {
        let last = if self.last && at == 2 { " LAST" } else { "" };
        format!("BDAT {}{last}", self.chunks[at].len())
    }

    /// What the client sends. A new flight starts where the session resets.
    fn flights(&self) -> Vec<Vec<u8>> {
        let mut flights = Vec::new();
        let mut flight = Vec::new();
        for (at, chunk) in self.chunks.iter().enumerate() {
            flight.extend_from_slice(format!("{}\r\n", self.announce(at)).as_bytes());
            flight.extend_from_slice(chunk);
            match self.between.get(at) {
                Some(Between::Command(command)) => {
                    flight.extend_from_slice(format!("{command}\r\n").as_bytes());
                }
                Some(Between::EmptyChunk) => flight.extend_from_slice(b"BDAT 0\r\n"),
                Some(Between::Reset) => flights.push(core::mem::take(&mut flight)),
                Some(Between::Nothing) | None => {}
            }
        }
        flights.push(flight);
        flights
    }

    /// A CR needs its LF as the next byte of any chunk. Until then no other command may come, and no
    /// message may end.
    fn expected(&self) -> Vec<String> {
        let mut log = Vec::new();
        let mut cr = false;
        for (at, chunk) in self.chunks.iter().enumerate() {
            let last = self.last && at == 2;
            log.push(self.announce(at));
            let mut text = Vec::new();
            let mut error = None;
            for byte in *chunk {
                match (cr, byte) {
                    (true, b'\n') => text.extend_from_slice(b"\r\n"),
                    (true, _) => error = Some("error: BareCr"),
                    (false, b'\n') => error = Some("error: BareLf"),
                    (false, b'\r') => {}
                    (false, _) => text.push(*byte),
                }
                if error.is_some() {
                    break;
                }
                cr = *byte == b'\r';
            }
            if !text.is_empty() {
                log.push(format!("message {}", text.escape_ascii()));
            }
            let end = if last {
                "end of last chunk"
            } else {
                "end of chunk"
            };
            let error = error.or((last && cr).then_some("error: BareCr"));
            log.push(error.unwrap_or(end).into());
            if error.is_some() {
                return log;
            }
            match self.between.get(at) {
                Some(Between::Command(_)) if cr => {
                    log.push("error: BareCr".into());
                    return log;
                }
                Some(Between::Command(command)) => log.push((*command).into()),
                Some(Between::EmptyChunk) => log.extend(["BDAT 0".into(), "end of chunk".into()]),
                Some(Between::Nothing | Between::Reset) | None => {}
            }
        }
        log
    }

    fn check(&self) {
        let flights = self.flights();
        let flights: Vec<&[u8]> = flights.iter().map(Vec::as_slice).collect();
        let expected = self.expected();
        for size in [1, 2, 3, 5, 7, usize::MAX] {
            let log = run_and(1 << 20, &flights, &[size], Codec::reset_message);
            let input = flights.concat();
            assert_eq!(
                log,
                expected,
                "{} in pieces of {size}",
                input.escape_ascii()
            );
        }
    }
}

#[test]
fn no_bare_ending_hides_between_three_chunks() {
    let mut contents: Vec<Vec<u8>> = vec![vec![]];
    for a in *b"\r\na" {
        contents.push(vec![a]);
        contents.extend(b"\r\na".map(|b| vec![a, b]));
    }
    let mut cases = 0;
    for first in &contents {
        for second in &contents {
            for third in &contents {
                for one in BETWEEN {
                    for two in BETWEEN {
                        for last in [false, true] {
                            Case {
                                chunks: [first, second, third],
                                between: [one, two],
                                last,
                            }
                            .check();
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 13 * 13 * 13 * 5 * 5 * 2);
}
