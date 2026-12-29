//! What a command may do now (SCR-029, rows 11, 13 and 28 to 30, and rules 5 and 6). No I/O, no clock.

use inkfold_smtp_codec::Command;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub hello: Hello,
    pub tls: bool,
    pub transaction: Transaction,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Hello {
    #[default]
    None,
    /// No extension is in force.
    Helo,
    Ehlo,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Transaction {
    #[default]
    None,
    /// `MAIL` was accepted, and no recipient yet.
    Mail,
    Rcpt,
    /// At least one `BDAT` was accepted, and the last one is still to come.
    Chunks,
    /// A chunk that was not the last was refused, or `DATA` after a chunk. `RSET`, `EHLO`, `HELO` or a last
    /// chunk, itself refused, gets out of it.
    Failed,
}

/// Each with the state that follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The command is in its place. The state holds once the command succeeds; until then the old one does.
    Go(State),
    /// The command is out of order.
    Refuse(State),
}

pub fn decide(state: State, command: &Command<'_>) -> Decision {
    use Decision::{Go, Refuse};
    let to = |transaction| State {
        transaction,
        ..state
    };
    let greeted = |hello| State {
        hello,
        ..to(Transaction::None)
    };
    match (command, state.transaction) {
        (Command::Ehlo(_), _) => Go(greeted(Hello::Ehlo)),
        (Command::Helo(_), _) => Go(greeted(Hello::Helo)),
        // After `DATA` or a last chunk, the message that follows is all that is left of the transaction.
        (Command::Rset, _) | (Command::Data, Transaction::Rcpt) => Go(to(Transaction::None)),
        (
            Command::Noop
            | Command::Quit
            | Command::Vrfy
            | Command::Expn
            | Command::Malformed
            | Command::Unknown,
            _,
        ) => Go(state),
        (Command::StartTls, Transaction::None) if state.hello == Hello::Ehlo && !state.tls => {
            Go(State {
                tls: true,
                ..State::default()
            })
        }
        (Command::Mail(_), Transaction::None) if state.hello != Hello::None => {
            Go(to(Transaction::Mail))
        }
        (Command::Rcpt(_), Transaction::Mail | Transaction::Rcpt) => Go(to(Transaction::Rcpt)),
        (Command::Bdat { last, .. }, Transaction::Rcpt | Transaction::Chunks)
            if state.hello == Hello::Ehlo =>
        {
            Go(to(if *last {
                Transaction::None
            } else {
                Transaction::Chunks
            }))
        }
        (Command::Bdat { last: true, .. }, _) => Refuse(to(Transaction::None)),
        (Command::Bdat { .. }, Transaction::None) => Refuse(state),
        (Command::Bdat { .. }, _) | (Command::Data, Transaction::Chunks) => {
            Refuse(to(Transaction::Failed))
        }
        _ => Refuse(state),
    }
}

#[cfg(test)]
mod tests {
    use inkfold_smtp_codec::{Budget, Codec, Event};

    use super::*;

    const COMMANDS: [&str; 15] = [
        "EHLO a",
        "HELO a",
        "STARTTLS",
        "MAIL FROM:<a@b>",
        "RCPT TO:<a@b>",
        "DATA",
        "BDAT 1",
        "BDAT 1 LAST",
        "RSET",
        "NOOP",
        "QUIT",
        "VRFY a",
        "EXPN a",
        "RSET a",
        "HELP",
    ];

    // A cell is what the command gives: `=` go and stay, `x` refuse and stay, `F` refuse and fail the
    // transaction, `f` refuse and end it, `S` STARTTLS begins, or go to: `E` after EHLO, `H` after HELO, `0` no transaction,
    // `M` after MAIL, `R` with a recipient, `C` in chunks.
    //                                        EHLO     TLS   RCPT     BDAT     RSET     QUIT     EXPN     HELP
    //                                           HELO     MAIL  DATA     LAST     NOOP     VRFY   malformed
    #[rustfmt::skip]
    const TABLE: [(Hello, Transaction, &str); 11] = [
        (Hello::None, Transaction::None,     "E H x x x x x f 0 = = = = = ="),
        (Hello::Ehlo, Transaction::None,     "E H S M x x x f 0 = = = = = ="),
        (Hello::Ehlo, Transaction::Mail,     "E H x x R x F f 0 = = = = = ="),
        (Hello::Ehlo, Transaction::Rcpt,     "E H x x R 0 C 0 0 = = = = = ="),
        (Hello::Ehlo, Transaction::Chunks,   "E H x x x F C 0 0 = = = = = ="),
        (Hello::Ehlo, Transaction::Failed,   "E H x x x x F f 0 = = = = = ="),
        (Hello::Helo, Transaction::None,     "E H x M x x x f 0 = = = = = ="),
        (Hello::Helo, Transaction::Mail,     "E H x x R x F f 0 = = = = = ="),
        (Hello::Helo, Transaction::Rcpt,     "E H x x R 0 F f 0 = = = = = ="),
        (Hello::Helo, Transaction::Failed,   "E H x x x x F f 0 = = = = = ="),
        (Hello::None, Transaction::Failed,   "E H x x x x F f 0 = = = = = ="),
    ];

    fn decided(state: State, line: &str) -> Decision {
        let mut codec = Codec::new(Budget::new(0));
        let line = format!("{line}\r\n");
        match codec.next(&mut line.as_bytes()) {
            Ok(Some(Event::Command(command))) => decide(state, &command),
            _ => panic!("{line} is not a command"),
        }
    }

    #[test]
    fn every_command_in_every_state() {
        for (hello, transaction, cells) in TABLE {
            for tls in [false, true] {
                let state = State {
                    hello,
                    tls,
                    transaction,
                };
                let to = |hello, transaction| {
                    Decision::Go(State {
                        hello,
                        tls,
                        transaction,
                    })
                };
                let cells: Vec<_> = cells.split(' ').collect();
                assert_eq!(cells.len(), COMMANDS.len());
                for (line, cell) in COMMANDS.into_iter().zip(cells) {
                    let expected = match cell {
                        "S" if tls => Decision::Refuse(state),
                        "S" => Decision::Go(State {
                            hello: Hello::None,
                            tls: true,
                            transaction: Transaction::None,
                        }),
                        "=" => Decision::Go(state),
                        "x" => Decision::Refuse(state),
                        "F" => Decision::Refuse(State {
                            transaction: Transaction::Failed,
                            ..state
                        }),
                        "f" => Decision::Refuse(State {
                            transaction: Transaction::None,
                            ..state
                        }),
                        "E" => to(Hello::Ehlo, Transaction::None),
                        "H" => to(Hello::Helo, Transaction::None),
                        "0" => to(hello, Transaction::None),
                        "M" => to(hello, Transaction::Mail),
                        "R" => to(hello, Transaction::Rcpt),
                        "C" => to(hello, Transaction::Chunks),
                        _ => panic!("no such cell: {cell}"),
                    };
                    assert_eq!(decided(state, line), expected, "{line} in {state:?}");
                }
            }
        }
    }
}
