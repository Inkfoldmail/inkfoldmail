//! What holds for any order of commands and any way to cut them.

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;

use super::fakes::{Flight, Run, Seen, World, body, flight, run_with};
use crate::ports::Outcome;

/// Commands and the replies they are owed. `DATA` gets its content if it is told to go ahead.
const COMMANDS: [(&str, usize); 25] = [
    ("EHLO a\r\n", 1),
    ("EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<b@x>\r\n", 3),
    ("MAIL FROM:<>\r\nRCPT TO:<b@x>\r\n", 2),
    ("HELO a\r\n", 1),
    ("MAIL FROM:<a@x> SIZE=3\r\n", 1),
    ("MAIL FROM:<a@x>\r\n", 1),
    ("MAIL FROM:<@x>\r\n", 1),
    ("RCPT TO:<b@x>\r\n", 1),
    ("RCPT TO:<b@x>\r\n", 1),
    ("RCPT TO:<unknown@x>\r\n", 1),
    ("RCPT TO:<>\r\n", 1),
    ("60 recipients", 60),
    ("DATA\r\n", 1),
    ("DATA\r\n", 1),
    ("DATA\r\n", 1),
    ("BDAT 4\r\nHi\r\n", 1),
    ("BDAT 5\r\n\r\n.\r\n", 1),
    ("BDAT 6 LAST\r\nQUIT\r\n", 1),
    ("BDAT 0 LAST\r\n", 1),
    ("RSET\r\n", 1),
    ("NOOP\r\nVRFY a\r\n", 2),
    ("STARTTLS\r\n", 1),
    ("HELP\r\nRSET a\r\n", 2),
    ("BDAT x\r\n", 1),
    ("QUIT\r\n", 1),
];

fn command() -> impl Strategy<Value = (Vec<u8>, usize)> {
    // The last two end the session, so they are rare.
    let usual = select(&COMMANDS[..COMMANDS.len() - 2]);
    let ending = select(&COMMANDS[COMMANDS.len() - 2..]);
    prop_oneof![30 => usual, 1 => ending].prop_map(|(text, replies)| {
        let bytes = match text {
            "60 recipients" => b"RCPT TO:<b@x>\r\n".repeat(60),
            _ => text.as_bytes().to_vec(),
        };
        (bytes, replies)
    })
}

/// Everything up to a `DATA` or `STARTTLS` in one flight, if `together`, or a flight for each command.
fn flights(commands: &[(Vec<u8>, usize)], together: bool) -> Vec<Flight> {
    let mut flights = Vec::new();
    let mut open = flight(0, "");
    for (bytes, replies) in commands {
        open.bytes.extend(bytes);
        open.replies += replies;
        let waits = matches!(&**bytes, b"DATA\r\n" | b"STARTTLS\r\n");
        if waits || !together {
            flights.push(std::mem::replace(&mut open, flight(0, "")));
        }
        if waits {
            flights.push(body("..\r\nQUIT\r\n.\r\n"));
        }
    }
    if open.replies > 0 {
        flights.push(open);
    }
    flights
}

fn with(outcome: Outcome, flights: Vec<Flight>, cuts: &[usize]) -> World {
    let run = Run {
        outcome,
        ..Run::new()
    };
    run_with(run, flights, cuts)
}

fn outcome() -> impl Strategy<Value = Outcome> {
    select(&[Outcome::Stored, Outcome::NoKey, Outcome::NoRoom][..])
}

proptest! {
    #[test]
    fn any_order_of_commands(commands in vec(command(), 0..30), outcome in outcome()) {
        let world = with(outcome, flights(&commands, false), &[usize::MAX]);
        let replies = world.replies();
        let last = replies.last().unwrap();
        let closed = ["221", "421", "501 5.5.4"].iter().any(|code| last.starts_with(code));
        // The greeting, and one for each command. The client waits for all of them before it goes on.
        if closed {
            prop_assert!(replies.len() <= world.lock().owed);
        } else {
            prop_assert_eq!(replies.len(), world.lock().owed);
        }
        // A message begins, ends once, and only then does the next one begin.
        for pair in world.seen().chunks(2) {
            prop_assert!(matches!(
                pair,
                [Seen::Begin, Seen::Stored(_) | Seen::NotStored(_) | Seen::Abandoned(_)]
            ));
        }
        for envelope in &world.lock().envelopes {
            prop_assert!((1..=100).contains(&envelope.recipients.len()));
        }
        prop_assert!(world.lock().envelopes.len() <= 3);
        let stored = replies.iter().filter(|reply| *reply == "250 2.6.0").count();
        prop_assert_eq!(stored, world.stored());
    }

    #[test]
    fn any_cuts_give_the_same_session(
        commands in vec(command(), 0..20),
        outcome in outcome(),
        cuts in vec(1_usize..40, 1..10),
    ) {
        let whole = with(outcome, flights(&commands, true), &[usize::MAX]);
        let cut = with(outcome, flights(&commands, true), &cuts);
        prop_assert_eq!(whole.replies(), cut.replies());
        prop_assert_eq!(whole.seen(), cut.seen());
        let apart = with(outcome, flights(&commands, false), &[usize::MAX]);
        prop_assert_eq!(whole.replies(), apart.replies());
        prop_assert_eq!(whole.seen(), apart.seen());
    }
}
