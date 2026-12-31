//! The reply to every command in every state, and to every form of `MAIL` and `RCPT` (SCR-029).

use super::fakes::{FakeTls, Run, Script, Seen, World, body, flight, lines, paused, run, run_tls};
use crate::reply;
use crate::session::{End, Stop, stop};
use inkfold_smtp_codec::Error;

const EHLO: &str = "250-edge.example\r\n250-PIPELINING\r\n250-SIZE 52428800\r\n250-8BITMIME\r\n\
                    250-SMTPUTF8\r\n250-ENHANCEDSTATUSCODES\r\n250-CHUNKING\r\n250 STARTTLS";
const EHLO_TLS: &str = "250-edge.example\r\n250-PIPELINING\r\n250-SIZE 52428800\r\n250-8BITMIME\r\n\
                        250-SMTPUTF8\r\n250-ENHANCEDSTATUSCODES\r\n250-CHUNKING\r\n250 REQUIRETLS";

const MAIL: &str = "MAIL FROM:<a@example.org>";
const RCPT: &str = "RCPT TO:<b@example.com>";

/// How to get into each state, and the reply there to each command of `COMMANDS`.
#[rustfmt::skip]
const TABLE: [(&str, &[&str], [&str; 11]); 10] = [
    // STARTTLS, MAIL, RCPT, DATA, BDAT 5, BDAT 5 LAST, RSET, NOOP, VRFY, EXPN, EHLO after it
    ("before EHLO", &[],
        ["503", "503", "503", "503", "503", "503", "250", "250", "252", "252", "250"]),
    ("after EHLO", &["EHLO a"],
        ["454", "250", "503", "503", "503", "503", "250", "250", "252", "252", "250"]),
    ("after MAIL", &["EHLO a", MAIL],
        ["503", "503", "250", "503", "503", "503", "250", "250", "252", "252", "250"]),
    ("with a recipient", &["EHLO a", MAIL, RCPT],
        ["503", "503", "250", "354", "250", "250", "250", "250", "252", "252", "250"]),
    ("in chunks", &["EHLO a", MAIL, RCPT, "BDAT 0"],
        ["503", "503", "503", "503", "250", "250", "250", "250", "252", "252", "250"]),
    ("failed", &["EHLO a", MAIL, RCPT, "BDAT 0", "DATA"],
        ["503", "503", "503", "503", "503", "503", "250", "250", "252", "252", "250"]),
    ("after HELO", &["HELO a"],
        ["503", "250", "503", "503", "503", "503", "250", "250", "252", "252", "250"]),
    ("after HELO and MAIL", &["HELO a", MAIL],
        ["503", "503", "250", "503", "503", "503", "250", "250", "252", "252", "250"]),
    ("after HELO, with a recipient", &["HELO a", MAIL, RCPT],
        ["503", "503", "250", "354", "503", "503", "250", "250", "252", "252", "250"]),
    ("after HELO, failed", &["HELO a", MAIL, RCPT, "BDAT 0"],
        ["503", "503", "503", "503", "503", "503", "250", "250", "252", "252", "250"]),
];

const COMMANDS: [&str; 11] = [
    "STARTTLS",
    MAIL,
    RCPT,
    "DATA",
    "BDAT 5\r\nNOOP ",
    "BDAT 5 LAST\r\nNOOP ",
    "RSET",
    "NOOP",
    "VRFY b",
    "EXPN b",
    "EHLO again",
];

#[test]
fn every_command_in_every_state_gets_its_reply() {
    for (state, before, replies) in TABLE {
        for (command, code) in COMMANDS.into_iter().zip(replies) {
            let mut flights = lines(before);
            let ending = if command.starts_with("BDAT") {
                ""
            } else {
                "\r\n"
            };
            flights.push(flight(1, format!("{command}{ending}")));
            flights.push(body("Hi\r\n.\r\n"));
            flights.push(flight(1, "HELP\r\n"));
            let got = run(flights).replies();
            let at = before.len() + 1;
            assert!(got[at].starts_with(code), "{command} {state}: {}", got[at]);
            assert_eq!(got.last().unwrap(), "500 5.5.2", "{command} {state}");
            let body = usize::from(code == "354");
            assert_eq!(got.len(), at + 2 + body, "{command} {state}: {got:?}");
        }
    }
}

/// The replies after the greeting to `flights`, which are all one line.
fn answers(commands: &[&str]) -> Vec<String> {
    run(lines(commands)).replies().split_off(1)
}

#[test]
fn general_commands() {
    assert_eq!(
        run(lines(&[
            "EHLO a", "HELO a", "RSET", "NOOP", "VRFY", "EXPN a", "HELP", "QUIT", "NOOP"
        ]))
        .replies(),
        [
            "220 edge.example",
            EHLO,
            "250 edge.example",
            "250 2.0.0",
            "250 2.0.0",
            "252 2.5.0",
            "252 2.5.0",
            "500 5.5.2",
            "221 2.0.0 edge.example",
        ]
    );
    assert_eq!(
        answers(&[
            "RSET a",
            "MAIL TO:<a@b>",
            "EHLO",
            " DATA",
            "MAIL FROM:<a@b>"
        ]),
        [
            "501 5.5.4",
            "501 5.5.4",
            "501 5.5.4",
            "500 5.5.2",
            "503 5.5.1"
        ]
    );
}

#[test]
fn a_new_greeting_drops_the_transaction() {
    for greeting in ["EHLO b", "HELO b", "RSET"] {
        let got = answers(&["EHLO a", MAIL, RCPT, greeting, "DATA", MAIL, "DATA", RCPT]);
        assert_eq!(
            got[4..],
            ["503 5.5.1", "250 2.1.0", "503 5.5.1", "250 2.1.5"],
            "{greeting}"
        );
        // And the chunks of a message that had begun.
        let world = run(lines(&[
            "EHLO a",
            MAIL,
            RCPT,
            "BDAT 0",
            greeting,
            "BDAT 0 LAST",
            MAIL,
        ]));
        assert_eq!(
            world.replies()[6..],
            ["503 5.5.1", "250 2.1.0"],
            "{greeting}"
        );
        assert_eq!(world.seen(), [Seen::Begin, Seen::Abandoned(String::new())]);
    }
}

#[test]
fn a_failed_transaction_stays_failed_until_it_is_cleared() {
    let failed = ["EHLO a", MAIL, "BDAT 0", RCPT, MAIL, "DATA", "BDAT 0"];
    for clearing in ["RSET", "EHLO b", "HELO b", "BDAT 0 LAST"] {
        let got = answers(&[&failed[..], &[clearing, MAIL]].concat());
        assert_eq!(got[2..7], ["503 5.5.1"; 5]);
        assert_eq!(got[8], "250 2.1.0", "{clearing}");
    }
    // Nothing is open, so nothing fails.
    assert_eq!(
        answers(&["EHLO a", "BDAT 0", MAIL])[1..],
        ["503 5.5.1", "250 2.1.0"]
    );
}

#[test]
fn mail_paths_and_parameters() {
    let long = format!("<> SIZE={}", "9".repeat(20));
    let longer = format!("<> SIZE={}", "0".repeat(21));
    for (argument, reply) in [
        ("<>", "250 2.1.0"),
        ("<a@example.org>", "250 2.1.0"),
        ("<@x.example,@y.example:a@example.org>", "250 2.1.0"),
        ("<@x.example>", "501 5.1.7"),
        ("<@x.example:>", "501 5.1.7"),
        ("<> SIZE=0", "250 2.1.0"),
        ("<> size=52428800 body=8bitmime smtputf8", "250 2.1.0"),
        ("<> BODY=7BIT", "250 2.1.0"),
        ("<> SIZE=52428801", "552 5.3.4"),
        (&long, "552 5.3.4"),
        (&longer, "501 5.5.4"),
        ("<> SIZE", "501 5.5.4"),
        ("<> SIZE=1k", "501 5.5.4"),
        ("<> SIZE=1 SIZE=1", "501 5.5.4"),
        ("<> BODY", "501 5.5.4"),
        ("<> BODY=BINARYMIME", "501 5.5.4"),
        ("<> BODY=7BIT BODY=7BIT", "501 5.5.4"),
        ("<> SMTPUTF8=1", "501 5.5.4"),
        ("<> SMTPUTF8 SMTPUTF8", "501 5.5.4"),
        ("<> REQUIRETLS", "555 5.5.4"),
        ("<> RET=HDRS", "555 5.5.4"),
        ("<> AUTH=<>", "555 5.5.4"),
        // The path before the parameters, they from left to right, and the size last.
        ("<@x> RET=HDRS", "501 5.1.7"),
        ("<> SIZE=1 SIZE=1 RET=HDRS", "501 5.5.4"),
        ("<> RET=HDRS SIZE=1 SIZE=1", "555 5.5.4"),
        ("<> SIZE=52428801 RET=HDRS", "555 5.5.4"),
    ] {
        let mail = format!("MAIL FROM:{argument}");
        assert_eq!(answers(&["EHLO a", &mail])[1], reply, "{argument}");
        // A refused one opens nothing, and its place comes before what it says.
        let next = answers(&["EHLO a", &mail, MAIL]);
        let open = reply.starts_with("250");
        assert_eq!(next[2], if open { "503 5.5.1" } else { "250 2.1.0" });
        assert_eq!(answers(&["EHLO a", MAIL, &mail])[2], "503 5.5.1");
    }
    assert_eq!(
        answers(&[
            "HELO a",
            "MAIL FROM:<> SIZE=1",
            "MAIL FROM:<> RET=HDRS",
            "MAIL FROM:<>"
        ])[1..],
        ["555 5.5.4", "555 5.5.4", "250 2.1.0"]
    );
}

#[test]
fn require_tls_is_a_parameter_after_tls_only() {
    let world = run_tls(
        vec![],
        lines(&[
            "EHLO a",
            "MAIL FROM:<> REQUIRETLS=1",
            "MAIL FROM:<> REQUIRETLS REQUIRETLS",
            "MAIL FROM:<> REQUIRETLS",
            RCPT,
            "BDAT 0 LAST",
        ]),
    );
    assert_eq!(
        world.secure_replies(),
        [
            EHLO_TLS,
            "501 5.5.4",
            "501 5.5.4",
            "250 2.1.0",
            "250 2.1.5",
            "554 5.6.0 message is empty"
        ]
    );
    assert!(world.lock().envelopes[0].require_tls);
}

#[test]
fn rcpt_paths() {
    let world = run(lines(&[
        "EHLO a",
        MAIL,
        "RCPT TO:<>",
        "RCPT TO:<@x.example>",
        "RCPT TO:<@x.example:>",
        "RCPT TO:<unknown@example.com>",
        "RCPT TO:<nokey@example.com>",
        "DATA",
        "RCPT TO:<b@example.com> NOTIFY=NEVER",
        "RCPT TO:<b@example.com> SIZE=1",
        "RCPT TO:<> SIZE=1",
        "RCPT TO:<@x.example,@y.example:b@example.com>",
        "RCPT TO:<b@example.com>",
    ]));
    assert_eq!(
        world.replies()[3..],
        [
            "501 5.1.3",
            "501 5.1.3",
            "501 5.1.3",
            "550 5.1.1",
            "451 4.7.0",
            "503 5.5.1",
            "555 5.5.4",
            "555 5.5.4",
            "501 5.1.3",
            "250 2.1.5",
            "250 2.1.5",
        ]
    );
    let looked_up = world.lock().looked_up.clone();
    let expected: [&[u8]; 4] = [
        b"unknown@example.com",
        b"nokey@example.com",
        b"b@example.com",
        b"b@example.com",
    ];
    assert_eq!(looked_up, expected);
}

/// Whatever a lookup would say, but after the checks that come before it (rule 11).
#[test]
fn postmaster_without_a_domain_is_a_recipient() {
    for path in ["Postmaster", "postmaster", "POSTMASTER"] {
        let rcpt = format!("RCPT TO:<{path}>");
        let with_parameter = format!("{rcpt} A=B");
        let world = run(lines(&[
            "EHLO a",
            &rcpt,
            MAIL,
            &with_parameter,
            &rcpt,
            RCPT,
            "BDAT 2 LAST\r\nHi",
        ]));
        assert_eq!(
            world.replies()[2..7],
            [
                "503 5.5.1",
                "250 2.1.0",
                "555 5.5.4",
                "250 2.1.5",
                "250 2.1.5"
            ]
        );
        let inner = world.lock();
        assert_eq!(inner.looked_up, [b"b@example.com"]);
        assert_eq!(
            inner.envelopes[0].recipients,
            [path.as_bytes(), b"b@example.com"]
        );
    }
    let world = run(lines(&["EHLO a", MAIL, "RCPT TO:<postmaster@example.com>"]));
    assert_eq!(world.lock().looked_up, [b"postmaster@example.com"]);
}

#[test]
fn the_envelope_reaches_the_message() {
    let world = run(lines(&[
        "EHLO a",
        "MAIL FROM:<@x.example:a@example.org> SIZE=12 BODY=8BITMIME SMTPUTF8",
        RCPT,
        "RCPT TO:<unknown@example.com>",
        "RCPT TO:<@x.example:c@example.com>",
        "BDAT 0 LAST",
        "MAIL FROM:<> BODY=7BIT",
        RCPT,
        "BDAT 0 LAST",
    ]));
    let inner = world.lock();
    let [first, second] = &*inner.envelopes else {
        panic!("not two messages");
    };
    assert_eq!(first.sender, b"a@example.org");
    assert_eq!((first.size, first.eight_bit), (Some(12), true));
    assert_eq!((first.smtputf8, first.require_tls), (true, false));
    assert_eq!(first.recipients, [b"b@example.com", b"c@example.com"]);
    assert_eq!(second.sender, b"");
    assert_eq!((second.size, second.eight_bit), (None, false));
    assert_eq!((second.smtputf8, second.require_tls), (false, false));
    assert_eq!(second.recipients, [b"b@example.com"]);
}

#[test]
fn commands_in_one_read_are_answered_in_their_order() {
    let all = format!("EHLO a\r\n{MAIL}\r\nRCPT TO:<unknown@x>\r\n{RCPT}\r\nDATA\r\n");
    let world = run(vec![flight(5, all), body(".\r\n"), flight(1, "QUIT\r\n")]);
    assert_eq!(
        world.replies()[2..],
        [
            "250 2.1.0",
            "550 5.1.1",
            "250 2.1.5",
            "354 Start mail input",
            "554 5.6.0 message is empty",
            "221 2.0.0 edge.example",
        ]
    );
    // The greeting, the five replies together, and one for each of the others.
    assert_eq!(world.lock().writes, 4);
}

fn after_starttls(tls: FakeTls, world: World, flights: &[&str]) -> World {
    let script = Script::new(&world, lines(flights));
    let run = Run {
        world,
        ..Run::new()
    };
    paused(run.serve(script, tls))
}

#[test]
fn tls_begins_with_nothing_from_before_it() {
    let world = run_tls(
        lines(&[MAIL, RCPT, "BDAT 0", "RSET"]),
        lines(&[
            MAIL,
            "STARTTLS",
            "EHLO a",
            RCPT,
            "STARTTLS",
            MAIL,
            RCPT,
            "BDAT 0 LAST",
        ]),
    );
    assert_eq!(world.replies().last().unwrap(), "220 Ready to start TLS");
    assert_eq!(
        world.secure_replies(),
        [
            "503 5.5.1",
            "503 5.5.1",
            EHLO_TLS,
            "503 5.5.1",
            "503 5.5.1",
            "250 2.1.0",
            "250 2.1.5",
            "554 5.6.0 message is empty",
        ]
    );
}

#[test]
fn bytes_behind_starttls_end_the_session() {
    let world = World::default();
    let secure = Script::new(&world, lines(&["EHLO a"])).secure();
    let world = after_starttls(
        FakeTls(Some(secure)),
        world,
        &["EHLO a", "STARTTLS\r\nEHLO b"],
    );
    assert_eq!(world.replies()[2..], ["554 5.5.1"]);
    assert_eq!(world.lock().secure_output, b"");
}

#[test]
fn a_failed_handshake_closes_in_silence() {
    let world = after_starttls(
        FakeTls(None),
        World::default(),
        &["EHLO a", "STARTTLS", "NOOP"],
    );
    assert_eq!(world.replies()[2..], ["220 Ready to start TLS"]);
}

#[test]
fn a_refused_starttls_goes_on() {
    assert_eq!(
        answers(&["EHLO a", "STARTTLS", "NOOP"])[1..],
        ["454 4.7.0", "250 2.0.0"]
    );
}

/// A client can cause every one but the last. What the session does with them is in `smuggling.rs`.
#[test]
fn codec_errors_and_their_replies() {
    for (error, end, reply) in [
        (Error::BareCr, End::BareEnding, reply::BARE_ENDING),
        (Error::BareLf, End::BareEnding, reply::BARE_ENDING),
        (Error::EarlyBytes, End::EarlyBytes, reply::EARLY_BYTES),
        (
            Error::BadChunkSize,
            End::BadChunkSize,
            reply::BAD_CHUNK_SIZE,
        ),
        (Error::LineTooLong, End::LineTooLong, reply::LINE_TOO_LONG),
        (Error::NothingToAnswer, End::Defect, reply::DEFECT),
    ] {
        let Stop(got, last) = stop(error);
        assert_eq!((got, last), (end, Some(reply)));
    }
    let mut defect = Vec::new();
    reply::DEFECT.write("edge.example", &mut defect);
    assert_eq!(defect, b"421 4.3.0 edge.example\r\n");
}
