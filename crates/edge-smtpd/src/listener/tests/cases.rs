//! Cases 1 to 19 of "The swaks list" in card T12c, sent by a small client. This is not the swaks suite (OP-19,
//! card T12c5). The expected bytes are the rows of SCR-029, written out.

use super::*;

const MAIL: (&str, &str) = ("MAIL FROM:<a@example.org>\r\n", "250 2.1.0\r\n");
const RCPT: (&str, &str) = ("RCPT TO:<b@example.com>\r\n", "250 2.1.5\r\n");
const DATA: (&str, &str) = ("DATA\r\n", "354 Start mail input\r\n");
const HI: (&str, &str) = ("Hi\r\n.\r\n", "250 2.6.0\r\n");
const HI_STORED: &str = r"Hi\r\n";

/// Has these exchanges behind the greeting. After the last one the edge must close.
async fn talk(edge: &Edge, exchanges: &[&[(&str, &str)]]) {
    let mut client = edge.greeted().await;
    client.say(&exchanges.concat()).await;
    client.expect_last("").await;
}

fn case(exchanges: &[&[(&str, &str)]]) -> World {
    case_answering(Outcome::Stored, exchanges)
}

fn case_answering(outcome: Outcome, exchanges: &[&[(&str, &str)]]) -> World {
    on_loopback(async {
        let edge = Edge::answering(outcome).await;
        talk(&edge, exchanges).await;
        edge.world
    })
}

#[test]
fn case_01_a_message_by_data() {
    let world = case(&[&OPEN, &[DATA, HI, QUIT]]);
    assert_eq!(world.seen(), stored(HI_STORED));
    assert!(!EHLO.contains("AUTH"));
}

#[test]
fn case_02_a_message_after_helo() {
    let helo = ("HELO client.example\r\n", "250 edge.example\r\n");
    let world = case(&[&[helo, MAIL, RCPT, DATA, HI, QUIT]]);
    assert_eq!(world.seen(), stored(HI_STORED));
}

#[test]
fn case_03_a_message_in_two_chunks() {
    let first = ("BDAT 3\r\nHi\r", "250 2.0.0\r\n");
    let last = ("BDAT 1 LAST\r\n\n", "250 2.6.0\r\n");
    let world = case(&[&OPEN, &[first, last, QUIT]]);
    assert_eq!(world.seen(), stored(HI_STORED));
}

#[test]
fn case_04_mail_rcpt_and_data_in_one_write() {
    let together = (
        "MAIL FROM:<a@example.org>\r\nRCPT TO:<b@example.com>\r\nDATA\r\n",
        "250 2.1.0\r\n250 2.1.5\r\n354 Start mail input\r\n",
    );
    let world = case(&[&OPEN[..1], &[together, HI, QUIT]]);
    assert_eq!(world.seen(), stored(HI_STORED));
}

#[test]
fn case_05_the_empty_sender() {
    let mail = ("MAIL FROM:<>\r\n", "250 2.1.0\r\n");
    let world = case(&[&OPEN[..1], &[mail, RCPT, DATA, HI, QUIT]]);
    assert_eq!(world.seen(), stored(HI_STORED));
    assert_eq!(world.lock().envelopes[0].sender, b"");
}

#[test]
fn case_06_a_hundred_and_one_recipients() {
    let line = |n| format!("RCPT TO:<r{n}@example.com>\r\n");
    let lines: Vec<_> = (1..=101).map(line).collect();
    let mut recipients: Vec<_> = lines.iter().map(|line| (&**line, RCPT.1)).collect();
    recipients[100].1 = "452 4.5.3\r\n";
    let world = case(&[&OPEN[..1], &[MAIL], &recipients, &[DATA, HI, QUIT]]);
    assert_eq!(world.seen(), stored(HI_STORED));
    let expected: Vec<_> = (1..=100)
        .map(|n| format!("r{n}@example.com").into_bytes())
        .collect();
    assert_eq!(world.lock().envelopes[0].recipients, expected);
}

#[test]
fn case_07_an_unknown_recipient_beside_a_known_one() {
    let unknown = ("RCPT TO:<unknown@example.com>\r\n", "550 5.1.1\r\n");
    let world = case(&[&OPEN[..1], &[MAIL, unknown, RCPT, DATA, HI, QUIT]]);
    assert_eq!(world.seen(), stored(HI_STORED));
    assert_eq!(world.lock().envelopes[0].recipients, [b"b@example.com"]);
}

#[test]
fn case_08_a_recipient_without_a_key() {
    let no_key = ("RCPT TO:<nokey@example.com>\r\n", "451 4.7.0\r\n");
    let world = case(&[&OPEN[..1], &[MAIL, no_key, QUIT]]);
    assert_eq!(world.seen(), []);
}

/// The store has no mailbox for it before card T12c3 (SCR-029, rule 11), so the fake says "no key".
#[test]
fn case_09_postmaster_alone() {
    let postmaster = ("RCPT TO:<Postmaster>\r\n", "250 2.1.5\r\n");
    let refused = (HI.0, "451 4.7.0\r\n");
    let world = case_answering(
        Outcome::NoKey,
        &[&OPEN[..1], &[MAIL, postmaster, DATA, refused, QUIT]],
    );
    assert_eq!(
        world.seen(),
        [Seen::Begin, Seen::NotStored(HI_STORED.into())]
    );
    assert_eq!(world.lock().envelopes[0].recipients, [b"Postmaster"]);
    assert_eq!(world.lock().looked_up.len(), 0);
}

#[test]
fn case_10_a_source_route() {
    let mail = ("MAIL FROM:<@r.example:a@example.org>\r\n", "250 2.1.0\r\n");
    let rcpt = (
        "RCPT TO:<@r.example,@s.example:b@example.com>\r\n",
        "250 2.1.5\r\n",
    );
    let world = case(&[&OPEN[..1], &[mail, rcpt, DATA, HI, QUIT]]);
    assert_eq!(world.seen(), stored(HI_STORED));
    let world = world.lock();
    assert_eq!(world.envelopes[0].sender, b"a@example.org");
    assert_eq!(world.envelopes[0].recipients, [b"b@example.com"]);
}

#[test]
fn case_11_a_declared_size_above_the_limit() {
    let mail = (
        "MAIL FROM:<a@example.org> SIZE=52428801\r\n",
        "552 5.3.4\r\n",
    );
    assert_eq!(case(&[&OPEN[..1], &[mail, QUIT]]).seen(), []);
}

#[test]
fn case_12_a_message_one_byte_above_the_limit() {
    // With its last CRLF.
    let message = format!("{}\r\n.\r\n", "a".repeat(52_428_799));
    let world = case(&[&OPEN, &[DATA, (&message, "552 5.3.4\r\n"), QUIT]]);
    assert!(matches!(
        &world.seen()[..],
        [Seen::Begin, Seen::Abandoned(_)]
    ));
}

#[test]
fn case_13_an_unknown_parameter_and_a_size_given_twice() {
    let unknown = ("MAIL FROM:<a@example.org> FOO=1\r\n", "555 5.5.4\r\n");
    let twice = (
        "MAIL FROM:<a@example.org> SIZE=1 SIZE=1\r\n",
        "501 5.5.4\r\n",
    );
    assert_eq!(case(&[&OPEN[..1], &[unknown, twice, QUIT]]).seen(), []);
}

#[test]
fn case_14_four_messages_in_one_session() {
    let message = [MAIL, RCPT, DATA, HI];
    let fourth = (MAIL.0, "421 4.3.2 edge.example\r\n");
    let world = case(&[&OPEN[..1], &message, &message, &message, &[fourth]]);
    assert_eq!(world.stored(), 3);
}

#[test]
fn case_15_a_sixth_connection_from_one_network() {
    on_loopback(async {
        let edge = Edge::start().await;
        let mut five = Vec::new();
        for _ in 0..5 {
            five.push(edge.greeted().await);
        }
        let mut sixth = edge.connect().await;
        sixth.expect_last("421 4.3.2 edge.example\r\n").await;
    });
}

#[test]
fn case_16_vrfy_and_auth() {
    let vrfy = ("VRFY b\r\n", "252 2.5.0\r\n");
    let auth = ("AUTH PLAIN\r\n", "500 5.5.2\r\n");
    assert_eq!(case(&[&OPEN[..1], &[vrfy, auth, QUIT]]).seen(), []);
}

#[test]
fn case_17_a_line_that_starts_with_a_dot() {
    let message = ("..dot\r\n.\r\n", "250 2.6.0\r\n");
    let world = case(&[&OPEN, &[DATA, message, QUIT]]);
    assert_eq!(world.seen(), stored(r".dot\r\n"));
}

#[test]
fn case_18_a_bare_lf_in_the_content() {
    let world = case(&[&OPEN, &[DATA, ("Hi\nyou\r\n.\r\n", "554 5.5.2\r\n")]]);
    assert_eq!(world.stored(), 0);
}

#[test]
fn case_19_message_bytes_in_the_same_write_as_data() {
    let world = case(&[&OPEN, &[("DATA\r\nHi\r\n.\r\n", "554 5.5.1\r\n")]]);
    assert_eq!(world.stored(), 0);
}
