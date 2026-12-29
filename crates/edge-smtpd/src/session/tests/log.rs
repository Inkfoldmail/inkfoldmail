//! The one log line of each session.

use std::io::{self, Write};
use std::marker::PhantomData;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock, PoisonError};

use super::fakes::{FakeTls, Flight, NoTls, Run, Script, body, flight, lines, paused, settings};
use crate::ports::Upgrade;

static OUTPUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Capture;

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        OUTPUT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Captures the log of the whole process from now on.
pub fn install() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| assert!(inkfold_obs::log_to("edge-smtpd", Capture).is_ok()));
}

/// All that every session has logged since.
pub fn output() -> String {
    let output = OUTPUT.lock().unwrap_or_else(PoisonError::into_inner);
    String::from_utf8(output.clone()).unwrap()
}

/// Runs the session and gives every log line that names the network of `peer`. The sink belongs to the
/// whole process, so each call needs a network of its own.
fn logged<U: Upgrade<Plain = Script>>(
    peer: &str,
    flights: Vec<Flight>,
    mut upgrade: U,
) -> Vec<String> {
    install();
    let peer: IpAddr = peer.parse().unwrap();
    paused(async {
        let run = Run::new();
        let script = Script::new(&run.world, flights);
        run.serve_from(&settings(), peer, script, &mut upgrade)
            .await;
    });
    lines_of(peer)
}

fn lines_of(peer: IpAddr) -> Vec<String> {
    let IpAddr::V4(ip) = peer else {
        panic!("IPv4 only");
    };
    let [a, b, c, _] = ip.octets();
    let network = format!("{a}.{b}.{c}.");
    let text = output();
    let ours = text.lines().filter(|line| line.contains(&network));
    ours.map(str::to_owned).collect()
}

const OPEN: [&str; 3] = [
    "EHLO marked.example",
    "MAIL FROM:<marked@example.org>",
    "RCPT TO:<marked@example.com>",
];

#[test]
fn inv_7_no_address_name_or_body_in_the_log() {
    let mut flights = lines(&OPEN);
    flights.extend(lines(&[
        "RCPT TO:<unknown-marked@example.com>",
        "RCPT TO:<@marked>",
        "VRFY marked",
        "marked",
        "DATA",
    ]));
    flights.push(body("Subject: marked\r\n\r\nmarked\r\n.\r\n"));
    flights.extend(lines(&OPEN[1..]));
    flights.push(flight(1, "BDAT 6 LAST\r\nmarked"));
    flights.push(flight(1, "BDAT marked\r\n"));
    let lines = logged("198.51.100.77", flights, NoTls(PhantomData));
    let [line] = &*lines else {
        panic!("not one line: {lines:?}");
    };
    let (_, line) = line.split_once("\" ").unwrap();
    assert_eq!(
        line,
        "level=\"INFO\" program=\"edge-smtpd\" message=\"session ended\" end=\"BadChunkSize\" \
         stored=\"2\" time=\"0.000000000\" peer=\"198.51.100.0/24\""
    );
}

#[test]
fn each_way_to_end_is_named() {
    let chunk = |size: usize| {
        let mut bytes = format!("BDAT {size}\r\n").into_bytes();
        bytes.resize(bytes.len() + size, b'a');
        vec![flight(1, bytes)]
    };
    let three = ["MAIL FROM:<>", "RCPT TO:<b@x>", "BDAT 0 LAST"].repeat(3);
    let four = [&["EHLO a"][..], &three, &["MAIL FROM:<>"]].concat();
    for (at, (flights, end)) in [
        (lines(&["QUIT"]), "Quit"),
        (lines(&["NOOP"]), "Closed"),
        (lines(&four), "TooManyMessages"),
        (chunk(52_428_801), "TooMuchDropped"),
        (vec![flight(1, "\n")], "BareEnding"),
        (vec![flight(1, "DATA\r\nx")], "EarlyBytes"),
        (lines(&["BDAT"]), "BadChunkSize"),
        (lines(&["a".repeat(511).as_str()]), "LineTooLong"),
        (lines(&["EHLO a", "STARTTLS"]), "TlsFailed"),
    ]
    .into_iter()
    .enumerate()
    {
        let lines = logged(&format!("10.0.{at}.1"), flights, FakeTls(None));
        assert_eq!(lines.len(), 1, "{end}");
        assert!(
            lines[0].contains(&format!(" end=\"{end}\" ")),
            "{}",
            lines[0]
        );
    }
}

/// Those that have no script: a session that waits too long, one that is dropped, one turned away.
#[test]
fn the_other_ways_to_end_are_named() {
    logged("10.1.0.1", vec![], NoTls(PhantomData));
    for (peer, wait, end) in [
        ("10.1.1.1", 301, "TimedOut"),
        ("10.1.2.1", 299, "Dropped"),
        ("10.1.3.1", 0, "TooManySessions"),
    ] {
        let peer: IpAddr = peer.parse().unwrap();
        paused(async {
            let settings = settings();
            let taken = if end == "TooManySessions" { 5 } else { 0 };
            let _places: Vec<_> = (0..taken).map(|_| settings.admission.enter(peer)).collect();
            let (_client, stream) = tokio::io::duplex(4096);
            let mut no_tls = NoTls(PhantomData);
            let session = Run::new().serve_from(&settings, peer, stream, &mut no_tls);
            let time = std::time::Duration::from_secs(wait);
            tokio::time::timeout(time, session).await.ok();
        });
        let lines = lines_of(peer);
        assert_eq!(lines.len(), 1, "{end}");
        assert!(
            lines[0].contains(&format!(" end=\"{end}\" ")),
            "{}",
            lines[0]
        );
        if wait == 299 {
            assert!(lines[0].contains(" time=\"299."), "{}", lines[0]);
        }
    }
}

/// Its end is known when it says its last words, not when the wait after them is over.
#[test]
fn a_session_that_is_dropped_after_its_last_reply_keeps_its_end() {
    use tokio::io::AsyncWriteExt;

    logged("10.2.0.1", vec![], NoTls(PhantomData));
    let peer: IpAddr = "10.2.1.1".parse().unwrap();
    paused(async {
        let settings = settings();
        // The client stays, so the session reads on for a second.
        let (mut client, stream) = tokio::io::duplex(4096);
        client.write_all(b"QUIT\r\n").await.unwrap();
        let mut no_tls = NoTls(PhantomData);
        let session = Run::new().serve_from(&settings, peer, stream, &mut no_tls);
        let half = std::time::Duration::from_millis(500);
        assert!(tokio::time::timeout(half, session).await.is_err());
    });
    let lines = lines_of(peer);
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains(" end=\"Quit\" "), "{}", lines[0]);
}
