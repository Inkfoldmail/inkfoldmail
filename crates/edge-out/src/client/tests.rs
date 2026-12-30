mod fake;

use std::cell::RefCell;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;

use proptest::prelude::*;
use tokio::io::{DuplexStream, duplex};
use tokio::net::TcpStream;
use tokio::runtime::Builder;
use tokio::time::Instant;

use self::fake::{Act, Fake, Wire, now, say};
use super::*;

const MESSAGE: [&[u8]; 2] = [b"Subject: Hi\r\n", b"\r\n.dot\r\n"];
const GO: Step = Step::Go;

const EHLO: &str = "EHLO mail.example.org\r\n";
const MAIL: &str = "MAIL FROM:<a@example.org>\r\n";
const RCPT_B: &str = "RCPT TO:<b@example.net>\r\n";
const RCPT_C: &str = "RCPT TO:<c@example.net>\r\n";
const BODY: &str = "Subject: Hi\r\n\r\n..dot\r\n";

const fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// Nine different waits, and none is that of the final dot.
fn limits() -> Limits {
    Limits {
        greeting: seconds(11),
        ehlo: seconds(12),
        starttls: seconds(13),
        handshake: seconds(14),
        mail: seconds(15),
        rcpt: seconds(16),
        data: seconds(17),
        block: seconds(18),
        quit: seconds(19),
        block_bytes: NonZeroUsize::new(7).unwrap(),
        reply_bytes: 2_000,
        reply_lines: 10,
    }
}

fn transaction() -> Transaction<'static> {
    Transaction {
        name: b"mail.example.org",
        sender: b"a@example.org",
        recipients: &[b"b@example.net", b"c@example.net"],
        message: MESSAGE,
        needs_smtputf8: false,
        tls: Tls::IfOffered,
    }
}

fn code(number: u16) -> Code {
    Code {
        number,
        enhanced: None,
    }
}

fn later(stage: Stage) -> Sent {
    Sent::Later(stage, None)
}

fn script(acts: &[(&str, Vec<Act>)]) -> Wire {
    let script = acts.iter().cloned();
    Wire {
        script: script.map(|(stage, acts)| (stage.into(), acts)).collect(),
        ..Wire::default()
    }
}

struct Run {
    results: Result<Vec<Sent>, Unfit>,
    wire: Arc<Mutex<Wire>>,
    time: Duration,
}

impl Run {
    fn results(&self) -> &[Sent] {
        self.results.as_deref().unwrap()
    }

    fn sent(&self) -> [String; 2] {
        let sent = &self.wire.lock().unwrap().sent;
        [0, 1].map(|at| String::from_utf8_lossy(&sent[at]).into_owned())
    }

    fn plain(&self) -> String {
        let [plain, tls] = self.sent();
        assert_eq!(tls, "");
        plain
    }
}

/// The call under test. One that never ends fails, because an hour is longer than all waits together.
async fn call<S: Stream, T: Stream>(
    transaction: &Transaction<'_>,
    limits: &Limits,
    stream: S,
    handshake: impl AsyncFnOnce(S) -> Option<T>,
    before_dot: impl AsyncFnOnce(Vec<usize>) -> Step,
) -> Result<Vec<Sent>, Unfit> {
    let call = transact(transaction, limits, stream, handshake, before_dot);
    timeout(Duration::from_hours(1), call).await.unwrap()
}

async fn run(transaction: &Transaction<'_>, limits: &Limits, wire: Wire) -> Run {
    let stream = Fake::new(wire);
    let wire = stream.wire();
    let start = Instant::now();
    let handshake = async |stream: Fake| Some(stream.into_tls());
    let results = call(transaction, limits, stream, handshake, async |_| GO).await;
    Run {
        results,
        wire,
        time: start.elapsed(),
    }
}

async fn usual(wire: Wire) -> Run {
    run(&transaction(), &limits(), wire).await
}

#[tokio::test(start_paused = true)]
async fn the_worked_example_byte_for_byte() {
    for (dot, first) in [
        (vec![say("250 ok\r\n")], Sent::Delivered(code(250))),
        (vec![], Sent::Unanswered),
    ] {
        let answered = !dot.is_empty();
        let mut wire = script(&[
            ("rcpt1", vec![say("550 5.1.1 no such user\r\n")]),
            ("dot", dot),
        ]);
        wire.offers[0] = vec!["8BITMIME", "SIZE 1000000"];
        let run = usual(wire).await;

        let mut expected = concat!(
            "EHLO mail.example.org\r\n",
            "MAIL FROM:<a@example.org> SIZE=21\r\n",
            "RCPT TO:<b@example.net>\r\n",
            "RCPT TO:<c@example.net>\r\n",
            "DATA\r\n",
            "Subject: Hi\r\n",
            "\r\n",
            "..dot\r\n",
            ".\r\n",
        )
        .to_owned();
        if answered {
            expected += "QUIT\r\n";
        }
        assert_eq!(run.plain(), expected);
        let enhanced = Some(EnhancedCode {
            class: 5,
            subject: 1,
            detail: 1,
        });
        let number = 550;
        let second = Sent::Refused(Stage::Rcpt, Code { number, enhanced });
        assert_eq!(run.results(), [first, second]);
    }
}

/// The stages with one recipient and TLS: the name in the script, the stage, its good code, and what the client has
/// sent when the server answers, in plain text and in TLS.
fn stages() -> Vec<(&'static str, Stage, u16, [String; 2])> {
    let plain = format!("{EHLO}STARTTLS\r\n");
    let tls = |lines: &[&str]| [plain.clone(), lines.concat()];
    let data = "DATA\r\n";
    vec![
        (
            "greeting",
            Stage::Greeting,
            220,
            [String::new(), String::new()],
        ),
        ("ehlo", Stage::Ehlo, 250, [EHLO.into(), String::new()]),
        ("starttls", Stage::StartTls, 220, tls(&[])),
        ("ehlo2", Stage::Ehlo, 250, tls(&[EHLO])),
        ("mail", Stage::Mail, 250, tls(&[EHLO, MAIL])),
        ("rcpt0", Stage::Rcpt, 250, tls(&[EHLO, MAIL, RCPT_B])),
        ("data", Stage::Data, 354, tls(&[EHLO, MAIL, RCPT_B, data])),
        (
            "dot",
            Stage::FinalDot,
            250,
            tls(&[EHLO, MAIL, RCPT_B, data, BODY, ".\r\n"]),
        ),
    ]
}

fn one() -> Transaction<'static> {
    Transaction {
        recipients: &[b"b@example.net"],
        ..transaction()
    }
}

async fn with_tls(acts: &[(&str, Vec<Act>)]) -> Run {
    let mut wire = script(acts);
    wire.offers[0] = vec!["STARTTLS"];
    run(&one(), &limits(), wire).await
}

/// `QUIT` goes where the rest went last.
fn and_quit(mut sent: [String; 2]) -> [String; 2] {
    let at = usize::from(!sent[1].is_empty());
    sent[at] += "QUIT\r\n";
    sent
}

/// What a 4yz or a 5yz means at a stage.
fn refusal(stage: Stage, code: Code) -> Sent {
    match stage {
        Stage::StartTls => Sent::NoTls(NoTls::Refused(code)),
        _ if code.number >= 500 => Sent::Refused(stage, code),
        _ => Sent::Later(stage, Some(code)),
    }
}

/// Decision 2, cell by cell. The good cells are the other tests.
#[tokio::test(start_paused = true)]
async fn the_table_of_results() {
    for (name, stage, good, sent) in stages() {
        for number in [450, 451, 500, 550] {
            let run = with_tls(&[(name, vec![say(format!("{number} x\r\n"))])]).await;
            assert_eq!(run.results(), [refusal(stage, code(number))], "{name}");
            assert_eq!(run.sent(), and_quit(sent.clone()), "{name} {number}");
        }
        let wrong_class = match good {
            354 => vec!["200 x\r\n", "250 x\r\n", "350 x\r\n"],
            _ => vec!["300 x\r\n", "354 x\r\n"],
        };
        let malformed = ["250 x\n", "2x0 x\r\n", "250-x\r\n251 x\r\n", "600 x\r\n"];
        let mut faults: Vec<Vec<Act>> = [wrong_class, malformed.to_vec()]
            .concat()
            .iter()
            .map(|text| vec![say(text)])
            .collect();
        faults.extend([
            vec![],
            vec![Act::Close],
            vec![Act::Fail],
            vec![say("250-half\r\n25"), Act::Close],
            vec![say("250-half\r\n25")],
        ]);
        for acts in faults {
            let run = with_tls(&[(name, acts.clone())]).await;
            let fault = match stage {
                Stage::FinalDot => Sent::Unanswered,
                _ => later(stage),
            };
            assert_eq!(run.results(), [fault], "{name} {acts:?}");
            assert_eq!(run.sent(), sent, "{name} {acts:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn any_good_code_goes_on_and_only_354_does_at_data() {
    for (name, _, good, _) in stages() {
        if good != 354 {
            let run = with_tls(&[(name, vec![say("299 x\r\n")])]).await;
            let number = if name == "dot" { 299 } else { 250 };
            assert_eq!(run.results(), [Sent::Delivered(code(number))], "{name}");
        }
    }
}

/// Decision 8, line by line.
#[tokio::test(start_paused = true)]
async fn bytes_behind_a_reply_end_the_dialogue_and_the_reply_counts() {
    for (name, stage, good, sent) in stages() {
        for number in [good, 450, 550] {
            let acts = vec![say(format!("{number} x\r\n421 y\r\n"))];
            let run = with_tls(&[(name, acts)]).await;
            let expected = match stage {
                _ if number != good => refusal(stage, code(number)),
                Stage::FinalDot => Sent::Delivered(code(good)),
                _ => later(stage),
            };
            assert_eq!(run.results(), [expected], "{name} {number}");
            assert_eq!(run.sent(), sent, "{name} {number}");
        }
    }
    let run = with_tls(&[("dot", vec![say("354 x\r\n421 y\r\n")])]).await;
    assert_eq!(run.results(), [Sent::Unanswered]);
    let run = with_tls(&[("quit", vec![say("221 x\r\n421 y\r\n")])]).await;
    assert_eq!(run.results(), [Sent::Delivered(code(250))]);
}

#[tokio::test(start_paused = true)]
async fn bytes_behind_a_reply_to_rcpt_leave_the_others_for_later() {
    let four = Transaction {
        recipients: &[b"a@x", b"b@x", b"c@x", b"d@x"],
        ..transaction()
    };
    for (number, third) in [
        (250, later(Stage::Rcpt)),
        (450, Sent::Later(Stage::Rcpt, Some(code(450)))),
        (550, Sent::Refused(Stage::Rcpt, code(550))),
        (552, Sent::Later(Stage::Rcpt, Some(code(552)))),
    ] {
        let wire = script(&[
            ("rcpt0", vec![say("551 x\r\n")]),
            ("rcpt2", vec![say(format!("{number} x\r\n2"))]),
        ]);
        let run = run(&four, &limits(), wire).await;
        let first = Sent::Refused(Stage::Rcpt, code(551));
        let rest = later(Stage::Rcpt);
        assert_eq!(run.results(), [first, rest, third, rest]);
        assert!(run.plain().ends_with("RCPT TO:<c@x>\r\n"));
    }
}

/// Every later ending leaves the results that two of three recipients had at `RCPT`.
#[tokio::test(start_paused = true)]
async fn a_result_that_is_there_stays() {
    let three = Transaction {
        recipients: &[b"a@x", b"b@x", b"c@x"],
        ..transaction()
    };
    for (name, reply, third) in [
        ("data", "354 x\r\n", Sent::Delivered(code(250))),
        (
            "data",
            "451 x\r\n",
            Sent::Later(Stage::Data, Some(code(451))),
        ),
        ("data", "554 x\r\n", Sent::Refused(Stage::Data, code(554))),
        ("data", "x\r\n", later(Stage::Data)),
        (
            "dot",
            "451 x\r\n",
            Sent::Later(Stage::FinalDot, Some(code(451))),
        ),
        (
            "dot",
            "554 x\r\n",
            Sent::Refused(Stage::FinalDot, code(554)),
        ),
        ("dot", "x\r\n", Sent::Unanswered),
        ("rcpt2", "x\r\n", later(Stage::Rcpt)),
    ] {
        let wire = script(&[
            ("rcpt0", vec![say("550 x\r\n")]),
            ("rcpt1", vec![say("450 x\r\n")]),
            (name, vec![say(reply)]),
        ]);
        let run = run(&three, &limits(), wire).await;
        let first = Sent::Refused(Stage::Rcpt, code(550));
        let second = Sent::Later(Stage::Rcpt, Some(code(450)));
        assert_eq!(run.results(), [first, second, third], "{name} {reply}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_552_means_too_many_only_behind_an_accepted_recipient() {
    let full = || vec![say("552 x\r\n")];
    let refused = Sent::Refused(Stage::Rcpt, code(552));

    let run = usual(script(&[("rcpt0", full())])).await;
    assert_eq!(run.results(), [refused, Sent::Delivered(code(250))]);
    let run = usual(script(&[("rcpt0", full()), ("rcpt1", full())])).await;
    assert_eq!(run.results(), [refused; 2]);
    let run = usual(script(&[("rcpt1", full())])).await;
    let too_many = Sent::Later(Stage::Rcpt, Some(code(552)));
    assert_eq!(run.results(), [Sent::Delivered(code(250)), too_many]);

    let run = usual(script(&[("mail", full())])).await;
    assert_eq!(run.results(), [Sent::Refused(Stage::Mail, code(552)); 2]);
    let run = usual(script(&[("dot", full())])).await;
    assert_eq!(
        run.results(),
        [Sent::Refused(Stage::FinalDot, code(552)); 2]
    );
}

#[tokio::test(start_paused = true)]
async fn no_recipient_accepted_means_no_data() {
    let run = usual(script(&[
        ("rcpt0", vec![say("550 x\r\n")]),
        ("rcpt1", vec![say("450 x\r\n")]),
    ]))
    .await;
    let plain = [EHLO, MAIL, RCPT_B, RCPT_C, "QUIT\r\n"].concat();
    assert_eq!(run.plain(), plain);
}

/// All that goes out before the final dot, for two recipients in plain text.
fn before_the_dot() -> String {
    [EHLO, MAIL, RCPT_B, RCPT_C, "DATA\r\n", BODY].concat()
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_fails_in_the_last_line_may_have_sent_it() {
    let before = before_the_dot().len();
    for (room, expected) in [
        (before - 1, later(Stage::Body)),
        (before, Sent::Unanswered),
        (before + 1, Sent::Unanswered),
        (before + 2, Sent::Unanswered),
        (before + 3, Sent::Delivered(code(250))),
    ] {
        let wire = Wire {
            room: Some(room),
            ..Wire::default()
        };
        let run = usual(wire).await;
        assert_eq!(run.results(), [expected; 2], "{}", room - before + 1);
        assert_eq!(run.plain().len(), room);
    }
}

/// Runs with a step of its own before the dot, which gets the places and the wire.
async fn with_step(
    wire: Wire,
    step: impl AsyncFnOnce(Vec<usize>, Arc<Mutex<Wire>>) -> Step,
) -> Run {
    let stream = Fake::new(wire);
    let wire = stream.wire();
    let start = Instant::now();
    let handshake = async |_| None::<Fake>;
    let before_dot = async |places| step(places, Arc::clone(&wire)).await;
    let (transaction, limits) = (transaction(), limits());
    let results = call(&transaction, &limits, stream, handshake, before_dot).await;
    Run {
        results,
        wire,
        time: start.elapsed(),
    }
}

#[tokio::test(start_paused = true)]
async fn the_step_comes_once_between_the_message_and_the_dot() {
    for (answer, last, second) in [
        (Step::Go, ".\r\nQUIT\r\n", Sent::Delivered(code(250))),
        (Step::Stop, "", later(Stage::Body)),
    ] {
        let refused = script(&[("rcpt0", vec![say("550 x\r\n")])]);
        let run = with_step(refused, async |places, wire| {
            assert_eq!(places, [1]);
            let wire = wire.lock().unwrap();
            assert_eq!(wire.sent[0], before_the_dot().as_bytes());
            assert_eq!(wire.message.as_deref(), Some(&MESSAGE.concat()[..]));
            answer
        })
        .await;
        assert_eq!(run.plain(), before_the_dot() + last);
        assert_eq!(run.results()[1], second);
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_that_speaks_or_leaves_during_the_step_gets_no_dot() {
    for act in [say("250 ok\r\n"), say("4"), Act::Close, Act::Fail] {
        let run = with_step(Wire::default(), async |_, wire| {
            now(&wire, act.clone());
            GO
        })
        .await;
        assert_eq!(run.results(), [later(Stage::Body); 2], "{act:?}");
        assert_eq!(run.plain(), before_the_dot(), "{act:?}");
        assert_eq!(run.time, Duration::ZERO);
    }
    // What the server says a moment later is the answer to the dot.
    let run = with_step(Wire::default(), async |_, wire| {
        now(&wire, Act::Wait(Duration::from_millis(1)));
        GO
    })
    .await;
    assert_eq!(run.results(), [Sent::Delivered(code(250)); 2]);
    assert_eq!(run.time, Duration::from_millis(1));
}

/// Tokio's own streams say "nothing yet" once a task has done much in one go. The number of blocks decides where the
/// look falls, so every place is tried.
#[tokio::test(start_paused = true)]
async fn the_look_finds_what_arrived_also_after_much_work() {
    for lines in 1..150 {
        let (client, mut server) = duplex(1 << 16);
        server.write_all(b"220 x\r\n").await.unwrap();
        let body = b"x\r\n".repeat(lines);
        let transaction = Transaction {
            message: [b"", &body],
            ..one()
        };
        let limits = Limits {
            block_bytes: NonZeroUsize::new(3).unwrap(),
            ..limits()
        };
        let idle = RefCell::new(None);
        let talk = async {
            let mut buffer = [0; 1_024];
            for answer in ["250 x\r\n", "250 x\r\n", "250 x\r\n", "354 x\r\n"] {
                let _ = server.read(&mut buffer).await.unwrap();
                server.write_all(answer.as_bytes()).await.unwrap();
            }
            *idle.borrow_mut() = Some(server);
        };
        let step = async |_| {
            let mut server = idle.take().unwrap();
            server.write_all(b"250 stray\r\n").await.unwrap();
            idle.replace(Some(server));
            GO
        };
        let handshake = async |_| None::<DuplexStream>;
        let client = call(&transaction, &limits, client, handshake, step);
        let (results, ()) = tokio::join!(client, talk);
        assert_eq!(results.unwrap(), [later(Stage::Body)], "{lines}");
        let mut rest = Vec::new();
        let mut server = idle.take().unwrap();
        server.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, body, "{lines}");
    }
}

/// A server on loopback that has read the whole message, and then says something before the final dot. It says so on
/// `spoke`, and gives back whether the dot came.
fn stray_server(listener: &TcpListener, spoke: &Sender<()>) -> bool {
    let (stream, _) = listener.accept().unwrap();
    stream.set_nodelay(true).unwrap();
    let mut lines = BufReader::new(&stream).lines();
    (&stream).write_all(b"220 x\r\n").unwrap();
    for answer in ["250 x\r\n", "250 x\r\n", "250 x\r\n", "354 x\r\n"] {
        lines.next().unwrap().unwrap();
        (&stream).write_all(answer.as_bytes()).unwrap();
    }
    for expected in BODY.lines() {
        assert_eq!(lines.next().unwrap().unwrap(), expected);
    }
    (&stream).write_all(b"250 stray\r\n").unwrap();
    spoke.send(()).unwrap();
    let has_dot = matches!(lines.next(), Some(Ok(line)) if line == ".");
    if has_dot {
        // The client may have closed already.
        drop((&stream).write_all(b"550 x\r\n"));
    }
    has_dot
}

async fn against_a_stray_reply() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (spoke, has_spoken) = channel();
    let server = thread::spawn(move || stray_server(&listener, &spoke));
    let stream = TcpStream::connect(address).await.unwrap();
    // It holds the thread, as a synchronous sync of a file does, so the runtime cannot look at its sockets.
    let step = async move |_| {
        has_spoken.recv().unwrap();
        thread::sleep(Duration::from_millis(20));
        GO
    };
    let handshake = async |_| None::<TcpStream>;
    let results = call(&one(), &limits(), stream, handshake, step).await;
    assert_eq!(results.unwrap(), [later(Stage::Body)]);
    assert!(!server.join().unwrap(), "the dot went out");
}

/// The fakes have no operating system behind them, so this one has real sockets. Tokio does not promise what the look
/// rests on, and this test is what holds it: once for each way to run the call.
#[test]
fn the_look_finds_what_the_operating_system_has() {
    let mut failed = Vec::new();
    for (name, mut builder) in [
        ("one thread", Builder::new_current_thread()),
        ("many threads", Builder::new_multi_thread()),
    ] {
        for is_spawned in [false, true] {
            let runtime = builder.enable_all().build().unwrap();
            let run = || {
                if is_spawned {
                    let task = runtime.spawn(against_a_stray_reply());
                    runtime.block_on(task).unwrap();
                } else {
                    runtime.block_on(against_a_stray_reply());
                }
            };
            if catch_unwind(AssertUnwindSafe(run)).is_err() {
                failed.push((name, is_spawned));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

#[tokio::test(start_paused = true)]
async fn without_tls_where_it_is_required_no_address_goes_out() {
    let required = Transaction {
        tls: Tls::Required,
        ..transaction()
    };
    let run = run(&required, &limits(), Wire::default()).await;
    assert_eq!(run.results(), [Sent::NoTls(NoTls::NotOffered); 2]);
    assert_eq!(run.plain(), format!("{EHLO}QUIT\r\n"));
}

#[tokio::test(start_paused = true)]
async fn after_starttls_nothing_but_quit_goes_out_in_plain_text() {
    for tls in [Tls::Required, Tls::IfOffered] {
        let transaction = Transaction { tls, ..one() };
        let asked = format!("{EHLO}STARTTLS\r\n");
        for number in [454, 501] {
            let mut wire = script(&[("starttls", vec![say(format!("{number} x\r\n"))])]);
            wire.offers[0] = vec!["STARTTLS"];
            let run = run(&transaction, &limits(), wire).await;
            assert_eq!(run.results(), [Sent::NoTls(NoTls::Refused(code(number)))]);
            assert_eq!(run.plain(), format!("{asked}QUIT\r\n"));
        }
        for ends in [true, false] {
            let mut wire = Wire::default();
            wire.offers[0] = vec!["STARTTLS"];
            let stream = Fake::new(wire);
            let wire = stream.wire();
            let start = Instant::now();
            let handshake = async |stream: Fake| {
                if !ends {
                    std::future::pending::<()>().await;
                }
                drop(stream);
                None::<Fake>
            };
            let results = call(&transaction, &limits(), stream, handshake, async |_| GO).await;
            assert_eq!(results.unwrap(), [Sent::NoTls(NoTls::Handshake)]);
            assert_eq!(wire.lock().unwrap().sent[0], asked.as_bytes());
            let waited = if ends { 0 } else { 14 };
            assert_eq!(start.elapsed(), seconds(waited));
        }
        let run = with_tls(&[]).await;
        let [plain, secret] = run.sent();
        assert_eq!(plain, asked);
        let whole = [EHLO, MAIL, RCPT_B, "DATA\r\n", BODY, ".\r\nQUIT\r\n"].concat();
        assert_eq!(secret, whole);
    }
}

#[tokio::test(start_paused = true)]
async fn bytes_in_front_of_the_handshake_prevent_it() {
    let mut wire = script(&[("starttls", vec![say("220 go\r\n250 x\r\n")])]);
    wire.offers[0] = vec!["STARTTLS"];
    let stream = Fake::new(wire);
    let handshake = async |_| -> Option<Fake> { panic!("called") };
    let results = call(&one(), &limits(), stream, handshake, async |_| GO).await;
    assert_eq!(results.unwrap(), [later(Stage::StartTls)]);
}

#[tokio::test(start_paused = true)]
async fn only_the_second_list_of_extensions_counts() {
    let eight_bit = Transaction {
        message: [b"Subject: Hi\r\n\r\n", "\u{e9}\r\n".as_bytes()],
        ..one()
    };
    let lacks = Sent::Lacks(Extension::EightBitMime, Cause::Message);
    for (offers, expected) in [
        ([vec!["STARTTLS", "8BITMIME"], vec!["SIZE"]], lacks),
        (
            [vec!["STARTTLS"], vec!["8BITMIME", "STARTTLS"]],
            Sent::Delivered(code(250)),
        ),
    ] {
        let wire = Wire {
            offers,
            ..Wire::default()
        };
        let run = run(&eight_bit, &limits(), wire).await;
        assert_eq!(run.results(), [expected]);
        assert_eq!(run.sent()[0], format!("{EHLO}STARTTLS\r\n"));
        assert_eq!(run.sent()[1].matches("STARTTLS").count(), 0);
    }
}

const ACCENT: &[u8] = "\u{e9}@example.org".as_bytes();
const PLAIN: &[u8] = b"b@example.net";

/// The line for `MAIL` in full, or the results without one.
#[tokio::test(start_paused = true)]
async fn the_parameters_of_mail() {
    use Cause::{Message, Sender, ThisRecipient};
    use Extension::{EightBitMime, SmtpUtf8};

    let text: [&[u8]; 2] = [b"\r\n", b".x\r\n"];
    let bytes: [&[u8]; 2] = [b"\r\n", b"\xff\r\n"];
    let all = vec!["size 1000", "8bitMime", "smtpUTF8"];
    let none = vec![];
    let near = vec![
        "SIZE=1000",
        "8BITMIMEX",
        "SMTPUTF",
        "STARTTLSX",
        "X SMTPUTF8",
    ];
    let a = b"a@example.org";
    let to = |path: &[u8], rest: &str| {
        Ok([b"MAIL FROM:<", path, b">", rest.as_bytes(), b"\r\n"].concat())
    };
    let lacks = |extension, cause| Err([Sent::Lacks(extension, cause); 2]);

    for (offers, sender, second, message, needs, expected) in [
        (&all, &a[..], PLAIN, text, false, to(a, " SIZE=6")),
        (&all, a, PLAIN, bytes, false, to(a, " SIZE=5 BODY=8BITMIME")),
        (&all, a, PLAIN, text, true, to(a, " SIZE=6 SMTPUTF8")),
        (
            &all,
            ACCENT,
            PLAIN,
            text,
            false,
            to(ACCENT, " SIZE=6 SMTPUTF8"),
        ),
        (&all, a, ACCENT, text, false, to(a, " SIZE=6 SMTPUTF8")),
        (
            &all,
            a,
            PLAIN,
            bytes,
            true,
            to(a, " SIZE=5 BODY=8BITMIME SMTPUTF8"),
        ),
        (&none, a, PLAIN, text, false, to(a, "")),
        (&near, a, PLAIN, text, false, to(a, "")),
        (&near, a, PLAIN, bytes, true, lacks(EightBitMime, Message)),
        (&near, ACCENT, ACCENT, text, true, lacks(SmtpUtf8, Message)),
        (&none, ACCENT, ACCENT, text, false, lacks(SmtpUtf8, Sender)),
        (
            &none,
            a,
            ACCENT,
            text,
            false,
            Err([later(Stage::Mail), Sent::Lacks(SmtpUtf8, ThisRecipient)]),
        ),
    ] {
        let transaction = Transaction {
            sender,
            recipients: &[PLAIN, second],
            message,
            needs_smtputf8: needs,
            ..transaction()
        };
        let mut wire = Wire::default();
        wire.offers[0].clone_from(offers);
        let run = run(&transaction, &limits(), wire).await;
        let sent = run.wire.lock().unwrap().sent[0].clone();
        let sent = sent.strip_prefix(EHLO.as_bytes()).unwrap();
        match expected {
            Ok(line) => {
                assert!(sent.starts_with(&line), "{}", sent.escape_ascii());
                assert_eq!(run.results(), [Sent::Delivered(code(250)); 2]);
            }
            Err(results) => {
                assert_eq!(sent, b"QUIT\r\n");
                assert_eq!(run.results(), results);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_name_in_the_first_line_is_no_extension() {
    let reply = vec![say("250-SIZE\r\n250 SMTPUTF8\r\n")];
    let run = usual(script(&[("ehlo", reply)])).await;
    assert!(run.plain().contains(MAIL));
}

#[tokio::test(start_paused = true)]
async fn an_enhanced_code_means_nothing_before_mail() {
    let refused = || vec![say("550 5.7.1 x\r\n")];
    let enhanced = Some(EnhancedCode {
        class: 5,
        subject: 7,
        detail: 1,
    });
    let number = 550;
    for (name, stage, _, _) in stages() {
        let run = with_tls(&[(name, refused())]).await;
        let enhanced = enhanced.filter(|_| !matches!(stage, Stage::Greeting | Stage::Ehlo));
        assert_eq!(run.results(), [refusal(stage, Code { number, enhanced })]);
    }
    let two = vec![say("550-x\r\n550-5.7.1 x\r\n550 5.7.2 x\r\n")];
    let run = with_tls(&[("dot", two)]).await;
    let code = Code { number, enhanced };
    assert_eq!(run.results(), [Sent::Refused(Stage::FinalDot, code)]);
}

async fn arrives(message: [&[u8]; 2], block: usize) -> Vec<u8> {
    let transaction = Transaction { message, ..one() };
    let limits = Limits {
        block_bytes: NonZeroUsize::new(block).unwrap(),
        ..limits()
    };
    let mut wire = Wire::default();
    wire.offers[0] = vec!["8BITMIME"];
    let run = run(&transaction, &limits, wire).await;
    assert_eq!(run.results(), [Sent::Delivered(code(250))]);
    let message = run.wire.lock().unwrap().message.take();
    message.unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_dot_at_the_start_of_a_line_is_doubled_wherever_the_cuts_are() {
    let message = b".\r\n..\r\nx.\r\n.\r\n\r\n.";
    let whole = [&message[..], b"\r\n"].concat();
    for cut in 0..=whole.len() {
        for block in 1..=whole.len() + 1 {
            let pieces = whole.split_at(cut);
            assert_eq!(arrives(pieces.into(), block).await, whole, "{cut} {block}");
        }
    }
}

proptest! {
    #[test]
    fn what_the_server_undoes_is_the_message(
        lines in prop::collection::vec("[.a\u{e9}]{0,4}", 1..12),
        cut in any::<prop::sample::Index>(),
        block in 1..40_usize,
    ) {
        let whole = lines.iter().fold(String::new(), |all, line| all + line + "\r\n");
        let pieces = whole.as_bytes().split_at(cut.index(whole.len() + 1));
        let runtime = Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let arrived = runtime.block_on(arrives(pieces.into(), block));
        prop_assert_eq!(arrived, whole.as_bytes());
    }
}

/// Each wait by its name. A reply just before the end is taken, one just after it is not, also when it comes a byte
/// at a time.
#[tokio::test(start_paused = true)]
async fn each_wait_ends_when_it_says() {
    const MOMENT: Duration = Duration::from_millis(1);
    for ((name, stage, good, _), wait) in stages()
        .into_iter()
        .zip([11, 12, 13, 12, 15, 16, 17, 600].map(seconds))
    {
        // The extension keeps the way to `ehlo2` open.
        let reply = match name {
            "ehlo" => "250-x\r\n250 STARTTLS\r\n".to_owned(),
            _ => format!("{good} x\r\n"),
        };
        let just_before = vec![Act::Wait(wait.checked_sub(MOMENT).unwrap()), say(&reply)];
        let run = with_tls(&[(name, just_before)]).await;
        assert_eq!(run.results(), [Sent::Delivered(code(250))], "{name}");

        let fault = match stage {
            Stage::FinalDot => Sent::Unanswered,
            _ => later(stage),
        };
        let mut slow: Vec<Act> = Vec::new();
        for byte in reply.bytes() {
            slow.extend([Act::Wait(wait / 5), say([byte])]);
        }
        for acts in [vec![Act::Wait(wait + MOMENT), say(&reply)], slow] {
            let run = with_tls(&[(name, acts)]).await;
            assert_eq!(run.results(), [fault], "{name}");
            assert_eq!(run.time, wait, "{name}");
        }
    }
}

/// The wait covers the writing of a command too: here the stream takes the command and never lets it go.
#[tokio::test(start_paused = true)]
async fn a_command_that_is_not_taken_ends_with_its_wait() {
    for ((name, stage, _, sent), wait) in stages()
        .into_iter()
        .zip([11, 12, 13, 12, 15, 16, 17, 600].map(seconds))
    {
        let mut wire = Wire {
            stuck_at: Some(sent.concat().len()),
            ..Wire::default()
        };
        wire.offers[0] = vec!["STARTTLS"];
        let run = run(&one(), &limits(), wire).await;
        let fault = match stage {
            Stage::FinalDot => Sent::Unanswered,
            _ => later(stage),
        };
        assert_eq!(run.results(), [fault], "{name}");
        assert_eq!(run.time, wait, "{name}");
        assert_eq!(run.sent(), sent, "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_block_that_is_not_taken_ends_the_dialogue() {
    let start = before_the_dot().len() - BODY.len();
    for block in [1, 8, 15] {
        let wire = Wire {
            stuck_at: Some(start + block),
            ..Wire::default()
        };
        let run = usual(wire).await;
        assert_eq!(run.results(), [later(Stage::Body); 2]);
        assert_eq!(run.time, seconds(18));
        assert!(run.plain().len() < before_the_dot().len());
    }
}

#[tokio::test(start_paused = true)]
async fn quit_changes_no_result() {
    for (acts, time) in [
        (vec![], 19),
        (vec![say("x\n")], 0),
        (vec![say("500 x\r\n")], 0),
        (vec![Act::Close], 0),
        (vec![Act::Fail], 0),
    ] {
        let run = usual(script(&[("quit", acts)])).await;
        assert_eq!(run.results(), [Sent::Delivered(code(250)); 2]);
        assert_eq!(run.time, seconds(time));
    }
}

#[tokio::test(start_paused = true)]
async fn a_reply_over_its_budgets_is_a_fault() {
    for (bytes, lines, expected) in [
        (14, 2, Sent::Delivered(code(250))),
        (13, 2, later(Stage::Mail)),
        (14, 1, later(Stage::Mail)),
    ] {
        let limits = Limits {
            reply_bytes: bytes,
            reply_lines: lines,
            ..limits()
        };
        let short = || vec![say("220 x\r\n")];
        let wire = script(&[
            ("greeting", short()),
            ("ehlo", short()),
            ("mail", vec![say("250-abc\r\n250\r\n")]),
        ]);
        let run = run(&one(), &limits, wire).await;
        assert_eq!(run.results(), [expected]);
    }
}

async fn unfit(transaction: Transaction<'_>) -> Option<Unfit> {
    let run = run(&transaction, &limits(), Wire::default()).await;
    let unfit = run.results.err();
    if unfit.is_some() {
        assert_eq!(run.wire.lock().unwrap().sent, [b"", b""]);
        assert_eq!(run.time, Duration::ZERO);
    }
    unfit
}

#[tokio::test(start_paused = true)]
async fn a_path_that_is_refused_before_a_byte_is_sent() {
    let long = |bytes: usize| [&b"x".repeat(bytes - 12)[..], b"@example.org"].concat();
    let bad: [&[u8]; 10] = [
        b"a\rb@x",
        b"a\nb@x",
        b"a\0b@x",
        b"a\x1fb@x",
        b"a\x7fb@x",
        b"a<b@x",
        b"a>b@x",
        b"a\xffb@x",
        b"\xc3",
        &long(255),
    ];
    for path in bad {
        let sender = Transaction {
            sender: path,
            ..transaction()
        };
        assert_eq!(unfit(sender).await, Some(Unfit::Sender));
        for place in 0..3 {
            let mut recipients = [PLAIN; 3];
            recipients[place] = path;
            let recipients = Transaction {
                recipients: &recipients,
                ..transaction()
            };
            assert_eq!(unfit(recipients).await, Some(Unfit::Recipient(place)));
        }
    }
    let empty = Transaction {
        recipients: &[PLAIN, b""],
        ..transaction()
    };
    assert_eq!(unfit(empty).await, Some(Unfit::Recipient(1)));

    let local = [&b"x".repeat(65)[..], b"@example.org"].concat();
    for path in [&long(254)[..], &local, b"\"a b\"@x"] {
        let good = Transaction {
            sender: path,
            recipients: &[path],
            ..transaction()
        };
        assert_eq!(unfit(good).await, None);
    }
}

#[tokio::test(start_paused = true)]
async fn a_bounce_has_an_empty_sender() {
    let bounce = Transaction {
        sender: b"",
        ..transaction()
    };
    let run = run(&bounce, &limits(), Wire::default()).await;
    assert!(run.plain().contains("\r\nMAIL FROM:<>\r\n"));
}

#[tokio::test(start_paused = true)]
async fn a_name_that_is_refused_before_a_byte_is_sent() {
    let long = b"x".repeat(256);
    let bad: [&[u8]; 7] = [b"", b"a b", b"a\rb", b"a\nb", b"a\x7f", b"a\xc3\xa9", &long];
    for name in bad {
        let transaction = Transaction {
            name,
            ..transaction()
        };
        assert_eq!(unfit(transaction).await, Some(Unfit::Name));
    }
    for name in [&long[1..], b"!~"] {
        let transaction = Transaction {
            name,
            ..transaction()
        };
        assert_eq!(unfit(transaction).await, None);
    }
}

#[tokio::test(start_paused = true)]
async fn a_message_that_is_refused_before_a_byte_is_sent() {
    let bad: [[&[u8]; 2]; 9] = [
        [b"", b""],
        [b"a\r\n", b"b"],
        [b"a\r\n", b"b\r"],
        [b"a\rb\r\n", b""],
        [b"a\nb\r\n", b""],
        [b"\n", b"\r\n"],
        [b"a\r", b"b\r\n"],
        [b"a\r", b"\r\n"],
        [b"a\r\n", b"\nb\r\n"],
    ];
    for message in bad {
        let transaction = Transaction {
            message,
            ..transaction()
        };
        assert_eq!(unfit(transaction).await, Some(Unfit::Message));
    }
    let good: [[&[u8]; 2]; 3] = [[b"a\r", b"\nb\r\n"], [b"a\r\n", b""], [b"a\r", b"\n"]];
    for message in good {
        let transaction = Transaction {
            message,
            ..transaction()
        };
        assert_eq!(unfit(transaction).await, None);
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_fault_in_the_order_is_told() {
    let all = || Transaction {
        name: b"",
        sender: b"<",
        recipients: &[],
        message: [b"", b""],
        ..transaction()
    };
    assert_eq!(unfit(all()).await, Some(Unfit::Name));
    let name = b"x";
    let no_name = Transaction { name, ..all() };
    assert_eq!(unfit(no_name).await, Some(Unfit::NoRecipient));
    let recipients: &[&[u8]] = &[PLAIN, b"", b"<"];
    let sender = Transaction {
        name,
        recipients,
        ..all()
    };
    assert_eq!(unfit(sender).await, Some(Unfit::Sender));
    let recipient = Transaction {
        name,
        recipients,
        sender: b"",
        ..all()
    };
    assert_eq!(unfit(recipient).await, Some(Unfit::Recipient(1)));
}

/// INV-7: `Transaction` has no `Debug`, and nothing that comes back shows a text.
#[tokio::test(start_paused = true)]
async fn inv_7_no_address_and_no_text_comes_back() {
    let secret = Transaction {
        name: b"canary.example",
        sender: b"canary@x",
        recipients: &[b"canary@y"],
        message: [b"Subject: canary\r\n\r\n", b"canary\r\n"],
        ..transaction()
    };
    let mut shown = Vec::new();
    for (name, ..) in stages() {
        for reply in ["250 canary\r\n", "550 5.1.1 canary\r\n", "canary\r\n"] {
            let run = run(&secret, &limits(), script(&[(name, vec![say(reply)])])).await;
            shown.push(format!("{:?}", run.results));
        }
    }
    for path in [&b"canary>"[..], b"canary\n"] {
        let sender = Transaction {
            sender: path,
            ..secret
        };
        shown.push(format!("{:?}", unfit(sender).await));
        let recipients = Transaction {
            recipients: &[path],
            ..secret
        };
        shown.push(format!("{:?}", unfit(recipients).await));
        let message = Transaction {
            message: [path, b""],
            ..secret
        };
        shown.push(format!("{:?}", unfit(message).await));
    }
    let shown = shown.concat();
    assert!(shown.contains("Refused(Rcpt, 550)"), "{shown}");
    assert!(!shown.contains("canary"), "{shown}");
    // The enhanced code may go into a log only as `Redacted`.
    assert!(!shown.contains("subject"), "{shown}");
}

/// The server withholds each reply for a while. Until it comes, nothing more arrives.
#[tokio::test(start_paused = true)]
async fn one_command_at_a_time() {
    for (name, _, good, sent) in stages() {
        let reply = match name {
            "ehlo" => "250-x\r\n250 STARTTLS\r\n".to_owned(),
            _ => format!("{good} x\r\n"),
        };
        let mut wire = script(&[(name, vec![Act::Wait(seconds(5)), say(reply)])]);
        wire.offers[0] = vec!["STARTTLS"];
        let stream = Fake::new(wire);
        let wire = stream.wire();
        let handshake = async |stream: Fake| Some(stream.into_tls());
        let watch = async {
            tokio::time::sleep(seconds(4)).await;
            wire.lock().unwrap().sent.clone()
        };
        let (transaction, limits) = (one(), limits());
        let client = call(&transaction, &limits, stream, handshake, async |_| GO);
        let (results, seen) = tokio::join!(client, watch);
        assert_eq!(results.unwrap(), [Sent::Delivered(code(250))]);
        assert_eq!(seen, sent.map(String::into_bytes), "{name}");
    }
}

/// The caller is a task of its own, so the call has to be `Send`.
#[tokio::test(start_paused = true)]
async fn the_call_can_run_as_a_task_and_closing_does_not_wait() {
    let task = tokio::spawn(async {
        // A shutdown of this stream never ends.
        let stream = Fake::new(Wire::default());
        let handshake = async |stream: Fake| Some(stream.into_tls());
        let results = call(&transaction(), &limits(), stream, handshake, async |_| GO).await;
        results.unwrap()
    });
    assert_eq!(task.await.unwrap(), [Sent::Delivered(code(250)); 2]);
}
