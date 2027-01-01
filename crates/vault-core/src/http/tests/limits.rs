//! The limits of a connection: how many, how long, and what is left of one.

use std::io::{self, ErrorKind, Write};
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError, RwLock};

use tokio::time::{Instant, sleep};

use super::fakes::{Hangs, NONCE, Step, World};
use super::*;
use crate::http::serve::Listener;

/// Short enough to wait for. Nothing is asserted to be faster than the clock, only slower.
const SHORT: Duration = Duration::from_millis(500);

/// One place, so that a new connection shows that the old one has ended.
const ONE: Limits = Limits {
    connections: 1,
    read: SHORT,
    write: SHORT,
    ..Limits::START
};

static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Capture;

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut log = LOG.lock().unwrap_or_else(PoisonError::into_inner);
        Write::write(&mut *log, bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The lines of the whole process that have this text. The sink is taken once for the process.
pub fn logged(text: &str) -> usize {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| assert!(inkfold_obs::log_to("vault-core", Capture).is_ok()));
    let log = LOG.lock().unwrap_or_else(PoisonError::into_inner);
    let log = String::from_utf8(log.clone()).unwrap();
    log.lines().filter(|line| line.contains(text)).count()
}

/// A test that counts the log lines of a full house takes it for itself.
static HOUSE: RwLock<()> = RwLock::new(());

/// For every other test that turns connections away.
fn with_a_full_house(work: impl Future<Output = ()>) {
    let _shared = HOUSE.read().unwrap_or_else(PoisonError::into_inner);
    on_loopback(work);
}

#[test]
fn settings_refuse_zero_and_what_the_library_would_panic_on() {
    const HOUR: Duration = Duration::from_hours(1);
    const OVER: Duration = Duration::from_nanos(3_600_000_000_001);
    type Change = fn(&mut Limits);
    let table: [(Change, bool); 50] = [
        (|_| {}, true),
        (|limits| limits.head = 0, false),
        (|limits| limits.head = 16_384, true),
        (|limits| limits.head = 16_385, false),
        (|limits| limits.fields = 0, false),
        (|limits| limits.fields = 8_192, true),
        (|limits| limits.fields = 8_193, false),
        (|limits| limits.buffer = 8_191, false),
        (|limits| limits.buffer = 8_192, true),
        (|limits| limits.buffer = 65_536, true),
        (|limits| limits.buffer = 65_537, false),
        (|limits| limits.read = Duration::ZERO, false),
        (|limits| limits.read = HOUR, true),
        (|limits| limits.read = OVER, false),
        (|limits| limits.write = Duration::ZERO, false),
        (|limits| limits.write = HOUR, true),
        (|limits| limits.write = OVER, false),
        (|limits| limits.answer = Duration::ZERO, false),
        (|limits| limits.answer = HOUR, true),
        (|limits| limits.answer = OVER, false),
        (|limits| limits.piece = Duration::ZERO, false),
        (|limits| limits.piece = HOUR, true),
        (|limits| limits.piece = OVER, false),
        (|limits| limits.body = Duration::ZERO, false),
        (|limits| limits.body = HOUR, true),
        (|limits| limits.body = OVER, false),
        (|limits| limits.check = Duration::ZERO, false),
        (|limits| limits.check = HOUR, true),
        (|limits| limits.check = OVER, false),
        (|limits| limits.work = Duration::ZERO, false),
        (|limits| limits.work = HOUR, true),
        (|limits| limits.work = OVER, false),
        (|limits| limits.share = Duration::ZERO, false),
        (|limits| limits.share = HOUR, true),
        (|limits| limits.share = OVER, false),
        (|limits| limits.download = Duration::ZERO, false),
        (|limits| limits.download = HOUR, true),
        (|limits| limits.download = OVER, false),
        (|limits| limits.others = 0, false),
        (|limits| limits.uploads = 0, false),
        (|limits| limits.uploads = 1, true),
        (|limits| limits.uploads = usize::MAX, false),
        (|limits| limits.downloads = 0, false),
        (|limits| limits.downloads = 1, true),
        (|limits| limits.downloads = usize::MAX, false),
        (|limits| limits.ceiling = 65_011_711, false),
        (|limits| limits.ceiling = 65_011_712, true),
        (|limits| limits.connections = 0, false),
        (|limits| limits.connections = 1, true),
        (|limits| limits.connections = usize::MAX, false),
    ];
    for (change, fits) in table {
        let mut limits = Limits::START;
        change(&mut limits);
        let settings = Settings::new(base(), limits);
        assert_eq!(settings.is_some(), fits, "{limits:?}");
    }
}

#[test]
fn the_starting_values_are_those_of_the_card() {
    let Limits {
        head,
        fields,
        buffer,
        read,
        write,
        answer,
        piece,
        body,
        check,
        work,
        share,
        download,
        others,
        uploads,
        downloads,
        strangers,
        connections,
        ceiling,
    } = Limits::START;
    assert_eq!((head, fields, buffer), (8_192, 32, 16_384));
    assert_eq!((read.as_secs(), write.as_secs()), (30, 30));
    // SCR-060, decision 2.
    assert_eq!((answer.as_secs(), share.as_secs()), (300, 5));
    assert_eq!((body.as_secs(), piece.as_secs()), (60, 30));
    assert_eq!((check.as_secs(), work.as_secs()), (10, 60));
    assert_eq!((others, uploads, downloads), (4, 32, 32));
    assert_eq!(download.as_secs(), 900);
    assert_eq!((connections, ceiling), (1_000, 75_497_472));
    assert_eq!(strangers, 16);
}

#[test]
fn one_connection_too_many_is_closed_at_once_and_the_log_says_so_once() {
    let line = "message=\"too many connections\"";
    let _alone = HOUSE.write().unwrap_or_else(PoisonError::into_inner);
    let before = logged(line);
    on_loopback(async {
        let limits = Limits {
            connections: 3,
            ..Limits::START
        };
        let vault = Vault::with(World::default(), limits).await;
        let mut open = Vec::new();
        for _ in 0..3 {
            let mut client = vault.connect().await;
            client.send(api().bytes()).await;
            client.reply().await;
            open.push(client);
        }
        let start = Instant::now();
        for _ in 0..3 {
            vault.connect().await.expect_end().await;
        }
        let quick = start.elapsed() < Duration::from_secs(1);
        assert!(logged(line) > before);
        // On a machine too slow for this the count says nothing.
        assert!(!quick || logged(line) == before + 1);
        // Those that are open go on, and a place is free after one has gone.
        for client in &mut open {
            client.send(api().bytes()).await;
            assert!(client.reply().await.status.contains(" 200 "));
        }
        open.pop();
        vault.wait_until_free().await;
    });
}

/// Fails once in each of four ways, and then accepts.
struct Failing(TcpListener, Vec<ErrorKind>);

impl Listener for Failing {
    type Stream = TcpStream;

    async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
        match self.1.pop() {
            Some(kind) => Err(kind.into()),
            None => Listener::accept(&mut self.0).await,
        }
    }
}

#[test]
fn a_failed_accept_does_not_end_the_loop_and_pauses_only_for_the_listeners_own_errors() {
    use ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted, OutOfMemory};
    let line = "message=\"accept failed\"";
    on_loopback(async {
        for (kinds, lines) in [
            (vec![ConnectionAborted, ConnectionReset, Interrupted], 0),
            (vec![OutOfMemory], 1),
        ] {
            let before = logged(line);
            let start = Instant::now();
            let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = bound.local_addr().unwrap();
            let world = Arc::new(World::default());
            let settings = Settings::new(base(), Limits::START).unwrap();
            let listener = Failing(bound, kinds);
            tokio::spawn(listen(
                listener,
                settings,
                Arc::clone(&world),
                Arc::clone(&world),
                world.clone(),
            ));
            let vault = Vault { address, world };
            assert!(vault.ask(&api()).await.status.contains(" 200 "));
            assert_eq!(logged(line), before + lines);
            assert_eq!(lines == 1, start.elapsed() >= Duration::from_secs(1));
        }
    });
}

#[test]
fn a_head_that_does_not_come_in_time_ends_the_connection_without_an_answer() {
    with_a_full_house(async {
        for sent in ["", "POST /jmap HTTP/1.1\r\nHost: x\r\n"] {
            let vault = Vault::with(World::default(), ONE).await;
            let start = Instant::now();
            let mut client = vault.connect().await;
            client.send(sent).await;
            client.expect_end().await;
            assert!(start.elapsed() >= SHORT);
            vault.wait_until_free().await;
        }
    });
}

#[test]
fn a_head_that_comes_byte_by_byte_has_one_deadline() {
    with_a_full_house(async {
        let vault = Vault::with(World::default(), ONE).await;
        let mut client = vault.connect().await;
        // Far more bytes than the deadline has room for: without it the test would run into its own end.
        let mut byte = [0];
        let ended = async {
            loop {
                sleep(Duration::from_millis(20)).await;
                if client.0.write_all(b"a").await.is_err()
                    || !matches!(client.0.try_read(&mut byte), Err(error) if error.kind() == ErrorKind::WouldBlock)
                {
                    break;
                }
            }
        };
        ended.await;
        vault.wait_until_free().await;
    });
}

#[test]
fn an_idle_connection_ends_after_its_answer() {
    with_a_full_house(async {
        let vault = Vault::with(World::default(), ONE).await;
        let mut client = vault.connect().await;
        // Two, because the second waits on a timer that is set anew.
        for _ in 0..2 {
            client.send(api().bytes()).await;
            assert!(client.reply().await.status.contains(" 200 "));
        }
        let start = Instant::now();
        client.expect_end().await;
        assert!(start.elapsed() >= SHORT / 2);
        vault.wait_until_free().await;
    });
}

#[test]
fn a_client_that_never_reads_a_long_answer_loses_its_place() {
    with_a_full_house(async {
        let world = World {
            answer: Some(vec![b'a'; 16 << 20]),
            ..World::default()
        };
        let vault = Vault::with(world, ONE).await;
        let mut client = vault.connect().await;
        client.send(api().bytes()).await;
        vault.wait_until_free().await;
        drop(client);
    });
}

#[test]
fn a_client_that_goes_on_reading_gets_a_long_answer_whole() {
    with_a_full_house(async {
        let long = 8 << 20;
        let world = World {
            answer: Some(vec![b'a'; long]),
            ..World::default()
        };
        let vault = Vault::with(world, ONE).await;
        let mut client = vault.connect().await;
        client.send(api().bytes()).await;
        // The pauses together are longer than one write may wait.
        let mut got = 0;
        let mut piece = vec![0; 1 << 20];
        for _ in 0..8 {
            sleep(SHORT / 5).await;
            got += client.0.read(&mut piece).await.unwrap();
        }
        while got < long {
            got += client.0.read(&mut piece).await.unwrap();
        }
    });
}

/// Reads the whole answer only after it has written far more than the refusal waited for.
#[test]
fn a_refusal_is_not_lost_when_the_client_goes_on_writing_its_body() {
    on_loopback(async {
        let vault = Vault::start(World::answering(Step::Revoked)).await;
        let mut client = vault.connect().await;
        client
            .send(upload().with("Content-Length", "50000").bytes())
            .await;
        sleep(Duration::from_millis(50)).await;
        client.send(vec![0; 50_000]).await;
        assert!(client.reply().await.status.contains(" 403 "));
    });
}

#[test]
fn after_the_last_answer_a_connection_reads_on_for_a_second_at_most() {
    with_a_full_house(async {
        let limits = Limits {
            connections: 1,
            ..Limits::START
        };
        let vault = Vault::with(World::answering(Step::Revoked), limits).await;
        let mut client = vault.connect().await;
        client
            .send(upload().with("Content-Length", "75497472").bytes())
            .await;
        assert!(client.reply().await.status.contains(" 403 "));
        // One byte now and then would restart a deadline between two reads.
        let trickle = tokio::spawn(async move {
            while client.0.write_all(b"a").await.is_ok() {
                sleep(Duration::from_millis(20)).await;
            }
            // The client itself stays.
            std::future::pending::<()>().await;
        });
        vault.wait_until_free().await;
        trickle.abort();
    });
}

#[test]
fn inv_7_nothing_of_a_request_is_in_an_answer_or_in_the_log() {
    let marker = "zqmarkerqz";
    // The sink works, and is in place before the first request.
    inkfold_obs::warn!("the sink of the test");
    logged("");
    inkfold_obs::warn!("the sink of the test");
    assert!(logged("the sink of the test") >= 1);
    let with_marker = |request: Request| request.with("Zqmarkerqz", marker);
    on_loopback(async {
        let json = "application/json";
        let mut requests = vec![
            Request::new("GET", "/zqmarkerqz"),
            Request::new("zqmarkerqz", "/jmap"),
            Request::new("POST", "/jmap?zqmarkerqz"),
            Request::new("GET", "http://zqmarkerqz/jmap"),
            Request::new("POST", "/jmap/upload/zqmarkerqz"),
            api().without("Host").with("Host", marker),
            api().without("Authorization").with("Authorization", marker),
            api()
                .without("Authorization")
                .with("Authorization", "DPoP zqmarkerqz"),
            api().without("DPoP").with("DPoP", marker),
            Request::new("POST", "/jmap").with("Content-Type", marker),
            api().with("Content-Encoding", marker),
            api().with("Content-Length", marker),
            api().with("Transfer-Encoding", marker),
            Request::new("POST", "/jmap")
                .with("Content-Type", json)
                .body(r#"{"zqmarkerqz":1}"#),
        ];
        requests.push(Request {
            version: "zqmarkerqz",
            ..api()
        });
        for step in [
            Step::Passed,
            Step::Revoked,
            Step::WantsNonce,
            Step::NotValid,
            Step::Fault,
            Step::Suspended,
            Step::NotActive,
            Step::PasswordLoginNeeded,
        ] {
            let vault = Vault::start(World::answering(step)).await;
            for request in &requests {
                let reply = vault.ask(&with_marker(request.clone())).await;
                let text = format!("{reply:?}").to_ascii_lowercase();
                assert!(!text.contains(marker), "{text}");
            }
        }
    });
    assert_eq!(logged(marker), 0);
}

#[test]
fn inv_7_debug_shows_nothing_that_a_request_or_an_answer_brought() {
    use crate::http::answer::{Answer, Nonce, Refusal};
    use crate::http::path::Route;
    use crate::http::serve::Caller;
    let marker = "zqmarkerqz";
    let shown = [
        format!(
            "{:?}",
            Route::Upload {
                account: marker.into()
            }
        ),
        format!(
            "{:?}",
            Route::Download {
                account: marker.into(),
                blob: marker.into()
            }
        ),
        format!(
            "{:?}",
            Caller {
                account: marker.into(),
                lives: Duration::ZERO,
                step: marker,
            }
        ),
        format!("{:?}", Answer::Done(marker.into())),
        format!("{:?}", Answer::Refused(Refusal::NotJson)),
        format!("{:?}", Nonce::new(marker).unwrap()),
    ];
    let names = [
        "Upload",
        "Download",
        "Caller",
        "Done(10 bytes)",
        "NotJson",
        "Nonce",
    ];
    assert_eq!(shown, names);
}

/// Without the smaller of the two bounds in `Io` the connection's task would panic here: the buffer of the library
/// is almost full when the second piece comes.
#[test]
fn a_head_as_large_as_the_buffer_may_come_in_two_pieces() {
    on_loopback(async {
        let limits = Limits {
            head: 16_384,
            ..Limits::START
        };
        let vault = Vault::with(World::default(), limits).await;
        // The second piece, with what follows it, is larger than the room that the first has left.
        let rest = api().bytes().repeat(60);
        let mut client = vault.connect().await;
        let head = library::head_of(16_384);
        client.send(&head[..9_000]).await;
        sleep(Duration::from_millis(50)).await;
        client.send([&head[9_000..], &rest].concat()).await;
        for _ in 0..61 {
            assert!(client.reply().await.status.contains(" 200 "));
        }
    });
}

#[test]
fn dpop_nonce_is_there_once_exactly_when_the_first_step_gave_one() {
    on_loopback(async {
        for (step, count) in [
            (Step::Passed, 1),
            (Step::Revoked, 0),
            (Step::WantsNonce, 1),
            (Step::NotValid, 0),
            (Step::Fault, 0),
            (Step::Suspended, 1),
            (Step::NotActive, 1),
            (Step::PasswordLoginNeeded, 1),
        ] {
            let vault = Vault::start(World::answering(step)).await;
            // The refusals behind the first step, and the work.
            for request in [
                api(),
                Request::new("POST", "/jmap"),
                api().with("Content-Encoding", "gzip"),
                Request::new("POST", "/jmap/upload/other"),
            ] {
                assert_eq!(vault.ask(&request).await.nonces(), count, "{step:?}");
            }
            // Those in front of it.
            for request in [
                Request::new("GET", "/"),
                Request::new("GET", "/jmap"),
                api().without("Host"),
                api().without("Authorization"),
                api().without("DPoP"),
            ] {
                assert_eq!(vault.ask(&request).await.nonces(), 0, "{step:?}");
            }
        }
    });
}

const ENROLMENT: &str = "POST /enrol/password/start HTTP/1.1\r\nHost: vault.example.org\r\n\
    Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";

/// An enrolment with a body of two bytes, on a runtime whose clock stands still until nothing else can go on: the
/// answer, if one comes, and how long it took.
fn enrolment_on_a_still_clock(world: World) -> (Option<String>, Duration) {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().start_paused(true).build().unwrap();
    runtime.block_on(async {
        let world = World {
            enrolment_passes: true,
            ..world
        };
        let vault = Vault::start(world).await;
        let mut client = vault.connect().await;
        let began = Instant::now();
        client.send(ENROLMENT).await;
        let mut answer = Vec::new();
        let mut byte = [0];
        let whole = timeout(Duration::from_hours(1), async {
            while !answer.ends_with(b"\r\n\r\n") && client.0.read(&mut byte).await.unwrap() == 1 {
                answer.push(byte[0]);
            }
        });
        whole.await.expect("no deadline ended the request");
        let took = began.elapsed();
        let answer = String::from_utf8(answer).unwrap().to_ascii_lowercase();
        ((!answer.is_empty()).then_some(answer), took)
    })
}

/// Part A runs under `Limits::work` and not under `Limits::check`.
#[test]
fn part_a_of_an_enrolment_may_take_longer_than_a_check() {
    let takes = Limits::START.check * 2;
    assert!(takes < Limits::START.work);
    let (answer, took) = enrolment_on_a_still_clock(World {
        enrolment_run: Some(takes),
        ..World::default()
    });
    let answer = answer.expect("part A was cut off");
    assert!(answer.starts_with("http/1.1 204 "), "{answer}");
    assert!(took >= takes, "{took:?}");
}

/// Each step of the proof has the deadline of a check. After the first step the answer keeps that step's nonce.
/// On a real clock: a still one jumps ahead between the server's write and our read.
#[test]
fn each_step_of_an_enrolment_has_the_deadline_of_a_check() {
    const CHECK: Duration = Duration::from_millis(300);
    /// Far past `CHECK`, and far short of the deadline of the work.
    const SOON: Duration = Duration::from_secs(10);
    on_loopback(async {
        for (hangs, nonce) in [(Hangs::FirstStep, false), (Hangs::SecondStep, true)] {
            let world = World {
                enrolment_passes: true,
                hangs: Some(hangs),
                ..World::default()
            };
            let limits = Limits {
                check: CHECK,
                ..Limits::START
            };
            let vault = Vault::with(world, limits).await;
            let began = Instant::now();
            let reply = timeout(SOON, vault.ask_bytes(ENROLMENT.as_bytes())).await;
            let reply = reply.expect("no deadline of a check ended the request");
            let took = began.elapsed();
            assert!(
                reply.status.starts_with("HTTP/1.1 500 "),
                "{hangs:?}: {reply:?}"
            );
            let field = ("dpop-nonce".to_owned(), NONCE.to_owned());
            assert_eq!(reply.fields.contains(&field), nonce, "{hangs:?}: {reply:?}");
            assert!(took >= CHECK, "{hangs:?}: {took:?}");
        }
    });
}

/// The second step gives no nonce: the answer has the first step's.
#[test]
fn an_enrolment_keeps_the_nonce_of_its_first_step() {
    let (answer, _) = enrolment_on_a_still_clock(World::default());
    let answer = answer.expect("no answer");
    assert!(answer.starts_with("http/1.1 500 "), "{answer}");
    assert!(
        answer.contains(&format!("\r\ndpop-nonce: {NONCE}\r\n")),
        "{answer}"
    );
}
