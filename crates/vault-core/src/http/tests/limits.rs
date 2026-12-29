//! The limits of a connection: how many, how long, and what is left of one.

use std::io::{self, ErrorKind, Write};
use std::sync::{Mutex, PoisonError, RwLock};

use hyper::body::Bytes;
use tokio::time::{Instant, sleep};

use super::fakes::{Step, World};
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
fn logged(text: &str) -> usize {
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
    let start = Limits::START;
    let made = |limits| Settings::new("https://vault.example.org".into(), limits).is_some();
    assert!(made(start));
    let hour = Duration::from_hours(1);
    let over = hour + Duration::from_nanos(1);
    for (limits, fits) in [
        (Limits { head: 0, ..start }, false),
        (
            Limits {
                head: 16_384,
                ..start
            },
            true,
        ),
        (
            Limits {
                head: 16_385,
                ..start
            },
            false,
        ),
        (Limits { fields: 0, ..start }, false),
        (
            Limits {
                fields: 8_192,
                ..start
            },
            true,
        ),
        (
            Limits {
                fields: 8_193,
                ..start
            },
            false,
        ),
        (
            Limits {
                buffer: 8_191,
                ..start
            },
            false,
        ),
        (
            Limits {
                buffer: 8_192,
                ..start
            },
            true,
        ),
        (
            Limits {
                buffer: 65_536,
                ..start
            },
            true,
        ),
        (
            Limits {
                buffer: 65_537,
                ..start
            },
            false,
        ),
        (
            Limits {
                read: Duration::ZERO,
                ..start
            },
            false,
        ),
        (
            Limits {
                read: hour,
                ..start
            },
            true,
        ),
        (
            Limits {
                read: over,
                ..start
            },
            false,
        ),
        (
            Limits {
                write: Duration::ZERO,
                ..start
            },
            false,
        ),
        (
            Limits {
                write: hour,
                ..start
            },
            true,
        ),
        (
            Limits {
                write: over,
                ..start
            },
            false,
        ),
        (
            Limits {
                connections: 0,
                ..start
            },
            false,
        ),
        (
            Limits {
                connections: 1,
                ..start
            },
            true,
        ),
        (
            Limits {
                connections: usize::MAX,
                ..start
            },
            false,
        ),
    ] {
        assert_eq!(made(limits), fits, "{limits:?}");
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
        connections,
    } = Limits::START;
    assert_eq!((head, fields, buffer), (8_192, 32, 16_384));
    assert_eq!((read.as_secs(), write.as_secs()), (30, 30));
    assert_eq!(connections, 1_000);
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

    async fn accept(&mut self) -> io::Result<TcpStream> {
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
            let settings = Settings::new(String::new(), Limits::START).unwrap();
            let listener = Failing(bound, kinds);
            tokio::spawn(listen(
                listener,
                settings,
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
            answer: Some(Bytes::from(vec![b'a'; 64 << 20])),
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
            answer: Some(Bytes::from(vec![b'a'; long])),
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
    let marked = |request: Request| request.with("Zqmarkerqz", marker);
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
                let reply = vault.ask(&marked(request.clone())).await;
                let text = format!("{reply:?}").to_ascii_lowercase();
                assert!(!text.contains(marker), "{text}");
            }
        }
    });
    assert_eq!(logged(marker), 0);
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
