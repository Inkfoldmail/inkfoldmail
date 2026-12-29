//! The attempts against a connector that notes its calls, on tokio's paused clock. The times are written out from
//! SCR-055.

use std::collections::{BTreeSet, VecDeque};
use std::future::pending;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use inkfold_evp::{HANDSHAKE, VaultToEdge, Welcome};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt, DuplexStream, Join, duplex};
use tokio::time::{Instant, sleep, timeout};
use tokio::{join, select};

use super::{Connect, Notice, keep_up};
use crate::link::tests::fakes::{
    Body, FakePort, REAL, Reading, SMALL, TICK, ack, bytes, link, nack, paused, seconds, soon,
};
use crate::link::tests::reading::Counted;
use crate::link::{End, Ended, Link, NotRead, NotWhole, SpoolStopped};

const PIPE: usize = 8192;
const DAY: u64 = 86_400;
const HELLO: [u8; 6] = [0, 0, 0, 2, 1, 1];

type Edge = Join<Counted, DuplexStream>;

/// The vault's end of one connection.
struct Vault {
    to_edge: DuplexStream,
    from_edge: DuplexStream,
    /// How many bytes the edge has taken from it.
    taken: Arc<AtomicUsize>,
}

/// What an attempt meets.
enum Meets {
    Refusal,
    /// Nothing, for ever.
    Silence,
    /// A connection, after this time.
    Vault(Duration, Edge),
}

struct Dial {
    begin: Instant,
    /// When each attempt began.
    calls: Mutex<Vec<Duration>>,
    next: Mutex<VecDeque<Meets>>,
    /// What it meets when `next` is empty.
    hangs: bool,
    notices: Mutex<Vec<Notice>>,
}

impl Dial {
    fn new(hangs: bool) -> Self {
        Self {
            begin: Instant::now(),
            calls: Mutex::default(),
            next: Mutex::default(),
            hangs,
            notices: Mutex::default(),
        }
    }

    fn meets(&self, what: Meets) {
        self.next.lock().unwrap().push_back(what);
    }

    /// The next attempt finds a vault, which has said this already.
    async fn vault_after(&self, wait: Duration, said: &[u8]) -> Vault {
        let (mut to_edge, input) = duplex(PIPE.max(said.len()));
        let (from_edge, output) = duplex(PIPE);
        let taken = Arc::new(AtomicUsize::new(0));
        to_edge.write_all(said).await.unwrap();
        let edge = io::join(Counted(input, Arc::clone(&taken)), output);
        self.meets(Meets::Vault(wait, edge));
        Vault {
            to_edge,
            from_edge,
            taken,
        }
    }

    async fn vault(&self, said: &[u8]) -> Vault {
        self.vault_after(Duration::ZERO, said).await
    }

    /// When the attempts began, in whole seconds.
    fn calls(&self) -> Vec<u64> {
        let calls = self.calls.lock().unwrap();
        let whole = |call: &Duration| {
            assert!(call.subsec_millis() < 500, "{call:?}");
            call.as_secs()
        };
        calls.iter().map(whole).collect()
    }

    fn notices(&self) -> Vec<Notice> {
        self.notices.lock().unwrap().clone()
    }

    /// Keeps the link up until `work` is done, and drops it then.
    async fn during<T>(
        &self,
        link: &mut Link,
        port: &FakePort,
        work: impl Future<Output = T>,
    ) -> T {
        let notice = |notice| self.notices.lock().unwrap().push(notice);
        let up = keep_up(link, self, port, HANDSHAKE, &notice);
        is_send(&up);
        select! {
            Err(stopped) = up => panic!("{stopped:?}"),
            done = soon(work) => done,
        }
    }
}

/// The runtime of the binary may move the task.
fn is_send(_: &impl Send) {}

impl Connect for Dial {
    type Stream = Edge;

    async fn connect(&self) -> io::Result<Edge> {
        self.calls.lock().unwrap().push(self.begin.elapsed());
        let next = self.next.lock().unwrap().pop_front();
        match next {
            Some(Meets::Vault(wait, edge)) => {
                sleep(wait).await;
                Ok(edge)
            }
            None if !self.hangs => Err(io::ErrorKind::ConnectionRefused.into()),
            Some(Meets::Refusal) => Err(io::ErrorKind::ConnectionRefused.into()),
            Some(Meets::Silence) | None => pending().await,
        }
    }
}

impl Vault {
    async fn hello(&mut self) {
        let mut hello = [0; 6];
        soon(self.from_edge.read_exact(&mut hello)).await.unwrap();
        assert_eq!(hello, HELLO);
    }

    async fn record(&mut self, port: &FakePort) -> u8 {
        let mut body = [0; 8];
        soon(self.from_edge.read_exact(&mut body)).await.unwrap();
        let (record, size) = port.next_begun();
        assert_eq!(size, body.len());
        record
    }

    async fn say(&mut self, bytes: &[u8]) {
        soon(self.to_edge.write_all(bytes)).await.unwrap();
    }
}

fn welcome(proto: u16) -> Vec<u8> {
    bytes(VaultToEdge::Welcome(Welcome { proto }))
}

fn ended(why: End) -> Notice {
    Notice::Ended(Ended {
        why,
        not_in_flight: 0,
    })
}

#[test]
fn an_answer_in_the_same_write_as_the_welcome_reaches_the_link() {
    paused(async {
        let dial = Dial::new(false);
        let port = FakePort::default();
        let mut vault = dial.vault(&[welcome(1), ack(9)].concat()).await;
        let work = async {
            vault.hello().await;
            sleep(TICK).await;
            drop(vault);
            sleep(TICK).await;
        };
        dial.during(&mut link(), &port, work).await;
        let closed = Ended {
            why: End::Closed,
            not_in_flight: 1,
        };
        assert_eq!(dial.notices(), [Notice::Ended(closed)]);
    });
}

#[test]
fn each_way_to_lose_an_attempt_waits_longer_and_the_window_does_not_hear_of_it() {
    paused(async {
        let dial = Dial::new(false);
        let port = FakePort::default();
        port.add([1]);
        let mut link = link();
        let mut first = dial.vault(&welcome(1)).await;
        let work = async {
            first.hello().await;
            assert_eq!(first.record(&port).await, 1);
            // It has to wait for longer than all the attempts below take.
            first.say(&nack(1, 1000)).await;
            let refused = Instant::now();
            sleep(TICK).await;

            dial.meets(Meets::Refusal);
            let gone = dial.vault(&[]).await;
            drop(gone);
            let wrong = dial.vault(&ack(1)).await;
            dial.meets(Meets::Silence);
            let other = dial.vault(&welcome(2)).await;
            let mut fits = dial.vault(&welcome(1)).await;
            drop(first);
            fits.hello().await;
            // The end at 0, then 5, 10, 20, 40, 30 and 80, and 160 s.
            assert_eq!(dial.calls(), [0, 5, 15, 35, 75, 185, 345]);
            assert_eq!(fits.record(&port).await, 1);
            let waited = refused.elapsed();
            assert!((seconds(1000)..seconds(1000) + TICK).contains(&waited));
            drop((wrong, other));

            // A link that was up: the waits begin again at 5 s.
            let lost = dial.begin.elapsed().as_secs();
            drop(fits);
            sleep(seconds(6)).await;
            assert_eq!(dial.calls()[7..], [lost + 5]);
        };
        dial.during(&mut link, &port, work).await;
        let other = Notice::OtherVersion { ours: 1, vault: 2 };
        let expected = [ended(End::Closed), other, ended(End::Closed)];
        assert_eq!(dial.notices(), expected);
    });
}

#[test]
fn a_vault_with_another_version_is_asked_ever_more_rarely_and_told_nothing() {
    paused(async {
        let dial = Dial::new(false);
        let mut vaults: Vec<_> = Vec::new();
        for _ in 0..200 {
            vaults.push(dial.vault(&welcome(2)).await);
        }
        let port = FakePort::default();
        port.add([1]);
        dial.during(&mut link(), &port, sleep(seconds(DAY))).await;

        let calls = dial.calls();
        let waits: Vec<_> = calls.windows(2).map(|pair| pair[1] - pair[0]).collect();
        assert_eq!(waits[..9], [5, 10, 20, 40, 80, 160, 320, 600, 600]);
        assert!(waits[9..].iter().all(|wait| *wait == 600));
        assert!(waits.len() > 100);
        let other = Notice::OtherVersion { ours: 1, vault: 2 };
        assert_eq!(dial.notices(), [other]);
        for vault in &mut vaults[..calls.len()] {
            let mut got = Vec::new();
            vault.from_edge.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, HELLO);
        }
        assert_eq!(port.begun(), 0);
    });
}

/// The vault does not wait for the next attempt to see that the edge has left.
#[test]
fn after_another_version_the_connection_is_closed_at_once() {
    paused(async {
        let dial = Dial::new(false);
        let mut vault = dial.vault(&welcome(0)).await;
        let work = async {
            vault.hello().await;
            assert_eq!(vault.from_edge.read(&mut [0; 9]).await.unwrap(), 0);
            assert!(dial.begin.elapsed() < TICK);
        };
        dial.during(&mut link(), &FakePort::default(), work).await;
    });
}

#[test]
fn another_version_is_told_again_if_it_changed_or_a_link_was_up() {
    paused(async {
        let dial = Dial::new(false);
        let mut vaults = Vec::new();
        for proto in [2, 2, 3, 3, 2, 1, 2] {
            vaults.push(dial.vault(&welcome(proto)).await);
        }
        let work = async {
            sleep(seconds(200)).await;
            // The sixth is up.
            assert_eq!(dial.calls().len(), 6);
            drop(vaults.remove(5));
            sleep(seconds(6)).await;
        };
        dial.during(&mut link(), &FakePort::default(), work).await;
        let other = |vault| Notice::OtherVersion { ours: 1, vault };
        let up = ended(End::Closed);
        assert_eq!(dial.notices(), [other(2), other(3), other(2), up, other(2)]);
    });
}

#[test]
fn inv_5_a_first_frame_that_claims_1_mib_is_refused_at_five_bytes() {
    paused(async {
        let dial = Dial::new(false);
        let said = [&[0, 0x10, 0, 0, 0x85][..], &vec![0; 1 << 20]].concat();
        let vault = dial.vault(&said).await;
        let work = sleep(seconds(6));
        dial.during(&mut link(), &FakePort::default(), work).await;
        assert_eq!(vault.taken.load(Ordering::Relaxed), 5);
        assert_eq!(dial.calls(), [0, 5]);
        assert_eq!(dial.notices(), []);
    });
}

#[test]
fn a_start_that_hangs_ends_30_s_after_the_call_of_connect() {
    // In `connect`, and with that many bytes of the `Welcome`.
    for said in [None, Some(0), Some(4), Some(5)] {
        for connects in [Duration::ZERO, seconds(29)] {
            paused(async {
                let dial = Dial::new(false);
                let mut vault = None;
                if let Some(said) = said {
                    vault = Some(dial.vault_after(connects, &welcome(1)[..said]).await);
                } else {
                    dial.meets(Meets::Silence);
                }
                let work = sleep(seconds(36));
                dial.during(&mut link(), &FakePort::default(), work).await;
                let calls = dial.calls.lock().unwrap();
                let second = seconds(35)..seconds(35) + TICK;
                assert!(second.contains(&calls[1]), "{said:?} {calls:?}");
                drop(vault);
            });
        }
    }
}

/// The edge is held up: nobody polls it while the last byte comes and its time runs out.
#[test]
fn a_welcome_that_came_in_time_and_is_read_late_counts() {
    paused(async {
        let dial = Dial::new(false);
        let port = FakePort::default();
        port.add([1]);
        let mut vault = dial.vault(&welcome(1)[..5]).await;
        let mut link = link();
        let mut up = pin!(keep_up(&mut link, &dial, &port, HANDSHAKE, &|_| ()));
        assert!(timeout(seconds(29), &mut up).await.is_err());
        vault.hello().await;
        vault.say(&welcome(1)[5..]).await;
        sleep(seconds(5)).await;
        select! {
            Err(stopped) = up => panic!("{stopped:?}"),
            record = vault.record(&port) => assert_eq!(record, 1),
        }
        assert_eq!(dial.calls(), [0]);
    });
}

/// The numbers are SCR-055's: "Three days are 438 attempts if each fails at once and 418 if each takes 30 s."
#[test]
fn three_days_without_a_vault() {
    for (hangs, attempts) in [(false, 438), (true, 418)] {
        paused(async {
            let dial = Dial::new(hangs);
            let port = FakePort::default();
            let work = async {
                sleep(seconds(3 * DAY)).await;
                assert_eq!(dial.calls().len(), attempts);
                let mut vault = dial.vault(&welcome(1)).await;
                vault.hello().await;
                let lost = dial.begin.elapsed().as_secs();
                drop(vault);
                sleep(seconds(6)).await;
                assert_eq!(dial.calls()[attempts + 1..], [lost + 5]);
            };
            dial.during(&mut link(), &port, work).await;
        });
    }
}

/// Where the first link is cut.
#[derive(Clone, Copy, Debug)]
enum Cut {
    /// Before the `Welcome`.
    Greeting,
    /// After so many whole records, inside the next one if there is one.
    Records(usize),
    /// After the answers to so many of the four, inside the next answer.
    Answers(usize),
    /// The vault goes silent behind the four records, and holds the connection open.
    Silence,
    /// The caller drops the future.
    Dropped,
}

#[test]
fn wherever_the_link_is_cut_each_record_arrives_and_is_delivered_once() {
    let records = (0..=4).map(Cut::Records);
    let answers = (0..4).map(Cut::Answers);
    let others = [Cut::Greeting, Cut::Silence, Cut::Dropped];
    for cut in records.chain(answers).chain(others) {
        paused(async {
            let dial = Dial::new(false);
            let port = FakePort::default();
            port.add(1..=4);
            let mut link = Link::new(64, 7, REAL);
            // The records that a vault has read whole.
            let mut stored = BTreeSet::new();
            let said = match cut {
                Cut::Greeting => Vec::new(),
                _ => welcome(1),
            };
            let mut vault = dial.vault(&said).await;
            let work = async {
                vault.hello().await;
                let whole = match cut {
                    Cut::Greeting => 0,
                    Cut::Records(whole) => whole,
                    _ => 4,
                };
                if let Cut::Records(whole @ ..4) = cut {
                    // The rest of the next one never comes.
                    let next = u8::try_from(whole).unwrap() + 1;
                    let takes = seconds(20);
                    port.body(next, Body { takes, ..SMALL });
                }
                for _ in 0..whole {
                    stored.insert(vault.record(&port).await);
                }
                match cut {
                    Cut::Records(..4) => {
                        soon(vault.from_edge.read_u8()).await.unwrap();
                    }
                    Cut::Answers(whole) => {
                        let answers: Vec<_> = (1..=4).flat_map(ack).collect();
                        vault.say(&answers[..whole * 37 + 20]).await;
                        sleep(TICK).await;
                        assert_eq!(port.delivered().len(), whole);
                    }
                    Cut::Silence => sleep(seconds(121)).await,
                    Cut::Dropped => return,
                    _ => {}
                }
                drop(vault);
                sleep(TICK).await;
            };
            dial.during(&mut link, &port, work).await;
            assert!(
                port.delivered()
                    .iter()
                    .all(|record| stored.contains(record))
            );
            for record in 1..=4 {
                port.body(record, SMALL);
            }
            port.forget_begun();

            // Opening and Greeting fail too before the link is up again.
            dial.meets(Meets::Refusal);
            drop(dial.vault(&[]).await);
            let mut vault = dial.vault(&welcome(1)).await;
            let work = async {
                vault.hello().await;
                while port.delivered().len() < 4 {
                    let record = vault.record(&port).await;
                    stored.insert(record);
                    vault.say(&ack(record)).await;
                    sleep(TICK).await;
                }
            };
            dial.during(&mut link, &port, work).await;
            let mut delivered = port.delivered();
            delivered.sort_unstable();
            assert_eq!(delivered, [1, 2, 3, 4], "{cut:?}");
            assert!(stored.into_iter().eq(1..=4), "{cut:?}");
        });
    }
}

/// Where the spool stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stops {
    BeforeTheFirstAttempt,
    Opening,
    Greeting,
    /// An attempt failed.
    Waiting,
    Idle,
    Reading,
    /// The connection takes no more of the record.
    Writing,
    /// In the same turn the connection takes bytes again.
    WritingGoesOn,
    Unanswered,
    /// A link was up and is lost.
    Lost,
    /// Only the first read says so.
    InTheRead,
    /// Only the port's `deliver` says so.
    InTheRecord,
}

impl Stops {
    /// Its port, and how many bytes go out behind the `Hello`.
    fn port(self) -> (FakePort, usize) {
        let port = FakePort::default();
        let mut written = 0;
        match self {
            Self::Reading => port.reading(
                1,
                Reading {
                    takes: seconds(100),
                    fails: None,
                },
            ),
            Self::InTheRead => {
                let fails = Some(NotRead::Spool);
                port.reading(
                    1,
                    Reading {
                        takes: seconds(3),
                        fails,
                    },
                );
            }
            Self::Writing | Self::WritingGoesOn => {
                port.body(
                    1,
                    Body {
                        size: 3 * PIPE,
                        piece: 100,
                        ..SMALL
                    },
                );
                written = PIPE;
            }
            Self::InTheRecord => {
                let breaks = Some((4, Some(NotWhole::Spool)));
                port.body(
                    1,
                    Body {
                        piece: 4,
                        breaks,
                        ..SMALL
                    },
                );
                written = 4;
            }
            Self::Unanswered => written = 4 * SMALL.size,
            _ => {}
        }
        (port, written)
    }
}

/// SCR-054, decision 4: "no attempt follows in this process".
#[test]
fn a_stopped_spool_ends_one_connection_at_most_and_no_other_is_opened() {
    let up = [
        Stops::Idle,
        Stops::Reading,
        Stops::Writing,
        Stops::WritingGoesOn,
        Stops::Unanswered,
        Stops::InTheRead,
        Stops::InTheRecord,
    ];
    let down = [
        Stops::BeforeTheFirstAttempt,
        Stops::Opening,
        Stops::Greeting,
        Stops::Waiting,
        Stops::Lost,
    ];
    // `select!` begins at a random branch, so one run may miss an order that matters.
    for stops in [&up[..], &down].concat().repeat(50) {
        paused(async {
            let dial = Dial::new(false);
            let (port, mut written) = stops.port();
            let mut vault = None;
            match stops {
                Stops::BeforeTheFirstAttempt => port.stop_the_spool(),
                Stops::Opening => dial.meets(Meets::Silence),
                Stops::Greeting => vault = Some(dial.vault(&[]).await),
                Stops::Waiting => {}
                _ => vault = Some(dial.vault(&welcome(1)).await),
            }
            let work = async {
                if let Some(vault) = &mut vault {
                    vault.hello().await;
                }
                sleep(seconds(3)).await;
                match stops {
                    Stops::Idle | Stops::Lost => {}
                    Stops::Unanswered => port.add(1..=5),
                    _ => port.add([1]),
                }
                if stops == Stops::Lost {
                    vault = None;
                }
                sleep(TICK).await;
                if stops == Stops::WritingGoesOn {
                    let from_edge = &mut vault.as_mut().unwrap().from_edge;
                    from_edge.read_exact(&mut [0; 1000]).await.unwrap();
                    written -= 1000;
                }
                if !matches!(stops, Stops::InTheRead | Stops::InTheRecord) {
                    port.stop_the_spool();
                }
            };
            let notice = |notice| dial.notices.lock().unwrap().push(notice);
            let mut link = link();
            let up_to_the_stop = async {
                let kept = keep_up(&mut link, &dial, &port, HANDSHAKE, &notice);
                let kept = timeout(seconds(DAY), kept).await;
                (kept, dial.begin.elapsed())
            };
            let ((kept, at), ()) = join!(up_to_the_stop, work);
            assert_eq!(kept, Ok(Err(SpoolStopped)), "{stops:?}");
            let expected = match stops {
                Stops::BeforeTheFirstAttempt => Duration::ZERO,
                // The read begins at 3 s and takes 3 s.
                Stops::InTheRead => seconds(6),
                _ => seconds(3),
            };
            assert!(
                (expected..expected + TICK * 3).contains(&at),
                "{stops:?} {at:?}"
            );
            let calls = usize::from(stops != Stops::BeforeTheFirstAttempt);
            assert_eq!(dial.calls().len(), calls, "{stops:?}");
            let told = match stops {
                Stops::Lost => vec![ended(End::Closed)],
                _ if up.contains(&stops) => vec![ended(End::SpoolStopped)],
                _ => vec![],
            };
            assert_eq!(dial.notices(), told, "{stops:?}");
            assert_eq!(port.held(), 0);
            assert_eq!(port.delivered(), []);
            if let Some(mut vault) = vault {
                let mut got = Vec::new();
                vault.from_edge.read_to_end(&mut got).await.unwrap();
                assert_eq!(got.len(), written, "{stops:?}");
            }
        });
    }
}

#[test]
fn inv_7_a_notice_shows_names_and_numbers_only() {
    let other = Notice::OtherVersion { ours: 1, vault: 2 };
    assert_eq!(format!("{other:?}"), "OtherVersion { ours: 1, vault: 2 }");
    assert_eq!(format!("{:?}", Notice::NoAnswer), "NoAnswer");
    assert_eq!(format!("{:?}", Notice::MayBeBad(2)), "MayBeBad(2)");
    for (why, name) in [
        (End::Silent, "Silent"),
        (End::Stuck, "Stuck"),
        (End::SpoolStopped, "SpoolStopped"),
    ] {
        let expected = format!("Ended(Ended {{ why: {name}, not_in_flight: 0 }})");
        assert_eq!(format!("{:?}", ended(why)), expected);
    }
}
