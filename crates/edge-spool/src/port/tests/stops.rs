//! A stopped spool, a call that hangs, and a link that flaps.

use std::io;

use inkfold_evp::{HANDSHAKE, PROTO, Welcome};

use super::*;
use crate::attempts::{Connect, Notice as LinkNotice, keep_up};
use crate::link::Times;

/// Gives one connection after another, and counts them. The vault's ends wait in `vaults`.
struct Dial {
    world: Arc<World>,
    vaults: Mutex<Vec<Vault>>,
    calls: AtomicUsize,
    /// No vault answers.
    down: bool,
}

impl Connect for Dial {
    type Stream = DuplexStream;

    async fn connect(&self) -> io::Result<DuplexStream> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.down {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        let (edge, mut stream) = duplex(NARROW);
        let welcome = VaultToEdge::Welcome(Welcome { proto: PROTO });
        stream.write_all(&bytes(welcome)).await?;
        let vault = Vault::new(stream, &self.world);
        self.vaults.lock().unwrap().push(vault);
        Ok(edge)
    }
}

/// Waits until no blocking step runs: the paused clock stands still before that. Otherwise one could look for a file
/// while [`stop_the_spool`] has moved the directory away.
async fn quiet() {
    sleep(seconds(1)).await;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stops {
    BeforeAPass,
    BeforeAFirstRead,
    BetweenTwoPieces,
    InADeletion,
    WhileTheLinkIsDown,
}

#[test]
fn a_stopped_spool_ends_one_connection_and_no_other_begins() {
    for at in [
        Stops::BeforeAPass,
        Stops::BeforeAFirstRead,
        Stops::BetweenTwoPieces,
        Stops::InADeletion,
        Stops::WhileTheLinkIsDown,
    ] {
        let edge = Edge::start(World::new());
        let one = key(1, 1);
        edge.store([(one, 3 * 65_536)]);
        paused(async {
            let dial = Dial {
                world: Arc::clone(&edge.world),
                vaults: Mutex::default(),
                calls: AtomicUsize::new(0),
                down: at == Stops::WhileTheLinkIsDown,
            };
            let ends = Mutex::new(Vec::new());
            let hear = |notice| {
                if let LinkNotice::Ended(ended) = notice {
                    ends.lock().unwrap().push(ended.why);
                }
            };
            let mut link = new_link();
            let up = keep_up(&mut link, &dial, &edge.port, HANDSHAKE, &hear);
            // Before the link has its first turn.
            let mut permit = Arc::clone(&edge.port.one_reading).try_acquire_owned().ok();
            if at != Stops::BeforeAFirstRead {
                permit = None;
            }
            let script = async {
                match at {
                    Stops::BeforeAPass => {
                        until(|| edge.port.shared.book().offered.len() == 1).await;
                        // The next pass finds it.
                        quiet().await;
                        stop_the_spool(&edge);
                    }
                    Stops::BeforeAFirstRead => {
                        let given = || {
                            let book = edge.port.shared.book();
                            book.offered.len() == 1 && book.fresh.is_empty()
                        };
                        until(given).await;
                        quiet().await;
                        stop_the_spool(&edge);
                        drop(permit);
                    }
                    Stops::BetweenTwoPieces => {
                        until(|| dial.vaults.lock().unwrap().len() == 1).await;
                        let mut vault = dial.vaults.lock().unwrap().pop().unwrap();
                        vault.hello().await;
                        assert!(matches!(vault.frame().await, Some(Got::Deliver(_, false))));
                        quiet().await;
                        stop_the_spool(&edge);
                        // What was read before still comes, and then the end: no stop.
                        while let Some(got) = vault.frame().await {
                            assert!(matches!(got, Got::Piece(false)));
                        }
                    }
                    Stops::InADeletion => {
                        until(|| dial.vaults.lock().unwrap().len() == 1).await;
                        let mut vault = dial.vaults.lock().unwrap().pop().unwrap();
                        vault.hello().await;
                        assert!(vault.record().await.unwrap() == one);
                        vault.commit(one);
                        let (ready, away) = (edge.world.dir.ready(), edge.world.dir.0.join("away"));
                        edge.works.store(false, Ordering::SeqCst);
                        vault.ack(one).await;
                        until(|| !edge.port.shared.book().deletions.is_empty()).await;
                        fs::rename(&ready, &away).unwrap();
                        edge.works.store(true, Ordering::SeqCst);
                        until(|| edge.stop.is_raised()).await;
                        fs::rename(&away, &ready).unwrap();
                        assert!(vault.frame().await.is_none());
                    }
                    Stops::WhileTheLinkIsDown => {
                        until(|| dial.calls.load(Ordering::SeqCst) == 3).await;
                        quiet().await;
                        stop_the_spool(&edge);
                    }
                }
            };
            let began = Instant::now();
            let both = edge.beside_work(soon(async { tokio::join!(up, script) }));
            let both = Box::pin(both);
            assert_eq!(both.await.0, Err(SpoolStopped), "{at:?}");
            // The pass after a minute finds it at the latest.
            assert!(began.elapsed() <= seconds(70), "{at:?}");
            let ends = ends.lock().unwrap().clone();
            if at == Stops::WhileTheLinkIsDown {
                assert_eq!(ends, []);
            } else {
                assert_eq!(ends, [End::SpoolStopped], "{at:?}");
                assert_eq!(dial.calls.load(Ordering::SeqCst), 1);
            }
            // It has ended for good, and at once.
            assert_eq!(soon(edge.port.work()).await, SpoolStopped);
        });
        assert!(edge.world.dir.file(one).exists(), "{at:?}");
        assert_eq!(edge.notices(), [], "{at:?}");
        edge.world.check();
    }
}

impl Vault {
    async fn hello(&mut self) {
        let mut hello = [0; 6];
        self.stream.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, [0, 0, 0, 2, 1, 1]);
    }
}

/// The line about calls that hang comes from [`Calls`], and a hung read is in it also after its link has ended.
#[test]
fn a_first_read_that_hangs_is_among_the_calls_that_are_watched() {
    let edge = Edge::start(World::new());
    edge.store([(key(1, 1), 9)]);
    paused(edge.beside_work(async {
        let hold = hold_reads(&edge);
        let mut link = new_link();
        let hangs = || edge.calls.longer_than(Duration::from_millis(50)).0 == 1;
        edge.connect(&mut link, PIPE, async |_vault: Vault| spin(hangs).await)
            .await;
        assert_eq!(edge.running(), 1);
        drop(hold);
        edge.deliver_all(&mut link).await;
        until(|| edge.running() == 0).await;
    }));
}

#[test]
fn a_flapping_link_never_has_two_reads() {
    let edge = Edge::start(World::new());
    edge.store((1..=4).map(|record| (key(record, 1), 100_000)));
    let times = Times {
        ping_every: seconds(1),
        ..REAL
    };
    let mut link = Link::new(OFFERED, 7, times);
    paused(edge.beside_work(async {
        let permit = Arc::clone(&edge.port.one_reading)
            .try_acquire_owned()
            .unwrap();
        for record in 0..20 {
            let flaps = async |mut vault: Vault| {
                edge.store([(key(10 + record, 2), 1)]);
                let got = timeout(seconds(5), vault.record()).await;
                assert!(got.is_err(), "a record was read without the permit");
                vault.pings
            };
            let (_, pings) = edge.connect(&mut link, PIPE, flaps).await;
            assert!(pings >= 4, "{pings}");
            assert_eq!(edge.running(), 0);
            // The link takes what is new meanwhile.
            assert!(edge.port.shared.book().fresh.is_empty());
        }
        drop(permit);
        // Breaks in the middle of a record, whose read must be over before the next one begins.
        for _ in 0..20 {
            let breaks = async |mut vault: Vault| {
                until(|| edge.port.one_reading.available_permits() == 0).await;
                timeout(seconds(5), vault.frame()).await.ok();
            };
            edge.connect(&mut link, NARROW, breaks).await;
        }
        edge.deliver_all(&mut link).await;
    }));
    // No good record was taken for a missing one because its old mark was still there.
    assert_eq!(edge.notices(), []);
}

#[test]
fn a_second_read_waits_until_the_first_body_is_over() {
    let edge = Edge::start(World::new());
    let [one, two] = [key(1, 1), key(2, 1)];
    edge.commit([(one, 100_000), (two, 9)]);
    paused(async {
        let record = edge.port.read(one).await.unwrap();
        let second = timeout(seconds(5), edge.port.read(two)).await;
        assert!(second.is_err(), "two reads at a time");
        let never = AtomicBool::new(false);
        let mut out = Vec::new();
        let sent = edge.port.deliver(record, &never, &mut out).await;
        // The body is over. The right to delete it does not hold up the next read.
        drop(edge.port.read(two).await.unwrap());
        drop(sent);
        // Dropped, both can be read again at once.
        drop(edge.port.read(one).await.unwrap());
        drop(edge.port.read(two).await.unwrap());
    });
    assert_eq!(edge.notices(), []);
}
