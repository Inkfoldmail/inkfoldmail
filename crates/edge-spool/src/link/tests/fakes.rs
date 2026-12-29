//! **No `Deliver` is made up here.** The port writes filler bytes without a header, a length or an id. How many
//! they are, and for which record, reaches the vault through [`FakePort`], which both share, and never through
//! the stream. What the vault sends are real frames.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use inkfold_evp::{Ack, Key, Nack, PING_EVERY, SILENT, Uuid, VaultToEdge};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex, join};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use crate::link::{Ended, Link, NotWhole, Port, Stream, Times};

/// The time for a frame in these tests.
pub const WAIT: Duration = Duration::from_secs(20);
/// tokio's timers fire up to a millisecond late.
pub const TICK: Duration = Duration::from_millis(2);
const FILLER: u8 = 0xee;

pub fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

pub fn paused(work: impl Future<Output = ()>) {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_time().start_paused(true).build().unwrap();
    runtime.block_on(work);
}

/// A test that is stuck fails: on the paused clock a year is over at once.
pub async fn soon<T>(work: impl Future<Output = T>) -> T {
    let year = seconds(365 * 86_400);
    timeout(year, work).await.expect("nothing happens any more")
}

/// Records are numbered in these tests.
pub fn key(record: u8) -> Key {
    Key {
        delivery_id: [record; 16],
        account: [0xa0; 16],
    }
}

fn number(key: Key) -> u8 {
    key.delivery_id[0]
}

/// How the port writes a record: `size` bytes, over `takes`.
#[derive(Clone, Copy)]
pub struct Body {
    pub size: usize,
    pub takes: Duration,
    /// Give up after this many bytes.
    pub stops_at: Option<usize>,
}

pub const SMALL: Body = Body {
    size: 8,
    takes: Duration::ZERO,
    stops_at: None,
};

#[derive(Default)]
pub struct FakePort {
    waiting: Mutex<VecDeque<u8>>,
    news: Notify,
    bodies: Mutex<BTreeMap<u8, Body>>,
    /// The bodies that were begun and that the vault has not looked at yet.
    begun: Mutex<VecDeque<(u8, usize)>>,
    delivered: Mutex<Vec<u8>>,
    bundles: Mutex<Vec<Vec<u8>>>,
}

impl FakePort {
    pub fn add(&self, records: impl IntoIterator<Item = u8>) {
        self.waiting.lock().unwrap().extend(records);
        self.news.notify_one();
    }

    pub fn body(&self, record: u8, body: Body) {
        self.bodies.lock().unwrap().insert(record, body);
    }

    /// How many records it still has to give.
    pub fn waiting(&self) -> usize {
        self.waiting.lock().unwrap().len()
    }

    /// How many bodies were begun that the vault has not looked at.
    pub fn begun(&self) -> usize {
        self.begun.lock().unwrap().len()
    }

    /// The next body that was begun, for the vault to look at: the record and its size.
    pub fn next_begun(&self) -> (u8, usize) {
        self.begun.lock().unwrap().pop_front().unwrap()
    }

    /// The vault will not look at them any more: the connection is over.
    pub fn forget_begun(&self) {
        self.begun.lock().unwrap().clear();
    }

    pub fn delivered(&self) -> Vec<u8> {
        self.delivered.lock().unwrap().clone()
    }

    pub fn bundles(&self) -> Vec<Vec<u8>> {
        self.bundles.lock().unwrap().clone()
    }
}

impl Port for FakePort {
    async fn next(&self) -> Key {
        loop {
            let news = self.news.notified();
            if let Some(record) = self.waiting.lock().unwrap().pop_front() {
                return key(record);
            }
            news.await;
        }
    }

    async fn deliver(
        &self,
        key: Key,
        out: &mut (impl AsyncWrite + Unpin + Send),
    ) -> Result<(), NotWhole> {
        let record = number(key);
        let body = self.bodies.lock().unwrap().get(&record).copied();
        let body = body.unwrap_or(SMALL);
        self.begun.lock().unwrap().push_back((record, body.size));
        let filler = vec![FILLER; body.stops_at.unwrap_or(body.size)];
        let (last, first) = filler.split_last().ok_or(NotWhole::Record)?;
        let failed = |_| NotWhole::Stream;
        out.write_all(first).await.map_err(failed)?;
        if body.takes > Duration::ZERO {
            sleep(body.takes).await;
        }
        out.write_all(&[*last]).await.map_err(failed)?;
        match body.stops_at {
            Some(_) => Err(NotWhole::Record),
            None => Ok(()),
        }
    }

    fn delivered(&self, key: Key) {
        self.delivered.lock().unwrap().push(number(key));
    }

    fn key_bundle(&self, signed: &[u8]) {
        self.bundles.lock().unwrap().push(signed.to_vec());
    }
}

/// The vault's end of one connection. Two pipes, so that each direction can fail alone.
pub struct Vault {
    pub to_edge: DuplexStream,
    pub from_edge: DuplexStream,
    pub port: Arc<FakePort>,
    link: JoinHandle<(Link, Ended)>,
}

impl Vault {
    /// Connects `link`. `pipe` is how many bytes fit into each direction.
    pub fn connect(link: Link, port: &Arc<FakePort>, pipe: usize) -> Self {
        Self::connect_over(link, port, pipe, join)
    }

    /// Connects `link` over what `stream` makes of its reading and its writing pipe.
    pub fn connect_over<S: Stream + 'static>(
        mut link: Link,
        port: &Arc<FakePort>,
        pipe: usize,
        stream: impl FnOnce(DuplexStream, DuplexStream) -> S,
    ) -> Self {
        let (to_edge, input) = duplex(pipe);
        let (from_edge, output) = duplex(pipe);
        let stream = stream(input, output);
        let shared = Arc::clone(port);
        let link = tokio::spawn(async move {
            let ended = link.serve(stream, &*shared).await;
            (link, ended)
        });
        Self {
            to_edge,
            from_edge,
            port: Arc::clone(port),
            link,
        }
    }

    pub async fn say(&mut self, bytes: &[u8]) {
        soon(self.to_edge.write_all(bytes)).await.unwrap();
    }

    pub async fn ack(&mut self, record: u8) {
        self.say(&ack(record)).await;
    }

    pub async fn nack(&mut self, record: u8, retry_after_s: u32) {
        self.say(&nack(record, retry_after_s)).await;
    }

    /// Waits for the next record and reads all of it.
    pub async fn record(&mut self) -> u8 {
        let (record, size) = self.beginning().await;
        let mut rest = vec![0; size - 1];
        soon(self.from_edge.read_exact(&mut rest)).await.unwrap();
        assert!(rest.iter().all(|byte| *byte == FILLER));
        record
    }

    /// Waits for the first byte of the next record. Gives its number and its size.
    pub async fn beginning(&mut self) -> (u8, usize) {
        soon(self.from_edge.read_u8()).await.unwrap();
        self.port.next_begun()
    }

    pub async fn records(&mut self, count: usize) -> Vec<u8> {
        let mut records = Vec::new();
        for _ in 0..count {
            records.push(self.record().await);
        }
        records
    }

    /// Reads what must be a `Ping`, and nothing in front of it.
    pub async fn ping(&mut self) {
        let mut ping = [0; 5];
        soon(self.from_edge.read_exact(&mut ping)).await.unwrap();
        assert_eq!(ping, [0, 0, 0, 1, 0x06]);
    }

    /// Waits for the link to end by itself. The vault holds both pipes open meanwhile.
    pub async fn ended(&mut self) -> (Link, Ended) {
        soon(&mut self.link).await.unwrap()
    }

    /// Closes the connection. What was sent before is still read.
    pub async fn close(self) -> (Link, Ended) {
        drop((self.to_edge, self.from_edge));
        soon(self.link).await.unwrap()
    }
}

/// No `Ping`, and no end for a silent or a stuck link: `within` sets no timer for a time beyond the clock.
pub const ONLY_FRAMES: Times = Times {
    frame: WAIT,
    ping_every: Duration::MAX,
    silent: Duration::MAX,
};

pub fn link() -> Link {
    Link::new(64, 7, ONLY_FRAMES)
}

/// The times of SCR-055.
pub const REAL: Times = Times {
    frame: WAIT,
    ping_every: PING_EVERY,
    silent: SILENT,
};

/// As [`start`], with the times of a real link.
pub fn start_real(records: impl IntoIterator<Item = u8>, pipe: usize) -> Vault {
    let port = Arc::new(FakePort::default());
    port.add(records);
    Vault::connect(Link::new(64, 7, REAL), &port, pipe)
}

/// A port with these records, and a vault that is connected to it.
pub fn start(records: impl IntoIterator<Item = u8>, pipe: usize) -> Vault {
    let port = Arc::new(FakePort::default());
    port.add(records);
    Vault::connect(link(), &port, pipe)
}

pub fn bytes(frame: VaultToEdge) -> Vec<u8> {
    let mut out = Vec::new();
    frame.write(&mut out).unwrap();
    out
}

pub fn ack(record: u8) -> Vec<u8> {
    let Key {
        delivery_id,
        account,
    } = key(record);
    bytes(VaultToEdge::Ack(Ack {
        delivery_id,
        account: Uuid(account),
    }))
}

pub fn nack(record: u8, retry_after_s: u32) -> Vec<u8> {
    let Key {
        delivery_id,
        account,
    } = key(record);
    bytes(VaultToEdge::Nack(Nack {
        delivery_id,
        account: Uuid(account),
        retry_after_s,
        code: 9,
    }))
}

pub fn pong() -> Vec<u8> {
    bytes(VaultToEdge::Pong)
}
