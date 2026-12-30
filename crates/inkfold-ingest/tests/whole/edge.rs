//! A test edge: `Window`, `Backoff`, the codec of `inkfold-evp`, and a list of records in place of a spool.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use inkfold_evp::{
    Answer, Backoff, Budget, Deliver, DeliverPiece, EdgeToVault, Hello, Key, LARGEST_FRAME,
    LARGEST_PIECE, Offer, Uuid, VaultToEdge, Window,
};

use crate::vault::{Dir, Held, messages, open};
use inkfold_store::{AccountUuid, database_path};

pub const PKESK: &[u8] = b"pkesk";
pub const ENVELOPE: &[u8] = b"envelope";
/// How long a test waits for a `Welcome` or for one write, in real time.
const PATIENCE: Duration = Duration::from_secs(60);
/// How long one `until` may take as a whole. A refused record is sent again at once, so answers never stop.
const WITHIN: Duration = Duration::from_secs(30);
/// What every record carries. The hour and the bucket are also the bytes of `routing`.
const SIG: [[u8; 32]; 2] = [[0x55; 32], [0x66; 32]];
const EPOCH: u32 = 1;
const HOUR: u32 = 0x0007_8a20;
const BUCKET: u8 = 2;

/// One record of the list. Its number makes its delivery id and its body.
#[derive(Clone)]
pub struct Record {
    pub number: u32,
    pub account: [u8; 16],
    /// Inside `routing`.
    pub inner_account: [u8; 16],
    pub seipd: usize,
    pub previews: usize,
    pub envelope: Vec<u8>,
}

impl Record {
    pub fn new(number: u32, account: [u8; 16], seipd: usize) -> Self {
        Self {
            number,
            account,
            inner_account: account,
            seipd,
            previews: 0,
            envelope: ENVELOPE.to_vec(),
        }
    }

    pub fn delivery_id(&self) -> [u8; 16] {
        let number = self.number.to_be_bytes().repeat(4);
        number.try_into().unwrap()
    }

    /// The bytes of SCR-047: version, account, mailbox, hour, bucket, delivery id.
    pub fn routing(&self) -> Vec<u8> {
        [
            &[1][..],
            &self.inner_account,
            &[0],
            &HOUR.to_be_bytes(),
            &[BUCKET],
            &self.delivery_id(),
        ]
        .concat()
    }

    pub fn body(&self) -> Vec<u8> {
        // No period: two pieces of a body, or the bodies of two records, do not look alike.
        let first = u64::from(self.number) << 32;
        let byte = |at: u64| {
            (first + at)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .to_le_bytes()[7]
        };
        (0..).map(byte).take(self.seipd).collect()
    }

    pub fn key(&self) -> Key {
        Key {
            delivery_id: self.delivery_id(),
            account: self.account,
        }
    }

    /// The `Deliver` and its pieces, one frame each.
    fn frames(&self) -> Vec<Vec<u8>> {
        let routing = self.routing();
        let len = |bytes: usize| u32::try_from(bytes).unwrap();
        let lens = [PKESK.len(), self.envelope.len(), self.seipd, self.previews];
        let deliver = EdgeToVault::Deliver(Deliver {
            delivery_id: self.delivery_id(),
            account: Uuid(self.account),
            routing: &routing,
            seal_epoch: EPOCH,
            lens: lens.map(len),
            edge_sig: SIG,
        });
        let previews = vec![0x77; self.previews];
        let parts = [PKESK, &self.envelope, &self.body(), &previews].concat();
        let pieces = parts
            .chunks(LARGEST_PIECE)
            .map(|bytes| EdgeToVault::DeliverPiece(DeliverPiece { bytes }));
        std::iter::once(deliver)
            .chain(pieces)
            .map(|frame| written(&frame))
            .collect()
    }
}

pub fn written(frame: &EdgeToVault<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    frame.write(&mut bytes).unwrap();
    bytes
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Said {
    Ack(u32),
    /// The number of the record and the code.
    Nack(u32, u16),
    Pong,
}

/// One connection, from its `Welcome` on.
pub struct Link {
    stream: TcpStream,
    unread: Vec<u8>,
}

impl Link {
    pub fn open(port: u16) -> io::Result<Self> {
        let stream = TcpStream::connect(("127.0.0.1", port))?;
        stream.set_read_timeout(Some(Duration::from_millis(5)))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        let mut link = Self {
            stream,
            unread: Vec::new(),
        };
        link.say(&written(&EdgeToVault::Hello(Hello { proto: 1 })))?;
        let since = Instant::now();
        loop {
            let mut budget = Budget::new(LARGEST_FRAME);
            if let Some((frame, taken)) = VaultToEdge::read(&link.unread, &mut budget).unwrap() {
                assert!(matches!(frame, VaultToEdge::Welcome(_)), "no Welcome");
                link.unread.drain(..taken);
                return Ok(link);
            }
            assert!(since.elapsed() < PATIENCE, "no Welcome comes");
            link.read()?;
        }
    }

    pub fn say(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes)
    }

    /// Reads what has arrived, or waits 5 ms for it.
    fn read(&mut self) -> io::Result<()> {
        let mut bytes = [0; 4096];
        match self.stream.read(&mut bytes) {
            Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
            Ok(read) => {
                self.unread.extend_from_slice(&bytes[..read]);
                Ok(())
            }
            Err(error) => match error.kind() {
                ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted => Ok(()),
                _ => Err(error),
            },
        }
    }
}

/// The edge: what it still has to deliver, and what it was told.
pub struct Edge {
    window: Window,
    backoff: Backoff,
    pub records: BTreeMap<u32, Record>,
    /// Sent on this link and not answered.
    out: BTreeSet<u32>,
    /// Records that the vault has acknowledged and the edge has dropped.
    pub acked: BTreeSet<u32>,
    started: Instant,
    /// The edge's clock runs ahead by this: no test waits for a backoff of seconds.
    ahead: Duration,
    /// The limit of one `until`.
    pub within: Duration,
}

impl Edge {
    /// Offers the records in this order.
    pub fn new(records: Vec<Record>) -> Self {
        let mut window = Window::new(records.len(), 17);
        for record in &records {
            assert_eq!(window.offer(record.key()), Offer::Held);
        }
        let records = records.into_iter().map(|record| (record.number, record));
        Self {
            window,
            backoff: Backoff::default(),
            records: records.collect(),
            out: BTreeSet::new(),
            acked: BTreeSet::new(),
            started: Instant::now(),
            ahead: Duration::ZERO,
            within: WITHIN,
        }
    }

    fn now(&self) -> Duration {
        self.started.elapsed() + self.ahead
    }

    pub fn connect(&mut self, port: u16) -> Link {
        // The wait after a lost link passes on the edge's clock only.
        self.ahead += self.backoff.wait();
        let link = Link::open(port).unwrap();
        self.backoff.succeeded();
        self.window.link_up();
        link
    }

    pub fn lost(&mut self) {
        let now = self.now();
        self.window.link_down(now);
        self.backoff.failed();
        self.out.clear();
    }

    /// Sends every record that may go. `go_on` is asked before each frame; `false` breaks off, as a lost link does.
    pub fn send(&mut self, link: &mut Link, go_on: &mut dyn FnMut() -> bool) -> io::Result<()> {
        loop {
            let now = self.now();
            let Some(key) = self.window.send(now) else {
                break;
            };
            let number = u32::from_be_bytes(*key.delivery_id.first_chunk().unwrap());
            self.out.insert(number);
            for frame in self.records[&number].frames() {
                if !go_on() {
                    return Err(ErrorKind::ConnectionAborted.into());
                }
                link.say(&frame)?;
            }
            let now = self.now();
            self.window.body_sent(key, now);
        }
        // Nothing is on its way, so only time brings the next one.
        let now = self.now();
        if self.out.is_empty()
            && let Some(at) = self.window.next_send(now)
        {
            self.ahead += at.saturating_sub(now);
        }
        Ok(())
    }

    /// The answers that have arrived, or those of the next 5 ms. They are not applied yet.
    pub fn hear(&self, link: &mut Link) -> io::Result<Vec<Said>> {
        link.read()?;
        let mut said = Vec::new();
        loop {
            let mut budget = Budget::new(LARGEST_FRAME);
            let Some((frame, taken)) = VaultToEdge::read(&link.unread, &mut budget).unwrap() else {
                return Ok(said);
            };
            let number = |delivery_id: [u8; 16], account: Uuid| {
                let number = u32::from_be_bytes(*delivery_id.first_chunk().unwrap());
                let record = &self.records[&number];
                assert!(record.delivery_id() == delivery_id && record.account == account.0);
                assert!(self.out.contains(&number), "an answer for {number}, unsent");
                number
            };
            said.push(match frame {
                VaultToEdge::Ack(ack) => Said::Ack(number(ack.delivery_id, ack.account)),
                VaultToEdge::Nack(nack) => {
                    assert_eq!(nack.retry_after_s, 0);
                    Said::Nack(number(nack.delivery_id, nack.account), nack.code)
                }
                VaultToEdge::Pong => Said::Pong,
                _ => panic!("no answer"),
            });
            link.unread.drain(..taken);
        }
    }

    pub fn apply(&mut self, said: Said) {
        let now = self.now();
        match said {
            Said::Ack(number) => {
                let key = self.records[&number].key();
                assert_eq!(self.window.ack(key), Answer::Delivered);
                self.out.remove(&number);
                self.acked.insert(number);
            }
            Said::Nack(number, _) => {
                let key = self.records[&number].key();
                assert_eq!(self.window.nack(key, 0, now), Answer::WaitsAgain);
                self.out.remove(&number);
            }
            Said::Pong => {}
        }
    }

    /// Records that are sent and not answered.
    pub fn unanswered(&self) -> usize {
        self.out.len()
    }

    /// Delivers until `done` says so of the answers so far, and gives them. `awaited` says what `done` waits for.
    #[track_caller]
    pub fn until(
        &mut self,
        link: &mut Link,
        awaited: &str,
        done: impl Fn(&Self, &[Said]) -> bool,
    ) -> Vec<Said> {
        let mut answers = Vec::new();
        let since = Instant::now();
        while !done(self, &answers) {
            self.send(link, &mut || true).unwrap();
            for said in self.hear(link).unwrap() {
                self.apply(said);
                answers.push(said);
            }
            assert!(
                since.elapsed() < self.within,
                "awaited {awaited}: not after {:?}, with {} acknowledged and {} answers",
                self.within,
                self.acked.len(),
                answers.len()
            );
        }
        answers
    }

    /// What the disk holds, read by a new store: every record of `present` once with all that it carries, in the
    /// Inbox, nothing twice, nothing that was not sent, and `used_bytes` the sum. It works on `dir`, so give it a copy of a vault that runs
    /// again.
    #[track_caller]
    pub fn check(&self, dir: &Dir, present: &BTreeSet<u32>) {
        let store = open(dir);
        let accounts: BTreeSet<[u8; 16]> = self
            .records
            .values()
            .map(|record| record.account)
            .filter(|a| database_path(&dir.data(), AccountUuid(*a)).exists())
            .collect();
        let mut found = BTreeSet::new();
        for account in accounts {
            let (held, used) = messages(&store, account);
            let mut sum = 0;
            for Held { message, body } in held {
                let routing = &message.routing;
                let number =
                    u32::from_be_bytes(*routing[routing.len() - 16..].first_chunk().unwrap());
                let record = &self.records[&number];
                assert!(record.account == account && *routing == record.routing());
                assert!(body == record.body(), "record {number} has another body");
                assert!(
                    message.pkesk.as_deref() == Some(PKESK),
                    "record {number} has another pkesk"
                );
                assert!(
                    message.envelope == record.envelope,
                    "record {number} has another envelope"
                );
                assert!(
                    message.edge_sig == SIG.concat(),
                    "record {number}: edge_sig"
                );
                assert_eq!(message.seal_epoch, EPOCH, "record {number}: seal_epoch");
                assert_eq!(message.received_hour, HOUR, "record {number}: hour");
                assert_eq!(message.size_bucket, BUCKET, "record {number}: bucket");
                // `create` makes the Inbox first, so its id is 1.
                assert_eq!(
                    message.mailboxes,
                    [1],
                    "record {number} is not in the Inbox"
                );
                let carried = PKESK.len() + record.envelope.len() + routing.len() + body.len();
                assert_eq!(message.size_bytes, i64::try_from(carried).unwrap());
                assert!(found.insert(number), "record {number} is there twice");
                sum += message.size_bytes;
            }
            assert_eq!(used, sum);
        }
        let missing: Vec<_> = present.difference(&found).collect();
        assert!(
            missing.is_empty(),
            "acknowledged and not there: {missing:?}"
        );
    }
}

#[test]
fn the_bodies_tell_pieces_and_records_apart() {
    let body = Record::new(1, [0; 16], 2 * LARGEST_PIECE).body();
    let (first, second) = body.split_at(LARGEST_PIECE);
    assert!(first != second);
    assert!(Record::new(257, [0; 16], 700).body() != body[..700]);
}
