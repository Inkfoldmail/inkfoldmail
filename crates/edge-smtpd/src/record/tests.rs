//! Card T12c4d, tests 1 to 9, against stand-ins for `edge-spool` (both of its connections) and `edge-keyd` on real Unix
//! sockets. The keys are public test keys of the pinned documents: RFC 9980, A.1, and X-Wing, appendix C. The clock of
//! the runtime is not paused: the work on another thread would let every deadline pass at once.

use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard};
use std::time::UNIX_EPOCH;

use inkfold_authcheck::{Answer, Checker, Clock, Limits, Question, Records, Resolver};
use inkfold_config::Pin as AikPin;
use inkfold_envelope::Plaintext as Read_;
use inkfold_evp::{
    Budget as Frames, KeydToSession, SealSignature, SessionToKeyd, SessionToSpool, SignSeal,
    SpoolToSession, SpoolToStaging, Staged as Back, StagingToSpool,
};
use inkfold_obs::Registry;
use inkfold_pgp::{SecretKey, open_message};
use inkfold_signed::ed25519::SigningKey;
use inkfold_signed::labels::KEYBUNDLE;
use inkfold_signed::seal::{AfterSeipd, SealHash, SealKeys, check, sign as sign_seal};
use inkfold_signed::{ed25519, fields::Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use super::*;
use crate::check::Attached;
use crate::routes::Folder;
use crate::session::tests::log;
use crate::staging::Budgets;
use crate::staging::tests::{Place, read_all, stage};

const ALICE: [u8; 16] = [0xa1; 16];
const BOB: [u8; 16] = [0xb2; 16];
/// Pinned, and with no key bundle.
const CAROL: [u8; 16] = [0xc3; 16];
const DAVE: [u8; 16] = [0xd4; 16];
const ERIN: [u8; 16] = [0xe5; 16];
const INSTALL: [u8; 16] = [0x07; 16];
const NOW: u64 = 1_798_502_400;
const EPOCH: u32 = 3;
const HOUR: u32 = 499_584;
const CHUNK: usize = 65_536;
/// A chunk of `seipd` or of staging with its tag.
const SEALED: usize = 65_552;
const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));
const DEADLINES: Deadlines = Deadlines {
    answer: Duration::from_secs(20),
    room: Duration::from_secs(20),
    commit_by: None,
};

fn dearmor(armored: &str) -> Vec<u8> {
    let body = armored
        .lines()
        .skip_while(|line| !line.is_empty())
        .take_while(|line| !line.starts_with('=') && !line.starts_with('-'));
    let mut out = Vec::new();
    let (mut held, mut bits) = (0u32, 0);
    for byte in body.flat_map(str::bytes) {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        held = held << 6 | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits).to_be_bytes()[3]);
            held &= (1 << bits) - 1;
        }
    }
    out
}

fn certificate() -> Vec<u8> {
    dearmor(include_str!(
        "../../../../vectors/third-party/pgp/a1-2-public-key.asc"
    ))
}

fn secret_key() -> SecretKey {
    let bytes = dearmor(include_str!(
        "../../../../vectors/third-party/pgp/a1-1-secret-key.asc"
    ));
    let mut budget = budget();
    SecretKey::from_bytes(&bytes, &mut budget).unwrap()
}

fn budget() -> inkfold_pgp::Budget {
    inkfold_pgp::Budget {
        bytes: 1 << 30,
        packets: 100,
        depth: 2,
    }
}

/// Bob has another X-Wing pair and another certificate than every other member.
fn pair(account: &[u8; 16]) -> usize {
    usize::from(*account == BOB)
}

/// The `name:` line number `nth` of the X-Wing vectors.
fn xwing(name: &str, nth: usize) -> Vec<u8> {
    let text = include_str!("../../../../vectors/third-party/hpke/xwing-11-appendix-C.txt");
    let line = text
        .lines()
        .filter_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        .nth(nth)
        .unwrap();
    (0..line.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
        .collect()
}

fn aik(account: [u8; 16]) -> SigningKey {
    SigningKey::from_seed(&[account[0]; 32])
}

/// A `KeyBundle` in the layout of SCR-049.
fn bundle(account: [u8; 16], expires: u64) -> Vec<u8> {
    let cert = if account == BOB {
        include_bytes!("../keys/good.pgp").to_vec()
    } else {
        certificate()
    };
    let mut bytes = Vec::new();
    inkfold_signed::fields::write(
        KEYBUNDLE,
        &[
            Value::Id(&account),
            Value::U64(5),
            Value::Bytes(&cert),
            Value::Structure(&[
                Value::Bytes(&2u16.to_be_bytes()),
                Value::Bytes(&xwing("pk", pair(&account))),
            ]),
            Value::Bytes(&[]),
            Value::Bytes(&[8; 32]),
            Value::U64(expires),
            Value::Id(&INSTALL),
        ],
        &mut bytes,
    );
    let signature = ed25519::sign(KEYBUNDLE, &aik(account), &bytes).unwrap();
    bytes.extend_from_slice(&signature);
    bytes
}

/// The folder of the bundles of every member but Carol, and the store over it. From the call number `late` of the clock on, the
/// time is behind the end of the bundles.
struct Keys0 {
    path: PathBuf,
    store: Arc<KeyStore>,
}

impl Keys0 {
    fn new(late: usize) -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let number = COUNT.fetch_add(1, SeqCst);
        let name = format!("t12c4d-keys-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        for account in [ALICE, BOB, DAVE, ERIN] {
            let file = format!("{:032x}", u128::from_be_bytes(account));
            fs::write(path.join(file), bundle(account, NOW + 100_000)).unwrap();
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o710)).unwrap();
        let found = fs::metadata(&path).unwrap();
        let folder = Folder {
            path: &path,
            owner: found.uid(),
            group: found.gid(),
        };
        let pins = [ALICE, BOB, CAROL, DAVE, ERIN].map(|account| AikPin {
            account,
            aik: aik(account).public_half(),
        });
        let calls = AtomicUsize::new(0);
        let clock = move || {
            let late = calls.fetch_add(1, SeqCst) >= late;
            UNIX_EPOCH + Duration::from_secs(if late { NOW + 200_000 } else { NOW })
        };
        let store = KeyStore::open(folder, &pins, INSTALL, 7, clock, &Registry::default())
            .ok()
            .unwrap();
        Self {
            store: Arc::new(store),
            path,
        }
    }
}

impl Drop for Keys0 {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.path).ok();
    }
}

/// What one record of the hand-over was.
#[derive(Default)]
struct Got {
    delivery_id: [u8; 16],
    account: [u8; 16],
    routing: Vec<u8>,
    epoch: u32,
    lengths: [usize; 4],
    bytes: Vec<u8>,
    sig: Option<[u8; 64]>,
}

impl Got {
    fn parts(&self) -> [&[u8]; 3] {
        let [pkesk, envelope, seipd, _] = self.lengths;
        let (first, rest) = self.bytes.split_at(pkesk);
        let (second, rest) = rest.split_at(envelope);
        [first, second, &rest[..seipd]]
    }
}

#[derive(Default)]
struct Spooled {
    connections: usize,
    /// Connections that the stand-in has read to their end.
    ended: usize,
    records: Vec<Got>,
    commits: usize,
    /// Whether the staging connection was closed when `Commit` came.
    staging_gone_at_commit: Option<bool>,
}

#[derive(Default)]
struct Reading {
    connections: usize,
    closed: usize,
    read_backs: usize,
    /// The last frame of a record's read waits until the spool has a sealed byte of that record.
    gated: bool,
    /// The key service waits for the staging connection to close before it answers, and notes whether it did.
    watched: bool,
    gone_at_signature: Vec<bool>,
}

#[derive(Clone, Copy)]
enum Keyd0 {
    Good,
    FalseSignature,
    OtherInstall,
}

/// The stand-ins of one test.
struct Rig {
    keys: Keys0,
    staging: Place,
    spool: Place,
    keyd: Place,
    read: Arc<Mutex<Reading>>,
    spooled: Arc<Mutex<Spooled>>,
    signed: Arc<AtomicUsize>,
    seal_keys: SealKeys,
    /// How long the spool takes nothing, from the moment of a connection.
    stall: Arc<Mutex<Duration>>,
}

fn seal_key() -> SigningKey {
    SigningKey::from_seed(&[0x5e; 32])
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap()
}

impl Rig {
    fn new() -> Self {
        Self::with(usize::MAX, Keyd0::Good, None)
    }

    /// `tamper` is the number of a read of the staged message and the byte of it that is flipped.
    fn with(late: usize, keyd: Keyd0, tamper: Option<(usize, usize)>) -> Self {
        Self::with_receipt(late, keyd, tamper, true)
    }

    fn with_receipt(
        late: usize,
        keyd: Keyd0,
        tamper: Option<(usize, usize)>,
        receipt: bool,
    ) -> Self {
        let rig = Self {
            keys: Keys0::new(late),
            staging: Place::new(),
            spool: Place::new(),
            keyd: Place::new(),
            read: Arc::default(),
            spooled: Arc::default(),
            signed: Arc::default(),
            seal_keys: SealKeys::new(&[(EPOCH, seal_key().public_half())]).unwrap(),
            stall: Arc::default(),
        };
        let listener = UnixListener::bind(rig.staging.path()).unwrap();
        let read = Arc::clone(&rig.read);
        let spooled = Arc::clone(&rig.spooled);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                lock(&read).connections += 1;
                let serving =
                    staging_serve(stream, Arc::clone(&read), Arc::clone(&spooled), tamper);
                let read = Arc::clone(&read);
                tokio::spawn(async move {
                    serving.await;
                    lock(&read).closed += 1;
                });
            }
        });
        let listener = UnixListener::bind(rig.spool.path()).unwrap();
        let spooled = Arc::clone(&rig.spooled);
        let (read, stall) = (Arc::clone(&rig.read), Arc::clone(&rig.stall));
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                lock(&spooled).connections += 1;
                let stall = *lock(&stall);
                let (spooled, read) = (Arc::clone(&spooled), Arc::clone(&read));
                let serving = spool_serve(stream, Arc::clone(&spooled), read, stall, receipt);
                tokio::spawn(async move {
                    serving.await;
                    lock(&spooled).ended += 1;
                });
            }
        });
        let listener = UnixListener::bind(rig.keyd.path()).unwrap();
        let (signed, read) = (Arc::clone(&rig.signed), Arc::clone(&rig.read));
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (signed, read) = (Arc::clone(&signed), Arc::clone(&read));
                tokio::spawn(keyd_serve(stream, keyd, signed, read));
            }
        });
        rig
    }

    async fn staged<'a>(&self, budgets: &'a Budgets, message: &[u8]) -> Staged<'a> {
        let path = self.staging.path();
        let staged = stage(self.staging.spool(&path), budgets, message).await;
        staged.ok().unwrap()
    }

    async fn deliver(&self, received: Received<'_>, staged: Staged<'_>) -> Delivered {
        self.deliver_with(received, staged, crate::check::Seams::REAL.spawn)
            .await
    }

    async fn deliver_with(
        &self,
        received: Received<'_>,
        staged: Staged<'_>,
        spawn: fn(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
    ) -> Delivered {
        let (spool, keyd) = (self.spool.path(), self.keyd.path());
        let with = Sealing {
            spool: self.spool.spool(&spool),
            keyd: &keyd,
            keyd_uid: self.keyd.spool(&keyd).uid,
            seal_limit: Duration::from_secs(20),
            seal_keys: &self.seal_keys,
            install_id: INSTALL,
            keys: &self.keys.store,
            spawn,
        };
        is_send(deliver(&with, received, staged, DEADLINES)).await
    }

    /// The whole of one transaction: the message staged, sealed and handed over.
    async fn run(&self, envelope: &Envelope, message: &[u8]) -> Delivered {
        let budgets = Budgets::new(0);
        let staged = self.staged(&budgets, message).await;
        let checked = checked(message);
        let authentication = Authentication::NotChecked;
        let received = received(envelope, &authentication, &checked);
        self.deliver(received, staged).await
    }

    /// Waits until the spool's stand-in has read every connection to its end, and gives their number. A connection of
    /// our own comes after all others in the listener's queue: when it has ended, all of them are counted.
    async fn settled(&self) -> usize {
        let wait = async {
            let mut probe = UnixStream::connect(self.spool.path()).await.unwrap();
            probe.shutdown().await.unwrap();
            assert_eq!(probe.read(&mut [0]).await.unwrap(), 0);
            loop {
                let (ended, connections) = {
                    let spooled = lock(&self.spooled);
                    (spooled.ended, spooled.connections)
                };
                if ended == connections {
                    return connections - 1;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), wait)
            .await
            .unwrap()
    }

    async fn assert_nothing_went_out(&self, connections: usize) {
        assert_eq!(self.settled().await, connections);
        let spooled = lock(&self.spooled);
        assert_eq!(spooled.commits, 0);
        assert!(spooled.records.iter().all(|record| record.sig.is_none()));
    }
}

fn is_send<F: Future + Send>(future: F) -> F {
    future
}

async fn frames(stream: &mut UnixStream, held: &mut Vec<u8>) -> bool {
    let mut buffer = [0; 8192];
    match stream.read(&mut buffer).await {
        Ok(0) | Err(_) => false,
        Ok(read) => {
            held.extend_from_slice(&buffer[..read]);
            true
        }
    }
}

async fn staging_serve(
    mut stream: UnixStream,
    read: Arc<Mutex<Reading>>,
    spooled: Arc<Mutex<Spooled>>,
    tamper: Option<(usize, usize)>,
) {
    let mut held = Vec::new();
    let mut file = Vec::new();
    loop {
        let mut budget = Frames::new(usize::MAX);
        while let Some((frame, used)) = StagingToSpool::read(&held, &mut budget).unwrap() {
            let back = match frame {
                StagingToSpool::Stage(stage) => {
                    file.extend_from_slice(stage.bytes);
                    false
                }
                StagingToSpool::ReadBack => true,
            };
            held.drain(..used);
            if back {
                let number = {
                    let mut read = lock(&read);
                    read.read_backs += 1;
                    read.read_backs
                };
                let mut bytes = file.clone();
                if let Some((_, at)) = tamper.filter(|(at_read, _)| *at_read == number) {
                    bytes[at] ^= 1;
                }
                let frames: Vec<Vec<u8>> = bytes
                    .chunks(CHUNK)
                    .map(|bytes| {
                        let mut out = Vec::new();
                        SpoolToStaging::Staged(Back { bytes })
                            .write(&mut out)
                            .unwrap();
                        out
                    })
                    .collect();
                let (last, first) = frames.split_last().unwrap();
                if stream.write_all(&first.concat()).await.is_err() {
                    return;
                }
                if lock(&read).gated {
                    while !lock(&spooled).records.last().is_some_and(|record| {
                        record.bytes.len() > record.lengths[0] + record.lengths[1]
                    }) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
                if stream.write_all(last).await.is_err() {
                    return;
                }
            }
        }
        if !frames(&mut stream, &mut held).await {
            return;
        }
    }
}

async fn spool_serve(
    mut stream: UnixStream,
    spooled: Arc<Mutex<Spooled>>,
    read: Arc<Mutex<Reading>>,
    stall: Duration,
    receipt: bool,
) {
    tokio::time::sleep(stall).await;
    let mut held = Vec::new();
    loop {
        let mut stored = false;
        {
            let mut budget = Frames::new(usize::MAX);
            while let Some((frame, used)) = SessionToSpool::read(&held, &mut budget).unwrap() {
                let mut spooled = lock(&spooled);
                match frame {
                    SessionToSpool::Record(record) => spooled.records.push(Got {
                        delivery_id: record.delivery_id,
                        account: record.account.0,
                        routing: record.routing.to_vec(),
                        epoch: record.seal_epoch,
                        lengths: [
                            record.pkesk_len,
                            record.envelope_len,
                            record.seipd_len,
                            record.previews_len,
                        ]
                        .map(|length| length as usize),
                        ..Got::default()
                    }),
                    SessionToSpool::Piece(piece) => {
                        let record = spooled.records.last_mut().unwrap();
                        record.bytes.extend_from_slice(piece.bytes);
                    }
                    SessionToSpool::EdgeSig(sig) => {
                        let whole = sig.edge_sig.as_flattened().try_into().unwrap();
                        spooled.records.last_mut().unwrap().sig = Some(whole);
                    }
                    SessionToSpool::Commit => {
                        spooled.commits += 1;
                        stored = true;
                    }
                }
                drop(spooled);
                held.drain(..used);
                budget = Frames::new(usize::MAX);
            }
        }
        if stored {
            if !receipt {
                return;
            }
            // The close is on its way if the staged message was dropped before the commit; if it is held until
            // `Stored`, it cannot come.
            for _ in 0..200 {
                if lock(&read).closed > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let gone = lock(&read).closed > 0;
            lock(&spooled).staging_gone_at_commit = Some(gone);
            let mut out = Vec::new();
            SpoolToSession::Stored.write(&mut out).unwrap();
            stream.write_all(&out).await.ok();
        }
        if !frames(&mut stream, &mut held).await {
            return;
        }
    }
}

async fn keyd_serve(
    mut stream: UnixStream,
    mode: Keyd0,
    signed: Arc<AtomicUsize>,
    read: Arc<Mutex<Reading>>,
) {
    let mut held = Vec::new();
    loop {
        let mut budget = Frames::new(usize::MAX);
        if let Some((SessionToKeyd::SignSeal(SignSeal { seal_epoch, digest }), _)) =
            SessionToKeyd::read(&held, &mut budget).unwrap()
        {
            signed.fetch_add(1, SeqCst);
            if lock(&read).watched {
                for _ in 0..200 {
                    if lock(&read).closed > 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let mut read = lock(&read);
                let gone = read.closed > 0;
                read.gone_at_signature.push(gone);
            }
            let install = match mode {
                Keyd0::OtherInstall => [0x08; 16],
                _ => INSTALL,
            };
            let epoch = NonZeroU32::new(seal_epoch).unwrap();
            let mut edge_sig = sign_seal(&seal_key(), &install, epoch, &digest).unwrap();
            if matches!(mode, Keyd0::FalseSignature) {
                edge_sig[7] ^= 1;
            }
            let mut out = Vec::new();
            let (low, high) = edge_sig.split_at(32);
            let edge_sig = [low.try_into().unwrap(), high.try_into().unwrap()];
            KeydToSession::SealSignature(SealSignature { edge_sig })
                .write(&mut out)
                .unwrap();
            stream.write_all(&out).await.ok();
            // Left open: the session looks for a close right behind the answer.
            held.clear();
        }
        if !frames(&mut stream, &mut held).await {
            return;
        }
    }
}

fn envelope(recipients: &[(&str, Option<[u8; 16]>)]) -> Envelope {
    Envelope {
        sender: b"sender-marked@example.net".to_vec(),
        recipients: recipients
            .iter()
            .map(|(address, _)| address.as_bytes().to_vec())
            .collect(),
        accounts: recipients
            .iter()
            .map(|(_, account)| account.map(Account))
            .collect(),
        ..Envelope::default()
    }
}

fn two_of_alice_and_one_of_bob() -> Envelope {
    envelope(&[
        ("alice-marked@example.com", Some(ALICE)),
        ("bob-marked@example.com", Some(BOB)),
        ("alice-marked+tag@example.com", Some(ALICE)),
    ])
}

fn checked(message: &[u8]) -> Checked {
    Checked {
        content_sha256: sha256(message),
        mailbox: Mailbox::Junk,
        spam_score: 41,
        attachments: vec![Attached {
            name: Some("name-marked.pdf".to_owned()),
            mime: "application/pdf".to_owned(),
            size: 12,
        }],
    }
}

fn sha256(message: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(message).into()
}

fn received<'a>(
    envelope: &'a Envelope,
    authentication: &'a Authentication,
    checked: &'a Checked,
) -> Received<'a> {
    Received {
        envelope,
        authentication,
        checked,
        peer: PEER,
        received_hour: HOUR,
    }
}

fn message(length: usize) -> Vec<u8> {
    (0..length)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect()
}

/// The envelope of a record, opened with `secret`; `None` if it does not open.
fn open_envelope(rig: &Rig, record: &Got, secret: &[u8]) -> Option<Vec<u8>> {
    let suite = rig
        .keys
        .store
        .with_valid(&record.account, |bundle| bundle.keys().mek_pub.suite)
        .ok()
        .unwrap();
    let [_, container, _] = record.parts();
    let mut budget = inkfold_envelope::Budget { bytes: 1 << 20 };
    let routing = RoutingBytes(&record.routing);
    let plaintext = inkfold_envelope::open(suite, secret, routing, container, &mut budget).ok()?;
    let bytes: &[u8] = &plaintext;
    Some(bytes.to_vec())
}

/// The envelope of a record, opened as its member would, and given to `with`.
fn opened<T>(rig: &Rig, record: &Got, with: impl FnOnce(Read_<'_>) -> T) -> T {
    let secret = xwing("sk", pair(&record.account));
    let plaintext = open_envelope(rig, record, &secret).unwrap();
    let mut budget = inkfold_envelope::Budget { bytes: 1 << 20 };
    with(Read_::read(&plaintext, &mut budget).unwrap())
}

/// Test 1 (SCR-004, test 7): neither envelope names the other account's address.
#[tokio::test]
async fn each_envelope_names_its_own_addresses_only() {
    let rig = Rig::new();
    let envelope = two_of_alice_and_one_of_bob();
    let delivered = rig.run(&envelope, &message(100)).await;
    assert_eq!(delivered, Delivered::HandedOver(HandedOver::Stored));
    let spooled = lock(&rig.spooled);
    let accounts: Vec<_> = spooled
        .records
        .iter()
        .map(|record| record.account)
        .collect();
    assert_eq!(accounts, [ALICE, BOB]);
    let own: [&[&str]; 2] = [
        &["alice-marked@example.com", "alice-marked+tag@example.com"],
        &["bob-marked@example.com"],
    ];
    for (record, own) in spooled.records.iter().zip(own) {
        opened(&rig, record, |read| assert_eq!(read.rcpt_to, own));
    }
}

/// Test 2 (`inv_1_`): the staged message changes between the check and the seal, at each chunk and at the final tag.
#[tokio::test]
async fn inv_1_a_chunk_or_a_final_tag_that_fails_gives_no_signature_and_no_commit() {
    let text = message(2 * CHUNK + 20_000);
    let staged_length = text.len() + 3 * 16 + 16;
    // A byte of each chunk, and the last byte of the final tag.
    for (chunk, at) in [
        (0, 5),
        (1, SEALED + 5),
        (2, 2 * SEALED + 5),
        (3, staged_length - 1),
    ] {
        // Read 1 is the check's, read 2 the one of the record.
        let rig = Rig::with(usize::MAX, Keyd0::Good, Some((2, at)));
        let envelope = envelope(&[("alice@example.com", Some(ALICE))]);
        let budgets = Budgets::new(0);
        let mut staged = rig.staged(&budgets, &text).await;
        let (read, failed) = read_all(&mut staged, CHUNK).await;
        assert!(failed.is_none() && read == text);
        let checked = checked(&text);
        let authentication = Authentication::NotChecked;
        let delivered = rig
            .deliver(received(&envelope, &authentication, &checked), staged)
            .await;
        assert_eq!(delivered, Delivered::HandedOver(HandedOver::NotStored));
        rig.assert_nothing_went_out(1).await;
        assert_eq!(rig.signed.load(SeqCst), 0, "chunk {chunk}");
        let spooled = lock(&rig.spooled);
        let record = &spooled.records[0];
        let [pkesk, envelope, seipd, _] = record.lengths;
        // Nothing of the chunk that failed is sealed: at most the chunks before it, and the body's head.
        let chunks = chunk.min(2);
        let most = pkesk + envelope + 42 + chunks * SEALED;
        assert!(record.bytes.len() < pkesk + envelope + seipd);
        assert!(chunk == 3 || record.bytes.len() <= most, "chunk {chunk}");
    }
}

/// Test 3 (SCR-042, change 4).
#[tokio::test]
async fn the_same_bytes_in_two_transactions_get_two_ids() {
    let rig = Rig::new();
    let envelope = envelope(&[("alice@example.com", Some(ALICE))]);
    let text = message(100);
    for _ in 0..2 {
        let delivered = rig.run(&envelope, &text).await;
        assert_eq!(delivered, Delivered::HandedOver(HandedOver::Stored));
    }
    let spooled = lock(&rig.spooled);
    let [first, second] = &spooled.records[..] else {
        panic!("two records");
    };
    assert_ne!(first.delivery_id, second.delivery_id);
    assert_ne!(first.routing, second.routing);
}

/// Test 4 (`inv_6_`): the key of the last account is bad at the first look.
#[tokio::test]
async fn inv_6_a_bad_key_of_the_last_account_stops_everything_before_it_is_sealed() {
    let rig = Rig::new();
    let mut three = two_of_alice_and_one_of_bob();
    three.recipients.push(b"carol@example.com".to_vec());
    three.accounts.push(Some(Account(CAROL)));
    assert_eq!(rig.run(&three, &message(100)).await, Delivered::NoKey);
    assert_eq!(rig.settled().await, 0);
    assert_eq!(rig.signed.load(SeqCst), 0);
    // Only the staging itself was read.
    assert_eq!(lock(&rig.read).read_backs, 0);
}

/// `<Postmaster>` without an account has no key.
#[tokio::test]
async fn a_recipient_without_an_account_is_no_key() {
    let rig = Rig::new();
    let envelope = envelope(&[("alice@example.com", Some(ALICE)), ("Postmaster", None)]);
    assert_eq!(rig.run(&envelope, &message(100)).await, Delivered::NoKey);
    assert_eq!(rig.settled().await, 0);
}

/// Test 5 (`inv_16_`): the second key goes bad between the look and the seal. The clock is asked once for each look: two
/// at the first, then one for each record.
#[tokio::test]
async fn inv_16_a_key_that_goes_bad_after_the_first_look_is_no_key_and_nothing_is_committed() {
    let rig = Rig::with(3, Keyd0::Good, None);
    let delivered = rig
        .run(&two_of_alice_and_one_of_bob(), &message(CHUNK))
        .await;
    assert_eq!(delivered, Delivered::NoKey);
    assert_eq!(rig.settled().await, 1);
    assert_eq!(lock(&rig.spooled).commits, 0);
}

/// Test 6: a signature that the edge cannot verify reaches no record.
#[tokio::test]
async fn a_signature_that_does_not_verify_commits_nothing() {
    let envelope = envelope(&[("alice@example.com", Some(ALICE))]);
    for mode in [Keyd0::FalseSignature, Keyd0::OtherInstall] {
        let rig = Rig::with(usize::MAX, mode, None);
        let delivered = rig.run(&envelope, &message(100)).await;
        assert_eq!(delivered, Delivered::HandedOver(HandedOver::NotStored));
        assert_eq!(rig.signed.load(SeqCst), 1);
        rig.assert_nothing_went_out(1).await;
    }
    let mut rig = Rig::new();
    rig.seal_keys = SealKeys::new(&[]).unwrap();
    assert_eq!(rig.run(&envelope, &message(100)).await, Delivered::Failed);
    rig.assert_nothing_went_out(0).await;
}

/// Test 7 (T12, deliverable 28): a member opens the record and finds the message byte for byte.
#[tokio::test]
async fn a_member_opens_the_record_and_the_seal_holds() {
    let rig = Rig::new();
    let text = message(2 * CHUNK + 7);
    let mut envelope = two_of_alice_and_one_of_bob();
    envelope
        .recipients
        .push(b"dave-marked@example.com".to_vec());
    envelope.accounts.push(Some(Account(DAVE)));
    let delivered = rig.run(&envelope, &text).await;
    assert_eq!(delivered, Delivered::HandedOver(HandedOver::Stored));
    let spooled = lock(&rig.spooled);
    assert_eq!(spooled.commits, 1);
    let [alice, bob, dave] = &spooled.records[..] else {
        panic!("three records");
    };
    assert_eq!(
        [alice.account, bob.account, dave.account],
        [ALICE, BOB, DAVE]
    );
    assert_ne!(alice.delivery_id, bob.delivery_id);
    assert_ne!(alice.delivery_id, dave.delivery_id);
    assert_ne!(bob.delivery_id, dave.delivery_id);
    // Dave has Alice's certificate: his record is his own, not a copy of hers.
    assert_ne!(dave.parts()[0], alice.parts()[0]);
    assert_ne!(dave.parts()[2], alice.parts()[2]);
    opened(&rig, dave, |read| {
        assert_eq!(read.rcpt_to, ["dave-marked@example.com"]);
    });
    let secret = secret_key();
    for record in &spooled.records {
        let [pkesk, container, seipd] = record.parts();
        assert_eq!(record.lengths[3], 0);
        assert_eq!(record.epoch, EPOCH);
        let mut out = Vec::new();
        let body = open_message(pkesk, seipd, &secret, &mut out, &mut budget());
        if record.account == BOB {
            // Bob's record is not for Alice: neither the body nor the envelope. His certificate has no secret half here.
            assert!(body.is_err());
            let alice = xwing("sk", pair(&ALICE));
            assert!(open_envelope(&rig, record, &alice).is_none());
        } else {
            body.unwrap();
            assert_eq!(out, text);
        }
        // The routing record by its bytes (SCR-047): version, account, Junk, hour, bucket 256 KiB, id.
        let mut routing = vec![1];
        routing.extend_from_slice(&record.account);
        routing.push(1);
        routing.extend_from_slice(&HOUR.to_be_bytes());
        routing.push(3);
        routing.extend_from_slice(&record.delivery_id);
        assert_eq!(record.routing, routing);
        assert_eq!(seipd.len(), 262_144);
        let mut budget = inkfold_signed::fields::Budget {
            bytes: 1 << 30,
            fields: 0,
        };
        let mut hash = SealHash::start(pkesk, seipd.len() as u64, &mut budget).unwrap();
        hash.seipd(seipd).unwrap();
        let after = AfterSeipd {
            envelope: container,
            routing: &record.routing,
        };
        let digest = hash.finish(after, EPOCH).unwrap();
        let sig = record.sig.unwrap();
        check(&rig.seal_keys, &INSTALL, EPOCH, &digest, &sig).unwrap();
        opened(&rig, record, |read| {
            assert_eq!(read.mail_from, "sender-marked@example.net");
            assert_eq!(read.content_sha256, sha256(&text));
            assert_eq!(read.spam_score, Some(41));
            assert_eq!(read.ip_net, [192, 0, 2]);
            assert_eq!(read.cut, Cut(0x1f));
            assert!(read.auth_summary.is_none());
            assert!(read.from.is_empty() && read.subject.is_empty() && read.date.is_none());
            let [attached] = &read.attachments[..] else {
                panic!("one attachment");
            };
            assert_eq!(attached.name, Some("name-marked.pdf"));
            assert_eq!((attached.mime, attached.size), ("application/pdf", 12));
        });
    }
}

/// An id as hexadecimal (its head, which the form with hyphens has too), as numbers of its widths, and as the head
/// of a list of its bytes.
fn forms(id: [u8; 16]) -> [String; 8] {
    let whole = u128::from_be_bytes(id);
    let [a, b, c, d, ..] = id;
    let head = u32::from_be_bytes([a, b, c, d]);
    let high = u64::try_from(whole >> 64).unwrap();
    [
        format!("{head:08x}"),
        format!("{head:08X}"),
        head.to_string(),
        high.to_string(),
        u64::try_from(whole & u128::from(u64::MAX))
            .unwrap()
            .to_string(),
        whole.to_string(),
        format!("{a}, {b}, {c}"),
        format!("{a:x}, {b:x}, {c:x}"),
    ]
}

/// Test 8 (`inv_7_`): no id, address or key in a log line.
#[tokio::test]
async fn inv_7_no_id_address_or_key_in_the_log() {
    log::install();
    let rig = Rig::new();
    let envelope = two_of_alice_and_one_of_bob();
    rig.run(&envelope, &message(100)).await;
    let mut bad = two_of_alice_and_one_of_bob();
    bad.accounts[1] = Some(Account(CAROL));
    rig.run(&bad, &message(100)).await;
    let shown = log::output();
    let mut secrets = vec!["-marked".to_owned(), "name-marked".to_owned()];
    assert_eq!(rig.settled().await, 1);
    let delivery_ids: Vec<_> = lock(&rig.spooled)
        .records
        .iter()
        .map(|record| record.delivery_id)
        .collect();
    assert_eq!(delivery_ids.len(), 2);
    for id in [ALICE, BOB, CAROL].into_iter().chain(delivery_ids) {
        secrets.extend(forms(id));
    }
    for secret in &secrets {
        assert!(!shown.contains(secret), "{secret}");
    }
}

/// A spool that takes nothing for a time and then serves, with more accounts than the channel holds. The test has a
/// thread of its own: a call that blocks the runtime's thread would stop the runtime's own timers too.
#[test]
fn a_spool_that_is_slow_once_does_not_stop_the_records_after_the_first() {
    let (done, delivered) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut builder = tokio::runtime::Builder::new_current_thread();
        let runtime = builder.enable_all().build().unwrap();
        let outcome = runtime.block_on(async {
            let rig = Rig::new();
            *lock(&rig.stall) = Duration::from_secs(3);
            let four = envelope(&[
                ("alice@example.com", Some(ALICE)),
                ("bob@example.com", Some(BOB)),
                ("dave@example.com", Some(DAVE)),
                ("erin@example.com", Some(ERIN)),
            ]);
            rig.run(&four, &message(100)).await
        });
        done.send(outcome).ok();
    });
    // The paused clock is not for this rig (see the head of this file): a bounded real wait.
    let delivered = delivered.recv_timeout(Duration::from_secs(90));
    assert_eq!(delivered, Ok(Delivered::HandedOver(HandedOver::Stored)));
}

/// SCR-107, R5, steps 10 and 11: the staging connection, which holds the staged file at `edge-spool` and with it the
/// reader's key here, is closed before the commit.
#[tokio::test]
async fn the_staged_message_is_gone_before_the_commit() {
    let rig = Rig::new();
    let envelope = two_of_alice_and_one_of_bob();
    let delivered = rig.run(&envelope, &message(100)).await;
    assert_eq!(delivered, Delivered::HandedOver(HandedOver::Stored));
    assert_eq!(lock(&rig.spooled).staging_gone_at_commit, Some(true));
}

/// SCR-107, R5, step 10: the staged message is not held while the last signature is asked for.
#[tokio::test]
async fn the_staged_message_is_gone_before_the_last_signature() {
    let rig = Rig::new();
    lock(&rig.read).watched = true;
    let envelope = envelope(&[("alice@example.com", Some(ALICE))]);
    let delivered = rig.run(&envelope, &message(100)).await;
    assert_eq!(delivered, Delivered::HandedOver(HandedOver::Stored));
    assert_eq!(lock(&rig.read).gone_at_signature, [true]);
}

/// A full place in the channel needs a body that fits the pipe whole, and then a send that blocks the thread or a
/// second record ahead. No body does.
#[test]
fn the_pipe_is_smaller_than_the_smallest_body() {
    assert!(PIPE < BUCKET_SIZES[0]);
}

/// One record ahead and no more: the first record is taken whole, with its signature, and then nothing is taken. The
/// producer makes the second record, waits in its body and has asked for one signature.
#[tokio::test]
async fn the_producer_is_one_record_ahead_and_no_more() {
    let rig = Rig::new();
    let envelope = two_of_alice_and_one_of_bob();
    let text = message(100);
    let budgets = Budgets::new(0);
    let staged = rig.staged(&budgets, &text).await;
    let checked = checked(&text);
    let authentication = Authentication::NotChecked;
    let (spool, keyd) = (rig.spool.path(), rig.keyd.path());
    let with = Sealing {
        spool: rig.spool.spool(&spool),
        keyd: &keyd,
        keyd_uid: rig.keyd.spool(&keyd).uid,
        seal_limit: Duration::from_secs(20),
        seal_keys: &rig.seal_keys,
        install_id: INSTALL,
        keys: &rig.keys.store,
        spawn: crate::check::Seams::REAL.spawn,
    };
    let recipients = recipients(&envelope).ok().unwrap();
    let length = staged.length();
    let message = Message {
        received: received(&envelope, &authentication, &checked),
        shape: Shape {
            length,
            bucket: smallest_body(length).and_then(smallest_bucket).unwrap(),
            seipd_len: 4_096,
            epoch: EPOCH,
        },
    };
    let (first, job) = recipients[0].prepare(&with, &message).await.ok().unwrap();
    let (ready, mut records) = mpsc::channel(1);
    ready.try_send(first).ok().unwrap();
    let producing = produce(&with, &message, staged, &recipients, job, &ready);
    tokio::pin!(producing);
    let consuming = async {
        let mut record = records.try_recv().ok().unwrap();
        let mut bytes = Vec::new();
        for part in [Part::Pkesk, Part::Envelope, Part::Seipd] {
            record.part(part).read_to_end(&mut bytes).await.unwrap();
        }
        assert!(record.edge_sig().await.is_some());
    };
    tokio::select! {
        _ = &mut producing => panic!("the producer ended"),
        () = consuming => {}
    }
    let waited = tokio::time::timeout(Duration::from_millis(500), &mut producing).await;
    assert!(waited.is_err());
    assert_eq!(rig.signed.load(SeqCst), 1);
}

/// The body is sealed as it is read: the stand-in keeps the last piece of the staged message until the spool has
/// sealed bytes.
#[tokio::test]
async fn the_body_is_sealed_as_it_is_read() {
    let rig = Rig::new();
    lock(&rig.read).gated = true;
    let envelope = envelope(&[("alice@example.com", Some(ALICE))]);
    let text = message(4 * CHUNK);
    let run = rig.run(&envelope, &text);
    let delivered = tokio::time::timeout(Duration::from_secs(20), run).await;
    assert_eq!(
        delivered.unwrap(),
        Delivered::HandedOver(HandedOver::Stored)
    );
}

/// SCR-138: 4,004 bytes are the most of bucket 0.
#[tokio::test]
async fn the_bucket_changes_between_4004_and_4005_bytes() {
    for (length, bucket, size) in [(4_004, 0, 4_096), (4_005, 1, 16_384)] {
        let rig = Rig::new();
        let envelope = envelope(&[("alice@example.com", Some(ALICE))]);
        let delivered = rig.run(&envelope, &message(length)).await;
        assert_eq!(delivered, Delivered::HandedOver(HandedOver::Stored));
        let spooled = lock(&rig.spooled);
        let record = &spooled.records[0];
        // The bucket's byte of the routing record (SCR-047): version, account, mailbox, hour, bucket.
        assert_eq!(record.routing[22], bucket, "{length}");
        assert_eq!(record.lengths[2], size, "{length}");
    }
}

/// DNS with one record: SPF of the sender's domain lets the peer send.
struct Dns;

impl Resolver for Dns {
    fn resolve(&self, question: Question<'_>, _: Duration) -> impl Future<Output = Answer> + Send {
        std::future::ready(match question {
            Question::Txt(name) if name.trim_end_matches('.') == "example.net" => {
                let spf = b"v=spf1 ip4:192.0.2.7 -all".to_vec();
                Answer::Records(Records::Txt(vec![spf]))
            }
            _ => Answer::NoSuchName,
        })
    }
}

impl Clock for Dns {
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

/// What the real checks find for a signed message of `example.net` whose signature has no key.
async fn checked_results() -> Authentication {
    let checker = Checker::new(Dns, Dns).unwrap();
    let limits = Limits {
        queries: 20,
        signatures: 4,
        query_time: Duration::from_secs(5),
        total_time: Duration::from_secs(20),
        answer_bytes: 4_096,
        answer_records: 32,
        all_answers: 65_536,
        header_bytes: 65_536,
        from_bytes: 4_096,
    };
    let sender = inkfold_authcheck::Envelope {
        client: PEER,
        helo: "client.example.net",
        sender: "sender@example.net",
        receiver: "edge.example.com",
    };
    let envelope = checker.check_envelope(sender, limits).await;
    let mut check = checker.start_message(envelope, NOW);
    check.write(
        b"DKIM-Signature: v=1; a=rsa-sha256; d=example.net; s=one; h=from;\r\n \
          bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AAAA\r\n\
          From: <sender@example.net>\r\n\r\ntext\r\n",
    );
    Authentication::Checked(Box::new(check.finish().await))
}

/// The results of the checks reach the member's envelope, and a message for the inbox is marked so.
#[tokio::test]
async fn the_results_of_the_checks_and_the_inbox_reach_the_record() {
    let rig = Rig::new();
    let envelope = envelope(&[("alice@example.com", Some(ALICE))]);
    let text = message(100);
    let budgets = Budgets::new(0);
    let staged = rig.staged(&budgets, &text).await;
    let checked = Checked {
        mailbox: Mailbox::Inbox,
        ..checked(&text)
    };
    let authentication = checked_results().await;
    let received = received(&envelope, &authentication, &checked);
    let delivered = rig.deliver(received, staged).await;
    assert_eq!(delivered, Delivered::HandedOver(HandedOver::Stored));
    let spooled = lock(&rig.spooled);
    let record = &spooled.records[0];
    // The mailbox's byte of the routing record (SCR-047).
    assert_eq!(record.routing[17], 0);
    opened(&rig, record, |read| {
        let summary = read.auth_summary.unwrap();
        assert_eq!(summary.spf, CheckResult::PASS);
        assert_eq!(summary.spf_domain, "example.net");
        let [signature] = &summary.dkim[..] else {
            panic!("one signature");
        };
        assert_eq!(signature.domain, "example.net");
    });
}

/// Test 9: a thread that is refused.
#[tokio::test]
async fn a_thread_that_is_refused_is_a_failure_and_nothing_goes_out() {
    let rig = Rig::new();
    let envelope = envelope(&[("alice@example.com", Some(ALICE))]);
    let text = message(100);
    let budgets = Budgets::new(0);
    let staged = rig.staged(&budgets, &text).await;
    let checked = checked(&text);
    let authentication = Authentication::NotChecked;
    let received = received(&envelope, &authentication, &checked);
    let delivered = rig
        .deliver_with(received, staged, |_| {
            Err(std::io::ErrorKind::WouldBlock.into())
        })
        .await;
    assert_eq!(delivered, Delivered::Failed);
    assert_eq!(rig.settled().await, 0);
    assert_eq!(rig.signed.load(SeqCst), 0);
    assert_eq!(lock(&rig.read).read_backs, 0);
}

/// P6 in literal numbers, for each result that the checks give.
#[test]
#[expect(clippy::too_many_lines, reason = "one table")]
fn each_result_of_the_checks_has_its_number() {
    use inkfold_authcheck::{
        Arc as A, Dkim, DkimResult as K, Dmarc, DmarcResult as M, Name, Policy as P, Results, Spf,
        SpfResult as S, Stop, Used,
    };
    let results = |spf, dkim: K, arc, dmarc, aligned: (bool, bool), in_effect| {
        Authentication::Checked(Box::new(Results {
            spf: Spf {
                result: spf,
                domain: Name::default(),
            },
            dkim: vec![Dkim {
                result: dkim,
                domain: Name::default(),
                selector: Name::default(),
            }],
            arc,
            dmarc: Dmarc {
                result: dmarc,
                domain: Name::default(),
                spf_aligned: aligned.0,
                dkim_aligned: aligned.1,
                published: None,
                in_effect,
            },
            header_counts: None,
            used: Used::default(),
        }))
    };
    let numbers = |authentication: &Authentication| {
        let found = auth_summary(authentication).unwrap();
        [
            found.spf.0,
            found.dkim[0].result.0,
            found.arc.0,
            found.dmarc.0,
            found.marks.0,
            found.policy.0,
        ]
    };
    let stop = Stop::Time;
    let cases = [
        (
            S::None,
            K::Neutral,
            A::None,
            M::None,
            (false, false),
            None,
            [0, 1, 0, 0, 0, 0],
        ),
        (
            S::Neutral,
            K::Pass,
            A::Pass,
            M::Pass,
            (true, false),
            Some(P::None),
            [1, 2, 2, 2, 1, 1],
        ),
        (
            S::Pass,
            K::Fail,
            A::Fail,
            M::Fail,
            (false, true),
            Some(P::Quarantine),
            [2, 3, 3, 3, 2, 2],
        ),
        (
            S::Fail,
            K::TempError,
            A::Stopped(stop),
            M::TempError,
            (true, true),
            Some(P::Reject),
            [3, 5, 7, 5, 3, 3],
        ),
        (
            S::SoftFail,
            K::PermError,
            A::None,
            M::PermError,
            (false, false),
            None,
            [4, 6, 0, 6, 0, 0],
        ),
        (
            S::TempError,
            K::Stopped(stop),
            A::None,
            M::RefusedFrom,
            (false, false),
            None,
            [5, 7, 0, 8, 0, 0],
        ),
        (
            S::PermError,
            K::Pass,
            A::None,
            M::Stopped(stop),
            (false, false),
            None,
            [6, 2, 0, 7, 0, 0],
        ),
        (
            S::Stopped(stop),
            K::Pass,
            A::None,
            M::None,
            (false, false),
            None,
            [7, 2, 0, 0, 0, 0],
        ),
    ];
    for (spf, dkim, arc, dmarc, aligned, policy, expected) in cases {
        let authentication = results(spf, dkim, arc, dmarc, aligned, policy);
        assert_eq!(numbers(&authentication), expected);
    }
    assert!(auth_summary(&Authentication::NotChecked).is_none());
}

/// A sender or a recipient that is not UTF-8 is left out and marked, never written lossy.
#[test]
fn an_address_that_is_not_utf_8_is_left_out_and_marked() {
    let envelope = Envelope {
        sender: vec![0xff, b'@', b'x'],
        ..Envelope::default()
    };
    let checked = checked(b"x");
    let authentication = Authentication::NotChecked;
    let received = received(&envelope, &authentication, &checked);
    let bytes = plaintext(&received, &[b"a@example.com", b"\xff@example.com"])
        .ok()
        .unwrap();
    let mut budget = inkfold_envelope::Budget { bytes: 1 << 20 };
    let read = Read_::read(&bytes, &mut budget).unwrap();
    assert_eq!(read.mail_from, "");
    assert_eq!(read.rcpt_to, ["a@example.com"]);
    assert_eq!(read.cut, Cut(0xdf));
}

const REPORT_ID: [u8; 16] = [0xd5; 16];
const REPORT_RETURN: &str = "Sender@example.test";

fn golden_report() -> String {
    include_str!("../../../edge-out/src/report/fixtures/failed.txt").replace('\n', "\r\n")
}

impl BodySource for &[u8] {
    async fn piece(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, Stop> {
        let n = self.read(buffer).await.map_err(|_| Stop::Failed)?;
        Ok((n != 0).then_some(n))
    }
}

async fn fixture_report(
    rig: &Rig,
    binding: Option<(Account, &str)>,
    bytes: &[u8],
) -> Result<HandedOver, Stop> {
    let (account, return_to) = binding.ok_or(Stop::NoKey)?;
    let (spool, keyd) = (rig.spool.path(), rig.keyd.path());
    let with = Sealing {
        spool: rig.spool.spool(&spool),
        keyd: &keyd,
        keyd_uid: rig.keyd.spool(&keyd).uid,
        seal_limit: Duration::from_secs(20),
        seal_keys: &rig.seal_keys,
        install_id: INSTALL,
        keys: &rig.keys.store,
        spawn: crate::check::Seams::REAL.spawn,
    };
    let shape = Shape::new(with.seal_keys, bytes.len() as u64)?;
    let routing = shape.routing(account, REPORT_ID, Hint::Inbox, HOUR);
    let plaintext = encode_envelope(Plaintext {
        from: Vec::new(),
        to: Vec::new(),
        cc: Vec::new(),
        subject: "",
        date: None,
        message_id: "",
        in_reply_to: Vec::new(),
        references: Vec::new(),
        snippet: "",
        attachments: Vec::new(),
        auth_summary: None,
        spam_score: None,
        mail_from: "",
        rcpt_to: vec![return_to],
        ip_net: &[],
        content_sha256: sha256(bytes),
        cut: Cut::NO_HEADER_FIELDS,
    })?;
    let (record, job) =
        prepare_record(&with, &shape, account, REPORT_ID, routing, plaintext).await?;
    let (handed, produced) = tokio::join!(
        hand_over(rig.spool.spool(&spool), 1, [record], DEADLINES),
        async {
            let Job {
                body,
                pkesk,
                envelope,
                routing,
                seipd,
                sig,
            } = job;
            let mut input = bytes;
            let digest = seal_body(
                &mut input,
                &shape,
                body,
                &pkesk,
                AfterSeipd {
                    envelope: &envelope,
                    routing: &routing,
                },
                seipd,
            )
            .await?;
            sig.send(sign(&with, shape.epoch, digest).await?)
                .map_err(|_| Stop::Failed)
        }
    );
    produced?;
    Ok(handed)
}

#[tokio::test]
async fn golden_report_opens_byte_for_byte_with_neutral_metadata() {
    let rig = Rig::new();
    let golden = golden_report();
    let result = fixture_report(
        &rig,
        Some((Account(ALICE), REPORT_RETURN)),
        golden.as_bytes(),
    )
    .await;
    assert!(matches!(result, Ok(HandedOver::Stored)));
    assert_eq!(rig.settled().await, 1);
    let spooled = lock(&rig.spooled);
    assert_eq!(spooled.commits, 1);
    let [record] = spooled.records.as_slice() else {
        panic!("one report record");
    };
    assert_eq!(record.account, ALICE);
    assert_eq!(record.delivery_id, REPORT_ID);
    assert_eq!(record.lengths[3], 0);
    assert_eq!(record.epoch, EPOCH);
    let mut expected_routing = vec![1];
    expected_routing.extend_from_slice(&ALICE);
    expected_routing.push(0);
    expected_routing.extend_from_slice(&HOUR.to_be_bytes());
    expected_routing.push(0);
    expected_routing.extend_from_slice(&REPORT_ID);
    assert_eq!(record.routing, expected_routing);
    let [pkesk, envelope, seipd] = record.parts();
    let mut out = Vec::new();
    open_message(pkesk, seipd, &secret_key(), &mut out, &mut budget()).unwrap();
    assert_eq!(out, golden.as_bytes());
    opened(&rig, record, |read| {
        assert_eq!(read.mail_from, "");
        assert_eq!(read.cut.0 & Cut::MAIL_FROM.0, 0);
        assert_eq!(read.rcpt_to, [REPORT_RETURN]);
        assert_eq!(read.ip_net.len(), 0);
        assert!(read.auth_summary.is_none() && read.spam_score.is_none());
        assert_eq!(read.content_sha256, sha256(golden.as_bytes()));
    });
    let mut budget = fields::Budget {
        bytes: 1 << 20,
        fields: 0,
    };
    let mut hash = SealHash::start(pkesk, seipd.len() as u64, &mut budget).unwrap();
    hash.seipd(seipd).unwrap();
    let digest = hash
        .finish(
            AfterSeipd {
                envelope,
                routing: &record.routing,
            },
            EPOCH,
        )
        .unwrap();
    check(
        &rig.seal_keys,
        &INSTALL,
        EPOCH,
        &digest,
        &record.sig.unwrap(),
    )
    .unwrap();
}

#[tokio::test]
async fn report_without_binding_hands_off_nothing() {
    let rig = Rig::new();
    let golden = golden_report();
    for binding in [None, Some((Account(CAROL), REPORT_RETURN))] {
        assert!(matches!(
            fixture_report(&rig, binding, golden.as_bytes()).await,
            Err(Stop::NoKey)
        ));
    }
    rig.assert_nothing_went_out(0).await;
    assert_eq!(rig.signed.load(SeqCst), 0);
}

#[tokio::test]
async fn report_commit_without_receipt_does_not_confirm_storage() {
    let rig = Rig::with_receipt(usize::MAX, Keyd0::Good, None, false);
    let golden = golden_report();
    let result = fixture_report(
        &rig,
        Some((Account(ALICE), REPORT_RETURN)),
        golden.as_bytes(),
    )
    .await;
    assert!(matches!(result, Ok(HandedOver::MayBeStored)));
    assert_eq!(rig.settled().await, 1);
    let spooled = lock(&rig.spooled);
    assert_eq!(spooled.commits, 1);
    assert_eq!(spooled.records.len(), 1);
    assert_eq!(spooled.records[0].delivery_id, REPORT_ID);
}
