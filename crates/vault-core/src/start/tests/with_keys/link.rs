//! The link (card T20d2): a real edge side over loopback against [`run`], the real store and the real pool. Each vault
//! is a process of its own, which the tests kill.

use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use inkfold_evp::{
    Budget as Frames, Deliver, DeliverPiece, EdgeToVault, FRAME, HANDSHAKE, Hello, LARGEST_FRAME,
    LARGEST_PIECE, Pin, SILENT, Uuid, VaultToEdge, edge_side,
};
use inkfold_signed::directory::{BUDGET, Decision, decide, read};
use inkfold_store::{AuthContext, ItemType, MessageStore, Role};
use inkfold_tenancy::system::{
    AccountId, DeviceId, InviteScope, Joining, Lifetime, MemberScope, NewInvite, QuotaLimit,
    Revocation, SystemDb,
};
use rustls::crypto::aws_lc_rs::sign::any_eddsa_type;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConnection, StreamOwned};
use zeroize::Zeroizing;

use super::*;
use crate::edge_link::{self, Lines, Socket};
use crate::upkeep::tests::sweeping::{fill_disk, small_disk};

/// The seed of the edge's key: disposable, and only here.
const EDGE: &[u8; 32] = b"T20d2-planted-marker-edge-key!!!";
/// The seed of a second edge.
const SECOND: &[u8; 32] = b"T20d2-planted-marker-edge-two!!!";
/// A key that the vault does not have as a pin.
const STRANGER: &[u8; 32] = b"T20d2-planted-marker-other-key!!";
/// How long an answer is waited for, and how long "no answer" is listened to.
const ANSWER: Duration = Duration::from_secs(20);
const SILENCE: Duration = Duration::from_millis(500);

fn own_key(seed: &[u8; 32]) -> CertifiedKey {
    let key = any_eddsa_type(&PrivatePkcs8KeyDer::from(pkcs8(seed))).unwrap();
    // The certificate of the fixtures with this key in it. Nothing checks its signature.
    let spki = key.public_key().unwrap();
    let mut der = unhex(&certificate());
    let public = unhex(&certificate()).len() - 64 - 10 - 32;
    der[public..public + 32].copy_from_slice(&spki[12..]);
    CertifiedKey::new(vec![CertificateDer::from(der)], key)
}

pub fn edge_certificate() -> Vec<u8> {
    own_key(EDGE).cert[0].to_vec()
}

pub fn second_edge_certificate() -> Vec<u8> {
    own_key(SECOND).cert[0].to_vec()
}

/// With a second edge, where a test asks for one.
pub fn and_a_second(mut edges: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    if std::env::var_os(super::super::TWO_EDGES).is_some() {
        edges.push(second_edge_certificate());
    }
    edges
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Said {
    Welcome,
    Ack(u32),
    Nack(u32, u16),
    /// The connection is over.
    Over,
    /// The container of a `Directory` frame.
    Directory(Vec<u8>),
    Nothing,
}

/// One connection of a test edge.
pub(super) struct Edge {
    stream: StreamOwned<ClientConnection, TcpStream>,
    unread: Vec<u8>,
}

impl Edge {
    /// Connects, says `Hello` and waits for the `Welcome`. `None` if no link comes up.
    fn open(port: u16, seed: &[u8; 32], vault: &[u8]) -> Option<Self> {
        let vault = Pin::of(&CertificateDer::from(vault)).unwrap();
        let config = edge_side(vault, Arc::new(own_key(seed))).unwrap();
        let name = ServerName::try_from("vault").unwrap();
        let tls = ClientConnection::new(Arc::new(config), name).unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", port)).ok()?;
        let mut edge = Self {
            stream: StreamOwned::new(tls, tcp),
            unread: Vec::new(),
        };
        edge.say(&EdgeToVault::Hello(Hello { proto: 1 }))?;
        (edge.hear(ANSWER) == Said::Welcome).then_some(edge)
    }

    pub(super) fn up(port: u16) -> Self {
        Self::open(port, EDGE, &unhex(&certificate())).expect("no link")
    }

    fn say(&mut self, frame: &EdgeToVault<'_>) -> Option<()> {
        let mut bytes = Vec::new();
        frame.write(&mut bytes).unwrap();
        self.stream.write_all(&bytes).ok()?;
        self.stream.flush().ok()
    }

    /// The next frame but a `Directory`, or what there is instead within `wait`.
    fn hear(&mut self, wait: Duration) -> Said {
        loop {
            // A vault with a row of `directory` sends one of its own (card T17d2).
            match self.next(wait) {
                Said::Directory(_) => {}
                said => return said,
            }
        }
    }

    /// The next frame, or what there is instead within `wait`.
    fn next(&mut self, wait: Duration) -> Said {
        // It can fail on a connection that the other side has closed.
        if self.stream.sock.set_read_timeout(Some(wait)).is_err() {
            return Said::Over;
        }
        loop {
            let mut budget = Frames::new(LARGEST_FRAME);
            if let Some((frame, taken)) = VaultToEdge::read(&self.unread, &mut budget).unwrap() {
                let number = |id: [u8; 16]| u32::from_be_bytes(*id.first_chunk().unwrap());
                let said = match frame {
                    VaultToEdge::Directory(directory) => Said::Directory(directory.signed.to_vec()),
                    VaultToEdge::Welcome(_) => Said::Welcome,
                    VaultToEdge::Ack(ack) => Said::Ack(number(ack.delivery_id)),
                    VaultToEdge::Nack(nack) => Said::Nack(number(nack.delivery_id), nack.code),
                    _ => panic!("another frame"),
                };
                self.unread.drain(..taken);
                return said;
            }
            let mut bytes = [0; 4096];
            match self.stream.read(&mut bytes) {
                Ok(0) => return Said::Over,
                Ok(read) => self.unread.extend_from_slice(&bytes[..read]),
                Err(error) => match error.kind() {
                    ErrorKind::WouldBlock | ErrorKind::TimedOut => return Said::Nothing,
                    _ => return Said::Over,
                },
            }
        }
    }

    /// The `Deliver` of a record and its pieces; without the last piece the record stays open.
    fn send(&mut self, record: &Record, whole: bool) {
        let routing = record.routing();
        let body = record.body();
        let parts = [b"pkesk".as_slice(), b"envelope", &body].concat();
        let length = |bytes: usize| u32::try_from(bytes).unwrap();
        self.say(&EdgeToVault::Deliver(Deliver {
            delivery_id: record.id(),
            account: Uuid([record.account; 16]),
            routing: &routing,
            seal_epoch: 1,
            lens: [length(5), length(8), length(body.len()), 0],
            edge_sig: [[0x55; 32], [0x66; 32]],
        }))
        .unwrap();
        let pieces: Vec<_> = parts.chunks(LARGEST_PIECE).collect();
        let sent = pieces.len() - usize::from(!whole);
        for bytes in &pieces[..sent] {
            self.say(&EdgeToVault::DeliverPiece(DeliverPiece { bytes }))
                .unwrap();
        }
    }

    pub(super) fn deliver(&mut self, record: &Record) -> Said {
        self.send(record, true);
        self.hear(ANSWER)
    }
}

/// One record of mail. Its number makes its delivery id and its body.
#[derive(Clone, Copy)]
pub(super) struct Record {
    number: u32,
    account: u8,
    length: usize,
}

impl Record {
    pub(super) fn new(number: u32, account: u8) -> Self {
        // More than one piece.
        Self {
            number,
            account,
            length: LARGEST_PIECE + 100,
        }
    }

    fn id(&self) -> [u8; 16] {
        self.number.to_be_bytes().repeat(4).try_into().unwrap()
    }

    /// SCR-047: version, account, Inbox, hour, bucket, delivery id.
    fn routing(&self) -> Vec<u8> {
        let hour = 0x0007_8a20_u32.to_be_bytes();
        [&[1][..], &[self.account; 16], &[0], &hour, &[2], &self.id()].concat()
    }

    pub(super) fn body(&self) -> Vec<u8> {
        let first = self.number.to_le_bytes();
        (0..self.length)
            .map(|at| first[at % 4] ^ (at % 251).to_le_bytes()[0])
            .collect()
    }
}

pub(super) fn store(home: &Home) -> (Arc<AccountStore>, PathBuf) {
    let data = fs::canonicalize(home.path("data")).unwrap();
    let databases = PoolDatabases::open(8192, &data, since_the_start).unwrap();
    (AccountStore::new(&data, databases).unwrap(), data)
}

/// The database of an account as the store makes it, with both mailboxes.
fn mailboxes(home: &Home, account: u8) {
    let (store, data) = store(home);
    let a = AccountUuid([account; 16]);
    fs::remove_file(database_path(&data, a)).unwrap();
    let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
    assert_eq!(create.create(a, 10_000_000), Created::Made);
    let auth = AuthContext::made_by_vault_core(a);
    let handle = store.account(a, &auth).ok().unwrap();
    handle.add_mailbox(Role::Inbox, b"name").unwrap();
    handle.add_mailbox(Role::Junk, b"name").unwrap();
}

/// The two accounts of `home`, each with its row in `system.db`.
pub(super) fn accounts(home: &Home) {
    for account in ACCOUNTS {
        mailboxes(home, account);
        let hex = format!("{account:02x}").repeat(16);
        home.sql(&format!(
            "INSERT INTO account VALUES (x'{hex}', 'planted-marker-{account}', 'member', 'active', 0, 0, NULL, 0)"
        ));
    }
}

/// Every message of an account as a new store finds it, each with its body.
#[track_caller]
fn held(home: &Home, account: u8) -> Vec<(Vec<u8>, Vec<u8>)> {
    let (store, _) = store(home);
    let a = AccountUuid([account; 16]);
    let auth = AuthContext::made_by_vault_core(a);
    let handle = store.account(a, &auth).ok().unwrap();
    let most = std::num::NonZeroUsize::new(100).unwrap();
    let changes = handle
        .changes(ItemType::EncryptedEmail, 0, most)
        .ok()
        .unwrap();
    let rows = changes.rows.iter().map(|row| {
        let message = handle.message(row.item_id).ok().unwrap();
        let mut body = Vec::new();
        let mut file = handle.body(row.item_id).ok().unwrap();
        file.read_to_end(&mut body).unwrap();
        (message.routing, body)
    });
    rows.collect()
}

/// The account holds these records and no other, each once, with its own body.
#[track_caller]
fn holds(home: &Home, account: u8, records: &[Record]) {
    let mut found = held(home, account);
    found.sort();
    let mut wanted: Vec<_> = records.iter().map(|r| (r.routing(), r.body())).collect();
    wanted.sort();
    assert_eq!(found.len(), wanted.len(), "rows of {account:02x}");
    assert!(found == wanted, "another row or body in {account:02x}");
}

/// A port that was free a moment ago: the same vault is started on it again after a kill.
pub(super) fn free_port() -> u16 {
    let bound = TcpListener::bind("127.0.0.1:0").unwrap();
    bound.local_addr().unwrap().port()
}

/// A vault that serves the link, with these variables too.
fn vault(home: &Home, port: u16, variables: &[(&str, &str)]) -> Started {
    let port = port.to_string();
    let mut all = vec![(PORT, port.as_str())];
    all.extend_from_slice(variables);
    let mut started = start(home, &all);
    serves(home, &mut started);
    // The first sweep asks for writers too, so the seam's stops wait for its end.
    until("the first sweep", || {
        started.log().contains("a sweep of all accounts has ended")
    });
    started
}

/// `system.db` as version 3 left it.
pub fn older(home: &Home) {
    home.sql(
        "ALTER TABLE device_index DROP COLUMN recovery_completed;
         DROP TABLE outbound_store;
         DROP TABLE directory;
         DROP INDEX address_primary;
         DELETE FROM migration WHERE version >= 4",
    );
}

fn version(home: &Home) -> i64 {
    let path = fs::canonicalize(home.path("data/system.db")).unwrap();
    let database = open_database(&path).unwrap();
    let max = "SELECT max(version) FROM migration WHERE db = 'system'";
    database.query_row(max, [], |row| row.get(0)).unwrap()
}

#[test]
fn a_mail_becomes_one_row_in_its_own_account() {
    let home = Home::new();
    accounts(&home);
    let port = free_port();
    let _vault = vault(&home, port, &[]);
    let mut edge = Edge::up(port);
    let [first, second] = [Record::new(1, ACCOUNTS[0]), Record::new(2, ACCOUNTS[1])];
    assert_eq!(edge.deliver(&first), Said::Ack(1));
    assert_eq!(edge.deliver(&second), Said::Ack(2));
    // Sent again: acknowledged again, and still one row.
    assert_eq!(edge.deliver(&first), Said::Ack(1));
    holds(&home, ACCOUNTS[0], &[first]);
    holds(&home, ACCOUNTS[1], &[second]);
}

#[test]
fn a_wrong_certificate_either_way_gets_no_link() {
    let home = Home::new();
    accounts(&home);
    let port = free_port();
    let _vault = vault(&home, port, &[]);
    let vault_certificate = unhex(&certificate());
    // An edge that the vault does not know.
    assert!(Edge::open(port, STRANGER, &vault_certificate).is_none());
    // A vault that the edge does not know.
    let other = own_key(STRANGER).cert[0].to_vec();
    assert!(Edge::open(port, EDGE, &other).is_none());
    let mut edge = Edge::up(port);
    assert_eq!(edge.deliver(&Record::new(1, ACCOUNTS[0])), Said::Ack(1));
}

#[test]
fn a_certificate_or_key_that_cannot_be_used_is_a_refusal() {
    for spoiled in ["unreadable", "own", "none"] {
        let home = Home::new();
        let mut started = start(&home, &[(super::super::CERTS, spoiled)]);
        assert_eq!(started.end(), Some(1), "{spoiled}: {}", started.log());
        let line = "message=\"refusing to start: the certificates of the link cannot be used\"";
        assert!(
            last_line(&started).ends_with(line),
            "{spoiled}: {}",
            started.log()
        );
    }
}

/// What a test waits for, with the clock of the runtime paused.
async fn closed_after(
    edge: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
) -> Duration {
    use tokio::io::AsyncReadExt as _;
    let from = tokio::time::Instant::now();
    let mut bytes = [0; 4096];
    while edge.read(&mut bytes).await.is_ok_and(|read| read > 0) {}
    from.elapsed()
}

#[track_caller]
fn about(elapsed: Duration, deadline: Duration) {
    let second = Duration::from_secs(1);
    assert!(
        elapsed.abs_diff(deadline) < second,
        "{elapsed:?} for {deadline:?}"
    );
}

/// The three deadlines that `edge_link` gives to `Links` (T17b4), with the clock of `tokio` paused. What was just
/// written is given real time to arrive before the clock may move.
#[test]
fn each_deadline_of_the_link_is_that_of_inkfold_evp() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::time::{pause, resume};

    let home = Home::new();
    let port = free_port();
    let (store, _) = store(&home);
    let insert = InsertDelivery::made_by_vault_core(store, || None);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let arrive = || std::thread::sleep(Duration::from_millis(100));
    runtime.block_on(async {
        let link = Link {
            vault: ([127, 0, 0, 1], port).into(),
            ..link()
        };
        let lines = Lines::new(since_the_start);
        let socket = Socket::bind(&link, Arc::new(own_key(SEED)), lines).unwrap();
        tokio::spawn(edge_link::serve(socket, insert, &edge_link::Quiet));
        let connect = || tokio::net::TcpStream::connect(("127.0.0.1", port));

        // A connection that says nothing.
        let mut silent = connect().await.unwrap();
        arrive();
        pause();
        let from = tokio::time::Instant::now();
        assert_eq!(silent.read(&mut [0; 1]).await.unwrap_or(0), 0);
        about(from.elapsed(), HANDSHAKE);

        // A link that says nothing more, and one that stops in the middle of a frame.
        let vault = Pin::of(&CertificateDer::from(unhex(&certificate()))).unwrap();
        let config = edge_side(vault, Arc::new(own_key(EDGE))).unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
        let mut hello = Vec::new();
        EdgeToVault::Hello(Hello { proto: 1 })
            .write(&mut hello)
            .unwrap();
        for (sent, deadline) in [(0, SILENT), (3, FRAME)] {
            resume();
            let name = ServerName::try_from("vault").unwrap();
            let mut edge = tls.connect(name, connect().await.unwrap()).await.unwrap();
            edge.write_all(&hello).await.unwrap();
            edge.flush().await.unwrap();
            // The `Welcome`.
            assert!(edge.read(&mut [0; 4096]).await.unwrap() > 0);
            edge.write_all(&hello[..sent]).await.unwrap();
            edge.flush().await.unwrap();
            arrive();
            pause();
            about(closed_after(&mut edge).await, deadline);
        }
    });
}

#[test]
fn a_second_link_of_one_edge_replaces_the_first() {
    let home = Home::new();
    accounts(&home);
    let port = free_port();
    let started = vault(&home, port, &[]);
    let mut first = Edge::up(port);
    let mut second = Edge::up(port);
    assert_eq!(first.hear(ANSWER), Said::Over);
    assert_eq!(second.deliver(&Record::new(1, ACCOUNTS[0])), Said::Ack(1));
    until("the line", || {
        let log = started.log();
        log.contains("a live link of an edge was replaced")
    });
}

/// Kills the vault where `send` has left it, starts it again, and delivers the record again.
fn one_row_after_the_repeat(home: &Home, port: u16, vault_now: Started, mut edge: Edge, r: Record) {
    // No `Ack` was sent.
    assert_eq!(edge.hear(SILENCE), Said::Nothing);
    drop(vault_now);
    assert_eq!(edge.hear(ANSWER), Said::Over);
    let _again = vault(home, port, &[]);
    assert_eq!(Edge::up(port).deliver(&r), Said::Ack(r.number));
    holds(home, r.account, &[r]);
}

#[test]
fn inv_1_a_kill_before_the_rename_leaves_one_row() {
    let home = Home::new();
    accounts(&home);
    let port = free_port();
    let started = vault(&home, port, &[]);
    let mut edge = Edge::up(port);
    let record = Record::new(1, ACCOUNTS[0]);
    edge.send(&record, false);
    let data = home.path("data");
    until("the temporary file", || !files_of(&data, "tmp").is_empty());
    assert_eq!(named_blobs(&data), [] as [PathBuf; 0]);
    one_row_after_the_repeat(&home, port, started, edge, record);
}

#[test]
fn inv_1_a_kill_before_the_transaction_leaves_one_row() {
    let home = Home::new();
    accounts(&home);
    let port = free_port();
    let started = vault(&home, port, &[(HOLD, "row")]);
    let mut edge = Edge::up(port);
    let record = Record::new(1, ACCOUNTS[0]);
    edge.send(&record, true);
    until("the stop", || started.log().contains("at row\n"));
    assert_eq!(held(&home, record.account).len(), 0);
    one_row_after_the_repeat(&home, port, started, edge, record);
}

#[test]
fn inv_1_a_kill_between_commit_and_ack_leaves_one_row() {
    let home = Home::new();
    accounts(&home);
    let port = free_port();
    let started = vault(&home, port, &[(HOLD, "commit")]);
    let mut edge = Edge::up(port);
    let record = Record::new(1, ACCOUNTS[0]);
    edge.send(&record, true);
    until("the commit", || started.log().contains("at commit\n"));
    holds(&home, record.account, &[record]);
    one_row_after_the_repeat(&home, port, started, edge, record);
}

#[test]
fn no_edge_is_answered_before_every_account_is_migrated() {
    for held_at in ["migrating", "migrated"] {
        let home = Home::new();
        accounts(&home);
        older(&home);
        let port = free_port();
        let number = port.to_string();
        let started = start(&home, &[(PORT, &number), (AT, held_at)]);
        until("the stop", || {
            started.log().contains(&format!("at {held_at}\n"))
        });
        assert!(
            TcpStream::connect(("127.0.0.1", port)).is_err(),
            "{held_at}"
        );
        let done = u32::from(held_at == "migrated");
        let body = format!("{{\"state\":\"migrating\",\"done\":{done},\"all\":1}}");
        let answer = home.health("GET /healthz").unwrap();
        assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
        assert!(answer.ends_with(&body), "{answer}");
        // A kill in the middle, and the next start.
        drop(started);
        let _again = vault(&home, port, &[]);
        assert_eq!(version(&home), 6);
        let record = Record::new(1, ACCOUNTS[0]);
        assert_eq!(Edge::up(port).deliver(&record), Said::Ack(1));
    }
}

#[test]
fn a_held_data_directory_is_not_migrated() {
    let home = Home::new();
    older(&home);
    let _held = locked(&home, "data");
    let mut started = start(&home, &[]);
    assert_eq!(started.end(), Some(1));
    let line = "another process holds the data directory";
    assert!(last_line(&started).contains(line), "{}", started.log());
    assert_eq!(version(&home), 3);
}

/// An older `system.db` is migrated, a copy of the old one is kept, and the sweep's round deletes a copy that is 35 days
/// old or older.
#[test]
fn an_older_system_db_is_migrated_and_old_copies_go() {
    let home = Home::new();
    older(&home);
    let old = home.path("data/snapshots/20000101T000000Z");
    fs::create_dir_all(&old).unwrap();
    // A set that a kill left half made (card T28e2: it is removed under the sandbox too).
    let partial = home.path("data/snapshots/19990101T000000Z.partial");
    fs::create_dir(&partial).unwrap();
    fs::write(partial.join("system.db"), "half a copy").unwrap();
    let started = vault(&home, 0, &[]);
    assert!(!partial.exists());
    assert_eq!(version(&home), 6);
    until("the old copy goes", || !old.exists());
    let kept = fs::read_dir(home.path("data/snapshots")).unwrap().count();
    assert_eq!(kept, 1);
    let checked = "message=\"the databases were checked\"";
    let line = format!("{checked} migrated=\"1\" unreadable=\"0\"");
    assert!(started.log().contains(&line), "{}", started.log());
    drop(started);
    // Nothing to migrate and nothing unreadable: no line. An account without its database: a line, and it serves.
    let again = vault(&home, 0, &[]);
    assert!(!again.log().contains(checked), "{}", again.log());
    drop(again);
    home.sql("INSERT INTO account VALUES (x'e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5', 'planted-marker-gone', 'member', 'active', 0, 0, NULL, 0)");
    let third = vault(&home, 0, &[]);
    let line = format!("{checked} migrated=\"0\" unreadable=\"1\"");
    assert!(third.log().contains(&line), "{}", third.log());
    drop(third);
}

#[test]
fn mail_arrives_while_vault_auth_is_absent() {
    // No test here starts `vault-auth`; this one also has nothing where its socket would be.
    let home = Home::new();
    accounts(&home);
    let port = free_port();
    let _vault = vault(&home, port, &[]);
    assert!(!home.path("auth").exists());
    let mut edge = Edge::up(port);
    assert_eq!(edge.deliver(&Record::new(1, ACCOUNTS[0])), Said::Ack(1));
}

/// What a Directory is made of: its key, one domain and one address.
fn one_address(home: &Home) {
    home.sql(
        "INSERT INTO directory(id, dir_key) VALUES (1, zeroblob(32)); \
         INSERT INTO domain VALUES (1, 'example.org', 'active', ''); \
         INSERT INTO address VALUES (zeroblob(32), 1, x'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1', 'primary', 'active', NULL)",
    );
}

/// The version of a Directory that an edge would take from the real start.
fn taken(signed: Vec<u8>) -> u64 {
    let public = inkfold_signed::ed25519::SigningKey::from_seed(DIRECTORY_SEED).public_half();
    let mut budget = BUDGET;
    let read = read(&public, Zeroizing::new(signed), &mut budget);
    let directory = read.unwrap_or_else(|why| panic!("{why}"));
    let version = directory.version();
    let now = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let decided = decide(directory, None, &[0x17; 16], now);
    assert!(matches!(decided, Ok(Decision::Take(_))));
    version
}

/// The Directory of the real start: signed with the configured key, with the configured install id, at the wall clock,
/// and held back while the mark is there.
#[test]
fn the_start_sends_its_directory_once_the_routes_are_confirmed() {
    let home = Home::new();
    accounts(&home);
    one_address(&home);
    let mark = home.path("data/routes-unconfirmed");
    fs::write(&mark, "").unwrap();
    let port = free_port();
    let port_text = port.to_string();
    let mut vault = start(&home, &[(PORT, &port_text)]);
    let degraded = || {
        home.health("GET /healthz")
            .is_some_and(|answer| answer.ends_with(r#"{"state":"degraded"}"#))
    };
    until("degraded", || {
        assert!(vault.child.try_wait().unwrap().is_none(), "{}", vault.log());
        degraded()
    });
    let mut edge = Edge::up(port);
    assert_eq!(edge.next(Duration::from_secs(3)), Said::Nothing);
    fs::remove_file(&mark).unwrap();
    let Said::Directory(signed) = edge.next(ANSWER) else {
        panic!("no Directory");
    };
    taken(signed);
    assert!(
        degraded(),
        "clearing the mark in flight did not restart the clients"
    );
}

/// The clock of the start goes on: a day later the same content goes out again, with a higher version, and not before.
/// With [`FAST`] a day is 24 s, so the third look, 30 s after the first issue, is the one.
#[test]
fn the_start_sends_the_same_directory_again_after_a_day() {
    let home = Home::new();
    accounts(&home);
    one_address(&home);
    let port = free_port();
    let _vault = vault(&home, port, &[(FAST, "1")]);
    let mut edge = Edge::up(port);
    let Said::Directory(first) = edge.next(ANSWER) else {
        panic!("no Directory");
    };
    assert_eq!(edge.next(Duration::from_secs(22)), Said::Nothing);
    let Said::Directory(second) = edge.next(ANSWER) else {
        panic!("no second Directory");
    };
    assert!(taken(second) > taken(first));
}

/// Mail for an account whose device was revoked, by the call that revokes, is stored like any other (T17c, test 6).
/// The account and its two devices are made by the calls of an invite and of joining; only the owner who invites is
/// written by hand, as the tests of `inkfold-tenancy` do.
#[test]
fn mail_arrives_after_a_real_revocation() {
    let home = Home::new();
    let [a, _] = ACCOUNTS;
    let (owner, owners) = (AccountId([0xc3; 16]), DeviceId([0xc3; 16]));
    let [first, second] = [DeviceId([0xd4; 16]), DeviceId([0xf6; 16])];
    home.sql(
        "INSERT INTO account VALUES (x'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3', 'planted-marker-owner', 'owner', \
         'active', 1, 1, NULL, 1); \
         INSERT INTO device_index(device_id, account_uuid) \
         VALUES (x'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3', x'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3'); \
         INSERT INTO directory(id, dir_key) VALUES (1, zeroblob(32)); \
         INSERT INTO domain VALUES (1, 'example.org', 'active', '')",
    );
    let path = fs::canonicalize(home.path("data/system.db")).unwrap();
    let system = SystemDb::open(&path).unwrap();
    let invite = NewInvite {
        account: AccountId([a; 16]),
        has_folder: false,
        key: [7; 32],
        login: "planted-marker-member@example.org".into(),
        role: inkfold_tenancy::system::Role::Member,
        quota: QuotaLimit::new(10_000_000).unwrap(),
        outbound_per_day: QuotaLimit::new(6).unwrap(),
        lifetime: Lifetime::new(100).unwrap(),
    };
    let scope = InviteScope::new(&system, owner, owners);
    let invited = scope.set_invites(&[invite], &[], 1_000, |made, _| made.len() == 1);
    assert!(invited.is_ok());
    let joining = Joining::new(&system, AccountId([a; 16]));
    let joined = joining.first_device(first, &[0xaa; 32], &[0xbb; 32], 1_001);
    assert!(matches!(joined, Ok(Ok(()))));
    assert!(matches!(joining.activate(1_002), Ok(Ok(()))));
    assert!(matches!(joining.further_device(first, second), Ok(Ok(()))));
    let mut answered = false;
    let member = MemberScope::new(&system, AccountId([a; 16]), first);
    let done = member.revoke(&[second], &[first, second], &[], |answers| {
        answered = matches!(answers, [Revocation::Revoked]);
        true
    });
    assert!(matches!(done, Ok(Ok(()))) && answered);
    drop(system);
    mailboxes(&home, a);
    let port = free_port();
    let _vault = vault(&home, port, &[]);
    let record = Record::new(1, a);
    assert_eq!(Edge::up(port).deliver(&record), Said::Ack(1));
    holds(&home, a, &[record]);
}

/// Two pinned edges are two edges (B3.3): each has its link, and neither replaces the other's.
#[test]
fn two_pinned_edges_have_one_link_each() {
    let home = Home::new();
    accounts(&home);
    let port = free_port();
    let _vault = vault(&home, port, &[(TWO_EDGES, "1")]);
    let mut first = Edge::up(port);
    let mut second = Edge::open(port, SECOND, &unhex(&certificate())).expect("no link");
    assert_eq!(first.deliver(&Record::new(1, ACCOUNTS[0])), Said::Ack(1));
    assert_eq!(second.deliver(&Record::new(2, ACCOUNTS[0])), Said::Ack(2));
}

/// SCR-110, test 5: no name for a blob, so no row, no file and no `Ack`.
#[test]
fn a_source_without_random_bytes_stores_nothing() {
    let home = Home::new();
    accounts(&home);
    let port = free_port();
    let number = port.to_string();
    let _vault = start(&home, &[(PORT, &number), (NO_RANDOM, "1")]);
    until("degraded", || {
        let health = home.health("GET /healthz").unwrap_or_default();
        health.ends_with("{\"state\":\"degraded\"}")
    });
    let mut edge = Edge::up(port);
    assert_eq!(edge.deliver(&Record::new(1, ACCOUNTS[0])), Said::Nack(1, 7));
    assert_eq!(held(&home, ACCOUNTS[0]).len(), 0);
    let data = home.path("data");
    assert!(
        files_of(&data, "blobs").is_empty(),
        "no file, in `tmp` either"
    );
}

/// OP-31, as T20d3 has it: the start goes on, says `degraded`, and tries the bind again until it gets the port.
#[test]
fn a_link_that_cannot_listen_is_a_refusal() {
    let home = Home::new();
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let number = port.to_string();
    let mut started = start(&home, &[(PORT, &number)]);
    until("the line", || {
        started
            .log()
            .contains("message=\"the link cannot listen: it is tried again\"")
    });
    until("degraded", || {
        let answer = home.health("GET /healthz");
        answer.is_some_and(|answer| answer.ends_with("{\"state\":\"degraded\"}"))
    });
    assert!(
        started.child.try_wait().unwrap().is_none(),
        "{}",
        started.log()
    );
    drop(taken);
    serves(&home, &mut started);
    assert!(Edge::open(port, EDGE, &unhex(&certificate())).is_some());
}

/// A refused record has its line, with the code and nothing that names it.
#[test]
fn inv_3_and_inv_7_no_line_of_the_link_names_anybody() {
    let home = Home::new();
    accounts(&home);
    let port = free_port();
    let started = vault(&home, port, &[]);
    let mut edge = Edge::up(port);
    assert_eq!(edge.deliver(&Record::new(1, ACCOUNTS[0])), Said::Ack(1));
    for number in 2..12 {
        let unknown = Record::new(number, 0xc3);
        assert_eq!(edge.deliver(&unknown), Said::Nack(number, 3));
    }
    until("the line", || started.log().contains("was refused"));
    // `log` looks for every account id and marker; these are the rest.
    let log = started.log();
    assert!(
        !log.contains("02020202") && !log.contains("127.0.0.1"),
        "{log}"
    );
    let lines: Vec<_> = log.lines().filter(|l| l.contains("was refused")).collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert!(
        lines[0].ends_with("message=\"a record of mail was refused\" code=\"3\" left_out=\"0\"")
    );
}

/// Test 8, its last part: two hours on, a sweep takes no body of an acknowledged record.
#[test]
fn after_a_sweep_two_hours_on_every_acknowledged_record_has_its_body() {
    let home = Home::new();
    accounts(&home);
    let port = free_port();
    let flag = home.path("later");
    let flag_name = flag.to_str().unwrap().to_owned();
    let started = vault(&home, port, &[(SWEEP_MS, "100"), (LATER, &flag_name)]);
    let mut edge = Edge::up(port);
    let records = [1, 2, 3].map(|number| Record::new(number, ACCOUNTS[0]));
    for record in &records {
        assert_eq!(edge.deliver(record), Said::Ack(record.number));
    }
    fs::write(&flag, "").unwrap();
    let rounds = || {
        started
            .log()
            .matches("a sweep of all accounts has ended")
            .count()
    };
    let before = rounds();
    until("two more sweeps", || rounds() >= before + 2);
    holds(&home, ACCOUNTS[0], &records);
}

/// Test 8: with the disk full no record is acknowledged without its row, and mail flows when there is room again.
/// **That the reserve's routine makes the room when mail is refused is not built** (`plan/status/T20d2.md`).
#[test]
#[ignore = "needs a small file system: the job musl runs it in its step that fills a small disk"]
fn a_full_disk_gives_no_ack_without_a_row() {
    let home = Home::new();
    let disk = small_disk().join(home.0.file_name().unwrap());
    accounts(&home);
    let status = Command::new("cp")
        .arg("-R")
        .args([&home.path("data"), &disk])
        .status()
        .unwrap();
    assert!(status.success());
    fs::remove_dir_all(home.path("data")).unwrap();
    std::os::unix::fs::symlink(&disk, home.path("data")).unwrap();
    let port = free_port();
    let _vault = vault(&home, port, &[]);
    let reserve = home.path("data/reserve");
    until("the reserve", || {
        fs::metadata(&reserve).is_ok_and(|found| found.len() == reserve::LEN)
    });
    let filler = fill_disk(&disk, 64 * 1024);
    let mut edge = Edge::up(port);
    let big = Record {
        length: 1024 * 1024,
        ..Record::new(1, ACCOUNTS[0])
    };
    let answer = edge.deliver(&big);
    assert!(matches!(answer, Said::Nack(1, _)), "{answer:?}");
    fs::remove_file(filler).unwrap();
    assert_eq!(edge.deliver(&big), Said::Ack(1));
    holds(&home, ACCOUNTS[0], &[big]);
    fs::remove_dir_all(disk).unwrap();
}
