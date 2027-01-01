//! Card T12c3a, tests 1 to 6, 9 and 10. The keys and the example install are those of SCR-088; disposable.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::marker::PhantomData;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use inkfold_signed::directory::{Contents, Row, VALID_SECONDS, row_key, write};
use inkfold_signed::ed25519::SigningKey;
use proptest::prelude::*;

use super::*;
use crate::session::serve;
use crate::session::tests::fakes::{
    FakeMessages, Flight, NoTls, PEER, Script, World, body, lines, paused, settings,
};
use crate::session::tests::log;

const DIR_KEY: [u8; 32] = [0x0d; 32];
const INSTALL: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const VERSION: u64 = 1_798_502_400;
const EXPIRES_AT: u64 = VERSION + VALID_SECONDS;
const DOMAINS: [&str; 2] = ["example.com", "example.org"];
const ALICE: [u8; 16] = [0xa1; 16];
const BOB: [u8; 16] = [0xb2; 16];
const BEFORE_1970: u64 = u64::MAX;

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(VERSION) };
    /// What the next readings of the clock give, before [`NOW`].
    static NEXT: RefCell<VecDeque<u64>> = const { RefCell::new(VecDeque::new()) };
}

fn clock() -> SystemTime {
    let next = NEXT.with_borrow_mut(VecDeque::pop_front);
    match next.unwrap_or_else(|| NOW.get()) {
        BEFORE_1970 => UNIX_EPOCH - Duration::from_secs(1),
        seconds => UNIX_EPOCH + Duration::from_secs(seconds),
    }
}

fn key() -> SigningKey {
    SigningKey::from_seed(&[0x0b; 32])
}

fn row(local: &str, domain: &str, account: [u8; 16]) -> Row {
    let hmac_addr = row_key(&DIR_KEY, &DOMAINS, local.as_bytes(), domain.as_bytes()).unwrap();
    Row { hmac_addr, account }
}

/// What a Directory is written from.
#[derive(Clone)]
struct Written {
    version: u64,
    expires_at: u64,
    install_id: [u8; 16],
    rows: Vec<Row>,
}

impl Written {
    fn bytes(&self) -> Vec<u8> {
        let contents = Contents {
            version: self.version,
            expires_at: self.expires_at,
            domains: &DOMAINS,
            rows: &self.rows,
            dir_key: &DIR_KEY,
            install_id: &self.install_id,
        };
        write(&contents, &key()).unwrap().to_vec()
    }
}

/// Alice at `example.com`, and postmaster of `example.org` for Bob.
fn example() -> Written {
    Written {
        version: VERSION,
        expires_at: EXPIRES_AT,
        install_id: INSTALL,
        rows: vec![
            row("alice", "example.com", ALICE),
            row("postmaster", "example.org", BOB),
        ],
    }
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A routes folder as it must be, in the temporary directory.
struct Place {
    path: PathBuf,
    owner: u32,
    group: u32,
}

impl Place {
    fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let number = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("t12c3a-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        chmod(&path, 0o710);
        let found = fs::metadata(&path).unwrap();
        Self {
            owner: found.uid(),
            group: found.gid(),
            path,
        }
    }

    fn with(written: &Written) -> Self {
        let place = Self::new();
        place.put(&written.bytes());
        place
    }

    fn file(&self) -> PathBuf {
        self.path.join(FILE)
    }

    /// As the writer does it: a new file that takes the name.
    fn put(&self, bytes: &[u8]) {
        let new = self.path.join("new");
        fs::write(&new, bytes).unwrap();
        chmod(&new, 0o644);
        fs::rename(new, self.file()).unwrap();
    }

    fn folder(&self) -> Folder<'_> {
        Folder {
            path: &self.path,
            owner: self.owner,
            group: self.group,
        }
    }

    fn open_with(&self, postmaster: &str) -> Result<Arc<Routes>, Refused> {
        let public = key().public_half();
        Routes::open(self.folder(), public, INSTALL, postmaster, clock).map(Arc::new)
    }

    fn open(&self) -> Result<Arc<Routes>, Refused> {
        self.open_with("alice@example.com")
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        chmod(&self.path, 0o700);
        fs::remove_dir_all(&self.path).unwrap();
    }
}

fn asks(routes: &Arc<Routes>, address: &str) -> Recipient {
    routes.look_up_now(address.as_bytes())
}

/// One session in front of the real lookup.
fn session(routes: &Arc<Routes>, flights: Vec<Flight>) -> World {
    let world = World::default();
    let script = Script::new(&world, flights);
    let mut messages = FakeMessages {
        world: world.clone(),
        outcome: crate::ports::Outcome::Stored,
        delay: Duration::ZERO,
    };
    paused(serve(
        &settings(),
        PEER,
        script,
        &mut Arc::clone(routes),
        &mut messages,
        &mut NoTls(PhantomData),
    ));
    world
}

/// The replies to the `RCPT` of one transaction, and the session's world after a message.
fn rcpt(routes: &Arc<Routes>, paths: &[&str]) -> (Vec<String>, World) {
    let commands: Vec<_> = paths
        .iter()
        .map(|path| format!("RCPT TO:<{path}>"))
        .collect();
    let mut all = vec!["EHLO client.example", "MAIL FROM:<a@example.net>"];
    all.extend(commands.iter().map(String::as_str));
    all.push("DATA");
    let mut flights = lines(&all);
    flights.push(body("Hi\r\n.\r\n"));
    let world = session(routes, flights);
    let replies = world.replies()[3..3 + paths.len()].to_vec();
    (replies, world)
}

const OK: &str = "250 2.1.5";
const NONE: &str = "550 5.1.1";
const LATER: &str = "451 4.7.0";

fn hex(digits: &str) -> Vec<u8> {
    let pair = |i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap();
    (0..digits.len()).step_by(2).map(pair).collect()
}

/// Test 1.
#[test]
fn the_table_of_addresses_is_read_one_way() {
    let table = include_str!("../../../../vectors/address/mailbox.txt");
    let table: Vec<_> = table
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<_> = line.split('\t').collect();
            (hex(fields[0]), hex(fields[1]), fields[3])
        })
        .collect();
    let mut rows: Vec<Row> = Vec::new();
    let mut accounts = Vec::new();
    for (_, _, hmac_addr) in &table {
        if *hmac_addr != "-" && !accounts.iter().any(|(seen, _)| seen == hmac_addr) {
            let mut account = [0; 16];
            account[..8].copy_from_slice(&(rows.len() as u64).to_be_bytes());
            rows.push(Row {
                hmac_addr: hex(hmac_addr).try_into().unwrap(),
                account,
            });
            accounts.push((*hmac_addr, account));
        }
    }
    let place = Place::with(&Written { rows, ..example() });
    let routes = place.open().unwrap();
    let current = routes.current();
    let now = Duration::from_secs(VERSION);
    let (mut both, mut alice) = (0, false);
    for (local, domain, hmac_addr) in &table {
        let expected = accounts
            .iter()
            .find(|(seen, _)| seen == hmac_addr)
            .map_or(Answer::Unknown, |(_, account)| Answer::Account(*account));
        let found = current.find(local, domain, now);
        assert!(found == expected, "{local:?} at {domain:?}");
        let address = [&local[..], b"@", domain].concat();
        let mut room = [0; COMMAND_LINE];
        let parsed = mailbox(&address, &mut room, &mut Budget::new(COMMAND_LINE));
        if let Ok(parsed) = parsed
            && parsed.local == local
            && parsed.domain == domain
        {
            assert!(current.find(parsed.local, parsed.domain, now) == expected);
            both += 1;
            alice |= local == b"alice" && domain == b"example.com";
        }
    }
    assert!(both > 1 && alice, "{both}");
}

proptest! {
    /// Test 1: whoever makes a row and the parser give the same halves.
    #[test]
    fn a_row_and_the_parser_agree(
        local in "[A-Za-z0-9.!#$%&'*/=?^_`{|}~-]{1,64}",
        domain in "[eE][xX][aA][mM][pP][lL][eE]\\.([cC][oO][mM]|[oO][rR][gG])",
    ) {
        let made = row_key(&DIR_KEY, &DOMAINS, local.as_bytes(), domain.as_bytes());
        prop_assert!(made.is_some());
        let address = format!("{local}@{domain}");
        let mut room = [0; COMMAND_LINE];
        let parsed = mailbox(address.as_bytes(), &mut room, &mut Budget::new(COMMAND_LINE));
        let parsed = parsed.ok().map(|found| (found.local.to_vec(), found.domain.to_vec()));
        prop_assert_eq!(parsed, Some((local.into_bytes(), domain.into_bytes())));
    }
}

/// Test 2.
#[test]
fn a_session_gets_the_account_of_each_recipient() {
    let mut written = example();
    written.rows.push(row("bob", "example.org", BOB));
    let place = Place::with(&written);
    let routes = place.open().unwrap();
    let paths = [
        "alice@example.com",
        "nobody@example.com",
        "Alice+news@Example.COM",
        r#""alice"@example.com"#,
        r#""a b"@example.com"#,
        "alice",
        "\u{e9}@example.com",
        "bob@example.org",
        "@route.example:alice@example.com",
    ];
    let (replies, world) = rcpt(&routes, &paths);
    let expected = [OK, NONE, OK, OK, NONE, NONE, NONE, OK, OK];
    assert_eq!(replies, expected);
    let world = world.lock();
    let envelope = &world.envelopes[0];
    let sent: [&[u8]; 5] = [
        b"alice@example.com",
        b"Alice+news@Example.COM",
        br#""alice"@example.com"#,
        b"bob@example.org",
        b"alice@example.com",
    ];
    assert_eq!(envelope.recipients, sent);
    let ids = [ALICE, ALICE, ALICE, BOB, ALICE].map(|id| Some(Account(id)));
    assert_eq!(envelope.accounts, ids);
    // The two answers that have one reply today stay apart.
    assert_eq!(asks(&routes, "alice"), Recipient::Syntax);
    assert_eq!(asks(&routes, "nobody@example.com"), Recipient::Unknown);
    assert_eq!(asks(&routes, "\u{e9}@example.com"), Recipient::Unknown);
}

/// Test 3.
#[test]
fn inv_6_an_expired_directory_answers_451_for_every_address() {
    let place = Place::with(&example());
    let routes = place.open().unwrap();
    let all = [
        "alice@example.com",
        "nobody@example.com",
        "bad",
        "\u{e9}@example.com",
    ];
    for now in [EXPIRES_AT, BEFORE_1970] {
        NOW.set(now);
        let mut flights = lines(&["EHLO client.example", "MAIL FROM:<a@example.net>"]);
        flights.extend(lines(
            &all.map(|path| format!("RCPT TO:<{path}>"))
                .each_ref()
                .map(String::as_str),
        ));
        assert_eq!(
            session(&routes, flights).replies()[3..],
            [LATER; 4],
            "{now}"
        );
        for path in all {
            assert_eq!(asks(&routes, path), Recipient::Expired);
        }
    }
    NOW.set(EXPIRES_AT - 1);
    assert_eq!(
        asks(&routes, "alice@example.com"),
        Recipient::Accepted(Account(ALICE))
    );
}

/// Test 3: a transaction with an accepted recipient is finished.
#[test]
fn a_directory_that_expires_between_two_rcpt_lets_the_first_be_ended() {
    let place = Place::with(&example());
    let routes = place.open().unwrap();
    NOW.set(EXPIRES_AT);
    NEXT.with_borrow_mut(|next| next.push_back(VERSION));
    let (replies, world) = rcpt(&routes, &["alice@example.com", "alice@example.com"]);
    assert_eq!(replies, [OK, LATER]);
    assert_eq!(world.stored(), 1);
    assert_eq!(world.lock().envelopes[0].accounts, [Some(Account(ALICE))]);
}

fn newer() -> Written {
    let mut written = example();
    written.version += 1;
    written.rows.push(row("carol", "example.com", BOB));
    written
}

/// The old Directory, and only it, answers.
fn keeps(routes: &Arc<Routes>) {
    let bob = Recipient::Accepted(Account(BOB));
    assert_eq!(asks(routes, "carol@example.com"), bob);
    assert_eq!(asks(routes, "dave@example.com"), Recipient::Unknown);
}

/// Test 4.
#[test]
fn a_new_file_is_taken_and_a_refused_one_is_not() {
    let place = Place::with(&example());
    let routes = place.open().unwrap();
    assert_eq!(asks(&routes, "carol@example.com"), Recipient::Unknown);
    place.put(&newer().bytes());
    assert_eq!(routes.look(), Ok(()));
    keeps(&routes);

    let mut next = newer();
    next.rows.push(row("dave", "example.com", BOB));
    let lower = Written {
        version: VERSION,
        ..next.clone()
    };
    let other = Written {
        version: VERSION + 2,
        install_id: [9; 16],
        ..next.clone()
    };
    let conflict = next.clone();
    let mut flipped = Written {
        version: VERSION + 2,
        ..next.clone()
    }
    .bytes();
    flipped[100] ^= 1;
    let cases = [
        (lower.bytes(), Refused::Older),
        (flipped, Refused::NotSigned),
        (other.bytes(), Refused::OtherInstall),
        (conflict.bytes(), Refused::Conflict),
    ];
    for (bytes, refused) in cases {
        place.put(&bytes);
        assert_eq!(routes.look(), Err(refused));
        keeps(&routes);
    }
    let whole = Written {
        version: VERSION + 2,
        ..next
    }
    .bytes();
    for length in 0..whole.len() {
        place.put(&whole[..length]);
        assert!(routes.look().is_err(), "{length}");
    }
    keeps(&routes);

    place.put(&newer().bytes());
    assert_eq!(routes.look(), Ok(()));
    NOW.set(BEFORE_1970);
    place.put(&whole);
    assert_eq!(routes.look(), Err(Refused::Clock));
    NOW.set(VERSION);
    keeps(&routes);
    assert_eq!(routes.look(), Ok(()));
    assert_eq!(
        asks(&routes, "dave@example.com"),
        Recipient::Accepted(Account(BOB))
    );
}

/// Test 4: each bound at its last good and its first bad second.
#[test]
fn the_bounds_of_version_and_expiry() {
    let with = |version, expires_at| {
        Place::with(&Written {
            version,
            expires_at,
            ..example()
        })
    };
    let cases = [
        (VERSION + 300, EXPIRES_AT, None),
        (VERSION + 301, EXPIRES_AT, Some(Refused::FromTheFuture)),
        (VERSION, VERSION + 1_382_700, None),
        (VERSION, VERSION + 1_382_701, Some(Refused::TooFarAhead)),
        (VERSION - 1, VERSION + 1, None),
        (VERSION - 1, VERSION, Some(Refused::Expired)),
    ];
    for (version, expires_at, refused) in cases {
        let place = with(version, expires_at);
        assert_eq!(place.open().err(), refused, "{version} {expires_at}");
    }
}

/// Test 4, **the known limit**: after a restart there is none at hand, so an older Directory that has not expired is
/// taken, and a killed alias receives again for up to 16 days.
#[test]
fn a_restart_takes_an_older_directory() {
    let place = Place::with(&newer());
    let first = place.open().unwrap();
    place.put(&example().bytes());
    assert_eq!(first.look(), Err(Refused::Older));
    let second = place.open().unwrap();
    assert_eq!(asks(&second, "carol@example.com"), Recipient::Unknown);
}

/// Test 5.
#[test]
fn inv_1_a_folder_or_a_file_that_is_not_as_it_must_be_is_refused() {
    let place = Place::with(&example());
    let routes = place.open().unwrap();
    // A refusal from `open` and from a look.
    let refused = |expected| {
        assert_eq!(place.open().err(), Some(expected));
        assert_eq!(routes.look(), Err(expected));
    };
    for mode in [0o750, 0o700, 0o2710, 0o1710, 0o711] {
        chmod(&place.path, mode);
        assert_eq!(fs::metadata(&place.path).unwrap().mode() & 0o7777, mode);
        refused(Refused::Folder);
    }
    chmod(&place.path, 0o710);
    // The room is taken whole before the read: a buffer that grows leaves `dir_key` behind.
    assert!(read_file(&place.folder()).unwrap().capacity() >= 398_641);
    // A link to a good folder in the folder's place, with and without a slash at the end.
    let link = place.path.with_extension("link");
    symlink(&place.path, &link).unwrap();
    for path in [link.clone(), link.join("")] {
        let linked = Folder {
            path: &path,
            ..place.folder()
        };
        assert_eq!(read_file(&linked).err(), Some(Refused::Folder), "{path:?}");
    }
    fs::remove_file(&link).unwrap();
    // A plain file with the owner, the group and the mode of the folder is no folder.
    chmod(&place.file(), 0o710);
    let plain = Folder {
        path: &place.file(),
        ..place.folder()
    };
    assert_eq!(read_file(&plain).err(), Some(Refused::Folder));
    chmod(&place.file(), 0o644);
    let (owner, group) = (place.owner, place.group);
    for (owner, group) in [(owner + 1, group), (owner, group + 1)] {
        let folder = Folder {
            path: &place.path,
            owner,
            group,
        };
        let opened = Routes::open(folder, key().public_half(), INSTALL, "a@example.com", clock);
        assert_eq!(opened.err(), Some(Refused::Folder));
    }
    assert_eq!(
        open_file(&place.file(), owner + 1).err(),
        Some(Refused::File)
    );
    for mode in [0o600, 0o664, 0o2644] {
        chmod(&place.file(), mode);
        refused(Refused::File);
    }
    fs::rename(place.file(), place.path.join("aside")).unwrap();
    refused(Refused::Unreadable);
    chmod(&place.path.join("aside"), 0o644);
    symlink("aside", place.file()).unwrap();
    refused(Refused::File);
    fs::remove_file(place.file()).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(place.file())
            .status()
            .unwrap()
            .success()
    );
    chmod(&place.file(), 0o644);
    // On a thread of its own, so that an opened pipe fails the test and does not hang it.
    let (send, got) = std::sync::mpsc::channel();
    let pipe = place.file();
    thread::spawn(move || send.send(open_file(&pipe, owner).err()));
    let got = got.recv_timeout(Duration::from_secs(10));
    assert_eq!(got, Ok(Some(Refused::File)));
    refused(Refused::File);
    fs::remove_file(place.file()).unwrap();
    fs::create_dir(place.file()).unwrap();
    chmod(&place.file(), 0o644);
    refused(Refused::File);
    fs::remove_dir(place.file()).unwrap();
    place.put(&vec![0; 398_640]);
    refused(Refused::WrongLabel);
    place.put(&vec![0; 398_641]);
    refused(Refused::OverBudget);
    assert_eq!(read_file(&place.folder()).unwrap().len(), 398_641);
    place.put(&vec![0; 500_000]);
    assert_eq!(read_file(&place.folder()).unwrap().len(), 398_641);
    place.put(&example().bytes());
    assert_eq!(routes.look(), Ok(()));
}

/// Test 6.
#[test]
fn postmaster_of_an_own_domain_is_never_refused_for_good() {
    let place = Place::with(&example());
    let routes = place.open().unwrap();
    let paths = [
        "Postmaster",
        "postmaster@example.com",
        "postmaster@example.org",
        "POSTMASTER+x@example.com",
        "postmaster@example.net",
        r#""postmaster+a b"@example.com"#,
        "postmasterx@example.com",
        "xpostmaster@example.com",
    ];
    let (replies, world) = rcpt(&routes, &paths);
    assert_eq!(replies, [OK, OK, OK, OK, NONE, NONE, NONE, NONE]);
    let ids = [ALICE, ALICE, BOB, ALICE].map(|id| Some(Account(id)));
    assert_eq!(world.lock().envelopes[0].accounts, ids);

    let without = place.open_with("nobody@example.com").unwrap();
    let paths = ["postmaster@example.com", "Postmaster"];
    let (replies, world) = rcpt(&without, &paths);
    assert_eq!(replies, [LATER, OK]);
    assert_eq!(world.lock().envelopes[0].accounts, [None]);
    assert_eq!(asks(&without, paths[0]), Recipient::NoKey);

    NOW.set(EXPIRES_AT);
    let (replies, world) = rcpt(&routes, &paths);
    assert_eq!(replies, [LATER, OK]);
    assert_eq!(world.lock().envelopes[0].accounts, [None]);
    NOW.set(BEFORE_1970);
    let (_, world) = rcpt(&routes, &["Postmaster"]);
    assert_eq!(world.lock().envelopes[0].accounts, [None]);
}

/// Test 9.
#[test]
fn inv_7_no_address_or_account_reaches_the_log() {
    log::install();
    // A version of its own, because the sink belongs to the whole process.
    let marked = |version, expires_at| Written {
        version,
        expires_at,
        install_id: INSTALL,
        rows: vec![row("marked-local", "example.com", [0x5a; 16])],
    };
    let version = VERSION - 1000;
    let good = marked(version, EXPIRES_AT - 1000);
    let bad = marked(version - 1, EXPIRES_AT - 1000);
    let lines = || {
        let older = format!("version=\"{}\"", version - 1);
        let text = log::output();
        text.lines().filter(|line| line.contains(&older)).count()
    };
    let place = Place::with(&good);
    let routes = place.open_with("marked-local@example.com").unwrap();
    assert_eq!(routes.look(), Ok(()));
    assert!(!log::output().contains(&format!("version=\"{version}\"")));
    place.put(&bad.bytes());
    for _ in 0..100 {
        assert_eq!(routes.look(), Err(Refused::Older));
    }
    assert_eq!(lines(), 1, "{}", log::output());
    let text = log::output();
    let line = text
        .lines()
        .find(|line| line.contains("cause=\"Older\""))
        .unwrap();
    assert!(line.contains("message=\"directory refused\""), "{line}");
    place.put(&good.bytes());
    assert_eq!(routes.look(), Ok(()));
    place.put(&bad.bytes());
    assert_eq!(routes.look(), Err(Refused::Older));
    assert_eq!(lines(), 2);
    // Another cause is told, and one without a version too.
    chmod(&place.file(), 0o600);
    assert_eq!(routes.look(), Err(Refused::File));
    assert!(log::output().contains("cause=\"File\""));

    let (replies, world) = rcpt(
        &routes,
        &["marked-local@example.com", "marked-no@example.com"],
    );
    assert_eq!(replies, [OK, NONE]);
    let account = world.lock().envelopes[0].accounts[0].unwrap();
    assert_eq!(format!("{account:?}"), "Account");
    let debug = format!("{:?}", asks(&routes, "marked-local@example.com"));
    assert_eq!(debug, "Accepted(Account)");
    let text = log::output();
    for secret in ["marked", "5a5a5a5a", "90, 90", "0d0d0d0d"] {
        assert!(!text.contains(secret), "{secret}: {text}");
    }
}

/// Test 10. The clock of the watcher's thread is [`VERSION`].
#[test]
fn watch_takes_a_replaced_file_after_10_seconds_and_not_before() {
    let place = Place::with(&example());
    let routes = place.open().unwrap();
    let carol = |routes: &Arc<Routes>| asks(routes, "carol@example.com");
    paused(async {
        let watching = tokio::spawn(Arc::clone(&routes).watch().unwrap());
        tokio::task::yield_now().await;
        place.put(&newer().bytes());
        tokio::time::advance(Duration::from_millis(9_999)).await;
        tokio::task::yield_now().await;
        // Real time, in which a look that had been asked for would be done.
        thread::sleep(Duration::from_millis(100));
        assert_eq!(carol(&routes), Recipient::Unknown);
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while carol(&routes) == Recipient::Unknown {
            assert!(std::time::Instant::now() < end, "no look");
            thread::sleep(Duration::from_millis(1));
        }
        assert!(!watching.is_finished());
        watching.abort();
    });
}
