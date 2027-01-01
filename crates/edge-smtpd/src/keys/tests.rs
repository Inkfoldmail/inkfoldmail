//! Card T33c, tests 1 to 10 (SCR-004, part b, tests 5 to 7 and 9). The keys and the three certificates are disposable,
//! made once outside the program; nothing here holds their secret halves.

#![expect(clippy::unused_async_trait_impl, reason = "the fakes answer at once")]

use std::marker::PhantomData;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{TrySendError, channel};
use std::time::{Duration, Instant};

use inkfold_signed::ed25519::{SigningKey, sign};
use inkfold_signed::fields::{self, Value};
use inkfold_signed::labels::KEYBUNDLE;

use super::*;
use crate::envelope::Envelope;
use crate::ports::{Message, Messages, Outcome};
use crate::session::serve;
use crate::session::tests::fakes::{NoTls, PEER, Script, World, body, lines, settings};
use crate::session::tests::log;

/// What the sandbox's test puts into its folder before the program confines itself: a good bundle of Alice and, for
/// Bob, one with a certificate that cannot be sealed to.
#[cfg(target_os = "linux")]
pub fn write_bundles(folder: &Path) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for (account, cert) in [(ALICE, CERT), (BOB, NO_SUBKEY)] {
        let bundle = Bundle {
            expires: now + 600,
            cert,
            ..Bundle::of(account)
        };
        fs::write(folder.join(file_name(&account)), bundle.bytes()).unwrap();
    }
    chmod(folder, 0o710);
}

/// What the sandbox's test asks, confined: the store's folder was looked at before, and the check runs on its thread.
#[cfg(target_os = "linux")]
pub fn open_store(folder: &Path) -> Arc<KeyStore> {
    let found = fs::metadata(folder).unwrap();
    let folder = Folder {
        path: folder,
        owner: found.uid(),
        group: found.gid(),
    };
    let pins = [pin(ALICE), pin(BOB)];
    let registry = Registry::default();
    let store = KeyStore::open(folder, &pins, INSTALL, 7, SystemTime::now, &registry);
    Arc::new(store.ok().unwrap())
}

/// Looks up Alice and Bob as a session would.
#[cfg(target_os = "linux")]
pub async fn look_up_both(store: Arc<KeyStore>) -> (Recipient, Recipient) {
    let (mut keyed, _ended) = Keyed::new(Lookup, store).unwrap();
    let alice = keyed.look_up(b"alice").await;
    (alice, keyed.look_up(b"bob").await)
}

const CERT: &[u8] = include_bytes!("good.pgp");
const REVOKED: &[u8] = include_bytes!("revoked.pgp");
const NO_SUBKEY: &[u8] = include_bytes!("no-subkey.pgp");

const ALICE: [u8; 16] = [0xa1; 16];
const BOB: [u8; 16] = [0xb2; 16];
/// Has no pin.
const CAROL: [u8; 16] = [0xc3; 16];
const INSTALL: [u8; 16] = [0x07; 16];
const NOW: u64 = 1_798_502_400;
/// What a client signs for: 83 days (K7).
const SIGNED_FOR: u64 = 7_171_200;
const CEILING: u64 = 7_776_000;
const BEFORE_1970: u64 = u64::MAX;

fn key(account: [u8; 16]) -> SigningKey {
    SigningKey::from_seed(&[account[0]; 32])
}

fn pin(account: [u8; 16]) -> Pin {
    Pin {
        account,
        aik: key(account).public_half(),
    }
}

/// What a bundle is written from, in the layout of SCR-049.
#[derive(Clone, Copy)]
struct Bundle<'a> {
    account: [u8; 16],
    signer: [u8; 16],
    install: [u8; 16],
    version: u64,
    expires: u64,
    cert: &'a [u8],
}

impl Bundle<'static> {
    fn of(account: [u8; 16]) -> Self {
        Self {
            account,
            signer: account,
            install: INSTALL,
            version: 5,
            expires: NOW + SIGNED_FOR,
            cert: CERT,
        }
    }
}

impl Bundle<'_> {
    fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        let (suite, mek) = (2_u16.to_be_bytes(), [9; 1216]);
        fields::write(
            KEYBUNDLE,
            &[
                Value::Id(&self.account),
                Value::U64(self.version),
                Value::Bytes(self.cert),
                Value::Structure(&[Value::Bytes(&suite), Value::Bytes(&mek)]),
                Value::Bytes(&[]),
                Value::Bytes(&[8; 32]),
                Value::U64(self.expires),
                Value::Id(&self.install),
            ],
            &mut bytes,
        );
        let signature = sign(KEYBUNDLE, &key(self.signer), &bytes).unwrap();
        bytes.extend_from_slice(&signature);
        bytes
    }
}

/// A keys folder as it must be, in the temporary directory, and a clock.
struct Place {
    path: PathBuf,
    owner: u32,
    group: u32,
    now: Arc<AtomicU64>,
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

impl Place {
    fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let number = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("t33c-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        chmod(&path, 0o710);
        let found = fs::metadata(&path).unwrap();
        Self {
            owner: found.uid(),
            group: found.gid(),
            path,
            now: Arc::new(AtomicU64::new(NOW)),
        }
    }

    fn folder(&self) -> Folder<'_> {
        Folder {
            path: &self.path,
            owner: self.owner,
            group: self.group,
        }
    }

    fn file(&self, account: [u8; 16]) -> PathBuf {
        self.path.join(file_name(&account))
    }

    /// As `edge-spool` does it: a new file that takes the name.
    fn put_bytes(&self, account: [u8; 16], bytes: &[u8]) {
        let new = self.path.join("new");
        fs::write(&new, bytes).unwrap();
        fs::rename(new, self.file(account)).unwrap();
    }

    fn put(&self, bundle: Bundle<'_>) {
        self.put_bytes(bundle.account, &bundle.bytes());
    }

    fn clock(&self) -> impl Fn() -> SystemTime + Send + Sync + use<> {
        let now = Arc::clone(&self.now);
        move || match now.load(Ordering::SeqCst) {
            BEFORE_1970 => UNIX_EPOCH - Duration::from_secs(1),
            seconds => UNIX_EPOCH + Duration::from_secs(seconds),
        }
    }

    /// The store of a process that has just started, with a pin for Alice and one for Bob.
    fn store(&self) -> Arc<KeyStore> {
        self.store_of(&Registry::default(), 7)
    }

    fn store_of(&self, registry: &Registry, config_version: u64) -> Arc<KeyStore> {
        let pins = [pin(ALICE), pin(BOB)];
        let store = KeyStore::open(
            self.folder(),
            &pins,
            INSTALL,
            config_version,
            self.clock(),
            registry,
        );
        Arc::new(store.ok().unwrap())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        chmod(&self.path, 0o700);
        fs::remove_dir_all(&self.path).unwrap();
    }
}

#[expect(
    clippy::redundant_closure_for_method_calls,
    reason = "the method is not general over the bundle's lifetime"
)]
fn asks(store: &KeyStore, account: [u8; 16]) -> Result<u64, NoKey> {
    store.with_valid(&account, |bundle| bundle.version())
}

/// The Directory: `alice`, `bob` and `carol` are accounts.
#[derive(Clone, Copy)]
struct Lookup;

fn account_of(path: &[u8]) -> Option<[u8; 16]> {
    [(b'a', ALICE), (b'b', BOB), (b'c', CAROL)]
        .into_iter()
        .find_map(|(first, account)| (path.first() == Some(&first)).then_some(account))
}

impl Recipients for Lookup {
    async fn look_up(&mut self, path: &[u8]) -> Recipient {
        account_of(path).map_or(Recipient::Unknown, |id| Recipient::Accepted(Account(id)))
    }

    async fn postmaster(&mut self) -> Option<Account> {
        Some(Account(BOB))
    }
}

/// The stand-in for `ports::Messages` until card T12c4d seals: it asks for the key of each recipient at the end.
struct Sealing {
    store: Arc<KeyStore>,
    /// Runs when a message begins, which is after the last `RCPT`.
    between: Box<dyn Fn() + Send>,
    stored: Arc<AtomicUsize>,
}

struct SealingMessage(Arc<KeyStore>, Envelope, Arc<AtomicUsize>);

impl Messages for Sealing {
    type Message = SealingMessage;

    async fn mail(&mut self, _: std::net::IpAddr, _: &[u8], _: &[u8]) {}

    async fn begin(&mut self, envelope: Envelope) -> SealingMessage {
        (self.between)();
        SealingMessage(Arc::clone(&self.store), envelope, Arc::clone(&self.stored))
    }
}

impl Message for SealingMessage {
    async fn piece(&mut self, _: &[u8]) -> Option<Outcome> {
        None
    }

    async fn end(self) -> Outcome {
        let Self(store, envelope, stored) = self;
        let each = envelope.accounts.iter();
        let sealable = each.into_iter().all(|account| {
            account.is_some_and(|Account(id)| store.with_valid(&id, |_| ()).is_ok())
        });
        if !sealable {
            return Outcome::NoKey;
        }
        stored.fetch_add(1, Ordering::SeqCst);
        Outcome::Stored
    }
}

/// What one transaction was answered and what was stored.
struct Sent {
    rcpt: Vec<String>,
    /// The reply to the whole message.
    end: String,
    stored: usize,
}

/// One session, on a clock that runs: tokio's paused one would jump over the deadline while the check's own thread
/// works.
fn send(store: &Arc<KeyStore>, names: &[&str], between: impl Fn() + Send + 'static) -> Sent {
    let commands: Vec<_> = names
        .iter()
        .map(|name| format!("RCPT TO:<{name}@example.com>"))
        .collect();
    let mut all = vec!["EHLO client.example", "MAIL FROM:<a@example.net>"];
    all.extend(commands.iter().map(String::as_str));
    all.push("DATA");
    let mut flights = lines(&all);
    flights.push(body("Hi\r\n.\r\n"));
    let world = World::default();
    let script = Script::new(&world, flights);
    let stored = Arc::new(AtomicUsize::new(0));
    let mut messages = Sealing {
        store: Arc::clone(store),
        between: Box::new(between),
        stored: Arc::clone(&stored),
    };
    let (mut recipients, _ended) = Keyed::new(Lookup, Arc::clone(store)).unwrap();
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_time().build().unwrap().block_on(serve(
        &settings(),
        PEER,
        script,
        &mut recipients,
        &mut messages,
        &mut NoTls(PhantomData),
    ));
    let replies = world.replies();
    Sent {
        rcpt: replies[3..3 + names.len()].to_vec(),
        end: replies.get(4 + names.len()).cloned().unwrap_or_default(),
        stored: stored.load(Ordering::SeqCst),
    }
}

const OK: &str = "250 2.1.5";
const NO_KEY: &str = "451 4.7.0";
const DONE: &str = "250 2.6.0";

fn rcpt(store: &Arc<KeyStore>, name: &str) -> String {
    send(store, &[name], || {}).rcpt.remove(0)
}

#[test]
fn a_valid_bundle_gets_250_and_the_message_is_stored() {
    let place = Place::new();
    place.put(Bundle::of(ALICE));
    let sent = send(&place.store(), &["alice"], || {});
    assert_eq!(sent.rcpt, [OK]);
    assert!(sent.end.starts_with(DONE), "{}", sent.end);
    assert_eq!(sent.stored, 1);
}

#[test]
fn inv_16_a_bundle_of_another_aik_gets_451() {
    let place = Place::new();
    place.put(Bundle {
        signer: BOB,
        ..Bundle::of(ALICE)
    });
    let sent = send(&place.store(), &["alice"], || {});
    assert_eq!(sent.rcpt, [NO_KEY]);
    assert_eq!(sent.stored, 0);
}

#[test]
fn inv_6_a_missing_and_an_expired_bundle_get_451() {
    let place = Place::new();
    assert_eq!(rcpt(&place.store(), "alice"), NO_KEY);
    place.put(Bundle {
        expires: NOW,
        ..Bundle::of(ALICE)
    });
    let sent = send(&place.store(), &["alice"], || {});
    assert_eq!(sent.rcpt, [NO_KEY]);
    assert_eq!(sent.stored, 0);
}

#[test]
fn inv_6_a_bundle_that_expires_between_rcpt_and_the_end_gets_451() {
    let place = Place::new();
    place.put(Bundle::of(ALICE));
    let now = Arc::clone(&place.now);
    let sent = send(&place.store(), &["alice"], move || {
        now.store(NOW + SIGNED_FOR, Ordering::SeqCst);
    });
    assert_eq!(sent.rcpt, [OK]);
    assert!(sent.end.starts_with(NO_KEY), "{}", sent.end);
    assert_eq!(sent.stored, 0);
}

/// K8: one recipient without a key, and the `451` is for the whole message.
#[test]
fn inv_6_one_recipient_without_a_key_at_the_end_refuses_the_whole_message() {
    let place = Place::new();
    place.put(Bundle::of(ALICE));
    place.put(Bundle::of(BOB));
    let gone = place.file(BOB);
    let sent = send(&place.store(), &["alice", "bob"], move || {
        fs::remove_file(&gone).unwrap();
    });
    assert_eq!(sent.rcpt, [OK, OK]);
    assert!(sent.end.starts_with(NO_KEY), "{}", sent.end);
    assert_eq!(sent.stored, 0);
}

#[test]
fn an_unknown_address_gets_550_and_reads_no_file() {
    let place = Place::new();
    let registry = Registry::default();
    let store = place.store_of(&registry, 7);
    assert_eq!(rcpt(&store, "unknown"), "550 5.1.1");
    let mut counts = String::new();
    registry.write_prometheus(&mut counts).unwrap();
    assert!(!counts.contains("cause="), "{counts}");
}

/// Test 3. Each cause has its own case: `451` over a session, and its name.
#[test]
fn inv_6_every_cause_is_451() {
    type Case = (NoKey, &'static str, Box<dyn Fn(&Place)>);
    let good = Bundle::of(ALICE);
    let put = |bundle: Bundle<'static>| move |place: &Place| place.put(bundle);
    let cases: Vec<Case> = vec![
        (NoKey::NoPin, "carol", Box::new(|_| {})),
        (NoKey::NoBundle, "alice", Box::new(|_| {})),
        (
            NoKey::NotSigned,
            "alice",
            Box::new(put(Bundle {
                signer: BOB,
                ..good
            })),
        ),
        (
            NoKey::Malformed,
            "alice",
            Box::new(|place| place.put_bytes(ALICE, &[b'x'; 200])),
        ),
        (
            NoKey::OverBudget,
            "alice",
            Box::new(|place| place.put_bytes(ALICE, &vec![b'x'; 16_385])),
        ),
        (
            NoKey::WrongAccount,
            "alice",
            Box::new(move |place: &Place| {
                let other = Bundle {
                    account: BOB,
                    ..good
                };
                place.put_bytes(ALICE, &other.bytes());
            }),
        ),
        (
            NoKey::WrongInstall,
            "alice",
            Box::new(put(Bundle {
                install: [1; 16],
                ..good
            })),
        ),
        (
            NoKey::Expired,
            "alice",
            Box::new(put(Bundle {
                expires: NOW,
                ..good
            })),
        ),
        (
            NoKey::Unreadable,
            "alice",
            Box::new(|place| fs::create_dir(place.file(ALICE)).unwrap()),
        ),
        (
            NoKey::NoClock,
            "alice",
            Box::new(move |place: &Place| {
                place.put(good);
                place.now.store(BEFORE_1970, Ordering::SeqCst);
            }),
        ),
        (
            NoKey::TooFarAhead,
            "alice",
            Box::new(put(Bundle {
                expires: NOW + CEILING + 1,
                ..good
            })),
        ),
        (
            NoKey::BadCertificate,
            "alice",
            Box::new(put(Bundle {
                cert: b"no certificate",
                ..good
            })),
        ),
    ];
    for (cause, name, make) in cases {
        let place = Place::new();
        make(&place);
        let id = account_of(name.as_bytes()).unwrap();
        assert_eq!(asks(&place.store(), id), Err(cause));
        assert_eq!(rcpt(&place.store(), name), NO_KEY, "{cause:?}");
    }
    // The ninth name of `check` needs a bundle that was seen before.
    let place = Place::new();
    let store = place.store();
    place.put(Bundle { version: 6, ..good });
    assert_eq!(rcpt(&store, "alice"), OK);
    place.put(good);
    assert_eq!(asks(&store, ALICE), Err(NoKey::LowerVersion));
    assert_eq!(rcpt(&store, "alice"), NO_KEY);
}

/// A size over the limit is named before the clock is asked (the order of the card).
#[test]
fn a_file_over_the_limit_is_over_budget_without_a_clock() {
    let place = Place::new();
    place.put_bytes(ALICE, &vec![b'x'; 16_385]);
    place.now.store(BEFORE_1970, Ordering::SeqCst);
    assert_eq!(asks(&place.store(), ALICE), Err(NoKey::OverBudget));
}

/// Test 4 (SCR-004, part b, test 5).
#[test]
fn inv_6_expiry_at_the_ceiling_a_clock_that_steps_back_and_no_cache() {
    let place = Place::new();
    let store = place.store();
    place.put(Bundle {
        expires: NOW + CEILING,
        ..Bundle::of(ALICE)
    });
    assert_eq!(rcpt(&store, "alice"), OK);
    place.put(Bundle {
        expires: NOW + CEILING + 1,
        ..Bundle::of(ALICE)
    });
    assert_eq!(rcpt(&store, "alice"), NO_KEY);

    place.put(Bundle::of(BOB));
    let file = fs::read(place.file(BOB)).unwrap();
    let back = NOW - 8 * 86_400;
    for (now, reply) in [(NOW, OK), (back, NO_KEY), (NOW, OK)] {
        place.now.store(now, Ordering::SeqCst);
        assert_eq!(rcpt(&store, "bob"), reply, "{now}");
        assert_eq!(fs::read(place.file(BOB)).unwrap(), file);
    }
    // The same file, expired now: no answer is remembered.
    place.now.store(NOW + SIGNED_FOR, Ordering::SeqCst);
    assert_eq!(rcpt(&store, "bob"), NO_KEY);
}

/// Test 5 (part b, test 7). **The last line pins the known limit of K4:** a restart forgets the version, so an older
/// bundle that the AIK did sign is accepted until it expires.
#[test]
fn inv_16_a_file_put_in_place_behind_its_back_is_not_trusted() {
    let place = Place::new();
    let store = place.store();
    let good = Bundle {
        version: 6,
        ..Bundle::of(ALICE)
    };
    place.put(good);
    assert_eq!(rcpt(&store, "alice"), OK);

    let forged = Bundle {
        signer: CAROL,
        version: 7,
        ..good
    };
    let of_bob = Bundle::of(BOB).bytes();
    for behind in [forged.bytes(), of_bob] {
        place.put_bytes(ALICE, &behind);
        assert_eq!(rcpt(&store, "alice"), NO_KEY);
        assert_eq!(rcpt(&place.store(), "alice"), NO_KEY);
    }
    place.put(Bundle::of(ALICE));
    assert_eq!(rcpt(&store, "alice"), NO_KEY);
    assert_eq!(rcpt(&place.store(), "alice"), OK);
}

/// Test 6: two checks at once can only raise the number.
#[test]
fn inv_16_two_checks_at_once_only_raise_the_number() {
    let place = Place::new();
    let five = Bundle::of(ALICE);
    let six = Bundle { version: 6, ..five };
    let (five_bytes, six_bytes) = (five.bytes(), six.bytes());
    for _ in 0..1000 {
        let store = place.store();
        place.put_bytes(ALICE, &five_bytes);
        thread::scope(|scope| {
            // It may read either file.
            scope.spawn(|| asks(&store, ALICE).ok());
            place.put_bytes(ALICE, &six_bytes);
            assert_eq!(asks(&store, ALICE), Ok(6));
        });
        place.put_bytes(ALICE, &five_bytes);
        assert_eq!(asks(&store, ALICE), Err(NoKey::LowerVersion));
    }
}

/// A check that began before the number was raised, and ends after it, does not lower it. The clock is read between the
/// file and the look at the number, so it cannot hold a check there; `raise` is asked in both orders.
#[test]
fn inv_16_a_late_lower_number_does_not_replace_a_higher_one() {
    let place = Place::new();
    let store = place.store();
    store.raise(0, 6);
    store.raise(0, 5);
    place.put(Bundle::of(ALICE));
    assert_eq!(asks(&store, ALICE), Err(NoKey::LowerVersion));
}

/// Test 6, the second half: the number is raised before the ceiling and the certificate are looked at.
#[test]
fn inv_16_a_version_that_was_seen_counts_although_it_gave_no_key() {
    let good = Bundle::of(ALICE);
    for bad in [
        Bundle {
            version: 6,
            expires: NOW + CEILING + 1,
            ..good
        },
        Bundle {
            version: 6,
            cert: b"no certificate",
            ..good
        },
    ] {
        let place = Place::new();
        let store = place.store();
        place.put(bad);
        assert_eq!(rcpt(&store, "alice"), NO_KEY);
        place.put(good);
        assert_eq!(rcpt(&store, "alice"), NO_KEY);
        assert_eq!(asks(&store, ALICE), Err(NoKey::LowerVersion));
    }
}

/// Runs the check on a thread of its own, so that an open that blocks fails the test and does not hang it.
fn asks_in_time(store: &Arc<KeyStore>) -> Result<u64, NoKey> {
    let store = Arc::clone(store);
    let (answer, answered) = channel();
    thread::spawn(move || answer.send(asks(&store, ALICE)));
    answered.recv_timeout(Duration::from_secs(30)).unwrap()
}

/// Test 7.
#[test]
fn inv_5_a_long_file_a_link_a_folder_and_a_pipe_are_451_without_a_hang() {
    let place = Place::new();
    let store = place.store();
    let file = place.file(ALICE);
    // At the limit the file is read whole and then fails as bytes; one more is over it.
    for (length, cause) in [(16_384, NoKey::Malformed), (16_385, NoKey::OverBudget)] {
        place.put_bytes(ALICE, &vec![b'x'; length]);
        assert_eq!(asks_in_time(&store), Err(cause));
        assert_eq!(rcpt(&store, "alice"), NO_KEY);
    }
    fs::remove_file(&file).unwrap();

    // The link leads to a bundle that would be taken.
    let good = place.path.join("good");
    fs::write(&good, Bundle::of(ALICE).bytes()).unwrap();
    symlink(&good, &file).unwrap();
    assert_eq!(asks_in_time(&store), Err(NoKey::Unreadable));
    assert_eq!(rcpt(&store, "alice"), NO_KEY);
    fs::remove_file(&file).unwrap();

    fs::create_dir(&file).unwrap();
    assert_eq!(asks_in_time(&store), Err(NoKey::Unreadable));
    assert_eq!(rcpt(&store, "alice"), NO_KEY);
    fs::remove_dir(&file).unwrap();

    assert!(
        Command::new("mkfifo")
            .arg(&file)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(asks_in_time(&store), Err(NoKey::Unreadable));
    assert_eq!(rcpt(&store, "alice"), NO_KEY);
}

/// Test 8.
#[test]
fn inv_6_a_certificate_that_cannot_be_sealed_to_is_451_at_rcpt() {
    for cert in [&b"does not parse"[..], REVOKED, NO_SUBKEY] {
        let place = Place::new();
        place.put(Bundle {
            cert,
            ..Bundle::of(ALICE)
        });
        assert_eq!(asks(&place.store(), ALICE), Err(NoKey::BadCertificate));
        assert_eq!(rcpt(&place.store(), "alice"), NO_KEY);
    }
}

/// Test 9. The configuration's version marks the lines of this test, because the sink belongs to the whole process.
#[test]
fn inv_7_a_refusal_is_told_once_and_names_no_account_key_or_version() {
    const CONFIG: u64 = 990_033;
    log::install();
    let lines = || {
        let marked = format!("config_version=\"{CONFIG}\"");
        let text = log::output();
        let ours = text.lines().filter(|line| line.contains(&marked));
        ours.map(|line| {
            let (_, fields) = line.split_once("message=").unwrap();
            fields.split(" time=").next().unwrap().to_owned()
        })
        .collect::<Vec<_>>()
    };
    let place = Place::new();
    let registry = Registry::default();
    let store = place.store_of(&registry, CONFIG);
    let told = |cause: &str, pin: &str| {
        format!("\"no key for a recipient\" cause=\"{cause}\"{pin} config_version=\"{CONFIG}\"")
    };

    for _ in 0..1000 {
        assert_eq!(asks(&store, BOB), Err(NoKey::NoBundle));
    }
    assert_eq!(
        lines(),
        [told("NoBundle", " pin=\"1\"")],
        "{}",
        log::output()
    );
    // Another cause, then the first again: each change is told.
    let version = 424_242_424;
    place.put(Bundle {
        version,
        expires: NOW,
        ..Bundle::of(BOB)
    });
    for _ in 0..2 {
        assert_eq!(asks(&store, BOB), Err(NoKey::Expired));
    }
    // A success clears it.
    place.put(Bundle {
        version,
        ..Bundle::of(BOB)
    });
    assert_eq!(asks(&store, BOB), Ok(version));
    // The cause that was told last is told again after it.
    place.put(Bundle {
        version,
        expires: NOW,
        ..Bundle::of(BOB)
    });
    assert_eq!(asks(&store, BOB), Err(NoKey::Expired));
    fs::remove_file(place.file(BOB)).unwrap();
    assert_eq!(asks(&store, BOB), Err(NoKey::NoBundle));
    // Without a pin there is no position, and one line since the start, also after a success.
    assert_eq!(asks(&store, CAROL), Err(NoKey::NoPin));
    assert_eq!(asks(&store, [0xd4; 16]), Err(NoKey::NoPin));
    place.put(Bundle::of(ALICE));
    assert_eq!(asks(&store, ALICE), Ok(5));
    assert_eq!(asks(&store, CAROL), Err(NoKey::NoPin));
    assert_eq!(
        lines(),
        [
            told("NoBundle", " pin=\"1\""),
            told("Expired", " pin=\"1\""),
            told("Expired", " pin=\"1\""),
            told("NoBundle", " pin=\"1\""),
            told("NoPin", ""),
        ]
    );

    let mut counts = String::new();
    registry.write_prometheus(&mut counts).unwrap();
    for (cause, count) in [("NoBundle", 2), ("Expired", 2), ("NoPin", 1)] {
        let series = format!("inkfoldmail_edge_no_key_total{{cause=\"{cause}\"}} {count}");
        assert!(counts.contains(&series), "{counts}");
    }
    let secrets = [
        file_name(&BOB),
        file_name(&CAROL),
        pin(BOB).aik.map(|byte| format!("{byte:02x}")).concat(),
        version.to_string(),
    ];
    for secret in secrets {
        let lines = log::output();
        let ours = lines
            .lines()
            .filter(|line| line.contains("no key for a recipient"));
        assert!(
            ours.into_iter().all(|line| !line.contains(&secret)),
            "{lines}"
        );
        assert!(!counts.contains(&secret), "{counts}");
    }
}

/// Test 10, without root: another owner or group is asked for than the folder has.
#[test]
fn inv_1_a_folder_that_is_not_as_it_must_be_is_refused() {
    let place = Place::new();
    let opens = |folder: Folder<'_>| {
        let registry = Registry::default();
        KeyStore::open(folder, &[], INSTALL, 7, SystemTime::now, &registry).map(|_| ())
    };
    let folder = place.folder();
    assert_eq!(opens(folder), Ok(()));
    let refused = Err(Refused::Folder);
    let owner = Folder {
        owner: place.owner + 1,
        ..folder
    };
    let group = Folder {
        group: place.group + 1,
        ..folder
    };
    assert_eq!(opens(owner), refused);
    assert_eq!(opens(group), refused);
    for mode in [0o700, 0o750, 0o711, 0o2710] {
        chmod(&place.path, mode);
        assert_eq!(opens(folder), refused, "{mode:o}");
    }
    chmod(&place.path, 0o710);

    let link = place.path.join("link");
    symlink(&place.path, &link).unwrap();
    let slash = PathBuf::from(format!("{}/", link.display()));
    let plain = place.path.join("plain");
    fs::write(&plain, "").unwrap();
    chmod(&plain, 0o710);
    let missing = place.path.join("missing");
    for path in [&link, &slash, &plain, &missing] {
        assert_eq!(opens(Folder { path, ..folder }), refused, "{path:?}");
    }
    // Nothing was repaired.
    assert!(!missing.exists());
}

/// A check that outlives the session's deadline is "no key", and the runtime is not blocked while it runs.
#[test]
fn inv_6_a_check_that_hangs_leaves_the_runtime_free() {
    let place = Place::new();
    place.put(Bundle::of(ALICE));
    let (release, held) = channel::<()>();
    let held = Mutex::new(held);
    // With a limit, so that a check on the runtime's own thread fails the test instead of hanging it.
    let clock = move || {
        held.lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(30))
            .ok();
        UNIX_EPOCH + Duration::from_secs(NOW)
    };
    let pins = [pin(ALICE)];
    let registry = Registry::default();
    let store = KeyStore::open(place.folder(), &pins, INSTALL, 7, clock, &registry);
    let (mut keyed, _ended) = Keyed::new(Lookup, Arc::new(store.ok().unwrap())).unwrap();
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_time().build().unwrap();
    runtime.block_on(async {
        let wait = Duration::from_millis(100);
        // On the runtime's own thread the check would never give this timer its turn.
        let found = tokio::time::timeout(wait, keyed.look_up(b"alice")).await;
        assert!(found.is_err(), "{found:?}");
    });
    drop(release);
}

/// One check is with the thread, which is held in the clock, and `WAITING` wait: the next one is refused at once.
#[test]
fn inv_6_a_full_queue_is_no_key() {
    let place = Place::new();
    place.put(Bundle::of(ALICE));
    let (entered, inside) = channel::<()>();
    let (release, held) = channel::<()>();
    let held = Mutex::new(held);
    // With a limit, so that a test that fails does not leave the thread held.
    let clock = move || {
        entered.send(()).ok();
        held.lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(30))
            .ok();
        UNIX_EPOCH + Duration::from_secs(NOW)
    };
    let pins = [pin(ALICE)];
    let registry = Registry::default();
    let store = KeyStore::open(place.folder(), &pins, INSTALL, 7, clock, &registry);
    let (mut keyed, _ended) = Keyed::new(Lookup, Arc::new(store.ok().unwrap())).unwrap();
    // The receivers are kept: the thread skips an ask that nobody waits for.
    let ask = || {
        let (answer, valid) = oneshot::channel();
        keyed.asks.try_send((ALICE, answer)).unwrap();
        valid
    };
    let first = ask();
    inside.recv_timeout(Duration::from_secs(30)).unwrap();
    let waiting: Vec<_> = (0..WAITING).map(|_| ask()).collect();
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_time().build().unwrap();
    runtime.block_on(async {
        let limit = Duration::from_secs(10);
        let found = tokio::time::timeout(limit, keyed.look_up(b"alice")).await;
        assert_eq!(found, Ok(Recipient::NoKey));
    });
    let mut counts = String::new();
    registry.write_prometheus(&mut counts).unwrap();
    assert!(counts.contains("inkfoldmail_edge_no_key_total{cause=\"QueueFull\"} 1"));
    drop((release, first, waiting));
}

/// A clock that panics ends the thread: the answer that it drops is "no key", and so is every ask after it.
#[test]
fn inv_6_a_thread_that_has_ended_is_no_key() {
    let place = Place::new();
    place.put(Bundle::of(ALICE));
    let clock = || -> SystemTime { panic!("the thread of the checks ends here") };
    let pins = [pin(ALICE)];
    let registry = Registry::default();
    let store = KeyStore::open(place.folder(), &pins, INSTALL, 7, clock, &registry);
    let (mut keyed, ended) = Keyed::new(Lookup, Arc::new(store.ok().unwrap())).unwrap();
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_time().build().unwrap();
    assert_eq!(runtime.block_on(keyed.look_up(b"alice")), Recipient::NoKey);
    let ended =
        runtime.block_on(async { tokio::time::timeout(Duration::from_secs(5), ended).await });
    assert!(matches!(ended, Ok(Err(_))));
    // The answer is dropped before the queue is: wait until the queue is gone too.
    let since = Instant::now();
    while !matches!(
        keyed.asks.try_send((ALICE, oneshot::channel().0)),
        Err(TrySendError::Disconnected(_))
    ) {
        assert!(since.elapsed() < Duration::from_secs(30));
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(runtime.block_on(keyed.look_up(b"alice")), Recipient::NoKey);
}

/// K5: 32 lower-case hex digits, with the zeros in front. `edge-spool` writes the name in another crate.
#[test]
fn the_file_of_an_account_is_named_with_32_lower_case_hex_digits() {
    const ID: [u8; 16] = [
        0x00, 0x0a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34,
        0x56,
    ];
    const NAME: &str = "000abcdef0123456789abcdef0123456";
    // The string itself: a file system need not tell upper case from lower.
    assert_eq!(file_name(&ID), NAME);

    let place = Place::new();
    fs::write(place.path.join(NAME), Bundle::of(ID).bytes()).unwrap();
    let registry = Registry::default();
    let pins = [pin(ID)];
    let store = KeyStore::open(place.folder(), &pins, INSTALL, 7, place.clock(), &registry);
    assert_eq!(asks(&store.ok().unwrap(), ID), Ok(5));
}

/// Deliverable 2.3: of a longer file, one byte more than a bundle may have is read and no more.
#[test]
fn inv_5_no_more_than_one_byte_over_the_limit_is_read() {
    let place = Place::new();
    place.put_bytes(ALICE, &vec![b'x'; 20_000]);
    let read = read_file(&place.file(ALICE)).map(|bytes| bytes.len());
    assert_eq!(read, Ok(16_385));
}
