//! The link's signature over real sockets (SCR-084; card T13f).

use inkfold_evp::{KEYD_READ, KEYD_WRITE, KeydToSpool, SIGN_LINK_WAIT, SignLink, SpoolToKeyd};
use inkfold_signed::ed25519::SigningKey;

use super::dkim::{self, DkimReply};
use super::log::{assert_bytes_not_in, capture, output};
use super::*;
use crate::dkim::Domain;
use crate::dkim::tests::{DOMAIN, example_domain, rsa_key};
use crate::key::LinkKey;
use crate::key::tests::{ED25519, client_bytes};

/// RFC 8032, 7.1, TEST 1: the published key of SCR-084's example, and also the DKIM key of RFC 8463.
const EXAMPLE_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

fn hex(text: &str) -> Vec<u8> {
    let pairs = text.as_bytes().chunks(2);
    pairs
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn example_key() -> LinkKey {
    LinkKey::load(ED25519.pkcs8_of(&hex(EXAMPLE_SEED))).unwrap()
}

/// A whole `SignLink` frame, also for a length that the writer of the crate refuses.
fn raw(hash: &[u8]) -> Vec<u8> {
    let count = u8::try_from(hash.len()).unwrap();
    [&[0, 0, 0, count + 2, 0x15, count][..], hash].concat()
}

pub fn link_frame(hash: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let frame = SignLink {
        transcript_hash: hash,
    };
    SpoolToKeyd::SignLink(frame).write(&mut bytes).unwrap();
    bytes
}

#[derive(Debug, PartialEq, Eq)]
enum LinkReply {
    Signature(Vec<u8>),
    Refused(u8),
    Closed,
}

fn parsed(bytes: &[u8]) -> LinkReply {
    let mut budget = inkfold_evp::Budget::new(KeydToSpool::LARGEST_FRAME);
    match KeydToSpool::read(bytes, &mut budget) {
        Ok(Some((KeydToSpool::LinkSignature(answer), _))) => {
            LinkReply::Signature(answer.signature.concat())
        }
        Ok(Some((KeydToSpool::Refused(code), _))) => LinkReply::Refused(code.into()),
        _ => panic!("a broken answer: {bytes:02x?}"),
    }
}

fn ask(client: &mut Client, request: &[u8]) -> LinkReply {
    client.send(request);
    match read_answer(&mut client.0, KeydToSpool::LARGEST_FRAME) {
        Ok(Some(bytes)) => parsed(&bytes),
        Ok(None) => LinkReply::Closed,
        Err(error) if error.kind() == ErrorKind::ConnectionReset => LinkReply::Closed,
        Err(error) => panic!("no answer and no end: {error}"),
    }
}

/// Whether the daemon gives the client's signature of the key made from `seed`.
pub fn signs_link(client: &mut Client, seed: &[u8]) -> bool {
    let LinkReply::Signature(signature) = ask(client, &link_frame(&HASH)) else {
        return false;
    };
    ED25519.verifies_of(seed, &client_bytes(&HASH), &signature)
}

fn as_spool(settings: &mut Settings) {
    std::mem::swap(&mut settings.edge_smtpd.uid, &mut settings.edge_spool.uid);
}

/// A daemon to which this process is `edge-spool`.
fn spool(audit: FakeAudit, change: impl FnOnce(&mut Settings)) -> Running {
    start_with(IpcFrames, P256.load(7), audit, |settings| {
        as_spool(settings);
        change(settings);
    })
}

#[test]
fn the_example_of_scr_084_over_the_socket() {
    let running = start_linked(
        SystemTime::now,
        IpcFrames,
        P256.load(7),
        example_key(),
        no_domains(),
        FakeAudit::default(),
        as_spool,
    );
    let mut client = running.connect();
    for (request, answer) in [
        (
            "000000221520000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "000000419569b15932d9c5129274b7e6c5454e3458169381cb574056abfb5a9c1fc00f42cdf2c673501b86d86216284a2e7dc2c4\
             d2d593cb018be8e316ae4bbb2338edde00",
        ),
        (
            "000000321530000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d\
             2e2f",
            "000000419574ff027888a7d9889b0a42c7024a65c54339f7aec4d8891214e03aa810c0e2cad5da0f1a1b83ab2c71cda39ce42521\
             87236a658e547a870c1b49c2a447b42e07",
        ),
    ] {
        client.send(&hex(request));
        let read = read_answer(&mut client.0, KeydToSpool::LARGEST_FRAME).unwrap();
        assert_eq!(read, Some(hex(answer)));
    }
    assert_eq!(running.outcomes(), [Outcome::Signed; 2]);
}

#[test]
fn only_the_four_right_pairs_sign() {
    let requests = [
        frame(SCHEME, &HASH),
        seal_frame(EPOCH),
        dkim::example(),
        link_frame(&HASH),
    ];
    let daemon = |change: fn(&mut Settings)| dkim::start(FakeAudit::default(), change);

    let smtpd = daemon(|_| {});
    assert!(smtpd.connect().signs());
    assert!(matches!(smtpd.connect().ask_seal(EPOCH), Reply::Seal(_)));
    for request in &requests[2..] {
        let mut client = smtpd.connect();
        client.send(request);
        assert_eq!(client.reply(), Reply::Closed);
    }

    let out = daemon(as_edge_out);
    let signed = out.connect().ask_dkim(&requests[2]);
    assert!(matches!(signed, DkimReply::Fields(_)));
    for request in &requests[..2] {
        let mut client = out.connect();
        client.send(request);
        assert_eq!(client.reply(), NOT_ALLOWED);
        assert_eq!(client.reply(), Reply::Closed);
    }
    let mut client = out.connect();
    client.send(&requests[3]);
    assert_eq!(client.reply(), Reply::Closed);

    let spool = daemon(as_spool);
    assert!(signs_link(&mut spool.connect(), &[LINK_SEED; 32]));
    for request in &requests[..3] {
        let mut client = spool.connect();
        client.send(request);
        assert_eq!(client.reply(), Reply::Closed);
    }
}

#[test]
fn the_order_of_refusals_holds_for_the_link() {
    let good = link_frame(&HASH);
    let signed = |reply| matches!(reply, LinkReply::Signature(_));
    // A broken or unknown frame before the limit, and before an audit that fails. 31 and 49 bytes are broken.
    for audit in [FakeAudit::default(), orderly_failing()] {
        for bytes in [
            raw(&[9; 31]),
            raw(&[9; 49]),
            vec![0; 4],
            frame(SCHEME, &HASH),
        ] {
            let running = spool(audit.clone(), |settings| settings.sign_link_requests = 0);
            assert_eq!(ask(&mut running.connect(), &bytes), LinkReply::Closed);
            wait_until(|| !running.entries().is_empty());
            assert_eq!(running.entries()[0].operation, None);
        }
    }
    // The limit before the value; a refused request counts.
    let running = spool(FakeAudit::default(), |settings| {
        settings.sign_link_requests = 0;
    });
    let mut client = running.connect();
    assert_eq!(ask(&mut client, &raw(&[9; 33])), LinkReply::Refused(2));
    let running = spool(FakeAudit::default(), |settings| {
        settings.sign_link_requests = 1;
    });
    let mut client = running.connect();
    assert_eq!(ask(&mut client, &raw(&[9; 33])), LinkReply::Refused(3));
    assert_eq!(ask(&mut client, &good), LinkReply::Refused(2));
    // A failing audit before both.
    for (limit, hash) in [(0, 32), (1_000, 47)] {
        let running = spool(orderly_failing(), |settings| {
            settings.sign_link_requests = limit;
        });
        let mut client = running.connect();
        assert_eq!(
            ask(&mut client, &raw(&vec![9; hash])),
            LinkReply::Refused(4)
        );
    }
    // After each code the connection stays, and the next right request is served.
    let running = spool(FakeAudit::default(), |_| {});
    let mut client = running.connect();
    for hash in [33, 47] {
        assert_eq!(
            ask(&mut client, &raw(&vec![9; hash])),
            LinkReply::Refused(3)
        );
        assert!(signed(ask(&mut client, &good)));
    }
    let running = spool(FakeAudit::at_first([Act::Fails]), |_| {});
    let mut client = running.connect();
    assert_eq!(ask(&mut client, &good), LinkReply::Refused(4));
    assert!(signed(ask(&mut client, &good)));
    let window = Duration::from_secs(2);
    let running = spool(FakeAudit::default(), |settings| {
        settings.sign_link_requests = 1;
        settings.window = window;
    });
    let mut client = running.connect();
    assert!(signed(ask(&mut client, &good)));
    assert_eq!(ask(&mut client, &good), LinkReply::Refused(2));
    thread::sleep(window);
    assert!(signed(ask(&mut client, &good)));
    // A signer that fails.
    let link = LinkKey::with(Box::new(FakeSigner {
        fails: true,
        ..FakeSigner::default()
    }));
    let audit = FakeAudit::default();
    let running = start_linked(
        SystemTime::now,
        IpcFrames,
        P256.load(7),
        link,
        no_domains(),
        audit,
        as_spool,
    );
    assert_eq!(ask(&mut running.connect(), &good), LinkReply::Refused(4));
}

fn orderly_failing() -> FakeAudit {
    FakeAudit {
        fails: true,
        ..FakeAudit::default()
    }
}

/// A daemon that nothing serves, for [`Daemon::admit`] and [`Daemon::decide`]. `edge-smtpd` is 71, `edge-out` 72 and
/// `edge-spool` 70.
fn unserved() -> Daemon<IpcFrames, FakeAudit> {
    let mut settings = settings(71);
    settings.edge_smtpd.connections = 1;
    settings.edge_out.connections = 1;
    settings.edge_spool.connections = 2;
    settings.sign_tls_requests = 1;
    settings.sign_seal_requests = 1;
    settings.sign_dkim_requests = 1;
    settings.sign_link_requests = 20;
    let domains = Domains::new(vec![example_domain(DOMAIN)]).unwrap();
    Daemon::new(
        settings,
        P256.load(7),
        link_key(),
        seal_key(),
        domains,
        IpcFrames,
        FakeAudit::default(),
    )
    .unwrap()
}

/// Each role's one request.
fn requests() -> [(Role, Request); 4] {
    use crate::dkim::tests::{BODY_HASH, FIELDS};
    let tls = Request::SignTls {
        scheme: SCHEME,
        transcript_hash: Redacted::new(HASH.to_vec()),
    };
    let seal = Request::SignSeal {
        seal_epoch: EPOCH,
        digest: Redacted::new(HASH),
    };
    let dkim = Request::SignDkim {
        domain: Redacted::new(DOMAIN.into()),
        body_hash: Redacted::new(BODY_HASH),
        fields: Redacted::new(FIELDS.into()),
    };
    let link = Request::SignLink {
        transcript_hash: Redacted::new(HASH.to_vec()),
    };
    [
        (Role::EdgeSmtpd, tls),
        (Role::EdgeSmtpd, seal),
        (Role::EdgeOut, dkim),
        (Role::EdgeSpool, link),
    ]
}

fn served(daemon: &Daemon<IpcFrames, FakeAudit>, (role, request): &(Role, Request)) -> bool {
    let answer = runtime().block_on(daemon.decide(*role, request));
    !matches!(answer, Answer::Refused(Refusal::OverLimit))
}

#[test]
fn inv_5_the_link_has_limits_of_its_own() {
    let [tls, seal, dkim, link] = requests();
    let others = [tls, seal, dkim];

    let daemon = unserved();
    for _ in 0..20 {
        assert!(served(&daemon, &link));
    }
    assert!(!served(&daemon, &link));
    for request in &others {
        assert!(served(&daemon, request));
    }

    let daemon = unserved();
    for request in &others {
        assert!(served(&daemon, request) && !served(&daemon, request));
    }
    assert!(served(&daemon, &link));

    let place = |role, uid| daemon.admit(Some(role), Some(uid));
    let links = [place(Role::EdgeSpool, 70), place(Role::EdgeSpool, 70)];
    assert!(links.iter().all(Option::is_some));
    assert!(place(Role::EdgeSpool, 70).is_none());
    let held = [place(Role::EdgeSmtpd, 71), place(Role::EdgeOut, 72)];
    assert!(held.iter().all(Option::is_some));
    drop(links);
    assert!(place(Role::EdgeSpool, 70).is_some());
}

/// Why a daemon with these keys is not made.
fn refused(
    port_25: TlsKey,
    link: LinkKey,
    seeds: &[(u32, [u8; 32])],
    seal: [u8; 32],
    domains: Domains,
) -> Option<SettingsRefused> {
    let mut settings = settings(71);
    settings.seal_keys = seal_keys(seeds);
    let seal = Some(Box::new(SigningKey::from_seed(&seal)));
    let audit = FakeAudit::default();
    Daemon::new(settings, port_25, link, seal, domains, IpcFrames, audit).err()
}

#[test]
fn a_link_key_that_serves_something_else_does_not_start() {
    let current = [(EPOCH, SEAL_SEED)];
    let as_last = [(EPOCH, [LINK_SEED; 32])];
    let as_older = [(1, [LINK_SEED; 32]), (EPOCH, SEAL_SEED)];
    // Not the first entry of its list.
    let as_middle = [(1, [6; 32]), (3, [LINK_SEED; 32]), (EPOCH, SEAL_SEED)];
    // Only the second domain has the link's key.
    let second = || {
        let ed25519 = ("one".into(), ED25519.pkcs8(100));
        let other = Domain::load("d0.example".into(), ed25519, ("two".into(), rsa_key()));
        Domains::new(vec![other.unwrap(), example_domain(DOMAIN)]).unwrap()
    };
    let dkim = || Domains::new(vec![example_domain(DOMAIN)]).unwrap();
    let shared = Some(SettingsRefused::LinkKeyShared);
    let cases = [
        refused(
            ED25519.load(LINK_SEED),
            link_key(),
            &current,
            SEAL_SEED,
            no_domains(),
        ),
        refused(P256.load(7), example_key(), &current, SEAL_SEED, dkim()),
        refused(
            P256.load(7),
            link_key(),
            &as_last,
            [LINK_SEED; 32],
            no_domains(),
        ),
        refused(P256.load(7), link_key(), &as_older, SEAL_SEED, no_domains()),
        refused(P256.load(7), example_key(), &current, SEAL_SEED, second()),
        refused(
            P256.load(7),
            link_key(),
            &as_middle,
            SEAL_SEED,
            no_domains(),
        ),
    ];
    assert_eq!(cases, [shared; 6]);
    let other = refused(ED25519.load(7), link_key(), &current, SEAL_SEED, dkim());
    assert_eq!(other, None);
    assert_eq!(
        SettingsRefused::LinkKeyShared.to_string(),
        "the key of the link serves something else too"
    );
}

#[test]
fn the_audit_deadline_fits_into_the_callers_wait() {
    let below = Duration::from_secs(3);
    let too_slow = Some(SettingsRefused::AuditTooSlow);
    for (audit, expected) in [
        (Duration::from_millis(2_999), None),
        (below, too_slow),
        (Duration::MAX, too_slow),
    ] {
        let mut settings = settings(71);
        settings.read_deadline = KEYD_READ;
        settings.write_deadline = KEYD_WRITE;
        settings.sign_link_wait = SIGN_LINK_WAIT;
        settings.audit_deadline = audit;
        let audit_of_it = FakeAudit::default();
        let daemon = Daemon::new(
            settings,
            P256.load(7),
            link_key(),
            seal_key(),
            no_domains(),
            IpcFrames,
            audit_of_it,
        );
        assert_eq!(daemon.err(), expected, "{audit:?}");
    }
    assert_eq!(
        SettingsRefused::AuditTooSlow.to_string(),
        "the time for the audit does not fit into the wait of edge-spool"
    );
}

/// An audit that takes one entry after the other. `link` is what that of the link takes; none: it never ends.
#[derive(Clone)]
struct Turns {
    free: Arc<Mutex<Instant>>,
    link: Option<Duration>,
}

impl Audit for Turns {
    async fn record(&self, entry: Entry) -> Result<(), AuditFailed> {
        let takes = match (entry.operation, self.link) {
            (Some(Operation::SignLink), Some(time)) => time,
            (Some(Operation::SignLink), None) => std::future::pending().await,
            _ => Duration::ZERO,
        };
        let end = {
            let mut free = lock(&self.free);
            *free = (*free).max(Instant::now()) + takes;
            *free
        };
        sleep(end.saturating_duration_since(Instant::now())).await;
        Ok(())
    }
}

async fn exchange(stream: &mut UnixStream, request: &[u8]) -> Vec<u8> {
    stream.write_all(request).await.unwrap();
    let mut bytes = vec![0; 4];
    stream.read_exact(&mut bytes).await.unwrap();
    let len = u32::from_be_bytes(bytes[..].try_into().unwrap());
    bytes.resize(4 + usize::try_from(len).unwrap(), 0);
    stream.read_exact(&mut bytes[4..]).await.unwrap();
    bytes
}

/// One request with the times as they ship, behind entries that take `queued`, while another connection of the link
/// is open and idle.
fn late(link: Option<Duration>, queued: Duration, flooded: bool) -> LinkReply {
    let path = new_path();
    let audit = Turns {
        free: Arc::new(Mutex::new(Instant::now())),
        link,
    };
    let free = Arc::clone(&audit.free);
    runtime().block_on(async {
        let listener = UnixListener::bind(&path).unwrap();
        let mut settings = settings(fs::metadata(&path).unwrap().uid());
        as_spool(&mut settings);
        settings.read_deadline = KEYD_READ;
        settings.write_deadline = KEYD_WRITE;
        settings.audit_deadline = Duration::from_secs(2);
        settings.sign_link_wait = SIGN_LINK_WAIT;
        let daemon = Daemon::new(
            settings,
            TlsKey::with(Box::new(FakeSigner::default())),
            link_key(),
            seal_key(),
            no_domains(),
            IpcFrames,
            audit,
        );
        let daemon = Arc::new(daemon.unwrap());
        let mut tasks = JoinSet::new();
        let serving = Arc::clone(&daemon);
        tasks.spawn(async move { serve(listener, Some(Role::EdgeSpool), serving).await });
        let _idle = UnixStream::connect(&path).await.unwrap();
        for _ in 0..if flooded { 8 } else { 0 } {
            let (mut theirs, mut ours) = UnixStream::pair().unwrap();
            let daemon = Arc::clone(&daemon);
            tasks.spawn(async move { daemon.converse(Role::EdgeSmtpd, &mut theirs).await });
            tasks.spawn(async move {
                loop {
                    exchange(&mut ours, &frame(SCHEME, &HASH)).await;
                }
            });
        }
        sleep(Duration::from_millis(100)).await;
        *lock(&free) = Instant::now() + queued;
        let begun = Instant::now();
        let mut client = UnixStream::connect(&path).await.unwrap();
        let request = link_frame(&HASH);
        let answer = exchange(&mut client, &request);
        let answer = timeout(SIGN_LINK_WAIT, answer).await.expect("after S");
        assert!(begun.elapsed() < SIGN_LINK_WAIT);
        fs::remove_file(&path).unwrap();
        parsed(&answer)
    })
}

#[test]
fn a_late_audit_is_code_4_before_the_caller_gives_up() {
    let slow = Duration::from_millis(1500);
    let signed = |reply| matches!(reply, LinkReply::Signature(_));
    assert!(signed(late(Some(slow), Duration::ZERO, false)));
    assert!(signed(late(Some(slow), Duration::ZERO, true)));
    assert!(signed(late(Some(Duration::ZERO), slow, false)));
    assert_eq!(late(None, Duration::ZERO, false), LinkReply::Refused(4));
    assert_eq!(late(None, Duration::ZERO, true), LinkReply::Refused(4));
    // The wait for its turn is inside the time of the audit.
    let turn = late(Some(Duration::ZERO), slow * 2, false);
    assert_eq!(turn, LinkReply::Refused(4));
}

#[test]
fn inv_7_no_log_line_and_no_debug_text_holds_the_links_hash_signature_or_key() {
    capture();
    let hash = [0xc3; 32];
    let running = spool(FakeAudit::default(), |_| {});
    let LinkReply::Signature(signature) = ask(&mut running.connect(), &link_frame(&hash)) else {
        panic!("no signature");
    };
    ask(&mut running.connect(), &raw(&[0xc3; 33]));
    let mut broken = running.connect();
    broken.send(&raw(&[0xc3; 31]));
    assert_eq!(broken.reply(), Reply::Closed);
    wait_until(|| running.entries().len() == 3);
    let request = Request::SignLink {
        transcript_hash: Redacted::new(hash.to_vec()),
    };
    let answer = Answer::LinkSignature(Redacted::new(signature.clone().try_into().unwrap()));
    assert_eq!(
        format!("{request:?}"),
        "SignLink { transcript_hash: [redacted] }"
    );
    assert_eq!(format!("{answer:?}"), "LinkSignature([redacted])");
    let refused = [
        SettingsRefused::LinkKeyShared,
        SettingsRefused::AuditTooSlow,
    ];
    let text = format!("{}{refused:?}{:?}", output(), settings(71));
    assert!(text.contains("role=\"EdgeSpool\""), "{text}");
    for secret in [&hash[..8], &signature[..8], &[LINK_SEED; 8]] {
        assert_bytes_not_in(&text, secret);
    }
}
