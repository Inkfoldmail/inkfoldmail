//! DKIM signatures over the socket, as `edge-out` (SCR-057).

use inkfold_authcheck::{
    Checker, DkimResult, Envelope, Limits, MonotonicClock, Question, Records, Resolver,
};
use inkfold_evp::{KeydToOut, OutToKeyd, SignDkim};

use super::*;
use crate::dkim::Domain;
use crate::dkim::tests::{
    ANSWER, BODY_HASH, BROKEN, DOMAIN, FIELDS, FORGERY, T, example_domain, rsa_public,
};

const OUT: Caller = Caller::Known(Role::EdgeOut);
const DKIM: Option<Operation> = Some(Operation::SignDkim);

/// The forgery of SCR-057, decision 3, as the card writes the whole request.
const FORGED_REQUEST: &str = concat!(
    "000000731314666f6f7462616c6c2e6578616d706c652e636f6dda3512387f4d",
    "86d54609058dafd06b2003eb78a4233ba4a7ed72247c954eceff3c66726f6d3a",
    "63656f40666f6f7462616c6c2e6578616d706c652e636f6d0d0a646b696d2d73",
    "69676e61747572653a763d313b206c3d343b20666f6f3d",
);

#[derive(Debug, PartialEq, Eq)]
pub enum DkimReply {
    Fields(String),
    Refused(u8),
    Closed,
}

const DKIM_OVER_LIMIT: DkimReply = DkimReply::Refused(2);
const DKIM_WRONG_VALUE: DkimReply = DkimReply::Refused(3);
const DKIM_FAILED: DkimReply = DkimReply::Refused(4);

impl Client {
    /// Sends the bytes and reads the answer as `edge-out` does.
    pub fn ask_dkim(&mut self, request: &[u8]) -> DkimReply {
        self.send(request);
        let bytes = match read_answer(&mut self.0, KeydToOut::LARGEST_FRAME) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return DkimReply::Closed,
            Err(error) if error.kind() == ErrorKind::ConnectionReset => return DkimReply::Closed,
            Err(error) => panic!("no answer and no end: {error}"),
        };
        let mut budget = inkfold_evp::Budget::new(KeydToOut::LARGEST_FRAME);
        match KeydToOut::read(&bytes, &mut budget) {
            Ok(Some((KeydToOut::DkimSignatures(answer), used))) => {
                assert_eq!(used, bytes.len());
                DkimReply::Fields(String::from_utf8(answer.fields.to_vec()).unwrap())
            }
            Ok(Some((KeydToOut::Refused(code), _))) => DkimReply::Refused(code.into()),
            _ => panic!("a broken answer: {bytes:02x?}"),
        }
    }
}

fn dkim_frame(domain: &str, fields: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let frame = OutToKeyd::SignDkim(SignDkim {
        domain: domain.as_bytes(),
        body_hash: BODY_HASH,
        fields,
    });
    frame.write(&mut bytes).unwrap();
    bytes
}

pub fn example() -> Vec<u8> {
    dkim_frame(DOMAIN, FIELDS.as_bytes())
}

/// As large as a request with a right value can be, but for the length of its domain.
pub fn largest() -> Vec<u8> {
    let value = "x".repeat(65_536 - "from:\r\n".len());
    dkim_frame(DOMAIN, format!("from:{value}\r\n").as_bytes())
}

fn example_keys() -> Domains {
    Domains::new(vec![example_domain(DOMAIN)]).unwrap()
}

/// A daemon with the keys and the clock of the example.
pub fn start(audit: FakeAudit, change: impl FnOnce(&mut Settings)) -> Running {
    let clock = || SystemTime::UNIX_EPOCH + Duration::from_secs(T);
    start_at(
        clock,
        IpcFrames,
        P256.load(7),
        example_keys(),
        audit,
        change,
    )
}

/// A daemon whose signers, Ed25519 and RSA, only count.
fn counting(
    clock: fn() -> SystemTime,
    audit: FakeAudit,
    fail: [bool; 2],
    change: impl FnOnce(&mut Settings),
) -> (Running, impl Fn() -> [usize; 2]) {
    let signers = fail.map(|fails| FakeSigner {
        fails,
        ..FakeSigner::default()
    });
    let [one, two] = signers.clone();
    let domain = Domain::with(
        DOMAIN.into(),
        ("one".into(), Box::new(one)),
        ("two".into(), Box::new(two)),
    );
    let domains = Domains::new(vec![domain.ok().unwrap()]).unwrap();
    let running = start_at(clock, IpcFrames, P256.load(7), domains, audit, change);
    (running, move || {
        signers
            .each_ref()
            .map(|signer| signer.used.load(Ordering::SeqCst))
    })
}

fn entry(operation: Option<Operation>, outcome: Outcome) -> Entry {
    Entry {
        caller: OUT,
        operation,
        outcome,
        count: 1,
    }
}

fn sha256(bytes: &[u8]) -> String {
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    hash.as_ref()
        .iter()
        .fold(String::new(), |text, byte| text + &format!("{byte:02x}"))
}

#[test]
fn the_example_of_scr_057_over_the_socket() {
    let request = [
        &[0, 0, 1, 0x11, 0x13, 0x14],
        &b"football.example.com"[..],
        &BODY_HASH,
        &[0xd9, 1],
        FIELDS.as_bytes(),
    ]
    .concat();
    assert_eq!(request.len(), 277);
    assert_eq!(
        sha256(&request),
        "052d0e113c25a750f74f0ea0bb9e622e897bd84919b2d3d5da244ecff281b8f8"
    );
    let running = start(FakeAudit::default(), as_edge_out);
    let mut client = running.connect();
    // Twice: the connection stays, and both algorithms give the same again.
    for _ in 0..2 {
        client.send(&request);
        let answer = read_answer(&mut client.0, KeydToOut::LARGEST_FRAME)
            .unwrap()
            .unwrap();
        assert_eq!(answer[..7], [0, 0, 5, 0x0f, 0x93, 0x8c, 0x0a]);
        assert_eq!(std::str::from_utf8(&answer[7..]).unwrap(), ANSWER);
        assert_eq!(
            sha256(&answer),
            "aeef7c60d6f09d5ddbd680627e4c30dd9d26b07ac8b2b83f1e6a8e6b56080935"
        );
    }
    assert_eq!(running.entries(), [entry(DKIM, Outcome::Signed); 2]);
}

/// The two key records of the example's domain, and nothing else.
struct Zone;

impl Resolver for Zone {
    fn resolve(
        &self,
        question: Question<'_>,
        _: Duration,
    ) -> impl Future<Output = inkfold_authcheck::Answer> + Send {
        let record = match question {
            Question::Txt("brisbane._domainkey.football.example.com.") => {
                "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".to_owned()
            }
            Question::Txt("test._domainkey.football.example.com.") => {
                format!(
                    "v=DKIM1; k=rsa; p={}",
                    crate::dkim::tests::encoded(&rsa_public())
                )
            }
            _ => return std::future::ready(inkfold_authcheck::Answer::NoSuchName),
        };
        let records = Records::Txt(vec![record.into_bytes()]);
        std::future::ready(inkfold_authcheck::Answer::Records(records))
    }
}

/// What a verifier that we did not write for this says of each signature, at the time `now`.
fn verified(message: &str, now: u64) -> Vec<DkimResult> {
    let limits = Limits {
        queries: 100,
        signatures: 10,
        query_time: LONG,
        total_time: LONG,
        answer_bytes: 65_536,
        answer_records: 100,
        all_answers: 1 << 20,
        header_bytes: 1 << 20,
        from_bytes: 1 << 16,
    };
    let envelope = Envelope {
        client: "192.0.2.1".parse().unwrap(),
        helo: "mx.example",
        sender: "",
        receiver: "receiver.example",
    };
    let checker = Checker::new(Zone, MonotonicClock::new()).unwrap();
    runtime().block_on(async {
        let first = checker.check_envelope(envelope, limits).await;
        let mut second = checker.start_message(first, now);
        second.write(message.as_bytes());
        let dkim = second.finish().await.dkim;
        dkim.iter().map(|dkim| dkim.result).collect()
    })
}

#[test]
fn another_verifier_passes_both_signatures_and_neither_after_a_change() {
    const HEADER: &str = "From: Joe SixPack <joe@football.example.com>\r\nTo: Suzie Q <suzie@shopping.example.net>\r\n\
                          Subject: Is dinner ready?\r\nDate: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n\
                          Message-ID: <20030712040037.46341.5F8J@football.example.com>\r\n";
    const BODY: &str = "Hi.\r\n\r\nWe lost the game.  Are you hungry yet?\r\n\r\nJoe.\r\n";
    // The library reads the clock of the machine, so the signature has the present time.
    let audit = FakeAudit::default();
    let running = start_at(
        SystemTime::now,
        IpcFrames,
        P256.load(7),
        example_keys(),
        audit,
        as_edge_out,
    );
    let DkimReply::Fields(signatures) = running.connect().ask_dkim(&example()) else {
        panic!("no signature");
    };
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let pass = [DkimResult::Pass; 2];
    let message = format!("{signatures}{HEADER}\r\n{BODY}");
    assert_eq!(verified(&message, now), pass);

    let (_, ends) = signatures.split_once(" x=").unwrap();
    let ends: u64 = ends.split(';').next().unwrap().parse().unwrap();
    assert!((now + 431_990..=now + 432_000).contains(&ends));
    assert_eq!(verified(&message, ends - 1), pass);
    let neither = |message: &str, now, what: &str| {
        let results = verified(message, now);
        assert_eq!(results.len(), 2, "{what}");
        assert!(!results.contains(&DkimResult::Pass), "{what}: {results:?}");
    };
    neither(&message, ends, "expired");
    neither(&(message.clone() + "More.\r\n"), now, "a longer body");
    for added in [
        "From: x@y.example\r\n",
        "Subject: x\r\n",
        "Cc: x@y.example\r\n",
        "Reply-To: x@y.example\r\n",
    ] {
        neither(&format!("{added}{message}"), now, added);
        neither(
            &format!("{signatures}{added}{HEADER}\r\n{BODY}"),
            now,
            added,
        );
        neither(
            &format!("{signatures}{HEADER}{added}\r\n{BODY}"),
            now,
            added,
        );
    }
    let list = "List-Id: <list.example>\r\n";
    assert_eq!(verified(&format!("{list}{message}"), now), pass);
    assert_eq!(
        verified(&format!("{signatures}{HEADER}{list}\r\n{BODY}"), now),
        pass
    );
}

#[test]
fn only_edge_out_gets_dkim_signatures() {
    let short = dkim_frame("a.b", b"from:x\r\n");
    let (running, used) = counting(SystemTime::now, FakeAudit::default(), [false; 2], as_nobody);
    for request in [&short, &example()] {
        assert_eq!(running.connect().ask_dkim(request), DkimReply::Closed);
    }
    assert_eq!(used(), [0, 0]);
    // For `edge-smtpd` the type is unknown, and the example is longer than any request of its own.
    let (running, used) = counting(SystemTime::now, FakeAudit::default(), [false; 2], |_| {});
    for request in [&short, &example()] {
        assert_eq!(running.connect().ask_dkim(request), DkimReply::Closed);
    }
    let expected = [Outcome::Broken, Outcome::OverBudget].map(|outcome| Entry {
        caller: Caller::Known(Role::EdgeSmtpd),
        ..entry(None, outcome)
    });
    assert_eq!(running.entries(), expected);
    assert_eq!(used(), [0, 0]);
}

#[test]
fn edge_out_with_its_own_reader_may_not_ask_for_the_other_two() {
    for (request, operation) in [
        (frame(SCHEME, &HASH), Operation::SignTls),
        (seal_frame(EPOCH), Operation::SignSeal),
    ] {
        // Lines 3 and 4 at once, too.
        let running = start(FakeAudit::default(), |settings| {
            as_edge_out(settings);
            settings.sign_dkim_requests = 0;
        });
        let mut client = running.connect();
        assert_eq!(client.ask_dkim(&request), DkimReply::Refused(1));
        assert_eq!(client.ask_dkim(&example()), DkimReply::Closed);
        assert_eq!(
            running.entries(),
            [entry(Some(operation), Outcome::NotAllowed)]
        );
    }
}

#[test]
fn fields_that_break_a_rule_are_a_wrong_value_and_no_key_is_used() {
    let (running, used) = counting(
        SystemTime::now,
        FakeAudit::default(),
        [false; 2],
        as_edge_out,
    );
    let mut client = running.connect();
    let broken: Vec<_> = BROKEN.iter().filter(|fields| !fields.is_empty()).collect();
    for fields in &broken {
        let reply = client.ask_dkim(&dkim_frame(DOMAIN, fields.as_bytes()));
        assert_eq!(reply, DKIM_WRONG_VALUE, "{fields:?}");
    }
    assert_eq!(used(), [0, 0]);
    assert!(matches!(client.ask_dkim(&example()), DkimReply::Fields(_)));
    assert_eq!(used(), [1, 1]);
    assert_eq!(running.entries().len(), broken.len() + 1);
}

#[test]
fn the_forgery_of_scr_057_is_a_wrong_value_and_no_key_is_used() {
    let request: Vec<u8> = (0..FORGED_REQUEST.len() / 2)
        .map(|at| u8::from_str_radix(&FORGED_REQUEST[2 * at..2 * at + 2], 16).unwrap())
        .collect();
    assert_eq!(request.len(), 119);
    assert!(request.ends_with(FORGERY.as_bytes()));
    let mut whole_body = request.clone();
    let at = request.len() - 7;
    assert_eq!(whole_body[at], b'4');
    whole_body[at] = b'0';
    let (running, used) = counting(
        SystemTime::now,
        FakeAudit::default(),
        [false; 2],
        as_edge_out,
    );
    let mut client = running.connect();
    for request in [request, whole_body] {
        assert_eq!(client.ask_dkim(&request), DKIM_WRONG_VALUE);
        let mut ended = [&request[..], b"\r\n"].concat();
        ended[3] += 2;
        // Behind `len`, the type, the domain with its count, and the hash.
        assert_eq!(ended[58], 60);
        ended[58] += 2;
        assert_eq!(client.ask_dkim(&ended), DKIM_WRONG_VALUE);
    }
    assert_eq!(used(), [0, 0]);
    assert_eq!(running.entries(), [entry(DKIM, Outcome::WrongValue); 4]);
}

#[test]
fn a_domain_is_compared_byte_for_byte() {
    let running = start(FakeAudit::default(), as_edge_out);
    let mut client = running.connect();
    for domain in [
        "other.example",
        "FOOTBALL.example.com",
        "football.example.com.",
        "a.football.example.com",
        "example.com",
    ] {
        let reply = client.ask_dkim(&dkim_frame(domain, FIELDS.as_bytes()));
        assert_eq!(reply, DKIM_WRONG_VALUE, "{domain}");
    }
    assert_eq!(
        client.ask_dkim(&example()),
        DkimReply::Fields(ANSWER.into())
    );
}

#[test]
fn over_the_limit_goes_before_a_wrong_value_for_dkim() {
    let running = start(FakeAudit::default(), |settings| {
        as_edge_out(settings);
        settings.sign_dkim_requests = 2;
        settings.sign_tls_requests = 0;
        settings.sign_seal_requests = 0;
    });
    let mut client = running.connect();
    // A refused request counts too.
    assert_eq!(client.ask_dkim(&dkim_frame("a.b", b"x")), DKIM_WRONG_VALUE);
    assert!(matches!(client.ask_dkim(&example()), DkimReply::Fields(_)));
    assert_eq!(client.ask_dkim(&dkim_frame("a.b", b"x")), DKIM_OVER_LIMIT);
    assert_eq!(client.ask_dkim(&example()), DKIM_OVER_LIMIT);
    let last = running.entries().pop().unwrap();
    assert_eq!(last, entry(DKIM, Outcome::OverLimit));
}

/// The roles are given here, because two real UIDs need root (see `uids.rs`).
#[test]
fn inv_5_a_request_that_is_not_allowed_uses_up_no_dkim_limit() {
    let mut settings = settings(71);
    settings.sign_dkim_requests = 1;
    let audit = FakeAudit::default();
    let daemon = Daemon::new(
        settings,
        P256.load(7),
        link_key(),
        seal_key(),
        example_keys(),
        IpcFrames,
        audit,
    )
    .unwrap();
    let request = Request::SignDkim {
        domain: Redacted::new(DOMAIN.into()),
        body_hash: Redacted::new(BODY_HASH),
        fields: Redacted::new(FIELDS.into()),
    };
    runtime().block_on(async {
        for _ in 0..3 {
            let answer = daemon.decide(Role::EdgeSmtpd, &request).await;
            assert!(matches!(answer, Answer::Refused(Refusal::NotAllowed)));
        }
        let answer = daemon.decide(Role::EdgeOut, &request).await;
        assert!(matches!(answer, Answer::DkimSignatures(_)));
        let answer = daemon.decide(Role::EdgeOut, &request).await;
        assert!(matches!(answer, Answer::Refused(Refusal::OverLimit)));
    });
}

/// The roles are given here, as above. Each operation may be asked for once.
#[test]
fn inv_5_dkim_has_a_counter_of_its_own() {
    let dkim = Request::SignDkim {
        domain: Redacted::new(DOMAIN.into()),
        body_hash: Redacted::new(BODY_HASH),
        fields: Redacted::new(FIELDS.into()),
    };
    let tls = Request::SignTls {
        scheme: SCHEME,
        transcript_hash: Redacted::new(HASH.to_vec()),
    };
    let seal = Request::SignSeal {
        seal_epoch: EPOCH,
        digest: Redacted::new(HASH),
    };
    let new = || {
        let mut settings = settings(71);
        settings.sign_tls_requests = 1;
        settings.sign_seal_requests = 1;
        settings.sign_dkim_requests = 1;
        let audit = FakeAudit::default();
        Daemon::new(
            settings,
            P256.load(7),
            link_key(),
            seal_key(),
            example_keys(),
            IpcFrames,
            audit,
        )
        .unwrap()
    };
    let (out, smtpd) = (Role::EdgeOut, Role::EdgeSmtpd);
    runtime().block_on(async {
        // DKIM used up: the other two are free.
        let daemon = new();
        let answer = daemon.decide(out, &dkim).await;
        assert!(matches!(answer, Answer::DkimSignatures(_)));
        let answer = daemon.decide(out, &dkim).await;
        assert!(matches!(answer, Answer::Refused(Refusal::OverLimit)));
        let answer = daemon.decide(smtpd, &tls).await;
        assert!(matches!(answer, Answer::TlsSignature(_)));
        let answer = daemon.decide(smtpd, &seal).await;
        assert!(matches!(answer, Answer::SealSignature(_)));
        // One of the other two used up: DKIM is free.
        for other in [&tls, &seal] {
            let daemon = new();
            daemon.decide(smtpd, other).await;
            let answer = daemon.decide(smtpd, other).await;
            assert!(matches!(answer, Answer::Refused(Refusal::OverLimit)));
            let answer = daemon.decide(out, &dkim).await;
            assert!(matches!(answer, Answer::DkimSignatures(_)));
        }
    });
}

#[test]
fn one_key_that_fails_gives_failed_and_not_one_field() {
    for (fail, uses) in [([true, false], [2, 0]), ([false, true], [2, 2])] {
        let (running, used) = counting(SystemTime::now, FakeAudit::default(), fail, as_edge_out);
        let mut client = running.connect();
        assert_eq!(client.ask_dkim(&example()), DKIM_FAILED);
        assert_eq!(client.ask_dkim(&example()), DKIM_FAILED);
        assert_eq!(running.entries(), [entry(DKIM, Outcome::SigningFailed); 2]);
        // Lines 5 and 6 at once.
        assert_eq!(
            client.ask_dkim(&dkim_frame("a.b", FIELDS.as_bytes())),
            DKIM_WRONG_VALUE
        );
        assert_eq!(
            client.ask_dkim(&dkim_frame(DOMAIN, b"to:x\r\n")),
            DKIM_WRONG_VALUE
        );
        assert_eq!(used(), uses);
    }
}

/// As the provider's Ed25519 call does when the library fails.
#[derive(Debug)]
struct Panics;

impl Signer for Panics {
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        panic!("a panic for the test")
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

#[test]
fn a_library_that_ends_the_task_closes_the_connection_and_frees_its_place() {
    let rsa = Box::new(FakeSigner::default());
    let domain = Domain::with(
        DOMAIN.into(),
        ("one".into(), Box::new(Panics)),
        ("two".into(), rsa),
    );
    let domains = Domains::new(vec![domain.ok().unwrap()]).unwrap();
    let audit = FakeAudit::default();
    let running = start_at(
        SystemTime::now,
        IpcFrames,
        P256.load(7),
        domains,
        audit,
        |settings| {
            as_edge_out(settings);
            settings.edge_out.connections = 1;
        },
    );
    let mut client = running.connect();
    assert_eq!(client.ask_dkim(&example()), DkimReply::Closed);
    assert_eq!(running.entries(), []);
    let reply = running
        .connect()
        .ask_dkim(&dkim_frame("a.b", FIELDS.as_bytes()));
    assert_eq!(reply, DKIM_WRONG_VALUE);
}

#[test]
fn a_clock_without_a_date_gives_failed_and_no_key_is_used() {
    let clocks: [fn() -> SystemTime; 2] = [
        || SystemTime::UNIX_EPOCH - Duration::from_secs(1),
        || SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000_000 - 432_000),
    ];
    for clock in clocks {
        let (running, used) = counting(clock, FakeAudit::default(), [false; 2], as_edge_out);
        let mut client = running.connect();
        assert_eq!(client.ask_dkim(&example()), DKIM_FAILED);
        // Lines 5 and 6 at once.
        assert_eq!(client.ask_dkim(&dkim_frame(DOMAIN, b"x")), DKIM_WRONG_VALUE);
        assert_eq!(used(), [0, 0]);
    }
}

#[test]
fn an_audit_that_fails_gives_failed_before_every_other_code_for_dkim() {
    let audit = FakeAudit {
        fails: true,
        ..FakeAudit::default()
    };
    let running = start(audit, |settings| {
        as_edge_out(settings);
        settings.sign_dkim_requests = 2;
    });
    let mut client = running.connect();
    assert_eq!(client.ask_dkim(&example()), DKIM_FAILED);
    assert_eq!(client.ask_dkim(&dkim_frame("a.b", b"x")), DKIM_FAILED);
    assert_eq!(client.ask_dkim(&example()), DKIM_FAILED);
    let expected = [Outcome::Signed, Outcome::WrongValue, Outcome::OverLimit];
    assert_eq!(running.outcomes(), expected);
}

/// The largest request is served, and one byte more is refused after 4 bytes. `edge-smtpd` may announce 53.
#[test]
fn inv_5_the_role_says_how_large_a_request_may_be() {
    let running = start(FakeAudit::default(), as_edge_out);
    let mut client = running.connect();
    let value = "x".repeat(65_536 - "from:\r\n".len());
    let largest = dkim_frame(DOMAIN, format!("from:{value}\r\n").as_bytes());
    assert!(matches!(client.ask_dkim(&largest), DkimReply::Fields(_)));
    let long = "a".repeat(253);
    let largest = dkim_frame(&long, &vec![b'x'; 65_536]);
    assert_eq!(largest.len(), 65_831);
    assert_eq!(client.ask_dkim(&largest), DKIM_WRONG_VALUE);
    assert_eq!(
        client.ask_dkim(&65_828_u32.to_be_bytes()),
        DkimReply::Closed
    );
    let expected = [Outcome::Signed, Outcome::WrongValue, Outcome::OverBudget];
    assert_eq!(running.outcomes(), expected);

    let running = start(FakeAudit::default(), |_| {});
    for len in [54_u32, 65_827] {
        assert_eq!(
            running.connect().ask_dkim(&len.to_be_bytes()),
            DkimReply::Closed
        );
    }
    assert_eq!(running.outcomes(), [Outcome::OverBudget; 2]);
}

/// The budget is not the only bound: the reader of the role is asked before any memory is taken.
#[test]
fn inv_5_a_larger_budget_lets_no_larger_request_of_edge_out_in() {
    runtime().block_on(async {
        // Too long for the reader, and too long for the type.
        for (header, left) in [([0, 1, 1, 0x24, 0x13], 1), ([0, 1, 1, 0x23, 0x11], 0)] {
            let mut sent = &header[..];
            let read = IpcFrames
                .read(Role::EdgeOut, &mut sent, Budget::new(usize::MAX))
                .await;
            assert_eq!(read.unwrap_err(), Unreadable::Broken);
            assert_eq!(sent.len(), left);
        }
    });
}

#[test]
fn inv_5_a_broken_dkim_request_closes_without_an_answer() {
    let body = |head: &[u8], tail: &[u8]| [head, &BODY_HASH, tail].concat();
    for sent in [
        body(&[0, 0, 0, 0x25, 0x13, 0], &[2, b'a', b'b']),
        body(&[0, 0, 0, 0x25, 0x13, 2, b'a', b'b'], &[0]),
        // The answers and the reserved numbers.
        vec![0, 0, 0, 0x25, 0x93],
        vec![0, 0, 0, 0x25, 0x14],
    ] {
        let (running, used) = counting(
            SystemTime::now,
            FakeAudit::default(),
            [false; 2],
            as_edge_out,
        );
        assert_eq!(
            running.connect().ask_dkim(&sent),
            DkimReply::Closed,
            "{sent:02x?}"
        );
        assert_eq!(running.entries(), [entry(None, Outcome::Broken)]);
        assert_eq!(used(), [0, 0]);
    }
}

#[test]
fn many_dkim_requests_on_one_connection() {
    let running = start(FakeAudit::default(), as_edge_out);
    let mut client = running.connect();
    let value = "x".repeat(65_536 - "from:\r\n".len());
    let largest = dkim_frame(DOMAIN, format!("from:{value}\r\n").as_bytes());
    for (what, request) in [("277 bytes", example()), ("the largest fields", largest)] {
        let begun = Instant::now();
        for _ in 0..100 {
            assert!(matches!(client.ask_dkim(&request), DkimReply::Fields(_)));
        }
        println!("{what}: {:?} each", begun.elapsed() / 100);
    }
}
