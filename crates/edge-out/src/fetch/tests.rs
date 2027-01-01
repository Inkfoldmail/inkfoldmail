//! Raw fake servers over `tokio::io::duplex` that write the bytes of each answer by hand, behind a `rustls` server
//! where the test is about TLS or about the whole fetch. Lookups go to `FakeDns`. Every key is a constant of these
//! tests and used nowhere else. No socket is opened: the addresses only name which pipe is asked for.

use std::cell::{Cell, RefCell};
use std::future::ready;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use inkfold_mta::hosts::{Answer, Mx, Txt};
use inkfold_mta::sts::Mode;
use inkfold_testkit::{Answer as Said, FakeDns, Question, Record, Records};
use inkfold_testkit::{Signed, signed_certificate};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, DuplexStream, duplex};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};
use tokio_rustls::TlsAcceptor;

use super::*;

const DOMAIN_ASKED: &str = "example.org";
const HOST: &str = "mta-sts.example.org";
const REQUEST: &[u8] =
    b"GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: mta-sts.example.org\r\n\r\n";
const POLICY: &[u8] =
    b"version: STSv1\r\nmode: enforce\r\nmx: mx.example.org\r\nmax_age: 604800\r\n";
const RECORD: &str = "v=STSv1; id=1;";
/// The seeds of the keys.
const ROOT: u8 = 1;
const LEAF: u8 = 2;
const OTHER: u8 = 3;

/// Never connected to: `policy_host` takes public addresses only.
fn address(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2a00, 0, 0, 0, 0, 0, 0, last)
}

/// A resolver over [`FakeDns`]. `delay` is on `tokio`'s clock, which the bound of the fetch reads.
struct Zone {
    dns: FakeDns,
    alias: Option<(&'static str, &'static str)>,
    delay: Duration,
}

impl Zone {
    fn new(records: Vec<(String, Record)>) -> Self {
        Self {
            dns: FakeDns::new(records),
            alias: None,
            delay: Duration::ZERO,
        }
    }

    async fn ask<T>(
        &self,
        name: &str,
        question: Question,
        pick: impl Fn(Records) -> Vec<T>,
    ) -> Answer<T> {
        sleep(self.delay).await;
        let said = self.dns.ask(question, Duration::from_secs(5));
        if let Some((_, target)) = self.alias.filter(|(at, _)| *at == name) {
            return Answer::Alias(target.to_owned());
        }
        match said {
            Said::Records(records) => Answer::Records(pick(records)),
            Said::NoSuchName => Answer::NoSuchName,
            Said::NoData => Answer::NoRecords,
            Said::Code(_) | Said::NoAnswer | Said::Hangs => Answer::LookupError,
        }
    }
}

#[expect(clippy::unused_async_trait_impl, reason = "never asked")]
impl Resolver for Zone {
    async fn mx(&self, _: &str) -> Answer<Mx> {
        unreachable!("never asked")
    }

    async fn a(&self, name: &str) -> Answer<Ipv4Addr> {
        let question = Question::A(name.into());
        let pick = |records| match records {
            Records::A(a) => a,
            _ => Vec::new(),
        };
        self.ask(name, question, pick).await
    }

    async fn aaaa(&self, name: &str) -> Answer<Ipv6Addr> {
        let question = Question::Aaaa(name.into());
        let pick = |records| match records {
            Records::Aaaa(aaaa) => aaaa,
            _ => Vec::new(),
        };
        self.ask(name, question, pick).await
    }

    async fn txt(&self, name: &str) -> Answer<Txt> {
        let question = Question::Txt(name.into());
        let pick = |records| match records {
            Records::Txt(txt) => txt.into_iter().map(|one| vec![one]).collect(),
            _ => Vec::new(),
        };
        self.ask(name, question, pick).await
    }
}

/// The policy host of `domain` at these addresses, and these records at `_mta-sts`.
fn records(domain: &str, addresses: &[u16], txt: &[&str]) -> Vec<(String, Record)> {
    let host = format!("mta-sts.{domain}");
    let hosts = addresses
        .iter()
        .map(|last| (host.clone(), Record::Aaaa(address(*last))));
    let texts = txt.iter().map(|one| {
        let name = format!("_mta-sts.{domain}");
        (name, Record::Txt(one.as_bytes().to_vec()))
    });
    hosts.chain(texts).collect()
}

fn zone() -> Zone {
    Zone::new(records(DOMAIN_ASKED, &[4], &[RECORD]))
}

fn key(seed: u8) -> Arc<dyn SigningKey> {
    // PKCS #8 of an Ed25519 key, up to its 32 bytes.
    let mut der = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    der.extend([seed; 32]);
    let der = PrivatePkcs8KeyDer::from(der);
    default_provider()
        .key_provider
        .load_private_key(der.into())
        .unwrap()
}

/// What the server's certificate says.
#[derive(Clone, Copy)]
struct Leaf {
    signed_by: u8,
    validity: [&'static str; 2],
    dns_names: &'static [&'static str],
}

const GOOD: Leaf = Leaf {
    signed_by: ROOT,
    validity: ["200101000000Z", "20990101000000Z"],
    dns_names: &[HOST],
};

fn signed(subject: &str, seed: u8, leaf: Leaf, ca: bool) -> Vec<u8> {
    let spki = key(seed).public_key().unwrap().to_vec();
    signed_certificate(&Signed {
        subject,
        issuer: "root",
        spki: &spki,
        issuer_seed: &[leaf.signed_by; 32],
        validity: leaf.validity,
        dns_names: leaf.dns_names,
        addresses: &[],
        ca,
    })
}

/// The client of the product, over a file of roots with the one test authority.
fn client() -> tls::Client {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let authority = signed(
        "root",
        ROOT,
        Leaf {
            dns_names: &[],
            ..GOOD
        },
        true,
    );
    let mut base64 = String::new();
    for chunk in authority.chunks(3) {
        let mut three = [0; 4];
        three[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(three);
        for i in 0..4 {
            let letter = LETTERS[(bits >> (18 - 6 * i)) as usize & 63];
            base64.push(if i <= chunk.len() { letter.into() } else { '=' });
        }
    }
    let pem = format!("-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n");
    // One file for each call: the tests run at once.
    let name = format!(
        "inkfold-t23b4a-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    );
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, pem).unwrap();
    let (roots, unread) = tls::read_roots(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(unread, 0);
    tls::Client::new(&roots).unwrap()
}

fn acceptor(leaf: Leaf) -> TlsAcceptor {
    let shown = CertifiedKey::new(vec![signed("leaf", LEAF, leaf, false).into()], key(LEAF));
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(shown)));
    TlsAcceptor::from(Arc::new(config))
}

/// What the server does after it has written its answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Then {
    Close,
    Hold,
    /// Drops the stream: under TLS there is no closing alert.
    Cut,
}

/// Reads the head of the request, writes `answer` in pieces of `piece` bytes, and reads to the end of the
/// connection. Gives every byte that the client sent.
async fn serve<S: Stream>(mut stream: S, answer: &[u8], piece: usize, then: Then) -> Vec<u8> {
    let mut seen = Vec::new();
    while !seen.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => seen.push(byte),
            Err(_) => return seen,
        }
    }
    // The client may leave in the middle: that is no fault of the server.
    for part in answer.chunks(piece) {
        if stream.write_all(part).await.is_err() || stream.flush().await.is_err() {
            break;
        }
    }
    match then {
        Then::Close => drop(stream.shutdown().await),
        Then::Cut => return seen,
        Then::Hold => {}
    }
    stream.read_to_end(&mut seen).await.ok();
    seen
}

fn answer(head: &str, body: &[u8]) -> Vec<u8> {
    let mut all = format!("{head}\r\n\r\n").into_bytes();
    all.extend_from_slice(body);
    all
}

fn good() -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}",
        POLICY.len()
    );
    answer(&head, POLICY)
}

/// The exchange alone against `answer`: what it gave, and what the server read.
async fn exchanged(answer: &[u8], piece: usize, then: Then) -> (Option<Vec<u8>>, Vec<u8>) {
    let (ours, theirs) = duplex(1024 * 1024);
    let ran = async { tokio::join!(exchange(HOST, ours), serve(theirs, answer, piece, then)) };
    // The bound is the test's own: `exchange` has none.
    timeout(Duration::from_secs(1), ran).await.unwrap()
}

async fn body_of(answer: &[u8], then: Then) -> Option<Vec<u8>> {
    exchanged(answer, usize::MAX, then).await.0
}

#[tokio::test(start_paused = true)]
async fn only_chunked_as_a_transfer_coding() {
    let reply = |fields: &str| {
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{fields}");
        answer(&head, b"2\r\nok\r\n0\r\n\r\n")
    };
    for fields in ["Transfer-Encoding: chunked", "transfer-encoding: CHUNKED"] {
        let got = body_of(&reply(fields), Then::Hold).await;
        assert_eq!(got.as_deref(), Some(&b"ok"[..]), "{fields}");
    }
    for fields in [
        "Transfer-Encoding: gzip",
        "Transfer-Encoding: identity",
        "Transfer-Encoding: gzip, chunked",
        "Transfer-Encoding: chunked, chunked",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
        "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip",
    ] {
        assert_eq!(body_of(&reply(fields), Then::Close).await, None, "{fields}");
    }
}

/// Every byte counts, framing and all: 4 × (8,192 + 65,536).
#[tokio::test(start_paused = true)]
async fn the_raw_bytes_at_the_bound() {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nX: ";
    for (total, taken) in [(294_912, true), (294_913, false)] {
        // One byte of data in each chunk is six raw bytes. A field of the head takes what is left over.
        let rest = total - head.len() - b"\r\n\r\n0\r\n\r\n".len();
        let filler = "a".repeat(rest % 6);
        let chunks = "1\r\na\r\n".repeat(rest / 6);
        let reply = format!("{head}{filler}\r\n\r\n{chunks}0\r\n\r\n").into_bytes();
        assert_eq!(reply.len(), total);
        let got = body_of(&reply, Then::Hold).await;
        assert_eq!(got.is_some(), taken, "{total}");
    }
    // Interim answers before a good one, each a head of its own.
    for (interim, taken) in [(100, true), (12_000, false)] {
        let mut reply = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(interim);
        reply.extend(good());
        let got = body_of(&reply, Then::Hold).await;
        assert_eq!(got.is_some(), taken, "{interim}");
    }
}

/// A valid policy of nearly 65,536 bytes reaches `read_policy` whole and is read.
#[tokio::test]
async fn a_policy_of_nearly_64_kib() {
    let mut body = b"version: STSv1\r\nmode: enforce\r\nmax_age: 604800\r\n".to_vec();
    let line = b"mx: mx.example.org\r\n";
    while body.len() + line.len() <= 65_536 {
        body.extend_from_slice(line);
    }
    assert!(body.len() > 65_536 - line.len());
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}",
        body.len()
    );
    let (policy, _) = fetched(&zone(), GOOD, answer(&head, &body)).await;
    assert_eq!(policy.map(|policy| policy.mode()), Some(Mode::Enforce));
}

/// A body with no length ends with the connection. Without the closing alert it may have been cut.
#[tokio::test]
async fn a_body_ended_by_the_close_needs_the_closing_alert() {
    let whole: &[u8] = b"version: STSv1\r\nmode: enforce\r\nmax_age: 604800\r\n\
mx: mx.example.org\r\nmx: mx.example.net\r\n";
    // Cut after its first `mx` line, and still a valid policy.
    let cut = &whole[..whole.len() - b"mx: mx.example.net\r\n".len()];
    for (body, then, taken) in [
        (whole, Then::Close, true),
        (cut, Then::Close, true),
        (whole, Then::Cut, false),
        (cut, Then::Cut, false),
    ] {
        let reply = answer("HTTP/1.1 200 OK\r\nContent-Type: text/plain", body);
        let open = |_| ready(Some(tls_server_then(GOOD, reply.clone(), then).0));
        let policy = fetch_by(&zone(), DOMAIN_ASKED, &[], &client(), open).await;
        assert_eq!(
            policy.is_some(),
            taken,
            "{} {}",
            body.len(),
            then == Then::Cut
        );
    }
}

/// The name that a TLS server was asked for and what it read, if the handshake went through.
type Saw = Option<(String, Vec<u8>)>;

/// A TLS server on a pipe.
fn tls_server(leaf: Leaf, reply: Vec<u8>) -> (DuplexStream, JoinHandle<Saw>) {
    tls_server_then(leaf, reply, Then::Hold)
}

fn tls_server_then(leaf: Leaf, reply: Vec<u8>, then: Then) -> (DuplexStream, JoinHandle<Saw>) {
    let (ours, theirs) = duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let tls = acceptor(leaf).accept(theirs).await.ok()?;
        let name = tls.get_ref().1.server_name()?.to_owned();
        Some((name, serve(tls, &reply, usize::MAX, then).await))
    });
    (ours, server)
}

#[tokio::test(start_paused = true)]
async fn the_request_is_these_bytes() {
    let (body, seen) = exchanged(&good(), usize::MAX, Then::Hold).await;
    assert_eq!(body.as_deref(), Some(POLICY));
    assert_eq!(
        String::from_utf8(seen).unwrap(),
        String::from_utf8(REQUEST.to_vec()).unwrap()
    );

    // A stream that holds what is written until it is flushed.
    let (ours, theirs) = duplex(64 * 1024);
    let reply = good();
    let ran = async {
        tokio::join!(
            exchange(HOST, BufWriter::new(ours)),
            serve(theirs, &reply, usize::MAX, Then::Hold)
        )
    };
    let (body, seen) = timeout(Duration::from_secs(1), ran).await.unwrap();
    assert_eq!(body.as_deref(), Some(POLICY));
    assert_eq!(seen, REQUEST);
}

#[tokio::test(start_paused = true)]
async fn only_200_with_text_plain_is_a_policy() {
    let sized = |status: &str, fields: &str| {
        let head = format!("{status}\r\n{fields}Content-Length: {}", POLICY.len());
        answer(&head, POLICY)
    };
    let ok = "HTTP/1.1 200 OK";
    let plain = "Content-Type: text/plain\r\n";
    for fields in [
        plain,
        "content-type: TEXT/Plain\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Type: text/plain ;x=\"text/html\"\r\n",
    ] {
        let got = body_of(&sized(ok, fields), Then::Hold).await;
        assert_eq!(got.as_deref(), Some(POLICY), "{fields}");
    }
    for fields in [
        "",
        "Content-Type: text/html\r\n",
        "Content-Type: text/plainx\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-Type: text/plain\r\nContent-Type: text/plain\r\n",
        "Content-Type: text/plain\r\nContent-Encoding: identity\r\n",
        "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",
    ] {
        assert_eq!(
            body_of(&sized(ok, fields), Then::Hold).await,
            None,
            "{fields}"
        );
    }
    let moved = "Content-Type: text/plain\r\nLocation: https://example.net/mta-sts.txt\r\n";
    for status in [
        "HTTP/1.1 201 Created",
        "HTTP/1.1 206 Partial Content",
        "HTTP/1.1 301 Moved Permanently",
        "HTTP/1.1 302 Found",
        "HTTP/1.1 307 Temporary Redirect",
        "HTTP/1.1 404 Not Found",
        "HTTP/1.1 500 Internal Server Error",
        "HTTP/1.0 200 OK",
        "HTTP/2.0 200 OK",
    ] {
        for fields in [plain, moved] {
            let (got, seen) = exchanged(&sized(status, fields), usize::MAX, Then::Hold).await;
            assert_eq!(got, None, "{status}");
            // One request, and nothing after it.
            assert_eq!(seen, REQUEST, "{status}");
        }
    }
    for status in ["HTTP/1.1 204 No Content", "HTTP/1.1 304 Not Modified"] {
        let reply = answer(&format!("{status}\r\nContent-Type: text/plain"), b"");
        assert_eq!(body_of(&reply, Then::Hold).await, None, "{status}");
    }
    // `hyper`'s documented default of 100 fields stands.
    let many = |fields: usize| format!("{plain}{}", "a: b\r\n".repeat(fields));
    assert!(body_of(&sized(ok, &many(98)), Then::Hold).await.is_some());
    assert_eq!(body_of(&sized(ok, &many(99)), Then::Hold).await, None);
    // The connection ends before the end of the body.
    let head = format!("{ok}\r\n{plain}Content-Length: 100");
    assert_eq!(body_of(&answer(&head, POLICY), Then::Close).await, None);
    let chunked = format!("{ok}\r\n{plain}Transfer-Encoding: chunked");
    assert_eq!(
        body_of(&answer(&chunked, b"5\r\nabc"), Then::Close).await,
        None
    );
    // Trailers are dropped.
    let trailed = answer(&chunked, b"3\r\nabc\r\n0\r\nX-More: 1\r\n\r\n");
    assert_eq!(
        body_of(&trailed, Then::Hold).await.as_deref(),
        Some(&b"abc"[..])
    );
}

#[tokio::test(start_paused = true)]
async fn the_body_at_64_kib_and_one_byte_more() {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain";
    for (length, taken) in [(65_536, true), (65_537, false)] {
        let body = vec![b'a'; length];
        let sized = answer(&format!("{head}\r\nContent-Length: {length}"), &body);
        let mut parts = Vec::new();
        for part in body.chunks(1_000) {
            parts.extend(format!("{:x}\r\n", part.len()).bytes());
            parts.extend_from_slice(part);
            parts.extend_from_slice(b"\r\n");
        }
        parts.extend_from_slice(b"0\r\n\r\n");
        let chunked = answer(&format!("{head}\r\nTransfer-Encoding: chunked"), &parts);
        let closed = answer(head, &body);
        for (framing, reply, then) in [
            ("sized", sized, Then::Hold),
            ("chunked", chunked, Then::Hold),
            ("closed", closed, Then::Close),
        ] {
            let got = body_of(&reply, then).await;
            assert_eq!(
                got.map(|got| got.len()),
                taken.then_some(length),
                "{framing}"
            );
        }
    }
    // Refused as soon as the head is read: the server sends no byte of the body and holds the connection.
    let unsent = answer(&format!("{head}\r\nContent-Length: 65537"), b"");
    assert_eq!(body_of(&unsent, Then::Hold).await, None);
}

#[tokio::test(start_paused = true)]
async fn the_head_at_8_kib() {
    for (length, taken) in [(8_192, true), (8_193, false)] {
        let start = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nX: ";
        let filler = "a".repeat(length - start.len() - 4);
        let reply = answer(&format!("{start}{filler}"), b"ok");
        assert_eq!(reply.len(), length + 2);
        for piece in [usize::MAX, 1_000, 7] {
            let got = exchanged(&reply, piece, Then::Hold).await.0;
            assert_eq!(got.is_some(), taken, "{length} in pieces of {piece}");
        }
    }
}

/// Trailers are dropped, and have the bound of the head.
#[tokio::test(start_paused = true)]
async fn the_trailers_within_the_head_bound() {
    for (length, taken) in [(8_000, true), (9_000, false)] {
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked";
        let trailer = format!("2\r\nok\r\n0\r\nX: {}\r\n\r\n", "a".repeat(length));
        let got = body_of(&answer(head, trailer.as_bytes()), Then::Hold).await;
        assert_eq!(got.is_some(), taken, "{length}");
    }
}

/// The whole fetch against one server that shows `leaf` and answers `reply`.
async fn fetched(zone: &Zone, leaf: Leaf, reply: Vec<u8>) -> (Option<Policy>, Saw) {
    let server = RefCell::new(None);
    let open = |_| {
        let (ours, theirs) = tls_server(leaf, reply.clone());
        *server.borrow_mut() = Some(theirs);
        ready(Some(ours))
    };
    let policy = fetch_by(zone, DOMAIN_ASKED, &[], &client(), open).await;
    let server = server.borrow_mut().take().unwrap();
    (policy, server.await.unwrap())
}

#[tokio::test]
async fn the_policy_hosts_certificate() {
    let (policy, saw) = fetched(&zone(), GOOD, good()).await;
    assert_eq!(policy.map(|policy| policy.mode()), Some(Mode::Enforce));
    assert_eq!(saw, Some((HOST.to_owned(), REQUEST.to_vec())));

    let other_name = Leaf {
        dns_names: &["mta-sts.example.net", "example.org"],
        ..GOOD
    };
    let expired = Leaf {
        validity: ["200101000000Z", "210101000000Z"],
        ..GOOD
    };
    let no_root = Leaf {
        signed_by: OTHER,
        ..GOOD
    };
    for leaf in [other_name, expired, no_root] {
        let (policy, saw) = fetched(&zone(), leaf, good()).await;
        assert!(policy.is_none());
        // Not a byte of a request under a certificate that is not good.
        assert!(saw.is_none_or(|(_, seen)| seen.is_empty()));
    }
}

#[tokio::test]
async fn a_body_that_is_no_policy_is_none() {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6";
    let (policy, _) = fetched(&zone(), GOOD, answer(head, b"hello\n")).await;
    assert!(policy.is_none());
}

#[tokio::test]
async fn a_delegated_policy_host() {
    let host = ("policy.example.net".to_owned(), Record::Aaaa(address(5)));
    let mut zone = Zone::new(vec![host]);
    zone.alias = Some((HOST, "policy.example.net"));
    let asked = RefCell::new(Vec::new());
    let server = RefCell::new(None);
    let open = |to| {
        asked.borrow_mut().push(to);
        let (ours, theirs) = tls_server(GOOD, good());
        *server.borrow_mut() = Some(theirs);
        ready(Some(ours))
    };
    let policy = fetch_by(&zone, DOMAIN_ASKED, &[], &client(), open).await;
    assert!(policy.is_some());
    assert_eq!(*asked.borrow(), [IpAddr::V6(address(5))]);
    let server = server.borrow_mut().take().unwrap();
    assert_eq!(
        server.await.unwrap(),
        Some((HOST.to_owned(), REQUEST.to_vec()))
    );

    // The name of the target is not a name of the certificate.
    let target = Leaf {
        dns_names: &["policy.example.net"],
        ..GOOD
    };
    let (policy, _) = fetched(&zone, target, good()).await;
    assert!(policy.is_none());
}

#[tokio::test]
async fn the_addresses_in_order_within_the_60_s() {
    let zone = Zone::new(records(DOMAIN_ASKED, &[4, 5, 6, 7], &[]));
    let all = [4, 5, 6, 7].map(|last| IpAddr::V6(address(last)));
    // How many refuse before one connects, and the status that it answers with.
    for (refusing, status, asked_for, taken) in [
        (0, "200 OK", 1, true),
        (1, "200 OK", 2, true),
        (3, "200 OK", 4, true),
        (4, "200 OK", 4, false),
        (0, "500 Internal Server Error", 1, false),
        // No redirect is followed: no second connection, to this address or another.
        (
            0,
            "301 Moved Permanently\r\nLocation: https://example.net/",
            1,
            false,
        ),
    ] {
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}",
            POLICY.len()
        );
        let asked = RefCell::new(Vec::new());
        let open = |to| {
            asked.borrow_mut().push(to);
            let connects = asked.borrow().len() > refusing;
            ready(connects.then(|| tls_server(GOOD, answer(&head, POLICY)).0))
        };
        let policy = fetch_by(&zone, DOMAIN_ASKED, &[], &client(), open).await;
        assert_eq!(policy.is_some(), taken, "{refusing} {status}");
        assert_eq!(*asked.borrow(), all[..asked_for], "{refusing} {status}");
    }
}

/// Where a server stops.
#[derive(Clone, Copy, Debug)]
enum Stops {
    /// It reads nothing.
    AfterAccept,
    /// It reads the hello and says nothing.
    InTheHandshake,
    AfterHalfTheHead,
    AfterHalfTheBody,
}

fn stalling(stops: Stops) -> DuplexStream {
    let (ours, mut theirs) = duplex(64 * 1024);
    tokio::spawn(async move {
        let sent = match stops {
            Stops::AfterAccept => std::future::pending().await,
            Stops::InTheHandshake => {
                let mut read = Vec::new();
                theirs.read_to_end(&mut read).await.ok();
                return;
            }
            Stops::AfterHalfTheHead => 20,
            Stops::AfterHalfTheBody => good().len() - POLICY.len() / 2,
        };
        let tls = acceptor(GOOD).accept(theirs).await.unwrap();
        serve(tls, &good()[..sent], usize::MAX, Then::Hold).await;
    });
    ours
}

#[tokio::test(start_paused = true)]
async fn a_server_that_stops_ends_the_fetch_at_60_s() {
    let client = client();
    for (stops, lookups) in [
        (Stops::AfterAccept, 0),
        (Stops::InTheHandshake, 0),
        (Stops::AfterHalfTheHead, 0),
        (Stops::AfterHalfTheBody, 0),
        // Two questions of 25 s each, and then 10 s are left.
        (Stops::InTheHandshake, 25),
    ] {
        let mut zone = zone();
        zone.delay = Duration::from_secs(lookups);
        let began = Instant::now();
        let open = |_| ready(Some(stalling(stops)));
        let fetch = fetch_by(&zone, DOMAIN_ASKED, &[], &client, open);
        // The bound is the test's own.
        let ended = timeout(Duration::from_secs(600), fetch).await.unwrap();
        assert!(ended.is_none(), "{stops:?}");
        assert_eq!(began.elapsed(), Duration::from_secs(60), "{stops:?}");
    }
}

#[tokio::test]
async fn a_domain_that_is_no_host_name_is_not_asked_for() {
    // `mta-sts.` and 245 bytes are the 253 that a server name may have.
    let longest = format!("{}.example", "a.".repeat(119).trim_end_matches('.'));
    assert_eq!(longest.len(), 245);
    let longer = format!("a{longest}");
    let label = format!("{}.example", "a".repeat(64));
    let client = client();
    for (domain, asked) in [
        (longest.as_str(), true),
        (longer.as_str(), false),
        (label.as_str(), false),
        ("b\u{fc}cher.example", false),
        ("", false),
        (".", false),
        (".example.org", false),
        ("example..org", false),
        ("example.org..", false),
        ("example.org...", false),
        ("example.org/x", false),
        ("example.org:443", false),
        ("exa mple.org", false),
        ("exa\tmple.org", false),
        ("example.org\r\nx", false),
        ("example.org\nx", false),
        ("example.org\0", false),
        ("*.example.org", false),
        ("-example.org", false),
        ("[1.2.3.4]", false),
        ("1.2.3.4", false),
        ("::1", false),
    ] {
        let zone = Zone::new(records(domain, &[4], &[RECORD]));
        let opened = Cell::new(false);
        let open = |_| {
            opened.set(true);
            ready(None::<DuplexStream>)
        };
        let policy = fetch_by(&zone, domain, &[], &client, open).await;
        assert!(policy.is_none());
        assert_eq!(!zone.dns.asked().is_empty(), asked, "{domain:?}");
        assert_eq!(opened.get(), asked, "{domain:?}");

        zone.dns.forget_asked();
        let cache = Mutex::new(Cache::new());
        let now = || Duration::ZERO;
        let (state, counted) = settle_by(&zone, domain, &[], &client, &cache, now, open).await;
        assert!(matches!(state, State::NotFetched));
        assert!(counted.not_fetched);
        assert_eq!(!zone.dns.asked().is_empty(), asked, "{domain:?}");
        // A failed fetch leaves a mark: the name that was refused left none.
        let marks = format!("marks: {}", u8::from(asked));
        assert!(format!("{:?}", cache.lock().unwrap()).contains(&marks));
    }
}

#[tokio::test]
async fn a_final_dot_is_not_asked_for() {
    let (server, opened) = (RefCell::new(None), Cell::new(0));
    let open = |_| {
        opened.set(opened.get() + 1);
        let (ours, theirs) = tls_server(GOOD, good());
        *server.borrow_mut() = Some(theirs);
        ready(Some(ours))
    };
    let policy = fetch_by(&zone(), "example.org.", &[], &client(), open).await;
    assert!(policy.is_some());
    let server = server.borrow_mut().take().unwrap();
    assert_eq!(
        server.await.unwrap(),
        Some((HOST.to_owned(), REQUEST.to_vec()))
    );
}

#[tokio::test]
async fn settle_asks_for_the_name_without_its_final_dot() {
    let zone = zone();
    let cache = Mutex::new(Cache::new());
    let open = |_| ready(Some(tls_server(GOOD, good()).0));
    let now = || Duration::ZERO;
    let (state, _) = settle_by(&zone, "example.org.", &[], &client(), &cache, now, open).await;
    assert!(matches!(state, State::Enforce(_)));
    let asked: Vec<Question> = zone.dns.asked().into_iter().map(|(one, _)| one).collect();
    assert_eq!(
        asked,
        [
            Question::Txt("_mta-sts.example.org".to_owned()),
            Question::A(HOST.to_owned()),
            Question::Aaaa(HOST.to_owned()),
        ]
    );
    assert_eq!(
        format!("{:?}", cache.lock().unwrap()),
        "Cache { policies: 1, marks: 0 }"
    );
}

#[tokio::test(start_paused = true)]
async fn settle_ends_before_it_gives_a_state() {
    let (client, zone) = (client(), zone());
    for (answers_at, expected, ends_at) in [(Some(30), "Enforce(..)", 30), (None, "NotFetched", 60)]
    {
        let cache = Mutex::new(Cache::new());
        let open = |_| async {
            match answers_at {
                Some(after) => {
                    sleep(Duration::from_secs(after)).await;
                    Some(tls_server(GOOD, good()).0)
                }
                None => Some(stalling(Stops::AfterHalfTheHead)),
            }
        };
        let began = Instant::now();
        let now = || Duration::ZERO;
        let mut settle = pin!(settle_by(
            &zone,
            DOMAIN_ASKED,
            &[],
            &client,
            &cache,
            now,
            open
        ));
        let before = Duration::from_millis(ends_at * 1_000 - 1);
        assert!(timeout(before, &mut settle).await.is_err());
        // The cache is not held while the fetch runs.
        assert!(cache.try_lock().is_ok());
        let (state, counted) = settle.await;
        assert_eq!(format!("{state:?}"), expected);
        assert_eq!(counted.not_fetched, answers_at.is_none());
        assert_eq!(began.elapsed(), Duration::from_secs(ends_at));
    }
}

/// One attempt over a zone with these records at `_mta-sts`, at the time `at`. The server answers a good policy,
/// or a 500 where `serves` is false. Gives the state, the counts and whether a connection was asked for.
async fn attempt(
    txt: &[&str],
    cache: &Mutex<Cache>,
    at: u64,
    serves: bool,
) -> (String, Counted, bool) {
    let zone = Zone::new(records(DOMAIN_ASKED, &[4], txt));
    let opened = Cell::new(false);
    let open = |_| {
        opened.set(true);
        let refused = answer(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0",
            b"",
        );
        ready(Some(
            tls_server(GOOD, if serves { good() } else { refused }).0,
        ))
    };
    let now = || Duration::from_secs(at);
    let (state, counted) = settle_by(&zone, DOMAIN_ASKED, &[], &client(), cache, now, open).await;
    (format!("{state:?}"), counted, opened.get())
}

#[tokio::test]
async fn settle_maps_the_record() {
    let long = format!("v=STSv1; id=1; a={}", "b".repeat(4_096));
    let none: &[&str] = &[];
    let two: &[&str] = &[RECORD, "v=STSv1; id=2;"];
    let over: &[&str] = &[&long];
    // The records, and what they give with nothing cached.
    for (name, txt, state) in [
        ("no record", none, "NoEnforce"),
        ("two records", two, "NoEnforce"),
        ("over 4096 bytes", over, "NotFetched"),
        ("lookup error", &[][..], "NotFetched"),
    ] {
        for cached in [false, true] {
            let cache = Mutex::new(Cache::new());
            if cached {
                let (state, _, opened) = attempt(&[RECORD], &cache, 0, true).await;
                assert_eq!((state.as_str(), opened), ("Enforce(..)", true));
            }
            let mut records = records(DOMAIN_ASKED, &[4], txt);
            if name == "lookup error" {
                records.push((format!("_mta-sts.{DOMAIN_ASKED}"), Record::Code(2)));
            }
            let zone = Zone::new(records);
            let open = |_| ready(None::<DuplexStream>);
            let now = || Duration::from_secs(1);
            let (got, counted) =
                settle_by(&zone, DOMAIN_ASKED, &[], &client(), &cache, now, open).await;
            let expected = if cached { "Enforce(..)" } else { state };
            assert_eq!(format!("{got:?}"), expected, "{name} {cached}");
            let counts = Counted {
                not_fetched: expected == "NotFetched",
                ..Counted::default()
            };
            assert_eq!(counted, counts, "{name} {cached}");
        }
    }
}

#[tokio::test]
async fn settle_keeps_and_counts() {
    let cache = Mutex::new(Cache::new());
    let (state, _, opened) = attempt(&[RECORD], &cache, 0, true).await;
    assert_eq!((state.as_str(), opened), ("Enforce(..)", true));
    let (state, _, opened) = attempt(&[RECORD], &cache, 1, true).await;
    assert_eq!((state.as_str(), opened), ("Enforce(..)", false));
    // A new id, and the host fails: the cached policy stays.
    let (state, counted, opened) = attempt(&["v=STSv1; id=2;"], &cache, 2, false).await;
    assert_eq!((state.as_str(), opened), ("Enforce(..)", true));
    assert!(counted.refresh_failed && !counted.not_fetched);
}

#[tokio::test]
async fn the_time_is_read_again_after_the_fetch() {
    let cache = Mutex::new(Cache::new());
    let zone = zone();
    let time = Cell::new(10);
    let now = || Duration::from_secs(time.get());
    let open = |_| {
        time.set(20);
        ready(Some(tls_server(GOOD, good()).0))
    };
    let (state, _) = settle_by(&zone, DOMAIN_ASKED, &[], &client(), &cache, now, open).await;
    assert!(matches!(state, State::Enforce(_)));
    // A day after 10 and not a day after 20: no refresh.
    let (_, _, opened) = attempt(&[RECORD], &cache, 86_410, true).await;
    assert!(!opened);
    let (_, _, opened) = attempt(&[RECORD], &cache, 86_420, true).await;
    assert!(opened);
}

/// The product's own entry points. Every address named here is loopback, so a fault in a guard can reach no other
/// host: `::1` is not public and is the edge's own, and no socket is made.
#[tokio::test]
async fn the_products_entry_points_make_no_socket_for_a_refused_address() {
    assert!(open_tcp(Ipv4Addr::LOCALHOST.into(), &[]).await.is_none());
    let client = client();
    let zone = Zone::new(vec![
        (HOST.to_owned(), Record::Aaaa(Ipv6Addr::LOCALHOST)),
        (
            format!("_mta-sts.{DOMAIN_ASKED}"),
            Record::Txt(RECORD.as_bytes().to_vec()),
        ),
    ]);
    let own = [IpAddr::V6(Ipv6Addr::LOCALHOST)];
    assert!(fetch(&zone, DOMAIN_ASKED, &own, &client).await.is_none());
    let cache = Mutex::new(Cache::new());
    let now = || Duration::ZERO;
    let (state, counted) = settle(&zone, DOMAIN_ASKED, &own, &client, &cache, now).await;
    assert!(matches!(state, State::NotFetched));
    assert!(counted.not_fetched);
}

/// `policy_txt` refuses more than 4 KiB before this is reached: the second bound is held here.
#[test]
fn records_over_the_budget_are_a_lookup_error() {
    let record = format!("v=STSv1; id=1; a={}", "b".repeat(TXT)).into_bytes();
    assert!(record_id(PolicyTxt::Records(vec![vec![record]])).is_err());
    let record = RECORD.as_bytes().to_vec();
    assert!(record_id(PolicyTxt::Records(vec![vec![record]])).is_ok_and(|id| id.is_some()));
}
