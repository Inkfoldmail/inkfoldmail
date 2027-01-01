//! Real `rustls` servers over `tokio::io::duplex`, with certificates that the test kit writes and signs. Every key
//! is a constant of these tests and used nowhere else.

use std::fs;
use std::path::PathBuf;

use inkfold_testkit::{Signed, signed_certificate};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use rustls::{HandshakeKind, NamedGroup, ProtocolVersion, ServerConfig, SupportedProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Duration, timeout};
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::connect::NoConnection::{Failed, NotPublic, TimedOut};

const HOST: &str = "mx.example.org";
/// The seeds of the keys.
const ROOT: u8 = 1;
const LEAF: u8 = 2;
const OTHER: u8 = 3;

const NOW: [&str; 2] = ["200101000000Z", "20990101000000Z"];
const OVER: [&str; 2] = ["200101000000Z", "210101000000Z"];

const BOTH: [&SupportedProtocolVersion; 2] = [&TLS13, &TLS12];

use inkfold_mta::TlsRequirement::{Dane, DaneAndPkix, Opportunistic, Pkix, Unauthenticated};

fn key(seed: u8) -> Arc<dyn SigningKey> {
    // PKCS #8 of an Ed25519 key, up to its 32 bytes.
    let mut der = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    der.extend([seed; 32]);
    let provider = default_provider().key_provider;
    let der = PrivatePkcs8KeyDer::from(der);
    provider.load_private_key(der.into()).unwrap()
}

/// What a certificate says. The default is a good leaf of `HOST`.
#[derive(Clone, Copy)]
struct Leaf {
    subject: &'static str,
    issuer: &'static str,
    signed_by: u8,
    validity: [&'static str; 2],
    dns_names: &'static [&'static str],
    addresses: &'static [[u8; 4]],
}

const GOOD: Leaf = Leaf {
    subject: "leaf",
    issuer: "root",
    signed_by: ROOT,
    validity: NOW,
    dns_names: &[HOST],
    addresses: &[],
};

const SELF_SIGNED: Leaf = Leaf {
    issuer: "leaf",
    signed_by: LEAF,
    ..GOOD
};
const EXPIRED: Leaf = Leaf {
    validity: OVER,
    ..GOOD
};
const OTHER_NAME: Leaf = Leaf {
    dns_names: &["mx.example.net"],
    ..GOOD
};

fn certificate(leaf: Leaf) -> CertificateDer<'static> {
    let spki = key(LEAF).public_key().unwrap().to_vec();
    CertificateDer::from(signed_certificate(&Signed {
        subject: leaf.subject,
        issuer: leaf.issuer,
        spki: &spki,
        issuer_seed: &[leaf.signed_by; 32],
        validity: leaf.validity,
        dns_names: leaf.dns_names,
        addresses: leaf.addresses,
        ca: false,
    }))
}

/// The self-signed certificate of the authority whose seed is `seed`.
fn authority(seed: u8) -> CertificateDer<'static> {
    let spki = key(seed).public_key().unwrap().to_vec();
    CertificateDer::from(signed_certificate(&Signed {
        subject: "root",
        issuer: "root",
        spki: &spki,
        issuer_seed: &[seed; 32],
        validity: NOW,
        dns_names: &[],
        addresses: &[],
        ca: true,
    }))
}

fn client() -> Client {
    let mut roots = RootCertStore::empty();
    roots.add(authority(ROOT)).unwrap();
    Client::new(&Roots(Arc::new(roots))).unwrap()
}

/// A server that shows `leaf` and signs with the key of `signer`.
fn server(leaf: Leaf, signer: u8, versions: &[&'static SupportedProtocolVersion]) -> TlsAcceptor {
    let shown = CertifiedKey::new(vec![certificate(leaf)], key(signer));
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(shown)));
    TlsAcceptor::from(Arc::new(config))
}

/// How a handshake went, if both sides took it: the version, and the name that the server was asked for.
async fn shaken(
    requirement: TlsRequirement,
    host: &str,
    server: &TlsAcceptor,
) -> Option<(ProtocolVersion, String)> {
    let (ours, theirs) = duplex(16 * 1024);
    let client = client();
    let (ours, theirs) = tokio::join!(client.shake(requirement, host, ours), server.accept(theirs));
    let mut ours = ours?;
    let mut theirs = theirs.unwrap();
    ours.write_all(b"EHLO").await.unwrap();
    ours.flush().await.unwrap();
    let mut said = [0; 4];
    theirs.read_exact(&mut said).await.unwrap();
    assert_eq!(&said, b"EHLO");
    let version = ours.get_ref().1.protocol_version().unwrap();
    let name = theirs.get_ref().1.server_name().unwrap().to_owned();
    Some((version, name))
}

async fn served(requirement: TlsRequirement, leaf: Leaf) -> bool {
    let server = server(leaf, LEAF, &BOTH);
    shaken(requirement, HOST, &server).await.is_some()
}

#[tokio::test]
async fn a_peer_with_tls_1_2_alone_and_one_with_1_3_alone_are_both_served() {
    for (versions, expected) in [
        (&[&TLS12][..], ProtocolVersion::TLSv1_2),
        (&[&TLS13][..], ProtocolVersion::TLSv1_3),
        (&BOTH[..], ProtocolVersion::TLSv1_3),
    ] {
        for requirement in [Pkix, Unauthenticated, Opportunistic] {
            let server = server(GOOD, LEAF, versions);
            let went = shaken(requirement, HOST, &server).await;
            let went = went.map(|(version, _)| version);
            assert_eq!(went, Some(expected), "{requirement:?}");
        }
    }
}

#[tokio::test]
async fn pkix_takes_a_good_certificate_and_refuses_the_others() {
    assert!(served(Pkix, GOOD).await);
    for (what, leaf) in [
        ("self-signed", SELF_SIGNED),
        ("expired", EXPIRED),
        ("another name", OTHER_NAME),
        (
            "a chain to no root",
            Leaf {
                signed_by: OTHER,
                ..GOOD
            },
        ),
        (
            "a common name without SAN",
            Leaf {
                subject: HOST,
                dns_names: &[],
                ..GOOD
            },
        ),
        (
            "an address and no DNS name",
            Leaf {
                subject: HOST,
                dns_names: &[],
                addresses: &[[192, 0, 2, 1]],
                ..GOOD
            },
        ),
    ] {
        assert!(!served(Pkix, leaf).await, "{what}");
    }
}

/// The test certificate passes by its signature: with one byte of it changed, rustls' verifier refuses it.
#[tokio::test]
async fn pkix_refuses_a_certificate_whose_signature_has_one_byte_changed() {
    let mut shown = certificate(GOOD).to_vec();
    *shown.last_mut().unwrap() ^= 1;
    let shown = CertifiedKey::new(vec![shown.into()], key(LEAF));
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&BOTH)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(shown)));
    let server = TlsAcceptor::from(Arc::new(config));
    assert!(shaken(Pkix, HOST, &server).await.is_none());
}

#[tokio::test]
async fn a_star_is_the_whole_first_label() {
    const STAR: Leaf = Leaf {
        dns_names: &["*.example.org"],
        ..GOOD
    };
    const PART: Leaf = Leaf {
        dns_names: &["m*.example.org"],
        ..GOOD
    };
    for (leaf, host, expected) in [
        (STAR, HOST, true),
        (STAR, "example.org", false),
        (STAR, "a.b.example.org", false),
        (PART, HOST, false),
        (PART, "m.example.org", false),
    ] {
        let server = server(leaf, LEAF, &BOTH);
        let went = shaken(Pkix, host, &server).await;
        assert_eq!(went.is_some(), expected, "{host}");
    }
}

#[tokio::test]
async fn without_a_check_every_certificate_is_taken() {
    for requirement in [Unauthenticated, Opportunistic] {
        for (what, leaf) in [
            ("self-signed", SELF_SIGNED),
            ("expired", EXPIRED),
            ("another name", OTHER_NAME),
        ] {
            assert!(served(requirement, leaf).await, "{what} {requirement:?}");
        }
    }
}

#[tokio::test]
async fn a_bad_handshake_signature_fails_everywhere() {
    for version in [&TLS13, &TLS12] {
        for requirement in [Pkix, Unauthenticated, Opportunistic] {
            let server = server(GOOD, OTHER, &[version]);
            let (ours, theirs) = duplex(16 * 1024);
            let client = client();
            let (ours, theirs) =
                tokio::join!(client.shake(requirement, HOST, ours), server.accept(theirs));
            assert!(ours.is_none(), "{:?} {requirement:?}", version.version);
            assert!(theirs.is_err());
        }
    }
}

/// The bytes of a handshake that is refused before a peer answers.
async fn unanswered(client: &Client, requirement: TlsRequirement, host: &str) -> Vec<u8> {
    let (ours, mut theirs) = duplex(16 * 1024);
    // The wait is the test's: `shake` has none.
    let shaken = timeout(
        Duration::from_secs(5),
        client.shake(requirement, host, ours),
    );
    assert!(shaken.await.unwrap().is_none(), "{requirement:?} {host}");
    let mut said = Vec::new();
    theirs.read_to_end(&mut said).await.unwrap();
    said
}

#[tokio::test(start_paused = true)]
async fn the_dane_results_are_refused_without_a_byte() {
    let client = client();
    for requirement in [Dane, DaneAndPkix] {
        let said = unanswered(&client, requirement, HOST).await;
        assert_eq!(said, b"", "{requirement:?}");
    }
}

#[tokio::test]
async fn every_requirement_has_its_arm() {
    for (requirement, good, self_signed) in [
        (Pkix, true, false),
        (Dane, false, false),
        (DaneAndPkix, false, false),
        (Unauthenticated, true, true),
        (Opportunistic, true, true),
    ] {
        assert_eq!(served(requirement, GOOD).await, good, "{requirement:?}");
        let taken = served(requirement, SELF_SIGNED).await;
        assert_eq!(taken, self_signed, "{requirement:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_host_name_with_a_final_dot_and_one_that_is_no_name() {
    let server = server(GOOD, LEAF, &BOTH);
    let went = shaken(Pkix, "mx.example.org.", &server).await;
    assert_eq!(went.unwrap().1, HOST);
    let client = client();
    for host in [
        "",
        ".",
        "192.0.2.1",
        "::1",
        "mx example.org",
        "a..example.org",
    ] {
        for requirement in [Pkix, Opportunistic] {
            let said = unanswered(&client, requirement, host).await;
            assert_eq!(said, b"", "{host}");
        }
    }
}

/// The next `length` bytes of `left`.
fn take<'a>(left: &mut &'a [u8], length: usize) -> &'a [u8] {
    let (taken, rest) = left.split_at(length);
    *left = rest;
    taken
}

/// What stands behind a length of `size` bytes.
fn sized<'a>(left: &mut &'a [u8], size: usize) -> &'a [u8] {
    let length = take(left, size)
        .iter()
        .fold(0, |sum, byte| sum << 8 | usize::from(*byte));
    take(left, length)
}

fn numbers(list: &[u8]) -> Vec<u16> {
    let (pairs, _) = list.as_chunks::<2>();
    pairs.iter().map(|pair| u16::from_be_bytes(*pair)).collect()
}

type Hello = (Vec<u16>, Vec<(u16, Vec<u8>)>);

/// The cipher suites and the extensions of a `ClientHello`, which is the first record of `theirs`.
async fn hello(theirs: &mut (impl AsyncReadExt + Unpin)) -> Hello {
    let mut head = [0; 5];
    theirs.read_exact(&mut head).await.unwrap();
    // A handshake record, and in it the whole of a `client_hello`.
    assert_eq!(head[0], 22);
    let mut record = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
    theirs.read_exact(&mut record).await.unwrap();
    let left = &mut &record[..];
    assert_eq!(take(left, 1), [1]);
    let mut body = sized(left, 3);
    let body = &mut body;
    take(body, 2 + 32);
    sized(body, 1);
    let suites = numbers(sized(body, 2));
    sized(body, 1);
    let mut extensions = sized(body, 2);
    let mut found = Vec::new();
    while !extensions.is_empty() {
        let kind = numbers(take(&mut extensions, 2))[0];
        found.push((kind, sized(&mut extensions, 2).to_vec()));
    }
    (suites, found)
}

/// A fatal alert, `handshake_failure`.
const ALERT: &[u8] = &[21, 3, 3, 0, 2, 2, 40];

/// Reads the hello, refuses it, and gives the hello and all that came behind it.
async fn refuse(mut theirs: DuplexStream) -> (Hello, Vec<u8>) {
    let read = hello(&mut theirs).await;
    theirs.write_all(ALERT).await.unwrap();
    let mut behind = Vec::new();
    theirs.read_to_end(&mut behind).await.unwrap();
    (read, behind)
}

#[tokio::test]
async fn one_hello_with_both_versions_and_the_hybrid_group_first() {
    let client = client();
    let groups = [
        NamedGroup::X25519MLKEM768,
        NamedGroup::secp384r1,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
    ]
    .map(u16::from);
    let provider = default_provider();
    let offered = provider
        .cipher_suites
        .iter()
        .map(rustls::SupportedCipherSuite::suite);
    // With TLS 1.2 in the hello, `rustls` adds `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (RFC 5746).
    let suites: Vec<u16> = offered.map(u16::from).chain([0x00ff]).collect();
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    let schemes: Vec<u16> = schemes.into_iter().map(u16::from).collect();
    // What no hello shows while resumption is off.
    for config in [&client.checked, &client.unchecked] {
        assert!(!config.enable_early_data);
        assert!(!config.key_log.will_log("CLIENT_TRAFFIC_SECRET_0"));
        assert!(!config.key_log.will_log("CLIENT_RANDOM"));
    }
    for requirement in [Pkix, Unauthenticated, Opportunistic] {
        let (ours, theirs) = duplex(16 * 1024);
        let (ours, ((cipher_suites, extensions), behind)) =
            tokio::join!(client.shake(requirement, HOST, ours), refuse(theirs));
        assert!(ours.is_none());
        let of = |wanted: u16| {
            let mut found = extensions.iter().filter(|(kind, _)| *kind == wanted);
            found.next().unwrap().1.clone()
        };
        // supported_versions (43): one byte of length. supported_groups (10): two.
        assert_eq!(numbers(&of(43)[1..]), [0x0304, 0x0303]);
        assert_eq!(numbers(&of(10)[2..]), groups);
        assert_eq!(cipher_suites, suites, "{requirement:?}");
        // signature_algorithms (13): two bytes of length.
        assert_eq!(numbers(&of(13)[2..]), schemes, "{requirement:?}");
        // No application_layer_protocol_negotiation (16) and no early_data (42).
        assert!(extensions.iter().all(|(kind, _)| ![16, 42].contains(kind)));
        // No second hello.
        assert_eq!(behind, b"");
    }
}

#[tokio::test]
async fn a_failed_handshake_opens_nothing_again() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = listener.local_addr().unwrap();
    let client = client();
    let ours = async {
        let stream = TcpStream::connect(to).await.unwrap();
        client.shake(Opportunistic, HOST, stream).await.is_none()
    };
    let theirs = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        hello(&mut stream).await;
        stream.write_all(ALERT).await.unwrap();
        // It ends: the stream is gone.
        let mut behind = Vec::new();
        stream.read_to_end(&mut behind).await.unwrap();
    };
    let (refused, ()) = tokio::join!(ours, theirs);
    assert!(refused);
    let listener = listener.into_std().unwrap();
    let second = listener.accept().err().map(|error| error.kind());
    assert_eq!(second, Some(ErrorKind::WouldBlock));
}

/// A file in the temporary directory, removed at the end.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str, content: &[u8]) -> Self {
        let name = format!("inkfold-t23b4b-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::write(&path, content).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        drop(fs::remove_file(&self.0));
    }
}

/// A `CERTIFICATE` section of PEM (RFC 7468).
fn pem(der: &[u8]) -> Vec<u8> {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = Vec::new();
    for group in der.chunks(3) {
        let mut bytes = [0; 4];
        bytes[1..=group.len()].copy_from_slice(group);
        let number = u32::from_be_bytes(bytes);
        for place in 0..4 {
            if place <= group.len() {
                let index = number >> (18 - 6 * place) & 63;
                text.push(ABC[usize::try_from(index).unwrap()]);
            } else {
                text.push(b'=');
            }
        }
    }
    section(&text)
}

fn section(base64: &[u8]) -> Vec<u8> {
    let mut section = b"-----BEGIN CERTIFICATE-----\n".to_vec();
    for line in base64.chunks(64) {
        section.extend([line, b"\n"].concat());
    }
    section.extend(b"-----END CERTIFICATE-----\n");
    section
}

fn read(content: &[u8], name: &str) -> Result<(usize, usize), RootsRefused> {
    let file = Temp::new(name, content);
    read_roots(&file.0).map(|(roots, unread)| (roots.0.len(), unread))
}

#[test]
fn the_file_of_roots() {
    let gone = std::env::temp_dir().join("inkfold-t23b4b-no-such-file");
    assert_eq!(read_roots(&gone).err(), Some(RootsRefused::Missing));
    let directory = read_roots(&std::env::temp_dir());
    assert_eq!(directory.err(), Some(RootsRefused::Unreadable));

    for content in [&b""[..], b"no section\n", &section(b"!!!!")] {
        assert_eq!(read(content, "none"), Err(RootsRefused::NoCertificate));
    }

    let (first, second) = (pem(&authority(ROOT)), pem(&authority(OTHER)));
    let two = [&first[..], &second].concat();
    assert_eq!(read(&two, "two"), Ok((2, 0)));
    // One that is not base64, and one that is and holds no certificate.
    for broken in [section(b"!!!!"), pem(b"not a certificate")] {
        let content = [&first[..], &broken, &second].concat();
        assert_eq!(read(&content, "broken"), Ok((2, 1)));
    }

    // Exactly 1 MiB, and one byte more: text outside a section is nothing.
    let mut long = two;
    long.resize(1_048_576, b'\n');
    assert_eq!(read(&long, "bound"), Ok((2, 0)));
    long.push(b'\n');
    assert_eq!(read(&long, "more"), Err(RootsRefused::TooLong));
}

#[test]
fn a_file_of_roots_whose_open_fails_for_another_reason_than_not_found_is_unreadable() {
    let file = Temp::new("not-a-directory", b"");
    let below = read_roots(&file.0.join("roots.pem"));
    assert_eq!(below.err(), Some(RootsRefused::Unreadable));
}

#[test]
fn a_file_of_roots_cut_off_inside_a_section_gives_the_whole_sections_and_counts_one() {
    let (first, second) = (pem(&authority(ROOT)), pem(&authority(OTHER)));
    let cut = &second[..second.len() / 2];
    assert_eq!(read(&[&first[..], cut].concat(), "cut"), Ok((1, 1)));
    assert_eq!(read(cut, "cut-alone"), Err(RootsRefused::NoCertificate));
}

/// The roots that were read are the ones that `Pkix` checks to.
#[tokio::test]
async fn pkix_checks_to_the_roots_of_the_file() {
    for (seed, expected) in [(ROOT, true), (OTHER, false)] {
        let file = Temp::new(&format!("used-{seed}"), &pem(&authority(seed)));
        let client = Client::new(&read_roots(&file.0).unwrap().0).unwrap();
        let server = server(GOOD, LEAF, &BOTH);
        let (ours, theirs) = duplex(16 * 1024);
        let (ours, _) = tokio::join!(client.shake(Pkix, HOST, ours), server.accept(theirs));
        assert_eq!(ours.is_some(), expected);
    }
}

#[test]
fn inv_7_no_debug_text_shows_a_name_an_address_or_a_certificate() {
    let mut roots = RootCertStore::empty();
    roots.add(authority(ROOT)).unwrap();
    let roots = Roots(Arc::new(roots));
    assert_eq!(format!("{roots:?}"), "Roots(1)");
    assert_eq!(format!("{:?}", Client::new(&roots).unwrap()), "Client(..)");
    assert_eq!(format!("{Library:?}"), "Library");
    let none = format!("{:?}", [NotPublic, Failed, TimedOut]);
    assert_eq!(none, "[NotPublic, Failed, TimedOut]");
    for (refused, text) in [
        (RootsRefused::Missing, "Missing"),
        (RootsRefused::Unreadable, "Unreadable"),
        (RootsRefused::TooLong, "TooLong"),
        (RootsRefused::NoCertificate, "NoCertificate"),
    ] {
        assert_eq!(format!("{refused:?}"), text);
    }
}

/// Every connection shows a certificate: none is taken on an older check (`Resumption`, the card's OP-3).
#[tokio::test]
async fn a_second_connection_is_a_whole_handshake_again() {
    for version in [&TLS13, &TLS12] {
        let server = server(GOOD, LEAF, &[version]);
        let client = client();
        for _ in 0..2 {
            let (ours, theirs) = duplex(16 * 1024);
            let (ours, theirs) =
                tokio::join!(client.shake(Pkix, HOST, ours), server.accept(theirs));
            let (mut ours, mut theirs) = (ours.unwrap(), theirs.unwrap());
            // A ticket of TLS 1.3 comes behind the handshake, and is taken with the next read.
            theirs.write_all(b"220").await.unwrap();
            theirs.flush().await.unwrap();
            let mut said = [0; 3];
            ours.read_exact(&mut said).await.unwrap();
            let kind = ours.get_ref().1.handshake_kind();
            assert_eq!(kind, Some(HandshakeKind::Full), "{:?}", version.version);
        }
    }
}
