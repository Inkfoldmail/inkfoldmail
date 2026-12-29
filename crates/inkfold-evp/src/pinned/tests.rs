//! Two `rustls` connections in memory that hand each other their bytes. Every key is a constant of these tests and
//! used nowhere else; every certificate is made by the test.

use std::io::{Read, Write};

use inkfold_testkit::certificate;
use rustls::internal::msgs::codec::{Codec, Reader};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::sign::SigningKey;
use rustls::{ClientConnection, HandshakeKind, NamedGroup, ProtocolVersion, ServerConnection};

use super::*;

/// The seeds of the keys. `OTHER` is pinned by nobody, unless a test says so.
const EDGE: u8 = 1;
const VAULT: u8 = 2;
const OTHER: u8 = 3;

const TODAY: [&str; 2] = ["261201000000Z", "361201000000Z"];
const OVER: [&str; 2] = ["200101000000Z", "210101000000Z"];
const NOT_YET: [&str; 2] = ["20990101000000Z", "21000101000000Z"];

const NAME: &str = "vault.test";
const NOT_PINNED: Error =
    Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure);
const BAD_SIGNATURE: Error = Error::InvalidCertificate(CertificateError::BadSignature);

/// The two types of key that `edge-keyd` loads.
#[derive(Clone, Copy, Debug)]
struct Kind {
    scheme: SignatureScheme,
    /// PKCS #8 up to the 32 bytes of the key.
    pkcs8: &'static [u8],
    /// The `AlgorithmIdentifier` of its signature.
    algorithm: &'static [u8],
}

const KINDS: [Kind; 2] = [
    Kind {
        scheme: SignatureScheme::ED25519,
        pkcs8: b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20",
        algorithm: b"\x30\x05\x06\x03\x2b\x65\x70",
    },
    Kind {
        scheme: SignatureScheme::ECDSA_NISTP256_SHA256,
        pkcs8: b"\x30\x41\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\
                 \x03\x01\x07\x04\x27\x30\x25\x02\x01\x01\x04\x20",
        algorithm: b"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02",
    },
];

impl Kind {
    fn key(self, seed: u8) -> Arc<dyn SigningKey> {
        let key = [self.pkcs8, &[seed; 32]].concat();
        default_provider()
            .key_provider
            .load_private_key(PrivatePkcs8KeyDer::from(key).into())
            .unwrap()
    }

    /// The public key, from the library and not from the code under test.
    fn pin(self, seed: u8) -> Pin {
        Pin::new(self.key(seed).public_key().unwrap().to_vec())
    }

    fn sign(self, seed: u8, message: &[u8]) -> Vec<u8> {
        let signer = self.key(seed).choose_scheme(&[self.scheme]).unwrap();
        signer.sign(message).unwrap()
    }

    fn certificate(self, seed: u8, dates: [&str; 2]) -> CertificateDer<'static> {
        let Pin(spki) = self.pin(seed);
        certificate(&spki, self.algorithm, dates, |message| {
            self.sign(seed, message)
        })
        .into()
    }

    /// A side that shows its own certificate and has the key of it.
    fn own(self, seed: u8) -> Arc<CertifiedKey> {
        self.shows(&[seed], TODAY, seed)
    }

    /// A side that shows the certificates of `chain` and signs with the key of `signer`.
    fn shows(self, chain: &[u8], dates: [&str; 2], signer: u8) -> Arc<CertifiedKey> {
        let chain = chain.iter().map(|&seed| self.certificate(seed, dates));
        Arc::new(CertifiedKey::new(chain.collect(), self.key(signer)))
    }

    /// The edge that pins the vault and shows `own`.
    fn edge(self, own: Arc<CertifiedKey>) -> ClientConfig {
        edge_side(self.pin(VAULT), own).unwrap()
    }

    /// The vault that pins the edge and shows `own`.
    fn vault(self, own: Arc<CertifiedKey>) -> ServerConfig {
        vault_side(vec![self.pin(EDGE)], own).unwrap()
    }
}

/// How a link went. Both sides had written before the first byte of the handshake.
struct Link {
    edge: ClientConnection,
    vault: ServerConnection,
    /// Who refused, and why.
    refused: Option<(&'static str, Error)>,
    edge_read: Vec<u8>,
    vault_read: Vec<u8>,
}

impl Link {
    fn new(edge: ClientConfig, vault: ServerConfig) -> Self {
        Self::again(&Arc::new(edge), &Arc::new(vault))
    }

    fn again(edge: &Arc<ClientConfig>, vault: &Arc<ServerConfig>) -> Self {
        let mut edge = client(edge);
        let mut vault = ServerConnection::new(Arc::clone(vault)).unwrap();
        edge.writer().write_all(b"from the edge").unwrap();
        vault.writer().write_all(b"from the vault").unwrap();
        let mut refused = None;
        while refused.is_none() && (edge.wants_write() || vault.wants_write()) {
            let mut bytes = Vec::new();
            while edge.wants_write() {
                edge.write_tls(&mut bytes).unwrap();
            }
            let mut left = &*bytes;
            while refused.is_none() && !left.is_empty() {
                vault.read_tls(&mut left).unwrap();
                refused = vault.process_new_packets().err().map(|e| ("vault", e));
            }
            let mut bytes = Vec::new();
            while refused.is_none() && vault.wants_write() {
                vault.write_tls(&mut bytes).unwrap();
            }
            let mut left = &*bytes;
            while refused.is_none() && !left.is_empty() {
                edge.read_tls(&mut left).unwrap();
                refused = edge.process_new_packets().err().map(|e| ("edge", e));
            }
        }
        let edge_read = read(edge.reader());
        let vault_read = read(vault.reader());
        Self {
            edge,
            vault,
            refused,
            edge_read,
            vault_read,
        }
    }

    #[track_caller]
    fn is_up(&self) {
        assert_eq!(self.refused, None);
        assert!(!self.edge.is_handshaking() && !self.vault.is_handshaking());
        assert_eq!(self.edge_read, b"from the vault");
        assert_eq!(self.vault_read, b"from the edge");
    }

    /// Neither side may hand its caller a byte, and not only the one that refuses.
    #[track_caller]
    fn is_refused_by(&self, side: &'static str, error: Error) {
        assert_eq!(self.refused, Some((side, error)));
        assert_eq!(self.edge_read, b"");
        assert_eq!(self.vault_read, b"");
    }
}

fn client(config: &Arc<ClientConfig>) -> ClientConnection {
    ClientConnection::new(Arc::clone(config), NAME.try_into().unwrap()).unwrap()
}

/// All that a connection hands its caller.
fn read(mut from: impl Read) -> Vec<u8> {
    let mut bytes = Vec::new();
    // It ends with an error when more could come, and keeps what it has read.
    if let Err(error) = from.read_to_end(&mut bytes) {
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }
    bytes
}

#[test]
fn inv_9_the_right_pins_on_both_sides_make_a_link() {
    for kind in KINDS {
        let link = Link::new(kind.edge(kind.own(EDGE)), kind.vault(kind.own(VAULT)));
        link.is_up();
        let version = Some(ProtocolVersion::TLSv1_3);
        assert_eq!(link.edge.protocol_version(), version);
        let group = link.edge.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }
}

#[test]
fn inv_9_a_wrong_vault_key_is_refused_by_the_edge() {
    for kind in KINDS {
        for dates in [TODAY, OVER, NOT_YET] {
            let vault = kind.vault(kind.shows(&[OTHER], dates, OTHER));
            Link::new(kind.edge(kind.own(EDGE)), vault).is_refused_by("edge", NOT_PINNED);
        }
    }
}

#[test]
fn inv_9_a_wrong_edge_key_is_refused_by_the_vault() {
    for kind in KINDS {
        for dates in [TODAY, OVER, NOT_YET] {
            let edge = kind.edge(kind.shows(&[OTHER], dates, OTHER));
            Link::new(edge, kind.vault(kind.own(VAULT))).is_refused_by("vault", NOT_PINNED);
        }
    }
}

#[test]
fn inv_9_each_of_two_pinned_edges_is_accepted_and_known_by_its_key() {
    const SECOND: u8 = 4;
    for kind in KINDS {
        let vault = || {
            let edges = vec![kind.pin(EDGE), kind.pin(SECOND)];
            vault_side(edges, kind.own(VAULT)).unwrap()
        };
        for seed in [EDGE, SECOND] {
            let link = Link::new(kind.edge(kind.own(seed)), vault());
            link.is_up();
            let shown = link.vault.peer_certificates().unwrap();
            assert_eq!(Pin::of(&shown[0]), Ok(kind.pin(seed)));
        }
        Link::new(kind.edge(kind.own(OTHER)), vault()).is_refused_by("vault", NOT_PINNED);
    }
}

/// An edge that has no certificate.
#[derive(Debug)]
struct Nothing;

impl ResolvesClientCert for Nothing {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

#[test]
fn inv_9_an_edge_without_a_certificate_is_refused() {
    for kind in KINDS {
        let mut edge = kind.edge(kind.own(EDGE));
        edge.client_auth_cert_resolver = Arc::new(Nothing);
        Link::new(edge, kind.vault(kind.own(VAULT)))
            .is_refused_by("vault", Error::NoCertificatesPresented);
    }
}

#[test]
fn inv_9_the_pinned_certificate_without_its_key_is_refused_by_each_side() {
    for kind in KINDS {
        let vault = kind.vault(kind.shows(&[VAULT], TODAY, OTHER));
        Link::new(kind.edge(kind.own(EDGE)), vault).is_refused_by("edge", BAD_SIGNATURE);
        let edge = kind.edge(kind.shows(&[EDGE], TODAY, OTHER));
        Link::new(edge, kind.vault(kind.own(VAULT))).is_refused_by("vault", BAD_SIGNATURE);
    }
}

#[test]
fn inv_9_only_the_first_certificate_counts() {
    for kind in KINDS {
        let vault = kind.vault(kind.shows(&[OTHER, VAULT], TODAY, OTHER));
        Link::new(kind.edge(kind.own(EDGE)), vault).is_refused_by("edge", NOT_PINNED);
        let edge = kind.edge(kind.shows(&[OTHER, EDGE], TODAY, OTHER));
        Link::new(edge, kind.vault(kind.own(VAULT))).is_refused_by("vault", NOT_PINNED);
        // A further one does no harm either.
        let vault = kind.vault(kind.shows(&[VAULT, OTHER], TODAY, VAULT));
        Link::new(kind.edge(kind.shows(&[EDGE, OTHER], TODAY, EDGE)), vault).is_up();
    }
}

#[test]
fn inv_9_a_certificate_outside_its_dates_is_accepted_from_each_side() {
    for kind in KINDS {
        for dates in [OVER, NOT_YET] {
            let edge = || kind.edge(kind.own(EDGE));
            let vault = kind.vault(kind.shows(&[VAULT], dates, VAULT));
            Link::new(edge(), vault).is_up();
            let edge = kind.edge(kind.shows(&[EDGE], dates, EDGE));
            Link::new(edge, kind.vault(kind.own(VAULT))).is_up();
        }
    }
}

/// `head`, two bytes of a length, and `body`.
fn sized(head: &[u8], body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap().to_be_bytes();
    [head, &length, body].concat()
}

/// A hello of TLS 1.2, by hand (RFC 5246, 7.4.1): the feature `tls12` of `rustls` must stay off.
fn hello(kind: u8, rest: &[u8]) -> Vec<u8> {
    // The version, the random value, and no session.
    let body = [&[3, 3][..], &[7; 32], &[0], rest].concat();
    sized(&[22, 3, 3], &sized(&[kind, 0], &body))
}

#[test]
fn inv_9_a_peer_that_has_only_tls_1_2_is_refused_by_each_side() {
    let kind = KINDS[1];
    // The suite 0xc02b, no compression, the group P-256, the signature ECDSA with P-256.
    let extensions = b"\x00\x0a\x00\x04\x00\x02\x00\x17\x00\x0d\x00\x04\x00\x02\x04\x03";
    let offer = [&b"\x00\x02\xc0\x2b\x01\x00"[..], &sized(&[], extensions)].concat();
    let mut vault = ServerConnection::new(Arc::new(kind.vault(kind.own(VAULT)))).unwrap();
    vault.read_tls(&mut &*hello(1, &offer)).unwrap();
    assert_eq!(
        vault.process_new_packets().unwrap_err(),
        PeerIncompatible::SupportedVersionsExtensionRequired.into()
    );
    let mut edge = client(&Arc::new(kind.edge(kind.own(EDGE))));
    edge.write_tls(&mut Vec::new()).unwrap();
    edge.read_tls(&mut &*hello(2, b"\xc0\x2b\x00")).unwrap();
    assert_eq!(
        edge.process_new_packets().unwrap_err(),
        PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig.into()
    );
    assert_eq!(
        (read(edge.reader()), read(vault.reader())),
        (vec![], vec![])
    );
}

/// Two links with the same two configurations. Gives how the second one began.
fn second(edge: ClientConfig, vault: ServerConfig) -> Option<HandshakeKind> {
    let (edge, vault) = (Arc::new(edge), Arc::new(vault));
    Link::again(&edge, &vault).is_up();
    let link = Link::again(&edge, &vault);
    link.is_up();
    assert_eq!(link.edge.handshake_kind(), link.vault.handshake_kind());
    link.edge.handshake_kind()
}

#[test]
fn inv_9_a_second_link_shows_and_checks_both_certificates_again() {
    for kind in KINDS {
        // What `rustls` does by itself.
        let resuming_edge = || {
            let mut edge = kind.edge(kind.own(EDGE));
            edge.resumption = Resumption::default();
            edge
        };
        let resuming_vault = || {
            let mut vault = kind.vault(kind.own(VAULT));
            vault.send_tls13_tickets = 2;
            vault.session_storage = rustls::server::ServerSessionMemoryCache::new(256);
            vault
        };
        let edge = || kind.edge(kind.own(EDGE));
        let vault = || kind.vault(kind.own(VAULT));
        let resumed = second(resuming_edge(), resuming_vault());
        assert_eq!(resumed, Some(HandshakeKind::Resumed));
        // Each of our sides stops it alone.
        for (edge, vault) in [
            (edge(), vault()),
            (edge(), resuming_vault()),
            (resuming_edge(), vault()),
        ] {
            assert_eq!(second(edge, vault), Some(HandshakeKind::Full));
        }
        // And by both of its switches.
        assert_eq!(vault().send_tls13_tickets, 0);
        assert!(!vault().session_storage.can_cache());
    }
}

#[test]
fn neither_side_logs_keys_or_takes_early_data() {
    let kind = KINDS[0];
    let (edge, vault) = (kind.edge(kind.own(EDGE)), kind.vault(kind.own(VAULT)));
    assert!(!edge.enable_early_data && !edge.enable_secret_extraction);
    assert!(!vault.send_half_rtt_data && !vault.enable_secret_extraction);
    assert_eq!((vault.max_early_data_size, vault.max_tls13_tickets), (0, 0));
    for log in [edge.key_log, vault.key_log] {
        assert_eq!(format!("{log:?}"), "NoKeyLog");
    }
}

#[test]
fn the_edge_sends_no_name() {
    let kind = KINDS[0];
    let hello = |edge: ClientConfig| {
        let mut bytes = Vec::new();
        client(&Arc::new(edge)).write_tls(&mut bytes).unwrap();
        bytes
    };
    let named = |bytes: Vec<u8>| bytes.windows(NAME.len()).any(|w| w == NAME.as_bytes());
    assert!(!named(hello(kind.edge(kind.own(EDGE)))));
    let mut edge = kind.edge(kind.own(EDGE));
    edge.enable_sni = true;
    assert!(named(hello(edge)));
}

#[test]
fn inv_9_an_empty_list_and_the_own_key_as_a_pin_make_no_configuration() {
    for kind in KINDS {
        let refused = vault_side(Vec::new(), kind.own(VAULT)).err();
        assert_eq!(refused, Some(PinRefused::NoEdge));
        let refused = edge_side(kind.pin(EDGE), kind.own(EDGE)).err();
        assert_eq!(refused, Some(PinRefused::OwnKey));
        let edges = vec![kind.pin(EDGE), kind.pin(VAULT)];
        let refused = vault_side(edges, kind.own(VAULT)).err();
        assert_eq!(refused, Some(PinRefused::OwnKey));
        // Without an own certificate that can be read, nothing says that the two keys differ.
        let broken = CertifiedKey::new(vec![vec![0x30, 0].into()], kind.key(EDGE));
        for own in [kind.shows(&[], TODAY, EDGE), Arc::new(broken)] {
            let refused = edge_side(kind.pin(VAULT), Arc::clone(&own)).err();
            assert_eq!(refused, Some(PinRefused::Certificate));
            let refused = vault_side(vec![kind.pin(OTHER)], own).err();
            assert_eq!(refused, Some(PinRefused::Certificate));
        }
    }
}

fn pinned(pin: &[u8]) -> Pinned {
    Pinned {
        pins: vec![Pin::new(pin.to_vec())],
        algorithms: default_provider().signature_verification_algorithms,
    }
}

#[test]
fn inv_9_a_pin_fits_when_every_byte_does() {
    for kind in KINDS {
        let certificate = kind.certificate(VAULT, TODAY);
        let Pin(right) = kind.pin(VAULT);
        assert_eq!(pinned(&right).check(&certificate), Ok(()));
        let mut wrong = vec![vec![], right[..right.len() - 1].to_vec()];
        wrong.push([&right[..], &[0]].concat());
        for bit in 0..right.len() * 8 {
            let mut pin = right.clone();
            pin[bit / 8] ^= 1 << (bit % 8);
            wrong.push(pin);
        }
        for pin in wrong {
            assert_eq!(pinned(&pin).check(&certificate), Err(NOT_PINNED));
        }
        // What the library cannot read has no key.
        let cut = CertificateDer::from(&certificate[..certificate.len() - 1]);
        let unreadable = Err(CertificateError::BadEncoding.into());
        assert_eq!(pinned(&right).check(&cut), unreadable);
        assert_eq!(Pin::of(&cut), Err(PinRefused::Certificate));
    }
}

#[test]
fn a_good_signature_in_tls_1_2_is_refused() {
    for kind in KINDS {
        let certificate = kind.certificate(VAULT, TODAY);
        let Pin(pin) = kind.pin(VAULT);
        let pinned = pinned(&pin);
        let signature = kind.sign(VAULT, b"message");
        let signed = sized(&u16::from(kind.scheme).to_be_bytes(), &signature);
        let signed = DigitallySignedStruct::read(&mut Reader::init(&signed)).unwrap();
        // The signature is good: TLS 1.3 takes it.
        let good = ServerCertVerifier::verify_tls13_signature;
        assert!(good(&pinned, b"message", &certificate, &signed).is_ok());
        let edge = ServerCertVerifier::verify_tls12_signature;
        assert!(edge(&pinned, b"message", &certificate, &signed).is_err());
        let vault = ClientCertVerifier::verify_tls12_signature;
        assert!(vault(&pinned, b"message", &certificate, &signed).is_err());
    }
}

#[test]
fn inv_7_no_debug_text_holds_a_key_or_a_certificate() {
    for kind in KINDS {
        let Pin(edge) = kind.pin(EDGE);
        let Pin(vault) = kind.pin(VAULT);
        // The last bytes of each key, as a list and as `rustls` prints a certificate.
        let mut content = Vec::new();
        for key in [&edge, &vault] {
            let end = &key[key.len() - 8..];
            content.push(format!("{end:?}").trim_matches(['[', ']']).to_owned());
            let end = u64::from_be_bytes(end.try_into().unwrap());
            content.push(format!("{end:016x}"));
        }
        let holds = |text: &str| content.iter().any(|part| text.contains(part));
        assert!(holds(&format!("{edge:?}")));
        assert!(holds(&format!("{:?}", kind.certificate(EDGE, TODAY))));
        assert_eq!(format!("{:?}", kind.pin(EDGE)), "Pin(..)");
        let own = kind.edge(kind.own(EDGE)).client_auth_cert_resolver;
        assert!(own.has_certs());
        assert_eq!(format!("{own:?}"), "Own(..)");
        for text in [
            format!("{:?}", kind.edge(kind.own(EDGE))),
            format!("{:?}", kind.vault(kind.own(VAULT))),
        ] {
            assert!(!holds(&text), "{text}");
        }
    }
}
