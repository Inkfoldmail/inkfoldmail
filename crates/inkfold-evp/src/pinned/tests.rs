//! Two `rustls` connections in memory that hand each other their bytes. Every key is a constant of these tests and
//! used nowhere else; every certificate is made by the test.

use std::io::{Read, Write};

use inkfold_testkit::certificate;
use rustls::internal::msgs::codec::{Codec, Reader};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::sign::{Signer, SigningKey};
use rustls::{
    ClientConnection, HandshakeKind, NamedGroup, ProtocolVersion, ServerConnection,
    SignatureAlgorithm,
};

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

/// PKCS #8 of an Ed25519 key, and of a P-256 key, up to the 32 bytes of the key.
const PKCS8: &[u8] = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
const PKCS8_P256: &[u8] =
    b"\x30\x41\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\
      \x03\x01\x07\x04\x27\x30\x25\x02\x01\x01\x04\x20";

/// The published test key of RFC 8032, 7.1, TEST 1, and its pin as SCR-083 writes it.
const TEST_1: [u8; 32] = *b"\x9d\x61\xb1\x9d\xef\xfd\x5a\x60\xba\x84\x4a\xf4\x92\xec\x2c\xc4\
    \x44\x49\xc5\x69\x7b\x32\x69\x19\x70\x3b\xac\x03\x1c\xae\x7f\x60";
const TEST_1_PIN: &[u8; 44] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00\
    \xd7\x5a\x98\x01\x82\xb1\x0a\xb7\xd5\x4b\xfe\xd3\xc9\x64\x07\x3a\
    \x0e\xe1\x72\xf3\xda\xa6\x23\x25\xaf\x02\x1a\x68\xf7\x07\x51\x1a";

/// A certificate for that key, valid from 2020 to 2021, up to the filler: 64 bytes of zero follow (SCR-084,
/// decision 4). Written by another program than `certificate`.
const TEST_1_CERTIFICATE: &[u8; 140] = b"\x30\x81\xc9\x30\x7d\xa0\x03\x02\x01\x02\x02\x01\x01\
    \x30\x05\x06\x03\x2b\x65\x70\
    \x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04test\
    \x30\x1e\x17\x0d200101000000Z\x17\x0d210101000000Z\
    \x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04test\
    \x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00\
    \xd7\x5a\x98\x01\x82\xb1\x0a\xb7\xd5\x4b\xfe\xd3\xc9\x64\x07\x3a\
    \x0e\xe1\x72\xf3\xda\xa6\x23\x25\xaf\x02\x1a\x68\xf7\x07\x51\x1a\
    \x30\x05\x06\x03\x2b\x65\x70\x03\x41\x00";

fn load(pkcs8: &[u8], key: &[u8; 32]) -> Arc<dyn SigningKey> {
    let key = PrivatePkcs8KeyDer::from([pkcs8, key].concat());
    let provider = default_provider().key_provider;
    provider.load_private_key(key.into()).unwrap()
}

fn key(seed: u8) -> Arc<dyn SigningKey> {
    load(PKCS8, &[seed; 32])
}

/// The public key, from the library and not from the code under test.
fn spki(key: &dyn SigningKey) -> Vec<u8> {
    key.public_key().unwrap().to_vec()
}

fn pin(seed: u8) -> Pin {
    Pin::new(&spki(&*key(seed))).unwrap()
}

/// A side that shows its own certificate and has the key of it.
fn own(seed: u8) -> Arc<CertifiedKey> {
    shows(&[seed], TODAY, seed)
}

/// A side that shows the certificates of `chain` and signs with the key of `signer`.
fn shows(chain: &[u8], dates: [&str; 2], signer: u8) -> Arc<CertifiedKey> {
    let chain = chain.iter().map(|&seed| spki(&*key(seed)));
    let chain = chain.map(|spki| certificate(&spki, dates).into());
    Arc::new(CertifiedKey::new(chain.collect(), key(signer)))
}

/// The same with one certificate for any key.
fn shows_key(spki: &[u8], signer: Arc<dyn SigningKey>) -> Arc<CertifiedKey> {
    let shown = certificate(spki, TODAY).into();
    Arc::new(CertifiedKey::new(vec![shown], signer))
}

/// The edge that pins the vault and shows `own`.
fn edge_with(own: Arc<CertifiedKey>) -> ClientConfig {
    edge_side(pin(VAULT), own).unwrap()
}

/// The vault that pins the edge and shows `own`.
fn vault_with(own: Arc<CertifiedKey>) -> ServerConfig {
    vault_side(vec![pin(EDGE)], own).unwrap()
}

/// The same sides, but they show what our own code would not take as an own certificate.
fn edge_showing(shown: Arc<CertifiedKey>) -> ClientConfig {
    let mut edge = edge_with(own(EDGE));
    edge.client_auth_cert_resolver = Arc::new(Own(shown));
    edge
}

fn vault_showing(shown: Arc<CertifiedKey>) -> ServerConfig {
    let mut vault = vault_with(own(VAULT));
    vault.cert_resolver = Arc::new(Own(shown));
    vault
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
    let link = Link::new(edge_with(own(EDGE)), vault_with(own(VAULT)));
    link.is_up();
    let version = Some(ProtocolVersion::TLSv1_3);
    assert_eq!(link.edge.protocol_version(), version);
    let group = link.edge.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(group, NamedGroup::X25519MLKEM768);
}

#[test]
fn inv_9_a_wrong_vault_key_is_refused_by_the_edge() {
    for dates in [TODAY, OVER, NOT_YET] {
        let vault = vault_with(shows(&[OTHER], dates, OTHER));
        Link::new(edge_with(own(EDGE)), vault).is_refused_by("edge", NOT_PINNED);
    }
}

#[test]
fn inv_9_a_wrong_edge_key_is_refused_by_the_vault() {
    for dates in [TODAY, OVER, NOT_YET] {
        let edge = edge_with(shows(&[OTHER], dates, OTHER));
        Link::new(edge, vault_with(own(VAULT))).is_refused_by("vault", NOT_PINNED);
    }
}

#[test]
fn inv_9_each_of_two_pinned_edges_is_accepted_and_known_by_its_key() {
    const SECOND: u8 = 4;
    let vault = || {
        let edges = vec![pin(EDGE), pin(SECOND)];
        vault_side(edges, own(VAULT)).unwrap()
    };
    for seed in [EDGE, SECOND] {
        let link = Link::new(edge_with(own(seed)), vault());
        link.is_up();
        let shown = link.vault.peer_certificates().unwrap();
        assert_eq!(Pin::of(&shown[0]), Ok(pin(seed)));
    }
    Link::new(edge_with(own(OTHER)), vault()).is_refused_by("vault", NOT_PINNED);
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
    let mut edge = edge_with(own(EDGE));
    edge.client_auth_cert_resolver = Arc::new(Nothing);
    Link::new(edge, vault_with(own(VAULT))).is_refused_by("vault", Error::NoCertificatesPresented);
}

#[test]
fn inv_9_the_pinned_certificate_without_its_key_is_refused_by_each_side() {
    let vault = vault_with(shows(&[VAULT], TODAY, OTHER));
    Link::new(edge_with(own(EDGE)), vault).is_refused_by("edge", BAD_SIGNATURE);
    let edge = edge_with(shows(&[EDGE], TODAY, OTHER));
    Link::new(edge, vault_with(own(VAULT))).is_refused_by("vault", BAD_SIGNATURE);
}

#[test]
fn inv_9_only_the_first_certificate_counts() {
    let vault = vault_with(shows(&[OTHER, VAULT], TODAY, OTHER));
    Link::new(edge_with(own(EDGE)), vault).is_refused_by("edge", NOT_PINNED);
    let edge = edge_with(shows(&[OTHER, EDGE], TODAY, OTHER));
    Link::new(edge, vault_with(own(VAULT))).is_refused_by("vault", NOT_PINNED);
    // A further one does no harm either.
    let vault = vault_with(shows(&[VAULT, OTHER], TODAY, VAULT));
    Link::new(edge_with(shows(&[EDGE, OTHER], TODAY, EDGE)), vault).is_up();
}

#[test]
fn inv_9_a_certificate_outside_its_dates_is_accepted_from_each_side() {
    for dates in [OVER, NOT_YET] {
        let edge = || edge_with(own(EDGE));
        let vault = vault_with(shows(&[VAULT], dates, VAULT));
        Link::new(edge(), vault).is_up();
        let edge = edge_with(shows(&[EDGE], dates, EDGE));
        Link::new(edge, vault_with(own(VAULT))).is_up();
    }
}

/// `head`, two bytes of a length, and `body`.
fn sized(head: &[u8], body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap().to_be_bytes();
    [head, &length, body].concat()
}

/// A hello of TLS 1.2, by hand (RFC 5246, 7.4.1), so that the test does not depend on the feature `tls12` of `rustls`,
/// which outgoing mail turns on (SCR-109, section 3).
fn hello(kind: u8, rest: &[u8]) -> Vec<u8> {
    // The version, the random value, and no session.
    let body = [&[3, 3][..], &[7; 32], &[0], rest].concat();
    sized(&[22, 3, 3], &sized(&[kind, 0], &body))
}

#[test]
fn inv_9_a_peer_that_has_only_tls_1_2_is_refused_by_each_side() {
    // The suite 0xc02b, no compression, the group P-256, the signature ECDSA with P-256.
    let extensions = b"\x00\x0a\x00\x04\x00\x02\x00\x17\x00\x0d\x00\x04\x00\x02\x04\x03";
    let offer = [&b"\x00\x02\xc0\x2b\x01\x00"[..], &sized(&[], extensions)].concat();
    let mut vault = ServerConnection::new(Arc::new(vault_with(own(VAULT)))).unwrap();
    vault.read_tls(&mut &*hello(1, &offer)).unwrap();
    assert_eq!(
        vault.process_new_packets().unwrap_err(),
        PeerIncompatible::SupportedVersionsExtensionRequired.into()
    );
    let mut edge = client(&Arc::new(edge_with(own(EDGE))));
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
    // What `rustls` does by itself.
    let resuming_edge = || {
        let mut edge = edge_with(own(EDGE));
        edge.resumption = Resumption::default();
        edge
    };
    let resuming_vault = || {
        let mut vault = vault_with(own(VAULT));
        vault.send_tls13_tickets = 2;
        vault.session_storage = rustls::server::ServerSessionMemoryCache::new(256);
        vault
    };
    let edge = || edge_with(own(EDGE));
    let vault = || vault_with(own(VAULT));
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

#[test]
fn neither_side_logs_keys_or_takes_early_data() {
    let (edge, vault) = (edge_with(own(EDGE)), vault_with(own(VAULT)));
    assert!(!edge.enable_early_data && !edge.enable_secret_extraction);
    assert!(!vault.send_half_rtt_data && !vault.enable_secret_extraction);
    assert_eq!((vault.max_early_data_size, vault.max_tls13_tickets), (0, 0));
    for log in [edge.key_log, vault.key_log] {
        assert_eq!(format!("{log:?}"), "NoKeyLog");
    }
}

#[test]
fn the_edge_sends_no_name() {
    let hello = |edge: ClientConfig| {
        let mut bytes = Vec::new();
        client(&Arc::new(edge)).write_tls(&mut bytes).unwrap();
        bytes
    };
    let named = |bytes: Vec<u8>| bytes.windows(NAME.len()).any(|w| w == NAME.as_bytes());
    assert!(!named(hello(edge_with(own(EDGE)))));
    let mut edge = edge_with(own(EDGE));
    edge.enable_sni = true;
    assert!(named(hello(edge)));
}

#[test]
fn inv_9_an_empty_list_and_the_own_key_as_a_pin_make_no_configuration() {
    let refused = vault_side(Vec::new(), own(VAULT)).err();
    assert_eq!(refused, Some(PinRefused::NoEdge));
    let refused = edge_side(pin(EDGE), own(EDGE)).err();
    assert_eq!(refused, Some(PinRefused::OwnKey));
    let edges = vec![pin(EDGE), pin(VAULT)];
    let refused = vault_side(edges, own(VAULT)).err();
    assert_eq!(refused, Some(PinRefused::OwnKey));
    // Without an own certificate that can be read, nothing says that the two keys differ.
    let broken = CertifiedKey::new(vec![vec![0x30, 0].into()], key(EDGE));
    for own in [shows(&[], TODAY, EDGE), Arc::new(broken)] {
        let refused = edge_side(pin(VAULT), Arc::clone(&own)).err();
        assert_eq!(refused, Some(PinRefused::Certificate));
        let refused = vault_side(vec![pin(OTHER)], own).err();
        assert_eq!(refused, Some(PinRefused::Certificate));
    }
}

#[test]
fn inv_9_the_worked_example_of_the_change_request_makes_a_link_from_each_side() {
    let key = load(PKCS8, &TEST_1);
    assert_eq!(spki(&*key), TEST_1_PIN);
    let filled = [&TEST_1_CERTIFICATE[..], &[0; 64]].concat();
    // The certificates of the other tests have the same form.
    assert_eq!(certificate(TEST_1_PIN, OVER), filled);
    let shown = || {
        Arc::new(CertifiedKey::new(
            vec![filled.clone().into()],
            Arc::clone(&key),
        ))
    };
    let pin = Pin::new(TEST_1_PIN).unwrap();
    let edge = edge_side(pin.clone(), own(EDGE)).unwrap();
    Link::new(edge, vault_with(shown())).is_up();
    let vault = vault_side(vec![pin], own(VAULT)).unwrap();
    Link::new(edge_with(shown()), vault).is_up();
}

/// The certificate that `edge-keyd` makes for the key of TEST 1, the one literal of both crates (card T13d2a, test 4).
#[test]
fn inv_9_the_pin_verifier_accepts_the_certificate_that_edge_keyd_makes() {
    let made: &[u8] = include_bytes!("link-certificate.der");
    let shown = || {
        let key = load(PKCS8, &TEST_1);
        Arc::new(CertifiedKey::new(vec![made.to_vec().into()], key))
    };
    let pin = Pin::new(TEST_1_PIN).unwrap();
    let edge = edge_side(pin.clone(), own(EDGE)).unwrap();
    Link::new(edge, vault_with(shown())).is_up();
    let vault = vault_side(vec![pin], own(VAULT)).unwrap();
    Link::new(edge_with(shown()), vault).is_up();
}

#[test]
fn inv_9_a_key_that_differs_in_one_bit_is_refused_by_each_side() {
    for bit in 0..32 * 8 {
        let other = |seed| {
            let mut spki = spki(&*key(seed));
            spki[12 + bit / 8] ^= 1 << (bit % 8);
            shows_key(&spki, key(seed))
        };
        let edge = edge_with(own(EDGE));
        Link::new(edge, vault_with(other(VAULT))).is_refused_by("edge", NOT_PINNED);
        let vault = vault_with(own(VAULT));
        Link::new(edge_with(other(EDGE)), vault).is_refused_by("vault", NOT_PINNED);
    }
}

#[test]
fn inv_9_a_certificate_that_cannot_be_read_is_refused_by_each_side() {
    let cut = |seed| {
        let mut shown = certificate(&spki(&*key(seed)), TODAY);
        shown.pop();
        Arc::new(CertifiedKey::new(vec![shown.into()], key(seed)))
    };
    let unreadable = || Error::from(CertificateError::BadEncoding);
    let vault = vault_showing(cut(VAULT));
    Link::new(edge_with(own(EDGE)), vault).is_refused_by("edge", unreadable());
    let edge = edge_showing(cut(EDGE));
    Link::new(edge, vault_with(own(VAULT))).is_refused_by("vault", unreadable());
}

#[test]
fn inv_9_a_pin_is_an_ed25519_key_and_nothing_else() {
    let p256 = load(PKCS8_P256, &[VAULT; 32]);
    let mut wrong = vec![vec![], spki(&*p256), TEST_1_PIN[..43].to_vec()];
    wrong.push([&TEST_1_PIN[..], &[0]].concat());
    for bit in 0..12 * 8 {
        let mut pin = TEST_1_PIN.to_vec();
        pin[bit / 8] ^= 1 << (bit % 8);
        wrong.push(pin);
    }
    for pin in wrong {
        assert_eq!(Pin::new(&pin), Err(PinRefused::Key));
    }
    // The own key has the same type.
    let own = shows_key(&spki(&*p256), Arc::clone(&p256));
    let refused = edge_side(pin(VAULT), Arc::clone(&own)).err();
    assert_eq!(refused, Some(PinRefused::Key));
    let refused = vault_side(vec![pin(EDGE)], own).err();
    assert_eq!(refused, Some(PinRefused::Key));
}

#[test]
fn inv_9_a_peer_with_a_p_256_key_makes_no_link() {
    let p256 = load(PKCS8_P256, &[OTHER; 32]);
    let shown = |signer| shows_key(&spki(&*p256), signer);
    let vault = || vault_with(own(VAULT));
    let edge = || edge_with(own(EDGE));
    // It is offered 0x0807 alone, so it cannot sign: the vault gives up, and the edge has no certificate to show.
    let nothing = PeerIncompatible::NoSignatureSchemesInCommon.into();
    let link = Link::new(edge(), vault_showing(shown(Arc::clone(&p256))));
    link.is_refused_by("vault", nothing);
    let link = Link::new(edge_showing(shown(Arc::clone(&p256))), vault());
    link.is_refused_by("vault", Error::NoCertificatesPresented);
    // The certificate alone is not a pin either.
    let link = Link::new(edge(), vault_showing(shown(key(OTHER))));
    link.is_refused_by("edge", NOT_PINNED);
    let link = Link::new(edge_showing(shown(key(OTHER))), vault());
    link.is_refused_by("vault", NOT_PINNED);
}

/// A key that signs as it should and gives its signature the name of another scheme.
#[derive(Debug)]
struct Mislabelled(Arc<dyn SigningKey>, SignatureScheme);

#[derive(Debug)]
struct MislabelledSigner(Box<dyn Signer>, SignatureScheme);

impl SigningKey for Mislabelled {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let signer = self.0.choose_scheme(offered)?;
        Some(Box::new(MislabelledSigner(signer, self.1)))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
}

impl Signer for MislabelledSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.sign(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.1
    }
}

/// `BadSignature` is the answer of our own line.
#[test]
fn inv_9_a_good_signature_under_the_name_of_another_scheme_is_refused_by_each_side() {
    let shown = |seed, scheme| {
        let signer = Mislabelled(key(seed), scheme);
        shows_key(&spki(&*key(seed)), Arc::new(signer))
    };
    // With its own name it is good, so the name alone decides.
    let right = SignatureScheme::ED25519;
    let vault = vault_with(shown(VAULT, right));
    Link::new(edge_with(shown(EDGE, right)), vault).is_up();
    // ECDSA with P-256, RSA-PSS, and a number that nobody has given out.
    for scheme in [0x0403, 0x0804, 0xfeed].map(SignatureScheme::from) {
        let vault = vault_with(shown(VAULT, scheme));
        Link::new(edge_with(own(EDGE)), vault).is_refused_by("edge", BAD_SIGNATURE);
        let edge = edge_with(shown(EDGE, scheme));
        Link::new(edge, vault_with(own(VAULT))).is_refused_by("vault", BAD_SIGNATURE);
    }
}

#[test]
fn each_verifier_offers_ed25519_and_refuses_a_good_signature_in_tls_1_2() {
    let pinned = Pinned {
        pins: vec![pin(VAULT)],
        algorithms: default_provider().signature_verification_algorithms,
    };
    let offers = [
        ServerCertVerifier::supported_verify_schemes(&pinned),
        ClientCertVerifier::supported_verify_schemes(&pinned),
    ];
    let ed25519 = || vec![SignatureScheme::from(0x0807)];
    assert_eq!(offers, [ed25519(), ed25519()]);
    let certificate = CertificateDer::from(certificate(&spki(&*key(VAULT)), TODAY));
    let own_key = key(VAULT)
        .choose_scheme(&[SignatureScheme::ED25519])
        .unwrap();
    let signed = sized(&[8, 7], &own_key.sign(b"message").unwrap());
    let signed = DigitallySignedStruct::read(&mut Reader::init(&signed)).unwrap();
    // The signature is good: TLS 1.3 takes it.
    let good = ServerCertVerifier::verify_tls13_signature;
    assert!(good(&pinned, b"message", &certificate, &signed).is_ok());
    let edge = ServerCertVerifier::verify_tls12_signature;
    assert!(edge(&pinned, b"message", &certificate, &signed).is_err());
    let vault = ClientCertVerifier::verify_tls12_signature;
    assert!(vault(&pinned, b"message", &certificate, &signed).is_err());
}

#[test]
fn inv_7_no_debug_text_holds_a_key_or_a_certificate() {
    let Pin(edge) = pin(EDGE);
    let Pin(vault) = pin(VAULT);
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
    assert!(holds(&format!("{:?}", own(EDGE).cert)));
    assert_eq!(format!("{:?}", pin(EDGE)), "Pin(..)");
    let shown = edge_with(own(EDGE)).client_auth_cert_resolver;
    assert!(shown.has_certs());
    assert_eq!(format!("{shown:?}"), "Own(..)");
    for text in [
        format!("{:?}", edge_with(own(EDGE))),
        format!("{:?}", vault_with(own(VAULT))),
    ] {
        assert!(!holds(&text), "{text}");
    }
}
