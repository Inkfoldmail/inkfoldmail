//! Ordinary SMTP receipt on the throwaway Linux runner (T31a3, SCR-191).

use super::{
    A, B, CERTIFICATE, DELIVERY, DisposableKeys, Install, LIMIT, LOGS, SMTPD, StandIns, built,
    edge_is_empty, handle, hex, in_an_install, make_accounts, nothing_is_left, openssl, pkcs8,
    rsa_key, signed, start_spool, start_vault, store, until,
};
use inkfold_crypto::hpke::{KeyPair, Suite, generate_key_pair};
use inkfold_envelope::{Budget, Plaintext, RoutingBytes};
use inkfold_pgp::{SecretKey, open_message};
use inkfold_signed::{directory, ed25519::SigningKey};
use inkfold_store::ItemType;
use inkfold_testkit::install::{MARKS, SPOOL};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs::default_provider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::num::NonZeroUsize;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SMTP: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 2525);
const SPOOL_UID: u32 = 47_105;
const VAULT_UID: u32 = 47_201;
const SUITE: Suite = Suite::XWing;
const ALICE: &str = "anna@example.org";
const BOB: &str = "bob@example.org";
const PUBLIC_A: &str = include_str!("../../../../vectors/third-party/pgp/a1-2-public-key.asc");
const PRIVATE_A: &str = include_str!("../../../../vectors/third-party/pgp/a1-1-secret-key.asc");
const PUBLIC_B: &[u8] = include_bytes!("../../../edge-smtpd/src/keys/good.pgp");
const MAX_BODY: usize = 128 * 1024;

pub(super) fn run() -> io::Result<()> {
    let programs = built();
    in_an_install(|install| {
        make_accounts(install)?;
        let pair = [new_pair()?, new_pair()?];
        let seal = DisposableKeys::random()?.owner;
        place_fixture(install, &pair, &SigningKey::from_seed(seal.as_bytes()))?;
        let key = openssl(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
            ],
            &[],
        )?;
        // Use the same P-256 certificate fixture as the T12c5b1 listener tests.
        let spki = openssl(&["pkey", "-pubout", "-outform", "DER"], &key)?;
        let leaf = inkfold_testkit::certificate(&spki, ["200101000000Z", "20990101000000Z"]);
        let base64 = openssl(&["base64"], &leaf)?;
        let pem = [
            b"-----BEGIN CERTIFICATE-----\n".as_slice(),
            &base64,
            b"-----END CERTIFICATE-----\n",
        ]
        .concat();
        fs::write(CERTIFICATE, pem)?;
        let port_key = openssl(&["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"], &key)?;
        let dns = UdpSocket::bind(("127.0.0.1", 5353))?;
        dns.set_read_timeout(Some(Duration::from_millis(50)))?;
        let asked = AtomicUsize::new(0);
        thread::scope(|scope| {
            let (stop, stopped) = mpsc::channel();
            let asked_for_dns = &asked;
            let resolver = scope.spawn(move || serve_dns(&dns, &stopped, asked_for_dns));
            let receipt = || -> io::Result<()> {
                install.start(
                    &programs,
                    "edge-keyd",
                    &[
                        port_key,
                        pkcs8(&install.keys.edge_link),
                        seal.to_bytes().to_vec(),
                        pkcs8(&install.keys.directory),
                        rsa_key()?,
                    ],
                )?;
                install.ready(
                    "edge-keyd",
                    || std::os::unix::net::UnixStream::connect(super::KEYD_SOCKET).is_ok(),
                    LIMIT,
                )?;
                start_spool(install, &programs)?;
                install.start(&programs, "edge-smtpd", &[])?;
                install.ready(
                    "edge-smtpd",
                    || TcpStream::connect_timeout(&SMTP, Duration::from_millis(100)).is_ok(),
                    LIMIT,
                )?;

                assert!(edge_is_empty(), "spool before receipt");
                send(&leaf, &[ALICE], "first")?;
                ready_records(1)?;
                deliver(install, &programs, &pair, 1)?;

                assert!(edge_is_empty(), "spool before unknown recipient");
                let mut smtp = connect(&leaf)?;
                begin(&mut smtp)?;
                command(
                    &mut smtp,
                    b"RCPT TO:<unknown@example.org>\r\n",
                    b"550 5.1.1",
                )?;
                command(&mut smtp, b"QUIT\r\n", b"221 ")?;
                assert!(edge_is_empty(), "unknown recipient left a spool file");

                send(&leaf, &[ALICE, BOB], "second")?;
                ready_records(2)?;
                deliver(install, &programs, &pair, 2)?;
                assert!(
                    asked.load(Ordering::Relaxed) > 0,
                    "fixture resolver was not used"
                );
                Ok(())
            };
            let result = receipt();
            drop(stop);
            let dns_result = resolver
                .join()
                .map_err(|_| io::Error::other("fixture resolver ended"))?;
            result.and(dns_result)
        })
    })?;
    nothing_is_left();
    Ok(())
}

fn new_pair() -> io::Result<KeyPair> {
    generate_key_pair(SUITE).map_err(io::Error::other)
}

fn place_fixture(install: &Install, pair: &[KeyPair; 2], seal: &SigningKey) -> io::Result<()> {
    let aiks = [
        SigningKey::from_seed(&[0xa1; 32]),
        SigningKey::from_seed(&[0xb2; 32]),
    ];
    let base = install.keys.configuration(2, install.id);
    let base = std::str::from_utf8(&base[64..]).map_err(io::Error::other)?;
    let mut config = base.replace(
        "[vault]",
        &format!(
            "[[edge.seal_keys]]\nepoch = 1\nkey = \"{}\"\n[vault]",
            hex(&seal.public_half())
        ),
    );
    for (account, aik) in [A, B].iter().zip(&aiks) {
        use std::fmt::Write as _;
        writeln!(
            config,
            "[[pins]]\naccount = \"{}\"\naik = \"{}\"",
            hex(account),
            hex(&aik.public_half())
        )
        .map_err(io::Error::other)?;
    }
    install.place(&signed(&install.keys.owner, &config))?;
    let postmaster = config
        .lines()
        .find_map(|line| {
            line.strip_prefix("postmaster = \"")?
                .strip_suffix("@example.org\"")
        })
        .ok_or_else(|| io::Error::other("fixture postmaster"))?;
    let domains = ["example.org"];
    let dir_key = [0x0d; 32];
    let rows = [("anna", A), ("bob", B), (postmaster, A)].map(|(local, account)| directory::Row {
        hmac_addr: directory::row_key(&dir_key, &domains, local.as_bytes(), b"example.org")
            .unwrap(),
        account,
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let dir = directory::write(
        &directory::Contents {
            version: now.as_secs(),
            expires_at: now.as_secs() + directory::VALID_SECONDS,
            domains: &domains,
            rows: &rows,
            dir_key: &dir_key,
            install_id: &install.id,
        },
        &SigningKey::from_seed(install.keys.directory.as_bytes()),
    )
    .map_err(io::Error::other)?;
    edge_file(&Path::new(MARKS).join("routes/directory"), &dir)?;

    let public_a = dearmor(PUBLIC_A);
    for (((account, aik), pair), cert) in [A, B]
        .into_iter()
        .zip(&aiks)
        .zip(pair)
        .zip([public_a.as_slice(), PUBLIC_B])
    {
        let bundle = fixture_bundle(account, install.id, cert, &pair.public_key, aik, now)
            .map_err(io::Error::other)?;
        edge_file(&Path::new(MARKS).join("keys").join(hex(&account)), &bundle)?;
    }
    Ok(())
}

fn fixture_bundle(
    account: [u8; 16],
    install: [u8; 16],
    cert: &[u8],
    key: &[u8],
    aik: &SigningKey,
    now: Duration,
) -> Result<Vec<u8>, inkfold_keybundle::WriteError> {
    inkfold_keybundle::write(
        &inkfold_keybundle::Contents {
            account,
            install,
            version: 1,
            expires: Duration::from_secs(now.as_secs()) + Duration::from_hours(24),
            keys: inkfold_keybundle::Keys {
                cert,
                mek_pub: inkfold_keybundle::MekPub { suite: SUITE, key },
                push_pubs: [],
                device_list_hash: [0; 32],
            },
        },
        aik,
    )
}

#[test]
fn fixture_bundle_uses_whole_utc_seconds_from_a_fractional_clock() {
    use inkfold_keybundle::{AikPublic, BUDGET, ReadBundle, Reader};

    let sampled = Duration::new(1_800_000_001, 987_654_321);
    let aik = SigningKey::from_seed(&[0xa1; 32]);
    let pair = new_pair().unwrap();
    let bundle = fixture_bundle(
        A,
        [1; 16],
        &dearmor(PUBLIC_A),
        &pair.public_key,
        &aik,
        sampled,
    )
    .expect("the receipt fixture writes a bundle from a fractional UTC sample");
    let contents = Reader
        .read(&AikPublic(aik.public_half()), &bundle, &mut BUDGET.clone())
        .expect("the reader accepts the signed fixture bundle");
    assert_eq!(contents.expires, Duration::from_secs(1_800_086_401));
}

fn edge_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    chown(path, Some(SPOOL_UID), Some(SMTPD))
}

fn dearmor(text: &str) -> Vec<u8> {
    assert!(text.len() <= 16 * 1024, "published OpenPGP fixture size");
    let lines = text
        .lines()
        .skip_while(|line| !line.starts_with("-----BEGIN"))
        .skip(1);
    let mut held = 0u16;
    let mut bits = 0;
    let mut bytes = Vec::new();
    for b in lines
        .take_while(|line| !line.starts_with(['-', '=']))
        .flat_map(str::bytes)
    {
        let digit = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        held = (held << 6) | u16::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((held >> bits).to_le_bytes()[0]);
        }
    }
    bytes
}

fn serve_dns(
    socket: &UdpSocket,
    stopped: &mpsc::Receiver<()>,
    asked: &AtomicUsize,
) -> io::Result<()> {
    let mut packet = [0; 512];
    while stopped.try_recv() == Err(mpsc::TryRecvError::Empty) {
        match socket.recv_from(&mut packet) {
            Ok((length, peer)) => {
                let query = &packet[..length];
                let Some(name) = query
                    .get(12..)
                    .and_then(|body| body.iter().position(|&byte| byte == 0))
                else {
                    continue;
                };
                let Some(question) = query.get(12..17 + name) else {
                    continue;
                };
                let answer =
                    [&query[..2], &[0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0], question].concat();
                socket.send_to(&answer, peer)?;
                asked.fetch_add(1, Ordering::Relaxed);
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn ready_records(count: usize) -> io::Result<()> {
    let records = fs::read_dir(Path::new(SPOOL).join("ready"))?.collect::<io::Result<Vec<_>>>()?;
    assert_eq!(records.len(), count, "committed records after SMTP 250");
    for record in records {
        let meta = record.metadata()?;
        assert!(
            record.file_type()?.is_file() && meta.len() > 0,
            "ready record"
        );
    }
    Ok(())
}

fn deliver(
    install: &mut Install,
    programs: &Path,
    pair: &[KeyPair; 2],
    phase: u8,
) -> io::Result<()> {
    start_vault(install, programs)?;
    until("the receipt queue drained", DELIVERY, edge_is_empty)?;
    install.kill("vault-core")?;
    let folder = StandIns::new("inspect-smtp");
    let executable = std::env::current_exe()?;
    fs::write(
        folder.join("vault-core"),
        format!(
            "#!/bin/sh\nexec '{}' --ignored --exact tests::inspect_smtp_receipt\n",
            executable.display()
        ),
    )?;
    let log_path = std::env::temp_dir()
        .join(format!("{LOGS}{}", std::process::id()))
        .join("vault-core");
    let mut log = fs::File::open(log_path)?;
    log.seek(SeekFrom::End(0))?;
    install.start(
        &folder,
        "vault-core",
        &[
            vec![phase],
            pair[0].private_key.to_vec(),
            pair[1].private_key.to_vec(),
        ],
    )?;
    assert!(
        install.ended("vault-core", LIMIT)?.success(),
        "receipt inspector failed"
    );
    let mut result = Vec::new();
    log.take(4097).read_to_end(&mut result)?;
    assert!(
        result.len() <= 4096,
        "receipt inspector output exceeds its budget"
    );
    assert!(
        result
            .split(|&byte| byte == b'\n')
            .any(|line| line == b"test tests::inspect_smtp_receipt ... ok"),
        "the exact receipt inspector did not pass"
    );
    Ok(())
}

pub(super) fn inspect() -> io::Result<()> {
    if fs::metadata("/proc/self")?.uid() != VAULT_UID {
        return Err(io::Error::other("receipt inspector requires the vault UID"));
    }
    let mut input = Vec::new();
    io::stdin().take(78).read_to_end(&mut input)?;
    if input.len() != 77
        || input[..4] != 1u32.to_be_bytes()
        || input[5..9] != 32u32.to_be_bytes()
        || input[41..45] != 32u32.to_be_bytes()
        || !matches!(input[4], 1 | 2)
    {
        return Err(io::Error::other("receipt inspector input"));
    }
    let phase = input[4];
    let store = store();
    let key =
        SecretKey::from_bytes(&dearmor(PRIVATE_A), &mut pgp_budget()).map_err(io::Error::other)?;
    for (account, private, rcpt, count) in [
        (A, &input[9..41], ALICE, usize::from(phase)),
        (B, &input[45..77], BOB, usize::from(phase - 1)),
    ] {
        let handle = handle(&store, account);
        let rows = handle
            .changes(ItemType::EncryptedEmail, 0, NonZeroUsize::new(3).unwrap())
            .map_err(|_| io::Error::other("receipt changes"))?
            .rows;
        assert_eq!(rows.len(), count, "encrypted Inbox row count");
        let mut ids = BTreeSet::new();
        let mut messages = BTreeSet::new();
        for row in rows {
            assert!(ids.insert(row.item_id), "distinct receipt rows");
            let stored = handle
                .message(row.item_id)
                .map_err(|_| io::Error::other("receipt row"))?;
            assert!(stored.mailboxes == [1], "exact Inbox membership");
            let mut body = Vec::new();
            handle
                .body(row.item_id)
                .map_err(|_| io::Error::other("receipt body"))?
                .take(MAX_BODY as u64 + 1)
                .read_to_end(&mut body)?;
            assert!(
                !body.is_empty() && body.len() <= MAX_BODY,
                "bounded stored body"
            );
            let envelope = inkfold_envelope::open(
                SUITE,
                private,
                RoutingBytes(&stored.routing),
                &stored.envelope,
                &mut Budget { bytes: 32 * 1024 },
            )
            .map_err(io::Error::other)?;
            let plain = Plaintext::read(&envelope, &mut Budget { bytes: 16 * 1024 })
                .map_err(io::Error::other)?;
            assert!(plain.rcpt_to == [rcpt], "delivery envelope recipient");
            let pkesk = stored
                .pkesk
                .ok_or_else(|| io::Error::other("no stored session packet"))?;
            assert!(!pkesk.is_empty(), "encrypted session packet");
            if account == A {
                let mut mime = Vec::new();
                open_message(&pkesk, &body[..], &key, &mut mime, &mut pgp_budget())
                    .map_err(io::Error::other)?;
                let labels = if phase == 1 {
                    &["first"][..]
                } else {
                    &["first", "second"]
                };
                let label = labels
                    .iter()
                    .copied()
                    .find(|label| mime == message(label).as_bytes())
                    .ok_or_else(|| io::Error::other("stored MIME bytes differ"))?;
                assert!(messages.insert(label), "distinct receipt messages");
            }
        }
    }
    Ok(())
}

fn pgp_budget() -> inkfold_pgp::Budget {
    inkfold_pgp::Budget {
        bytes: MAX_BODY as u64,
        packets: 100,
        depth: 2,
    }
}

fn message(label: &str) -> String {
    format!(
        concat!(
            "From: Sender <sender@example.net>\r\nTo: anna@example.org\r\n",
            "Subject: Synthetic SMTP receipt {0}\r\nMessage-ID: <{0}@example.net>\r\n",
            "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=fixture\r\n\r\n",
            "--fixture\r\nContent-Type: text/plain\r\n\r\nReceipt {0}.\r\n",
            "--fixture\r\nContent-Type: application/octet-stream; name=fixture.bin\r\n",
            "Content-Disposition: attachment; filename=fixture.bin\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\nAQID\r\n--fixture--\r\n"
        ),
        label
    )
}

fn begin(stream: &mut (impl Read + Write)) -> io::Result<()> {
    command(stream, b"MAIL FROM:<sender@example.net>\r\n", b"250 ")
}

fn send(leaf: &[u8], recipients: &[&str], label: &str) -> io::Result<()> {
    let mut smtp = connect(leaf)?;
    begin(&mut smtp)?;
    for rcpt in recipients {
        command(
            &mut smtp,
            format!("RCPT TO:<{rcpt}>\r\n").as_bytes(),
            b"250 ",
        )?;
    }
    command(&mut smtp, b"DATA\r\n", b"354 ")?;
    let mime = message(label);
    assert!(
        !mime.split("\r\n").any(|line| line.starts_with('.')),
        "fixture needs dot stuffing"
    );
    smtp.write_all(mime.as_bytes())?;
    command(&mut smtp, b".\r\n", b"250 ")
}

fn command(stream: &mut (impl Read + Write), bytes: &[u8], code: &[u8]) -> io::Result<()> {
    stream.write_all(bytes)?;
    stream.flush()?;
    reply(stream, code)?;
    Ok(())
}

fn reply(stream: &mut impl Read, code: &[u8]) -> io::Result<Vec<u8>> {
    let mut all = Vec::new();
    let mut start = 0;
    for _ in 0..4096 {
        let mut b = [0];
        stream.read_exact(&mut b)?;
        all.push(b[0]);
        if b[0] == b'\n' {
            let line = &all[start..];
            assert!(
                line.starts_with(&code[..3]) && line.ends_with(b"\r\n"),
                "SMTP response line"
            );
            if line.get(3) == Some(&b' ') {
                assert!(line.starts_with(code), "SMTP final response line");
                return Ok(all);
            }
            assert_eq!(line.get(3), Some(&b'-'), "SMTP continuation");
            start = all.len();
        }
    }
    Err(io::Error::other("SMTP reply exceeds fixture budget"))
}

fn connect(leaf: &[u8]) -> io::Result<StreamOwned<ClientConnection, TimedSocket>> {
    let mut stream = TimedSocket(
        TcpStream::connect_timeout(&SMTP, LIMIT)?,
        Instant::now() + LIMIT,
    );
    reply(&mut stream, b"220 ")?;
    stream.write_all(b"EHLO client.example.net\r\n")?;
    let hello = reply(&mut stream, b"250 ")?;
    assert!(
        hello
            .split(|&byte| byte == b'\n')
            .any(|line| matches!(line, b"250-STARTTLS\r" | b"250 STARTTLS\r")),
        "EHLO did not offer STARTTLS"
    );
    command(&mut stream, b"STARTTLS\r\n", b"220 ")?;
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(OnlyThis(CertificateDer::from(leaf.to_vec()))))
        .with_no_client_auth();
    let name = ServerName::try_from("mx.example.org").map_err(io::Error::other)?;
    let mut tls = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    tls.complete_io(&mut stream)?;
    let mut smtp = StreamOwned::new(tls, stream);
    command(&mut smtp, b"EHLO client.example.net\r\n", b"250 ")?;
    Ok(smtp)
}

struct TimedSocket(TcpStream, Instant);

impl TimedSocket {
    fn remaining(&self) -> io::Result<Option<Duration>> {
        let remaining = self.1.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(ErrorKind::TimedOut, "SMTP fixture deadline"));
        }
        Ok(Some(remaining))
    }
}

impl Read for TimedSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(self.remaining()?)?;
        self.0.read(buf)
    }
}

impl Write for TimedSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(self.remaining()?)?;
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[derive(Debug)]
struct OnlyThis(CertificateDer<'static>);

impl ServerCertVerifier for OnlyThis {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        (leaf == &self.0)
            .then(ServerCertVerified::assertion)
            .ok_or_else(|| rustls::Error::General("another fixture leaf".into()))
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("unexpected TLS 1.2".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            signature,
            &default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
