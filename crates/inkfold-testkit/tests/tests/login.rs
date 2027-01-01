#[path = "login/enrol.rs"]
pub(super) mod enrol;

use ed25519_dalek::Signer;
use std::fmt::Write as _;
use std::os::fd::AsFd;

use inkfold_authsvc::database::{DeviceKey, Enrolled};
use inkfold_authsvc::login::password_finish;
use inkfold_authsvc::opaque::{CONTEXT, ServerSetup, key_stretching};
use inkfold_store::{FirstKeys, Joined as StoreJoined, NewDevice};
use inkfold_tenancy::system::{self, Founding, Joining, Lifetime, NewInvite, QuotaLimit};
use inkfold_wire::{
    AccountId, DeviceId, FixedBytes, Given, LoginFinish, LoginStart, LoginStartAnswer,
    MailboxGetAnswer, MailboxRole, Session, TokenPair,
};
use opaque_ke::argon2::Argon2;
use opaque_ke::rand::{CryptoRng, Error as RandomError, RngCore};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    Ristretto255, TripleDh,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs::default_provider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::*;

const ACCOUNT: AccountId = AccountId(A);
const DEVICE: DeviceId = DeviceId([0x42; 16]);
const ADDRESS: &str = "owner@example.org";
const HOST: &str = "mail-api.example.org";
const BASE: &str = "https://mail-api.example.org";
const LISTENER: &str = "127.0.0.1:8444";
const AUTH_SOCKET: &str = "/run/inkfoldmail/auth-core/socket";

pub(super) fn run() {
    let folder = built();
    in_an_install(|install| {
        let setup = ServerSetup::generate().expect("disposable OPAQUE setup");
        let mut password = Zeroizing::new([0; 32]);
        FixtureRng.fill_bytes(password.as_mut());
        let mut recovery = Zeroizing::new([0; 32]);
        FixtureRng.fill_bytes(recovery.as_mut());
        let mut seed = Zeroizing::new([0; 32]);
        FixtureRng.fill_bytes(seed.as_mut());
        let device = SigningKey::from_bytes(&seed);
        drop(seed);
        let upload = registration(&setup, password.as_ref());
        let public = device.verifying_key().to_bytes();
        install.plant_private("disposable login password", password.as_ref())?;
        install.plant_private("disposable OPAQUE setup", setup.as_bytes())?;
        {
            let data = fs::File::open(DATA)?;
            data.try_lock()?;
            let logins = fs::File::open(LOGINS)?;
            logins.try_lock()?;
            let stand_ins = StandIns::new("login-account");
            install.start_borrowed(&stand_ins, "vault-core", &[&public])?;
            let status = install.ended("vault-core", DELIVERY)?;
            assert!(status.success(), "{}", install.log("vault-core")?);
            let stand_ins = StandIns::new("login-record");
            let input = [upload.as_ref(), &public, recovery.as_ref()];
            install.start_borrowed(&stand_ins, "vault-auth", &input)?;
            let status = install.ended("vault-auth", LIMIT)?;
            assert!(
                status.success(),
                "the disposable authentication record was not made"
            );
        }
        drop(upload);
        drop(recovery);
        install.start_borrowed(&folder, "vault-auth", &[setup.as_bytes()])?;
        drop(setup);
        install.ready("vault-auth", || Path::new(AUTH_SOCKET).exists(), LIMIT)?;
        start_private_vault(install, &folder)?;

        let mut client = FixtureClient::new(install, device);
        let tokens = client.login(password.as_ref())?;
        drop(password);
        let access = tokens.access_token.as_str();
        install.plant_private("issued access token", access.as_bytes())?;
        install.plant_private(
            "issued refresh token",
            tokens.refresh_token.as_str().as_bytes(),
        )?;
        client.read_inbox(access)?;
        Ok(())
    })
    .expect("the disposable vault login and Inbox test failed");
    nothing_is_left();
}

fn start_private_vault(install: &mut Install, folder: &Path) -> io::Result<()> {
    let link_key = Zeroizing::new(pkcs8(&install.keys.vault_link));
    let directory_key = Zeroizing::new(install.keys.directory.to_bytes());
    install.start_borrowed(
        folder,
        "vault-core",
        &[link_key.as_ref(), CLIENT_KEY, directory_key.as_ref()],
    )?;
    install.ready("vault-core", || TcpStream::connect(LISTENER).is_ok(), LIMIT)
}

pub(super) fn make_account() {
    check_install(Program::VaultCore);
    let mut input = fs::File::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    let public = read_item::<32>(&mut input);
    assert_eq!(
        input.read(&mut [0]).unwrap(),
        0,
        "extra account enrolment input"
    );
    provision_account(Path::new(DATA), &store(), *public, SystemTime::now());
}

fn provision_account(data: &Path, store: &Arc<AccountStore>, public: [u8; 32], at: SystemTime) {
    let now = i64::try_from(at.duration_since(UNIX_EPOCH).unwrap().as_secs()).unwrap();
    let path = data.join("system.db");
    let account = found_owner(&path, [1; 32], now);
    let system = SystemDb::open(&path).unwrap();
    let joining = Joining::new(&system, account);
    joining
        .first_device(system::DeviceId(DEVICE.0), &[1; 32], &[2; 32], now)
        .unwrap()
        .unwrap();
    let database = database_path(data, AccountUuid(ACCOUNT.0));
    fs::create_dir_all(database.parent().unwrap()).unwrap();
    let create = CreateAccount::made_by_vault_core(Arc::clone(store));
    assert_eq!(create.create(AccountUuid(ACCOUNT.0), ROOM), Created::Made);
    let handle = handle(store, ACCOUNT.0);
    let first = FirstKeys {
        device: NewDevice {
            id: DEVICE.0,
            pubkey: public,
        },
        signed_device_list: b"disposable device list",
        wrapped_arks: &[2; 213],
        wrapped_openpgp: &[3; 97],
        wrapped_mek: &[4; 126],
        wrapped_thread_hmac: &[5; 132],
        wrapped_aik: &[6; 124],
        enrolment_binding: &[7; 244],
    };
    assert_eq!(handle.enrol(&first, at).unwrap(), StoreJoined::Done);
    let devices = handle.devices().unwrap();
    assert!(
        matches!(&devices[..], [device] if device.id == DEVICE.0 && device.pubkey == public),
        "the account store holds the same fixture device and public key as the auth record"
    );
    assert_eq!(handle.add_mailbox(Role::Inbox, b"fixture name"), Ok(1));
    joining.activate(now).unwrap().unwrap();
    let standing = system.device(system::DeviceId(DEVICE.0)).unwrap();
    assert!(
        matches!(standing, Some(device) if device.account == account && !device.revoked
        && device.state == system::AccountState::Active && device.role == system::Role::Owner),
        "the fixture device belongs to the active owner"
    );
}

fn found_owner(path: &Path, invite: [u8; 32], now: i64) -> system::AccountId {
    let founding = Founding::create(path, now).unwrap();
    let owner = NewInvite {
        account: system::AccountId(ACCOUNT.0),
        has_folder: false,
        key: invite,
        login: ADDRESS.into(),
        role: system::Role::Owner,
        quota: QuotaLimit::new(ROOM).unwrap(),
        outbound_per_day: QuotaLimit::new(1).unwrap(),
        lifetime: Lifetime::new(3600).unwrap(),
    };
    founding
        .found(
            &Zeroizing::new([0; 32]),
            &["example.org".into()],
            &owner,
            now,
        )
        .unwrap()
        .unwrap();
    owner.account
}

#[test]
fn login_fixture_stores_the_own_account_device_key() {
    let name = format!("inkfold-login-account-{}", process::id());
    let data = env::temp_dir().join(name);
    fs::create_dir(&data).unwrap();
    let location = data.clone();
    let pool = AccountDbPool::new(
        8_192,
        move |account: &AccountUuid| database_path(&location, *account),
        || Duration::ZERO,
    )
    .unwrap();
    let store = AccountStore::new(&data, Joined(pool)).unwrap();
    let public = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
    provision_account(&data, &store, public, SystemTime::now());
    let handle = handle(&store, ACCOUNT.0);
    assert!(
        handle
            .devices()
            .unwrap()
            .iter()
            .any(|device| device.id == DEVICE.0 && device.pubkey == public),
        "the fixture supplies the device key required by the authenticated account check"
    );
    drop(handle);
    drop(store);
    fs::remove_dir_all(data).unwrap();
}

pub(super) fn make_record() {
    check_install(Program::VaultAuth);
    let mut input = fs::File::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    let upload = read_item::<192>(&mut input);
    let pubkey = read_item::<32>(&mut input);
    let recovery = read_item::<32>(&mut input);
    assert_eq!(input.read(&mut [0]).unwrap(), 0, "extra enrolment input");
    let path = Path::new(LOGINS).join("auth.db");
    let now = now();
    AuthDb::create(&path, now).unwrap();
    let rules = Rules {
        access_seconds: 900,
        refresh_seconds: 86_400,
        late_seconds: 120,
        max_access: 4,
    };
    let mut db = AuthDb::open(&path, rules, now).unwrap();
    let record = password_finish(&upload).expect("valid disposable registration");
    let device = DeviceKey {
        account: ACCOUNT,
        pubkey: *pubkey,
    };
    assert!(
        matches!(
            db.enrol(DEVICE, &device, &record, &recovery),
            Ok(Enrolled::Done)
        ),
        "the disposable account was not enrolled"
    );
    assert!(
        db.find_device(DEVICE)
            .unwrap()
            .is_some_and(|enrolled| enrolled == device),
        "the stored device names the same account and key"
    );
}

fn check_install(program: Program) {
    installed(program, |verified| {
        if TEST_MARKER.is_some() && verified.install_id().starts_with(&[0; 12]) {
            Ok(())
        } else {
            Err(Error::Install)
        }
    })
    .expect("the enrolment fixture requires a signed disposable install");
}

fn read_item<const N: usize>(input: &mut impl Read) -> Zeroizing<[u8; N]> {
    let mut length = [0; 4];
    input.read_exact(&mut length).unwrap();
    assert_eq!(u32::from_be_bytes(length) as usize, N);
    let mut bytes = Zeroizing::new([0; N]);
    input.read_exact(bytes.as_mut()).unwrap();
    bytes
}

// These client operations use the same library suite and settings as vault-auth's positive login fixture.
struct Suite;
impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2_opaque::Sha512>;
    type Ksf = Argon2<'static>;
}

struct FixtureRng;
impl CryptoRng for FixtureRng {}
impl RngCore for FixtureRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_ne_bytes(bytes)
    }
    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_ne_bytes(bytes)
    }
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(bytes)
            .unwrap();
    }
    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), RandomError> {
        self.fill_bytes(bytes);
        Ok(())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn registration(setup: &ServerSetup, password: &[u8]) -> Zeroizing<[u8; 192]> {
    let client = ClientRegistration::<Suite>::start(&mut FixtureRng, password)
        .expect("fixture registration starts");
    let bytes = setup
        .registration_start(&ACCOUNT.0, &client.message.serialize())
        .expect("fixture registration responds");
    let response =
        RegistrationResponse::deserialize(&bytes).expect("fixture registration response");
    let stretching = key_stretching().unwrap();
    let parameters =
        ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&stretching));
    let finished = client
        .state
        .finish(&mut FixtureRng, password, response, parameters)
        .expect("fixture registration finishes");
    let mut upload = finished.message.serialize();
    let copy = Zeroizing::new(upload[..].try_into().unwrap());
    upload[..].zeroize();
    copy
}

#[derive(Debug)]
struct Pin(Vec<u8>);

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        shown: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if shown.as_ref() == self.0 && chain.is_empty() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "unexpected fixture certificate".into(),
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("fixture requires TLS 1.3".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            certificate,
            signed,
            &default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

struct FixtureClient {
    tls: Arc<ClientConfig>,
    device: SigningKey,
    jti: u16,
    nonce: Option<String>,
}

impl FixtureClient {
    fn new(install: &Install, device: SigningKey) -> Self {
        let config = install.keys.configuration(2, install.id);
        let prior = mark(1, &install.keys.configuration(1, install.id));
        let owner = install.keys.owner.verifying_key().to_bytes();
        let verified = load(&config, &owner, &install.id, &prior).unwrap();
        let client = verified.client().unwrap();
        assert!(
            client.api_name.as_str() == HOST && client.listen.to_string() == LISTENER,
            "the signed configuration names the fixture listener"
        );
        let pin = client.certificate.clone().unwrap();
        let mut tls = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pin(pin)))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            tls: Arc::new(tls),
            device,
            jti: 0,
            nonce: None,
        }
    }

    fn login(&mut self, password: &[u8]) -> io::Result<TokenPair> {
        let start =
            ClientLogin::<Suite>::start(&mut FixtureRng, password).expect("fixture login starts");
        let body = inkfold_wire::write(&LoginStart {
            device_id: DEVICE,
            ke1: FixedBytes(start.message.serialize()[..].try_into().unwrap()),
        })
        .unwrap();
        let reply = self.call("POST", "/auth/login/start", &body, None)?;
        let response: LoginStartAnswer =
            inkfold_wire::read(&reply, &mut budget()).expect("valid login start reply");
        let response = CredentialResponse::deserialize(&response.ke2.0)
            .expect("valid fixture credential response");
        let stretching = key_stretching().unwrap();
        let parameters = ClientLoginFinishParameters::new(
            Some(CONTEXT),
            Identifiers::default(),
            Some(&stretching),
        );
        let finish = start
            .state
            .finish(&mut FixtureRng, password, response, parameters)
            .expect("known password works");
        let mut bytes = finish.message.serialize();
        let mut message = LoginFinish {
            device_id: DEVICE,
            ke3: FixedBytes(bytes[..].try_into().unwrap()),
        };
        bytes[..].zeroize();
        let body = inkfold_wire::write(&message);
        message.ke3.0.zeroize();
        let body = Zeroizing::new(body.unwrap());
        let reply = self.call("POST", "/auth/login/finish", &body, None)?;
        Ok(inkfold_wire::read(&reply, &mut budget()).expect("valid login finish reply"))
    }

    fn read_inbox(&mut self, access: &str) -> io::Result<()> {
        let reply = self.call("GET", "/.well-known/jmap", &[], Some(access))?;
        let session: Session = inkfold_wire::read(&reply, &mut budget()).expect("valid Session");
        assert!(
            session.account_id == ACCOUNT && session.username == ADDRESS,
            "Session names the expected account"
        );
        let path = session
            .api_url
            .strip_prefix(BASE)
            .expect("Session uses the fixture origin");
        assert_eq!(path, "/jmap");
        let account = String::from_utf8(inkfold_wire::write(&ACCOUNT).unwrap()).unwrap();
        let body = format!(
            r#"{{"using":["urn:ietf:params:jmap:core","urn:x-inkfoldmail:crypto"],"methodCalls":[["Mailbox/get",{{"accountId":{account},"ids":null}},"inbox"]]}}"#
        );
        let reply = self.call("POST", path, body.as_bytes(), Some(access))?;
        let text = std::str::from_utf8(&reply).expect("JMAP response is UTF-8");
        let (answer, _) = text
            .strip_prefix(r#"{"methodResponses":[["Mailbox/get","#)
            .and_then(|body| body.rsplit_once(r#","inbox"]]"#))
            .expect("one Mailbox/get response");
        let answer: MailboxGetAnswer =
            inkfold_wire::read(answer.as_bytes(), &mut budget()).expect("valid Mailbox/get body");
        assert!(
            answer.account_id == ACCOUNT && answer.not_found.is_empty(),
            "mailboxes belong to the enrolled account"
        );
        assert!(
            matches!(&answer.list[..], [inbox] if inbox.id.get() == 1 && inbox.role == Given::Value(MailboxRole::Inbox)),
            "the enrolled account's Inbox is present"
        );
        Ok(())
    }

    fn call(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        token: Option<&str>,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let reply = self.exchange(method, path, body, token)?;
        assert_eq!(reply.status, 200, "{method} {path}");
        Ok(reply.body)
    }

    fn exchange(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        token: Option<&str>,
    ) -> io::Result<Reply> {
        let nonce = self.nonce.take();
        let first = self.send(method, path, body, token, nonce.as_deref())?;
        let mut reply = if first.status == 401 && first.nonce_challenge {
            let nonce = first.nonce.as_deref().expect("a nonce challenge");
            self.send(method, path, body, token, Some(nonce))?
        } else {
            first
        };
        self.nonce = reply.nonce.take();
        Ok(reply)
    }

    fn signer(&mut self, key: SigningKey) {
        self.device = key;
        self.nonce = None;
    }

    fn send(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        token: Option<&str>,
        nonce: Option<&str>,
    ) -> io::Result<Reply> {
        self.jti += 1;
        let x = base64url(&self.device.verifying_key().to_bytes());
        let header = format!(
            r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}}}"#
        );
        let mut claims = format!(
            r#"{{"jti":"fixture-{}","htm":"{method}","htu":"{BASE}{path}","iat":{},"bh":"{}""#,
            self.jti,
            now(),
            base64url(&Sha256::digest(body))
        );
        if let Some(token) = token {
            write!(claims, r#", "ath":"{}""#, base64url(&Sha256::digest(token))).unwrap();
        }
        if let Some(nonce) = nonce {
            write!(claims, r#", "nonce":"{nonce}""#).unwrap();
        }
        claims.push('}');
        let signed = format!(
            "{}.{}",
            base64url(header.as_bytes()),
            base64url(claims.as_bytes())
        );
        let signature = base64url(&self.device.sign(signed.as_bytes()).to_bytes());
        let mut request = Zeroizing::new(format!(
            "{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\nDPoP: {signed}.{signature}\r\n"
        ));
        if let Some(token) = token {
            write!(request, "Authorization: DPoP {token}\r\n").unwrap();
        }
        if !body.is_empty() {
            write!(
                request,
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            )
            .unwrap();
        }
        request.push_str("\r\n");
        let tcp = TcpStream::connect(LISTENER)?;
        tcp.set_read_timeout(Some(LIMIT))?;
        tcp.set_write_timeout(Some(LIMIT))?;
        let tls = ClientConnection::new(Arc::clone(&self.tls), ServerName::try_from(HOST).unwrap())
            .map_err(io::Error::other)?;
        let mut stream = StreamOwned::new(tls, tcp);
        stream.write_all(request.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()?;
        Reply::read(stream)
    }
}

struct Reply {
    status: u16,
    nonce: Option<String>,
    nonce_challenge: bool,
    body: Zeroizing<Vec<u8>>,
}

impl Reply {
    fn read(stream: impl Read) -> io::Result<Self> {
        // Read only headers here, so the reader keeps no unwiped copy of the token response body.
        let mut stream = stream.take(65_536);
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            header.push(byte[0]);
        }
        let header = std::str::from_utf8(&header).map_err(io::Error::other)?;
        let mut lines = header.split("\r\n");
        let status = lines
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| io::Error::other("missing fixture HTTP status"))?;
        let mut nonce = None;
        let mut nonce_challenge = false;
        let mut length = 0;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.eq_ignore_ascii_case("dpop-nonce") {
                nonce = Some(value.trim().to_owned());
            }
            if name.eq_ignore_ascii_case("www-authenticate") {
                nonce_challenge = value.contains("error=\"use_dpop_nonce\"");
            }
            if name.eq_ignore_ascii_case("content-length") {
                length = value
                    .trim()
                    .parse()
                    .ok()
                    .filter(|size| *size <= 32_768)
                    .ok_or_else(|| io::Error::other("invalid fixture response length"))?;
            }
        }
        let mut body = Zeroizing::new(vec![0; length]);
        stream.read_exact(&mut body)?;
        Ok(Self {
            status,
            nonce,
            nonce_challenge,
            body,
        })
    }
}

fn base64url(bytes: &[u8]) -> String {
    let encoded = inkfold_wire::write(&inkfold_wire::Bytes(bytes.to_vec())).unwrap();
    String::from_utf8(encoded[1..encoded.len() - 1].to_vec()).unwrap()
}

const fn budget() -> inkfold_wire::Budget {
    inkfold_wire::Budget {
        bytes: 32_768,
        items: 512,
        depth: 16,
    }
}
