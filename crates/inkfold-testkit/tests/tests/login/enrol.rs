use inkfold_signed::{ed25519, fields, labels::ENROLMENT_BINDING};
use inkfold_wire::{
    Bytes, EnrolAccount, Problem, ProblemKind, ProblemName, RegistrationStart,
    RegistrationStartAnswer,
};

use super::*;

const START: &str = "/enrol/password/start";
const ENROL: &str = "/enrol/account";
const ACTIVATE: &str = "/enrol/activate";
const LOGIN: &str = "/auth/login/start";

pub(in crate::tests) fn run() {
    for disconnect in [false, true] {
        in_an_install(|install| witness(install, disconnect)).expect("disposable owner enrolment");
        nothing_is_left();
    }
}

fn witness(install: &mut Install, disconnect: bool) -> io::Result<()> {
    let folder = built();
    let invite_seed = random();
    let invite = SigningKey::from_bytes(&invite_seed);
    let invite_pub = invite.verifying_key().to_bytes();
    let device = SigningKey::from_bytes(&random());
    let device_pub = device.verifying_key().to_bytes();
    let recovery = SigningKey::from_bytes(&random());
    let password = random();
    install.plant_private("disposable enrolment password", password.as_ref())?;
    start_vaults(install, &folder, &invite_pub)?;

    let mut client = FixtureClient::new(install, invite.clone());
    let registration = ClientRegistration::<Suite>::start(&mut FixtureRng, password.as_ref())
        .expect("start disposable OPAQUE registration");
    let request = inkfold_wire::write(&RegistrationStart {
        registration_request: FixedBytes(registration.message.serialize()[..].try_into().unwrap()),
    })
    .unwrap();
    let cold = client.exchange("POST", START, &request, None)?;
    refuse(&cold, 503, ProblemName::EdgeUnreachable);

    start_keyd(install, &folder)?;
    start_spool(install, &folder)?;
    let reply = when_edge(&mut client, START, &request, 200)?;
    let answer: RegistrationStartAnswer =
        inkfold_wire::read(&reply.body, &mut budget()).expect("real OPAQUE registration response");
    let upload = upload(
        registration.state,
        &answer.registration_response.0,
        password.as_ref(),
    );
    install.plant_private("disposable registration upload", upload.as_ref())?;
    let binding_key = ed25519::SigningKey::from_seed(&invite_seed);
    let binding = binding(install.id, &binding_key, &recovery);
    let account = enrol_body(
        &upload,
        device_pub,
        recovery.verifying_key().to_bytes(),
        binding,
    );
    let committed: [u8; 32] = Sha256::digest(account.as_slice()).into();
    let reply = client.exchange("POST", ENROL, &account, None)?;
    assert_eq!(reply.status, 204, "store first account and device");

    client.signer(device.clone());
    let start = ClientLogin::<Suite>::start(&mut FixtureRng, password.as_ref())
        .expect("start invited login");
    let login = inkfold_wire::write(&LoginStart {
        device_id: DEVICE,
        ke1: FixedBytes(start.message.serialize()[..].try_into().unwrap()),
    })
    .unwrap();
    refuse(
        &client.exchange("POST", LOGIN, &login, None)?,
        403,
        ProblemName::Forbidden,
    );

    if disconnect {
        install.kill("edge-spool")?;
        client.signer(invite.clone());
        // Once the connection loss is visible at the enrolment route, activation must be down too.
        when_edge(&mut client, START, &request, 503)?;
        assert_eq!(
            client.exchange("POST", ENROL, &account, None)?.status,
            204,
            "committed same-body retry precedes the edge check"
        );
        client.signer(recovery.clone());
        refuse(
            &client.exchange("POST", ACTIVATE, b"{}", None)?,
            503,
            ProblemName::EdgeUnreachable,
        );
        client.signer(device.clone());
        refuse(
            &client.exchange("POST", LOGIN, &login, None)?,
            403,
            ProblemName::Forbidden,
        );
        stop_vault(install)?;
        inspect(install, invite_pub, device_pub, committed, false)?;
        return Ok(());
    }

    client.signer(recovery);
    assert_eq!(
        client.exchange("POST", ACTIVATE, b"{}", None)?.status,
        204,
        "activate the enrolled owner"
    );
    client.signer(device);
    assert_login(install, &mut client, password.as_ref())?;
    stop_vault(install)?;
    inspect(install, invite_pub, device_pub, committed, true)
}

fn assert_login(
    install: &mut Install,
    client: &mut FixtureClient,
    password: &[u8],
) -> io::Result<()> {
    let tokens = client.login(password)?;
    let access = tokens.access_token.as_str();
    install.plant_private("enrolled access token", access.as_bytes())?;
    install.plant_private(
        "enrolled refresh token",
        tokens.refresh_token.as_str().as_bytes(),
    )?;
    let session: Session = inkfold_wire::read(
        &client.call("GET", "/.well-known/jmap", &[], Some(access))?,
        &mut budget(),
    )
    .expect("the new owner's Session");
    assert!(
        session.account_id == ACCOUNT && session.username == ADDRESS,
        "Session belongs to the enrolled owner"
    );
    Ok(())
}

fn start_vaults(install: &mut Install, folder: &Path, invite: &[u8; 32]) -> io::Result<()> {
    let setup = ServerSetup::generate().expect("disposable OPAQUE setup");
    install.plant_private("disposable enrolment OPAQUE setup", setup.as_bytes())?;
    with_folders_locked(|| {
        fixture(install, "vault-core", "enrol-invite", &[invite])?;
        fixture(install, "vault-auth", "databases", &[])
    })?;
    install.start_borrowed(folder, "vault-auth", &[setup.as_bytes()])?;
    drop(setup);
    install.ready("vault-auth", || Path::new(AUTH_SOCKET).exists(), LIMIT)?;
    start_private_vault(install, folder)
}

fn random() -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0; 32]);
    FixtureRng.fill_bytes(bytes.as_mut());
    bytes
}

fn upload(
    state: ClientRegistration<Suite>,
    response: &[u8; 64],
    password: &[u8],
) -> Zeroizing<[u8; 192]> {
    let response = RegistrationResponse::deserialize(response).expect("real registration response");
    let stretching = key_stretching().unwrap();
    let settings =
        ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&stretching));
    let finished = state
        .finish(&mut FixtureRng, password, response, settings)
        .expect("complete OPAQUE registration");
    let mut serialized = finished.message.serialize();
    let upload = Zeroizing::new(serialized[..].try_into().unwrap());
    serialized[..].zeroize();
    upload
}

fn binding(install: [u8; 16], invite: &ed25519::SigningKey, recovery: &SigningKey) -> [u8; 244] {
    let aik = SigningKey::from_bytes(&random()).verifying_key().to_bytes();
    let recovery = recovery.verifying_key().to_bytes();
    let mut body = Vec::new();
    let fields = [
        fields::Value::Id(&install),
        fields::Value::Id(&ACCOUNT.0),
        fields::Value::Bytes(&aik),
        fields::Value::Bytes(&recovery),
        fields::Value::U64(now()),
    ];
    fields::write(ENROLMENT_BINDING, &fields, &mut body);
    let signature = ed25519::sign(ENROLMENT_BINDING, invite, &body).unwrap();
    body.extend_from_slice(&signature);
    body.try_into().unwrap()
}

fn enrol_body(
    upload: &[u8; 192],
    device: [u8; 32],
    recovery: [u8; 32],
    binding: [u8; 244],
) -> Zeroizing<Vec<u8>> {
    // These opaque account fields use the same disposable shapes as the vault's enrolment test.
    let mut request = EnrolAccount {
        device_id: DEVICE,
        device_public_key: FixedBytes(device),
        registration_upload: FixedBytes(*upload),
        recovery_public_key: FixedBytes(recovery),
        wrapped_arks: FixedBytes([1; 213]),
        wrapped_openpgp: Bytes(vec![2; 97]).try_into().unwrap(),
        wrapped_mek: FixedBytes([3; 126]),
        wrapped_thread_hmac: FixedBytes([4; 132]),
        wrapped_aik: FixedBytes([5; 124]),
        signed_device_list: FixedBytes([6; 247]),
        enrolment_binding: FixedBytes(binding),
    };
    let encoded = inkfold_wire::write(&request);
    request.registration_upload.0.zeroize();
    Zeroizing::new(encoded.expect("encode the disposable owner's enrolment"))
}

fn problem(reply: &Reply) -> ProblemName {
    let problem: Problem =
        inkfold_wire::read(&reply.body, &mut budget()).expect("typed enrolment refusal");
    assert_eq!(
        i64::from(reply.status),
        problem.status.get(),
        "the refusal agrees with its status"
    );
    let ProblemKind::Only(name) = problem.kind else {
        panic!("expected an enrolment refusal")
    };
    name
}

fn refuse(reply: &Reply, status: u16, expected: ProblemName) {
    assert_eq!(reply.status, status, "enrolment refusal status");
    assert_eq!(problem(reply), expected, "enrolment refusal cause");
}

fn when_edge(
    client: &mut FixtureClient,
    path: &str,
    request: &[u8],
    status: u16,
) -> io::Result<Reply> {
    let deadline = Instant::now() + LIMIT;
    loop {
        let reply = client.exchange("POST", path, request, None)?;
        if reply.status == status {
            if status == 503 {
                refuse(&reply, 503, ProblemName::EdgeUnreachable);
            }
            return Ok(reply);
        }
        if status == 200 {
            refuse(&reply, 503, ProblemName::EdgeUnreachable);
        } else {
            refuse(&reply, 403, ProblemName::InviteUsed);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "enrolment did not reflect the edge state",
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn with_folders_locked<T>(test: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let data = fs::File::open(DATA)?;
    data.try_lock()?;
    let logins = fs::File::open(LOGINS)?;
    logins.try_lock()?;
    test()
}

fn fixture(install: &mut Install, program: &str, role: &str, items: &[&[u8]]) -> io::Result<()> {
    let stand_ins = StandIns::new(role);
    install.start_borrowed(&stand_ins, program, items)?;
    assert!(
        install.ended(program, LIMIT)?.success(),
        "the {role} fixture process failed"
    );
    Ok(())
}

fn stop_vault(install: &mut Install) -> io::Result<()> {
    install.kill("vault-core")?;
    install.kill("vault-auth")?;
    Ok(())
}

fn inspect(
    install: &mut Install,
    invite: [u8; 32],
    key: [u8; 32],
    committed: [u8; 32],
    active: bool,
) -> io::Result<()> {
    with_folders_locked(|| {
        fixture(
            install,
            "vault-core",
            "enrol-system-check",
            &[&invite, &committed, &[u8::from(active)]],
        )?;
        fixture(install, "vault-auth", "enrol-auth-check", &[&key])
    })
}

pub(in crate::tests) fn prepare() {
    check_install(Program::VaultCore);
    let mut input = fs::File::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    let invite = read_item::<32>(&mut input);
    found_owner(
        &Path::new(DATA).join("system.db"),
        *invite,
        i64::try_from(now()).unwrap(),
    );
}

pub(in crate::tests) fn check_system() {
    check_install(Program::VaultCore);
    let mut input = fs::File::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    let invite = read_item::<32>(&mut input);
    let committed = read_item::<32>(&mut input);
    let active = read_item::<1>(&mut input)[0] == 1;
    let account = system::AccountId(ACCOUNT.0);
    let device = system::DeviceId(DEVICE.0);
    let db = SystemDb::open(&Path::new(DATA).join("system.db")).unwrap();
    let used = db
        .invite(&invite, i64::try_from(now()).unwrap())
        .unwrap()
        .unwrap();
    assert!(
        used.account == account && used.used_by == Some(*committed),
        "invite is consumed by the exact enrolment"
    );
    let standing = db.device(device).unwrap().unwrap();
    let state = if active {
        system::AccountState::Active
    } else {
        system::AccountState::Invited
    };
    assert!(
        standing.account == account
            && !standing.revoked
            && standing.state == state
            && standing.role == system::Role::Owner,
        "the Owner's first device and expected account state are stored"
    );
    if active {
        let devices = system::MemberScope::new(&db, account, device)
            .devices()
            .unwrap();
        assert!(
            matches!(&devices[..], [only] if only.id == device && !only.revoked),
            "exactly one enrolled device"
        );
    }
}

pub(in crate::tests) fn check_auth() {
    check_install(Program::VaultAuth);
    let mut input = fs::File::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    let key = read_item::<32>(&mut input);
    let rules = Rules {
        access_seconds: 900,
        refresh_seconds: 30 * 86_400,
        late_seconds: 120,
        max_access: 32,
    };
    let db = AuthDb::open(&Path::new(LOGINS).join("auth.db"), rules, now()).unwrap();
    assert!(
        db.has_record(ACCOUNT).unwrap(),
        "the Owner's registration record exists"
    );
    assert!(
        db.find_device(DEVICE)
            .unwrap()
            .is_some_and(|device| device.account == ACCOUNT && device.pubkey == *key),
        "authentication has the first device of the same Owner"
    );
}
