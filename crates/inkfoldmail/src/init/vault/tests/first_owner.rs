//! SCR-184. The first foundation of a T44e3 scratch vault, using disposable inputs only.

use super::super::{DONE, IN_DATA, SIDES, mode, same};
use super::{Founding, Owner, Scratch, above_is_roots};
use inkfold_crypto::ed25519::SigningKey;
use inkfold_crypto::fields::Budget as DescriptorBudget;
use inkfold_crypto::joining::{
    Descriptor, MAX_DESCRIPTOR_LEN, Mode, base_address, invite_seed, read_descriptor,
    sign_descriptor,
};
use inkfold_tenancy::system::{
    AccessMode, AccountId, FoundRefusal, Install, Lifetime, NewInvite, QuotaLimit, Role,
};
use inkfold_wire::{
    AccountId as WireAccountId, Budget as InviteBudget, FixedBytes, Host, InviteText,
};
use rustix::fs::{CWD, OFlags, RenameFlags, renameat_with};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::num::NonZeroU16;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const DESCRIPTOR: &str = "install-descriptor";
const MAX_INVITE_LEN: usize = 512;

#[derive(Clone)]
struct Inputs<'a> {
    install_id: Option<[u8; 16]>,
    name: &'a str,
    mode: AccessMode,
    identity: &'a SigningKey,
    host: Host,
    port: NonZeroU16,
    spki: [u8; 32],
    roster: [u8; 32],
    domains: &'a [String],
    login: &'a str,
    quota: QuotaLimit,
    outbound: QuotaLimit,
    lifetime: Lifetime,
    now: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    BeforeInstall,
    Installed,
    Staged,
    Published,
    Founded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refused {
    Input,
    Layout,
    DataLock,
    AuthLock,
    Accounts,
    Database,
    Complete,
    Install,
    Descriptor,
    Publish,
    Invite,
    Found(FoundRefusal),
    Random,
    Stopped,
}

type Result<T> = std::result::Result<T, Refused>;

fn owns(found: &Metadata, owner: Owner, access: u32) -> bool {
    found.uid() == owner.uid && found.gid() == owner.gid && mode(found) == access
}

fn directory(path: &Path, owner: Owner, access: u32) -> Result<Metadata> {
    let found = fs::symlink_metadata(path).map_err(|_| Refused::Layout)?;
    if found.is_dir() && owns(&found, owner, access) {
        return Ok(found);
    }
    Err(Refused::Layout)
}

fn plain_file(found: &Metadata, owner: Owner) -> bool {
    found.is_file() && found.nlink() == 1 && owns(found, owner, 0o600)
}

fn mark(vault: &Path, owner: Owner) -> Result<()> {
    let found = fs::symlink_metadata(vault.join(DONE)).map_err(|_| Refused::Layout)?;
    if plain_file(&found, owner) && found.len() == 0 {
        return Ok(());
    }
    Err(Refused::Layout)
}

fn lock(path: &Path, why: Refused) -> Result<File> {
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
        .map_err(|_| Refused::Layout)?;
    file.try_lock().map_err(|_| why)?;
    Ok(file)
}

fn database(folder: &Path, name: &str, owner: Owner) -> Result<()> {
    for suffix in SIDES {
        match fs::symlink_metadata(folder.join(format!("{name}{suffix}"))) {
            Ok(found) if plain_file(&found, owner) => (),
            Err(error) if !suffix.is_empty() && error.kind() == ErrorKind::NotFound => (),
            _ => return Err(Refused::Layout),
        }
    }
    Ok(())
}

fn published(data: &Path, owner: Owner, expected: &[u8], resume: bool) -> Result<bool> {
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(data.join(DESCRIPTOR))
    {
        Ok(file) => file,
        Err(why) if why.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(Refused::Descriptor),
    };
    let found = file.metadata().map_err(|_| Refused::Descriptor)?;
    if !resume || !plain_file(&found, owner) || found.len() != expected.len() as u64 {
        return Err(Refused::Descriptor);
    }
    let mut bytes = Vec::new();
    (&file)
        .take((MAX_DESCRIPTOR_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Refused::Descriptor)?;
    if bytes != expected {
        return Err(Refused::Descriptor);
    }
    file.sync_all().map_err(|_| Refused::Publish)?;
    Ok(true)
}

fn publish(
    data: &Path,
    owner: Owner,
    bytes: &[u8],
    step: &mut impl FnMut(Step) -> Result<()>,
) -> Result<()> {
    let id = random_id()?;
    let stage = data.join(format!(
        ".install-descriptor-{:032x}",
        u128::from_be_bytes(id)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stage)
        .map_err(|_| Refused::Publish)?;
    let result = (|| {
        if !plain_file(&file.metadata().map_err(|_| Refused::Publish)?, owner) {
            return Err(Refused::Publish);
        }
        file.write_all(bytes).map_err(|_| Refused::Publish)?;
        file.sync_all().map_err(|_| Refused::Publish)?;
        step(Step::Staged)?;
        renameat_with(
            CWD,
            stage.as_os_str().as_bytes(),
            CWD,
            data.join(DESCRIPTOR).as_os_str().as_bytes(),
            RenameFlags::NOREPLACE,
        )
        .map_err(|_| Refused::Publish)
    })();
    if result.is_err() {
        fs::remove_file(&stage).ok();
    }
    result
}

fn random_id() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Refused::Random)?;
    Ok(id)
}

fn random_secret<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut secret = Zeroizing::new([0; N]);
    getrandom::fill(secret.as_mut()).map_err(|_| Refused::Random)?;
    Ok(secret)
}

fn invite_key(secret: &[u8; 16], account: &[u8; 16]) -> Result<[u8; 32]> {
    let seed = invite_seed(secret, account).map_err(|_| Refused::Invite)?;
    let bytes = (&*seed).try_into().map_err(|_| Refused::Invite)?;
    Ok(SigningKey::from_seed(bytes).public_half())
}

fn read_invite(text: &str, secret: &mut [u8; 16]) -> Result<InviteText> {
    InviteText::read(
        text,
        secret,
        &mut InviteBudget {
            bytes: MAX_INVITE_LEN,
            items: 0,
            depth: 0,
        },
    )
    .map_err(|_| Refused::Invite)
}

fn lock_layout(scratch: &Scratch) -> Result<(File, File)> {
    let owners = scratch.owners();
    let vault = scratch.path("vault");
    let data_path = vault.join("data");
    let auth_path = vault.join("auth");
    if owners.root.uid == 0
        || !above_is_roots(&vault, &scratch.0, owners.root).map_err(|_| Refused::Layout)?
    {
        return Err(Refused::Layout);
    }
    let vault_before = directory(&vault, owners.root, 0o755)?;
    mark(&vault, owners.root)?;
    let data_before = directory(&data_path, owners.core, 0o755)?;
    let auth_before = directory(&auth_path, owners.auth, 0o700)?;
    let data = lock(&data_path, Refused::DataLock)?;
    let auth = lock(&auth_path, Refused::AuthLock)?;
    if !above_is_roots(&vault, &scratch.0, owners.root).map_err(|_| Refused::Layout)?
        || !same(&vault_before, &directory(&vault, owners.root, 0o755)?)
        || !same(&data_before, &directory(&data_path, owners.core, 0o755)?)
        || !same(&auth_before, &directory(&auth_path, owners.auth, 0o700)?)
        || !same(&data_before, &data.metadata().map_err(|_| Refused::Layout)?)
        || !same(&auth_before, &auth.metadata().map_err(|_| Refused::Layout)?)
    {
        return Err(Refused::Layout);
    }
    mark(&vault, owners.root)?;
    directory(&vault.join("backup"), owners.root, 0o700)?;
    for name in IN_DATA {
        directory(&data_path.join(name), owners.core, 0o700)?;
    }
    if fs::read_dir(data_path.join("accounts"))
        .map_err(|_| Refused::Accounts)?
        .next()
        .is_some()
    {
        return Err(Refused::Accounts);
    }
    database(&data_path, "system.db", owners.core)?;
    database(&auth_path, "auth.db", owners.auth)?;

    Ok((data, auth))
}

fn prepare_invite(
    inputs: &Inputs<'_>,
    install: &Install,
) -> Result<(NewInvite, Zeroizing<String>)> {
    let account = random_id()?;
    let secret = random_secret::<16>()?;
    let invite = NewInvite {
        account: AccountId(account),
        has_folder: false,
        key: invite_key(&secret, &account)?,
        login: inputs.login.to_owned(),
        role: Role::Owner,
        quota: inputs.quota,
        outbound_per_day: inputs.outbound,
        lifetime: inputs.lifetime,
    };
    let mut text = Zeroizing::new(String::new());
    InviteText {
        host: inputs.host.clone(),
        port: inputs.port,
        spki: FixedBytes(inputs.spki),
        identity_key: FixedBytes(install.identity_pub),
        install_id: FixedBytes(install.id),
        account_id: WireAccountId(account),
        roster_fingerprint: FixedBytes(inputs.roster),
    }
    .write(&secret, &mut text)
    .map_err(|_| Refused::Invite)?;

    Ok((invite, text))
}

fn first_owner(
    scratch: &Scratch,
    inputs: &Inputs<'_>,
    mut step: impl FnMut(Step) -> Result<()>,
    display: impl FnOnce(Zeroizing<String>),
) -> Result<i64> {
    let now = i64::try_from(inputs.now).map_err(|_| Refused::Input)?;
    if inputs.mode != AccessMode::Tailnet
        || inputs
            .install_id
            .is_some_and(|id| !id.starts_with(&[0; 12]))
    {
        return Err(Refused::Input);
    }

    let (data, auth) = lock_layout(scratch)?;
    let owners = scratch.owners();
    let data_path = scratch.path("vault/data");
    let db = Founding::open(&data_path.join("system.db")).map_err(|_| Refused::Database)?;
    if !db.can_found().map_err(|_| Refused::Database)? {
        return Err(Refused::Complete);
    }
    let previous = db.read_install().map_err(|_| Refused::Database)?;
    let identity_pub = inputs.identity.public_half();
    let (id, created) = match &previous {
        Some(install)
            if install.name == inputs.name
                && install.identity_pub == identity_pub
                && install.access_mode == inputs.mode
                && inputs.install_id.is_none_or(|id| id == install.id) =>
        {
            (install.id, install.created)
        }
        Some(_) => return Err(Refused::Install),
        None => {
            let id = match inputs.install_id {
                Some(id) => id,
                None => random_id()?,
            };
            (id, now)
        }
    };
    let install = Install {
        id,
        name: inputs.name.to_owned(),
        identity_pub,
        access_mode: inputs.mode,
        created,
    };
    let base = base_address(inputs.host.get(), inputs.port.get()).map_err(|_| Refused::Input)?;
    let descriptor = Descriptor {
        install_id: id,
        name: inputs.name,
        base: &base,
        mode: Mode::Tailnet,
        roster_fingerprint: inputs.roster,
        created: u64::try_from(created).map_err(|_| Refused::Install)?,
    };
    let bytes = sign_descriptor(&descriptor, inputs.identity).map_err(|_| Refused::Descriptor)?;
    if read_descriptor(
        &bytes,
        &identity_pub,
        &mut DescriptorBudget {
            bytes: MAX_DESCRIPTOR_LEN,
            fields: 6,
        },
    )
    .map_err(|_| Refused::Descriptor)?
        != descriptor
    {
        return Err(Refused::Descriptor);
    }
    let ready = published(&data_path, owners.core, &bytes, previous.is_some())?;

    let (invite, text) = prepare_invite(inputs, &install)?;
    let dir_key = random_secret::<32>()?;

    step(Step::BeforeInstall)?;
    db.write_install(&install)
        .map_err(|_| Refused::Database)?
        .map_err(|_| Refused::Install)?;
    step(Step::Installed)?;
    if !ready {
        publish(&data_path, owners.core, &bytes, &mut step)?;
    }
    data.sync_all().map_err(|_| Refused::Publish)?;
    step(Step::Published)?;
    let expires = db
        .found(&dir_key, inputs.domains, &invite, now)
        .map_err(|_| Refused::Database)?
        .map_err(Refused::Found)?;
    step(Step::Founded)?;
    display(text);
    drop((db, auth, data));
    Ok(expires)
}

const NOW: u64 = 2_000_000_000;
const EXPIRES: i64 = 2_000_003_600;
const SYSTEM: &str = "vault/data/system.db";
const AUTH: &str = "vault/auth/auth.db";
const DESCRIPTOR_PATH: &str = "vault/data/install-descriptor";

fn inputs<'a>(identity: &'a SigningKey, domains: &'a [String]) -> Inputs<'a> {
    Inputs {
        install_id: None,
        name: "Scratch installation",
        mode: AccessMode::Tailnet,
        identity,
        host: "vault.example.test".to_owned().try_into().unwrap(),
        port: NonZeroU16::new(9443).unwrap(),
        spki: [0x19; 32],
        roster: [0x24; 32],
        domains,
        login: "owner@example.test",
        quota: QuotaLimit::new(1_000_000).unwrap(),
        outbound: QuotaLimit::new(100).unwrap(),
        lifetime: Lifetime::new(3_600).unwrap(),
        now: NOW,
    }
}

fn fixture() -> Scratch {
    let scratch = Scratch::new();
    assert_ne!(scratch.owners().root.uid, 0);
    scratch.run().unwrap();
    scratch
}

fn read_install(scratch: &Scratch, available: bool) -> Option<Install> {
    let db = Founding::open(&scratch.path(SYSTEM)).unwrap();
    assert_eq!(db.can_found().unwrap(), available);
    db.read_install().unwrap()
}

fn auth_contents(scratch: &Scratch) -> Zeroizing<Vec<u8>> {
    let entries = fs::read_dir(scratch.path("vault/auth")).unwrap();
    assert_eq!(entries.count(), 1, "auth directory gained an entry");
    Zeroizing::new(fs::read(scratch.path(AUTH)).unwrap())
}

fn no_display(_: Zeroizing<String>) {
    panic!("a refused foundation handed over an invitation");
}

fn stop_at(target: Step) -> impl FnMut(Step) -> Result<()> {
    move |step| {
        if step == target {
            Err(Refused::Stopped)
        } else {
            Ok(())
        }
    }
}

fn private_bytes_absent(path: &Path, samples: &[&[u8]]) {
    if path.is_dir() {
        for item in fs::read_dir(path).unwrap() {
            private_bytes_absent(&item.unwrap().path(), samples);
        }
    } else {
        let bytes = Zeroizing::new(fs::read(path).unwrap());
        for sample in samples {
            assert!(
                !bytes.windows(sample.len()).any(|window| window == *sample),
                "private fixture material reached storage"
            );
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AdoptionError {
    Refused,
    UnresolvedRollback { data: bool, auth: bool },
}

struct AdoptionParent {
    path: PathBuf,
    fd: rustix::fd::OwnedFd,
}

impl AdoptionParent {
    fn open(path: PathBuf) -> std::result::Result<Self, AdoptionError> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::open(
            path.as_os_str().as_bytes(),
            flags,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| AdoptionError::Refused)?;
        Ok(Self { path, fd })
    }

    fn unchanged(&self) -> bool {
        rustix::fs::fstat(&self.fd).is_ok_and(|opened| {
            fs::symlink_metadata(&self.path).is_ok_and(|named| {
                i128::from(opened.st_dev) == i128::from(named.dev()) && opened.st_ino == named.ino()
            })
        })
    }

    fn matches(&self, name: &str, expected: Option<&Metadata>) -> bool {
        match (fs::symlink_metadata(self.path.join(name)), expected) {
            (Ok(named), Some(expected)) => same(&named, expected),
            (Err(error), None) => error.kind() == ErrorKind::NotFound,
            _ => false,
        }
    }

    fn move_to(&self, target: &Self, name: &str) -> bool {
        renameat_with(&self.fd, name, &target.fd, name, RenameFlags::NOREPLACE).is_ok()
    }
}

fn adopt_stores(
    scratch: &Scratch,
    mut after_move: impl FnMut(usize) -> bool,
) -> std::result::Result<(), AdoptionError> {
    let refused = AdoptionError::Refused;
    let locks = lock_layout(scratch).map_err(|_| AdoptionError::Refused)?;
    let data = locks.0.metadata().map_err(|_| AdoptionError::Refused)?;
    let auth = locks.1.metadata().map_err(|_| AdoptionError::Refused)?;
    let stores = [("data", &data), ("auth", &auth)];
    let source = AdoptionParent::open(scratch.path("vault"))?;
    let destination = scratch.path("adopted");
    fs::create_dir(&destination).map_err(|_| AdoptionError::Refused)?;
    let target = AdoptionParent::open(destination)?;
    let owners = scratch.owners();
    let paths = [
        ("data/system.db", owners.core),
        ("auth/auth.db", owners.auth),
        ("data/install-descriptor", owners.core),
    ];
    let files = paths.map(|(path, owner)| {
        let meta = fs::symlink_metadata(source.path.join(path)).ok()?;
        plain_file(&meta, owner).then_some((path, meta))
    });
    let [Some(system), Some(logins), Some(descriptor)] = files else {
        return Err(refused);
    };
    let parents_match = || source.unchanged() && target.unchanged();
    let placement_matches = |moved| {
        parents_match()
            && stores.iter().enumerate().all(|(index, (name, expected))| {
                if index < moved {
                    source.matches(name, None) && target.matches(name, Some(expected))
                } else {
                    source.matches(name, Some(expected)) && target.matches(name, None)
                }
            })
    };

    let mut moved = 0;
    while moved < stores.len() && placement_matches(moved) {
        if !source.move_to(&target, stores[moved].0) {
            break;
        }
        moved += 1;
        if !after_move(moved) {
            break;
        }
        if moved == stores.len()
            && placement_matches(moved)
            && [&system, &logins, &descriptor]
                .into_iter()
                .all(|(name, expected)| target.matches(name, Some(expected)))
        {
            return Ok(());
        }
    }

    let mut unresolved = [false; 2];
    for index in (0..moved).rev() {
        let (name, expected) = stores[index];
        let restored = parents_match()
            && target.matches(name, Some(expected))
            && source.matches(name, None)
            && target.move_to(&source, name)
            && parents_match()
            && source.matches(name, Some(expected))
            && target.matches(name, None);
        unresolved[index] = !restored;
    }
    drop(locks);
    match unresolved {
        [false, false] => Err(refused),
        [data, auth] => Err(AdoptionError::UnresolvedRollback { data, auth }),
    }
}

fn founded_fixture() -> Scratch {
    let scratch = fixture();
    let seed = random_secret::<32>().unwrap();
    let identity = SigningKey::from_seed(&seed);
    let domains = ["example.test".to_owned()];
    let inputs = inputs(&identity, &domains);
    assert_eq!(
        first_owner(&scratch, &inputs, |_| Ok(()), drop),
        Ok(EXPIRES)
    );
    scratch
}

#[test]
fn rootless_adoption_keeps_the_store_and_file_inodes() {
    let scratch = founded_fixture();
    let relative = [
        "data",
        "auth",
        "data/system.db",
        "auth/auth.db",
        "data/install-descriptor",
    ];
    let original =
        relative.map(|name| fs::symlink_metadata(scratch.path("vault").join(name)).unwrap());
    let descriptor = fs::read(scratch.path(DESCRIPTOR_PATH)).unwrap();

    adopt_stores(&scratch, |moved| {
        for (index, name) in ["data", "auth"].iter().enumerate() {
            let parent = if index < moved { "adopted" } else { "vault" };
            let lock = File::open(scratch.path(parent).join(name)).unwrap();
            assert!(matches!(lock.try_lock(), Err(fs::TryLockError::WouldBlock)));
        }
        true
    })
    .unwrap();

    for (name, expected) in relative.into_iter().zip(&original) {
        assert!(same(
            &fs::symlink_metadata(scratch.path("adopted").join(name)).unwrap(),
            expected
        ));
        assert!(!scratch.path("vault").join(name).exists());
    }
    assert_eq!(
        fs::read(scratch.path("adopted/data/install-descriptor")).unwrap(),
        descriptor
    );
    for name in ["adopted/data", "adopted/auth"] {
        assert!(File::open(scratch.path(name)).unwrap().try_lock().is_ok());
    }
}

#[test]
fn a_collision_between_moves_restores_data_without_touching_the_destination() {
    let scratch = founded_fixture();
    let data = fs::metadata(scratch.path("vault/data")).unwrap();
    let auth = fs::metadata(scratch.path("vault/auth")).unwrap();

    let result = adopt_stores(&scratch, |moved| {
        assert_eq!(moved, 1);
        fs::write(scratch.path("adopted/auth"), "destination collision").unwrap();
        true
    });

    assert_eq!(result, Err(AdoptionError::Refused));
    assert!(same(
        &fs::metadata(scratch.path("vault/data")).unwrap(),
        &data
    ));
    assert!(same(
        &fs::metadata(scratch.path("vault/auth")).unwrap(),
        &auth
    ));
    assert!(!scratch.path("adopted/data").exists());
    assert_eq!(
        fs::read(scratch.path("adopted/auth")).unwrap(),
        b"destination collision"
    );
}

#[test]
fn a_failure_after_both_moves_restores_both_stores() {
    let scratch = founded_fixture();
    let data = fs::metadata(scratch.path("vault/data")).unwrap();
    let auth = fs::metadata(scratch.path("vault/auth")).unwrap();

    assert_eq!(
        adopt_stores(&scratch, |moved| moved != 2),
        Err(AdoptionError::Refused)
    );
    assert!(same(
        &fs::metadata(scratch.path("vault/data")).unwrap(),
        &data
    ));
    assert!(same(
        &fs::metadata(scratch.path("vault/auth")).unwrap(),
        &auth
    ));
    assert!(!scratch.path("adopted/data").exists());
    assert!(!scratch.path("adopted/auth").exists());
}

#[test]
fn an_unsafe_auth_inverse_does_not_prevent_data_rollback() {
    let scratch = founded_fixture();
    let data = fs::metadata(scratch.path("vault/data")).unwrap();
    let auth = fs::metadata(scratch.path("vault/auth")).unwrap();

    let result = adopt_stores(&scratch, |moved| {
        if moved == 2 {
            fs::write(scratch.path("vault/auth"), "original-name collision").unwrap();
            return false;
        }
        true
    });

    assert_eq!(
        result,
        Err(AdoptionError::UnresolvedRollback {
            data: false,
            auth: true
        })
    );
    assert!(same(
        &fs::metadata(scratch.path("vault/data")).unwrap(),
        &data
    ));
    assert!(same(
        &fs::metadata(scratch.path("adopted/auth")).unwrap(),
        &auth
    ));
    assert!(!scratch.path("adopted/data").exists());
    assert_eq!(
        fs::read(scratch.path("vault/auth")).unwrap(),
        b"original-name collision"
    );
}

#[test]
fn offline_domains_and_reserved_id_reach_foundation_after_restart() {
    for (answers, expected_domains, login) in [
        (
            "example.org\n\nno\n192.0.2.10\n\nno\n",
            &["example.org"][..],
            "owner@example.org",
        ),
        (
            "example.org\nexample.net\n\nno\nno\n192.0.2.10\n\nno\n",
            &["example.org", "example.net"][..],
            "owner@example.net",
        ),
    ] {
        let answers = crate::init::records::ask(&mut answers.as_bytes(), &mut Vec::new()).unwrap();
        let domains: Vec<_> = answers
            .domains
            .into_iter()
            .map(|domain| domain.name.as_str().to_owned())
            .collect();
        assert_eq!(domains, expected_domains);

        let scratch = fixture();
        let seed = random_secret::<32>().unwrap();
        let identity = SigningKey::from_seed(&seed);
        let id = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4];
        let mut inputs = inputs(&identity, &domains);
        inputs.install_id = Some(id);
        inputs.login = login;
        assert_eq!(
            first_owner(&scratch, &inputs, stop_at(Step::Installed), no_display),
            Err(Refused::Stopped)
        );
        let original = read_install(&scratch, true).unwrap();
        assert_eq!(original.id, id);
        assert_eq!(original.created, i64::try_from(NOW).unwrap());

        inputs.now += 60;
        let mut changed_id = id;
        changed_id[15] += 1;
        let changed = Inputs {
            install_id: Some(changed_id),
            ..inputs.clone()
        };
        assert_eq!(
            first_owner(&scratch, &changed, |_| Ok(()), no_display),
            Err(Refused::Install)
        );
        assert!(!scratch.path(DESCRIPTOR_PATH).exists());

        let mut invited_install = None;
        let expires = first_owner(
            &scratch,
            &inputs,
            |_| Ok(()),
            |text| {
                for folder in ["vault/data", "vault/auth"] {
                    assert!(matches!(
                        File::open(scratch.path(folder)).unwrap().try_lock(),
                        Err(fs::TryLockError::WouldBlock)
                    ));
                }
                let mut secret = Zeroizing::new([0; 16]);
                let invite = read_invite(&text, &mut secret).unwrap();
                assert_eq!(invite.identity_key.0, identity.public_half());
                invited_install = Some(invite.install_id.0);
            },
        );
        assert_eq!(expires, Ok(EXPIRES + 60));
        let stored = read_install(&scratch, false).unwrap();
        assert_eq!(stored.id, id);
        assert_eq!(stored.created, original.created);
        assert_eq!(invited_install, Some(stored.id));
        let bytes = fs::read(scratch.path(DESCRIPTOR_PATH)).unwrap();
        let descriptor = read_descriptor(
            &bytes,
            &identity.public_half(),
            &mut DescriptorBudget {
                bytes: MAX_DESCRIPTOR_LEN,
                fields: 6,
            },
        )
        .unwrap();
        assert_eq!(descriptor.install_id, stored.id);
        assert_eq!(descriptor.created, u64::try_from(original.created).unwrap());
    }
}

#[test]
fn a_nonreserved_handoff_id_is_refused_before_opening_the_database() {
    let scratch = fixture();
    let seed = random_secret::<32>().unwrap();
    let identity = SigningKey::from_seed(&seed);
    let domains = ["example.org".to_owned()];
    let inputs = Inputs {
        install_id: Some([1; 16]),
        login: "owner@example.org",
        ..inputs(&identity, &domains)
    };
    fs::remove_file(scratch.path(SYSTEM)).unwrap();

    assert_eq!(
        first_owner(&scratch, &inputs, |_| Ok(()), no_display),
        Err(Refused::Input)
    );
    assert!(!scratch.path(SYSTEM).exists());
    assert!(!scratch.path(DESCRIPTOR_PATH).exists());
}

#[test]
fn restarting_with_the_example_install_publishes_the_shared_descriptor() {
    let expected: &[u8; 249] = include_bytes!(
        "../../../../../inkfold-testkit/tests/fixtures/scr-070-install-descriptor.bin"
    );
    let scratch = fixture();
    // The publicly documented SCR-070 example uses this fixture signing input.
    let identity = SigningKey::from_seed(&[0xc2; 32]);
    let domains = ["example.org".to_owned()];
    let mut inputs = inputs(&identity, &domains);
    inputs.name = "Example home";
    inputs.host = "vault.example.org".to_owned().try_into().unwrap();
    inputs.port = NonZeroU16::new(443).unwrap();
    inputs.roster = [0xa2; 32];
    inputs.login = "owner@example.org";
    let install = Install {
        id: [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ],
        name: inputs.name.to_owned(),
        identity_pub: identity.public_half(),
        access_mode: AccessMode::Tailnet,
        created: 1_798_502_400,
    };
    {
        let _locks = lock_layout(&scratch).unwrap();
        let db = Founding::open(&scratch.path(SYSTEM)).unwrap();
        assert_eq!(db.write_install(&install), Ok(Ok(())));
        assert_eq!(db.can_found(), Ok(true));
        assert!(!scratch.path(DESCRIPTOR_PATH).exists());
    }

    let mut deliveries = 0;
    let expires = first_owner(
        &scratch,
        &inputs,
        |_| Ok(()),
        |text| {
            deliveries += 1;
            let mut secret = Zeroizing::new([0; 16]);
            let invite = read_invite(&text, &mut secret).unwrap();
            let stored = fs::read(scratch.path(DESCRIPTOR_PATH)).unwrap();
            let descriptor = read_descriptor(
                &stored,
                &invite.identity_key.0,
                &mut DescriptorBudget {
                    bytes: MAX_DESCRIPTOR_LEN,
                    fields: 6,
                },
            )
            .unwrap();
            let base = base_address(invite.host.get(), invite.port.get()).unwrap();
            assert_eq!(descriptor.base, base);
            assert_eq!(descriptor.mode, Mode::Tailnet);
            assert_eq!(descriptor.install_id, invite.install_id.0);
            assert_eq!(descriptor.roster_fingerprint, invite.roster_fingerprint.0);
            assert_eq!(invite.identity_key.0, install.identity_pub);
            assert_eq!(invite.spki.0, inputs.spki);
        },
    );
    assert_eq!(expires, Ok(EXPIRES));
    assert_eq!(deliveries, 1);
    let published = fs::read(scratch.path(DESCRIPTOR_PATH)).unwrap();
    assert_eq!(published.as_slice(), expected);
    let reopened = read_install(&scratch, false).unwrap();
    assert_eq!(reopened.created, install.created);
    assert_eq!(
        first_owner(&scratch, &inputs, |_| Ok(()), no_display),
        Err(Refused::Complete)
    );
}

#[test]
fn one_or_two_domains_found_once_with_a_matching_invitation_under_both_locks() {
    for domains in [
        vec!["example.test".to_owned()],
        vec!["example.test".to_owned(), "second.test".to_owned()],
    ] {
        let scratch = fixture();
        let identity_seed = random_secret::<32>().unwrap();
        let identity = SigningKey::from_seed(&identity_seed);
        let mut inputs = inputs(&identity, &domains);
        if domains.len() == 2 {
            inputs.login = "owner@second.test";
        }
        let auth_before = auth_contents(&scratch);
        let mut deliveries = 0;
        let expires = first_owner(
            &scratch,
            &inputs,
            |_| Ok(()),
            |text| {
                deliveries += 1;
                for folder in ["vault/data", "vault/auth"] {
                    assert!(matches!(
                        File::open(scratch.path(folder)).unwrap().try_lock(),
                        Err(fs::TryLockError::WouldBlock)
                    ));
                }
                let mut secret = Zeroizing::new([0; 16]);
                let invite = read_invite(&text, &mut secret).unwrap();
                let bytes = fs::read(scratch.path(DESCRIPTOR_PATH)).unwrap();
                let descriptor = read_descriptor(
                    &bytes,
                    &invite.identity_key.0,
                    &mut DescriptorBudget {
                        bytes: MAX_DESCRIPTOR_LEN,
                        fields: 6,
                    },
                )
                .unwrap();
                assert_eq!(descriptor.name, inputs.name);
                assert_eq!(descriptor.created, NOW);
                assert_eq!(descriptor.mode, Mode::Tailnet);
                assert_eq!(descriptor.base, "https://vault.example.test:9443");
                assert!(invite.host == inputs.host);
                assert_eq!(invite.port, inputs.port);
                assert_eq!(invite.spki.0, inputs.spki);
                assert_eq!(invite.identity_key.0, inputs.identity.public_half());
                assert_eq!(invite.install_id.0, descriptor.install_id);
                assert_eq!(invite.roster_fingerprint.0, descriptor.roster_fingerprint);
                assert_eq!(descriptor.roster_fingerprint, inputs.roster);
                let opened = read_install(&scratch, false).unwrap();
                assert_eq!(opened.id, descriptor.install_id);
                assert_eq!(opened.name, inputs.name);
                assert_eq!(opened.identity_pub, invite.identity_key.0);
                assert_eq!(opened.created, i64::try_from(NOW).unwrap());
                assert_eq!(opened.access_mode, AccessMode::Tailnet);
                let seed = invite_seed(&secret, &invite.account_id.0).unwrap();
                private_bytes_absent(
                    &scratch.path("vault"),
                    &[text.as_bytes(), &*secret, &seed, &*identity_seed],
                );
            },
        )
        .unwrap();
        assert_eq!(expires, EXPIRES);
        assert_eq!(deliveries, 1);
        assert!(
            auth_contents(&scratch)
                .as_slice()
                .eq(auth_before.as_slice())
        );
        assert!(plain_file(
            &fs::symlink_metadata(scratch.path(DESCRIPTOR_PATH)).unwrap(),
            scratch.owners().core
        ));
        assert_eq!(
            first_owner(&scratch, &inputs, |_| Ok(()), no_display),
            Err(Refused::Complete)
        );
        scratch.databases_open();
    }
}

#[test]
fn the_invitation_names_the_account_and_key_given_to_found() {
    let identity = SigningKey::from_seed(&random_secret::<32>().unwrap());
    let domains = ["example.test".to_owned()];
    let inputs = inputs(&identity, &domains);
    let install = Install {
        id: random_id().unwrap(),
        name: inputs.name.to_owned(),
        identity_pub: identity.public_half(),
        access_mode: inputs.mode,
        created: i64::try_from(NOW).unwrap(),
    };
    let (owner, text) = prepare_invite(&inputs, &install).unwrap();
    let mut secret = Zeroizing::new([0; 16]);
    let decoded = read_invite(&text, &mut secret).unwrap();
    assert!(decoded.account_id.0.eq(&owner.account.0));
    let seed = invite_seed(&secret, &decoded.account_id.0).unwrap();
    let key = SigningKey::from_seed((&*seed).try_into().unwrap());
    assert!(key.public_half().eq(&owner.key));
    assert!(!owner.has_folder);
    assert!(matches!(owner.role, Role::Owner));
    assert!(owner.login.eq(inputs.login));
    assert_eq!(owner.quota, inputs.quota);
    assert_eq!(owner.outbound_per_day, inputs.outbound);
    assert_eq!(owner.lifetime, inputs.lifetime);
}

#[test]
fn both_daemon_locks_are_required_before_opening_a_database() {
    let identity = SigningKey::from_seed(&random_secret::<32>().unwrap());
    let domains = ["example.test".to_owned()];
    let inputs = inputs(&identity, &domains);
    for (folder, refusal) in [
        ("vault/data", Refused::DataLock),
        ("vault/auth", Refused::AuthLock),
    ] {
        let scratch = fixture();
        let system = scratch.path(SYSTEM);
        let intact = fs::read(&system).unwrap();
        fs::write(&system, b"not a database").unwrap();
        let held = File::open(scratch.path(folder)).unwrap();
        held.try_lock().unwrap();
        let before = scratch.tree();
        assert_eq!(
            first_owner(
                &scratch,
                &inputs,
                |_| panic!("advanced with a daemon lock held"),
                no_display
            ),
            Err(refusal)
        );
        assert_eq!(scratch.tree(), before);
        drop(held);
        let (data, auth) = lock_layout(&scratch).unwrap();
        drop((data, auth));
        assert_eq!(
            first_owner(&scratch, &inputs, |_| Ok(()), no_display),
            Err(Refused::Database)
        );
        fs::write(system, intact).unwrap();
        assert!(read_install(&scratch, true).is_none());
    }
}

#[test]
fn missing_or_damaged_marker_and_layout_refuse_before_install() {
    let identity = SigningKey::from_seed(&random_secret::<32>().unwrap());
    let domains = ["example.test".to_owned()];
    let inputs = inputs(&identity, &domains);
    for damage in 0..9 {
        let scratch = fixture();
        let mark = scratch.path("vault/.init-done");
        match damage {
            0 => fs::remove_file(&mark).unwrap(),
            1 => fs::write(&mark, b"occupied").unwrap(),
            2 => fs::hard_link(&mark, scratch.path("mark-copy")).unwrap(),
            3 => {
                fs::rename(&mark, scratch.path("mark-copy")).unwrap();
                super::symlink(scratch.path("mark-copy"), &mark).unwrap();
            }
            4 => fs::set_permissions(&mark, super::Permissions::from_mode(0o644)).unwrap(),
            5 => scratch.folder("vault/auth", 0o755),
            6 => fs::remove_file(scratch.path(AUTH)).unwrap(),
            7 => {
                let db = scratch.path(SYSTEM);
                fs::rename(&db, scratch.path("system-copy")).unwrap();
                super::symlink(scratch.path("system-copy"), &db).unwrap();
            }
            8 => fs::remove_dir(scratch.path("vault/data/tls")).unwrap(),
            _ => unreachable!(),
        }
        let before = scratch.tree();
        assert_eq!(
            first_owner(&scratch, &inputs, |_| Ok(()), no_display),
            Err(Refused::Layout)
        );
        assert_eq!(scratch.tree(), before);
    }
}

#[test]
fn a_nonempty_accounts_folder_and_public_mode_refuse_before_install() {
    let identity = SigningKey::from_seed(&random_secret::<32>().unwrap());
    let domains = ["example.test".to_owned()];
    let mut inputs = inputs(&identity, &domains);
    let scratch = fixture();
    scratch.file("vault/data/accounts/unexpected");
    let before = scratch.tree();
    assert_eq!(
        first_owner(&scratch, &inputs, |_| Ok(()), no_display),
        Err(Refused::Accounts)
    );
    inputs.mode = AccessMode::Public;
    assert_eq!(
        first_owner(&scratch, &inputs, |_| Ok(()), no_display),
        Err(Refused::Input)
    );
    inputs.mode = AccessMode::Tailnet;
    inputs.now = u64::MAX;
    assert_eq!(
        first_owner(&scratch, &inputs, |_| Ok(()), no_display),
        Err(Refused::Input)
    );
    assert_eq!(scratch.tree(), before);
    assert!(read_install(&scratch, true).is_none());
}

#[test]
fn interrupted_foundation_resumes_before_and_after_descriptor_publication() {
    let identity = SigningKey::from_seed(&random_secret::<32>().unwrap());
    let domains = ["example.test".to_owned()];
    for stop in [
        Step::BeforeInstall,
        Step::Installed,
        Step::Staged,
        Step::Published,
    ] {
        let scratch = fixture();
        let auth_before = auth_contents(&scratch);
        let mut inputs = inputs(&identity, &domains);
        assert_eq!(
            first_owner(&scratch, &inputs, stop_at(stop), no_display),
            Err(Refused::Stopped)
        );
        let previous = read_install(&scratch, true);
        assert_eq!(previous.is_none(), stop == Step::BeforeInstall);
        let descriptor = scratch.path(DESCRIPTOR_PATH);
        let published_before = fs::symlink_metadata(&descriptor).ok();
        assert_eq!(published_before.is_some(), stop == Step::Published);
        assert!(
            fs::read_dir(scratch.path("vault/data"))
                .unwrap()
                .all(|item| !item
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".install-descriptor-"))
        );
        scratch.file("vault/data/.install-descriptor-stale");
        inputs.now += 60;
        let mut delivered = false;
        assert_eq!(
            first_owner(&scratch, &inputs, |_| Ok(()), |_| delivered = true),
            Ok(EXPIRES + 60)
        );
        assert!(delivered);
        if let Some(previous) = previous {
            assert!(read_install(&scratch, false).unwrap() == previous);
        } else {
            assert_eq!(
                read_install(&scratch, false).unwrap().created,
                i64::try_from(NOW + 60).unwrap()
            );
        }
        if let Some(before) = published_before {
            assert!(same(&before, &fs::symlink_metadata(&descriptor).unwrap()));
        }
        assert_eq!(
            fs::read(scratch.path("vault/data/.install-descriptor-stale")).unwrap(),
            b"mine"
        );
        assert!(
            auth_contents(&scratch)
                .as_slice()
                .eq(auth_before.as_slice())
        );
    }
}

#[test]
fn conflicting_descriptor_or_identity_stops_without_overwrite() {
    let identity = SigningKey::from_seed(&random_secret::<32>().unwrap());
    let changed = SigningKey::from_seed(&random_secret::<32>().unwrap());
    let domains = ["example.test".to_owned()];
    let inputs = inputs(&identity, &domains);
    for conflict in 0..8 {
        let scratch = fixture();
        let descriptor = scratch.path(DESCRIPTOR_PATH);
        if conflict > 0 {
            assert_eq!(
                first_owner(&scratch, &inputs, stop_at(Step::Published), no_display),
                Err(Refused::Stopped)
            );
        }
        let mut retry = inputs.clone();
        let mut expected = Refused::Descriptor;
        match conflict {
            0 => fs::write(&descriptor, b"stray").unwrap(),
            1 => {
                let mut bytes = fs::read(&descriptor).unwrap();
                bytes[0] ^= 1;
                fs::write(&descriptor, bytes).unwrap();
            }
            2 => fs::OpenOptions::new()
                .write(true)
                .open(&descriptor)
                .unwrap()
                .set_len((MAX_DESCRIPTOR_LEN + 1) as u64)
                .unwrap(),
            3 => fs::hard_link(&descriptor, scratch.path("descriptor-copy")).unwrap(),
            4 => {
                fs::rename(&descriptor, scratch.path("descriptor-copy")).unwrap();
                super::symlink(scratch.path("descriptor-copy"), &descriptor).unwrap();
            }
            5 => {
                retry.identity = &changed;
                expected = Refused::Install;
            }
            6 => {
                fs::remove_file(&descriptor).unwrap();
                fs::create_dir(&descriptor).unwrap();
            }
            7 => retry.roster = [0x25; 32],
            _ => unreachable!(),
        }
        let before = scratch.tree();
        assert_eq!(
            first_owner(&scratch, &retry, |_| Ok(()), no_display),
            Err(expected)
        );
        assert_eq!(scratch.tree(), before);
        assert_eq!(read_install(&scratch, true).is_none(), conflict == 0);
    }
}

#[test]
fn publication_cannot_replace_a_name_created_after_preflight() {
    let identity = SigningKey::from_seed(&random_secret::<32>().unwrap());
    let domains = ["example.test".to_owned()];
    let inputs = inputs(&identity, &domains);
    let scratch = fixture();
    assert_eq!(
        first_owner(
            &scratch,
            &inputs,
            |stage| {
                if stage == Step::Staged {
                    scratch.file(DESCRIPTOR_PATH);
                }
                Ok(())
            },
            no_display
        ),
        Err(Refused::Publish)
    );
    assert_eq!(fs::read(scratch.path(DESCRIPTOR_PATH)).unwrap(), b"mine");
    assert!(
        fs::read_dir(scratch.path("vault/data"))
            .unwrap()
            .all(|item| !item
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".install-descriptor-"))
    );
    assert!(read_install(&scratch, true).is_some());
}

#[test]
fn failed_found_hands_over_no_text_and_keeps_the_install_retryable() {
    let identity = SigningKey::from_seed(&random_secret::<32>().unwrap());
    let domains = ["example.test".to_owned()];
    let mut inputs = inputs(&identity, &domains);
    let scratch = fixture();
    let auth_before = auth_contents(&scratch);
    inputs.login = "owner@other.example";
    assert_eq!(
        first_owner(&scratch, &inputs, |_| Ok(()), no_display),
        Err(Refused::Found(FoundRefusal::Owner(
            inkfold_tenancy::system::InviteRefusal::Login
        )))
    );
    let install = read_install(&scratch, true).unwrap();
    let descriptor = fs::read(scratch.path(DESCRIPTOR_PATH)).unwrap();
    inputs.login = "owner@example.test";
    assert_eq!(
        first_owner(&scratch, &inputs, |_| Ok(()), |_| {}),
        Ok(EXPIRES)
    );
    assert!(read_install(&scratch, false).unwrap() == install);
    assert_eq!(fs::read(scratch.path(DESCRIPTOR_PATH)).unwrap(), descriptor);
    assert!(
        auth_contents(&scratch)
            .as_slice()
            .eq(auth_before.as_slice())
    );
}

#[test]
fn stop_after_found_never_reissues_text_or_recreates_a_missing_descriptor() {
    let identity = SigningKey::from_seed(&random_secret::<32>().unwrap());
    let domains = ["example.test".to_owned()];
    let inputs = inputs(&identity, &domains);
    let scratch = fixture();
    let auth_before = auth_contents(&scratch);
    assert_eq!(
        first_owner(&scratch, &inputs, stop_at(Step::Founded), no_display),
        Err(Refused::Stopped)
    );
    let install = read_install(&scratch, false).unwrap();
    assert_eq!(
        first_owner(&scratch, &inputs, |_| Ok(()), no_display),
        Err(Refused::Complete)
    );
    fs::remove_file(scratch.path(DESCRIPTOR_PATH)).unwrap();
    assert_eq!(
        first_owner(&scratch, &inputs, |_| Ok(()), no_display),
        Err(Refused::Complete)
    );
    assert!(!scratch.path(DESCRIPTOR_PATH).exists());
    assert!(read_install(&scratch, false).unwrap() == install);
    assert!(
        auth_contents(&scratch)
            .as_slice()
            .eq(auth_before.as_slice())
    );
}
