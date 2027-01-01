//! Card T15m's tests of the check and the store, on a folder of their own. The numbers in the comments are the card's
//! tests. The clock is fixed or the test's. Every key is disposable.

use std::env;
use std::fs::{DirBuilder, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, chown, symlink};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};

use inkfold_keybundle::{Budget, Contents, Keys as BundleKeys, MekPub, ReadBundle, write};
use inkfold_signed::ed25519::{SigningKey, sign};
use inkfold_signed::fields::{self, Value};
use inkfold_signed::labels::KEYBUNDLE;

use super::*;
use crate::link::tests::fakes::paused;
use crate::routes::{HOST, folder_is_right};

pub(crate) const NOW: u64 = 1_800_000_000;
pub(crate) const INSTALL: [u8; 16] = [0x0e; 16];
pub(crate) const CONFIG: u64 = 41;
pub(crate) const LATER: u64 = NOW + 30 * 86_400;
/// Fails at once on any hang.
const GUARD: Duration = Duration::from_secs(60);

/// An account of a test: its pin is `account` and the public half of `signer`.
#[derive(Clone, Copy)]
pub(crate) struct Member {
    pub(crate) account: [u8; 16],
    seed: u8,
}

pub(crate) const ANN: Member = Member {
    account: [0xa1; 16],
    seed: 0x11,
};
pub(crate) const BEN: Member = Member {
    account: [0xb2; 16],
    seed: 0x22,
};

impl Member {
    fn signer(self) -> SigningKey {
        SigningKey::from_seed(&[self.seed; 32])
    }

    pub(crate) fn pin(self) -> Pin {
        Pin {
            account: self.account,
            aik: self.signer().public_half(),
        }
    }

    pub(crate) fn name(self) -> String {
        file_name(self.account)
    }
}

/// What one bundle of a test says.
#[derive(Clone, Copy)]
pub(crate) struct Says {
    pub(crate) member: Member,
    pub(crate) account: [u8; 16],
    pub(crate) install: [u8; 16],
    pub(crate) version: u64,
    pub(crate) expires: u64,
    /// Makes other bytes of the same version.
    pub(crate) mark: u8,
    /// The bytes of the certificate.
    pub(crate) cert: usize,
}

pub(crate) fn says(member: Member, version: u64) -> Says {
    Says {
        member,
        account: member.account,
        install: INSTALL,
        version,
        expires: LATER,
        mark: 0,
        cert: 11,
    }
}

/// The bytes that `write` makes. `write` wants a suite, which this crate cannot name: it is read out of a bundle that
/// is put together by hand.
pub(crate) fn bundle(says: Says) -> Vec<u8> {
    bundle_by(says, &says.member.signer())
}

pub(crate) fn bundle_by(says: Says, key: &SigningKey) -> Vec<u8> {
    let (suite, mek) = (1_u16.to_be_bytes(), [7; 32]);
    let cert = vec![0x63; says.cert];
    let by_hand = [
        Value::Id(&says.account),
        Value::U64(says.version),
        Value::Bytes(&cert),
        Value::Structure(&[Value::Bytes(&suite), Value::Bytes(&mek)]),
        Value::Bytes(&[]),
        Value::Bytes(&[says.mark; 32]),
        Value::U64(says.expires),
        Value::Id(&says.install),
    ];
    let mut bytes = Vec::new();
    fields::write(KEYBUNDLE, &by_hand, &mut bytes);
    let signature = sign(KEYBUNDLE, key, &bytes).unwrap();
    bytes.extend_from_slice(&signature);
    let mut budget: Budget = BUDGET;
    let aik = AikPublic(key.public_half());
    let read = Reader.read(&aik, &bytes, &mut budget).unwrap();
    let contents = Contents {
        account: says.account,
        install: says.install,
        version: says.version,
        expires: Duration::from_secs(says.expires),
        keys: BundleKeys {
            cert: &cert,
            mek_pub: MekPub {
                suite: read.keys.mek_pub.suite,
                key: &mek,
            },
            push_pubs: [],
            device_list_hash: [says.mark; 32],
        },
    };
    write(&contents, key).unwrap()
}

const FIXED: Host = Host {
    clock: || Some(Duration::from_secs(NOW)),
    ..HOST
};

/// A folder as the deployment makes it, and the notices of what was done with it.
pub(crate) struct Folder {
    pub(crate) path: PathBuf,
    notices: Arc<Mutex<Vec<Notice>>>,
}

impl Drop for Folder {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.path).ok();
    }
}

impl Folder {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let number = NEXT.fetch_add(1, SeqCst);
            let path = env::temp_dir().join(format!("t15m-{}-{number}", std::process::id()));
            match DirBuilder::new().mode(0o710).create(&path) {
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                made => made.unwrap(),
            }
            return Self {
                path,
                notices: Arc::default(),
            };
        }
    }

    pub(crate) fn keys(&self, host: Host) -> Keys {
        self.keys_of(&[ANN, BEN], host, &Registry::default())
    }

    fn keys_of(&self, members: &[Member], host: Host, registry: &Registry) -> Keys {
        let notices = Arc::clone(&self.notices);
        let heard = move |notice| notices.lock().unwrap().push(notice);
        let pins = members.iter().map(|member| member.pin()).collect();
        Keys::new(
            self.path.clone(),
            pins,
            INSTALL,
            CONFIG,
            host,
            registry,
            heard,
        )
        .unwrap()
    }

    pub(crate) fn file(&self, member: Member) -> PathBuf {
        self.path.join(member.name())
    }

    pub(crate) fn stored(&self, member: Member) -> Option<Vec<u8>> {
        fs::read(self.file(member)).ok()
    }

    /// The causes and positions of the notices since the last call.
    pub(crate) fn told(&self) -> Vec<(Cause, Option<usize>)> {
        let notices = std::mem::take(&mut *self.notices.lock().unwrap());
        assert!(notices.iter().all(|notice| notice.config == CONFIG));
        notices
            .iter()
            .map(|notice| (notice.cause, notice.pin))
            .collect()
    }

    fn names(&self) -> Vec<String> {
        let entries = fs::read_dir(&self.path).unwrap();
        let mut names: Vec<_> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

/// What the worker would do with all that waits.
fn drain(keys: &Keys) {
    while let Some((at, new)) = keys.waiting() {
        keys.take(at, &new);
    }
}

fn send(keys: &Keys, signed: &[u8]) {
    keys.put(signed);
    drain(keys);
}

fn mode_of(path: &std::path::Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

// Test 1.

#[test]
fn the_hint_chooses_a_pin_and_proves_nothing() {
    let folder = Folder::new();
    let keys = folder.keys(FIXED);
    let held = bundle(says(ANN, 5));
    send(&keys, &held);
    assert_eq!(folder.told(), []);
    let good = bundle(says(ANN, 6));
    let renamed = |account: [u8; 16]| {
        let mut other = good.clone();
        other[36..52].copy_from_slice(&account);
        other
    };
    for (signed, cause, pin) in [
        (renamed(BEN.account), Cause::NotSigned, Some(1)),
        (renamed([9; 16]), Cause::NoPin, None),
        (good[..51].to_vec(), Cause::Malformed, None),
        (good[..67].to_vec(), Cause::Malformed, Some(0)),
        (vec![9; BUDGET.bytes + 1], Cause::OverBudget, None),
    ] {
        let fresh = folder.keys(FIXED);
        fresh.put(&signed);
        // All but the signature's row are refused by `put` itself: nothing waits for the worker.
        let waits = fresh.waiting();
        assert_eq!(
            waits.is_some(),
            cause == Cause::NotSigned,
            "{} bytes",
            signed.len()
        );
        if let Some((at, new)) = waits {
            fresh.take(at, &new);
        }
        assert_eq!(folder.told(), [(cause, pin)], "{} bytes", signed.len());
        assert_eq!(folder.stored(ANN), Some(held.clone()));
        assert_eq!(folder.names(), [ANN.name()]);
    }
}

/// The largest container is taken as far as the signature, and 52 and 68 bytes as far as their step.
#[test]
fn the_edges_of_the_sizes() {
    let folder = Folder::new();
    let good = bundle(says(ANN, 6));
    let mut largest = good.clone();
    largest.resize(BUDGET.bytes, 0);
    for (signed, cause, pin) in [
        (&largest[..], Cause::NotSigned, Some(0)),
        (&good[..52], Cause::Malformed, Some(0)),
        (&good[..68], Cause::Malformed, Some(0)),
    ] {
        send(&folder.keys(FIXED), signed);
        assert_eq!(folder.told(), [(cause, pin)], "{} bytes", signed.len());
    }
    assert_eq!(folder.names(), [""; 0]);
}

// Test 2.

#[test]
fn bundles_that_write_makes_go_to_their_account_byte_for_byte() {
    let folder = Folder::new();
    let keys = folder.keys(FIXED);
    for version in [1, 0x0102_0304_0506_0708, u64::MAX] {
        for member in [ANN, BEN] {
            let new = bundle(says(member, version));
            assert_eq!(version_hint(&new), Some(version));
            send(&keys, &new);
            assert_eq!(folder.stored(member), Some(new));
            assert_eq!(mode_of(&folder.file(member)), 0o644);
        }
    }
    assert_eq!(folder.told(), []);
    assert_eq!(folder.names(), [ANN.name(), BEN.name()]);
}

// Test 3.

#[test]
fn each_row_of_the_check_keeps_the_held_one() {
    let expired = Says {
        expires: NOW,
        ..says(ANN, 7)
    };
    let folder = Folder::new();
    fs::write(folder.file(ANN), bundle(expired)).unwrap();
    let far = Says {
        expires: NOW + 7_776_001,
        ..says(ANN, 8)
    };
    let rows: [(Vec<u8>, Cause); 6] = [
        (bundle(says(ANN, 6)), Cause::LowerVersion),
        (bundle_by(says(ANN, 8), &BEN.signer()), Cause::NotSigned),
        (
            bundle(Says {
                install: [1; 16],
                ..says(ANN, 8)
            }),
            Cause::WrongInstall,
        ),
        (bundle(Says { mark: 1, ..expired }), Cause::Expired),
        (
            bundle(Says {
                expires: NOW,
                ..says(ANN, 8)
            }),
            Cause::Expired,
        ),
        (bundle(far), Cause::TooFarAhead),
    ];
    for (signed, cause) in rows {
        send(&folder.keys(FIXED), &signed);
        assert_eq!(folder.told(), [(cause, Some(0))]);
        assert_eq!(folder.stored(ANN), Some(bundle(expired)), "{cause:?}");
    }
    // `WrongAccount` cannot come over `put`, whose hint is the signed account.
    let other = bundle_by(says(BEN, 8), &ANN.signer());
    folder.keys(FIXED).take(0, &other);
    assert_eq!(folder.told(), [(Cause::WrongAccount, Some(0))]);
    assert_eq!(folder.stored(ANN), Some(bundle(expired)));
    // An expired one still has its mark, and a higher one replaces it.
    send(&folder.keys(FIXED), &bundle(says(ANN, 8)));
    assert_eq!(folder.told(), []);
    assert_eq!(folder.stored(ANN), Some(bundle(says(ANN, 8))));
}

#[test]
fn an_equal_version_writes_nothing_and_other_bytes_are_counted() {
    let folder = Folder::new();
    let held = bundle(says(ANN, 7));
    send(&folder.keys(FIXED), &held);
    let inode = fs::metadata(folder.file(ANN)).unwrap().ino();
    let registry = Registry::default();
    let keys = folder.keys_of(&[ANN], FIXED, &registry);
    send(&keys, &held);
    assert_eq!(folder.told(), []);
    let other = bundle(Says {
        mark: 1,
        ..says(ANN, 7)
    });
    send(&keys, &other);
    assert_eq!(folder.told(), [(Cause::OtherBytes, Some(0))]);
    assert_eq!(folder.stored(ANN), Some(held));
    assert_eq!(fs::metadata(folder.file(ANN)).unwrap().ino(), inode);
    let mut text = String::new();
    registry.write_prometheus(&mut text).unwrap();
    let line = "inkfoldmail_edge_keybundle_refused_total{cause=\"OtherBytes\"} 1\n";
    assert!(text.contains(line), "{text}");
}

#[test]
fn a_clock_that_gives_nothing_stores_nothing() {
    let folder = Folder::new();
    let keys = folder.keys(Host {
        clock: || None,
        ..HOST
    });
    send(&keys, &bundle(says(ANN, 7)));
    assert_eq!(folder.told(), [(Cause::ClockUnreadable, Some(0))]);
    assert_eq!(folder.names(), [""; 0]);
}

// Test 4.

#[test]
fn the_higher_version_keeps_the_place_of_its_pin() {
    let other = Says {
        mark: 1,
        ..says(ANN, 6)
    };
    for (first, second, cause) in [
        (says(ANN, 6), says(ANN, 5), Some(Cause::LowerVersion)),
        (says(ANN, 5), says(ANN, 6), Some(Cause::LowerVersion)),
        (says(ANN, 6), other, Some(Cause::OtherBytes)),
        (says(ANN, 6), says(ANN, 6), None),
    ] {
        let folder = Folder::new();
        let keys = folder.keys(FIXED);
        keys.put(&bundle(first));
        keys.put(&bundle(second));
        assert_eq!(
            folder.told(),
            cause.map(|c| (c, Some(0))).into_iter().collect::<Vec<_>>()
        );
        drain(&keys);
        let kept = if first.version >= second.version {
            first
        } else {
            second
        };
        assert_eq!(folder.stored(ANN), Some(bundle(kept)));
        assert_eq!(folder.told(), []);
    }
}

/// The known limit (K4): a forged high number holds the place until it is refused.
#[test]
fn a_forged_higher_one_takes_the_place_of_a_good_one() {
    let folder = Folder::new();
    let keys = folder.keys(FIXED);
    let good = bundle(says(ANN, 7));
    let mut forged = bundle(says(ANN, 9));
    *forged.last_mut().unwrap() ^= 1;
    keys.put(&forged);
    keys.put(&good);
    drain(&keys);
    assert_eq!(folder.stored(ANN), None);
    assert_eq!(
        folder.told(),
        [(Cause::LowerVersion, Some(0)), (Cause::NotSigned, Some(0))]
    );
    send(&keys, &good);
    assert_eq!(folder.stored(ANN), Some(good));
}

#[test]
fn the_pins_take_turns() {
    let folder = Folder::new();
    let keys = folder.keys(FIXED);
    keys.put(&bundle(says(ANN, 1)));
    keys.put(&bundle(says(BEN, 1)));
    let turn = || keys.waiting().map(|(at, _)| at);
    assert_eq!(turn(), Some(0));
    // Filled again while it is in work: the other one is first.
    keys.put(&bundle(says(ANN, 2)));
    assert_eq!(turn(), Some(1));
    assert_eq!(turn(), Some(0));
    assert_eq!(turn(), None);
}

// Test 5: the process ends after each step of the write.

const DIE_AT: &str = "T15M_DIE_AT";
const IN: &str = "T15M_IN";

fn dies_at(step: &str) {
    if env::var(DIE_AT).is_ok_and(|at| at == step) {
        // No destructor runs, as with a kill.
        std::process::exit(9);
    }
}

const DYING: Host = Host {
    clock: FIXED.clock,
    write: |file, bytes| {
        dies_at("made");
        let (first, rest) = bytes.split_at(bytes.len() / 2);
        file.write_all(first)?;
        dies_at("half written");
        file.write_all(rest)?;
        dies_at("written");
        Ok(())
    },
    sync: |file| {
        let folder = file.metadata()?.is_dir();
        dies_at(if folder { "renamed" } else { "mode set" });
        file.sync_all()?;
        dies_at(if folder {
            "folder synced"
        } else {
            "file synced"
        });
        Ok(())
    },
    ..HOST
};

/// What [`a_crash_at_any_step_leaves_the_old_or_the_new_one`] starts. In any other run it does nothing.
#[test]
fn the_program_that_dies() {
    let Some(path) = env::var_os(IN) else {
        return;
    };
    let keys = Keys::new(
        path.into(),
        vec![ANN.pin()],
        INSTALL,
        CONFIG,
        DYING,
        &Registry::default(),
        |_| {},
    );
    send(&keys.unwrap(), &bundle(says(ANN, 2)));
}

#[test]
fn a_crash_at_any_step_leaves_the_old_or_the_new_one() {
    let (old, new) = (bundle(says(ANN, 1)), bundle(says(ANN, 2)));
    let (_, module) = module_path!().split_once("::").unwrap();
    for (step, is_new) in [
        ("made", false),
        ("half written", false),
        ("written", false),
        ("mode set", false),
        ("file synced", false),
        ("renamed", true),
        ("folder synced", true),
    ] {
        let folder = Folder::new();
        send(&folder.keys(FIXED), &old);
        let status = Command::new(env::current_exe().unwrap())
            .args([&*format!("{module}::the_program_that_dies"), "--exact"])
            .env(IN, &folder.path)
            .env(DIE_AT, step)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(9), "{step}");
        // As after the restart.
        folder.keys(FIXED).sweep();
        let expected = if is_new { &new } else { &old };
        assert_eq!(folder.stored(ANN).as_ref(), Some(expected), "{step}");
        assert_eq!(folder.names(), [ANN.name()], "{step}");
    }
}

/// A leftover under `new` is neither opened nor in the way.
#[test]
fn what_is_left_under_new_is_removed_before_a_write() {
    let folder = Folder::new();
    fs::write(folder.path.join("other"), "other").unwrap();
    symlink(folder.path.join("other"), folder.path.join("new")).unwrap();
    send(&folder.keys(FIXED), &bundle(says(ANN, 1)));
    assert_eq!(fs::read(folder.path.join("other")).unwrap(), b"other");
    assert_eq!(folder.stored(ANN), Some(bundle(says(ANN, 1))));
}

// Test 6.

/// A lower and a higher version, each to a `Keys` of its own so that each has its line.
fn refused_as_damaged(folder: &Folder, at_hand: &str) {
    for version in [6, 8] {
        send(&folder.keys(FIXED), &bundle(says(ANN, version)));
        assert_eq!(folder.told(), [(Cause::Damaged, Some(0))], "{at_hand}");
    }
}

#[test]
fn a_held_file_cut_or_changed_anywhere_refuses_every_version() {
    let held = bundle(says(ANN, 7));
    let folder = Folder::new();
    for length in 0..held.len() {
        fs::write(folder.file(ANN), &held[..length]).unwrap();
        refused_as_damaged(&folder, &format!("cut at {length}"));
        assert_eq!(folder.stored(ANN).unwrap(), &held[..length]);
    }
    for at in 0..held.len() {
        let mut changed = held.clone();
        changed[at] ^= 1;
        fs::write(folder.file(ANN), &changed).unwrap();
        refused_as_damaged(&folder, &format!("byte {at}"));
        assert_eq!(folder.stored(ANN), Some(changed));
    }
}

#[test]
fn a_held_file_that_is_too_long_a_link_or_unreadable_refuses_every_version() {
    let held = bundle(says(ANN, 7));
    let folder = Folder::new();
    let mut long = held.clone();
    long.resize(BUDGET.bytes + 1, 0);
    fs::write(folder.file(ANN), &long).unwrap();
    refused_as_damaged(&folder, "one byte too long");
    assert_eq!(folder.stored(ANN), Some(long));

    fs::remove_file(folder.file(ANN)).unwrap();
    fs::write(folder.path.join("good"), &held).unwrap();
    symlink(folder.path.join("good"), folder.file(ANN)).unwrap();
    refused_as_damaged(&folder, "a link to a good one");
    assert!(fs::symlink_metadata(folder.file(ANN)).unwrap().is_symlink());

    fs::remove_file(folder.file(ANN)).unwrap();
    fs::create_dir(folder.file(ANN)).unwrap();
    refused_as_damaged(&folder, "a folder");

    fs::remove_dir(folder.file(ANN)).unwrap();
    fs::write(folder.file(ANN), &held).unwrap();
    let failing = Host {
        read: |_, _| Err(ErrorKind::Other.into()),
        ..FIXED
    };
    send(&folder.keys(failing), &bundle(says(ANN, 8)));
    assert_eq!(folder.told(), [(Cause::Damaged, Some(0))]);
    assert_eq!(folder.stored(ANN), Some(held));

    // The remedy of K5: the file is removed, and any valid one is taken again.
    fs::remove_file(folder.file(ANN)).unwrap();
    send(&folder.keys(FIXED), &bundle(says(ANN, 6)));
    assert_eq!(folder.told(), []);
    assert_eq!(folder.stored(ANN), Some(bundle(says(ANN, 6))));
}

/// Opening a FIFO waits for a writer, which would hold the one worker for ever. So the work is on a thread of its own,
/// and a hang fails the test.
#[test]
fn a_fifo_under_an_accounts_name_is_damage_and_holds_nothing_up() {
    let folder = Folder::new();
    let made = Command::new("mkfifo").arg(folder.file(ANN)).status();
    assert!(made.unwrap().success());
    let keys = folder.keys_of(&[ANN], FIXED, &Registry::default());
    let again = folder.keys_of(&[ANN], FIXED, &Registry::default());
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        send(&keys, &bundle(says(ANN, 8)));
        again.look();
        done.send(()).unwrap();
    });
    wait.recv_timeout(GUARD)
        .expect("the turn or the look hangs on the FIFO");
    assert_eq!(folder.told(), [(Cause::Damaged, Some(0)); 2]);
}

/// A file that begins with a bundle of the largest size and goes on is not that bundle.
#[test]
fn the_largest_bundle_is_held_and_one_byte_behind_it_is_damage() {
    let small = bundle(says(ANN, 7)).len();
    let largest = bundle(Says {
        cert: 11 + BUDGET.bytes - small,
        ..says(ANN, 7)
    });
    assert_eq!(largest.len(), BUDGET.bytes);
    let folder = Folder::new();
    send(&folder.keys(FIXED), &largest);
    assert_eq!(folder.stored(ANN), Some(largest.clone()));
    send(&folder.keys(FIXED), &bundle(says(ANN, 8)));
    assert_eq!(folder.told(), []);
    let longer = [&largest[..], &[0]].concat();
    fs::write(folder.file(ANN), &longer).unwrap();
    refused_as_damaged(&folder, "the largest and one more");
    assert_eq!(folder.stored(ANN), Some(longer));
}

#[test]
fn a_read_in_pieces_and_an_interrupted_one_give_the_whole_file() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let folder = Folder::new();
    fs::write(folder.file(ANN), bundle(says(ANN, 7))).unwrap();
    let pieces = Host {
        read: |file, into| {
            if CALLS.fetch_add(1, SeqCst).is_multiple_of(2) {
                return Err(ErrorKind::Interrupted.into());
            }
            let end = into.len().min(5);
            (HOST.read)(file, &mut into[..end])
        },
        ..FIXED
    };
    send(&folder.keys(pieces), &bundle(says(ANN, 6)));
    assert_eq!(folder.told(), [(Cause::LowerVersion, Some(0))]);
}

#[test]
fn a_write_that_fails_keeps_the_held_one() {
    let failing = [
        Host {
            write: |_, _| Err(ErrorKind::StorageFull.into()),
            ..FIXED
        },
        Host {
            sync: |_| Err(ErrorKind::Other.into()),
            ..FIXED
        },
        Host {
            rename: |_, _| Err(ErrorKind::Other.into()),
            ..FIXED
        },
    ];
    for host in failing {
        let folder = Folder::new();
        send(&folder.keys(FIXED), &bundle(says(ANN, 1)));
        send(&folder.keys(host), &bundle(says(ANN, 2)));
        assert_eq!(folder.told(), [(Cause::WriteFailed, Some(0))]);
        assert_eq!(folder.stored(ANN), Some(bundle(says(ANN, 1))));
        assert_eq!(folder.names(), [ANN.name()]);
    }
}

// Test 7.

#[test]
fn the_start_deletes_the_files_of_accounts_without_a_pin_and_no_other() {
    let folder = Folder::new();
    let gone = "c3".repeat(16);
    // Upper case, 31 and 33 digits, a letter that is none, and names beside the rule.
    let others = [
        "new-1".to_owned(),
        "E5".repeat(16),
        format!("{}C", "c".repeat(31)),
        "c".repeat(31),
        "c".repeat(33),
        format!("{}g", "c".repeat(31)),
    ];
    for name in [&ANN.name(), &BEN.name(), &gone, "new"]
        .into_iter()
        .chain(others.iter().map(String::as_str))
    {
        fs::write(folder.path.join(name), name).unwrap();
    }
    folder.keys(FIXED).sweep();
    let mut left: Vec<_> = others.to_vec();
    left.extend([ANN.name(), BEN.name()]);
    left.sort();
    assert_eq!(folder.names(), left);
    assert_eq!(folder.told(), [(Cause::ForeignName, None)]);

    // With no pin at all every account's file goes (K5 names this cost).
    let registry = Registry::default();
    folder.keys_of(&[], FIXED, &registry).sweep();
    assert_eq!(folder.names().len(), others.len());
    let mut text = String::new();
    registry.write_prometheus(&mut text).unwrap();
    let line = format!("{{cause=\"ForeignName\"}} {}\n", others.len());
    assert!(text.contains(&line), "{text}");
}

#[test]
fn a_file_that_cannot_be_deleted_is_told() {
    let folder = Folder::new();
    fs::create_dir(folder.path.join("c3".repeat(16))).unwrap();
    folder.keys(FIXED).sweep();
    assert_eq!(folder.told(), [(Cause::WriteFailed, None)]);
}

// Test 8.

#[test]
fn ninety_days_ahead_are_stored_and_a_second_more_is_not() {
    let folder = Folder::new();
    let at = |expires| Says {
        expires,
        ..says(ANN, 7)
    };
    send(&folder.keys(FIXED), &bundle(at(NOW + 7_776_001)));
    assert_eq!(folder.told(), [(Cause::TooFarAhead, Some(0))]);
    assert_eq!(folder.stored(ANN), None);
    let held = bundle(at(NOW + 7_776_000));
    send(&folder.keys(FIXED), &held);
    assert_eq!(folder.stored(ANN), Some(held.clone()));

    // The clock steps back by 8 days: the file stays, and its version still counts.
    let back = Host {
        clock: || Some(Duration::from_secs(NOW - 8 * 86_400)),
        ..HOST
    };
    let keys = folder.keys(back);
    keys.look();
    keys.sweep();
    folder.told();
    send(
        &keys,
        &bundle(Says {
            expires: NOW,
            ..says(ANN, 6)
        }),
    );
    assert_eq!(folder.told(), [(Cause::LowerVersion, Some(0))]);
    assert_eq!(folder.stored(ANN), Some(held));
}

// Test 11, without the lines of the program: those are in `service/tests`.

#[test]
fn a_thousand_of_one_cause_in_an_hour_are_one_line_also_for_made_up_accounts() {
    paused(async {
        let folder = Folder::new();
        let registry = Registry::default();
        let keys = folder.keys_of(&[ANN, BEN], FIXED, &registry);
        let mut made_up = bundle(says(ANN, 1));
        for number in 0..1000_u64 {
            made_up[36..44].copy_from_slice(&number.to_be_bytes());
            keys.put(&made_up);
        }
        assert_eq!(folder.told(), [(Cause::NoPin, None)]);
        for _ in 0..1000 {
            send(&keys, &bundle_by(says(ANN, 1), &BEN.signer()));
        }
        assert_eq!(folder.told(), [(Cause::NotSigned, Some(0))]);
        // Another pin has its own line.
        send(&keys, &bundle_by(says(BEN, 1), &ANN.signer()));
        assert_eq!(folder.told(), [(Cause::NotSigned, Some(1))]);
        tokio::time::advance(QUIET.saturating_sub(Duration::from_millis(1))).await;
        keys.put(&made_up);
        assert_eq!(folder.told(), []);
        tokio::time::advance(Duration::from_millis(1)).await;
        keys.put(&made_up);
        assert_eq!(folder.told(), [(Cause::NoPin, None)]);
        assert_eq!(lock(&keys.said).len(), 3);
        let mut text = String::new();
        registry.write_prometheus(&mut text).unwrap();
        assert!(text.contains("{cause=\"NoPin\"} 1002\n"), "{text}");
    });
}

// Test 12.

#[test]
fn the_look_tells_what_each_pin_lacks() {
    let folder = Folder::new();
    let carl = Member {
        account: [0xc3; 16],
        seed: 0x33,
    };
    let dora = Member {
        account: [0xd4; 16],
        seed: 0x44,
    };
    fs::write(folder.file(BEN), "rubbish").unwrap();
    let expired = Says {
        expires: NOW,
        ..says(carl, 1)
    };
    fs::write(folder.file(carl), bundle(expired)).unwrap();
    fs::write(folder.file(dora), bundle(says(dora, 1))).unwrap();
    folder
        .keys_of(&[ANN, BEN, carl, dora], FIXED, &Registry::default())
        .look();
    assert_eq!(
        folder.told(),
        [
            (Cause::Missing, Some(0)),
            (Cause::Damaged, Some(1)),
            (Cause::HeldExpired, Some(2))
        ]
    );
    // Without a clock only what needs none is told, and nothing has expired.
    let blind = Host {
        clock: || None,
        ..HOST
    };
    folder
        .keys_of(&[ANN, BEN, carl, dora], blind, &Registry::default())
        .look();
    assert_eq!(
        folder.told(),
        [
            (Cause::ClockUnreadable, None),
            (Cause::Missing, Some(0)),
            (Cause::Damaged, Some(1))
        ]
    );
}

#[test]
fn the_warning_begins_14_days_before_the_expiry() {
    let folder = Folder::new();
    let held = Says {
        expires: NOW + 14 * 86_400,
        ..says(ANN, 1)
    };
    fs::write(folder.file(ANN), bundle(held)).unwrap();
    let early = Host {
        clock: || Some(Duration::from_secs(NOW - 1)),
        ..HOST
    };
    folder.keys_of(&[ANN], early, &Registry::default()).look();
    assert_eq!(folder.told(), []);
    folder.keys_of(&[ANN], FIXED, &Registry::default()).look();
    assert_eq!(folder.told(), [(Cause::Expiring, Some(0))]);
}

/// The worker looks at its start and once a day, between turns.
#[test]
fn the_worker_looks_at_its_start_and_every_day() {
    static SECONDS: AtomicU64 = AtomicU64::new(NOW - 1);
    let folder = Folder::new();
    let held = Says {
        expires: NOW + 14 * 86_400,
        ..says(ANN, 1)
    };
    fs::write(folder.file(ANN), bundle(held)).unwrap();
    let host = Host {
        clock: || Some(Duration::from_secs(SECONDS.load(SeqCst))),
        ..HOST
    };
    paused(async {
        let keys = Arc::new(folder.keys_of(&[ANN, BEN], host, &Registry::default()));
        let worker = tokio::spawn(work(Arc::clone(&keys)));
        let started = Instant::now();
        let mut told = Vec::new();
        let mut until_told = async |count| {
            while told.len() < count {
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert!(Instant::now() - started < 3 * DAY, "{told:?}");
                told.extend(
                    folder
                        .told()
                        .into_iter()
                        .map(|told| (told, started.elapsed())),
                );
            }
            std::mem::take(&mut told)
        };
        let first = until_told(1).await;
        assert_eq!(first[0].0, (Cause::Missing, Some(1)));
        assert!(first[0].1 < Duration::from_secs(60));
        SECONDS.store(NOW, SeqCst);
        // A bundle between two looks is taken at once.
        keys.put(&bundle(says(BEN, 1)));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(folder.stored(BEN), Some(bundle(says(BEN, 1))));
        let second = until_told(1).await;
        assert_eq!(second[0].0, (Cause::Expiring, Some(0)));
        assert!(second[0].1 >= DAY && second[0].1 < DAY + Duration::from_secs(60));
        let third = until_told(1).await;
        assert_eq!(third[0].0, (Cause::Expiring, Some(0)));
        assert!(third[0].1 >= 2 * DAY);
        worker.abort();
    });
}

/// A step that panics ends the worker, and `service` stops the spool then.
#[test]
fn a_step_that_panics_ends_the_worker() {
    // At the look there is no file, so only a turn asks for the clock a second time.
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    let folder = Folder::new();
    let second = Host {
        clock: || {
            assert!(ASKED.fetch_add(1, SeqCst) == 0, "planned by the test");
            Some(Duration::from_secs(NOW))
        },
        ..HOST
    };
    for host in [
        second,
        Host {
            clock: || panic!("planned by the test"),
            ..HOST
        },
    ] {
        let keys = Arc::new(folder.keys(host));
        keys.put(&bundle(says(ANN, 1)));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ended = runtime.block_on(async { tokio::time::timeout(GUARD, work(keys)).await });
        assert!(ended.is_ok());
    }
}

// Test 14.

/// Run as root by the `musl` job: a test cannot give a folder away without it.
#[test]
#[ignore = "needs root"]
fn a_folder_of_the_keys_that_really_has_another_owner_or_group_is_no_start() {
    let folder = Folder::new();
    fs::set_permissions(&folder.path, Permissions::from_mode(0o710)).unwrap();
    for (owner, group) in [(47_101, 47_101), (47_105, 47_105)] {
        chown(&folder.path, Some(owner), Some(group)).unwrap();
        assert!(!folder_is_right(&folder.path, 47_105, 47_101));
    }
    chown(&folder.path, Some(47_105), Some(47_101)).unwrap();
    assert!(folder_is_right(&folder.path, 47_105, 47_101));
}

// Test 15.

#[test]
fn inv_16_a_bundle_of_another_aik_never_becomes_a_file() {
    let folder = Folder::new();
    let held = bundle(says(ANN, 7));
    for version in [0, 7, 8, u64::MAX] {
        for said in [says(ANN, version), says(BEN, version)] {
            let forged = bundle_by(said, &SigningKey::from_seed(&[0x66; 32]));
            send(&folder.keys(FIXED), &forged);
        }
    }
    assert_eq!(folder.names(), [""; 0]);
    send(&folder.keys(FIXED), &held);
    folder.told();
    send(
        &folder.keys(FIXED),
        &bundle_by(says(ANN, u64::MAX), &BEN.signer()),
    );
    assert_eq!(folder.told(), [(Cause::NotSigned, Some(0))]);
    assert_eq!(folder.stored(ANN), Some(held));
    assert_eq!(folder.names(), [ANN.name()]);
}
