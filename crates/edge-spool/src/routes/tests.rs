//! Card T15k's tests of the check and the store, on a folder of their own. The clock is fixed. Every key is disposable.
//! The names of the card's table: the numbers in the comments are its tests.

use std::env;
use std::fs::DirBuilder;
use std::io::Seek;
use std::os::unix::fs::{DirBuilderExt, chown, symlink};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use inkfold_signed::directory::{Contents, Row, VALID_SECONDS, write};
use inkfold_signed::ed25519::SigningKey;
use inkfold_signed::labels::DIRECTORY;

use super::*;
use crate::link::tests::fakes::paused;

pub(crate) const NOW: u64 = 1_800_000_000;
pub(crate) const INSTALL: [u8; 16] = [0x0e; 16];
const DIR_KEY: [u8; 32] = [0x0d; 32];
/// Fails at once on any hang.
const GUARD: Duration = Duration::from_secs(60);

pub(crate) fn signer() -> SigningKey {
    SigningKey::from_seed(&[0x0b; 32])
}

/// What one Directory of a test says.
#[derive(Clone, Copy)]
pub(crate) struct Says {
    pub(crate) version: u64,
    pub(crate) expires: u64,
    pub(crate) install: [u8; 16],
    /// Makes another content of the same version.
    pub(crate) row: u8,
}

pub(crate) fn says(version: u64) -> Says {
    Says {
        version,
        expires: version + VALID_SECONDS,
        install: INSTALL,
        row: 0xb1,
    }
}

pub(crate) fn container_by(says: Says, key: &SigningKey) -> Vec<u8> {
    let rows = [Row {
        hmac_addr: [says.row; 32],
        account: [0xa0; 16],
    }];
    let contents = Contents {
        version: says.version,
        expires_at: says.expires,
        domains: &["example.org"],
        rows: &rows,
        dir_key: &DIR_KEY,
        install_id: &says.install,
    };
    write(&contents, key).unwrap().to_vec()
}

pub(crate) fn container(says: Says) -> Vec<u8> {
    container_by(says, &signer())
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
            let path = env::temp_dir().join(format!("t15k-{}-{number}", std::process::id()));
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

    pub(crate) fn routes(&self, host: Host) -> Routes {
        self.routes_in(host, &Registry::default())
    }

    fn routes_in(&self, host: Host, registry: &Registry) -> Routes {
        let notices = Arc::clone(&self.notices);
        let heard = move |notice| notices.lock().unwrap().push(notice);
        let key = signer().public_half();
        Routes::new(self.path.clone(), key, INSTALL, host, registry, heard).unwrap()
    }

    /// Takes one, with the clock at [`NOW`].
    fn take(&self, bytes: &[u8]) {
        self.routes(FIXED).take(Zeroizing::new(bytes.to_vec()));
    }

    fn file(&self) -> PathBuf {
        self.path.join(NAME)
    }

    fn new_file(&self) -> PathBuf {
        self.path.join(NEW)
    }

    pub(crate) fn stored(&self) -> Option<Vec<u8>> {
        fs::read(self.file()).ok()
    }

    pub(crate) fn notices(&self) -> Vec<Notice> {
        std::mem::take(&mut *self.notices.lock().unwrap())
    }

    /// The bytes and the inode, which tell a file that was replaced from one that was not.
    fn state(&self) -> (Vec<u8>, u64) {
        (
            self.stored().unwrap(),
            fs::metadata(self.file()).unwrap().ino(),
        )
    }
}

fn refused(why: Why, version: Option<u64>) -> Notice {
    Notice::Refused {
        why,
        version,
        left_out: 0,
    }
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

// Test 1, without the link: that is in `port/tests` and in `service/tests`.

#[test]
fn a_directory_is_stored_byte_for_byte_with_mode_0644() {
    let folder = Folder::new();
    let first = container(says(NOW - 10));
    folder.take(&first);
    assert_eq!(folder.stored(), Some(first));
    assert_eq!(mode_of(&folder.file()), 0o644);
    assert!(!folder.new_file().exists());
    assert_eq!(folder.notices(), [Notice::Taken { version: NOW - 10 }]);

    let inode = folder.state().1;
    let second = container(says(NOW));
    folder.take(&second);
    assert_eq!(folder.stored(), Some(second));
    assert_ne!(folder.state().1, inode, "replaced, never written in place");
    assert_eq!(folder.notices(), [Notice::Taken { version: NOW }]);
}

#[test]
fn the_same_content_leaves_the_file_and_says_nothing() {
    let folder = Folder::new();
    folder.take(&container(says(NOW)));
    let before = folder.state();
    folder.notices();
    folder.take(&container(says(NOW)));
    assert_eq!(folder.state(), before);
    assert_eq!(folder.notices(), []);
}

// Test 2.

#[test]
fn each_refusal_keeps_the_file_and_is_named_once() {
    let good = container(says(NOW - 100));
    let version = NOW - 50;
    let signed_by_hand = |part: &[u8]| {
        let signature = inkfold_signed::ed25519::sign(DIRECTORY, &signer(), part).unwrap();
        [part, &signature].concat()
    };
    let new = says(version);
    let cases: Vec<(Vec<u8>, Why, Option<u64>)> = vec![
        (vec![0; BUDGET.bytes + 1], Why::OverBudget, None),
        (b"another label".to_vec(), Why::WrongLabel, None),
        (DIRECTORY.as_bytes().to_vec(), Why::TooShort, None),
        (
            container_by(new, &SigningKey::from_seed(&[1; 32])),
            Why::NotSigned,
            None,
        ),
        (signed_by_hand(DIRECTORY.as_bytes()), Why::Malformed, None),
        (
            container(Says {
                install: [1; 16],
                ..new
            }),
            Why::OtherInstall,
            Some(version),
        ),
        (
            container(says(NOW + 301)),
            Why::FromTheFuture,
            Some(NOW + 301),
        ),
        (container(says(NOW - 101)), Why::Older, Some(NOW - 101)),
        (
            container(Says {
                row: 2,
                ..says(NOW - 100)
            }),
            Why::Conflict,
            Some(NOW - 100),
        ),
        (
            container(Says {
                expires: NOW,
                ..new
            }),
            Why::Expired,
            Some(version),
        ),
        (
            container(Says {
                expires: NOW + VALID_SECONDS + 301,
                ..new
            }),
            Why::TooFarAhead,
            Some(version),
        ),
    ];
    let folder = Folder::new();
    folder.take(&good);
    folder.notices();
    let before = folder.state();
    let registry = Registry::default();
    let routes = folder.routes_in(FIXED, &registry);
    for (bytes, why, version) in cases {
        routes.take(Zeroizing::new(bytes));
        assert_eq!(folder.notices(), [refused(why, version)]);
        assert_eq!(folder.state(), before, "{why:?}");
        let mut text = String::new();
        registry.write_prometheus(&mut text).unwrap();
        let series = format!("inkfoldmail_edge_directory_refused_total{{refusal=\"{why:?}\"}} 1\n");
        assert!(text.contains(&series), "{series} in {text}");
    }
}

#[test]
fn a_clock_that_gives_nothing_refuses_and_is_never_zero() {
    let folder = Folder::new();
    let none = Host {
        clock: || None,
        ..HOST
    };
    let routes = folder.routes(none);
    // With zero in the place of the time, this one would not have expired.
    let old = Says {
        expires: 1,
        ..says(0)
    };
    routes.take(Zeroizing::new(container(old)));
    assert_eq!(folder.stored(), None);
    assert_eq!(folder.notices(), [refused(Why::ClockUnreadable, Some(0))]);
}

// Test 3.

#[test]
fn an_expired_or_early_stored_one_still_sets_the_lowest_version() {
    for held in [
        // Expired a long time ago.
        Says {
            expires: NOW - 1,
            ..says(NOW - 1000)
        },
        // Ahead of the clock.
        says(NOW + 200),
    ] {
        let folder = Folder::new();
        fs::write(folder.file(), container(held)).unwrap();
        folder.take(&container(says(held.version - 1)));
        assert_eq!(folder.stored(), Some(container(held)));
        assert_eq!(
            folder.notices(),
            [refused(Why::Older, Some(held.version - 1))]
        );
    }
}

#[test]
fn a_stored_one_that_is_no_directory_under_this_key_counts_as_none() {
    let higher = says(NOW + 200);
    let other_key = container_by(higher, &SigningKey::from_seed(&[1; 32]));
    let too_long = [container(higher), vec![0; BUDGET.bytes]].concat();
    for stored in [other_key, b"nothing of the sort".to_vec(), too_long] {
        let folder = Folder::new();
        fs::write(folder.file(), stored).unwrap();
        folder.take(&container(says(NOW)));
        assert_eq!(folder.stored(), Some(container(says(NOW))));
    }
}

#[test]
fn a_stored_one_cut_at_any_byte_counts_as_none() {
    let folder = Folder::new();
    let held = container(says(NOW + 200));
    // No sync: there are some hundred files here, and no crash.
    let routes = folder.routes(Host {
        sync: |_| Ok(()),
        ..FIXED
    });
    for length in 0..held.len() {
        fs::write(folder.file(), &held[..length]).unwrap();
        routes.take(Zeroizing::new(container(says(NOW))));
        assert_eq!(folder.stored(), Some(container(says(NOW))), "{length}");
    }
}

// Test 4.

#[test]
fn a_stored_one_that_cannot_be_read_refuses_every_new_one() {
    let newer = container(says(NOW));
    let check = |folder: &Folder| {
        folder.take(&newer);
        assert_eq!(
            folder.notices(),
            [refused(Why::StoredUnreadable, Some(NOW))]
        );
        assert!(!folder.new_file().exists());
    };
    // Mode 0000. Not for root, as the tests of the spool.
    let folder = Folder::new();
    fs::write(folder.file(), b"x").unwrap();
    fs::set_permissions(folder.file(), Permissions::from_mode(0o000)).unwrap();
    assert!(
        File::open(folder.file()).is_err(),
        "this test cannot run as root"
    );
    check(&folder);
    assert_eq!(fs::metadata(folder.file()).unwrap().len(), 1);

    let folder = Folder::new();
    fs::create_dir(folder.file()).unwrap();
    check(&folder);
    assert!(folder.file().is_dir());

    // A link, to a good and older one, and to nothing.
    for target in ["older", "nowhere"] {
        let folder = Folder::new();
        fs::write(folder.path.join("older"), container(says(NOW - 10))).unwrap();
        symlink(folder.path.join(target), folder.file()).unwrap();
        check(&folder);
        assert!(fs::symlink_metadata(folder.file()).unwrap().is_symlink());
    }

    // A folder without the right to search it: `lstat` fails. Not for root.
    let folder = Folder::new();
    fs::write(folder.file(), container(says(NOW - 10))).unwrap();
    fs::set_permissions(&folder.path, Permissions::from_mode(0o600)).unwrap();
    assert!(
        fs::symlink_metadata(folder.file()).is_err(),
        "this test cannot run as root"
    );
    folder.take(&newer);
    let notices = folder.notices();
    fs::set_permissions(&folder.path, Permissions::from_mode(0o710)).unwrap();
    assert_eq!(notices, [refused(Why::StoredUnreadable, Some(NOW))]);
    assert_eq!(folder.stored(), Some(container(says(NOW - 10))));
}

/// A file that opens and fails in the middle of a read is not none: an older one would get in.
#[test]
fn a_read_of_the_stored_one_that_fails_refuses_the_new_one() {
    let folder = Folder::new();
    folder.take(&container(says(NOW)));
    folder.notices();
    let before = folder.state();
    let routes = folder.routes(Host {
        // Some bytes, and then the fault.
        read: |file, into| {
            if file.stream_position()? == 0 {
                file.read(&mut into[..10])
            } else {
                Err(ErrorKind::Other.into())
            }
        },
        ..FIXED
    });
    routes.take(Zeroizing::new(container(says(NOW - 1))));
    assert_eq!(folder.state(), before);
    assert_eq!(
        folder.notices(),
        [refused(Why::StoredUnreadable, Some(NOW - 1))]
    );
}

#[test]
fn a_rename_that_fails_keeps_the_old_one_and_is_reported() {
    let folder = Folder::new();
    folder.take(&container(says(NOW - 10)));
    folder.notices();
    let before = folder.state();
    let routes = folder.routes(Host {
        rename: |_, _| Err(ErrorKind::Other.into()),
        ..FIXED
    });
    routes.take(Zeroizing::new(container(says(NOW))));
    assert_eq!(folder.notices(), [refused(Why::WriteFailed, Some(NOW))]);
    assert_eq!(folder.state(), before);
    assert!(!folder.new_file().exists());
}

// Test 5: the process ends after each step of the replacement.

const DIE_AT: &str = "T15K_DIE_AT";
const IN: &str = "T15K_IN";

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
    let routes = Routes::new(
        path.into(),
        signer().public_half(),
        INSTALL,
        DYING,
        &Registry::default(),
        |_| {},
    );
    routes.unwrap().take(Zeroizing::new(container(says(NOW))));
}

/// This test program, as `test`.
fn program(test: &str) -> Command {
    let (_, module) = module_path!().split_once("::").unwrap();
    let mut command = Command::new(env::current_exe().unwrap());
    command
        .args([&*format!("{module}::{test}"), "--exact", "--nocapture"])
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    command
}

#[test]
fn a_crash_at_any_step_leaves_the_old_or_the_new_one() {
    let (old, new) = (container(says(NOW - 10)), container(says(NOW)));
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
        folder.take(&old);
        let status = program("the_program_that_dies")
            .env(IN, &folder.path)
            .env(DIE_AT, step)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(9), "{step}");
        let expected = if is_new { &new } else { &old };
        assert_eq!(folder.stored().as_ref(), Some(expected), "{step}");
        // The next one is taken, over whatever was left.
        folder.notices();
        folder.take(&container(says(NOW + 1)));
        assert_eq!(folder.stored(), Some(container(says(NOW + 1))), "{step}");
        assert!(!folder.new_file().exists(), "{step}");
    }
}

#[test]
fn what_is_left_under_the_temporary_name_is_removed_and_never_opened() {
    // A link: what it points to stays as it is. A file without the right to write.
    let folder = Folder::new();
    fs::write(folder.path.join("other"), "other").unwrap();
    symlink(folder.path.join("other"), folder.new_file()).unwrap();
    folder.take(&container(says(NOW - 1)));
    assert_eq!(fs::read(folder.path.join("other")).unwrap(), b"other");
    assert_eq!(folder.stored(), Some(container(says(NOW - 1))));

    fs::write(folder.new_file(), "left").unwrap();
    fs::set_permissions(folder.new_file(), Permissions::from_mode(0o000)).unwrap();
    folder.take(&container(says(NOW)));
    assert_eq!(folder.stored(), Some(container(says(NOW))));
}

// Test 6.

#[test]
fn a_write_or_sync_that_fails_keeps_the_old_one_and_is_reported() {
    let cases = [
        Host {
            write: |_, _| Err(ErrorKind::StorageFull.into()),
            ..FIXED
        },
        Host {
            write: |file, bytes| {
                file.write_all(&bytes[..bytes.len() / 2])?;
                Err(ErrorKind::StorageFull.into())
            },
            ..FIXED
        },
        Host {
            sync: |file| {
                if file.metadata()?.is_dir() {
                    file.sync_all()
                } else {
                    Err(ErrorKind::StorageFull.into())
                }
            },
            ..FIXED
        },
    ];
    for host in cases {
        let folder = Folder::new();
        folder.take(&container(says(NOW - 10)));
        folder.notices();
        let before = folder.state();
        folder
            .routes(host)
            .take(Zeroizing::new(container(says(NOW))));
        assert_eq!(folder.state(), before);
        assert_eq!(folder.notices(), [refused(Why::WriteFailed, Some(NOW))]);
        assert!(!folder.new_file().exists());
    }

    // What cannot be removed under the temporary name.
    let folder = Folder::new();
    fs::create_dir(folder.new_file()).unwrap();
    folder.take(&container(says(NOW)));
    assert_eq!(folder.stored(), None);
    assert_eq!(folder.notices(), [refused(Why::WriteFailed, Some(NOW))]);
}

/// The new one may or may not be there after a crash, and both are whole. The next is measured against what lies there.
#[test]
fn a_sync_of_the_folder_that_fails_is_reported() {
    let folder = Folder::new();
    let routes = folder.routes(Host {
        sync: |file| {
            if file.metadata()?.is_dir() {
                Err(ErrorKind::Other.into())
            } else {
                file.sync_all()
            }
        },
        ..FIXED
    });
    routes.take(Zeroizing::new(container(says(NOW))));
    assert_eq!(folder.notices(), [refused(Why::WriteFailed, Some(NOW))]);
    assert_eq!(folder.stored(), Some(container(says(NOW))));
    folder.take(&container(says(NOW - 1)));
    assert_eq!(folder.notices(), [refused(Why::Older, Some(NOW - 1))]);
}

// Test 7.

#[test]
fn the_program_under_a_umask() {
    if let Some(path) = env::var_os(IN) {
        let routes = Routes::new(
            path.into(),
            signer().public_half(),
            INSTALL,
            FIXED,
            &Registry::default(),
            |_| {},
        );
        routes.unwrap().take(Zeroizing::new(container(says(NOW))));
    }
}

#[test]
fn the_mode_of_the_file_does_not_depend_on_the_umask() {
    for umask in ["077", "000"] {
        let folder = Folder::new();
        let wanted = program("the_program_under_a_umask");
        let status = Command::new("sh")
            .args(["-c", &format!(r#"umask {umask} && exec "$0" "$@""#)])
            .arg(wanted.get_program())
            .args(wanted.get_args())
            .env(IN, &folder.path)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "{umask}");
        assert_eq!(mode_of(&folder.file()), 0o644, "{umask}");
    }
}

// Test 8.

#[test]
fn only_a_folder_as_the_deployment_makes_it_is_right() {
    let folder = Folder::new();
    let made = fs::metadata(&folder.path).unwrap();
    let (owner, group) = (made.uid(), made.gid());
    assert!(folder_is_right(&folder.path, owner, group));
    assert!(!folder_is_right(&folder.path, owner + 1, group));
    assert!(!folder_is_right(&folder.path, owner, group + 1));
    for mode in [0o750, 0o700, 0o711, 0o730, 0o2710, 0o1710, 0o4710] {
        fs::set_permissions(&folder.path, Permissions::from_mode(mode)).unwrap();
        // The folder has the mode that was asked for, so the refusal below is about that mode.
        assert_eq!(mode_of(&folder.path), mode);
        assert!(!folder_is_right(&folder.path, owner, group), "{mode:o}");
    }
    fs::set_permissions(&folder.path, Permissions::from_mode(0o710)).unwrap();

    // A link to a right one, also with a slash behind it.
    let holder = Folder::new();
    let link = holder.path.join("link");
    symlink(&folder.path, &link).unwrap();
    assert!(!folder_is_right(&link, owner, group));
    let slash = PathBuf::from(format!("{}/", link.display()));
    assert!(!folder_is_right(&slash, owner, group));

    let file = holder.path.join("file");
    fs::write(&file, []).unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o710)).unwrap();
    chown(&file, Some(owner), Some(group)).unwrap();
    assert!(!folder_is_right(&file, owner, group));
    assert!(!folder_is_right(&holder.path.join("nothing"), owner, group));
}

// Test 9.

#[test]
fn a_vault_up_to_five_minutes_ahead_is_taken() {
    for (ahead, taken) in [(240, true), (300, true), (301, false), (360, false)] {
        let folder = Folder::new();
        folder.take(&container(says(NOW - 10)));
        folder.notices();
        folder.take(&container(says(NOW + ahead)));
        let (version, expected) = if taken {
            (
                NOW + ahead,
                Notice::Taken {
                    version: NOW + ahead,
                },
            )
        } else {
            (NOW - 10, refused(Why::FromTheFuture, Some(NOW + ahead)))
        };
        assert_eq!(folder.notices(), [expected], "{ahead}");
        assert_eq!(folder.stored(), Some(container(says(version))), "{ahead}");
    }
}

// The one place in which one waits, and the worker.

#[test]
fn a_newer_one_takes_the_place_of_the_one_that_waits() {
    paused(async {
        let inbox = Inbox::default();
        inbox.put(b"first");
        inbox.put(b"second");
        assert_eq!(*inbox.next().await, b"second");
        let empty = tokio::time::timeout(GUARD, inbox.next()).await;
        assert!(empty.is_err(), "there is only one");
    });
}

/// Test 10, the worker's half. The link's half is in `port/tests`.
#[test]
fn of_three_that_come_while_the_worker_is_held_up_the_last_is_stored() {
    static HELD: AtomicBool = AtomicBool::new(true);
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    let folder = Folder::new();
    let held = Host {
        clock: || {
            ASKED.fetch_add(1, SeqCst);
            let began = std::time::Instant::now();
            while HELD.load(SeqCst) && began.elapsed() < GUARD {
                std::thread::sleep(Duration::from_millis(1));
            }
            (FIXED.clock)()
        },
        ..HOST
    };
    let routes = Arc::new(folder.routes(held));
    let inbox = Arc::<Inbox>::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let worker = tokio::spawn(work(routes, Arc::clone(&inbox)));
        inbox.put(&container(says(NOW - 3)));
        while ASKED.load(SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        for version in [NOW - 2, NOW - 1, NOW] {
            inbox.put(&container(says(version)));
        }
        HELD.store(false, SeqCst);
        let began = std::time::Instant::now();
        // The notice goes out behind the file.
        while folder.notices.lock().unwrap().len() < 2 {
            assert!(began.elapsed() < GUARD);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        worker.abort();
    });
    assert_eq!(folder.stored(), Some(container(says(NOW))));
    // The one in work and the last one, and none of those between.
    assert_eq!(ASKED.load(SeqCst), 2);
    assert_eq!(
        folder.notices(),
        [NOW - 3, NOW].map(|version| Notice::Taken { version })
    );
}

/// A step that panics ends the worker, and `service` stops the spool then.
#[test]
fn a_step_that_panics_ends_the_worker() {
    let folder = Folder::new();
    let routes = Arc::new(folder.routes(Host {
        clock: || panic!("planned by the test"),
        ..HOST
    }));
    let inbox = Arc::<Inbox>::default();
    inbox.put(&container(says(NOW)));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ended = runtime.block_on(async { tokio::time::timeout(GUARD, work(routes, inbox)).await });
    assert!(ended.is_ok());
}

// Test 11.

#[test]
fn a_thousand_refusals_in_a_minute_are_one_line_and_then_the_count() {
    paused(async {
        let folder = Folder::new();
        let registry = Registry::default();
        let routes = folder.routes_in(FIXED, &registry);
        for _ in 0..1000 {
            routes.take(Zeroizing::new(b"rubbish".to_vec()));
        }
        assert_eq!(folder.notices(), [refused(Why::WrongLabel, None)]);
        // Another name has its own line.
        routes.take(Zeroizing::new(DIRECTORY.as_bytes().to_vec()));
        assert_eq!(folder.notices(), [refused(Why::TooShort, None)]);
        tokio::time::advance(QUIET.saturating_sub(Duration::from_millis(1))).await;
        routes.take(Zeroizing::new(b"rubbish".to_vec()));
        assert_eq!(folder.notices(), []);
        tokio::time::advance(Duration::from_millis(1)).await;
        routes.take(Zeroizing::new(b"rubbish".to_vec()));
        let line = Notice::Refused {
            why: Why::WrongLabel,
            version: None,
            left_out: 1000,
        };
        assert_eq!(folder.notices(), [line]);
        // The count starts again.
        tokio::time::advance(QUIET).await;
        routes.take(Zeroizing::new(b"rubbish".to_vec()));
        assert_eq!(folder.notices(), [refused(Why::WrongLabel, None)]);
        // Every one is counted.
        let mut text = String::new();
        registry.write_prometheus(&mut text).unwrap();
        assert!(text.contains("{refusal=\"WrongLabel\"} 1003\n"), "{text}");
    });
}

// Test 12.

/// Of version [`NOW`]: 20 names of 253 bytes and 8,192 rows.
fn largest() -> Zeroizing<Vec<u8>> {
    let domains: Vec<String> = (b'a'..b'a' + 20)
        .map(|first| {
            let mut name = String::from(char::from(first));
            // 253 bytes, the longest name.
            name.push_str(&"a".repeat(252));
            name
        })
        .collect();
    let domains: Vec<&str> = domains.iter().map(String::as_str).collect();
    let rows: Vec<Row> = (0..8192_u32)
        .map(|number| {
            let mut hmac_addr = [0; 32];
            hmac_addr[..4].copy_from_slice(&number.to_be_bytes());
            Row {
                hmac_addr,
                account: [0xa0; 16],
            }
        })
        .collect();
    let contents = Contents {
        version: NOW,
        expires_at: NOW + VALID_SECONDS,
        domains: &domains,
        rows: &rows,
        dir_key: &DIR_KEY,
        install_id: &INSTALL,
    };
    write(&contents, &signer()).unwrap()
}

#[test]
fn the_largest_directory_of_the_link_is_the_largest_of_the_reader_and_is_taken() {
    assert_eq!(inkfold_evp::LARGEST_DIRECTORY, BUDGET.bytes);
    let largest = largest();
    assert_eq!(largest.len(), BUDGET.bytes);
    let folder = Folder::new();
    folder.take(&largest);
    assert_eq!(folder.stored().as_deref(), Some(&largest[..]));
    // And read back as the one at hand.
    folder.take(&container(says(NOW - 1)));
    assert_eq!(
        folder.notices(),
        [
            Notice::Taken { version: NOW },
            refused(Why::Older, Some(NOW - 1))
        ]
    );
}

/// Cut at the largest length it would be that Directory, and `Same`: the longer file would lie there for good.
#[test]
fn a_stored_file_that_is_longer_than_any_directory_is_refused_and_not_cut() {
    let largest = largest();
    let folder = Folder::new();
    fs::write(folder.file(), [&largest[..], &[0]].concat()).unwrap();
    folder.take(&largest);
    assert_eq!(folder.notices(), [Notice::Taken { version: NOW }]);
    assert_eq!(folder.stored().as_deref(), Some(&largest[..]));
}
