//! SCR-059, S2 to S4. What needs a second process is in `answers/tests/process.rs`. The rights of real users need root
//! and are not tested here.

use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use super::*;

/// The UIDs and GIDs of the vault, ruled on 2026-12-29. No test runs under them.
const VAULT_CORE: u32 = 47_201;
const VAULT_AUTH: u32 = 47_202;

/// `d`, the directory of the socket, with a socket in it that nobody serves any more.
struct Place(PathBuf);

impl Place {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = loop {
            let number = NEXT.fetch_add(1, SeqCst);
            let name = format!("t22d3s-{}-{number}", std::process::id());
            let root = std::env::temp_dir().join(name);
            // A process with the same id may have been killed and have left it.
            if fs::create_dir(&root).is_ok() {
                break root;
            }
        };
        let place = Self(root);
        make_directory(&place.directory());
        place.leave_a_socket();
        place
    }

    fn directory(&self) -> PathBuf {
        self.0.join("d")
    }

    fn socket(&self) -> PathBuf {
        self.0.join("d/socket")
    }

    fn leave_a_socket(&self) {
        drop(UnixListener::bind(self.socket()).unwrap());
    }

    fn lock(&self, directory: &Path) -> Result<Held, Refused> {
        let made = fs::metadata(&self.0).unwrap();
        try_lock(directory, made.uid(), made.gid())
    }

    fn open(&self) -> Result<(UnixListener, File), Refused> {
        self.lock(&self.directory())?.try_bind()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn make_directory(path: &Path) {
    fs::create_dir(path).unwrap();
    set_mode(path, 0o710);
}

/// The system may drop a bit without an error, and then a test would test nothing.
fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    assert_eq!(fs::metadata(path).unwrap().mode() & 0o7777, mode);
}

/// What a start that fails must not change: which file it is, its mode with its type, owner and group.
fn state(path: &Path) -> (u64, u32, u32, u32) {
    let found = fs::symlink_metadata(path).unwrap();
    (found.ino(), found.mode(), found.uid(), found.gid())
}

#[test]
fn a_dead_socket_is_replaced_and_the_new_one_answers() {
    let place = Place::new();
    assert!(UnixStream::connect(place.socket()).is_err());
    let (_socket, _lock) = place.open().unwrap();
    UnixStream::connect(place.socket()).unwrap();
    assert_eq!(state(&place.socket()).1 & 0o7777, 0o666);
}

#[test]
fn a_directory_with_another_mode_is_refused_and_not_repaired() {
    let place = Place::new();
    // The last three differ from 0710 only in the bits above the nine.
    for mode in [0o750, 0o711, 0o730, 0o700, 0o770, 0o1710, 0o2710, 0o4710] {
        set_mode(&place.directory(), mode);
        let before = (state(&place.directory()), state(&place.socket()));
        assert!(
            matches!(place.open(), Err(Refused::BadDirectory)),
            "{mode:o}"
        );
        let after = (state(&place.directory()), state(&place.socket()));
        assert_eq!(after, before, "{mode:o}");
    }
    set_mode(&place.directory(), 0o710);
    place.open().unwrap();
}

#[test]
fn a_directory_of_another_owner_or_group_is_refused() {
    let place = Place::new();
    let made = fs::metadata(place.directory()).unwrap();
    let (uid, gid) = (made.uid(), made.gid());
    for (owner, group) in [(VAULT_AUTH, gid), (uid, VAULT_CORE)] {
        let refused = try_lock(&place.directory(), owner, group);
        assert!(matches!(refused, Err(Refused::BadDirectory)));
    }
}

#[test]
fn a_directory_that_is_missing_a_file_or_a_link_is_refused() {
    let place = Place::new();
    let missing = place.0.join("missing");
    let refused = place.lock(&missing);
    assert!(matches!(refused, Err(Refused::Io(error)) if error.kind() == ErrorKind::NotFound));
    assert!(!missing.exists());

    let file = place.0.join("file");
    fs::write(&file, "").unwrap();
    set_mode(&file, 0o710);
    assert!(matches!(place.lock(&file), Err(Refused::BadDirectory)));

    let link = place.0.join("link");
    symlink(place.directory(), &link).unwrap();
    for end in ["", "/", "/."] {
        let mut path = link.clone().into_os_string();
        path.push(end);
        let refused = place.lock(Path::new(&path));
        assert!(matches!(refused, Err(Refused::BadDirectory)), "{end:?}");
    }
}

#[test]
fn a_directory_is_locked_for_one_and_a_lock_that_is_not_given_fails_the_start() {
    let place = Place::new();
    let before = state(&place.socket());
    let held = place.lock(&place.directory()).unwrap();
    assert!(matches!(place.open(), Err(Refused::Held)));
    assert_eq!(state(&place.socket()), before);
    drop(held);
    place.open().unwrap();

    // Any other reason, which no test can make the system give.
    let refused = Refused::from(TryLockError::Error(io::Error::from_raw_os_error(45)));
    assert_eq!(refused.log().raw_os_error(), Some(45));
}

/// Else two daemons could each hold a lock and one of them would be deaf.
#[test]
fn a_directory_that_is_exchanged_after_the_lock_is_refused() {
    let place = Place::new();
    let held = place.lock(&place.directory()).unwrap();
    fs::rename(place.directory(), place.0.join("old")).unwrap();
    make_directory(&place.directory());
    place.leave_a_socket();
    let before = state(&place.socket());
    assert!(matches!(held.try_bind(), Err(Refused::BadDirectory)));
    assert_eq!(state(&place.socket()), before);
}

#[test]
fn what_is_no_socket_is_kept_and_fails_the_start() {
    let place = Place::new();
    let live = place.0.join("live");
    let _listener = UnixListener::bind(&live).unwrap();
    let path = place.socket();
    let cases: [(&str, &dyn Fn()); 4] = [
        ("a file", &|| fs::write(&path, "kept").unwrap()),
        ("a link to a live socket", &|| {
            symlink(&live, &path).unwrap();
        }),
        ("a link to nothing", &|| symlink("nothing", &path).unwrap()),
        ("a directory", &|| fs::create_dir(&path).unwrap()),
    ];
    for (what, make) in cases {
        fs::remove_file(&path).unwrap();
        make();
        let before = state(&path);
        assert!(matches!(place.open(), Err(Refused::NoSocket)), "{what}");
        assert_eq!(state(&path), before, "{what}");
    }
}

/// Before anything is removed. 104 bytes are the least that a system allows here.
#[test]
fn a_path_that_is_too_long_fails_the_start_and_changes_nothing() {
    let place = Place::new();
    let long = place.0.join("d".repeat(110));
    fs::rename(place.directory(), &long).unwrap();
    let before = state(&long.join("socket"));
    let refused = place.lock(&long).unwrap().try_bind();
    assert!(matches!(refused, Err(Refused::PathTooLong)));
    assert_eq!(state(&long.join("socket")), before);
}
