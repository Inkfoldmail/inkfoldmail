use std::os::unix::fs::{MetadataExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use super::*;

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("t20r{}-{}", std::process::id(), NEXT.fetch_add(1, SeqCst));
        let dir = Self(std::env::temp_dir().join(name));
        fs::create_dir(&dir.0).unwrap();
        dir
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn sevens(buffer: &mut [u8]) -> bool {
    buffer.fill(7);
    true
}

fn none(_: &mut [u8]) -> bool {
    false
}

/// SCR-110, test 1: an error or an interrupt, a count one byte short, nothing, and a failure at the second piece.
#[test]
fn a_source_that_does_not_give_all_gives_none() {
    let mut buffer = [0; 600];
    assert!(!fill(&mut buffer, |_| None));
    assert!(!fill(&mut buffer, |piece| Some(piece.len() - 1)));
    assert!(!fill(&mut buffer, |_| Some(0)));
    let mut calls = 0;
    assert!(!fill(&mut buffer, |piece| {
        calls += 1;
        (calls != 2).then_some(piece.len())
    }));
    assert_eq!(calls, 2);
}

/// SCR-110, test 2.
#[test]
fn a_call_asks_for_at_most_256_bytes() {
    let mut asked = Vec::new();
    let mut source = |piece: &mut [u8]| {
        asked.push(piece.len());
        Some(piece.len())
    };
    assert!(fill(&mut [0; 257], &mut source));
    assert!(fill(&mut [], &mut source));
    assert_eq!(asked, [256, 1]);
}

/// SCR-110, test 3.
#[cfg(target_os = "linux")]
#[test]
fn two_draws_succeed_and_differ() {
    let (mut one, mut two) = ([0; 16], [0; 16]);
    assert!(random(&mut one) && random(&mut two));
    assert_ne!(one, two);
}

/// SCR-110, test 8.
#[cfg(not(target_os = "linux"))]
#[test]
fn off_linux_there_are_no_bytes() {
    let mut buffer = [0; 16];
    assert!(!random(&mut buffer));
    assert_eq!(buffer, [0; 16]);
}

/// Between 1 and 1.4 MB free the reserve has to go (deliverable 4).
#[test]
fn a_disk_is_short_of_room_below_16_mb() {
    assert!(short_of_room(Some(0)));
    assert!(short_of_room(Some(1_200_000)));
    assert!(short_of_room(Some(16 * 1024 * 1024 - 1)));
    assert!(!short_of_room(Some(16 * 1024 * 1024)));
    assert!(!short_of_room(None));
}

#[test]
fn the_reserve_is_written_once_and_again_if_its_length_is_another() {
    let dir = Dir::new();
    let reserve = dir.0.join("reserve");
    fs::write(dir.0.join("reserve.new"), "left by a kill").unwrap();
    assert!(keep(&dir.0, sevens));
    assert_eq!(fs::read(&reserve).unwrap(), vec![7; 16 * 1024 * 1024]);
    assert!(!dir.0.join("reserve.new").exists());
    // Of the right length: the source is not asked.
    let before = fs::metadata(&reserve).unwrap().ino();
    assert!(keep(&dir.0, none));
    assert_eq!(fs::metadata(&reserve).unwrap().ino(), before);
    fs::write(&reserve, "short").unwrap();
    assert!(keep(&dir.0, sevens));
    assert_eq!(fs::metadata(&reserve).unwrap().len(), LEN);
}

#[test]
fn a_write_that_fails_leaves_neither_name() {
    let dir = Dir::new();
    assert!(!keep(&dir.0, none));
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn delete_takes_the_reserve_and_nothing_else() {
    let dir = Dir::new();
    for name in ["reserve", "reserve.new", "reserve.old", "system.db"] {
        fs::write(dir.0.join(name), name).unwrap();
    }
    assert!(delete(&dir.0));
    assert!(!delete(&dir.0));
    let mut left: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["reserve.new", "reserve.old", "system.db"]);
}

/// A link, a directory and a socket, for both names: nothing is deleted or written.
#[test]
fn a_name_that_is_no_plain_file_stops_both_and_stays() {
    for name in ["reserve", "reserve.new"] {
        for kind in 0..3 {
            let dir = Dir::new();
            let target = dir.0.join("target");
            fs::write(&target, "kept").unwrap();
            let path = dir.0.join(name);
            let _socket = match kind {
                0 => {
                    symlink(&target, &path).unwrap();
                    None
                }
                1 => {
                    fs::create_dir(&path).unwrap();
                    None
                }
                _ => Some(UnixListener::bind(&path).unwrap()),
            };
            // The other name is a plain file, which stays too.
            let other = dir.0.join(if name == "reserve" {
                "reserve.new"
            } else {
                "reserve"
            });
            fs::write(&other, "other").unwrap();
            let before = fs::symlink_metadata(&path).unwrap().ino();
            assert!(not_plain(&dir.0), "{name} {kind}");
            assert!(!delete(&dir.0), "{name} {kind}");
            assert!(!keep(&dir.0, sevens), "{name} {kind}");
            assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), before);
            assert_eq!(fs::read(&target).unwrap(), b"kept");
            assert_eq!(fs::read(&other).unwrap(), b"other");
        }
    }
}

/// Set for the process that the test below starts and kills.
const CHILD: &str = "T20D_RESERVE";

/// Not a test of its own: it gives the reserve up, and stops where `T20D_AT` says.
#[test]
fn the_deleting_that_a_test_kills() {
    if let Some(dir) = std::env::var_os(CHILD) {
        delete(Path::new(&dir));
    }
}

#[test]
fn a_kill_around_the_deleting_leaves_a_reserve_that_can_be_written_again() {
    for at in ["reserve-delete", "reserve-deleted"] {
        let dir = Dir::new();
        assert!(keep(&dir.0, sevens));
        crate::start::tests::kill_at(
            "reserve::tests::the_deleting_that_a_test_kills",
            (CHILD, &dir.0),
            at,
        );
        assert_eq!(dir.0.join("reserve").exists(), at == "reserve-delete");
        assert!(keep(&dir.0, sevens));
        assert_eq!(fs::metadata(dir.0.join("reserve")).unwrap().len(), LEN);
    }
}
