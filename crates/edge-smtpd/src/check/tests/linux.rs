//! Card T12c4c, tests 13 and 15. Both are run alone, so that each has a process of its own.

use std::path::PathBuf;
use std::process::Command;
use std::{env, fs, thread};

use rustix::process::{Resource, Rlimit, geteuid, setrlimit};

use super::*;
use crate::handover::Spool;
use crate::memory;

/// Whether the probe is refused above the limit on locked memory. It prints what it finds and asserts only that the
/// call returns. Not as root, which no limit holds.
#[test]
#[ignore = "needs a user that is not root, and a limit on locked memory of memory::NEEDED"]
fn a_reservation_above_the_limit_on_locked_memory() {
    assert!(!geteuid().is_root(), "root is not held to the limit");
    let limit = Rlimit {
        current: Some(memory::NEEDED),
        maximum: Some(memory::NEEDED),
    };
    setrlimit(Resource::Memlock, limit).expect("the hard limit is below memory::NEEDED");
    memory::lock().unwrap();
    assert!(probe(1));
    let given = probe(2 * memory::NEEDED);
    let what = if given { "given" } else { "refused" };
    println!("a reservation above the limit on locked memory is {what}");
}

/// The largest message that is taken.
const LENGTH: usize = 52_428_800;
/// The child of the measurement: which message, and where the stand-in spool of its parent is.
const CASE: &str = "T12C4C_CASE";
const SOCKET: &str = "T12C4C_SOCKET";
const UID: &str = "T12C4C_UID";

/// Deliverable 13 (SCR-107, "Measurements owed"). One process for each message, and the stand-in spool stays in this
/// one, so that its copies of the ciphertext are not in the peak.
#[test]
#[ignore = "a measurement: run alone, optimised, with --nocapture"]
fn the_measurement() {
    if let Ok(case) = env::var(CASE) {
        return measure(&case);
    }
    let (sent, place) = std::sync::mpsc::channel();
    thread::spawn(move || {
        real_without_end(async move {
            let spool = Spool0::honest();
            let path = spool.place.path();
            let uid = spool.place.spool(&path).uid;
            sent.send((path, uid)).unwrap();
            std::future::pending::<()>().await;
        });
    });
    let (path, uid) = place.recv().unwrap();
    for case in ["ordinary", "header-names", "delimiter-lines"] {
        let status = Command::new(env::current_exe().unwrap())
            .args(["--ignored", "--exact", "--nocapture"])
            .arg("check::tests::linux::the_measurement")
            .env(CASE, case)
            .env(SOCKET, &path)
            .env(UID, uid.to_string())
            .status()
            .unwrap();
        assert!(status.success(), "{case}");
    }
}

fn real_without_end(work: impl Future<Output = ()>) {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_all().build().unwrap().block_on(work);
}

fn kilobytes(name: &str) -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find_map(|line| line.strip_prefix(name));
    let value = line.unwrap().trim_start_matches(':').trim();
    value.trim_end_matches(" kB").parse().unwrap()
}

fn measure(case: &str) {
    let message = match case {
        "ordinary" => ordinary(),
        "header-names" => header_names(),
        _ => delimiter_lines(),
    };
    assert_eq!(message.len(), LENGTH);
    let path = PathBuf::from(env::var_os(SOCKET).unwrap());
    let uid = env::var(UID).unwrap().parse().unwrap();
    real_without_end(async move {
        let budgets = Budgets::new(0);
        let spool = Spool { path: &path, uid };
        let mut staged = stage(spool, &budgets, &message).await.unwrap();
        drop(message);

        // The peak from here on.
        fs::write("/proc/self/clear_refs", "5").unwrap();
        let before = kilobytes("VmRSS");
        let none = Authentication::NotChecked;
        let slot = CheckSlot::new();
        let checked = check(&slot, &mut staged, &none, no_points, Instant::now()).await;
        let peak = kilobytes("VmHWM");
        println!("{case}: {checked:?}; resident before the check {before} kB, peak {peak} kB");

        // Each step apart, on a second read.
        let start = Instant::now();
        let mut bytes = buffer(LENGTH).unwrap();
        read_whole(&mut staged, &mut bytes, LENGTH).await.unwrap();
        let read = start.elapsed();

        let start = Instant::now();
        let hash = Sha256::digest(&*bytes);
        let hashed = start.elapsed();
        std::hint::black_box(hash);

        let limits = Limits {
            message_bytes: LENGTH,
            ..Limits::default()
        };
        let mut budget = Budget::for_limits(&limits);
        let start = Instant::now();
        let structure = guard(&bytes, &limits, &mut budget);
        let guarded = start.elapsed();
        let Ok(structure) = structure else {
            println!("{case}: read {read:?}, hash {hashed:?}, guard {guarded:?}, refused");
            return;
        };

        let start = Instant::now();
        let classified = classify(
            &none,
            &structure,
            &[],
            no_points,
            classifier_budget(&limits),
            &[JunkThreshold::DEFAULT],
        );
        let classify = start.elapsed();
        std::hint::black_box(classified);
        println!(
            "{case}: read {read:?}, hash {hashed:?}, guard {guarded:?}, classifier {classify:?}, {} parts",
            structure.parts
        );
    });
}

/// A short text and one attachment.
fn ordinary() -> Vec<u8> {
    let mut message = b"From: a@example.org\r\nTo: b@example.com\r\nSubject: x\r\n\
        Content-Type: multipart/mixed; boundary=b\r\n\r\n\
        --b\r\nContent-Type: text/plain\r\n\r\nhello\r\n\
        --b\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        .to_vec();
    let end = b"\r\n--b--\r\n";
    let line = [&b"QUJD".repeat(19)[..], b"\r\n"].concat();
    while message.len() + line.len() + end.len() <= LENGTH {
        message.extend_from_slice(&line);
    }
    message.resize(LENGTH - end.len(), b'A');
    message.extend_from_slice(end);
    message
}

/// Field names of bytes that are not UTF-8 (after `limits.rs` of the guard): each becomes three in the library.
fn header_names() -> Vec<u8> {
    let field = [&[0xff; 4_000][..], b": x\r\n"].concat();
    let mut message = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n".to_vec();
    for _ in 0..13 {
        message.extend_from_slice(b"--b\r\n");
        message.extend(field.repeat(999));
        message.extend_from_slice(b"\r\nx\r\n");
    }
    let end = b"\r\n--b--\r\n";
    message.extend_from_slice(b"--b\r\n\r\n");
    message.resize(LENGTH - end.len(), b'a');
    message.extend_from_slice(end);
    message
}

/// Ten open multiparts, then lines of `--` (after `messages.rs` of the guard).
fn delimiter_lines() -> Vec<u8> {
    let mut message = Vec::new();
    for level in 0..10 {
        let open =
            format!("Content-Type: multipart/mixed; boundary=b{level}x\r\n\r\n--b{level}x\r\n");
        message.extend_from_slice(open.as_bytes());
    }
    message.extend_from_slice(b"\r\n");
    while message.len() < LENGTH {
        message.extend_from_slice(b"--\n");
    }
    message.truncate(LENGTH);
    message
}
