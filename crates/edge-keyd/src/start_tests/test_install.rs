//! What the finished program of a test install does with its keys.

use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::thread;
use std::time::Duration;

use inkfold_evp::{SessionToKeyd, SignSeal};
use inkfold_signed::ed25519::SigningKey;
use inkfold_signed::seal::{self, SealKeys};

use super::*;
use crate::serve::tests::{Client, Reply};
use crate::socket::tests::{FROM_OUT, Load, caller, full_load, until};
use crate::socket::{EDGE_OUT, EDGE_SMTPD, EDGE_SPOOL};

const CUT: &str = "\"ERROR\" message=\"refusing to start: the keys on standard input are cut off\"";

/// Its first line in the log.
fn marker() -> String {
    format!("\"WARN\" message=\"{}\"", TEST_MARKER.unwrap())
}

/// The daemon of `host` when it serves. The dead sockets of the start before are gone then.
fn serving(host: &Host) -> Running {
    serving_with(host, &good_input())
}

fn serving_with(host: &Host, keys: &[u8]) -> Running {
    let sockets = directories().map(|path| path.join("socket"));
    let changed = |path: &PathBuf| {
        let found = fs::metadata(path).unwrap();
        (found.ctime(), found.ctime_nsec())
    };
    let dead = sockets.each_ref().map(changed);
    let mut daemon = host.start(&needed(), keys).daemon;
    until("the sockets", || {
        assert!(!daemon.has_ended(), "{}", daemon.log());
        sockets.iter().zip(dead).all(|(path, dead)| {
            // Between the old socket and the new one there is none.
            fs::metadata(path).is_ok_and(|new| {
                (new.ctime(), new.ctime_nsec()) != dead && new.mode() & 0o7777 == 0o666
            })
        })
    });
    daemon
}

/// A caller with this UID, and the group of the same number, finds this.
fn finds(id: u32, directory: &str, what: &str) {
    let output = caller(Path::new(RUN), (id, id), directory, what)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{id} {directory} {what}: {output:?}"
    );
}

/// Another UID in the group of `edge-spool` passes its directory and finds nothing.
fn another_uid_finds_nothing_on_the_link() {
    let ids = (47_103, EDGE_SPOOL);
    let output = caller(Path::new(RUN), ids, "keyd-spool", "nothing")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

/// Sends a signal by its name.
fn send(signal: &str, daemon: &Running) {
    let kill = format!("kill -{signal} {}", daemon.child.id());
    let sent = Command::new("sh").args(["-c", &kill]).status().unwrap();
    assert!(sent.success());
}

/// How often the lines of the audit count this kind.
fn counted(daemon: &Running, kind: &str) -> u64 {
    let start = format!("\"INFO\" message=\"audit\" {kind} count=\"");
    let count = |line: &String| -> Option<u64> {
        let count = line.strip_prefix(&start)?.strip_suffix('"')?;
        Some(count.parse().unwrap())
    };
    lines(&daemon.log()).iter().filter_map(count).sum()
}

#[test]
#[ignore = "needs root and Linux"]
fn inv_2_a_test_install_signs_for_each_role_and_starts_again_after_a_kill() {
    let host = Host::new();
    let mut daemon = serving(&host);
    let first = lines(&daemon.log());
    assert_eq!(first[0], marker(), "{first:?}");
    assert!(is_landlock(&first[1]), "{first:?}");
    assert_eq!(fs::read(mark_path()).unwrap()[..8], 7_u64.to_be_bytes());

    finds(EDGE_SMTPD, "keyd-smtpd", "a handshake");
    finds(EDGE_OUT, "keyd-out", "a signature");
    // The request of another role, the directory of another role, and a socket that serves nobody.
    finds(EDGE_OUT, "keyd-out", "a refusal");
    finds(EDGE_OUT, "keyd-smtpd", "a wall");
    finds(EDGE_SPOOL, "keyd-spool", "a signature of the test install");
    another_uid_finds_nothing_on_the_link();
    for (kind, count) in [
        (
            "role=\"EdgeSmtpd\" operation=\"SignTls\" outcome=\"Signed\"",
            1,
        ),
        (
            "role=\"EdgeOut\" operation=\"SignDkim\" outcome=\"Signed\"",
            1,
        ),
        (
            "role=\"EdgeOut\" operation=\"SignTls\" outcome=\"NotAllowed\"",
            1,
        ),
        (
            "role=\"EdgeSpool\" operation=\"SignLink\" outcome=\"Signed\"",
            1,
        ),
        (
            "uid=\"47103\" operation=\"none\" outcome=\"UnknownCaller\"",
            2,
        ),
    ] {
        until(kind, || counted(&daemon, kind) >= count);
        assert_eq!(counted(&daemon, kind), count, "{kind}");
    }

    // A second one ends at the locks on the directories, and the first goes on.
    let mut second = host.start(&needed(), &good_input()).daemon;
    assert_eq!(second.end(), Some(1));
    let held = "\"ERROR\" message=\"the directory of the socket is held by another process\" directory=\"keyd-smtpd\"";
    assert_eq!(lines(&second.log()).last().unwrap(), held);
    finds(EDGE_SMTPD, "keyd-smtpd", "a signature");
    assert!(!daemon.has_ended());

    println!("{}", daemon.log());
    send("KILL", &daemon);
    assert_eq!(daemon.end(), None);
    let mut again = serving(&host);
    finds(EDGE_SMTPD, "keyd-smtpd", "a handshake");
    finds(EDGE_OUT, "keyd-out", "a signature");
    finds(EDGE_SPOOL, "keyd-spool", "a signature of the test install");
    // Nobody catches it, so the end is that of a crash and no success.
    send("TERM", &again);
    assert_eq!(again.end(), None);
    assert_eq!(again.child.wait().unwrap().signal(), Some(15));

    // The seed of the link's key is text, so that it is found.
    for log in [daemon.log(), second.log(), again.log()] {
        assert!(!log.contains("T13d1-plant"), "{log}");
        assert!(!log.to_lowercase().contains(&hex(&LINK_SEED[..8])), "{log}");
    }
}

/// The read has no time limit (ruled by the CTO, 2026-12-30): a caller that does not close standard input sees the first
/// two lines, no socket, and a process that waits.
#[test]
#[ignore = "needs root and Linux"]
fn a_standard_input_that_is_not_closed_holds_the_start_up() {
    let host = Host::new();
    let (dead, _) = host_state();
    let keys = good_input();
    let mut started = host.start(&needed(), &keys[..keys.len() - 1]);
    until("the first two lines", || {
        lines(&started.daemon.log()).len() == 2
    });
    thread::sleep(Duration::from_secs(3));
    assert!(!started.daemon.has_ended(), "{}", started.daemon.log());
    let waiting = lines(&started.daemon.log());
    assert_eq!(waiting.len(), 2, "{waiting:?}");
    assert_eq!(waiting[0], marker());
    assert!(is_landlock(&waiting[1]), "{waiting:?}");

    // The dead sockets are there still. Only the mark is another one, since step 2.
    assert_eq!(host_state().0, dead);
    drop(started.writer);
    assert_eq!(started.daemon.end(), Some(1));
    assert_eq!(lines(&started.daemon.log())[2..], [CUT]);
    assert_eq!(host_state().0, dead);
}

/// A configuration whose `edge.seal_keys` has the public halves of these seeds, one for each epoch from 7 on.
fn write_seal_keys(seeds: &[[u8; 32]]) {
    let entry = |(epoch, seed)| {
        let public = hex(&SigningKey::from_seed(seed).public_half());
        format!("[[edge.seal_keys]]\nepoch = {epoch}\nkey = \"{public}\"\n")
    };
    let seal_keys: String = (7..).zip(seeds).map(entry).collect();
    write_file(
        "config",
        &config(install_id(TEST_INSTALL), SEALED_DOMAINS, &seal_keys),
    );
}

/// The keys of [`good_input`] with a seed behind the link's.
fn input_with_seed(seed: &[u8; 32]) -> Vec<u8> {
    let mut items = keys(SEALED_DOMAINS);
    items.insert(2, seed.to_vec());
    input(&items)
}

/// The finished program, which has to refuse with this line and make no socket.
fn refuses_to_serve(host: &Host, keys: &[u8], line: &str) -> String {
    let (dead, _) = host_state();
    let mut daemon = host.start(&needed(), keys).daemon;
    assert_eq!(daemon.end(), Some(1), "{}", daemon.log());
    let line = format!("\"ERROR\" message=\"{line}\"");
    assert_eq!(lines(&daemon.log())[2..], [line]);
    assert_eq!(host_state().0, dead);
    daemon.log()
}

/// Without the seed an install with `edge.seal_keys` has one item too few.
#[test]
#[ignore = "needs root and Linux"]
fn a_configuration_with_seal_keys_does_not_start() {
    let host = Host::new();
    let public = hex(&SigningKey::from_seed(&[5; 32]).public_half());
    let seal_keys = format!("[[edge.seal_keys]]\nepoch = 1\nkey = \"{public}\"\n");
    let file = config(install_id(TEST_INSTALL), DOMAINS, &seal_keys);
    write_file("config", &file);
    let line = "refusing to start: not as many keys on standard input as the configuration needs";
    refuses_to_serve(&host, &good_input(), line);
}

/// Set for the process of `edge-smtpd` that the next test starts.
const SEAL_CALLER: &str = "T13C2_SEAL_CALLER";

/// The seed of SCR-089's example, as the only entry and behind an older one. The seal is asked for by a process of
/// `edge-smtpd`, which is this test once more, with the epoch of the last entry.
#[test]
#[ignore = "needs root and Linux"]
fn a_test_install_gives_a_seal_that_checks_for_this_install() {
    const DIGEST: [u8; 32] = [9; 32];
    let seed = [5; 32];
    if let Ok(epoch) = env::var(SEAL_CALLER) {
        let seal_epoch = epoch.parse().unwrap();
        let mut client = Client::connect(&Path::new(RUN).join("keyd-smtpd/socket"));
        let mut request = Vec::new();
        let frame = SignSeal {
            seal_epoch,
            digest: DIGEST,
        };
        SessionToKeyd::SignSeal(frame).write(&mut request).unwrap();
        client.send(&request);
        let Reply::Seal(signature) = client.reply() else {
            panic!("no seal");
        };
        let public = SigningKey::from_seed(&seed).public_half();
        let keys = SealKeys::new(&[(seal_epoch, public)]).ok().unwrap();
        let install = install_id(TEST_INSTALL);
        seal::check(&keys, &install, seal_epoch, &DIGEST, &signature).unwrap();
        return;
    }
    let name =
        "start_tests::test_install::a_test_install_gives_a_seal_that_checks_for_this_install";
    // The epochs that `write_seal_keys` gives: the last of one entry is 7, of two is 8.
    for (seeds, epoch) in [(&[seed][..], "7"), (&[[4; 32], seed][..], "8")] {
        let host = Host::new();
        write_seal_keys(seeds);
        let mut daemon = serving_with(&host, &input_with_seed(&seed));
        let output = Command::new(env::current_exe().unwrap())
            .args([name, "--exact", "--ignored", "--nocapture"])
            .env(SEAL_CALLER, epoch)
            .uid(EDGE_SMTPD)
            .gid(EDGE_SMTPD)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?} {}", daemon.log());
        assert!(!daemon.has_ended());
    }
}

#[test]
#[ignore = "needs root and Linux"]
fn inv_2_a_seal_key_that_is_not_the_last_entry_does_not_start() {
    let host = Host::new();
    let older = *b"T13c2-planted-marker-of-old-seal";
    let stranger = *b"T13c2-planted-marker-of-stranger";
    write_seal_keys(&[older, [6; 32]]);
    let line = "refusing to start: the seal key is not that of the last entry in edge.seal_keys";
    for seed in [older, stranger] {
        let log = refuses_to_serve(&host, &input_with_seed(&seed), line);
        assert!(!log.contains("T13c2-plant"), "{log}");
        assert!(!log.to_lowercase().contains(&hex(&seed[..8])), "{log}");
    }
}

/// Lines of `/proc/<pid>/status`, all from one look.
fn status<const N: usize>(daemon: &Running, names: [&str; N]) -> [String; N] {
    let status = fs::read_to_string(format!("/proc/{}/status", daemon.child.id())).unwrap();
    names.map(|name| {
        let line = status.lines().find(|line| line.starts_with(name)).unwrap();
        line.split_whitespace().nth(1).unwrap().to_owned()
    })
}

fn kib<const N: usize>(daemon: &Running, names: [&str; N]) -> [u64; N] {
    status(daemon, names).map(|kib| kib.parse().unwrap())
}

/// `VmLck` and `VmSize` when both have stood still for a moment and `VmSize` is at least `enough`.
fn at_rest(daemon: &Running, enough: u64) -> [u64; 2] {
    let look = || kib(daemon, ["VmLck:", "VmSize:"]);
    let mut last = look();
    until("a rest", || {
        thread::sleep(Duration::from_millis(200));
        let before = std::mem::replace(&mut last, look());
        before == last && last[1] >= enough
    });
    last
}

/// SCR-058, tests 1 and 5, on the finished program.
#[test]
#[ignore = "needs root and Linux"]
fn inv_1_the_program_is_locked_and_confined_and_a_full_load_stays_inside_the_limit() {
    let host = Host::new();
    let daemon = serving(&host);
    let proc = PathBuf::from(format!("/proc/{}", daemon.child.id()));
    let limits = fs::read_to_string(proc.join("limits")).unwrap();
    let core = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .unwrap();
    let core: Vec<_> = core.split_whitespace().take(2).collect();
    assert_eq!(core, ["0", "0"]);
    // The files of a process that is not dumpable belong to root.
    assert_eq!(fs::metadata(proc.join("status")).unwrap().uid(), 0);
    assert_eq!(status(&daemon, ["Uid:"]), [EDGE_KEYD.to_string()]);
    assert_eq!(status(&daemon, ["Seccomp:", "NoNewPrivs:"]), ["2", "1"]);

    let rest = at_rest(&daemon, 0);
    assert!(rest[0] > 0 && rest[1] - rest[0] < 1024, "{rest:?}");
    // Each request of `edge-out` that is held has a buffer of 64 KiB.
    let held = rest[1] + u64::try_from(FROM_OUT).unwrap() * 64;
    let mut load = full_load(Path::new(RUN));
    for _ in 0..3 {
        for caller in &mut load {
            caller.has("held");
        }
        let under_load = at_rest(&daemon, held);
        println!("VmLck and VmSize in KiB: {rest:?}, under load {under_load:?}");
        assert_eq!(under_load[0] - rest[0], under_load[1] - rest[1]);
        load.iter_mut().for_each(Load::go_on);
        for caller in &mut load {
            caller.has("answered");
        }
        load.iter_mut().for_each(Load::go_on);
    }
    load.into_iter().for_each(Load::ends_well);
    let [peak, resident] = kib(&daemon, ["VmPeak:", "VmHWM:"]);
    println!(
        "in KiB: VmPeak {peak}, VmHWM {resident}, allowed {}",
        NEEDED / 1024
    );
    assert!(peak <= NEEDED / 1024);

    // 300, 64 and 2 requests, three times.
    for (kind, count) in [
        (
            "role=\"EdgeSmtpd\" operation=\"SignTls\" outcome=\"Signed\"",
            900,
        ),
        (
            "role=\"EdgeOut\" operation=\"SignDkim\" outcome=\"Signed\"",
            192,
        ),
        (
            "role=\"EdgeSpool\" operation=\"SignLink\" outcome=\"Signed\"",
            6,
        ),
    ] {
        until(kind, || counted(&daemon, kind) >= count);
        assert_eq!(counted(&daemon, kind), count, "{kind}");
    }
    // One line a second and kind, and not one for each entry.
    let audits = lines(&daemon.log());
    let audits = audits.iter().filter(|line| line.contains("\"audit\""));
    assert!(audits.count() < 100, "{}", daemon.log());
}

/// SCR-058, test 2, and the signal with which the filter ends a process. Another program shows whether this host writes
/// core files at all.
#[test]
#[ignore = "needs root and Linux"]
fn inv_1_the_program_leaves_no_core() {
    let host = Host::new();
    for (signal, number) in [("ABRT", 6), ("SYS", 31)] {
        let ends = |mut process: Running| {
            send(signal, &process);
            assert_eq!(process.end(), None);
            let status = process.child.wait().unwrap();
            assert_eq!(status.signal(), Some(number));
            status.core_dumped()
        };
        let mut sleeper = Command::new("sleep");
        sleeper.arg("60");
        let mut command = in_shell("ulimit -c unlimited", &sleeper);
        command.uid(EDGE_KEYD).gid(EDGE_KEYD);
        let other = host.logs.spawn(command);
        until("sleep", || {
            fs::read_to_string(format!("/proc/{}/comm", other.child.id())).unwrap() == "sleep\n"
        });
        println!("{signal}: another program leaves a core: {}", ends(other));
        assert!(!ends(serving(&host)), "{signal}");
    }
}
