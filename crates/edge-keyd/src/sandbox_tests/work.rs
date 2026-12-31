//! Tests 3 and 4: the real work, confined.

use std::os::unix::process::CommandExt;
use std::sync::Arc;
use std::time::Duration;

use inkfold_evp::{KeydToOut, SessionToKeyd, SignSeal};

use super::*;
use crate::dkim::Domains;
use crate::dkim::tests::{DOMAIN, example_domain};
use crate::frames::IpcFrames;
use crate::key::tests::{P256, signed_bytes};
use crate::memory;
use crate::serve::tests::{
    Client, HASH, Reply, SCHEME, dkim_example, largest_dkim, link_frame, link_key, read_answer,
    runtime, seal_key, serve_all, settings, signs_link,
};
use crate::serve::{Audit, AuditFailed, Daemon, Entry};
use crate::socket::tests::{FROM_OUT, FROM_SMTPD, FROM_SPOOL, Load, in_shell};
use crate::socket::{EDGE_KEYD, EDGE_OUT, EDGE_SMTPD, EDGE_SPOOL, bind};

/// Owner and groups of the directories, then the UIDs of `edge-smtpd`, `edge-out` and `edge-spool`.
const IDS: &str = "T28B_IDS";
/// The daemon locks its memory first.
const LOCKS: &str = "T28B_LOCKS";
/// The daemon gives the link one signature in a window.
const ONE_LINK: &str = "T13F_ONE_LINK";

struct NoAudit;

impl Audit for NoAudit {
    fn record(&self, _: Entry) -> impl Future<Output = Result<(), AuditFailed>> + Send {
        std::future::ready(Ok(()))
    }
}

/// In the order of SCR-074: the memory, the sandbox, the log, the keys, the sockets. So all that the libraries do only
/// once is done under the filter.
pub fn daemon(root: &Path) {
    if env::var_os(LOCKS).is_some() {
        memory::lock().unwrap();
        // `sandbox::confine` reads this. It can, although the process is not dumpable now.
        fs::read_to_string("/proc/self/status").unwrap();
    }
    let abi = confine(root);
    inkfold_obs::log_to_stderr("edge-keyd").unwrap();
    if let Some(abi) = abi {
        abi.log();
    }
    let ids = env::var(IDS).unwrap();
    let ids: Vec<u32> = ids.split(' ').map(|id| id.parse().unwrap()).collect();
    let mut settings = settings(ids[4]);
    settings.edge_out.uid = ids[5];
    settings.edge_smtpd.connections = FROM_SMTPD;
    settings.edge_out.connections = FROM_OUT;
    settings.edge_spool.uid = ids[6];
    settings.edge_spool.connections = FROM_SPOOL;
    if env::var_os(ONE_LINK).is_some() {
        settings.sign_link_requests = 1;
    }
    // As many domains as a configuration may have (card T13d1).
    let domains = (0..7).map(|number| match number {
        0 => example_domain(DOMAIN),
        _ => example_domain(&format!("d{number}.example")),
    });
    let domains = Domains::new(domains.collect()).unwrap();
    let key = P256.load(7);
    let daemon = Daemon::new(
        settings,
        key,
        link_key(),
        seal_key(),
        domains,
        IpcFrames,
        NoAudit,
    )
    .unwrap();
    let daemon = Arc::new(daemon);
    let mut places = PLACES;
    for (place, group) in places.iter_mut().zip(&ids[1..4]) {
        place.group = *group;
    }
    let Some(sockets) = bind(&run(root), ids[0], &places) else {
        assert!(inkfold_obs::log_written_within(Duration::from_secs(60)));
        std::process::exit(1);
    };
    runtime().block_on(async {
        serve_all(sockets, &daemon).join_next().await;
    });
}

// The test's side.

/// The role of the test's own UID.
#[derive(Clone, Copy, PartialEq, Eq)]
#[expect(clippy::enum_variant_names, reason = "the names of the roles")]
enum Mine {
    EdgeSmtpd,
    EdgeOut,
    EdgeSpool,
}

fn command(place: &Place, mine: Mine) -> Command {
    let (uid, gid) = place.ids();
    let (smtpd, out, spool) = match mine {
        Mine::EdgeSmtpd => (uid, uid + 1, uid + 2),
        Mine::EdgeOut => (uid + 1, uid, uid + 2),
        Mine::EdgeSpool => (uid + 1, uid + 2, uid),
    };
    let mut command = place.program("the daemon");
    let ids = format!("{uid} {gid} {gid} {gid} {smtpd} {out} {spool}");
    command.env(IDS, ids).stdout(Stdio::null());
    command
}

fn until_it_listens(place: &Place, daemon: &mut Running) {
    until("the mode of the last socket", || {
        still_runs(daemon);
        // `bind` makes the third one last.
        let last = fs::metadata(&place.sockets()[2]);
        last.is_ok_and(|last| last.mode() & 0o7777 == 0o666)
    });
}

fn start(place: &Place, mine: Mine) -> Running {
    // A dead socket would be taken for the new one.
    for socket in place.sockets() {
        fs::remove_file(socket).ok();
    }
    let mut daemon = place.0.spawn(command(place, mine));
    until_it_listens(place, &mut daemon);
    daemon
}

/// A signature for TLS that is the right one.
fn signs_tls(client: &mut Client) {
    let Reply::Signature(signature) = client.ask(SCHEME, &HASH) else {
        panic!("no signature");
    };
    assert!(P256.verifies(7, &signed_bytes(&HASH), &signature));
}

/// The two DKIM fields, and no refusal, which has 6 bytes.
fn signs_dkim(client: &mut Client, request: &[u8]) {
    client.send(request);
    let answer = read_answer(&mut client.0, KeydToOut::LARGEST_FRAME);
    assert!(answer.unwrap().unwrap().len() > 1000);
}

#[test]
fn a_confined_daemon_signs_for_tls_and_seals() {
    let place = Place::new();
    let mut daemon = start(&place, Mine::EdgeSmtpd);
    let [smtpd, out, spool] = place.sockets();
    let mut client = Client::connect(&smtpd);
    signs_tls(&mut client);
    let mut seal = Vec::new();
    // The epoch of `settings`.
    let request = SignSeal {
        seal_epoch: 5,
        digest: HASH,
    };
    SessionToKeyd::SignSeal(request).write(&mut seal).unwrap();
    client.send(&seal);
    assert!(matches!(client.reply(), Reply::Seal(_)));

    // Many callers at once, and each kind of refusal: it writes to the log.
    let mut many: Vec<_> = (0..100).map(|_| Client::connect(&smtpd)).collect();
    many.iter_mut().for_each(signs_tls);
    assert!(matches!(client.ask(0, &HASH), Reply::Refused(3)));
    client.send(&[0xff; 64]);
    assert_eq!(client.reply(), Reply::Closed);
    for path in [&out, &spool] {
        assert_eq!(Client::connect(path).reply(), Reply::Closed);
    }
    // Longer than the rest between two rounds of entries for refused connections.
    thread::sleep(Duration::from_millis(1500));
    signs_tls(&mut Client::connect(&smtpd));
    still_runs(&mut daemon);

    // The first line is that of the version.
    let log = daemon.log();
    let first = log.lines().next().unwrap();
    assert!(first.contains(&format!("abi=\"{}\"", abi())), "{log}");
    assert!(first.contains("message=\"landlock "), "{log}");
    assert!(log.contains("message=\"refused\""), "{log}");
}

#[test]
fn a_confined_daemon_signs_for_dkim() {
    let place = Place::new();
    let mut daemon = start(&place, Mine::EdgeOut);
    let mut client = Client::connect(&place.sockets()[1]);
    signs_dkim(&mut client, &dkim_example());
    signs_dkim(&mut client, &largest_dkim());
    still_runs(&mut daemon);
}

/// The trace of card T13f is taken here (`T28B_TRACE=1`).
#[test]
fn a_confined_daemon_signs_for_the_link() {
    let place = Place::new();
    let mut daemon = start(&place, Mine::EdgeSpool);
    let mut client = Client::connect(&place.sockets()[2]);
    assert!(signs_link(&mut client, &[11; 32]));
    assert!(signs_link(&mut client, &[11; 32]));
    still_runs(&mut daemon);
}

#[test]
fn a_confined_daemon_refuses_the_link_over_the_limit() {
    let place = Place::new();
    let mut wanted = command(&place, Mine::EdgeSpool);
    wanted.env(ONE_LINK, "");
    let mut daemon = place.0.spawn(wanted);
    until_it_listens(&place, &mut daemon);
    let mut client = Client::connect(&place.sockets()[2]);
    assert!(signs_link(&mut client, &[11; 32]));
    client.send(&link_frame(&HASH));
    assert_eq!(client.reply(), Reply::Refused(2));
    still_runs(&mut daemon);
}

#[test]
fn a_confined_daemon_closes_a_stranger_of_the_link() {
    let place = Place::new();
    let mut daemon = start(&place, Mine::EdgeSmtpd);
    assert_eq!(Client::connect(&place.sockets()[2]).reply(), Reply::Closed);
    // Longer than the rest between two rounds of entries for refused connections.
    thread::sleep(Duration::from_millis(1500));
    still_runs(&mut daemon);
    let log = daemon.log();
    assert!(log.contains("reason=\"UnknownCaller\""), "{log}");
}

#[test]
fn a_start_after_a_kill_replaces_the_dead_socket_of_each_caller() {
    let place = Place::new();
    let mut daemon = start(&place, Mine::EdgeSmtpd);
    still_runs(&mut daemon);
    drop(daemon);
    let numbers = || {
        let found = place.sockets().map(|path| fs::metadata(path).unwrap());
        found.map(|socket| (socket.ino(), socket.ctime(), socket.ctime_nsec()))
    };
    let dead = numbers();

    let mut daemon = place.0.spawn(command(&place, Mine::EdgeSmtpd));
    let [smtpd, out, spool] = place.sockets();
    // Whoever connects to a dead socket is refused.
    until("the new sockets", || {
        still_runs(&mut daemon);
        [&smtpd, &out, &spool]
            .iter()
            .all(|path| std::os::unix::net::UnixStream::connect(path).is_ok())
    });
    let new = numbers();
    assert!(dead.iter().zip(new).all(|(dead, new)| *dead != new));
    signs_tls(&mut Client::connect(&smtpd));
    still_runs(&mut daemon);
}

/// It ends with its own code and its last line, and not by the filter.
#[test]
fn a_start_that_fails_ends_by_itself() {
    let place = Place::new();
    let mut first = start(&place, Mine::EdgeSmtpd);
    let mut second = place.0.spawn(command(&place, Mine::EdgeSmtpd));
    let status = second.child.wait().unwrap();
    assert_eq!(status.code(), Some(1), "{}", why(status));
    let log = second.log();
    assert!(log.contains("is held by another process"), "{log}");
    still_runs(&mut first);
}

/// Test 4. The first thread is that of the test program, which was there before `confine`: it is taken in too.
#[test]
fn every_thread_is_confined_and_has_no_capability() {
    let place = Place::new();
    let mut daemon = start(&place, Mine::EdgeSmtpd);
    signs_tls(&mut Client::connect(&place.sockets()[0]));

    let mut confined = 0;
    for thread in fs::read_dir(format!("/proc/{}/task", daemon.child.id())).unwrap() {
        let status = fs::read_to_string(thread.unwrap().path().join("status")).unwrap();
        let field = |name: &str| {
            let line = status.lines().find_map(|line| line.strip_prefix(name));
            line.unwrap().trim_start_matches(':').trim().to_owned()
        };
        assert_eq!(field("Seccomp"), "2");
        assert_eq!(field("NoNewPrivs"), "1");
        for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            assert_eq!(field(set), "0000000000000000", "{set}");
        }
        confined += 1;
    }
    // The harness, the daemon and the log.
    assert_eq!(confined, 3);
    still_runs(&mut daemon);
}

/// `VmLck` and `VmSize` in KiB, when both have stood still for a moment and `VmSize` is at least `enough`.
fn at_rest(daemon: &Running, enough: u64) -> [u64; 2] {
    let look = || {
        let status = fs::read_to_string(format!("/proc/{}/status", daemon.child.id())).unwrap();
        ["VmLck:", "VmSize:"].map(|name| {
            let line = status.lines().find(|line| line.starts_with(name)).unwrap();
            line.split_whitespace().nth(1).unwrap().parse().unwrap()
        })
    };
    let mut last: [u64; 2] = look();
    until("a rest", || {
        thread::sleep(Duration::from_millis(200));
        let before = std::mem::replace(&mut last, look());
        before == last && last[1] >= enough
    });
    last
}

/// The full load of card T13b2a, with callers under their real UIDs, against a daemon that has locked its memory and
/// then confined itself.
#[test]
#[ignore = "needs root and Linux"]
fn inv_1_a_full_load_is_signed_and_new_memory_is_still_locked() {
    let place = Place::new();
    place.0.give_away();
    let mut wanted = place.program("the daemon");
    let ids = format!(
        "{EDGE_KEYD} {EDGE_SMTPD} {EDGE_OUT} {EDGE_SPOOL} {EDGE_SMTPD} {EDGE_OUT} {EDGE_SPOOL}"
    );
    wanted.env(IDS, ids).env(LOCKS, "");
    let limit = format!("ulimit -l {}", memory::NEEDED / 1024);
    let mut command = in_shell(&limit, &wanted);
    command.uid(EDGE_KEYD).gid(EDGE_KEYD);
    let mut daemon = place.0.spawn(command);
    until_it_listens(&place, &mut daemon);

    let before = at_rest(&daemon, 0);
    assert!(before[0] > 0);
    let mut load = place.0.full_load();
    for round in 0..3 {
        for caller in &mut load {
            caller.has("held");
        }
        if round == 0 {
            // Each request of `edge-out` that is held has a buffer of 64 KiB.
            let held = u64::try_from(FROM_OUT).unwrap() * 64;
            let after = at_rest(&daemon, before[1] + held);
            println!("VmLck and VmSize in KiB: {before:?}, under load {after:?}");
            assert_eq!(after[0] - before[0], after[1] - before[1]);
        }
        load.iter_mut().for_each(Load::go_on);
        for caller in &mut load {
            caller.has("answered");
        }
        load.iter_mut().for_each(Load::go_on);
    }
    load.into_iter().for_each(Load::ends_well);
    still_runs(&mut daemon);
}
