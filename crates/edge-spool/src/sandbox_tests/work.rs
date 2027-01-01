//! Tests 3 and 4: the real work, confined.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Barrier, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use inkfold_evp::{
    Ack, Budget, Deliver, EdgeSig, EdgeToVault, FRAME, HANDSHAKE, LARGEST_FRAME, LARGEST_PIECE,
    LARGEST_RECORD, OutDone, OutStore, PROTO, Piece, Record, SessionToSpool, SpoolToStaging, Stage,
    Staged, StagingToSpool, Uuid, VaultToEdge, Welcome,
};
use inkfold_spool::Spool;
use tokio::select;
use zeroize::Zeroizing;

use super::*;
use crate::attempts::{Connect, keep_up};
use crate::keys::Keys;
use crate::keys::tests::{
    ANN, CONFIG, INSTALL as KEYS_INSTALL, Says as BundleSays, bundle, says as bundle_says,
};
use crate::link::Link;
use crate::link::tests::fakes::REAL;
use crate::out::{self, Pipe};
use crate::port::{OFFERED, SpoolPort};
use crate::routes::tests::{INSTALL, container, says, signer};
use crate::routes::{HOST, Routes};
use crate::service::{self, Calls};
use crate::stop::Stop;
use crate::vault::Vault;
use crate::vault::tests::{
    Answers, EDGE, Keyd, VAULT, accept, cert, good_vault, greet, handshake, listen, take,
};
use crate::{receive, socket};

// The programs.

pub fn service(place: &Place) {
    let (uid, gid) = place.ids();
    let abi = confine(place);
    inkfold_obs::log_to_stderr("edge-spool").unwrap();
    if let Some(abi) = abi {
        abi.log();
    }
    let made = fs::metadata(place.routes()).unwrap();
    let settings = service::Settings {
        routes: place.routes(),
        routes_owner: (made.uid(), made.gid()),
        directory_key: [0; 32],
        install_id: [0; 16],
        keys: place.keys(),
        pins: Vec::new(),
        config_version: 0,
        root: place.spool(),
        limit_bytes: 1 << 30,
        listener: receive::Settings {
            uid,
            connections: 600,
            frame: GUARD,
            message: GUARD,
            answer: GUARD,
            close: GUARD,
            between: GUARD,
        },
        slow_call: GUARD,
    };
    let directory = place.socket();
    let socket = || socket::bind(&directory, uid, gid);
    let registry = inkfold_obs::Registry::default();
    service::finish(service::run(
        settings,
        &registry,
        || socket().map(|socket| (socket, None)),
        Tcp,
        std::future::pending(),
    ));
}

struct Tcp;

impl Connect for Tcp {
    type Stream = tokio::net::TcpStream;

    async fn connect(&self) -> io::Result<Self::Stream> {
        tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port())).await
    }
}

/// The link over plain TCP.
pub fn link(place: &Place) {
    confine(place);
    keep_up_on_the_spool(place, &Tcp);
}

/// The link with the real connector.
pub fn real_link(place: &Place) {
    // What is the test's alone is made before the program confines itself, and the connector after it.
    let (vault, edge) = (cert(VAULT), cert(EDGE));
    let (uid, _) = place.ids();
    let daemon = place.keyd().join("socket");
    confine(place);
    let address = (Ipv4Addr::LOCALHOST, port()).into();
    let connector = Vault::new(address, &vault, edge, daemon, uid).unwrap();
    keep_up_on_the_spool(place, &connector);
}

fn keep_up_on_the_spool(place: &Place, vault: &impl Connect) {
    static SPOOL: OnceLock<Spool> = OnceLock::new();
    inkfold_obs::log_to_stderr("edge-spool").unwrap();
    let (spool, _) = Spool::open(&place.spool(), 1 << 30).unwrap();
    let spool = SPOOL.get_or_init(|| spool);
    let port = SpoolPort::new(spool, Stop::new(), Arc::<Calls>::default(), |_| {});
    let mut link = Link::new(OFFERED, 7, REAL);
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_all().build().unwrap();
    runtime.block_on(async {
        select! {
            _ = port.work() => {}
            _ = keep_up(&mut link, vault, &port, HANDSHAKE, &|_| {}) => {}
        }
    });
    panic!("the spool has stopped");
}

/// The start's sweep, one turn of the worker and its look (card T15m), with the real clock and disk.
pub fn keys(place: &Place) {
    let sent = fs::read(place.routes().join("sent")).unwrap();
    confine(place);
    let notices = Arc::new(Mutex::new(Vec::new()));
    let heard = Arc::clone(&notices);
    let keys = Keys::new(
        place.keys(),
        vec![ANN.pin()],
        KEYS_INSTALL,
        CONFIG,
        HOST,
        &inkfold_obs::Registry::default(),
        move |notice| heard.lock().unwrap().push(notice),
    );
    let keys = keys.unwrap();
    keys.sweep();
    keys.take(0, &sent);
    keys.look();
    let out = fs::rename(place.keys().join(ANN.name()), place.routes().join("out"));
    let out = out.err().and_then(|error| error.raw_os_error());
    println!("\nresult: {:?} {out:?}", notices.lock().unwrap());
}

/// The pipe of `edge-out` (card T15i) on a link that is up, with the parent test as `edge-out`.
pub fn pipe(place: &Place) {
    let directory = place.0.join("o");
    let (uid, gid) = place.ids();
    let view = View {
        spool: &place.spool(),
        routes: &place.routes(),
        keys: &place.keys(),
        socket: &place.socket(),
        keyd: None,
        out: Some(&directory),
        vault_port: port(),
    };
    confine_as_it_is(&view).unwrap();
    inkfold_obs::log_to_stderr("edge-spool").unwrap();
    let listener = socket::bind(&directory, uid, gid).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_all().build().unwrap();
    runtime.block_on(async {
        let listener = tokio::net::UnixListener::from_std(listener).unwrap();
        let pipe = Pipe::default();
        pipe.link(true);
        tokio::spawn(out::serve(listener, pipe.clone(), uid, FRAME));
        drop(pipe.next().await);
        pipe.frame(&VaultToEdge::OutDone(done())).unwrap();
        std::future::pending::<()>().await;
    });
}

fn done() -> OutDone {
    OutDone {
        submission_id: [1; 16],
        account: Uuid([2; 16]),
    }
}

#[test]
fn the_pipe_of_edge_out_works_in_the_sandbox() {
    let place = Place::new();
    let directory = place.0.join("o");
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, Permissions::from_mode(0o710)).unwrap();
    let mut service = place.start(&mut place.program("the pipe"));
    let socket = directory.join("socket");
    let mut stream = None;
    until("the listener", || {
        service.still_runs();
        stream = UnixStream::connect(&socket).ok();
        stream.is_some()
    });
    let mut stream = stream.unwrap();
    stream.set_read_timeout(Some(GUARD)).unwrap();
    let mut store = Vec::new();
    EdgeToVault::OutStore(OutStore {
        store: [3; 16],
        accepted: 4,
    })
    .write(&mut store)
    .unwrap();
    stream.write_all(&store).unwrap();
    let mut expected = Vec::new();
    VaultToEdge::OutDone(done()).write(&mut expected).unwrap();
    let mut heard = vec![0; expected.len()];
    stream.read_exact(&mut heard).unwrap();
    assert!(heard == expected, "{}", service.log());
    service.still_runs();
}

/// The check of a Directory and the replacement of its file (card T15k), with the real clock and disk.
pub fn directory(place: &Place) {
    // What the vault sent, which the test lays beside the file.
    let sent = fs::read(place.routes().join("sent")).unwrap();
    confine(place);
    let notices = Arc::new(Mutex::new(Vec::new()));
    let heard = Arc::clone(&notices);
    let routes = Routes::new(
        place.routes(),
        signer().public_half(),
        INSTALL,
        HOST,
        &inkfold_obs::Registry::default(),
        move |notice| heard.lock().unwrap().push(notice),
    );
    let routes = routes.unwrap();
    routes.take(Zeroizing::new(sent));
    routes.take(Zeroizing::new(b"rubbish".to_vec()));
    println!("\nresult: {:?}", notices.lock().unwrap());
}

/// Card T15k, test 14: over an old file and what a crash left, under the filter that ends the process.
#[test]
fn a_directory_is_replaced_under_the_filter() {
    let place = Place::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let routes = place.routes();
    fs::write(routes.join("directory"), container(says(now - 10))).unwrap();
    fs::write(routes.join("directory.new"), "left").unwrap();
    fs::write(routes.join("sent"), container(says(now))).unwrap();
    let output = place.program("the directory").output().unwrap();
    assert_eq!(
        result(&output),
        format!(
            "[Taken {{ version: {now} }}, Refused {{ why: WrongLabel, version: None, left_out: 0 }}]"
        )
    );
    assert_eq!(
        fs::read(routes.join("directory")).unwrap(),
        container(says(now))
    );
    let made = fs::metadata(routes.join("directory")).unwrap();
    assert_eq!(made.mode() & 0o7777, 0o644);
    assert!(!routes.join("directory.new").exists());
}

/// Card T15m, test 13: the start's listing and deletion, the check, the write, the rename and the look, under the
/// filter that ends the process.
#[test]
fn a_key_bundle_is_checked_and_stored_under_the_filter() {
    let place = Place::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let new = |version| {
        bundle(BundleSays {
            expires: now + 30 * 86_400,
            ..bundle_says(ANN, version)
        })
    };
    let keys = place.keys();
    let stale = keys.join("c3".repeat(16));
    fs::write(keys.join(ANN.name()), new(1)).unwrap();
    fs::write(keys.join("new"), "left").unwrap();
    fs::write(&stale, "no pin").unwrap();
    fs::write(place.routes().join("sent"), new(2)).unwrap();
    let output = place.program("the keys").output().unwrap();
    // The move out of the folder is Landlock's `EXDEV`, and there is nothing else to tell.
    assert_eq!(result(&output), "[] Some(18)");
    assert_eq!(fs::read(keys.join(ANN.name())).unwrap(), new(2));
    let made = fs::metadata(keys.join(ANN.name())).unwrap();
    assert_eq!(made.mode() & 0o7777, 0o644);
    assert!(!keys.join("new").exists() && !stale.exists());
}

// The session's side.

const STORED: [u8; 5] = [0, 0, 0, 1, 0xa1];

/// The frames of one message with one record of `size` bytes. No two have one id.
fn message(size: usize) -> Vec<u8> {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    let mut delivery_id = [0; 16];
    delivery_id[..8].copy_from_slice(&NEXT.fetch_add(1, SeqCst).to_be_bytes());
    let mut frames = Vec::new();
    let mut write = |frame: SessionToSpool<'_>| frame.write(&mut frames).unwrap();
    write(SessionToSpool::Record(Record {
        delivery_id,
        account: Uuid([0xa0; 16]),
        routing: &[1, 2, 3],
        seal_epoch: 1,
        pkesk_len: 0,
        envelope_len: 0,
        seipd_len: size.try_into().unwrap(),
        previews_len: 0,
    }));
    for bytes in vec![0x11; size].chunks(LARGEST_PIECE) {
        write(SessionToSpool::Piece(Piece { bytes }));
    }
    write(SessionToSpool::EdgeSig(EdgeSig {
        edge_sig: [[0x55; 32]; 2],
    }));
    write(SessionToSpool::Commit);
    frames
}

/// Sends it whole and gives the answer.
fn hand_over(place: &Place, message: &[u8]) -> Vec<u8> {
    let mut stream = UnixStream::connect(place.socket().join("socket")).unwrap();
    stream.set_read_timeout(Some(GUARD)).unwrap();
    // One that is refused can find the stream closed already.
    stream.write_all(message).ok();
    stream.shutdown(Shutdown::Write).ok();
    let mut heard = Vec::new();
    stream.read_to_end(&mut heard).ok();
    heard
}

fn start(place: &Place) -> Daemon {
    let mut service = place.start(&mut place.program("the service"));
    until("the listener", || {
        service.still_runs();
        UnixStream::connect(place.socket().join("socket")).is_ok()
    });
    service
}

fn stores(service: &mut Daemon, place: &Place, size: usize) {
    let answer = hand_over(place, &message(size));
    service.still_runs();
    assert_eq!(answer, STORED, "{}", service.log());
}

// A staging connection.

fn staging_frame(frame: &StagingToSpool<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    frame.write(&mut bytes).unwrap();
    bytes
}

fn staging(place: &Place) -> UnixStream {
    let stream = UnixStream::connect(place.socket().join("socket")).unwrap();
    stream.set_read_timeout(Some(GUARD)).unwrap();
    stream.set_write_timeout(Some(GUARD)).unwrap();
    stream
}

/// Stages `file`, reads it back `times` times, and closes.
fn stage_and_read(place: &Place, file: &[u8], times: usize) {
    let mut stream = staging(place);
    for bytes in file.chunks(LARGEST_PIECE) {
        let frame = staging_frame(&StagingToSpool::Stage(Stage { bytes }));
        stream.write_all(&frame).unwrap();
    }
    for _ in 0..times {
        let ask = staging_frame(&StagingToSpool::ReadBack);
        stream.write_all(&ask).unwrap();
        for bytes in file.chunks(LARGEST_PIECE) {
            let mut answer = Vec::new();
            SpoolToStaging::Staged(Staged { bytes })
                .write(&mut answer)
                .unwrap();
            let mut heard = vec![0; answer.len()];
            stream.read_exact(&mut heard).unwrap();
            assert!(heard == answer, "another frame");
        }
    }
}

// The tests.

/// Card T15l2, test 17: on the thread and with the drawn name of the real path.
#[test]
fn staging_works_confined() {
    let place = Place::new();
    let mut service = start(&place);
    stage_and_read(&place, &vec![0x33; 2 * LARGEST_PIECE + 7], 2);
    service.still_runs();
}

/// The `musl` job makes a small file system for it.
#[test]
#[ignore = "needs a small file system of its own"]
fn a_full_disk_ends_one_staged_message() {
    let place = Place::within(Path::new(&env::var_os("T28A_SMALL_DISK").unwrap()));
    let mut service = start(&place);
    // Open until the disk has room again: a file that is freed behind the ballast would leave room.
    let mut first = staging(&place);
    let stage = staging_frame(&StagingToSpool::Stage(Stage { bytes: &[0x33; 12] }));
    first.write_all(&stage).unwrap();
    first
        .write_all(&staging_frame(&StagingToSpool::ReadBack))
        .unwrap();
    let mut heard = [0; 18];
    first.read_exact(&mut heard).unwrap();
    let ballast = place.outside().join("ballast");
    let mut file = File::create(&ballast).unwrap();
    let full = loop {
        if let Err(error) = file.write_all(&[0; 1024]) {
            break error;
        }
    };
    assert_eq!(full.kind(), ErrorKind::StorageFull);
    let mut stream = staging(&place);
    stream.write_all(&stage).unwrap();
    let mut answer = [0; 6];
    stream.read_exact(&mut answer).unwrap();
    service.still_runs();
    assert_eq!(answer, [0, 0, 0, 2, 0xaf, 1], "{}", service.log());
    drop((stream, first));
    drop(file);
    fs::remove_file(ballast).unwrap();
    stage_and_read(&place, &[0x33; 12], 1);
}

#[test]
fn the_service_works_as_it_does_unconfined() {
    const SESSIONS: usize = 100;
    let place = Place::new();
    let mut service = start(&place);
    stores(&mut service, &place, 12);

    // The largest record there is, and many sessions at once.
    stores(&mut service, &place, LARGEST_RECORD.try_into().unwrap());
    let together = Barrier::new(SESSIONS);
    thread::scope(|scope| {
        for _ in 0..SESSIONS {
            scope.spawn(|| {
                let message = message(3 * LARGEST_PIECE);
                together.wait();
                assert_eq!(hand_over(&place, &message), STORED);
            });
        }
    });
    service.still_runs();
    assert_eq!(place.count("ready"), 2 + SESSIONS);

    // A name that is there already, a frame that is none, and a session that goes away: each is undone.
    let twice = message(12);
    assert_eq!(hand_over(&place, &twice), STORED);
    for bad in [&*twice, &[0, 0, 0, 1, 0xff], &message(12)[..70]] {
        assert_ne!(hand_over(&place, bad), STORED);
    }
    until("the undo", || place.count("tmp") == 0);
    stores(&mut service, &place, 12);
    assert_eq!(place.count("ready"), 4 + SESSIONS);

    // The first line is that of the version.
    let log = service.log();
    let first = log.lines().next().unwrap();
    assert!(first.contains(&format!("abi=\"{}\"", abi())), "{log}");
    assert!(first.contains("message=\"landlock "), "{log}");
}

#[test]
fn a_start_after_a_kill_in_the_middle_of_a_record_cleans_up_and_works() {
    let place = Place::new();
    let mut service = start(&place);
    stores(&mut service, &place, 12);
    let cut = message(LARGEST_PIECE);
    let mut stream = UnixStream::connect(place.socket().join("socket")).unwrap();
    stream.write_all(&cut[..cut.len() - 1]).unwrap();
    until("the record in tmp", || place.count("tmp") > 0);
    service.kill();
    assert!(place.count("tmp") > 0);

    let mut service = start(&place);
    assert_eq!(place.count("tmp"), 0);
    assert_eq!(place.count("ready"), 1);
    stores(&mut service, &place, 12);
}

/// It ends with its own code and its last lines, and not by the filter.
#[test]
fn a_start_that_fails_ends_by_itself() {
    let place = Place::new();
    let mut first = start(&place);
    let mut second = place.start(&mut place.program("the service"));
    let status = second.child.wait().unwrap();
    assert_eq!(status.code(), Some(1), "{}", why(status));
    let log = second.log();
    assert!(
        log.contains("the spool is held by another process"),
        "{log}"
    );
    first.still_runs();
}

/// Test 4. The first thread is that of the test program, which was there before `confine`: it is taken in too.
#[test]
fn every_thread_is_confined_and_has_no_capability() {
    let place = Place::new();
    let mut service = start(&place);
    // A message that is not over has a thread.
    let cut = message(LARGEST_PIECE);
    let mut stream = UnixStream::connect(place.socket().join("socket")).unwrap();
    stream.write_all(&cut[..cut.len() - 1]).unwrap();
    until("the thread of the message", || place.count("tmp") > 0);

    let tasks = format!("/proc/{}/task", service.child.id());
    // The names of the threads, each of them checked. None if one has ended meanwhile.
    let look = || -> Option<Vec<String>> {
        let threads = fs::read_dir(&tasks).unwrap().map(|thread| {
            let status = fs::read_to_string(thread.ok()?.path().join("status")).ok()?;
            let field = |name: &str| {
                let line = status.lines().find_map(|line| line.strip_prefix(name));
                line.unwrap().trim_start_matches(':').trim().to_owned()
            };
            assert_eq!(field("Seccomp"), "2");
            assert_eq!(field("NoNewPrivs"), "1");
            for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
                assert_eq!(field(set), "0000000000000000", "{set}");
            }
            Some(field("Name"))
        });
        threads.collect()
    };
    // First the harness, the service, the log, the message, and the thread in which the link has listed the spool.
    // Tokio keeps such a thread for 10 s after its last work (`Builder::thread_keep_alive`). Then the four.
    // Measured in CI on x86-64 and on aarch64: both counts, and the fifth is `tokio-rt-worker`.
    for count in [5, 4] {
        let mut seen = None;
        let began = Instant::now();
        while seen
            .as_ref()
            .is_none_or(|seen: &Vec<_>| seen.len() != count)
        {
            assert!(began.elapsed() < GUARD, "not {count} threads: {seen:?}");
            thread::sleep(Duration::from_millis(1));
            seen = look();
        }
        println!("{count} threads: {seen:?}");
        service.still_runs();
    }
}

/// The vault of [`the_link_delivers_and_deletes`]: it takes what comes, and answers each record.
fn vault(mut edge: TcpStream, records: usize) {
    let mut say = edge.try_clone().unwrap();
    let mut say = |frame: VaultToEdge<'_>| {
        let mut bytes = Vec::new();
        frame.write(&mut bytes).unwrap();
        say.write_all(&bytes).unwrap();
    };
    let (mut arrived, mut taken) = (Vec::new(), 0);
    let mut open: Option<(Ack, u64)> = None;
    while taken < records {
        let mut some = vec![0; LARGEST_PIECE];
        let read = edge.read(&mut some).unwrap();
        assert_ne!(read, 0, "the edge has closed the link");
        arrived.extend(&some[..read]);
        let mut used = 0;
        while let Some((frame, size)) =
            EdgeToVault::read(&arrived[used..], &mut Budget::new(LARGEST_FRAME)).unwrap()
        {
            match frame {
                EdgeToVault::Hello(_) => say(VaultToEdge::Welcome(Welcome { proto: PROTO })),
                EdgeToVault::Ping => say(VaultToEdge::Pong),
                EdgeToVault::Deliver(Deliver {
                    delivery_id,
                    account,
                    lens,
                    ..
                }) => {
                    let ack = Ack {
                        delivery_id,
                        account,
                    };
                    open = Some((ack, lens.into_iter().map(u64::from).sum()));
                }
                EdgeToVault::DeliverPiece(piece) => {
                    open.as_mut().unwrap().1 -= piece.bytes.len() as u64;
                }
                _ => panic!("another frame"),
            }
            if let Some((ack, _)) = open.take_if(|(_, left)| *left == 0) {
                say(VaultToEdge::Ack(ack));
                taken += 1;
            }
            used += size;
        }
        arrived.drain(..used);
    }
}

#[test]
fn the_link_delivers_and_deletes() {
    let place = Place::new();
    let mut service = start(&place);
    for size in [12, 5 * LARGEST_PIECE, 1] {
        stores(&mut service, &place, size);
    }
    service.kill();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let mut link = place.start(place.program("the link").env(PORT, port.to_string()));
    let mut edge = None;
    until("the link", || {
        link.still_runs();
        edge = listener.accept().ok();
        edge.is_some()
    });
    let (edge, _) = edge.unwrap();
    edge.set_nonblocking(false).unwrap();
    edge.set_read_timeout(Some(GUARD)).unwrap();
    vault(edge, 3);
    until("the end of the files", || {
        link.still_runs();
        place.count("ready") == 0
    });
    link.kill();
}

/// Card T15g3b, test 13: TLS, the signature through a socket in the directory of `edge-keyd`, and the records.
#[test]
fn the_real_link_delivers_and_deletes_in_the_sandbox() {
    let sizes = [12, 5 * LARGEST_PIECE, 1];
    let place = Place::new();
    let mut service = start(&place);
    for size in sizes {
        stores(&mut service, &place, size);
    }
    service.kill();

    // The first attempt gets no signature, so the error paths run under the filter too.
    let keyd = Keyd::start(&place.keyd().join("socket"), Answers::SignsAfterOneRefusal);
    let (listener, port) = listen();
    let vault = thread::spawn(move || {
        assert!(handshake(accept(&listener), good_vault()).is_err());
        let mut tls = handshake(accept(&listener), good_vault()).unwrap();
        greet(&mut tls);
        let taken = take(&mut tls, 3, Duration::ZERO);
        // The stream stays open until the files are gone.
        (tls, taken)
    });
    let mut command = place.program("the real link");
    command.env(PORT, port.to_string()).env(KEYD, "1");
    let mut link = place.start(&mut command);
    until("the end of the files", || {
        link.still_runs();
        place.count("ready") == 0
    });
    link.kill();
    let (_, taken) = vault.join().unwrap();
    let mut taken: Vec<_> = taken.iter().map(|(_, parts)| parts.len()).collect();
    taken.sort_unstable();
    assert_eq!(taken, [1, 12, 5 * LARGEST_PIECE]);
    assert_eq!(keyd.connections(), 2);
}

/// The `musl` job makes a small file system for it.
#[test]
#[ignore = "needs a small file system of its own"]
fn a_full_disk_refuses_mail_and_the_service_goes_on() {
    let place = Place::within(Path::new(&env::var_os("T28A_SMALL_DISK").unwrap()));
    let mut service = start(&place);
    stores(&mut service, &place, 12);
    let ballast = place.outside().join("ballast");
    let mut file = File::create(&ballast).unwrap();
    let full = loop {
        if let Err(error) = file.write_all(&[0; 1024]) {
            break error;
        }
    };
    assert_eq!(full.kind(), ErrorKind::StorageFull);
    for size in [12, 3 * LARGEST_PIECE] {
        let answer = hand_over(&place, &message(size));
        service.still_runs();
        assert_eq!(answer[..5], [0, 0, 0, 2, 0xaf], "{}", service.log());
    }
    until("the undo", || place.count("tmp") == 0);
    drop(file);
    fs::remove_file(ballast).unwrap();
    stores(&mut service, &place, 12);
}
