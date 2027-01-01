#![forbid(unsafe_code)]
//! The `edge-smtpd` binary (spec B4, B5.1). The process does the steps of its start (SCR-074), opens the Directory and
//! only then listens (B3.2). Each message goes from SMTP to a committed record at `edge-spool` (card T12c5b1).
//! Test installs and disposable keys only.

use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use inkfold_authcheck::{Checker, HickoryResolver, MonotonicClock};
use inkfold_classify::Reason;
use inkfold_config::{Error, HostName, Program, TEST_MARKER, installed};
use inkfold_obs::{Registry, error, info, log_to_stderr, log_written_within, refuse, warn};
use inkfold_signed::seal::SealKeys;
use rustls::pki_types::CertificateDer;
use tokio::net::{TcpListener, TcpSocket};
use tokio::task::JoinHandle;

use crate::admission::Admission;
use crate::authentication::{Authenticating, LIMITS, RETRIES, TRY_TIME};
use crate::check::{CheckSlot, Seams};
use crate::deliver::{Deliver, Edge};
use crate::handover::Spool;
use crate::keys::{KeyStore, Keyed};
use crate::listener::listen;
use crate::ports::{Recipient, Recipients};
use crate::record::Sealing;
use crate::routes::{Folder, Routes};
use crate::session::Settings;
use crate::staging::Budgets;
use crate::tls::{Setup, Tls};

mod admission;
mod authentication;
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(dead_code, reason = "only Linux can read the file")
)]
mod certificate;
mod check;
mod classifier;
mod deliver;
mod envelope;
mod handover;
mod keys;
mod listener;
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(dead_code, reason = "only Linux can do the steps")
)]
mod memory;
mod mime;
mod order;
mod port;
mod ports;
mod record;
mod reply;
mod routes;
mod sandbox;
// Here and not in `sandbox`, which `one_thread.rs` has too.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod sandbox_tests;
mod seal;
mod session;
mod signer;
mod staging;
mod tls;

/// The name of the binary, in the log and in a refusal.
const NAME: &str = "edge-smtpd";

/// The directory of the Directory (SCR-088, decision 7).
const ROUTES: &str = "/var/lib/inkfoldmail/routes";
/// The directory of the key bundles (SCR-004, part b, K5).
const KEYS: &str = "/var/lib/inkfoldmail/keys";
/// The directories of the sockets of `edge-spool` and `edge-keyd` for this process (SCR-059, S1), and the sockets.
const SPOOL: &str = "/run/inkfoldmail/spool-smtpd";
const SPOOL_SOCKET: &str = "/run/inkfoldmail/spool-smtpd/socket";
const KEYD: &str = "/run/inkfoldmail/keyd-smtpd";
const KEYD_SOCKET: &str = "/run/inkfoldmail/keyd-smtpd/socket";
/// The users of the edge image (`plan/status/T15g2.md`). `edge-spool` owns the two folders, and their group is ours.
const EDGE_SMTPD: u32 = 47_101;
const EDGE_KEYD: u32 = 47_104;
const EDGE_SPOOL: u32 = 47_105;

/// For the connection to `edge-keyd` and for its signature in a handshake, and the handshake after that (card T12c5b1,
/// the row `Tls`). No value is taken from outside: a huge one would overflow the end time.
const SIGNER_LIMIT: Duration = Duration::from_secs(5);
const HANDSHAKE_LIMIT: Duration = Duration::from_mins(5);
/// For each step with `edge-keyd` when a record is sealed. T13c3 sets the floor of 5 s, and nothing above it.
const SEAL_LIMIT: Duration = Duration::from_secs(5);

/// How long the end waits for the last lines of the log.
const LAST_LINES: Duration = Duration::from_secs(1);

const MARKER: &str = match TEST_MARKER {
    Some(marker) => marker,
    None => "",
};

/// The steps of SCR-074, part 1, in their order. Up to the log there is one thread, and a refusal is one line.
fn main() -> ExitCode {
    let started = match start() {
        Ok(started) => started,
        Err(line) => return refuse(NAME, line),
    };
    // Step 4. From here on the process makes no file and reaches only these places (INV-1).
    let view = sandbox::View {
        read_only: &[Path::new(ROUTES), Path::new(KEYS)],
        calls: [Path::new(SPOOL), Path::new(KEYD)],
        dns_port: started.resolver.port(),
    };
    let abi = match sandbox::confine(&view) {
        Ok(abi) => abi,
        Err(refused) => return refuse(NAME, refused.line()),
    };
    if log_to_stderr(NAME).is_err() {
        return refuse(NAME, "the log did not start");
    }
    if TEST_MARKER.is_some() {
        info!(MARKER);
    }
    abi.log();
    // It returns only when the program has to end, and has written why. What it gives back is held while the
    // last lines are written, the port with it.
    let _held = serve(started);
    // Nobody is left who could be told that the time was over.
    let _in_time = log_written_within(LAST_LINES);
    ExitCode::FAILURE
}

/// What [`start`] gives.
struct Started {
    host_name: HostName,
    /// Bound, and not listening.
    port: TcpSocket,
    resolver: SocketAddr,
    keys: KeyStore,
    chain: Vec<CertificateDer<'static>>,
    directory_key: [u8; 32],
    install_id: [u8; 16],
    postmaster: String,
    spool_bytes: u64,
    seal_keys: SealKeys,
    accounts: u8,
    /// Asked for before the sandbox, which has no call for it.
    threads: usize,
}

/// Steps 1 to 3: the locks, the configuration, and the port, bound and not listening. Also what the later steps need
/// from outside the sandbox. Last the certificate of port 25 (SCR-111). An error is the line to end with.
fn start() -> Result<Started, &'static str> {
    memory::lock().map_err(memory::Refused::line)?;
    let (edge, pins, install_id, version, accounts, directory_key) =
        installed(Program::EdgeSmtpd, |config| {
            Ok((
                config.edge()?.clone(),
                config.pins()?.to_vec(),
                *config.install_id(),
                config.version(),
                config.accounts()?,
                config.vault()?.directory_key,
            ))
        })
        .map_err(Error::line)?;
    memory::enough_for(accounts).map_err(memory::Refused::line)?;
    let port = port::bind(edge.smtp_listen)?;
    port::give_up_capabilities()?;
    memory::no_dump_again().map_err(memory::Refused::line)?;
    let folder = Folder {
        path: Path::new(KEYS),
        owner: EDGE_SPOOL,
        group: EDGE_SMTPD,
    };
    // Nobody serves the numbers of the edge yet (T15g1, OP-7).
    let keys = KeyStore::open(
        folder,
        &pins,
        install_id,
        version,
        SystemTime::now,
        &Registry::default(),
    )
    .map_err(keys::Refused::line)?;
    // The last step before the sandbox: the view does not hold the file.
    let chain =
        certificate::read(Path::new(certificate::PATH)).map_err(certificate::Refused::line)?;
    Ok(Started {
        host_name: edge.host_name,
        port,
        resolver: edge.resolver,
        keys,
        chain,
        directory_key,
        install_id,
        postmaster: edge.postmaster,
        spool_bytes: edge.spool_bytes,
        seal_keys: edge.seal_keys,
        accounts,
        threads: thread::available_parallelism().map_or(1, Into::into),
    })
}

/// The Directory, then the port: nothing listens before there is a good one (B3.2). It returns only when the program
/// has to end, and has written why; a start that never got to the sessions is given back.
fn serve(started: Started) -> Option<Started> {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

    let folder = Folder {
        path: Path::new(ROUTES),
        owner: EDGE_SPOOL,
        group: EDGE_SMTPD,
    };
    let opened = Routes::open(
        folder,
        started.directory_key,
        started.install_id,
        &started.postmaster,
        SystemTime::now,
    );
    let Ok(routes) = opened else {
        error!("no Directory, not listening");
        return Some(started);
    };
    let Some(points) = points(TEST_MARKER) else {
        error!("no table of weights for a release, not listening");
        return Some(started);
    };
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    let built = builder.worker_threads(started.threads).enable_all().build();
    let Ok(runtime) = built else {
        error!("the system gives no runtime, not listening");
        return Some(started);
    };
    // Keep the runtime until process exit so active handshake threads can still use its timers.
    let runtime = RUNTIME.get_or_init(|| runtime);
    runtime.block_on(accept(started, Arc::new(routes), points));
    None
}

/// The sessions of the port. It returns only when the program has to end, and has written why.
async fn accept(started: Started, routes: Arc<Routes>, points: fn(Reason) -> u32) {
    static KEY_STORE: OnceLock<Arc<KeyStore>> = OnceLock::new();
    static CHECKER: OnceLock<Checker<HickoryResolver, MonotonicClock>> = OnceLock::new();
    static SEAL_KEYS: OnceLock<SealKeys> = OnceLock::new();
    static BUDGETS: OnceLock<Budgets> = OnceLock::new();
    static SLOT: OnceLock<CheckSlot> = OnceLock::new();
    static EDGE: OnceLock<Edge<'static>> = OnceLock::new();

    let Started {
        host_name,
        port,
        resolver,
        keys,
        chain,
        install_id,
        postmaster,
        spool_bytes,
        seal_keys,
        accounts,
        ..
    } = started;
    if !has_domain_of(&mut Arc::clone(&routes), &postmaster).await {
        error!("edge.postmaster is in no domain of the Directory, not listening");
        return;
    }
    if Arc::clone(&routes).postmaster().await.is_none() {
        warn!("no row for edge.postmaster in the Directory");
    }
    // Once for the process, so that a session can keep them for as long as it likes.
    let keys = KEY_STORE.get_or_init(|| Arc::new(keys));
    // A session gets the keys behind the lookup, never the lookup alone (card T33c).
    let Ok((recipients, key_thread_ended)) = Keyed::new(Arc::clone(&routes), Arc::clone(keys))
    else {
        error!("no thread to check the key bundles, not listening");
        return;
    };
    let checker = HickoryResolver::new(resolver, TRY_TIME, RETRIES)
        .ok()
        .and_then(|resolver| Checker::new(resolver, MonotonicClock::new()).ok());
    let Some(checker) = checker else {
        error!("the checks of the sender cannot be set up, not listening");
        return;
    };
    let checker = CHECKER.get_or_init(|| checker);
    let edge = EDGE.get_or_init(|| Edge {
        sealing: Sealing {
            spool: Spool {
                path: Path::new(SPOOL_SOCKET),
                uid: EDGE_SPOOL,
            },
            keyd: Path::new(KEYD_SOCKET),
            keyd_uid: EDGE_KEYD,
            seal_limit: SEAL_LIMIT,
            seal_keys: SEAL_KEYS.get_or_init(|| seal_keys),
            install_id,
            keys,
            spawn: Seams::REAL.spawn,
        },
        budgets: BUDGETS.get_or_init(|| Budgets::new(spool_bytes)),
        slot: SLOT.get_or_init(CheckSlot::new),
        points,
        now,
    });
    let tls = Arc::new(Setup {
        chain,
        path: KEYD_SOCKET.into(),
        uid: EDGE_KEYD,
        signer_limit: SIGNER_LIMIT,
        handshake_limit: HANDSHAKE_LIMIT,
        refused: AtomicUsize::new(0),
    });
    let settings = Arc::new(Settings {
        name: host_name.as_str().to_owned(),
        admission: Admission::new(accounts.into()),
    });
    // As many may wait to be accepted as may be open.
    let Some((listener, watched)) =
        listen_after_watcher(routes.watch(), port, memory::sessions_max(accounts).into())
    else {
        return;
    };
    let name = host_name.as_str().to_owned();
    let ports = move || {
        let messages = Authenticating::new(Deliver(edge), checker, name.clone(), LIMITS, now);
        (recipients.clone(), messages, Tls::new(Arc::clone(&tls)))
    };
    tokio::select! {
        biased;
        _ = watched => error!("the watcher of the directory has ended, not listening"),
        _ = key_thread_ended => error!("the thread that checks key bundles has ended, not listening"),
        () = async { listen(listener, settings, ports).await } => {}
    }
}

/// The Directory worker must start before the bound port begins listening.
fn listen_after_watcher(
    watch: Result<impl Future<Output = &'static str> + Send + 'static, &'static str>,
    port: TcpSocket,
    pending: u32,
) -> Option<(TcpListener, JoinHandle<&'static str>)> {
    let Ok(watch) = watch else {
        error!(routes::WATCH_REFUSED);
        return None;
    };
    let watched = tokio::spawn(watch);
    let Ok(listener) = port.listen(pending) else {
        error!("the port of edge.smtp_listen cannot listen");
        return None;
    };
    Some((listener, watched))
}

/// Whether the domain of `postmaster` is one of the Directory's: only then is `postmaster` there an address of ours.
async fn has_domain_of(routes: &mut Arc<Routes>, postmaster: &str) -> bool {
    let Some((_, domain)) = postmaster.rsplit_once('@') else {
        return false;
    };
    let probe = format!("postmaster@{domain}");
    matches!(
        routes.look_up(probe.as_bytes()).await,
        Recipient::Accepted(_) | Recipient::NoKey
    )
}

/// The weights of the classifier. A release has none yet (T11), and does not start without them.
fn points(marker: Option<&str>) -> Option<fn(Reason) -> u32> {
    marker.map(|_| test_weight as fn(Reason) -> u32)
}

/// **Test installs only, not for a release:** the CTO's judgment, not measured on real mail (card T12c5b1, "Ruled", 2).
fn test_weight(reason: Reason) -> u32 {
    match reason {
        Reason::MacrosNotChecked
        | Reason::BlockListNoAnswer
        | Reason::BlockedAttachment
        | Reason::SpfNone
        | Reason::DmarcNone
        | Reason::FileNameUndetermined
        | Reason::EncodedMessage
        | Reason::UnopenedMultipart => 0,
        Reason::SpfStopped
        | Reason::DkimStopped
        | Reason::DmarcStopped
        | Reason::HeaderCountsNotKnown
        | Reason::SpfTempError
        | Reason::DkimTempError
        | Reason::DmarcTempError
        | Reason::SpfNeutral
        | Reason::DkimNeutral
        | Reason::NoDate
        | Reason::NoMessageId => 1,
        Reason::SpfSoftFail
        | Reason::SpfPermError
        | Reason::DkimFail
        | Reason::DkimPermError
        | Reason::DmarcPermError
        | Reason::Damaged
        | Reason::SeveralDates
        | Reason::SeveralMessageIds
        | Reason::SeveralSubjects => 2,
        Reason::DmarcFailPolicyNone
        | Reason::DmarcFailPolicyNotKnown
        | Reason::DmarcRefusedFrom => 3,
        Reason::SpfFail => 4,
        Reason::BlockListed(_) => 5,
        Reason::DmarcFailPolicyQuarantine
        | Reason::SeveralFroms
        | Reason::MacrosFound
        | Reason::NoFrom => 6,
        Reason::DmarcFailPolicyReject => 10,
    }
}

/// Seconds since 1970.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

#[cfg(test)]
mod weights {
    use super::*;

    /// Card T12c5b1, test 10: what our own faults and limits can reach alone stays below a reject, and below junk.
    #[test]
    fn our_own_faults_alone_never_reach_junk() {
        use Reason::*;
        let w = test_weight;
        let sum = w(SpfStopped).max(w(SpfTempError))
            + w(DkimStopped)
            + w(DkimTempError)
            + w(DmarcStopped).max(w(DmarcTempError))
            + w(HeaderCountsNotKnown)
            + w(BlockListNoAnswer)
            + w(MacrosNotChecked);
        assert_eq!(sum, 5);
        assert!(sum <= 14);
    }

    /// Test 11: a build without the marker has no table, so `serve` does not listen.
    #[test]
    fn a_release_has_no_weights() {
        assert!(points(None).is_none());
        let table = points(Some("marker")).unwrap();
        assert_eq!(table(Reason::DmarcFailPolicyReject), 10);
    }
}

#[cfg(test)]
mod startup {
    use std::future::Ready;

    use super::*;

    #[test]
    fn a_refused_watcher_never_listens() {
        let port = port::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = port.local_addr().unwrap();
        // A refused worker must return before either scheduling a task or listening needs a runtime.
        let watch: Result<Ready<&str>, _> = Err(routes::WATCH_REFUSED);
        assert!(listen_after_watcher(watch, port, 1).is_none());
        drop(std::net::TcpListener::bind(address).unwrap());
    }

    #[tokio::test]
    async fn a_started_watcher_returns_its_result_and_the_bound_port_listens() {
        let port = port::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = port.local_addr().unwrap();
        let watch = Ok(std::future::ready("watcher ended"));
        let (listener, watched) = listen_after_watcher(watch, port, 1).unwrap();
        assert_eq!(listener.local_addr().unwrap(), address);

        tokio::time::timeout(Duration::from_secs(5), async {
            let client = tokio::net::TcpStream::connect(address).await.unwrap();
            let (_stream, peer) = listener.accept().await.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            assert_eq!(watched.await.unwrap(), "watcher ended");
        })
        .await
        .unwrap();
    }
}
