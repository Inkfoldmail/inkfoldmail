//! `STARTTLS` on port 25: TLS 1.3 only, with the key in `edge-keyd` (card T12c2a; SCR-051, section 7). No ticket, no
//! resumption, no early data.
//!
//! **Not reviewed by a cryptographer.**
//!
//! Each handshake runs on a thread of its own, because `rustls` waits for its signer (ruling 4). Under a runtime with
//! one thread, the thread that is in `block_on` of the runtime drives the sockets and timers of this one.

use std::os::unix::net::UnixStream as StdStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use inkfold_obs::warn;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::CertificateDer;
use rustls::server::NoServerSessionStorage;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ServerConfig, version};
use tokio::net::{TcpStream, UnixStream};
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::ports::Upgrade;
use crate::signer::LinkSigner;

/// The stack of a handshake's thread: the smallest of 64 KiB to 2 MiB, by doubling, with which the handshake tests
/// pass in debug and release (*judgment*). Card T12c5b measures it against locked memory.
const HANDSHAKE_STACK: usize = 128 * 1024;

/// The failed handshakes write one line in this time, whatever their number (card T12c5b1, ruling 6).
const ONE_LINE_IN: Duration = Duration::from_mins(1);
/// When that line was last written, for the whole process.
static TOLD: Mutex<Option<Instant>> = Mutex::new(None);

/// Whether the line is due at `now`; if it is, `last` is set to it.
fn due(last: &Mutex<Option<Instant>>, now: Instant) -> bool {
    let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
    let due = last.is_none_or(|then| now.duration_since(then) >= ONE_LINE_IN);
    if due {
        *last = Some(now);
    }
    due
}

/// What every session's [`Tls`] is made from, shared between them.
pub struct Setup {
    /// The leaf first. Empty while no certificate is loaded.
    pub chain: Vec<CertificateDer<'static>>,
    /// The socket of `edge-keyd`, and the UID that the daemon must have (SCR-059, S6).
    pub path: PathBuf,
    pub uid: u32,
    /// For the connection to the daemon, and for its signature.
    pub signer_limit: Duration,
    /// From the end of `ready`.
    pub handshake_limit: Duration,
    /// How many threads the system has refused.
    pub refused: AtomicUsize,
}

/// Why `ready` is false. No variant holds what was read or a path.
enum NotReady {
    NoCertificate,
    Daemon,
    WrongUser,
    /// With the count of refused threads so far.
    NoThread(usize),
}

impl NotReady {
    fn log(&self) {
        match *self {
            Self::NoCertificate => warn!("no TLS: no certificate"),
            Self::Daemon => warn!("no TLS: the key daemon is not there"),
            Self::WrongUser => warn!("no TLS: the key daemon has another user"),
            Self::NoThread(refused) => {
                warn!("no TLS: the system refused a thread", refused = refused);
            }
        }
    }
}

/// The `Upgrade` of one session.
pub struct Tls {
    setup: Arc<Setup>,
    kept: Option<Kept>,
}

/// What `ready` leaves for `upgrade`. Dropping it ends the thread and closes the daemon's stream.
struct Kept {
    daemon: StdStream,
    thread: SyncSender<Handshake>,
    end: Instant,
}

struct Handshake {
    stream: TcpStream,
    config: Arc<ServerConfig>,
    end: Instant,
    done: oneshot::Sender<Option<TlsStream<TcpStream>>>,
}

impl Handshake {
    /// On the handshake's thread. It ends at `end`, or as soon as the session stops waiting.
    fn run(self, runtime: &Handle) {
        let Self {
            stream,
            config,
            end,
            mut done,
        } = self;
        let secure = runtime.block_on(async {
            let accept = timeout_at(end, TlsAcceptor::from(config).accept(stream));
            tokio::select! {
                secure = accept => secure.ok()?.ok(),
                () = done.closed() => None,
            }
        });
        // Nobody is left to take it.
        drop(done.send(secure));
    }
}

impl Tls {
    pub fn new(setup: Arc<Setup>) -> Self {
        Self { setup, kept: None }
    }

    /// The daemon's stream, then the handshake's thread.
    async fn prepare(&self) -> Result<Kept, NotReady> {
        use NotReady::Daemon;
        let setup = &self.setup;
        if setup.chain.is_empty() {
            return Err(NotReady::NoCertificate);
        }
        let connect = UnixStream::connect(&setup.path);
        let daemon = timeout(setup.signer_limit, connect).await;
        let daemon = daemon.map_err(|_| Daemon)?.map_err(|_| Daemon)?;
        // Before the first byte (S6).
        if !daemon.peer_cred().is_ok_and(|peer| peer.uid() == setup.uid) {
            return Err(NotReady::WrongUser);
        }
        let daemon = daemon.into_std().map_err(|_| Daemon)?;
        daemon.set_nonblocking(false).map_err(|_| Daemon)?;

        let (thread, work) = sync_channel::<Handshake>(1);
        let runtime = Handle::current();
        let spawned = thread::Builder::new()
            .name("tls".into())
            .stack_size(HANDSHAKE_STACK)
            .spawn(move || {
                if let Ok(handshake) = work.recv() {
                    handshake.run(&runtime);
                }
            });
        if spawned.is_err() {
            let refused = setup.refused.fetch_add(1, Ordering::Relaxed) + 1;
            return Err(NotReady::NoThread(refused));
        }
        Ok(Kept {
            daemon,
            thread,
            end: Instant::now() + setup.handshake_limit,
        })
    }
}

/// The configuration of one handshake.
fn config(
    chain: Vec<CertificateDer<'static>>,
    signer: LinkSigner,
) -> Result<ServerConfig, rustls::Error> {
    let certified = CertifiedKey::new(chain, Arc::new(signer));
    let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    // A store alone is not enough: the default is one, and two tickets (SCR-051, section 7).
    config.send_tls13_tickets = 0;
    config.max_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(config)
}

impl Upgrade for Tls {
    type Plain = TcpStream;
    type Secure = TlsStream<TcpStream>;

    async fn ready(&mut self) -> bool {
        match self.prepare().await {
            Ok(kept) => {
                self.kept = Some(kept);
                true
            }
            Err(why) => {
                why.log();
                false
            }
        }
    }

    async fn upgrade(&mut self, stream: TcpStream) -> Option<TlsStream<TcpStream>> {
        let Kept {
            daemon,
            thread,
            end,
        } = self.kept.take()?;
        let secure = self.handshake(daemon, thread, end, stream).await;
        if secure.is_none() && due(&TOLD, Instant::now()) {
            // No address and nothing of what was read (INV-7).
            warn!("a TLS handshake failed");
        }
        secure
    }
}

impl Tls {
    /// `None` if it fails.
    async fn handshake(
        &self,
        daemon: StdStream,
        thread: SyncSender<Handshake>,
        end: Instant,
        stream: TcpStream,
    ) -> Option<TlsStream<TcpStream>> {
        let signer = LinkSigner::new(daemon, self.setup.signer_limit, end.into_std());
        let config = config(self.setup.chain.clone(), signer).ok()?;
        let (done, secure) = oneshot::channel();
        let handshake = Handshake {
            stream,
            config: Arc::new(config),
            end,
            done,
        };
        thread.send(handshake).ok()?;
        secure.await.ok()?
    }
}

#[cfg(test)]
pub mod tests;
