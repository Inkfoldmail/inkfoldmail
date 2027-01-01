//! The edge's link (card T20d2): steps 8 and 9 of the start. TLS with the pins of the signed configuration (SCR-083),
//! then `inkfold-ingest`'s [`Links`], which alone says what is answered. This file gets the value that inserts, and never
//! the store or the pool (INV-11).
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener as Bound};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use inkfold_config::Link;
use inkfold_evp::{AuditHead, FRAME, HANDSHAKE, PING_EVERY, SILENT};
use inkfold_ingest::{Ingest, Links, LinksNotice, Listen, Notice, Own, Port, Terms, Times};
#[cfg(test)]
use inkfold_ingest::{OutSaid, OwnFrame, OwnLink};
use inkfold_obs::warn;
use inkfold_store::{AccountUuid, InsertDelivery, PushHandles, PushSink};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::sleep;

use crate::directory::No;

/// Where a test holds back what the vault writes, so that a commit has no `Ack` yet.
#[cfg(test)]
pub mod seam {
    #[cfg(feature = "test-install")]
    use std::io;
    #[cfg(feature = "test-install")]
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    #[cfg(feature = "test-install")]
    use std::task::{Context, Poll};

    #[cfg(feature = "test-install")]
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    static HELD: AtomicBool = AtomicBool::new(false);

    pub fn hold_writes() {
        HELD.store(true, SeqCst);
    }

    /// A stream whose writes wait for ever once [`hold_writes`] was called.
    #[cfg(feature = "test-install")]
    pub struct Holding<S>(pub S);

    #[cfg(feature = "test-install")]
    impl<S: AsyncRead + Unpin> AsyncRead for Holding<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(context, buffer)
        }
    }

    #[cfg(feature = "test-install")]
    impl<S: AsyncWrite + Unpin> AsyncWrite for Holding<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if HELD.load(SeqCst) {
                return Poll::Pending;
            }
            Pin::new(&mut self.0).poll_write(context, bytes)
        }

        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(context)
        }
    }
}
#[cfg(feature = "test-install")]
pub mod enrolment;
#[cfg(feature = "test-install")]
mod tls;

/// The version of the link that the vault speaks.
const PROTO: u16 = 1;
/// After an `accept` that failed, as for want of files.
const PAUSE: Duration = Duration::from_secs(1);
/// One line for a kind of notice in this time (T20, OP-30).
const LINE_EVERY: Duration = Duration::from_secs(60);

/// The link's private key, as step 6 hands it on.
#[cfg(feature = "test-install")]
pub type Key = Arc<rustls::sign::CertifiedKey>;
/// A release has no way to a key, so it never gets one (SCR-074), and [`Socket::bind`] makes no listener.
#[cfg(not(feature = "test-install"))]
pub struct Key;

#[cfg(not(feature = "test-install"))]
mod tls {
    use inkfold_config::Link;
    use tokio::net::TcpStream;

    pub type Secured = TcpStream;

    pub struct Pinned;

    impl Pinned {
        /// Nothing is served without TLS.
        pub fn new(_: &Link, _: super::Key) -> Option<Self> {
            false.then_some(Self)
        }

        #[expect(clippy::unused_self, reason = "that of the build with keys")]
        pub fn secure(
            &self,
            _: TcpStream,
        ) -> impl Future<Output = Option<(Secured, usize)>> + Send {
            std::future::ready(None)
        }
    }
}

/// Why there is no listener.
#[derive(Clone, Copy, Debug)]
pub enum Unbound {
    /// The certificates of the signed configuration and the key make no TLS configuration.
    Refused,
    /// The address cannot be bound, also because `wg0` is not up (T20, OP-31).
    NoSocket,
}

/// The listener of the link. It listens from the moment it is made, so it is made after every migration.
pub struct Socket {
    tcp: TcpListener,
    tls: tls::Pinned,
    edges: usize,
    lines: Arc<Lines>,
}

impl Socket {
    /// Whether this bind shares the Directory's log limits.
    #[cfg(test)]
    pub fn shares_lines(&self, lines: &Arc<Lines>) -> bool {
        Arc::ptr_eq(&self.lines, lines)
    }

    /// Binds `link.vault`. To be called inside the runtime.
    pub fn bind(link: &Link, key: Key, lines: Arc<Lines>) -> Result<Self, Unbound> {
        Ok(Self {
            tls: tls::Pinned::new(link, key).ok_or(Unbound::Refused)?,
            tcp: listen(link.vault).ok_or(Unbound::NoSocket)?,
            edges: link.edge_certificates.len(),
            lines,
        })
    }
}

fn listen(address: SocketAddr) -> Option<TcpListener> {
    let bound = Bound::bind(address).ok()?;
    bound.set_nonblocking(true).ok()?;
    TcpListener::from_std(bound).ok()
}

impl Listen for Socket {
    type Raw = TcpStream;
    type Stream = tls::Secured;

    async fn accept(&self) -> TcpStream {
        loop {
            if let Ok((stream, _)) = self.tcp.accept().await {
                return stream;
            }
            if let Some(left_out) = self.lines.due(Kind::Accept) {
                warn!("accept on the link failed", left_out = left_out);
            }
            sleep(PAUSE).await;
        }
    }

    fn secure(&self, raw: TcpStream) -> impl Future<Output = Option<(tls::Secured, usize)>> + Send {
        self.tls.secure(raw)
    }
}

/// `SubmissionKey` and `AuditHead` are counted and dropped (T17, Q8).
#[derive(Default)]
struct Dropped {
    submission_keys: AtomicU64,
    audit_heads: AtomicU64,
}

impl Port for Dropped {
    fn submission_key(&self, _: &[u8]) {
        self.submission_keys.fetch_add(1, SeqCst);
    }

    fn audit_head(&self, _: AuditHead) {
        self.audit_heads.fetch_add(1, SeqCst);
    }
}

/// A vault with nothing of its own to say.
#[cfg(test)]
pub struct Quiet;

#[cfg(test)]
impl Own for Quiet {
    type Link = Self;

    fn start(&self, _: usize) -> Self {
        Self
    }
}

#[cfg(test)]
impl OwnLink for Quiet {
    fn ready(&self) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }

    fn ask(&self) -> impl Future<Output = Option<OwnFrame>> + Send {
        std::future::ready(None)
    }

    fn written(&self) {}

    fn heard(&self, _: OutSaid) -> bool {
        true
    }
}

/// What a line is about. A `Nack` of each code is a kind of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Accept,
    Refused(u16),
    NoPlace,
    OwnUnsendable,
    OtherVersion,
    Replaced,
    Directory(No),
}

/// One line a minute for a kind, with the number that was left out since the last one.
pub struct Lines {
    clock: fn() -> Duration,
    /// For each kind, when its last line was, and how many came since.
    seen: Mutex<BTreeMap<Kind, (Duration, u64)>>,
}

impl Lines {
    pub fn new(clock: fn() -> Duration) -> Arc<Self> {
        Arc::new(Self {
            clock,
            seen: Mutex::default(),
        })
    }

    /// `Some` with the number left out, if a line of this kind is due now.
    pub fn due(&self, kind: Kind) -> Option<u64> {
        let now = (self.clock)();
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, left_out)) = seen.get_mut(&kind)
            && now.saturating_sub(*at) < LINE_EVERY
        {
            *left_out += 1;
            return None;
        }
        let left_out = seen
            .insert(kind, (now, 0))
            .map_or(0, |(_, left_out)| left_out);
        Some(left_out)
    }

    /// The line of a notice. No address, no account and no record id (INV-7).
    fn tell(&self, notice: LinksNotice) {
        let kind = match notice {
            LinksNotice::Link(Notice::Refused(why)) => Kind::Refused(why.code()),
            LinksNotice::Link(Notice::NoPlace) => Kind::NoPlace,
            LinksNotice::Link(Notice::OwnUnsendable) => Kind::OwnUnsendable,
            LinksNotice::OtherVersion { .. } => Kind::OtherVersion,
            LinksNotice::Replaced => Kind::Replaced,
        };
        let Some(left_out) = self.due(kind) else {
            return;
        };
        match notice {
            LinksNotice::Link(Notice::Refused(why)) => warn!(
                "a record of mail was refused",
                code = why.code(),
                left_out = left_out
            ),
            LinksNotice::Link(Notice::NoPlace) => warn!(
                "all places of an edge have been taken for an hour: no mail of it arrives",
                left_out = left_out
            ),
            LinksNotice::Link(Notice::OwnUnsendable) => warn!(
                "a frame of the vault could not be made",
                left_out = left_out
            ),
            LinksNotice::OtherVersion { ours, edge } => warn!(
                "an edge speaks another version of the link",
                ours = ours,
                edge = edge,
                left_out = left_out
            ),
            LinksNotice::Replaced => warn!(
                "a live link of an edge was replaced: a fault or a theft",
                left_out = left_out
            ),
        }
    }
}

/// Drops the handles, and so wipes them, until card T26c2c gives the sink that pushes.
struct NoPush;

impl PushSink for NoPush {
    fn committed(&self, _: AccountUuid, _: PushHandles) {}
}

/// Serves the link until the process ends. **One for the process.** An answer `Ack` is `inkfold-ingest`'s alone, after
/// the row is committed (INV-1).
pub async fn serve(socket: Socket, insert: InsertDelivery, own: &impl Own) {
    let take = Arc::new(Ingest::new(insert, Arc::new(NoPush)));
    let terms = Terms {
        proto: PROTO,
        handshake: HANDSHAKE,
        ping_every: PING_EVERY,
        link: Times {
            silent: SILENT,
            frame: FRAME,
        },
    };
    // Nothing sets a migration in V1 (T17, Q6).
    let migration = watch::channel(false).1;
    let port = Dropped::default();
    let told = Arc::clone(&socket.lines);
    let mut links = Links::new(socket.edges);
    match links
        .serve(
            &socket,
            &take,
            &port,
            own,
            &|notice| told.tell(notice),
            &migration,
            terms,
        )
        .await {}
}

// Once more, as `tests/main.rs` has it: the fixtures of the start are private to it.
#[cfg(test)]
#[cfg(feature = "test-install")]
#[path = "start/fixtures.rs"]
#[allow(dead_code, clippy::duplicate_mod)]
mod fixtures;

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use inkfold_ingest::Why;

    use super::*;

    #[cfg(feature = "test-install")]
    #[test]
    fn a_failed_accept_is_followed_by_a_pause() {
        use std::io::Write;
        use std::net::TcpStream as Connected;
        use std::os::fd::OwnedFd;

        use rustls::crypto::aws_lc_rs::sign::any_eddsa_type;
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

        use super::fixtures::{SEED, certificate, pkcs8, unhex};

        let own = unhex(&certificate());
        let key = any_eddsa_type(&PrivatePkcs8KeyDer::from(pkcs8(SEED))).unwrap();
        let key = Arc::new(rustls::sign::CertifiedKey::new(
            vec![CertificateDer::from(own.clone())],
            key,
        ));
        // Another key in the same certificate, for the edge.
        let mut edge = own.clone();
        let public = edge.len() - 64 - 10 - 32;
        edge[public] ^= 1;
        let link = Link {
            vault: ([127, 0, 0, 1], 0).into(),
            vault_certificate: own,
            edge_certificates: vec![edge],
        };
        // A connected socket in the place of the listener: every `accept` on it fails, once it has something to read.
        let other = Bound::bind("127.0.0.1:0").unwrap();
        let broken = Connected::connect(other.local_addr().unwrap()).unwrap();
        other.accept().unwrap().0.write_all(b"x").unwrap();
        broken.set_nonblocking(true).unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let lines = Lines::new(|| Duration::ZERO);
            let mut socket = Socket::bind(&link, key, Arc::clone(&lines)).unwrap();
            socket.tcp = TcpListener::from_std(Bound::from(OwnedFd::from(broken))).unwrap();
            let waited = tokio::time::timeout(PAUSE * 5 / 2, socket.accept()).await;
            assert!(waited.is_err());
            // The line of the first failure is out; the next one says how many came after it.
            let seen = lines.seen.lock().unwrap();
            let (_, more) = seen[&Kind::Accept];
            assert!((1..=3).contains(&more), "{more}");
        });
    }

    #[test]
    fn a_link_with_nothing_to_say_says_nothing_and_stays() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(runtime.block_on(Quiet.ask()).is_none());
        assert!(Quiet.heard(OutSaid::Store {
            store: [0; 16],
            accepted: 0
        }));
        assert!(Quiet.heard(OutSaid::Status {
            id: inkfold_wire::SubmissionId([0; 16]),
            account: inkfold_wire::AccountId([0; 16]),
            code: inkfold_ingest::OutSaidCode::Lost,
        }));
    }

    #[test]
    fn what_the_vault_does_not_use_yet_is_counted() {
        let dropped = Dropped::default();
        dropped.submission_key(b"key");
        for seq in 1..=2 {
            let hash = [0; 32];
            dropped.audit_head(inkfold_evp::AuditHead { seq, hash });
        }
        assert_eq!(dropped.submission_keys.load(SeqCst), 1);
        assert_eq!(dropped.audit_heads.load(SeqCst), 2);
    }

    #[test]
    fn a_flood_of_notices_is_a_bounded_number_of_lines() {
        static NOW: AtomicU64 = AtomicU64::new(0);
        let lines = Lines::new(|| Duration::from_secs(NOW.load(SeqCst)));
        let kinds = [Kind::Refused(1), Kind::Refused(7), Kind::Replaced];
        let mut written = Vec::new();
        // Three kinds, 100 notices of each in each of 600 seconds.
        for second in 0..600 {
            NOW.store(second, SeqCst);
            for _ in 0..100 {
                for kind in kinds {
                    written.extend(lines.due(kind).map(|left_out| (second, kind, left_out)));
                }
            }
        }
        assert_eq!(written.len(), 10 * kinds.len());
        assert_eq!(written[0], (0, Kind::Refused(1), 0));
        assert_eq!(written[3], (60, Kind::Refused(1), 60 * 100 - 1));
        // A notice is counted with the kind of its code: the 99 left out since the last line, and this one.
        lines.tell(LinksNotice::Link(Notice::Refused(Why::VaultFull)));
        NOW.store(700, SeqCst);
        assert_eq!(Why::VaultFull.code(), 1);
        assert_eq!(lines.due(Kind::Refused(1)), Some(60 * 100));
    }
}
