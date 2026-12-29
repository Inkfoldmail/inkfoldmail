//! The conversation over a Unix socket: one request, one answer, then perhaps the next (SCR-051, Part 2). It does not
//! bind the socket, and does not fix the bytes of a request or of an answer.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use inkfold_obs::{Redacted, warn};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{sleep, timeout};

use crate::callers::{Callers, Operation, Role, UidsRefused};
use crate::key::{SignRefused, TlsKey};
use crate::limits::{Budget, LogGate, OverBudget, Window};

/// Every value that the caller chooses. This crate has no default for any of them.
#[derive(Debug)]
pub struct Settings {
    pub edge_smtpd: RoleSettings,
    pub edge_out: RoleSettings,
    /// The time in which a role may send [`RoleSettings::requests`].
    pub window: Duration,
    /// From the first byte of a request to its last.
    pub read_deadline: Duration,
    pub write_deadline: Duration,
    /// For one audit entry. A refused connection holds up the next for at most this long.
    pub audit_deadline: Duration,
    /// The bytes that one request may take.
    pub budget: usize,
    /// The wait after an `accept` that failed.
    pub accept_pause: Duration,
}

#[derive(Clone, Copy, Debug)]
pub struct RoleSettings {
    pub uid: u32,
    /// How many connections may be open at once.
    pub connections: usize,
    pub requests: u32,
}

/// Why the daemon was not made. A zero in any other setting is the strictest limit and not the lack of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsRefused {
    Uids(UidsRefused),
    /// Every request would start a new window, so there would be no limit.
    ZeroWindow,
    /// An `accept` that keeps failing would be tried without a rest.
    ZeroAcceptPause,
}

impl fmt::Display for SettingsRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uids(refused) => refused.fmt(f),
            Self::ZeroWindow => f.write_str("the window of requests is zero"),
            Self::ZeroAcceptPause => f.write_str("the pause after a failed accept is zero"),
        }
    }
}

impl std::error::Error for SettingsRefused {}

impl From<UidsRefused> for SettingsRefused {
    fn from(refused: UidsRefused) -> Self {
        Self::Uids(refused)
    }
}

/// There is no request that carries a message to sign.
#[derive(Debug)]
pub enum Request {
    SignTls {
        scheme: u16,
        transcript_hash: Redacted<Vec<u8>>,
    },
}

impl Request {
    fn operation(&self) -> Operation {
        match self {
            Self::SignTls { .. } => Operation::SignTls,
        }
    }
}

#[derive(Debug)]
pub enum Answer {
    TlsSignature(Redacted<Vec<u8>>),
    Refused(Refusal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NotAllowed,
    OverLimit,
    WrongValue,
    Failed,
}

/// Why no request came out of the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreadable {
    Broken,
    OverBudget,
}

impl From<io::Error> for Unreadable {
    fn from(_: io::Error) -> Self {
        Self::Broken
    }
}

impl From<OverBudget> for Unreadable {
    fn from(_: OverBudget) -> Self {
        Self::OverBudget
    }
}

/// The bytes on the socket. Card T13b brings the real ones; the only implementation here belongs to the tests.
pub trait Frames: Send + Sync + 'static {
    /// Reads one request and nothing after it. Every length is charged to `budget` before its bytes are read.
    fn read(
        &self,
        stream: &mut (impl AsyncRead + Unpin + Send),
        budget: Budget,
    ) -> impl Future<Output = Result<Request, Unreadable>> + Send;

    fn write(
        &self,
        stream: &mut (impl AsyncWrite + Unpin + Send),
        answer: &Answer,
    ) -> impl Future<Output = io::Result<()>> + Send;
}

inkfold_obs::claim_carries_no_mail_data! {
    /// How a request or a connection ended, for the audit and for the log.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Outcome {
        Signed,
        UnknownCaller,
        TooManyConnections,
        Broken,
        OverBudget,
        TimedOut,
        NotAllowed,
        OverLimit,
        WrongValue,
        SigningFailed,
        AuditFailed,
    }
}

/// It holds nothing of the request but what was asked for, and that only if the request could be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// `None` for a UID without a role.
    pub role: Option<Role>,
    pub operation: Option<Operation>,
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Debug)]
pub struct AuditFailed;

pub trait Audit: Send + Sync + 'static {
    /// Records one request or one refused connection, before the answer leaves. If this fails, no signature is
    /// given. After [`Settings::audit_deadline`] the future is dropped, and that counts as a failure too.
    fn record(&self, entry: Entry) -> impl Future<Output = Result<(), AuditFailed>> + Send;
}

#[derive(Clone, Copy)]
enum Caller {
    Known(Role),
    /// The UID, if the kernel gave one.
    Unknown(Option<u32>),
}

/// The key, who may use it, and what is counted.
pub struct Daemon<F, A> {
    key: TlsKey,
    frames: F,
    audit: A,
    callers: Callers,
    settings: Settings,
    edge_smtpd: Usage,
    edge_out: Usage,
    log: Mutex<LogGate>,
}

/// What one role uses now.
#[derive(Default)]
struct Usage {
    /// One reference here, and one for each open connection.
    connections: Arc<()>,
    window: Mutex<Window>,
}

impl<F: Frames, A: Audit> Daemon<F, A> {
    pub fn new(
        settings: Settings,
        key: TlsKey,
        frames: F,
        audit: A,
    ) -> Result<Self, SettingsRefused> {
        if settings.window.is_zero() {
            return Err(SettingsRefused::ZeroWindow);
        }
        if settings.accept_pause.is_zero() {
            return Err(SettingsRefused::ZeroAcceptPause);
        }
        Ok(Self {
            key,
            frames,
            audit,
            callers: Callers::new(settings.edge_smtpd.uid, settings.edge_out.uid)?,
            settings,
            edge_smtpd: Usage::default(),
            edge_out: Usage::default(),
            log: Mutex::default(),
        })
    }

    fn of(&self, role: Role) -> (&RoleSettings, &Usage) {
        match role {
            Role::EdgeSmtpd => (&self.settings.edge_smtpd, &self.edge_smtpd),
            Role::EdgeOut => (&self.settings.edge_out, &self.edge_out),
        }
    }

    /// The role of a new connection, and its place, which is free again when it is dropped. Only the accept loop
    /// calls this, one connection after the other, so nothing comes between the check and the taking.
    async fn admit(&self, uid: Option<u32>) -> Option<(Role, Arc<()>)> {
        let Some(role) = uid.and_then(|uid| self.callers.role(uid)) else {
            self.record(Caller::Unknown(uid), None, Outcome::UnknownCaller)
                .await;
            return None;
        };
        let (settings, usage) = self.of(role);
        if Arc::strong_count(&usage.connections) > settings.connections {
            self.record(Caller::Known(role), None, Outcome::TooManyConnections)
                .await;
            return None;
        }
        Some((role, Arc::clone(&usage.connections)))
    }

    async fn converse(&self, role: Role, stream: &mut UnixStream) {
        // One byte tells that a request has begun. The rest waits in the kernel until the budget covers it.
        let mut stream = BufReader::with_capacity(1, stream);
        while stream.fill_buf().await.is_ok_and(|begun| !begun.is_empty()) {
            let read = self
                .frames
                .read(&mut stream, Budget::new(self.settings.budget));
            let unreadable = match timeout(self.settings.read_deadline, read).await {
                Ok(Ok(request)) => {
                    let answer = self.decide(role, &request).await;
                    let write = self.frames.write(&mut stream, &answer);
                    let written = timeout(self.settings.write_deadline, write).await;
                    if matches!(written, Ok(Ok(()))) && role.may(request.operation()) {
                        continue;
                    }
                    return;
                }
                Ok(Err(Unreadable::Broken)) => Outcome::Broken,
                Ok(Err(Unreadable::OverBudget)) => Outcome::OverBudget,
                Err(_) => Outcome::TimedOut,
            };
            self.record(Caller::Known(role), None, unreadable).await;
            return;
        }
    }

    /// The order of refusals (SCR-051, section 8). A failed audit goes before every other answer.
    async fn decide(&self, role: Role, request: &Request) -> Answer {
        let operation = request.operation();
        let (settings, usage) = self.of(role);
        // Every whole request counts, also one that is refused for another reason.
        let within =
            lock(&usage.window).count(Instant::now(), self.settings.window, settings.requests);
        let signed = if !role.may(operation) {
            Err(Outcome::NotAllowed)
        } else if within {
            self.sign(request)
        } else {
            Err(Outcome::OverLimit)
        };
        let outcome = signed.as_ref().err().copied().unwrap_or(Outcome::Signed);
        let outcome = self
            .record(Caller::Known(role), Some(operation), outcome)
            .await;
        Answer::Refused(match (outcome, signed) {
            (Outcome::Signed, Ok(signature)) => return Answer::TlsSignature(signature),
            (Outcome::NotAllowed, _) => Refusal::NotAllowed,
            (Outcome::OverLimit, _) => Refusal::OverLimit,
            (Outcome::WrongValue, _) => Refusal::WrongValue,
            _ => Refusal::Failed,
        })
    }

    fn sign(&self, request: &Request) -> Result<Redacted<Vec<u8>>, Outcome> {
        let Request::SignTls {
            scheme,
            transcript_hash,
        } = request;
        self.key
            .sign_tls13(*scheme, transcript_hash.expose_redacted())
            .map_err(|refused| match refused {
                SignRefused::WrongValue => Outcome::WrongValue,
                SignRefused::Failed => Outcome::SigningFailed,
            })
    }

    /// Writes the entry, and the log line of a refusal. Gives `outcome` back, or `AuditFailed`.
    async fn record(
        &self,
        caller: Caller,
        operation: Option<Operation>,
        outcome: Outcome,
    ) -> Outcome {
        let role = match caller {
            Caller::Known(role) => Some(role),
            Caller::Unknown(_) => None,
        };
        let entry = Entry {
            role,
            operation,
            outcome,
        };
        let recorded = timeout(self.settings.audit_deadline, self.audit.record(entry)).await;
        let outcome = match recorded {
            Ok(Ok(())) => outcome,
            Ok(Err(AuditFailed)) | Err(_) => Outcome::AuditFailed,
        };
        if outcome != Outcome::Signed
            && let Some(left_out) = lock(&self.log).pass(Instant::now())
        {
            match caller {
                Caller::Known(role) => {
                    warn!(
                        "refused",
                        role = role,
                        reason = outcome,
                        left_out = left_out
                    );
                }
                Caller::Unknown(Some(uid)) => {
                    warn!("refused", uid = uid, reason = outcome, left_out = left_out);
                }
                Caller::Unknown(None) => {
                    warn!(
                        "refused",
                        uid = "none",
                        reason = outcome,
                        left_out = left_out
                    );
                }
            }
        }
        outcome
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing can panic between two changes, so the counts are right even then.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Accepts connections and serves each in a task of its own. If this is dropped, the open connections go on.
pub async fn serve<F: Frames, A: Audit>(listener: UnixListener, daemon: Arc<Daemon<F, A>>) -> ! {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            if let Some(left_out) = lock(&daemon.log).pass(Instant::now()) {
                warn!("accept failed", left_out = left_out);
            }
            sleep(daemon.settings.accept_pause).await;
            continue;
        };
        // The UID of the process when it connected (`SO_PEERCRED`). Nothing has been read yet.
        let uid = stream.peer_cred().ok().map(|peer| peer.uid());
        // Not in a task: refused connections could pile up behind a slow audit.
        let Some((role, place)) = daemon.admit(uid).await else {
            continue;
        };
        let daemon = Arc::clone(&daemon);
        tokio::spawn(async move {
            daemon.converse(role, &mut stream).await;
            // Before the stream closes, so a caller that sees the end can connect again.
            drop(place);
        });
    }
}

#[cfg(test)]
mod tests;
