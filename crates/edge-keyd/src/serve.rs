//! The conversation over a Unix socket: one request, one answer, then perhaps the next (SCR-051, Part 2). It does not
//! bind the socket. The bytes of a request and of an answer are in [`crate::frames`].

use std::fmt;
use std::io;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use inkfold_obs::{Redacted, warn};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use crate::callers::{Caller, Callers, Operation, Role, UidsRefused};
use crate::frames::LARGEST_REQUEST;
use crate::key::{SignRefused, TlsKey};
use crate::limits::{Budget, LogGate, OverBudget, Window};
use crate::refusals::Refusals;

/// The rest between two rounds of entries for refused connections.
const ROUND: Duration = Duration::from_secs(1);

/// Every value that the caller chooses. This crate has no default for any of them.
#[derive(Debug)]
pub struct Settings {
    pub edge_smtpd: RoleSettings,
    pub edge_out: RoleSettings,
    /// The time in which each operation may be asked for as often as the next two say.
    pub window: Duration,
    pub sign_tls_requests: u32,
    pub sign_seal_requests: u32,
    /// The epoch of the edge seal. A request that names another one gets no seal.
    pub seal_epoch: u32,
    /// From the first byte of a request to its last.
    pub read_deadline: Duration,
    pub write_deadline: Duration,
    /// For the audit entry of a request. One for refused connections is late after it, and still waited for.
    pub audit_deadline: Duration,
    /// The wait after an `accept` that failed.
    pub accept_pause: Duration,
}

#[derive(Clone, Copy, Debug)]
pub struct RoleSettings {
    pub uid: u32,
    /// How many connections may be open at once.
    pub connections: usize,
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
    /// The digest is not kept: nothing may sign it before O-13 is ruled.
    SignSeal { seal_epoch: u32 },
}

impl Request {
    fn operation(&self) -> Operation {
        match self {
            Self::SignTls { .. } => Operation::SignTls,
            Self::SignSeal { .. } => Operation::SignSeal,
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

/// The bytes on the socket: [`crate::frames::IpcFrames`], or a stand-in of the tests.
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
        /// The daemon has no key for the edge seal (O-13).
        NoSealKey,
        AuditFailed,
    }
}

/// It holds nothing of the request but what was asked for, and that only if the request could be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub caller: Caller,
    pub operation: Option<Operation>,
    pub outcome: Outcome,
    /// How many refused connections this entry stands for; 1 for a request.
    pub count: u64,
}

/// The entry is not in the audit.
#[derive(Clone, Copy, Debug)]
pub struct AuditFailed;

pub trait Audit: Send + Sync + 'static {
    /// Records one request before its answer leaves, or the refused connections of one caller.
    ///
    /// If this fails for a request, no signature is given. After [`Settings::audit_deadline`] its future is dropped,
    /// and that counts as a failure too. The future for refused connections is never dropped for being late.
    /// [`AuditFailed`] must mean that the entry is not in the chain: refused connections are then counted again.
    fn record(&self, entry: Entry) -> impl Future<Output = Result<(), AuditFailed>> + Send;
}

/// The key, who may use it, and what is counted.
pub struct Daemon<F, A> {
    key: TlsKey,
    frames: F,
    audit: A,
    callers: Callers,
    settings: Settings,
    /// For each role one reference here, and one for each open connection.
    edge_smtpd: Arc<()>,
    edge_out: Arc<()>,
    sign_tls: Mutex<Window>,
    sign_seal: Mutex<Window>,
    /// The refused connections that no entry has been begun for.
    refusals: Mutex<Refusals>,
    log: Mutex<LogGate>,
    /// Of its own, so that a flood of refusals does not hide that they are not recorded.
    refusals_log: Mutex<LogGate>,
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
            edge_smtpd: Arc::default(),
            edge_out: Arc::default(),
            sign_tls: Mutex::default(),
            sign_seal: Mutex::default(),
            refusals: Mutex::default(),
            log: Mutex::default(),
            refusals_log: Mutex::default(),
        })
    }

    /// The role of a new connection, and its place, which is free again when it is dropped. Only the accept loop
    /// calls this, one connection after the other, so nothing comes between the check and the taking.
    fn admit(&self, uid: Option<u32>) -> Option<(Role, Arc<()>)> {
        let Some(role) = uid.and_then(|uid| self.callers.role(uid)) else {
            let caller = uid.map_or(Caller::OtherUid, Caller::Uid);
            self.refuse(caller, Outcome::UnknownCaller);
            return None;
        };
        let (settings, connections) = match role {
            Role::EdgeSmtpd => (&self.settings.edge_smtpd, &self.edge_smtpd),
            Role::EdgeOut => (&self.settings.edge_out, &self.edge_out),
        };
        if Arc::strong_count(connections) > settings.connections {
            self.refuse(Caller::Known(role), Outcome::TooManyConnections);
            return None;
        }
        Some((role, Arc::clone(connections)))
    }

    /// Counts a refused connection for [`Self::write_refusals`], and waits for nothing.
    fn refuse(&self, caller: Caller, outcome: Outcome) {
        lock(&self.refusals).add(caller, 1);
        self.log(caller, outcome);
    }

    /// Writes an entry for each count of refused connections, one after the other, round after round.
    async fn write_refusals(self: Arc<Self>) {
        loop {
            // First, so that a task that is started again keeps to the pace too.
            sleep(ROUND).await;
            let refusals = std::mem::take(&mut *lock(&self.refusals));
            for (caller, count) in refusals.counts() {
                if self.write_refusal(caller, count).await.is_err() {
                    lock(&self.refusals).add(caller, count);
                }
            }
        }
    }

    /// Waits for a late entry too: one that is dropped and sent again could be in the audit twice.
    async fn write_refusal(&self, caller: Caller, count: u64) -> Result<(), AuditFailed> {
        let entry = Entry {
            caller,
            operation: None,
            outcome: match caller {
                Caller::Known(_) => Outcome::TooManyConnections,
                Caller::Uid(_) | Caller::OtherUid => Outcome::UnknownCaller,
            },
            count,
        };
        let mut recording = pin!(self.audit.record(entry));
        let in_time = timeout(self.settings.audit_deadline, &mut recording).await;
        if !matches!(in_time, Ok(Ok(())))
            && let Some(left_out) = lock(&self.refusals_log).pass(Instant::now())
        {
            warn!(
                "refused connections not recorded",
                connections = count,
                reason = Outcome::AuditFailed,
                left_out = left_out
            );
        }
        match in_time {
            Ok(recorded) => recorded,
            Err(_) => recording.await,
        }
    }

    async fn converse(&self, role: Role, stream: &mut UnixStream) {
        // One byte tells that a request has begun. The rest waits in the kernel until the budget covers it.
        let mut stream = BufReader::with_capacity(1, stream);
        while stream.fill_buf().await.is_ok_and(|begun| !begun.is_empty()) {
            let read = self.frames.read(&mut stream, Budget::new(LARGEST_REQUEST));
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
            self.record(role, None, unreadable).await;
            return;
        }
    }

    /// The order of refusals (SCR-051, section 8). A failed audit goes before every other answer.
    async fn decide(&self, role: Role, request: &Request) -> Answer {
        let operation = request.operation();
        let signed = if !role.may(operation) {
            // It does not count, or one role could use up the limit of another.
            Err(Outcome::NotAllowed)
        } else if self.within_limit(operation) {
            self.sign(request)
        } else {
            Err(Outcome::OverLimit)
        };
        let outcome = signed.as_ref().err().copied().unwrap_or(Outcome::Signed);
        let outcome = self.record(role, Some(operation), outcome).await;
        Answer::Refused(match (outcome, signed) {
            (Outcome::Signed, Ok(signature)) => return Answer::TlsSignature(signature),
            (Outcome::NotAllowed, _) => Refusal::NotAllowed,
            (Outcome::OverLimit, _) => Refusal::OverLimit,
            (Outcome::WrongValue, _) => Refusal::WrongValue,
            _ => Refusal::Failed,
        })
    }

    /// Counts a request, also one that is then refused for a wrong value.
    fn within_limit(&self, operation: Operation) -> bool {
        let (window, most) = match operation {
            Operation::SignTls => (&self.sign_tls, self.settings.sign_tls_requests),
            Operation::SignSeal => (&self.sign_seal, self.settings.sign_seal_requests),
        };
        lock(window).count(Instant::now(), self.settings.window, most)
    }

    fn sign(&self, request: &Request) -> Result<Redacted<Vec<u8>>, Outcome> {
        match request {
            Request::SignTls {
                scheme,
                transcript_hash,
            } => self
                .key
                .sign_tls13(*scheme, transcript_hash.expose_redacted())
                .map_err(|refused| match refused {
                    SignRefused::WrongValue => Outcome::WrongValue,
                    SignRefused::Failed => Outcome::SigningFailed,
                }),
            Request::SignSeal { seal_epoch } if *seal_epoch != self.settings.seal_epoch => {
                Err(Outcome::WrongValue)
            }
            Request::SignSeal { .. } => Err(Outcome::NoSealKey),
        }
    }

    /// Writes the entry of a request, and the log line of a refusal. Gives `outcome` back, or `AuditFailed`.
    async fn record(&self, role: Role, operation: Option<Operation>, outcome: Outcome) -> Outcome {
        let caller = Caller::Known(role);
        let entry = Entry {
            caller,
            operation,
            outcome,
            count: 1,
        };
        let recorded = timeout(self.settings.audit_deadline, self.audit.record(entry)).await;
        let outcome = match recorded {
            Ok(Ok(())) => outcome,
            Ok(Err(AuditFailed)) | Err(_) => Outcome::AuditFailed,
        };
        if outcome != Outcome::Signed {
            self.log(caller, outcome);
        }
        outcome
    }

    /// One line for one refusal, at most one a second.
    fn log(&self, caller: Caller, reason: Outcome) {
        let Some(left_out) = lock(&self.log).pass(Instant::now()) else {
            return;
        };
        match caller {
            Caller::Known(role) => {
                warn!("refused", role = role, reason = reason, left_out = left_out);
            }
            Caller::Uid(uid) => {
                warn!("refused", uid = uid, reason = reason, left_out = left_out);
            }
            // This is one connection and no count, so it is a peer without a UID.
            Caller::OtherUid => {
                warn!(
                    "refused",
                    uid = "none",
                    reason = reason,
                    left_out = left_out
                );
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing can panic between two changes, so the counts are right even then.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Accepts connections and serves each in a task of its own. If this is dropped, the open connections go on, and the
/// counts of refused connections that are not in the audit yet are lost.
pub async fn serve<F: Frames, A: Audit>(listener: UnixListener, daemon: Arc<Daemon<F, A>>) -> ! {
    // At most one task, which runs `write_refusals`.
    let mut writer = JoinSet::new();
    // Of its own: the task may have logged a failed entry just before it ended, and this is said only once.
    let mut ended_log = LogGate::default();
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
        let Some((role, place)) = daemon.admit(uid) else {
            if writer.try_join_next().is_some()
                && let Some(left_out) = ended_log.pass(Instant::now())
            {
                warn!(
                    "the audit of refused connections ended",
                    left_out = left_out
                );
            }
            if writer.is_empty() {
                writer.spawn(Arc::clone(&daemon).write_refusals());
            }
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
