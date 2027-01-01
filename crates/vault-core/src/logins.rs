//! The client of `vault-auth` (card T22d4a; SCR-064, decisions 3 and 4): [`gate::Tokens`] over its socket, and the
//! question for a device. **No answer reaches another question than its own:** a connection belongs to one question
//! from the moment it leaves the pool, and only a whole good answer with nothing behind it puts it back. So a question
//! that is dropped in any state closes its connection.
//!
//! [`Failure::Away`] says that no byte was written, so nothing has changed; from the first written byte on it is
//! [`Failure::OurFault`]. Nothing is retried and no answer is kept.

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use inkfold_authsvc::gate::{
    Access, Failure, LoginFailed, LoginStartRefusal, PasswordRefusal, Tokens,
};
use inkfold_authsvc::tokens::{InvalidToken, Judgment, Origin, Pair, Refreshed, TokenHash};
use inkfold_evp::{
    AccessQuestion, AuthRefusal as Code, AuthToCore as A, Budget, CoreToAuth as Q, Enrol,
    LoginFinish, LoginStart, PasswordFinish, PasswordStart, Recovery, RefreshQuestion,
    RegisterStart, Uuid,
};
use inkfold_obs::{Counter, MetricRefused, Registry, metric, warn};
use inkfold_wire::{AccountId, DeviceId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;
use tokio::time::{Instant as Deadline, timeout, timeout_at};
use zeroize::Zeroizing;

#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;

/// SCR-064, decision 4.
const AT_ONCE_OF_AN_ACCOUNT: usize = 2;

/// What `vault-auth` refuses of a start or an end of a registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterRefusal {
    /// The account has a record already, or what is to be stored is stored otherwise (code 7).
    AlreadyStored,
    Malformed,
    Wait(u64),
}

/// There is no default for the socket or the UID.
pub struct Settings {
    /// `/run/inkfoldmail/auth-core/socket` in the program.
    pub socket: PathBuf,
    /// Of `vault-auth`: 47202 (SCR-074, part 3).
    pub uid: u32,
    pub pool: Pool,
}

/// The numbers of the connections. **`vault-auth` (T22d3b) has a limit of connections that must stay above
/// `before` + `proven`, and an idle time that must stay above `idle`.** Who changes a number on one side looks at the
/// other.
#[derive(Clone, Copy)]
pub struct Pool {
    /// Connections for questions before a proof.
    pub before: NonZeroUsize,
    /// Connections for the others.
    pub proven: NonZeroUsize,
    /// For a free connection and the connect together.
    pub wait: Duration,
    /// For the write and the whole answer. A write in `vault-auth` can wait 5 s for the disk.
    pub answer: Duration,
    /// After which an unused connection is not used again.
    pub idle: Duration,
}

impl Settings {
    /// The starting values, all judgments.
    pub const START: Pool = Pool {
        before: NonZeroUsize::MIN.saturating_add(7),
        proven: NonZeroUsize::MIN.saturating_add(7),
        wait: Duration::from_secs(2),
        answer: Duration::from_secs(7),
        idle: Duration::from_secs(20),
    };
}

/// Without a label (INV-7).
struct Counters {
    away: Counter<0>,
    busy: Counter<0>,
    wrong_peer: Counter<0>,
    deadline: Counter<0>,
    broken: Counter<0>,
    failed: Counter<0>,
}

impl Counters {
    fn new(registry: &Registry) -> Result<Self, MetricRefused> {
        Ok(Self {
            away: registry.counter(metric!(
                "inkfoldmail_vault_core_auth_away_total",
                "Questions not asked because vault-auth could not be reached."
            ))?,
            busy: registry.counter(metric!(
                "inkfoldmail_vault_core_auth_busy_total",
                "Questions not asked because no connection was free."
            ))?,
            wrong_peer: registry.counter(metric!(
                "inkfoldmail_vault_core_auth_wrong_peer_total",
                "Connections to a peer that has not the UID of vault-auth."
            ))?,
            deadline: registry.counter(metric!(
                "inkfoldmail_vault_core_auth_deadline_total",
                "Questions whose answer did not come in time."
            ))?,
            broken: registry.counter(metric!(
                "inkfoldmail_vault_core_auth_broken_total",
                "Questions whose answer was broken, cut off or followed by more."
            ))?,
            failed: registry.counter(metric!(
                "inkfoldmail_vault_core_auth_failed_total",
                "Questions that vault-auth answered with a failure of its own."
            ))?,
        })
    }
}

struct Idle {
    stream: UnixStream,
    since: Instant,
}

/// One kind of connections. There are never more than it has places, the idle ones included: only the holder of a
/// place connects, and only when nothing is idle.
struct Connections {
    places: Semaphore,
    idle: Mutex<Vec<Idle>>,
}

impl Connections {
    fn new(places: NonZeroUsize) -> Self {
        Self {
            places: Semaphore::new(places.get()),
            idle: Mutex::new(Vec::new()),
        }
    }

    /// The last one that was used and is still good. The others on the way are closed.
    fn take(&self, idle: Duration) -> Option<UnixStream> {
        let mut pool = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        std::iter::from_fn(|| pool.pop())
            .find(|held| {
                held.since.elapsed() <= idle && look(&held.stream) == Err(rustix::io::Errno::AGAIN)
            })
            .map(|held| held.stream)
    }

    fn give_back(&self, stream: UnixStream) {
        let since = Instant::now();
        let mut pool = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        pool.push(Idle { stream, since });
    }
}

/// What is there to read now: `Ok(0)` for the end, `AGAIN` for nothing. It reads the descriptor itself and does not ask the
/// runtime (test `two_answers_to_one_question`). A byte that it takes is lost, so a connection
/// that has one is closed.
fn look(stream: &UnixStream) -> rustix::io::Result<usize> {
    rustix::io::read(stream, &mut [0_u8; 1])
}

/// One for the process. A clone is another handle to the same pool.
#[derive(Clone)]
pub struct Logins(Arc<Inner>);

struct Inner {
    socket: PathBuf,
    uid: u32,
    pool: Pool,
    before: Connections,
    proven: Connections,
    // shortcut: an account stays in the map; an install has at most some hundreds.
    accounts: Mutex<HashMap<AccountId, Arc<Semaphore>>>,
    counters: Counters,
    /// When the last line of a wrong UID was written.
    warned: Mutex<Option<Instant>>,
}

impl Logins {
    pub fn new(settings: Settings, registry: &Registry) -> Result<Self, MetricRefused> {
        Ok(Self(Arc::new(Inner {
            socket: settings.socket,
            uid: settings.uid,
            pool: settings.pool,
            before: Connections::new(settings.pool.before),
            proven: Connections::new(settings.pool.proven),
            accounts: Mutex::default(),
            counters: Counters::new(registry)?,
            warned: Mutex::default(),
        })))
    }

    /// The account and the key of a device, as `vault-auth` has them. `None` if it does not know the device.
    pub async fn find_device(
        &self,
        id: DeviceId,
    ) -> Result<Option<(AccountId, [u8; 32])>, Failure> {
        self.ask(None, Q::FindDevice(Uuid(id.0)), |answer| match answer {
            A::Device(device) => Some(Some((AccountId(device.account.0), device.pubkey))),
            A::Refused(Code::NotKnown) => Some(None),
            A::Refused(
                Code::Spent
                | Code::Reused
                | Code::Malformed
                | Code::LoginFailed
                | Code::NotFromLogin
                | Code::AlreadyStored
                | Code::Failed,
            )
            | A::Access(_)
            | A::Done
            | A::Pair(_)
            | A::LoginAnswer(_)
            | A::PasswordAnswer(_)
            | A::Recovery(_)
            | A::Wait(_) => None,
        })
        .await
    }

    /// The first half of a registration. `first` is an enrolment, and not a recovery. It follows a proof, so it
    /// counts for the account.
    pub async fn register_start(
        &self,
        account: AccountId,
        request: &[u8; 32],
        first: bool,
    ) -> Result<Result<[u8; 64], RegisterRefusal>, Failure> {
        let question = Q::RegisterStart(RegisterStart {
            account: Uuid(account.0),
            request: *request,
            first,
        });
        self.ask(Some(account), question, |answer| match answer {
            A::PasswordAnswer(response) => Some(Ok(flat(&response))),
            A::Wait(wait) => Some(Err(RegisterRefusal::Wait(u64::from(wait.seconds)))),
            A::Refused(Code::Malformed) => Some(Err(RegisterRefusal::Malformed)),
            A::Refused(Code::AlreadyStored) => Some(Err(RegisterRefusal::AlreadyStored)),
            A::Refused(
                Code::NotKnown
                | Code::Spent
                | Code::Reused
                | Code::LoginFailed
                | Code::NotFromLogin
                | Code::Failed,
            )
            | A::Access(_)
            | A::Device(_)
            | A::Done
            | A::Pair(_)
            | A::LoginAnswer(_)
            | A::Recovery(_) => None,
        })
        .await
    }

    /// The first write of an enrolment (SCR-070, decision 7). The same content again is done.
    pub async fn enrol(&self, first: Enrol) -> Result<Result<(), RegisterRefusal>, Failure> {
        let account = AccountId(first.account.0);
        self.ask(Some(account), Q::Enrol(first), |answer| match answer {
            A::Done => Some(Ok(())),
            A::Refused(Code::Malformed) => Some(Err(RegisterRefusal::Malformed)),
            A::Refused(Code::AlreadyStored) => Some(Err(RegisterRefusal::AlreadyStored)),
            A::Refused(
                Code::NotKnown
                | Code::Spent
                | Code::Reused
                | Code::LoginFailed
                | Code::NotFromLogin
                | Code::Failed,
            )
            | A::Access(_)
            | A::Device(_)
            | A::Pair(_)
            | A::LoginAnswer(_)
            | A::PasswordAnswer(_)
            | A::Recovery(_)
            | A::Wait(_) => None,
        })
        .await
    }

    /// The account of a recovery key, and its latest recovery. It comes before a proof.
    pub async fn find_recovery(&self, pubkey: [u8; 32]) -> Result<Option<Recovery>, Failure> {
        self.ask(None, Q::FindRecovery(pubkey), |answer| match answer {
            A::Recovery(found) => Some(Some(found)),
            A::Refused(Code::NotKnown) => Some(None),
            A::Refused(
                Code::Spent
                | Code::Reused
                | Code::Malformed
                | Code::LoginFailed
                | Code::NotFromLogin
                | Code::AlreadyStored
                | Code::Failed,
            )
            | A::Access(_)
            | A::Device(_)
            | A::Done
            | A::Pair(_)
            | A::LoginAnswer(_)
            | A::PasswordAnswer(_)
            | A::Wait(_) => None,
        })
        .await
    }

    fn places_of(&self, account: AccountId) -> Arc<Semaphore> {
        let mut accounts = self
            .0
            .accounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let places = accounts
            .entry(account)
            .or_insert_with(|| Arc::new(Semaphore::new(AT_ONCE_OF_AN_ACCOUNT)));
        Arc::clone(places)
    }

    /// One question, and `value` of its answer. `account` is `None` for a question before a proof.
    async fn ask<T>(
        &self,
        account: Option<AccountId>,
        question: Q,
        value: impl FnOnce(A<'_>) -> Option<T> + Send,
    ) -> Result<T, Failure> {
        let mut out = Zeroizing::new(Vec::with_capacity(Q::LARGEST_FRAME));
        question
            .write(&mut out)
            .map_err(|_| fault(&self.0.counters.broken))?;
        let connections = match account {
            Some(_) => &self.0.proven,
            None => &self.0.before,
        };
        // Both are held until the answer is in, and freed after the connection is back or gone.
        let deadline = Deadline::now() + self.0.pool.wait;
        let places = timeout_at(deadline, async {
            let of_account = match account {
                Some(account) => Some(self.places_of(account).acquire_owned().await.ok()?),
                None => None,
            };
            Some((of_account, connections.places.acquire().await.ok()?))
        });
        let Ok(Some(_places)) = places.await else {
            self.0.counters.busy.add([], 1);
            return Err(Failure::Away);
        };
        let mut stream = match connections.take(self.0.pool.idle) {
            Some(stream) => stream,
            None => self.connect(deadline).await?,
        };
        let mut bytes = Zeroizing::new([0; A::LARGEST_FRAME]);
        let length = timeout(self.0.pool.answer, exchange(&mut stream, &out, &mut bytes))
            .await
            .map_err(|_| fault(&self.0.counters.deadline))?
            .ok_or_else(|| fault(&self.0.counters.broken))?;
        let mut budget = Budget::new(A::LARGEST_FRAME);
        let (answer, _) = A::read(&bytes[..length], &mut budget)
            .ok()
            .flatten()
            // The end behind a whole answer takes nothing from it; `take` sees the end later.
            .filter(|(answer, _)| answer.fits(&question) && !matches!(look(&stream), Ok(1..)))
            .ok_or_else(|| fault(&self.0.counters.broken))?;
        connections.give_back(stream);
        if matches!(answer, A::Refused(Code::Failed)) {
            return Err(fault(&self.0.counters.failed));
        }
        value(answer).ok_or_else(|| fault(&self.0.counters.broken))
    }

    /// A new connection whose peer is `vault-auth`. Nothing is written yet.
    async fn connect(&self, deadline: Deadline) -> Result<UnixStream, Failure> {
        let connected = timeout_at(deadline, UnixStream::connect(&self.0.socket)).await;
        let Ok(Ok(stream)) = connected else {
            self.0.counters.away.add([], 1);
            return Err(Failure::Away);
        };
        if stream.peer_cred().ok().map(|peer| peer.uid()) != Some(self.0.uid) {
            self.warn_of_the_peer();
            self.0.counters.wrong_peer.add([], 1);
            return Err(Failure::Away);
        }
        Ok(stream)
    }

    /// At most one line a second, as `vault-auth` thins its own; the counter counts every one.
    fn warn_of_the_peer(&self) {
        let mut last = self.0.warned.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_none_or(|at| at.elapsed() >= Duration::from_secs(1)) {
            *last = Some(Instant::now());
            warn!("the peer on the socket of vault-auth has another UID");
        }
    }
}

fn fault(counter: &Counter<0>) -> Failure {
    counter.add([], 1);
    Failure::OurFault
}

/// Writes the question and reads one frame, which `bytes` then starts with. Its header is read by itself, so that a
/// wrong one is refused before more is waited for. `None` for a broken or a cut one.
async fn exchange(
    stream: &mut UnixStream,
    question: &[u8],
    bytes: &mut [u8; A::LARGEST_FRAME],
) -> Option<usize> {
    stream.write_all(question).await.ok()?;
    let mut budget = Budget::new(A::LARGEST_FRAME);
    let mut have = 0;
    for part in 0..3 {
        let whole = match part {
            0 => 4,
            1 => 5,
            _ => 4 + u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize,
        };
        stream.read_exact(bytes.get_mut(have..whole)?).await.ok()?;
        have = whole;
        if A::read(&bytes[..have], &mut budget).ok()?.is_some() {
            return Some(have);
        }
    }
    None
}

/// The 43 bytes of a token or a `jkt`, which nobody has looked at yet, if they are letters of unpadded base64url.
fn text(bytes: &[u8; 43]) -> Option<&str> {
    let base64url = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    let text = std::str::from_utf8(bytes).ok()?;
    bytes.iter().all(base64url).then_some(text)
}

fn pair(pair: &inkfold_evp::Pair<'_>) -> Option<Pair> {
    Some(Pair {
        access_token: Zeroizing::new(text(pair.access)?.to_owned()),
        refresh_token: Zeroizing::new(text(pair.refresh)?.to_owned()),
        expires_in: u64::from(pair.expires_in),
    })
}

fn about_access(token: &TokenHash, now: u64) -> AccessQuestion {
    AccessQuestion {
        now,
        token: Zeroizing::new(token.0),
    }
}

fn about_refresh(device: DeviceId, token: &TokenHash, now: u64) -> RefreshQuestion {
    RefreshQuestion {
        now,
        device: Uuid(device.0),
        token: Zeroizing::new(token.0),
    }
}

/// `serde` has no arrays above 32 bytes, so the frames take arrays of them.
fn blocks<const N: usize, const BYTES: usize>(bytes: &[u8; BYTES]) -> [[u8; 32]; N] {
    const { assert!(N * 32 == BYTES) };
    let mut blocks = [[0; 32]; N];
    blocks.as_flattened_mut().copy_from_slice(bytes);
    blocks
}

fn flat<const N: usize, const BYTES: usize>(blocks: &[[u8; 32]; N]) -> [u8; BYTES] {
    const { assert!(N * 32 == BYTES) };
    let mut bytes = [0; BYTES];
    bytes.copy_from_slice(blocks.as_flattened());
    bytes
}

/// What `LogOut` and `Use` hear.
fn done(answer: &A<'_>) -> Option<Result<(), InvalidToken>> {
    match answer {
        A::Done => Some(Ok(())),
        A::Refused(Code::NotKnown) => Some(Err(InvalidToken)),
        A::Refused(
            Code::Spent
            | Code::Reused
            | Code::Malformed
            | Code::LoginFailed
            | Code::NotFromLogin
            | Code::AlreadyStored
            | Code::Failed,
        )
        | A::Access(_)
        | A::Device(_)
        | A::Pair(_)
        | A::LoginAnswer(_)
        | A::PasswordAnswer(_)
        | A::Recovery(_)
        | A::Wait(_) => None,
    }
}

impl Tokens for Logins {
    async fn find_access(&self, token: &TokenHash, now: u64) -> Result<Option<Access>, Failure> {
        let question = Q::FindAccess(about_access(token, now));
        self.ask(None, question, |answer| match answer {
            A::Access(found) => Some(Some(Access {
                account: AccountId(found.account.0),
                device: DeviceId(found.device.0),
                jkt: text(found.jkt)?.to_owned(),
                end: found.expires,
                origin: if found.from_login {
                    Origin::Login
                } else {
                    Origin::Refresh
                },
                first_use: found.first_use,
            })),
            A::Refused(Code::NotKnown) => Some(None),
            A::Refused(
                Code::Spent
                | Code::Reused
                | Code::Malformed
                | Code::LoginFailed
                | Code::NotFromLogin
                | Code::AlreadyStored
                | Code::Failed,
            )
            | A::Device(_)
            | A::Done
            | A::Pair(_)
            | A::LoginAnswer(_)
            | A::PasswordAnswer(_)
            | A::Recovery(_)
            | A::Wait(_) => None,
        })
        .await
    }

    async fn find_refresh(
        &self,
        device: DeviceId,
        token: &TokenHash,
        now: u64,
    ) -> Result<Judgment, Failure> {
        let question = Q::FindRefresh(about_refresh(device, token, now));
        self.ask(None, question, |answer| match answer {
            A::Done => Some(Judgment::Live),
            A::Refused(Code::NotKnown) => Some(Judgment::Unknown),
            A::Refused(Code::Spent) => Some(Judgment::LateCopy),
            A::Refused(Code::Reused) => Some(Judgment::Reused),
            A::Refused(
                Code::Malformed
                | Code::LoginFailed
                | Code::NotFromLogin
                | Code::AlreadyStored
                | Code::Failed,
            )
            | A::Access(_)
            | A::Device(_)
            | A::Pair(_)
            | A::LoginAnswer(_)
            | A::PasswordAnswer(_)
            | A::Recovery(_)
            | A::Wait(_) => None,
        })
        .await
    }

    async fn use_access(
        &self,
        account: AccountId,
        token: &TokenHash,
        now: u64,
    ) -> Result<Result<(), InvalidToken>, Failure> {
        let question = Q::Use(about_access(token, now));
        self.ask(Some(account), question, |answer| done(&answer))
            .await
    }

    async fn refresh(
        &self,
        account: AccountId,
        device: DeviceId,
        token: &TokenHash,
        now: u64,
    ) -> Result<Refreshed, Failure> {
        let question = Q::Refresh(about_refresh(device, token, now));
        self.ask(Some(account), question, |answer| match answer {
            A::Pair(tokens) => pair(&tokens).map(Refreshed::Pair),
            A::Wait(wait) => Some(Refreshed::TooOften {
                wait: u64::from(wait.seconds),
            }),
            A::Refused(Code::NotKnown | Code::Spent) => Some(Refreshed::InvalidToken),
            A::Refused(Code::Reused) => Some(Refreshed::Reused),
            A::Refused(
                Code::Malformed
                | Code::LoginFailed
                | Code::NotFromLogin
                | Code::AlreadyStored
                | Code::Failed,
            )
            | A::Access(_)
            | A::Device(_)
            | A::Done
            | A::LoginAnswer(_)
            | A::PasswordAnswer(_)
            | A::Recovery(_) => None,
        })
        .await
    }

    async fn log_out(
        &self,
        account: AccountId,
        token: &TokenHash,
        now: u64,
    ) -> Result<Result<(), InvalidToken>, Failure> {
        let question = Q::LogOut(about_access(token, now));
        self.ask(Some(account), question, |answer| done(&answer))
            .await
    }

    /// Encodes and sends the `LoginStart` frame, no more: nothing here holds a password or an OPAQUE state, or calls
    /// the password function. `vault-auth` evaluates and counts.
    async fn login_start(
        &self,
        account: AccountId,
        device: DeviceId,
        ke1: &[u8; 96],
    ) -> Result<Result<[u8; 320], LoginStartRefusal>, Failure> {
        let question = Q::LoginStart(LoginStart {
            device: Uuid(device.0),
            ke1: blocks(ke1),
        });
        self.ask(Some(account), question, |answer| match answer {
            A::LoginAnswer(ke2) => Some(Ok(flat(&ke2))),
            A::Wait(wait) => Some(Err(LoginStartRefusal::Wait(u64::from(wait.seconds)))),
            A::Refused(Code::NotKnown) => Some(Err(LoginStartRefusal::UnknownDevice)),
            A::Refused(Code::Malformed) => Some(Err(LoginStartRefusal::Malformed)),
            A::Refused(
                Code::Spent
                | Code::Reused
                | Code::LoginFailed
                | Code::NotFromLogin
                | Code::AlreadyStored
                | Code::Failed,
            )
            | A::Access(_)
            | A::Device(_)
            | A::Done
            | A::Pair(_)
            | A::PasswordAnswer(_)
            | A::Recovery(_) => None,
        })
        .await
    }

    async fn login_finish(
        &self,
        account: AccountId,
        device: DeviceId,
        ke3: &[u8; 64],
        now: u64,
    ) -> Result<Result<Pair, LoginFailed>, Failure> {
        let question = Q::LoginFinish(LoginFinish {
            now,
            device: Uuid(device.0),
            ke3: Zeroizing::new(blocks(ke3)),
        });
        self.ask(Some(account), question, |answer| match answer {
            A::Pair(tokens) => pair(&tokens).map(Ok),
            A::Refused(Code::LoginFailed) => Some(Err(LoginFailed)),
            A::Refused(
                Code::NotKnown
                | Code::Spent
                | Code::Reused
                | Code::Malformed
                | Code::NotFromLogin
                | Code::AlreadyStored
                | Code::Failed,
            )
            | A::Access(_)
            | A::Device(_)
            | A::Done
            | A::LoginAnswer(_)
            | A::PasswordAnswer(_)
            | A::Recovery(_)
            | A::Wait(_) => None,
        })
        .await
    }

    async fn password_start(
        &self,
        account: AccountId,
        token: &TokenHash,
        request: &[u8; 32],
        now: u64,
    ) -> Result<Result<[u8; 64], PasswordRefusal>, Failure> {
        let question = Q::PasswordStart(PasswordStart {
            now,
            token: Zeroizing::new(token.0),
            request: *request,
        });
        self.ask(Some(account), question, |answer| match answer {
            A::PasswordAnswer(response) => Some(Ok(flat(&response))),
            A::Wait(wait) => Some(Err(PasswordRefusal::Wait(u64::from(wait.seconds)))),
            A::Refused(Code::NotKnown) => Some(Err(PasswordRefusal::InvalidToken)),
            A::Refused(Code::Malformed) => Some(Err(PasswordRefusal::Malformed)),
            A::Refused(Code::NotFromLogin) => Some(Err(PasswordRefusal::NotFromLogin)),
            A::Refused(
                Code::Spent | Code::Reused | Code::LoginFailed | Code::AlreadyStored | Code::Failed,
            )
            | A::Access(_)
            | A::Device(_)
            | A::Done
            | A::Pair(_)
            | A::LoginAnswer(_)
            | A::Recovery(_) => None,
        })
        .await
    }

    async fn password_finish(
        &self,
        account: AccountId,
        token: &TokenHash,
        upload: &[u8; 192],
        now: u64,
    ) -> Result<Result<(), PasswordRefusal>, Failure> {
        let question = Q::PasswordFinish(PasswordFinish {
            now,
            token: Zeroizing::new(token.0),
            upload: Zeroizing::new(blocks(upload)),
        });
        self.ask(Some(account), question, |answer| match answer {
            A::Done => Some(Ok(())),
            A::Refused(Code::NotKnown) => Some(Err(PasswordRefusal::InvalidToken)),
            A::Refused(Code::Malformed) => Some(Err(PasswordRefusal::Malformed)),
            A::Refused(Code::NotFromLogin) => Some(Err(PasswordRefusal::NotFromLogin)),
            A::Refused(
                Code::Spent | Code::Reused | Code::LoginFailed | Code::AlreadyStored | Code::Failed,
            )
            | A::Access(_)
            | A::Device(_)
            | A::Pair(_)
            | A::LoginAnswer(_)
            | A::PasswordAnswer(_)
            | A::Recovery(_)
            | A::Wait(_) => None,
        })
        .await
    }
}
