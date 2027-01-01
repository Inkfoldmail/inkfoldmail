//! What `vault-auth` answers to each question of SCR-064, decision 3. The rules are those of `inkfold-authsvc`: this
//! module only asks them and names the answer.
//!
//! **Three things can be asked, and each does one call at a time**, in the order in which the calls came: the connection
//! that writes, the connection that reads, and the [`Guesses`]. A call blocks, so it runs on a thread for blocking
//! work, and there are never more than three of those. None waits for another while it has its own: a slow writer holds
//! up no reading question, and nobody waits for the disk with the lock on the [`Guesses`].
//!
//! **A call that has begun runs to its end**, whatever becomes of the caller: nothing can stop the thread, and the
//! connection waits for its answer before it looks at the caller again.
//!
//! **A failure is always code 9**, never one of the codes that say that nothing has happened: after a failed `COMMIT`
//! nobody knows. **Not reviewed by a cryptographer** (spec B6.9).

use std::path::Path;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use inkfold_authsvc::database::{
    AuthAfterRestore, AuthDb, DeviceKey, Enrolled, Error, PasswordChange, Recovered, RefreshAnswer,
};
use inkfold_authsvc::login::{self, Record, password_finish};
use inkfold_authsvc::tokens::{InvalidToken, Judgment, Origin, Pair, Rules, TokenHash};
use inkfold_evp::{
    Access, AccessQuestion, AddDevice, AuthRefusal, AuthToCore, CoreToAuth, Device, Enrol,
    FrameError, LoginFinish, LoginStart, PasswordFinish, PasswordStart, Recover, Recovery,
    RefreshQuestion, RegisterStart, Uuid, Wait,
};
use inkfold_obs::{Counter, MetricRefused, Registry, error, metric};
use inkfold_wire::{AccountId, DeviceId};
use tokio::sync::Mutex;
use tokio::task::{JoinError, spawn_blocking};
use zeroize::Zeroizing;

use crate::guesses::Guesses;
use crate::seldom::Seldom;

/// The bytes of an answer. `Pair` holds the text of tokens, so they are wiped.
pub type Frame = Zeroizing<Vec<u8>>;

/// Without a label: no metric names a device, an account or a token (INV-7).
pub struct Counters {
    damaged_records: Counter<0>,
    reused: Counter<0>,
    late_copies: Counter<0>,
    waits: Counter<0>,
    /// Apart from `waits`, so that an operator can tell a full map from a member who waits (SCR-103).
    full: Counter<0>,
}

impl Counters {
    pub fn new(registry: &Registry) -> Result<Self, MetricRefused> {
        Ok(Self {
            damaged_records: registry.counter(metric!(
                "inkfoldmail_vault_auth_damaged_records_total",
                "Login starts that met a damaged OPAQUE record."
            ))?,
            reused: registry.counter(metric!(
                "inkfoldmail_vault_auth_reused_tokens_total",
                "Refreshes with a spent token that count as a theft."
            ))?,
            late_copies: registry.counter(metric!(
                "inkfoldmail_vault_auth_late_copies_total",
                "Refreshes with a spent token that can be a late copy."
            ))?,
            waits: registry.counter(metric!(
                "inkfoldmail_vault_auth_refused_waits_total",
                "Questions refused because the device or the account must wait."
            ))?,
            full: registry.counter(metric!(
                "inkfoldmail_vault_auth_refused_full_total",
                "Starts refused because too many devices or accounts are remembered."
            ))?,
        })
    }
}

/// Why a question gets no good answer.
enum No {
    Refused(AuthRefusal),
    /// Seconds.
    Wait(u64),
    /// Seconds. The same answer, counted apart.
    Full(u64),
    Fault(Fault),
}

/// Code 9, for the log.
#[derive(Clone, Copy)]
enum Fault {
    Database(Error),
    Opaque,
    /// The call has panicked. What it had not committed is undone.
    Panic,
    /// An answer that does not fit its frame.
    Frame,
}

impl From<Fault> for No {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

impl From<AuthRefusal> for No {
    fn from(code: AuthRefusal) -> Self {
        Self::Refused(code)
    }
}

impl From<Error> for No {
    fn from(error: Error) -> Self {
        Self::Fault(Fault::Database(error))
    }
}

impl From<JoinError> for No {
    fn from(_: JoinError) -> Self {
        Self::Fault(Fault::Panic)
    }
}

impl From<FrameError> for No {
    fn from(_: FrameError) -> Self {
        Self::Fault(Fault::Frame)
    }
}

impl From<InvalidToken> for No {
    fn from(_: InvalidToken) -> Self {
        Self::Refused(AuthRefusal::NotKnown)
    }
}

impl From<login::Refusal> for No {
    fn from(refusal: login::Refusal) -> Self {
        match refusal {
            login::Refusal::Wait(seconds) => Self::Wait(seconds),
            login::Refusal::Full(seconds) => Self::Full(seconds),
            login::Refusal::Malformed => Self::Refused(AuthRefusal::Malformed),
            login::Refusal::LoginFailed => Self::Refused(AuthRefusal::LoginFailed),
            login::Refusal::Internal => Self::Fault(Fault::Opaque),
        }
    }
}

/// `auth.db`, open twice, and the open logins.
pub struct Answers {
    writer: Arc<Mutex<AuthDb>>,
    reader: Arc<Mutex<AuthDb>>,
    guesses: Arc<Mutex<Guesses>>,
    counters: Counters,
    faults: std::sync::Mutex<Seldom>,
}

impl Answers {
    /// Opens the database twice, and only then deletes the expired tokens of every device. Blocks. `now` is in seconds
    /// since 1970.
    pub fn open(
        database: &Path,
        rules: Rules,
        now: u64,
        guesses: Guesses,
        counters: Counters,
    ) -> Result<Self, Error> {
        let mut writer = patiently(|| AuthDb::open(database, rules, now))?;
        let reader = patiently(|| AuthDb::open(database, rules, now))?;
        patiently(|| writer.forget_expired(now))?;
        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            reader: Arc::new(Mutex::new(reader)),
            guesses: Arc::new(Mutex::new(guesses)),
            counters,
            faults: std::sync::Mutex::default(),
        })
    }

    /// SCR-078, R2. Blocks: for the start, before anybody is answered.
    pub fn close_all(&self, mark: &AuthAfterRestore) -> Result<(), Error> {
        self.writer.blocking_lock().close_all(mark)
    }

    /// The whole frame of the answer. None only if even a refusal cannot be written.
    pub async fn answer(&self, question: CoreToAuth) -> Option<Frame> {
        let answer = match self.ask(question).await {
            Err(No::Refused(code)) => frame(&AuthToCore::Refused(code)),
            Err(No::Wait(seconds)) => {
                self.counters.waits.add([], 1);
                wait_frame(seconds)
            }
            Err(No::Full(seconds)) => {
                self.counters.full.add([], 1);
                wait_frame(seconds)
            }
            other => other,
        };
        match answer {
            Ok(frame) => Some(frame),
            Err(why) => {
                if let No::Fault(fault) = why {
                    self.log(fault);
                }
                frame(&AuthToCore::Refused(AuthRefusal::Failed)).ok()
            }
        }
    }

    async fn ask(&self, question: CoreToAuth) -> Result<Frame, No> {
        match question {
            CoreToAuth::FindAccess(question) => self.find_access(question).await,
            CoreToAuth::FindDevice(device) => self.find_device(DeviceId(device.0)).await,
            CoreToAuth::FindRefresh(question) => self.find_refresh(question).await,
            CoreToAuth::Use(question) => {
                on(&self.writer, move |db| {
                    db.use_access(&TokenHash(*question.token), question.now)
                })
                .await???;
                frame(&AuthToCore::Done)
            }
            CoreToAuth::Refresh(question) => self.refresh(question).await,
            CoreToAuth::LogOut(question) => {
                on(&self.writer, move |db| {
                    db.log_out(&TokenHash(*question.token), question.now)
                })
                .await???;
                frame(&AuthToCore::Done)
            }
            CoreToAuth::LoginStart(question) => self.login_start(question).await,
            CoreToAuth::LoginFinish(question) => self.login_finish(question).await,
            CoreToAuth::PasswordStart(question) => self.password_start(question).await,
            CoreToAuth::PasswordFinish(question) => self.password_finish(question).await,
            CoreToAuth::RegisterStart(question) => self.register_start(question).await,
            CoreToAuth::Enrol(question) => self.enrol(question).await,
            CoreToAuth::AddDevice(question) => self.add_device(question).await,
            CoreToAuth::FindRecovery(pubkey) => self.find_recovery(pubkey).await,
            CoreToAuth::Recover(question) => self.recover(question).await,
        }
    }

    async fn find_access(&self, question: AccessQuestion) -> Result<Frame, No> {
        let found = on(&self.reader, move |db| {
            db.find_access(&TokenHash(*question.token), question.now)
        });
        let access = found.await??.ok_or(AuthRefusal::NotKnown)?;
        frame(&AuthToCore::Access(Access {
            account: Uuid(access.account.0),
            device: Uuid(access.device.0),
            jkt: text(&access.jkt)?,
            expires: access.end,
            from_login: access.origin == Origin::Login,
            first_use: access.first_use,
        }))
    }

    async fn find_device(&self, device: DeviceId) -> Result<Frame, No> {
        let found = on(&self.reader, move |db| db.find_device(device)).await??;
        let key = found.ok_or(AuthRefusal::NotKnown)?;
        frame(&AuthToCore::Device(Device {
            account: Uuid(key.account.0),
            pubkey: key.pubkey,
        }))
    }

    async fn find_refresh(&self, question: RefreshQuestion) -> Result<Frame, No> {
        let judgment = on(&self.reader, move |db| {
            let device = DeviceId(question.device.0);
            db.find_refresh(device, &TokenHash(*question.token), question.now)
        });
        match judgment.await?? {
            Judgment::Live => frame(&AuthToCore::Done),
            Judgment::Unknown => Err(AuthRefusal::NotKnown.into()),
            Judgment::LateCopy => Err(AuthRefusal::Spent.into()),
            Judgment::Reused => Err(AuthRefusal::Reused.into()),
        }
    }

    /// Only this counts spent tokens: `vault-core` asks it for them too, once the proof has passed.
    async fn refresh(&self, question: RefreshQuestion) -> Result<Frame, No> {
        let answer = on(&self.writer, move |db| {
            let device = DeviceId(question.device.0);
            db.refresh(device, &TokenHash(*question.token), question.now)
        });
        match answer.await?? {
            RefreshAnswer::Pair(pair) => pair_frame(&pair),
            RefreshAnswer::TooOften { wait } => Err(No::Wait(wait)),
            RefreshAnswer::Unknown => Err(AuthRefusal::NotKnown.into()),
            RefreshAnswer::LateCopy => {
                self.counters.late_copies.add([], 1);
                Err(AuthRefusal::Spent.into())
            }
            RefreshAnswer::Reused => {
                self.counters.reused.add([], 1);
                Err(AuthRefusal::Reused.into())
            }
        }
    }

    async fn login_start(&self, question: LoginStart) -> Result<Frame, No> {
        let device = DeviceId(question.device.0);
        let found = on(&self.reader, move |db| {
            let Some(key) = db.find_device(device)? else {
                return Ok(None);
            };
            let record = db.record(key.account)?;
            Ok::<_, Error>(Some((key.account, record)))
        });
        let (account, record) = found.await??.ok_or(AuthRefusal::NotKnown)?;
        let started = on(&self.guesses, move |guesses| {
            let record = record.as_ref().map(|record| record.as_slice());
            guesses.login_start(account, device, record, joined(&question.ke1)?)
        });
        let started = started.await??;
        if started.damaged_record {
            self.counters.damaged_records.add([], 1);
        }
        frame(&AuthToCore::LoginAnswer(split(&started.ke2)?))
    }

    /// See [`crate::guesses`] for what can happen between its three steps.
    async fn login_finish(&self, question: LoginFinish) -> Result<Frame, No> {
        let now = question.now;
        let finished = on(&self.guesses, move |guesses| {
            guesses.login_finish(DeviceId(question.device.0), joined(&*question.ke3)?)
        });
        let (login, number) = finished.await??;
        let stored = on(&self.writer, move |db| db.login(login, now)).await??;
        let (pair, confirmed) = stored.ok_or(AuthRefusal::LoginFailed)?;
        let counted = on(&self.guesses, move |guesses| {
            guesses.tokens_stored(confirmed, number);
        });
        // The tokens are on disk, so the answer is `Pair` whatever happens here.
        counted.await.ok();
        pair_frame(&pair)
    }

    async fn password_start(&self, question: PasswordStart) -> Result<Frame, No> {
        let PasswordStart {
            now,
            token,
            request,
        } = question;
        let found = on(&self.reader, move |db| {
            db.find_access(&TokenHash(*token), now)
        });
        let access = found.await??.ok_or(AuthRefusal::NotKnown)?;
        if access.origin != Origin::Login {
            return Err(AuthRefusal::NotFromLogin.into());
        }
        let response = on(&self.guesses, move |guesses| {
            guesses.password_start(access.account, access.device, &request)
        });
        frame(&AuthToCore::PasswordAnswer(split(&response.await??)?))
    }

    async fn password_finish(&self, question: PasswordFinish) -> Result<Frame, No> {
        let changed = on(&self.writer, move |db| {
            let record = password_finish(joined(&*question.upload)?)?;
            Ok::<_, No>(db.change_password(&TokenHash(*question.token), &record, question.now)?)
        });
        match changed.await?? {
            PasswordChange::Stored => frame(&AuthToCore::Done),
            PasswordChange::InvalidToken => Err(AuthRefusal::NotKnown.into()),
            PasswordChange::NotFromLogin => Err(AuthRefusal::NotFromLogin.into()),
        }
    }

    /// An enrolment is for an account without a record, a recovery for one with a record. Any other start is refused
    /// before the budget of the account and before the password function, and moves neither.
    async fn register_start(&self, question: RegisterStart) -> Result<Frame, No> {
        let account = AccountId(question.account.0);
        let record = on(&self.reader, move |db| db.has_record(account)).await??;
        match (question.first, record) {
            (true, true) => return Err(AuthRefusal::AlreadyStored.into()),
            // `vault-core` never asks this: a recovery key without a record cannot be stored.
            (false, false) => return Err(AuthRefusal::Failed.into()),
            _ => {}
        }
        let response = on(&self.guesses, move |guesses| {
            guesses.register_start(account, &question.request)
        });
        frame(&AuthToCore::PasswordAnswer(split(&response.await??)?))
    }

    async fn enrol(&self, question: Enrol) -> Result<Frame, No> {
        let Enrol {
            account,
            device,
            pubkey,
            upload,
            recovery,
        } = question;
        let (device, key) = device_key(account, device, pubkey);
        self.register(key, upload, move |db, key, record| {
            match db.enrol(device, key, record, &recovery)? {
                Enrolled::Done => Ok(()),
                Enrolled::AlreadyStored => Err(AuthRefusal::AlreadyStored.into()),
            }
        })
        .await
    }

    async fn recover(&self, question: Recover) -> Result<Frame, No> {
        let Recover {
            account,
            device,
            pubkey,
            upload,
            body,
        } = question;
        let (device, key) = device_key(account, device, pubkey);
        self.register(key, upload, move |db, key, record| {
            match db.recover(device, key, record, &body)? {
                Recovered::Done => Ok(()),
                Recovered::UnknownAccount => Err(AuthRefusal::NotKnown.into()),
                Recovered::AlreadyStored => Err(AuthRefusal::AlreadyStored.into()),
            }
        })
        .await
    }

    /// Stores a record with its new device by `store`. It gives the account no try back (SCR-103).
    async fn register(
        &self,
        key: DeviceKey,
        upload: Zeroizing<[[u8; 32]; 6]>,
        store: impl FnOnce(&mut AuthDb, &DeviceKey, &Record) -> Result<(), No> + Send + 'static,
    ) -> Result<Frame, No> {
        on(&self.writer, move |db| {
            let record = password_finish(joined(&*upload)?)?;
            store(db, &key, &record)
        })
        .await??;
        frame(&AuthToCore::Done)
    }

    async fn add_device(&self, question: AddDevice) -> Result<Frame, No> {
        let (device, key) = device_key(question.account, question.device, question.pubkey);
        match on(&self.writer, move |db| db.add_device(device, &key)).await? {
            Ok(()) => frame(&AuthToCore::Done),
            Err(Error::DeviceExists) => Err(AuthRefusal::AlreadyStored.into()),
            Err(error) => Err(error.into()),
        }
    }

    async fn find_recovery(&self, pubkey: [u8; 32]) -> Result<Frame, No> {
        let found = on(&self.reader, move |db| db.find_recovery(&pubkey)).await??;
        let found = found.ok_or(AuthRefusal::NotKnown)?;
        // All zero: there was none yet.
        let (device, body) = found.latest.map_or(([0; 16], [0; 32]), |latest| {
            (latest.device.0, latest.body_sha256)
        });
        frame(&AuthToCore::Recovery(Recovery {
            account: Uuid(found.account.0),
            device: Uuid(device),
            body,
        }))
    }

    fn log(&self, fault: Fault) {
        let mut faults = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(left_out) = faults.line(Instant::now()) {
            let (what, code) = fault.name();
            error!(
                "a question was answered with a failure",
                what = what,
                code = code,
                left_out = left_out
            );
        }
    }
}

impl Fault {
    /// What failed, and the code of SQLite or 0.
    fn name(self) -> (&'static str, i32) {
        match self {
            Self::Database(error) => name(error),
            Self::Opaque => ("OPAQUE", 0),
            Self::Panic => ("panic", 0),
            Self::Frame => ("frame", 0),
        }
    }
}

/// An error of the login database for a log line, and the code of SQLite or 0.
pub fn name(error: Error) -> (&'static str, i32) {
    use inkfold_tenancy::Error::{Migration, NoDatabase, Sqlite};
    match error {
        Error::ReadOnly => ("read only", 0),
        Error::Busy => ("busy", 0),
        Error::Time => ("time", 0),
        Error::NoRandomness => ("no randomness", 0),
        Error::DeviceExists => ("device exists", 0),
        Error::Damaged => ("damaged", 0),
        Error::Database(NoDatabase) => ("no database", 0),
        Error::Database(Sqlite { code } | Migration { code, .. }) => ("database", code),
        Error::Database(_) => ("database", 0),
    }
}

/// Waits for its turn, and does one call on a thread for blocking work.
async fn on<T: Send + 'static, R: Send + 'static>(
    place: &Arc<Mutex<T>>,
    call: impl FnOnce(&mut T) -> R + Send + 'static,
) -> Result<R, JoinError> {
    let mut place = Arc::clone(place).lock_owned().await;
    spawn_blocking(move || call(&mut place)).await
}

/// How often a busy database is asked at the start, and the pause in between. Each time SQLite itself waits up to 5 s.
const TRIES: u32 = 5;
const PAUSE: Duration = Duration::from_millis(200);

fn patiently<T>(mut call: impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
    for _ in 1..TRIES {
        match call() {
            Err(Error::Busy) => std::thread::sleep(PAUSE),
            other => return other,
        }
    }
    call()
}

fn frame(answer: &AuthToCore<'_>) -> Result<Frame, No> {
    // Room for all of it at once: a buffer that grows leaves its old memory behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(AuthToCore::LARGEST_FRAME));
    answer.write(&mut bytes)?;
    Ok(bytes)
}

fn pair_frame(pair: &Pair) -> Result<Frame, No> {
    frame(&AuthToCore::Pair(inkfold_evp::Pair {
        access: text(&pair.access_token)?,
        refresh: text(&pair.refresh_token)?,
        expires_in: whole_seconds(pair.expires_in)?,
    }))
}

fn wait_frame(seconds: u64) -> Result<Frame, No> {
    let seconds = whole_seconds(seconds)?;
    frame(&AuthToCore::Wait(Wait { seconds }))
}

fn device_key(account: Uuid, device: Uuid, pubkey: [u8; 32]) -> (DeviceId, DeviceKey) {
    let account = AccountId(account.0);
    (DeviceId(device.0), DeviceKey { account, pubkey })
}

fn text(text: &str) -> Result<&[u8; 43], No> {
    text.as_bytes().try_into().map_err(|_| Fault::Frame.into())
}

fn whole_seconds(seconds: u64) -> Result<u16, No> {
    seconds.try_into().map_err(|_| Fault::Frame.into())
}

/// The arrays of a frame as OPAQUE takes them. The lengths are constants, so neither this nor [`split`] can fail.
fn joined<const N: usize>(parts: &[[u8; 32]]) -> Result<&[u8; N], login::Refusal> {
    let bytes = parts.as_flattened().try_into();
    bytes.map_err(|_| login::Refusal::Internal)
}

fn split<const N: usize>(bytes: &[u8]) -> Result<[[u8; 32]; N], No> {
    let (parts, _) = bytes.as_chunks();
    parts.try_into().map_err(|_| Fault::Frame.into())
}

#[cfg(test)]
mod tests;
