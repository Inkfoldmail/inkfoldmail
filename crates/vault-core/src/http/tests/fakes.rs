//! The check of the caller and the work, which record every call.

use std::future::{pending, ready};
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper::body::Bytes;
use inkfold_authsvc::gate::joining::Head;
use inkfold_authsvc::gate::{Purpose, Signed};
use inkfold_wire::{LoginStart, RefreshRequest};
use tokio::task::spawn_blocking;
use zeroize::Zeroizing;

use tokio::time::sleep;

use crate::fakes::{FakeStore, MINE};
use crate::http::answer::{Answer, Nonce, Refusal};
use crate::http::path::EnrolCall;
use crate::http::path::Route;
use crate::http::serve::{
    Begun, Caller, Checks, Ended, Finish, FirstStep, Joins, Looked, Run, Strangers, Told, Work,
};
use crate::ports::{self, AccountId, BlobId, Opened, Store, Stored};

pub const NONCE: &str = "example-nonce-2";
/// The caller's account, unless the token says another: [`MINE`] in the form of SCR-053.
pub const ME: &str = "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1";
/// The blob of the caller that an email names. Its bytes are `blob`.
pub const BLOB: BlobId = BlobId([0xb1; 16]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    Serving,
    Token(String),
    /// The token, the proof, the method, the URL.
    FirstStep(String, String, String, String),
    /// The account, what the first step left for it, and the hash of the body.
    SecondStep(String, String, [u8; 32]),
    /// The body.
    Read(Vec<u8>),
    /// The account.
    StillAllowed(String),
    /// The store takes an upload. The fake has not read it yet.
    Put(AccountId),
    /// The store opens a blob.
    Open(AccountId, BlobId),
    /// The route, the account, and the length of the body.
    Work(String, String, Option<u64>),
}

/// The answer of the first step.
#[derive(Clone, Copy, Debug)]
pub enum Step {
    Passed,
    Revoked,
    WantsNonce,
    NotValid,
    Fault,
    Suspended,
    NotActive,
    PasswordLoginNeeded,
}

/// A call that never answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hangs {
    Serving,
    Token,
    FirstStep,
    SecondStep,
    StillAllowed,
    /// The store, which a test holds back by itself.
    Upload,
}

type Reading = Box<dyn Fn(&[u8]) + Send + Sync>;

#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one switch of a fake"
)]
pub struct World {
    pub serving: bool,
    pub token_lives: bool,
    /// The time that the token still has.
    pub lives: Duration,
    pub step: Step,
    pub hangs: Option<Hangs>,
    /// What the second step and `still_allowed` find. A test can change it while a body arrives.
    pub ended: Mutex<Option<Ended>>,
    /// What the work says to a body.
    pub unread: Mutex<Option<Refusal>>,
    /// Runs inside `read`, in its thread, with the body.
    pub reading: Reading,
    /// Runs inside the work, in its thread, with the account.
    pub during: Box<dyn Fn(&str) + Send + Sync>,
    /// What the work answers. `None` closes the connection.
    pub answer: Option<Vec<u8>>,
    /// Where the bytes of the last answer stand.
    pub answered_at: Mutex<Option<usize>>,
    /// Instead of `answer`.
    pub nothing: bool,
    /// Instead of `answer`.
    pub refused: Option<Refusal>,
    /// Of each caller that ran, whether it came from `still_allowed`.
    pub looked_up_again: Mutex<Vec<bool>>,
    pub store: FakeStore,
    pub calls: Mutex<Vec<Call>>,
    /// Whether the first step of a call of an enrolment passes. Otherwise it is a fault.
    pub enrolment_passes: bool,
    /// How long part A of an enrolment takes, which then answers `204`. `None`: the second step is a fault.
    pub enrolment_run: Option<Duration>,
}

impl Default for World {
    /// Every check passes. The caller's account is [`ME`].
    fn default() -> Self {
        Self {
            serving: true,
            token_lives: true,
            lives: Duration::from_mins(15),
            step: Step::Passed,
            hangs: None,
            ended: Mutex::default(),
            unread: Mutex::default(),
            reading: Box::new(|_| ()),
            during: Box::new(|_| ()),
            answer: Some(b"done".into()),
            answered_at: Mutex::default(),
            nothing: false,
            refused: None,
            looked_up_again: Mutex::default(),
            store: FakeStore {
                blobs: vec![(MINE, BLOB, b"blob")],
                ..FakeStore::default()
            },
            calls: Mutex::default(),
            enrolment_passes: false,
            enrolment_run: None,
        }
    }
}

impl World {
    pub fn answering(step: Step) -> Self {
        Self {
            step,
            ..Self::default()
        }
    }

    /// The calls since the last look.
    pub fn calls(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    fn record(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }

    async fn may_hang(&self, here: Hangs) {
        if self.hangs == Some(here) {
            pending::<()>().await;
        }
    }

    fn found(&self) -> Result<(), Ended> {
        self.ended.lock().unwrap().map_or(Ok(()), Err)
    }
}

/// An account that only the second step gives, and whether it has been looked up again since.
pub struct Accepted(pub String, bool);

// No test of this file sends a call without a token.
impl Strangers for Arc<World> {
    fn login_start(&self, _: LoginStart, _: Signed<'_>) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }

    fn login_finish(&self, _: Finish, _: Signed<'_>) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }

    fn refresh(&self, _: RefreshRequest, _: Signed<'_>) -> impl Future<Output = Told> + Send {
        ready((Answer::Refused(Refusal::Fault), None))
    }
}

// For the tests of the share in `ceiling.rs` and of the deadlines in `limits.rs`. The order is `http/joining.rs`.
impl Joins for Arc<World> {
    type Joining = ();

    async fn before_body(&self, _: EnrolCall, _: Head<'_>) -> Result<Begun<()>, Told> {
        self.may_hang(Hangs::FirstStep).await;
        if !self.enrolment_passes {
            return Err((Answer::Refused(Refusal::Fault), None));
        }
        Ok(Begun {
            step: (),
            account: AccountId(*b"an invited one.."),
            nonce: Nonce::new(NONCE),
        })
    }

    async fn after_body(
        &self,
        (): (),
        _: Zeroizing<Vec<u8>>,
        _: [u8; 32],
    ) -> (Result<Run, Answer>, Option<Nonce>) {
        self.may_hang(Hangs::SecondStep).await;
        let run = self.enrolment_run.map(|takes| -> Run {
            Box::pin(async move {
                sleep(takes).await;
                Answer::Nothing
            })
        });
        (run.ok_or(Answer::Refused(Refusal::Fault)), None)
    }

    fn descriptor(&self) -> Option<Bytes> {
        None
    }
}

impl Checks for Arc<World> {
    type Token = String;
    type Step = String;
    type Accepted = Accepted;

    async fn serving(&self) -> bool {
        self.record(Call::Serving);
        self.may_hang(Hangs::Serving).await;
        self.serving
    }

    async fn token(&self, text: &str) -> Result<Option<String>, Ended> {
        self.record(Call::Token(text.into()));
        self.may_hang(Hangs::Token).await;
        Ok(self.token_lives.then(|| text.into()))
    }

    /// The token `of-` and a name is one of that account.
    async fn first_step(
        &self,
        token: String,
        proof: &str,
        method: &str,
        url: &str,
        _: Purpose,
    ) -> FirstStep<String> {
        let account = token.strip_prefix("of-").unwrap_or(ME).to_owned();
        self.record(Call::FirstStep(
            token,
            proof.into(),
            method.into(),
            url.into(),
        ));
        self.may_hang(Hangs::FirstStep).await;
        let nonce = Nonce::new(NONCE).unwrap();
        match self.step {
            Step::Passed => {
                let step = proof.into();
                let lives = self.lives;
                let caller = Caller {
                    account,
                    lives,
                    step,
                };
                FirstStep::Passed(caller, nonce)
            }
            Step::Revoked => FirstStep::Refused(Ended::Revoked, None),
            Step::WantsNonce => FirstStep::Refused(Ended::WantsNonce, Some(nonce)),
            Step::NotValid => FirstStep::Refused(Ended::NotValid, None),
            Step::Fault => FirstStep::Refused(Ended::Fault, None),
            Step::Suspended => FirstStep::Refused(Ended::Suspended, Some(nonce)),
            Step::NotActive => FirstStep::Refused(Ended::NotActive, Some(nonce)),
            Step::PasswordLoginNeeded => {
                FirstStep::Refused(Ended::PasswordLoginNeeded, Some(nonce))
            }
        }
    }

    async fn second_step(&self, caller: Caller<String>, sha256: [u8; 32]) -> Looked<Accepted> {
        let Caller { account, step, .. } = caller;
        self.record(Call::SecondStep(account.clone(), step, sha256));
        self.may_hang(Hangs::SecondStep).await;
        (self.found().map(|()| Accepted(account, false)), None)
    }

    async fn still_allowed(&self, caller: Accepted) -> Looked<Accepted> {
        self.record(Call::StillAllowed(caller.0.clone()));
        self.may_hang(Hangs::StillAllowed).await;
        (self.found().map(|()| Accepted(caller.0, true)), None)
    }

    // The fake has no work of its own for the three: it reads and runs as the work does, so that a test sees the same.
    async fn log_out(&self, caller: Accepted) -> Told {
        read_and_run(self, Route::Logout, caller, Vec::new()).await
    }

    async fn password_start(&self, caller: Accepted, body: Vec<u8>) -> Told {
        read_and_run(self, Route::PasswordStart, caller, body).await
    }

    async fn password_finish(&self, caller: Accepted, body: Zeroizing<Vec<u8>>) -> Told {
        read_and_run(self, Route::PasswordFinish, caller, body.to_vec()).await
    }
}

async fn read_and_run(world: &Arc<World>, route: Route, caller: Accepted, body: Vec<u8>) -> Told {
    let world = Arc::clone(world);
    let done = spawn_blocking(move || match world.read(&route, body) {
        Ok(bytes) => world.run(route, caller, bytes),
        Err(refusal) => Some(Answer::Refused(refusal)),
    });
    let answer = done.await.ok().flatten();
    (answer.unwrap_or(Answer::Refused(Refusal::Fault)), None)
}

impl Work for Arc<World> {
    type Accepted = Accepted;
    type Request = usize;

    fn read(&self, _: &Route, body: Vec<u8>) -> Result<usize, Refusal> {
        (self.reading)(&body);
        let bytes = body.len();
        self.record(Call::Read(body));
        self.unread.lock().unwrap().map_or(Ok(bytes), Err)
    }

    fn run(&self, route: Route, caller: Accepted, bytes: usize) -> Option<Answer> {
        let Accepted(account, again) = caller;
        self.looked_up_again.lock().unwrap().push(again);
        let bytes = u64::try_from(bytes).unwrap();
        self.record(Call::Work(
            format!("{route:?}"),
            account.clone(),
            Some(bytes),
        ));
        (self.during)(&account);
        if self.nothing {
            return Some(Answer::Nothing);
        }
        if let Some(refusal) = self.refused {
            return Some(Answer::Refused(refusal));
        }
        let answer = self.answer.clone()?;
        *self.answered_at.lock().unwrap() = Some(answer.as_ptr().addr());
        Some(Answer::Done(answer))
    }
}

impl Store for Arc<World> {
    fn put(
        &self,
        account: AccountId,
        body: &mut dyn Read,
        most: u64,
    ) -> Result<Stored, ports::Refusal> {
        self.record(Call::Put(account));
        self.store.put(account, body, most)
    }

    fn open(&self, account: AccountId, blob: BlobId) -> Result<Opened, ports::Refusal> {
        self.record(Call::Open(account, blob));
        self.store.open(account, blob)
    }
}
