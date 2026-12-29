//! The check of the caller and the work, which record every call.

use std::future::pending;
use std::sync::{Arc, Mutex};

use hyper::body::{Body, Incoming};

use crate::http::answer::{Answer, Nonce, Refusal};
use crate::http::path::Route;
use crate::http::serve::{Caller, Checks, Ended, FirstStep, Work};

pub const NONCE: &str = "example-nonce-2";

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
    /// The route, the account, and the length of the body; for an upload the declared one.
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
    Upload,
}

type Reading = Box<dyn Fn(&[u8]) + Send + Sync>;

pub struct World {
    pub serving: bool,
    pub token_lives: bool,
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
    pub calls: Mutex<Vec<Call>>,
}

impl Default for World {
    /// Every check passes. The caller's account is `mine`.
    fn default() -> Self {
        Self {
            serving: true,
            token_lives: true,
            step: Step::Passed,
            hangs: None,
            ended: Mutex::default(),
            unread: Mutex::default(),
            reading: Box::new(|_| ()),
            during: Box::new(|_| ()),
            answer: Some(b"done".into()),
            answered_at: Mutex::default(),
            nothing: false,
            calls: Mutex::default(),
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

/// An account that only the second step gives.
pub struct Accepted(String);

impl Checks for Arc<World> {
    type Token = String;
    type Step = String;
    type Accepted = Accepted;

    async fn serving(&self) -> bool {
        self.record(Call::Serving);
        self.may_hang(Hangs::Serving).await;
        self.serving
    }

    async fn token(&self, text: &str) -> Option<String> {
        self.record(Call::Token(text.into()));
        self.may_hang(Hangs::Token).await;
        self.token_lives.then(|| text.into())
    }

    /// The token `of-` and a name is one of that account.
    async fn first_step(
        &self,
        token: String,
        proof: &str,
        method: &str,
        url: &str,
    ) -> FirstStep<String> {
        let account = token.strip_prefix("of-").unwrap_or("mine").to_owned();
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
                FirstStep::Passed(Caller { account, step }, nonce)
            }
            Step::Revoked => FirstStep::Revoked,
            Step::WantsNonce => FirstStep::WantsNonce(nonce),
            Step::NotValid => FirstStep::NotValid,
            Step::Fault => FirstStep::Fault,
            Step::Suspended => FirstStep::Suspended(nonce),
            Step::NotActive => FirstStep::NotActive(nonce),
            Step::PasswordLoginNeeded => FirstStep::PasswordLoginNeeded(nonce),
        }
    }

    async fn second_step(
        &self,
        caller: Caller<String>,
        sha256: [u8; 32],
    ) -> Result<Accepted, Ended> {
        let Caller { account, step } = caller;
        self.record(Call::SecondStep(account.clone(), step, sha256));
        self.may_hang(Hangs::SecondStep).await;
        self.found().map(|()| Accepted(account))
    }

    async fn still_allowed(&self, caller: &Accepted) -> Result<(), Ended> {
        self.record(Call::StillAllowed(caller.0.clone()));
        self.may_hang(Hangs::StillAllowed).await;
        self.found()
    }
}

/// The route with its texts, which its own `Debug` leaves out.
fn named(route: &Route) -> String {
    match route {
        Route::Upload { account } => format!("Upload {{ account: {account:?} }}"),
        Route::Download { account, blob } => {
            format!("Download {{ account: {account:?}, blob: {blob:?} }}")
        }
        other => format!("{other:?}"),
    }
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

    fn run(&self, route: Route, Accepted(account): Accepted, bytes: usize) -> Option<Answer> {
        let bytes = u64::try_from(bytes).unwrap();
        self.record(Call::Work(named(&route), account.clone(), Some(bytes)));
        (self.during)(&account);
        if self.nothing {
            return Some(Answer::Nothing);
        }
        let answer = self.answer.clone()?;
        *self.answered_at.lock().unwrap() = Some(answer.as_ptr().addr());
        Some(Answer::Done(answer))
    }

    async fn upload(&self, account: &str, body: Incoming) -> Option<Answer> {
        let route = Route::Upload {
            account: account.into(),
        };
        let declared = body.size_hint().exact();
        self.record(Call::Work(named(&route), account.into(), declared));
        self.may_hang(Hangs::Upload).await;
        self.answer.clone().map(Answer::Done)
    }
}
