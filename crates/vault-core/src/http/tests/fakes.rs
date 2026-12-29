//! The check of the caller and the work, which record every call.

use std::future::ready;
use std::sync::{Arc, Mutex};

use hyper::body::{Body, Bytes, Incoming};

use crate::http::answer::{Answer, Nonce};
use crate::http::path::Route;
use crate::http::serve::{Caller, Checks, FirstStep, Work};

pub const NONCE: &str = "example-nonce-2";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    Serving,
    Token(String),
    /// The token, the proof, the method, the URL.
    FirstStep(String, String, String, String),
    /// The route, the account, and the declared length.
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

pub struct World {
    pub serving: bool,
    pub token_lives: bool,
    pub step: Step,
    /// What the work answers. `None` closes the connection.
    pub answer: Option<Bytes>,
    pub calls: Mutex<Vec<Call>>,
}

impl Default for World {
    /// Every check passes. The caller's account is `mine`.
    fn default() -> Self {
        Self {
            serving: true,
            token_lives: true,
            step: Step::Passed,
            answer: Some(Bytes::from_static(b"done")),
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
}

impl Checks for Arc<World> {
    type Token = String;

    fn serving(&self) -> impl Future<Output = bool> + Send {
        self.record(Call::Serving);
        ready(self.serving)
    }

    fn token(&self, text: &str) -> impl Future<Output = Option<String>> + Send {
        self.record(Call::Token(text.into()));
        ready(self.token_lives.then(|| text.into()))
    }

    fn first_step(
        &self,
        token: String,
        proof: &str,
        method: &str,
        url: &str,
    ) -> impl Future<Output = FirstStep> + Send {
        self.record(Call::FirstStep(
            token,
            proof.into(),
            method.into(),
            url.into(),
        ));
        let nonce = Nonce::new(NONCE).unwrap();
        ready(match self.step {
            Step::Passed => FirstStep::Passed(
                Caller {
                    account: "mine".into(),
                },
                nonce,
            ),
            Step::Revoked => FirstStep::Revoked,
            Step::WantsNonce => FirstStep::WantsNonce(nonce),
            Step::NotValid => FirstStep::NotValid,
            Step::Fault => FirstStep::Fault,
            Step::Suspended => FirstStep::Suspended(nonce),
            Step::NotActive => FirstStep::NotActive(nonce),
            Step::PasswordLoginNeeded => FirstStep::PasswordLoginNeeded(nonce),
        })
    }
}

/// The route with its texts, which its own `Debug` leaves out.
fn named(route: Route<'_>) -> String {
    match route {
        Route::Upload { account } => format!("Upload {{ account: {account:?} }}"),
        Route::Download { account, blob } => {
            format!("Download {{ account: {account:?}, blob: {blob:?} }}")
        }
        other => format!("{other:?}"),
    }
}

impl Work for Arc<World> {
    fn run(
        &self,
        route: Route<'_>,
        caller: Caller,
        body: Incoming,
    ) -> impl Future<Output = Option<Answer>> + Send {
        let declared = body.size_hint().exact();
        self.record(Call::Work(named(route), caller.account, declared));
        ready(self.answer.clone().map(Answer::Done))
    }
}
