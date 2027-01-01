//! The calls without a token over the gate (card T22d4d; SCR-060, decision 5). **The one file that revokes a device for a
//! reused refresh token** (SCR-063, change 2). Nothing here logs.
//!
//! It also drops the `jti` cache of that device (card T22d4e), and only when the revocation is stored: a device that may
//! still be registered must keep its cache, or a copy of a used proof would pass again.

use inkfold_authsvc::gate::{self, Signed};
use inkfold_authsvc::tokens::Pair;
use inkfold_wire::{
    Dpop, FixedBytes, LoginStart, LoginStartAnswer, RefreshRequest, TokenPair, TokenText,
    UnsignedInt, write,
};

use super::{Callers, nonce};
use crate::http::answer::{Answer, Refusal, Secret};
use crate::http::serve::{Finish, Strangers, Told};

/// `expires_in`: the 15 minutes of B5.7 (SCR-060), and not what is left when the answer is sent.
const EXPIRES_IN: u64 = 900;

impl<C: Fn() -> u64 + Send + Sync + 'static> Callers<C> {
    /// As [`Callers::told`], and a failed login, which a call with a token cannot meet. A revoked device and a damaged
    /// key at a login have been hidden by the gate.
    fn open_refused(&self, refused: &gate::Refused) -> Told {
        let (answer, nonce) = self.told(refused);
        match refused.why {
            gate::Refusal::LoginFailed => (Answer::Refused(Refusal::LoginFailed), nonce),
            _ => (answer, nonce),
        }
    }
}

/// The tokens in the bytes of the answer. The bytes are wiped when they are sent.
fn tokens(pair: Pair) -> Answer {
    let Ok(expires_in) = UnsignedInt::try_from(EXPIRES_IN) else {
        return Answer::Refused(Refusal::Fault);
    };
    let body = TokenPair {
        access_token: TokenText::from(pair.access_token),
        token_type: Dpop::Dpop,
        expires_in,
        refresh_token: TokenText::from(pair.refresh_token),
    };
    write(&body).map_or(Answer::Refused(Refusal::Fault), |bytes| {
        Answer::Secret(Secret::new(bytes))
    })
}

impl<C: Fn() -> u64 + Send + Sync + 'static> Strangers for Callers<C> {
    async fn login_start(&self, body: LoginStart, signed: Signed<'_>) -> Told {
        let now = (self.clock)();
        let call = self
            .gate
            .login_start(body.device_id, &body.ke1.0, &signed, now);
        match call.await {
            Ok(answer) => {
                let ke2 = LoginStartAnswer {
                    ke2: FixedBytes(answer.value),
                };
                let done = write(&ke2).map_or(Answer::Refused(Refusal::Fault), Answer::Done);
                (done, nonce(&answer.nonce))
            }
            Err(refused) => self.open_refused(&refused),
        }
    }

    async fn login_finish(&self, body: Finish, signed: Signed<'_>) -> Told {
        let now = (self.clock)();
        let call = self.gate.login_finish(body.device, &body.ke3, &signed, now);
        match call.await {
            Ok(answer) => (tokens(answer.value), nonce(&answer.nonce)),
            Err(refused) => self.open_refused(&refused),
        }
    }

    async fn refresh(&self, body: RefreshRequest, signed: Signed<'_>) -> Told {
        let device = body.device_id;
        let token = body.refresh_token.as_str();
        let now = (self.clock)();
        match self.gate.refresh(device, token, &signed, now).await {
            Ok(answer) => (tokens(answer.value), nonce(&answer.nonce)),
            // The account's state does not matter here: the gate has looked at the reuse before it.
            Err(refused) if refused.why == gate::Refusal::Reused => {
                let stored = self.devices.revoke_reused(device, (self.clock)()).await;
                // No `.await` may stand between: the deadline can end the call there, with the revocation stored.
                if stored.is_ok() {
                    self.gate.forget_device(device);
                }
                let refusal = stored.map_or(Refusal::Fault, |()| Refusal::Revoked);
                let nonce = refused.nonce.as_ref().and_then(nonce);
                (Answer::Refused(refusal), nonce)
            }
            Err(refused) => self.open_refused(&refused),
        }
    }
}
