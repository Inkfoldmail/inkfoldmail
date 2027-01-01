//! Login start, login finish and refresh: the calls without a token (card T22d4d). The order is that of SCR-060,
//! decision 5, "The order for the three calls without a token", behind rows 1 to 4: the fields, the body, a place and
//! a share, the JSON, and then one call of the gate, which has row 7 and all that is behind it. The body comes before
//! the place (CTO, on the review of card T22d4d): a connection that sends none holds no place.

use std::sync::Arc;

use hyper::body::Incoming;
use hyper::header::AUTHORIZATION;
use hyper::http::request::Parts;
use inkfold_authsvc::gate::Signed;
use inkfold_wire::{Budget, Error, LoginFinish, LoginStart, RefreshRequest, read};
use zeroize::{Zeroize, Zeroizing};

use super::answer::{Answer, Refusal};
use super::body::{Failure, gather};
use super::path::Open;
use super::serve::{Checks, DPOP, Finish, Server, Stop, Way, Work, fields_of_a_body, length, only};
use crate::ports::Store;

/// SCR-060, decision 5: a body of these calls, and what its JSON may take.
const MOST: usize = 4_096;
const BODY: Budget = Budget {
    bytes: MOST,
    items: 8,
    depth: 1,
};

/// A body that has been read.
enum Request {
    LoginStart(LoginStart),
    LoginFinish(Finish),
    Refresh(RefreshRequest),
}

pub(super) async fn answer<C: Checks, W: Work<Accepted = C::Accepted>, S: Store>(
    server: &Arc<Server<C, W, S>>,
    call: Open,
    head: &Parts,
    body: Incoming,
    way: &mut Way,
) -> Result<Answer, Stop> {
    let declared = length(&body);
    // No token belongs here, whatever its form.
    if head.headers.contains_key(AUTHORIZATION) {
        return Err(Refusal::NotRequest.into());
    }
    let wrong = Refusal::NotRequest;
    fields_of_a_body(
        &head.headers,
        "application/json",
        wrong,
        declared,
        MOST,
        wrong,
    )?;
    let most = declared.unwrap_or(MOST);
    let body = match gather(body, most, server.limits.piece, server.limits.body).await {
        Ok(body) => body,
        Err(Failure::TooLong) => return Err(wrong.into()),
        Err(Failure::Gone) => return Err(Stop::Closed),
    };
    way.closes = false;
    let bytes = Zeroizing::new(body.bytes);
    // Nobody can be charged before a proof, so a stranger is bounded by the install's places (D4-8).
    let place = Arc::clone(&server.strangers).try_acquire_owned();
    let place = place.map_err(|_| Refusal::NotServing)?;
    let share = server.ceiling.take(2 * most).ok_or(Refusal::NotServing)?;
    let request = match call {
        Open::LoginStart => read(&bytes, &mut { BODY }).map(Request::LoginStart),
        Open::LoginFinish => {
            let mut body = read::<LoginFinish>(&bytes, &mut { BODY });
            // Filled and wiped where they stand: no copy of KE3 is made on the way to the heap.
            let mut ke3 = Box::new(Zeroizing::new([0; 64]));
            if let Ok(body) = &mut body {
                ke3.copy_from_slice(&body.ke3.0);
                body.ke3.0.zeroize();
            }
            body.map(|body| {
                Request::LoginFinish(Finish {
                    device: body.device_id,
                    ke3,
                })
            })
        }
        Open::Refresh => read(&bytes, &mut { BODY }).map(Request::Refresh),
    };
    drop(bytes);
    let request = request.map_err(not_read)?;

    let proof = only(&head.headers, DPOP).map(|proof| proof.as_bytes().to_vec());
    let url = format!("{}{}", server.base, head.uri.path());
    let body_sha256 = body.sha256;
    let asking = Arc::clone(server);
    // In a task of its own, as a logout: a client that leaves does not end the revocation of a reused token. The task
    // keeps the place until it is answered.
    let asked = tokio::spawn(async move {
        let signed = Signed {
            proof: proof.as_deref(),
            method: "POST",
            url: &url,
            body_sha256,
        };
        let checks = &asking.checks;
        let told = match request {
            Request::LoginStart(body) => asking.in_time(checks.login_start(body, signed)).await,
            Request::LoginFinish(body) => asking.in_time(checks.login_finish(body, signed)).await,
            Request::Refresh(body) => asking.in_time(checks.refresh(body, signed)).await,
        };
        drop((place, share));
        told
    });
    let (answer, nonce) = asked.await.map_err(|_| Refusal::Fault)??;
    way.nonce = nonce;
    Ok(answer)
}

/// Not JSON is `notJSON`; any other fault of a body is `notRequest`.
fn not_read(error: Error) -> Refusal {
    match error {
        Error::Malformed | Error::DuplicateKey => Refusal::NotJson,
        Error::BytesSpent
        | Error::ItemsSpent
        | Error::DepthSpent
        | Error::WrongShape
        | Error::Unwritable => Refusal::NotRequest,
    }
}

#[cfg(test)]
mod tests;
