//! The order of the three calls of an enrolment, and its two files (card T37e2): behind rows 1b to 4, the fields, the
//! first step of the proof before a byte of the body, a place and a share, the body, and then the call. This file
//! knows no kind of key and no account but the one it charges the body to.

use std::net::IpAddr;
use std::sync::Arc;

use hyper::body::{Bytes, Incoming};
use hyper::header::{AUTHORIZATION, CONTENT_ENCODING, HeaderValue};
use hyper::http::request::Parts;
use inkfold_authsvc::gate::joining::{Head, peer_group};
use inkfold_wire::{ENROL_ACCOUNT_BODY, SMALL_BODY};
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::answer::{Answer, Refusal};
use super::body::{Failure, gather};
use super::path::{Enrol, EnrolCall};
use super::serve::{
    Begun, Checks, DPOP, Server, Stop, Told, Way, Work, fields_of_a_body, length, only,
};
use crate::ports::Store;

/// The page at the enrolment's address (SCR-070, decision 2).
const PAGE: &[u8] = b"Install the app, then scan the code.\n";

pub(super) async fn answer<C: Checks, W: Work<Accepted = C::Accepted>, S: Store>(
    server: &Arc<Server<C, W, S>>,
    target: Enrol,
    head: &Parts,
    body: Incoming,
    way: &mut Way,
    peer: IpAddr,
) -> Result<Answer, Stop> {
    let declared = length(&body);
    let wrong = Refusal::NotRequest;
    let call = match target {
        Enrol::Call(call) => call,
        Enrol::Page | Enrol::Install => {
            if declared != Some(0) || head.headers.contains_key(CONTENT_ENCODING) {
                return Err(wrong.into());
            }
            return if target == Enrol::Page {
                let page = Bytes::from_static(PAGE);
                Ok(Answer::File("text/plain; charset=utf-8", page))
            } else {
                let stored = server.checks.descriptor().ok_or(Refusal::UnknownPath)?;
                Ok(Answer::File("application/octet-stream", stored))
            };
        }
    };
    if head.headers.contains_key(AUTHORIZATION) {
        return Err(wrong.into());
    }
    let limit = match call {
        EnrolCall::Account => ENROL_ACCOUNT_BODY.bytes,
        EnrolCall::PasswordStart | EnrolCall::Activate => SMALL_BODY.bytes,
    };
    fields_of_a_body(
        &head.headers,
        "application/json",
        wrong,
        declared,
        limit,
        wrong,
    )?;

    let begun = match first_step(server, call, head, peer).await? {
        Ok(begun) => begun,
        Err((answer, nonce)) => {
            way.nonce = nonce;
            return Ok(answer);
        }
    };
    way.nonce = begun.nonce;

    let place = match call {
        EnrolCall::Account => {
            let place = server.enrolments.take(begun.account);
            Some(place.ok_or(Refusal::NotServing)?)
        }
        EnrolCall::PasswordStart | EnrolCall::Activate => None,
    };
    let most = declared.unwrap_or(limit);
    let share = server.ceiling.take(2 * most).ok_or(Refusal::NotServing)?;
    let body = match gather(body, most, server.limits.piece, server.limits.body).await {
        Ok(body) => body,
        Err(Failure::TooLong) => return Err(wrong.into()),
        Err(Failure::Gone) => return Err(Stop::Closed),
    };
    way.closes = false;
    let (bytes, sha256) = (Zeroizing::new(body.bytes), body.sha256);

    // In a task of its own: a client that leaves does not end an enrolment between two writes. The call has its own
    // task again, so that a deadline that passes stops the wait and never the writes.
    let asking = Arc::clone(server);
    let asked = tokio::spawn(async move {
        let second = asking.checks.after_body(begun.step, bytes, sha256);
        let (run, nonce) = match asking.in_time(second).await {
            Ok(done) => done,
            Err(fault) => return (Ok(Answer::Refused(fault)), None),
        };
        let run = match run {
            Ok(run) => run,
            Err(refused) => return (Ok(refused), nonce),
        };
        let work = tokio::spawn(async move {
            let answer = run.await;
            drop((place, share));
            answer
        });
        // Past the deadline it is not known what has changed, and `500` would say that nothing has.
        match timeout(asking.limits.work, work).await {
            Ok(Ok(answer)) => (Ok(answer), nonce),
            Ok(Err(_)) | Err(_) => (Err(Stop::Closed), nonce),
        }
    });
    let (answer, nonce) = asked.await.map_err(|_| Stop::Closed)?;
    way.nonce = nonce.or(way.nonce.take());
    answer
}

/// Bound the proof and lookup independently of the body or the waiting connection.
async fn first_step<C: Checks, W: Work<Accepted = C::Accepted>, S: Store>(
    server: &Arc<Server<C, W, S>>,
    call: EnrolCall,
    head: &Parts,
    peer: IpAddr,
) -> Result<Result<Begun<C::Joining>, Told>, Refusal> {
    let install = Arc::clone(&server.strangers)
        .try_acquire_owned()
        .map_err(|_| Refusal::NotServing)?;
    let peer_place = server
        .joining_peers
        .take(peer_group(peer))
        .ok_or(Refusal::NotServing)?;
    // Release the peer entry first, including on unwind, so the global limit also bounds the peer table.
    let admission = (peer_place, install);

    let proof = only(&head.headers, DPOP).cloned();
    let method = head.method.clone();
    let path = head.uri.path().to_owned();
    let checking = Arc::clone(server);
    // The request may stop waiting while a lookup still runs, including work in a blocking thread.
    let first = tokio::spawn(async move {
        let signed = Head {
            proof: proof.as_ref().map(HeaderValue::as_bytes),
            method: method.as_str(),
            base: &checking.base,
            path: &path,
            address: peer,
        };
        let result = checking.checks.before_body(call, signed).await;
        drop(admission);
        result
    });
    server.in_time(first).await?.map_err(|_| Refusal::Fault)
}

#[cfg(test)]
pub(super) mod tests;
