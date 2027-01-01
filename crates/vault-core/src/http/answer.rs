//! The closed list of answers (SCR-060, decisions 3 and 4), and the one function that writes them.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use hyper::body::{Body, Bytes, Frame, SizeHint};
use hyper::header::{
    ALLOW, CACHE_CONTROL, CONNECTION, CONTENT_DISPOSITION, CONTENT_TYPE, HeaderName, HeaderValue,
    RETRY_AFTER, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use hyper::{Response, StatusCode};
use tokio::sync::mpsc::Receiver;
use tokio::time::{Sleep, sleep};
use zeroize::Zeroize;

use super::ceiling::AnswerShare;

const DPOP_NONCE: HeaderName = HeaderName::from_static("dpop-nonce");
const PROBLEM: HeaderValue = HeaderValue::from_static("application/problem+json");
const JSON: HeaderValue = HeaderValue::from_static("application/json");
const OCTETS: HeaderValue = HeaderValue::from_static("application/octet-stream");
const BLOB: HeaderValue = HeaderValue::from_static(r#"attachment; filename="blob""#);

/// Why a request is refused. It carries no text of the input (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NotServing,
    UnknownPath,
    /// With the method that the path has.
    WrongMethod(&'static str),
    NotRequest,
    NotJson,
    NoCredentials,
    TokenNotValid,
    ProofNotValid,
    WantsNonce,
    Revoked,
    Suspended,
    PasswordLoginNeeded,
    Forbidden,
    RequestTooLong,
    /// `maxCallsInRequest`.
    TooManyCalls,
    /// `using` has a name that the Session does not show.
    UnknownCapability,
    UploadTooLong,
    /// `maxConcurrentRequests`.
    TooManyRequests,
    /// `maxConcurrentUpload`.
    TooManyUploads,
    OverQuota,
    /// A password change that must wait so many seconds.
    Wait(u64),
    /// A login that did not work, also a finish without a start.
    LoginFailed,
    /// The invite was used with another body (SCR-070, decision 6).
    InviteUsed,
    DeviceExists,
    EdgeUnreachable,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "T37f and T37g supply the call sites")
    )]
    StateMismatch,
    Fault,
}

impl Refusal {
    /// `401` and `405` have no body.
    fn status_and_body(self) -> (StatusCode, Option<&'static str>) {
        let (status, body) = match self {
            Self::NotServing => (
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"type":"urn:ietf:params:jmap:error:serverUnavailable","status":503}"#,
            ),
            Self::UnknownPath => (
                StatusCode::NOT_FOUND,
                r#"{"type":"urn:ietf:params:jmap:error:notFound","status":404}"#,
            ),
            Self::WrongMethod(_) => return (StatusCode::METHOD_NOT_ALLOWED, None),
            Self::NotRequest => (
                StatusCode::BAD_REQUEST,
                r#"{"type":"urn:ietf:params:jmap:error:notRequest","status":400}"#,
            ),
            Self::NotJson => (
                StatusCode::BAD_REQUEST,
                r#"{"type":"urn:ietf:params:jmap:error:notJSON","status":400}"#,
            ),
            Self::NoCredentials | Self::TokenNotValid | Self::ProofNotValid | Self::WantsNonce => {
                return (StatusCode::UNAUTHORIZED, None);
            }
            Self::Revoked => (
                StatusCode::FORBIDDEN,
                r#"{"type":"urn:x-inkfoldmail:error:deviceRevoked","status":403}"#,
            ),
            Self::Suspended => (
                StatusCode::FORBIDDEN,
                r#"{"type":"urn:x-inkfoldmail:error:accountSuspended","status":403}"#,
            ),
            Self::PasswordLoginNeeded => (
                StatusCode::FORBIDDEN,
                r#"{"type":"urn:x-inkfoldmail:error:passwordLoginNeeded","status":403}"#,
            ),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                r#"{"type":"urn:ietf:params:jmap:error:forbidden","status":403}"#,
            ),
            Self::RequestTooLong => (
                StatusCode::BAD_REQUEST,
                r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxSizeRequest"}"#,
            ),
            Self::TooManyCalls => (
                StatusCode::BAD_REQUEST,
                r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxCallsInRequest"}"#,
            ),
            Self::UnknownCapability => (
                StatusCode::BAD_REQUEST,
                r#"{"type":"urn:ietf:params:jmap:error:unknownCapability","status":400}"#,
            ),
            Self::UploadTooLong => (
                StatusCode::BAD_REQUEST,
                r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxSizeUpload"}"#,
            ),
            Self::TooManyRequests => (
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"type":"urn:ietf:params:jmap:error:limit","status":429,"limit":"maxConcurrentRequests"}"#,
            ),
            Self::TooManyUploads => (
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"type":"urn:ietf:params:jmap:error:limit","status":429,"limit":"maxConcurrentUpload"}"#,
            ),
            Self::OverQuota => (
                StatusCode::FORBIDDEN,
                r#"{"type":"urn:ietf:params:jmap:error:overQuota","status":403}"#,
            ),
            Self::Wait(_) => (
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"type":"urn:ietf:params:jmap:error:rateLimit","status":429}"#,
            ),
            Self::LoginFailed => (
                StatusCode::FORBIDDEN,
                r#"{"type":"urn:x-inkfoldmail:error:loginFailed","status":403}"#,
            ),
            Self::InviteUsed => (
                StatusCode::FORBIDDEN,
                r#"{"type":"urn:x-inkfoldmail:error:inviteUsed","status":403}"#,
            ),
            Self::DeviceExists => (
                StatusCode::FORBIDDEN,
                r#"{"type":"urn:x-inkfoldmail:error:deviceExists","status":403}"#,
            ),
            Self::EdgeUnreachable => (
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"type":"urn:x-inkfoldmail:error:edgeUnreachable","status":503}"#,
            ),
            Self::StateMismatch => (
                StatusCode::CONFLICT,
                r#"{"type":"urn:ietf:params:jmap:error:stateMismatch","status":409}"#,
            ),
            Self::Fault => (
                StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"type":"urn:ietf:params:jmap:error:serverFail","status":500}"#,
            ),
        };
        (status, Some(body))
    }

    /// `WWW-Authenticate` (SCR-060, decision 4).
    fn challenge(self) -> Option<&'static str> {
        match self {
            Self::NoCredentials => Some(r#"DPoP algs="EdDSA""#),
            Self::TokenNotValid => Some(r#"DPoP error="invalid_token", algs="EdDSA""#),
            Self::ProofNotValid => Some(r#"DPoP error="invalid_dpop_proof", algs="EdDSA""#),
            Self::WantsNonce => Some(r#"DPoP error="use_dpop_nonce", algs="EdDSA""#),
            _ => None,
        }
    }
}

/// What a request gets.
pub enum Answer {
    Refused(Refusal),
    /// `200` with these bytes, which are JSON.
    Done(Vec<u8>),
    /// As `Done`, for bytes that are wiped when they are sent.
    Secret(Secret),
    /// `200` with a blob.
    Blob(Pieces),
    /// `200` with bytes of this content type that are the same for everybody.
    File(&'static str, Bytes),
    /// `204`.
    Nothing,
}

/// The number of bytes and never the bytes: they are somebody's mail (INV-7).
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Done(bytes) => write!(f, "Done({} bytes)", bytes.len()),
            Self::Secret(secret) => write!(f, "Secret({} bytes)", secret.0.len()),
            Self::Blob(blob) => write!(f, "Blob({} bytes)", blob.left),
            Self::File(_, bytes) => write!(f, "File({} bytes)", bytes.len()),
            Self::Nothing => f.write_str("Nothing"),
        }
    }
}

/// The bytes of an answer with tokens. Wiped on drop: `hyper` drops them when it has taken them into its own buffer,
/// which we cannot wipe.
pub struct Secret(Vec<u8>);

impl Secret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for Secret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
        #[cfg(test)]
        WIPED.with_borrow_mut(|wiped| wiped.push(self.0.clone()));
        // The spare room too.
        self.0.zeroize();
    }
}

// What each `Secret` of this thread had in it after its wipe.
#[cfg(test)]
thread_local!(pub static WIPED: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) });

/// A nonce for a proof: visible ASCII, so that writing it into its field cannot fail.
#[derive(Clone, PartialEq, Eq)]
pub struct Nonce(HeaderValue);

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Nonce")
    }
}

impl Nonce {
    /// `None` if the text is empty or has another byte than 0x21 to 0x7E.
    pub fn new(text: &str) -> Option<Self> {
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        HeaderValue::from_str(text).ok().map(Self)
    }
}

/// Writes an answer. `hyper` adds `Date` and `Content-Length`.
///
/// `share` is held until the last byte of the answer is sent or given up.
///
/// `closes`: the server will not read the rest of the request, so a refusal ends the connection and says so.
pub(super) fn respond(
    answer: Answer,
    share: Option<AnswerShare>,
    nonce: Option<Nonce>,
    closes: bool,
) -> Response<Content> {
    let refusal = match answer {
        Answer::Done(bytes) => {
            let body = Bytes::from_owner(Held {
                bytes,
                _holds: share,
            });
            let mut response = finish(StatusCode::OK, Content::Whole(Some(body)), nonce);
            response.headers_mut().insert(CONTENT_TYPE, JSON);
            return response;
        }
        Answer::Secret(secret) => {
            let body = Content::Whole(Some(Bytes::from_owner(secret)));
            let mut response = finish(StatusCode::OK, body, nonce);
            response.headers_mut().insert(CONTENT_TYPE, JSON);
            return response;
        }
        Answer::Blob(blob) => {
            let mut response = finish(StatusCode::OK, Content::Blob(blob), nonce);
            let fields = response.headers_mut();
            fields.insert(CONTENT_TYPE, OCTETS);
            fields.insert(CONTENT_DISPOSITION, BLOB);
            return response;
        }
        Answer::File(kind, bytes) => {
            let body = Content::Whole(Some(bytes));
            let mut response = finish(StatusCode::OK, body, nonce);
            let kind = HeaderValue::from_static(kind);
            response.headers_mut().insert(CONTENT_TYPE, kind);
            return response;
        }
        Answer::Nothing => return finish(StatusCode::NO_CONTENT, Content::Whole(None), nonce),
        Answer::Refused(refusal) => refusal,
    };
    let (status, body) = refusal.status_and_body();
    let mut response = finish(status, Content::Whole(body.map(Bytes::from)), nonce);
    let fields = response.headers_mut();
    if body.is_some() {
        fields.insert(CONTENT_TYPE, PROBLEM);
    }
    if closes {
        fields.insert(CONNECTION, HeaderValue::from_static("close"));
    }
    if let Refusal::WrongMethod(method) = refusal {
        fields.insert(ALLOW, HeaderValue::from_static(method));
    }
    if let Refusal::Wait(seconds) = refusal {
        fields.insert(RETRY_AFTER, HeaderValue::from(seconds));
    }
    if let Some(challenge) = refusal.challenge() {
        fields.insert(WWW_AUTHENTICATE, HeaderValue::from_static(challenge));
    }
    response
}

/// An answer as it is written, for the tests outside `http`.
#[cfg(test)]
pub(crate) fn written(answer: Answer) -> Response<Content> {
    respond(answer, None, None, false)
}

/// The fields that every answer of ours has.
fn finish(status: StatusCode, body: Content, nonce: Option<Nonce>) -> Response<Content> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let fields = response.headers_mut();
    fields.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    fields.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Some(Nonce(nonce)) = nonce {
        fields.insert(DPOP_NONCE, nonce);
    }
    response
}

/// Bytes of an answer with the share or the places that end when they are sent. `hyper` drops a body once it has taken
/// its bytes and long before it has sent them, so these go with the bytes.
pub struct Held<H> {
    pub bytes: Vec<u8>,
    pub _holds: H,
}

impl<H> AsRef<[u8]> for Held<H> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// The bytes of a blob, as its reader gives them.
pub struct Pieces {
    left: u64,
    from: Receiver<Bytes>,
    /// For the whole blob. The deadline of an answer in `Io` starts again whenever everything so far is sent.
    end: Pin<Box<Sleep>>,
}

impl Pieces {
    /// `left` is the length of the blob.
    pub fn new(left: u64, from: Receiver<Bytes>, longest: Duration) -> Self {
        let end = Box::pin(sleep(longest));
        Self { left, from, end }
    }
}

/// The body of an answer.
pub enum Content {
    /// One that is in memory, or none.
    Whole(Option<Bytes>),
    Blob(Pieces),
}

impl Body for Content {
    type Data = Bytes;
    /// For `hyper` the word to close the connection. Nobody reads the text.
    type Error = &'static str;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, &'static str>>> {
        let blob = match &mut *self {
            Self::Whole(bytes) => return Poll::Ready(bytes.take().map(|all| Ok(Frame::data(all)))),
            Self::Blob(blob) => blob,
        };
        if blob.left == 0 {
            return Poll::Ready(None);
        }
        if blob.end.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err("too slow")));
        }
        let piece = ready!(blob.from.poll_recv(cx));
        // The connection ends before the length that is said, so the client knows that it has not got everything.
        let left = piece.as_ref().and_then(|piece| {
            let bytes = u64::try_from(piece.len()).ok()?;
            blob.left.checked_sub(bytes)
        });
        let Some((piece, left)) = piece.zip(left) else {
            return Poll::Ready(Some(Err("the store failed")));
        };
        blob.left = left;
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn size_hint(&self) -> SizeHint {
        let bytes = match self {
            Self::Whole(bytes) => u64::try_from(bytes.as_ref().map_or(0, Bytes::len)),
            Self::Blob(blob) => Ok(blob.left),
        };
        bytes.map_or_else(|_| SizeHint::default(), SizeHint::with_exact)
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use super::*;

    #[test]
    fn joining_state_mismatch_preserves_refusal_headers_and_exact_bytes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for closes in [false, true] {
            for nonce in [None, Some("fixture-nonce")] {
                let mut response = respond(
                    Answer::Refused(Refusal::StateMismatch),
                    None,
                    nonce.and_then(Nonce::new),
                    closes,
                );
                assert_eq!(response.status(), StatusCode::CONFLICT);
                let headers = response.headers();
                assert_eq!(headers[CONTENT_TYPE], "application/problem+json");
                assert_eq!(headers[CACHE_CONTROL], "no-store");
                assert_eq!(headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
                assert_eq!(
                    headers.get(CONNECTION).map(|value| value.to_str().unwrap()),
                    closes.then_some("close")
                );
                assert_eq!(
                    headers.get(DPOP_NONCE).map(|value| value.to_str().unwrap()),
                    nonce
                );
                assert!(!headers.contains_key(WWW_AUTHENTICATE));
                let frame = runtime
                    .block_on(poll_fn(|cx| Pin::new(response.body_mut()).poll_frame(cx)))
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    frame.into_data().unwrap().as_ref(),
                    br#"{"type":"urn:ietf:params:jmap:error:stateMismatch","status":409}"#
                );
            }
        }
    }

    /// The bytes of an answer with tokens are wiped when the last of them is dropped, and not before.
    #[test]
    fn inv_7_the_bytes_of_an_answer_with_tokens_are_wiped_when_sent() {
        let answer = Answer::Secret(Secret::new(b"tokens".to_vec()));
        assert_eq!(format!("{answer:?}"), "Secret(6 bytes)");
        let mut response = respond(answer, None, None, false);
        let body = Pin::new(response.body_mut());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut body = body;
        let frame = runtime.block_on(poll_fn(|cx| body.as_mut().poll_frame(cx)));
        let sent = frame.unwrap().unwrap().into_data().unwrap();
        drop(response);
        assert_eq!(&sent[..], b"tokens");
        assert!(WIPED.with_borrow(Vec::is_empty));
        drop(sent);
        assert_eq!(WIPED.take(), [vec![0; 6]]);
    }
}
