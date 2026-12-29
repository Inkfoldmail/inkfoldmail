//! The closed list of answers (SCR-060, decisions 3 and 4), and the one function that writes them.

use std::convert::Infallible;
use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use hyper::body::{Body, Bytes, Frame, SizeHint};
use hyper::header::{
    ALLOW, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, HeaderName, HeaderValue, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS,
};
use hyper::{Response, StatusCode};

const DPOP_NONCE: HeaderName = HeaderName::from_static("dpop-nonce");
const PROBLEM: HeaderValue = HeaderValue::from_static("application/problem+json");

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
    UploadTooLong,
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
            Self::UploadTooLong => (
                StatusCode::BAD_REQUEST,
                r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxSizeUpload"}"#,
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
#[derive(Clone, PartialEq, Eq)]
pub enum Answer {
    Refused(Refusal),
    /// `200` with these bytes. Card T20c2 gives them their `Content-Type`.
    Done(Bytes),
}

/// The number of bytes and never the bytes: they are somebody's mail (INV-7).
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Done(bytes) => write!(f, "Done({} bytes)", bytes.len()),
        }
    }
}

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
/// `closes`: the server will not read the rest of the request, so a refusal ends the connection and says so.
pub fn respond(answer: Answer, nonce: Option<Nonce>, closes: bool) -> Response<Whole> {
    let refusal = match answer {
        Answer::Done(bytes) => return finish(StatusCode::OK, Whole(Some(bytes)), nonce),
        Answer::Refused(refusal) => refusal,
    };
    let (status, body) = refusal.status_and_body();
    let mut response = finish(status, Whole(body.map(Bytes::from)), nonce);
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
    if let Some(challenge) = refusal.challenge() {
        fields.insert(WWW_AUTHENTICATE, HeaderValue::from_static(challenge));
    }
    response
}

/// The fields that every answer of ours has.
fn finish(status: StatusCode, body: Whole, nonce: Option<Nonce>) -> Response<Whole> {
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

/// A body that is in memory, or none.
pub struct Whole(Option<Bytes>);

impl Body for Whole {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.take().map(|bytes| Ok(Frame::data(bytes))))
    }

    fn size_hint(&self) -> SizeHint {
        let bytes = self.0.as_ref().map_or(0, Bytes::len);
        u64::try_from(bytes).map_or_else(|_| SizeHint::default(), SizeHint::with_exact)
    }
}
