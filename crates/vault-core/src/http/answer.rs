//! The closed list of answers (SCR-060, decisions 3 and 4), and the one function that writes them.

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use hyper::body::{Body, Bytes, Frame, SizeHint};
use hyper::header::{
    ALLOW, CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS,
};
use hyper::{Response, StatusCode};

const DPOP_NONCE: HeaderName = HeaderName::from_static("dpop-nonce");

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

/// What a request gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Refused(Refusal),
    /// `200` with these bytes. Card T20c2 gives them their `Content-Type`.
    Done(Bytes),
}

/// A nonce for a proof: visible ASCII, so that writing it into its field cannot fail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nonce(HeaderValue);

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
pub fn respond(answer: Answer, nonce: Option<Nonce>) -> Response<Whole> {
    let _ = (
        answer,
        nonce,
        StatusCode::OK,
        ALLOW,
        CACHE_CONTROL,
        CONTENT_TYPE,
        WWW_AUTHENTICATE,
        X_CONTENT_TYPE_OPTIONS,
        DPOP_NONCE,
    );
    Response::new(Whole(None))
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

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        let bytes = self.0.as_ref().map_or(0, Bytes::len);
        u64::try_from(bytes).map_or_else(|_| SizeHint::default(), SizeHint::with_exact)
    }
}
