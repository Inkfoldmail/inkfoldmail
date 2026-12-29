//! The accept loop, the limits of a connection, and the one order of the checks (SCR-060, decision 3).

use std::fmt;
use std::io::{self, ErrorKind};
use std::sync::Arc;
use std::time::Duration;

use hyper::body::{Body, Incoming};
use hyper::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue,
};
use hyper::http::request::Parts;
use hyper::server::conn::http1::Builder;
use hyper::service::service_fn;
use hyper::{Request, Response, Version};
use inkfold_obs::warn;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep};

use super::answer::{Answer, Nonce, Refusal, Whole, respond};
use super::io::{Io, Timer};
use super::path::{Route, route};

const DPOP: HeaderName = HeaderName::from_static("dpop");

/// The wait after an `accept` that failed, unless the error is about one connection only, as in `edge-smtpd`.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);
/// A full house is logged at most this often.
const FULL_PAUSE: Duration = Duration::from_secs(1);

/// `maxSizeRequest` (SCR-060, decision 2).
const MOST_REQUEST: u64 = 1_048_576;
/// `maxSizeUpload`: 72 MiB (B5.6).
const MOST_UPLOAD: u64 = 75_497_472;
/// A body of `/auth/password/*` (SCR-060, decision 3, row 12).
const MOST_PASSWORD: u64 = 4_096;

/// The limits of the connections.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Bytes of a request line and its fields.
    pub head: usize,
    pub fields: usize,
    /// Bytes that `hyper` may hold for reading one connection.
    pub buffer: usize,
    /// For a whole head. `hyper` has one timer, so it also ends an idle connection.
    pub read: Duration,
    /// For a write that cannot go on.
    pub write: Duration,
    /// Open at once.
    pub connections: usize,
}

impl Limits {
    /// Starting values (card T20c1), to be measured again before real mail.
    pub const START: Self = Self {
        head: 8_192,
        fields: 32,
        buffer: 16_384,
        read: Duration::from_secs(30),
        write: Duration::from_secs(30),
        connections: 1_000,
    };
}

pub struct Settings {
    /// The configured address of the listener in the form of SCR-045, without a `/` at its end.
    base: String,
    limits: Limits,
}

impl Settings {
    /// `None` if a limit is zero, or so far off that `hyper` or `tokio` would panic on it: a buffer outside
    /// 8,192 to 65,536 bytes, a head above the buffer, more fields than the head has bytes, a deadline above
    /// an hour.
    pub fn new(base: String, limits: Limits) -> Option<Self> {
        let hour = Duration::from_hours(1);
        let fits = (8_192..=65_536).contains(&limits.buffer)
            && (1..=limits.buffer).contains(&limits.head)
            && (1..=limits.head).contains(&limits.fields)
            && (1..=Semaphore::MAX_PERMITS).contains(&limits.connections)
            && [limits.read, limits.write]
                .iter()
                .all(|wait| !wait.is_zero() && *wait <= hour);
        fits.then_some(Self { base, limits })
    }
}

/// A bound listener. Card T20c5 puts TLS there: a handshake runs when the stream is first read, in the task of
/// its connection, and never in `accept`, where one peer would hold up all the others.
pub trait Listener {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn accept(&mut self) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

impl Listener for TcpListener {
    type Stream = TcpStream;

    async fn accept(&mut self) -> io::Result<TcpStream> {
        Ok(TcpListener::accept(self).await?.0)
    }
}

/// Who asks, once the first step of the proof has passed.
#[derive(Clone, PartialEq, Eq)]
pub struct Caller {
    /// The text of the account's id.
    pub account: String,
}

impl fmt::Debug for Caller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Caller")
    }
}

/// What the first step of a proof says, and the state of the account.
pub enum FirstStep {
    Passed(Caller, Nonce),
    Revoked,
    WantsNonce(Nonce),
    NotValid,
    Fault,
    Suspended(Nonce),
    /// Neither active nor suspended.
    NotActive(Nonce),
    /// For the paths of a new password: the token came from a refresh.
    PasswordLoginNeeded(Nonce),
}

/// The check of the caller. Provisional: card T22b4 puts the real one here, and T20c2 adds the second step.
pub trait Checks: Send + Sync + 'static {
    type Token: Send;

    /// Whether the vault serves accounts now.
    fn serving(&self) -> impl Future<Output = bool> + Send;

    /// `None` for every token that is not a live access token.
    fn token(&self, text: &str) -> impl Future<Output = Option<Self::Token>> + Send;

    /// `url` is the configured address and the path as received.
    fn first_step(
        &self,
        token: Self::Token,
        proof: &str,
        method: &str,
        url: &str,
    ) -> impl Future<Output = FirstStep> + Send;
}

/// What runs a request. Provisional: until T20c2 puts the second step of the proof in front of it, no real work
/// may stand here.
pub trait Work: Send + Sync + 'static {
    /// The body is unread. `None` closes the connection without an answer.
    ///
    /// If the client leaves, this is dropped where it waits. Work that must end needs a task of its own.
    fn run(
        &self,
        route: Route<'_>,
        caller: Caller,
        body: Incoming,
    ) -> impl Future<Output = Option<Answer>> + Send;
}

/// An error, and so for `hyper` the word to close the connection without an answer. Nobody reads the text.
type Closed = &'static str;

/// Accepts connections and serves each in a task of its own. If this is dropped, the open ones go on.
pub async fn listen<L: Listener>(
    mut listener: L,
    settings: Settings,
    checks: impl Checks,
    work: impl Work,
) -> ! {
    let Settings { base, limits } = settings;
    let mut builder = Builder::new();
    builder
        .timer(Timer)
        .header_read_timeout(limits.read)
        .max_header_size(limits.head)
        .max_headers(limits.fields)
        .max_buf_size(limits.buffer);
    let places = Arc::new(Semaphore::new(limits.connections));
    let behind = Arc::new((base, checks, work));
    let mut said_full: Option<Instant> = None;
    loop {
        let stream = match listener.accept().await {
            Ok(stream) => stream,
            // One connection has failed. A pause would let its peer hold up all the others.
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionAborted
                        | ErrorKind::ConnectionReset
                        | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => {
                warn!("accept failed");
                sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        let Ok(place) = Arc::clone(&places).try_acquire_owned() else {
            if said_full.is_none_or(|said| said.elapsed() >= FULL_PAUSE) {
                warn!("too many connections");
                said_full = Some(Instant::now());
            }
            continue;
        };
        let behind = Arc::clone(&behind);
        let service = service_fn(move |request| {
            let behind = Arc::clone(&behind);
            async move {
                let (base, checks, work) = &*behind;
                serve(request, base, checks, work).await
            }
        });
        let connection = builder.serve_connection(Io::new(stream, limits.write), service);
        tokio::spawn(async move {
            // The error can quote the peer (INV-7), and there is nobody to tell.
            drop(connection.await);
            drop(place);
        });
    }
}

/// One request: the checks in their order, and then the work.
async fn serve(
    request: Request<Incoming>,
    base: &str,
    checks: &impl Checks,
    work: &impl Work,
) -> Result<Response<Whole>, Closed> {
    let (head, body) = request.into_parts();
    // Nobody will read the body of a request that is refused, however small it is. `hyper` also closes after
    // HTTP/1.0, and says neither.
    let closes = head.version != Version::HTTP_11 || length(&body) != Some(0);
    let refused = |refusal, nonce| {
        let mut response = respond(Answer::Refused(refusal), nonce, closes);
        // In the version of the request, or an old client that asks to keep the connection hears that it is kept.
        *response.version_mut() = head.version;
        Ok(response)
    };

    let (route, token, proof) = match before_the_proof(&head, checks).await {
        Ok(passed) => passed,
        Err(refusal) => return refused(refusal, None),
    };
    // The path is all of the target: there is no query, and `hyper` has dropped a `#` and what is behind it.
    let url = format!("{base}{}", head.uri.path());
    let first = checks.first_step(token, proof, head.method.as_str(), &url);
    let (caller, nonce) = match first.await {
        FirstStep::Passed(caller, nonce) => (caller, nonce),
        FirstStep::Revoked => return refused(Refusal::Revoked, None),
        FirstStep::WantsNonce(nonce) => return refused(Refusal::WantsNonce, Some(nonce)),
        FirstStep::NotValid => return refused(Refusal::ProofNotValid, None),
        FirstStep::Fault => return refused(Refusal::Fault, None),
        FirstStep::Suspended(nonce) => return refused(Refusal::Suspended, Some(nonce)),
        FirstStep::NotActive(nonce) => return refused(Refusal::Forbidden, Some(nonce)),
        FirstStep::PasswordLoginNeeded(nonce) => {
            return refused(Refusal::PasswordLoginNeeded, Some(nonce));
        }
    };
    if let Err(refusal) = after_the_proof(route, &caller, &head.headers, length(&body)) {
        return refused(refusal, Some(nonce));
    }
    let answer = work
        .run(route, caller, body)
        .await
        .ok_or("closed without an answer")?;
    Ok(respond(answer, Some(nonce), closes))
}

/// The declared length of a body, 0 for a request without one, and `None` for a chunked one.
fn length(body: &Incoming) -> Option<u64> {
    body.size_hint().exact()
}

/// Rows 1b to 7, and of row 8 the bytes of the field.
async fn before_the_proof<'a, C: Checks>(
    head: &'a Parts,
    checks: &C,
) -> Result<(Route<'a>, C::Token, &'a str), Refusal> {
    if head.version != Version::HTTP_11 || only(&head.headers, HOST).is_none() {
        return Err(Refusal::NotRequest);
    }
    if !checks.serving().await {
        return Err(Refusal::NotServing);
    }
    let route = route(&head.method, &head.uri)?;
    let token = only(&head.headers, AUTHORIZATION)
        .and_then(credentials)
        .ok_or(Refusal::NoCredentials)?;
    let token = checks.token(token).await.ok_or(Refusal::TokenNotValid)?;
    let proof = only(&head.headers, DPOP)
        .and_then(|proof| proof.to_str().ok())
        .filter(|proof| proof.bytes().all(|byte| byte.is_ascii_graphic()))
        .ok_or(Refusal::ProofNotValid)?;
    Ok((route, token, proof))
}

/// Rows 10 to 12: the account in the path, the fields of the body, the declared length.
fn after_the_proof(
    route: Route<'_>,
    caller: &Caller,
    headers: &HeaderMap,
    length: Option<u64>,
) -> Result<(), Refusal> {
    if let Route::Upload { account } | Route::Download { account, .. } = route
        && account != caller.account
    {
        return Err(Refusal::Forbidden);
    }
    let (kind, wrong_kind, most, too_long) = match route {
        Route::Api => (
            "application/json",
            Refusal::NotJson,
            MOST_REQUEST,
            Refusal::RequestTooLong,
        ),
        Route::Upload { .. } => (
            "application/octet-stream",
            Refusal::NotRequest,
            MOST_UPLOAD,
            Refusal::UploadTooLong,
        ),
        Route::PasswordStart | Route::PasswordFinish => (
            "application/json",
            Refusal::NotRequest,
            MOST_PASSWORD,
            Refusal::NotRequest,
        ),
        Route::Session | Route::Download { .. } | Route::WebSocket | Route::Logout => {
            return if length == Some(0) && !headers.contains_key(CONTENT_ENCODING) {
                Ok(())
            } else {
                Err(Refusal::NotRequest)
            };
        }
    };
    if only(headers, CONTENT_TYPE).is_none_or(|here| here != kind) {
        return Err(wrong_kind);
    }
    if headers.contains_key(CONTENT_ENCODING) {
        return Err(Refusal::NotRequest);
    }
    if length.is_some_and(|bytes| bytes > most) {
        return Err(too_long);
    }
    Ok(())
}

/// The value of a field that is there exactly once.
fn only(headers: &HeaderMap, name: HeaderName) -> Option<&HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

/// The token of `DPoP`, one space and a `token68` (RFC 9449, 7.1). SCR-060 takes the word in this case only.
fn credentials(value: &HeaderValue) -> Option<&str> {
    let token = value.to_str().ok()?.strip_prefix("DPoP ")?;
    let text = token.trim_end_matches('=');
    let is_token68 = !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte));
    is_token68.then_some(token)
}
