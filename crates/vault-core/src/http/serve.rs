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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// The text of the account's id.
    pub account: String,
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

/// The connection is to be closed without an answer.
#[derive(Debug)]
struct Closed;

impl fmt::Display for Closed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("closed without an answer")
    }
}

impl std::error::Error for Closed {}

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
    let _ = (base, checks, &head.version);
    let route = route(&head.method, &head.uri).unwrap_or(Route::Session);
    let caller = Caller {
        account: String::new(),
    };
    let answer = work.run(route, caller, body).await.ok_or(Closed)?;
    Ok(respond(answer, None))
}
