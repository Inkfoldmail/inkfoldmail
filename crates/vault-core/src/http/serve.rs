//! The accept loop, the limits of a connection, and the one order of the checks (SCR-060, decision 3).

use std::fmt;
use std::future::poll_fn;
use std::io::{self, ErrorKind};
use std::mem;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue,
    TRANSFER_ENCODING,
};
use hyper::http::request::Parts;
use hyper::server::conn::http1::Builder;
use hyper::service::service_fn;
use hyper::{Request, Response, Version};
use inkfold_authsvc::gate::joining::Head;
use inkfold_authsvc::gate::{Purpose, Signed};
use inkfold_jmap::{BaseAddress, MAX_CONCURRENT_REQUESTS, MAX_SIZE_REQUEST, MAX_SIZE_UPLOAD};
use inkfold_obs::warn;
use inkfold_wire::{DeviceId, LoginStart, RefreshRequest};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
use zeroize::Zeroizing;

use super::answer::{Answer, Content, Nonce, Refusal, respond};
use super::body::{Failure, gather};
use super::ceiling::{AnswerShare, Ceiling, MOST_ANSWER, hold};
use super::io::{Io, Timer};
use super::path::{self, EnrolCall, Route, route};
use super::{joining, open};
use crate::places::Places;
use crate::ports::{AccountId, Store};
use crate::upload::PER_ACCOUNT;

pub(super) const DPOP: HeaderName = HeaderName::from_static("dpop");

/// The wait after an `accept` that failed, unless the error is about one connection only, as in `edge-smtpd`.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);
/// A full house is logged at most this often.
const FULL_PAUSE: Duration = Duration::from_secs(1);

/// A body of `/auth/password/*` (SCR-060, decision 3, row 12).
const MOST_PASSWORD: usize = 4_096;
/// What one request of the API can take of the ceiling: its body and the text in the values read from it, the rest of
/// these values, and its answer (SCR-092, decision 4).
const MOST_OF_ONE: usize = 2 * MAX_SIZE_REQUEST + MOST_ANSWER + hold(MAX_SIZE_REQUEST);

/// The limits of the connections and of what they hold.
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
    /// For a whole answer, from its first byte to its last.
    pub answer: Duration,
    /// For the next bytes of a body, the first ones included.
    pub piece: Duration,
    /// For a whole body, from its first bytes to its last.
    pub body: Duration,
    /// For each question to [`Checks`].
    pub check: Duration,
    /// For [`Work`]. The answer is given up then, and work that has begun goes on.
    pub work: Duration,
    /// For the share of the values and the answer.
    pub share: Duration,
    /// For a whole download, from its first byte to its last.
    pub download: Duration,
    /// At once for one account: so many downloads, and so many requests that are neither one, nor an upload, nor for
    /// the API.
    pub others: usize,
    /// Uploads at once in the install. Each holds a thread.
    pub uploads: usize,
    /// Downloads at once in the install. Each holds a thread.
    pub downloads: usize,
    /// Calls without a token at once in the install: what bounds a stranger (D4-8).
    pub strangers: usize,
    /// Open at once.
    pub connections: usize,
    /// Bytes in all connections together, of bodies held in memory, of the values read from them and of unsent
    /// answers of the API. A body takes twice its length before its first byte, except that of a call without a token,
    /// which takes it once the body is read (so each connection may hold up to 4,096 bytes outside the ceiling). A
    /// request of the API takes the rest of its values and its answer in one share, before its JSON is read.
    pub ceiling: usize,
}

impl Limits {
    /// Starting values (cards T20c1 to T20c3), to be measured again before real mail.
    pub const START: Self = Self {
        head: 8_192,
        fields: 32,
        buffer: 16_384,
        read: Duration::from_secs(30),
        write: Duration::from_secs(30),
        answer: Duration::from_mins(5),
        piece: Duration::from_secs(30),
        body: Duration::from_mins(1),
        check: Duration::from_secs(10),
        work: Duration::from_mins(1),
        share: Duration::from_secs(5),
        download: Duration::from_mins(15),
        others: 4,
        uploads: 32,
        downloads: 32,
        strangers: 16,
        connections: 1_000,
        ceiling: 75_497_472,
    };
}

pub struct Settings {
    /// The configured address of the listener. The [`Work`] shows the same one to clients.
    base: BaseAddress,
    limits: Limits,
}

impl Settings {
    /// `None` if a limit is zero, or so far off that `hyper` or `tokio` would panic on it: a buffer outside
    /// 8,192 to 65,536 bytes, a head above the buffer, more fields than the head has bytes, a deadline above
    /// an hour. Nor may the ceiling be too low for one request of the API, which would then never be served.
    pub fn new(base: BaseAddress, limits: Limits) -> Option<Self> {
        let hour = Duration::from_hours(1);
        let fits = (8_192..=65_536).contains(&limits.buffer)
            && (1..=limits.buffer).contains(&limits.head)
            && (1..=limits.head).contains(&limits.fields)
            && [
                limits.connections,
                limits.uploads,
                limits.downloads,
                limits.strangers,
            ]
            .iter()
            .all(|places| (1..=Semaphore::MAX_PERMITS).contains(places))
            && limits.others > 0
            && limits.ceiling >= MOST_OF_ONE
            && [
                limits.read,
                limits.write,
                limits.answer,
                limits.piece,
                limits.body,
                limits.check,
                limits.work,
                limits.share,
                limits.download,
            ]
            .iter()
            .all(|wait| !wait.is_zero() && *wait <= hour);
        fits.then_some(Self { base, limits })
    }
}

/// A bound listener. Card T20c5 puts TLS there: a handshake runs when the stream is first read, in the task of
/// its connection, and never in `accept`, where one peer would hold up all the others.
pub trait Listener {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// The stream and the address of its peer, which only the count of wrong tries reads and no line has (INV-7).
    fn accept(&mut self) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;
}

impl Listener for TcpListener {
    type Stream = TcpStream;

    async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
        TcpListener::accept(self).await
    }
}

/// Who asks, once the first step of the proof has passed.
pub struct Caller<S> {
    /// The text of the account's id.
    pub account: String,
    /// How long the access token is still good. An upload ends with it.
    pub lives: Duration,
    /// What the second step needs of the first.
    pub step: S,
}

impl<S> fmt::Debug for Caller<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Caller")
    }
}

/// What the first step of a proof says, and the state of the account. The nonce is the one that came with that answer.
pub enum FirstStep<S> {
    Passed(Caller<S>, Nonce),
    Refused(Ended, Option<Nonce>),
}

/// An answer of the second step or of the last look, and the nonce that came with it.
pub type Looked<A> = (Result<A, Ended>, Option<Nonce>);

/// The answer to a logout or to half of a password change, and the nonce that came with it.
pub type Told = (Answer, Option<Nonce>);

/// Why a caller whose first step has passed is let in no further: rows 6, 8 and 9, looked up again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    TokenNotValid,
    Revoked,
    WantsNonce,
    NotValid,
    Suspended,
    /// Neither active nor suspended.
    NotActive,
    PasswordLoginNeeded,
    /// Nobody could be asked (SCR-064, decision 4).
    Away,
    /// Somebody was asked and gave no good answer.
    Fault,
}

impl From<Ended> for Refusal {
    fn from(ended: Ended) -> Self {
        match ended {
            Ended::TokenNotValid => Self::TokenNotValid,
            Ended::Revoked => Self::Revoked,
            Ended::WantsNonce => Self::WantsNonce,
            Ended::NotValid => Self::ProofNotValid,
            Ended::Suspended => Self::Suspended,
            Ended::NotActive => Self::Forbidden,
            Ended::PasswordLoginNeeded => Self::PasswordLoginNeeded,
            Ended::Away => Self::NotServing,
            Ended::Fault => Self::Fault,
        }
    }
}

/// The body of a login finish. KE3 is on the heap from the reader on: a move of this copies a pointer and not KE3.
pub struct Finish {
    pub device: DeviceId,
    /// Wiped when dropped.
    pub ke3: Box<Zeroizing<[u8; 64]>>,
}

/// The three calls without a token (SCR-060, decision 5). The proof is checked inside, against the device that the body
/// names. The deadline is the server's; a client that leaves does not end a call.
pub trait Strangers: Send + Sync + 'static {
    fn login_start(
        &self,
        body: LoginStart,
        signed: Signed<'_>,
    ) -> impl Future<Output = Told> + Send;

    fn login_finish(&self, body: Finish, signed: Signed<'_>) -> impl Future<Output = Told> + Send;

    /// A reused refresh token revokes the device, and *revoked* is told only once that is stored.
    fn refresh(
        &self,
        body: RefreshRequest,
        signed: Signed<'_>,
    ) -> impl Future<Output = Told> + Send;
}

/// A call of an enrolment whose first step has passed, with the account to charge the body to.
pub struct Begun<J> {
    pub step: J,
    pub account: AccountId,
    pub nonce: Option<Nonce>,
}

/// What a call of an enrolment does once its proof has held. It runs to its end also if nobody waits.
pub type Run = Pin<Box<dyn Future<Output = Answer> + Send>>;

/// The three calls without a device (card T37e2), whose kind of key is fixed by the path. The deadline of each step is
/// the server's.
pub trait Joins: Send + Sync + 'static {
    /// What the second step needs of the first.
    type Joining: Send + 'static;

    /// Before a byte of the body.
    fn before_body(
        &self,
        call: EnrolCall,
        head: Head<'_>,
    ) -> impl Future<Output = Result<Begun<Self::Joining>, Told>> + Send;

    /// After the last byte: the second step, and what is then to be run, or the answer of a refusal. `sha256` is that
    /// of the body as sent.
    fn after_body(
        &self,
        step: Self::Joining,
        body: Zeroizing<Vec<u8>>,
        sha256: [u8; 32],
    ) -> impl Future<Output = (Result<Run, Answer>, Option<Nonce>)> + Send;

    /// The signed descriptor of the install, as stored.
    fn descriptor(&self) -> Option<Bytes>;
}

/// The check of the caller, and what a caller can do to its own tokens and password.
///
/// Each call has a deadline, and is dropped where it waits when that passes or the client leaves. A logout and the two
/// halves of a password change are not dropped with the client: they hold its place until they are answered.
pub trait Checks: Strangers + Joins {
    type Token: Send;
    /// What the second step needs of the first.
    type Step: Send;
    /// A caller whose second step has passed. Only this trait makes one, and only one of these runs a request.
    type Accepted: Send + Sync + 'static;

    /// Whether the vault serves accounts now.
    fn serving(&self) -> impl Future<Output = bool> + Send;

    /// `None` for every token that is not a live access token. An error where nobody could say.
    fn token(&self, text: &str) -> impl Future<Output = Result<Option<Self::Token>, Ended>> + Send;

    /// `url` is the configured address and the path as received.
    fn first_step(
        &self,
        token: Self::Token,
        proof: &str,
        method: &str,
        url: &str,
        purpose: Purpose,
    ) -> impl Future<Output = FirstStep<Self::Step>> + Send;

    /// Row 14, after the last byte of the body: the token, the device and the account looked up again, the proof's
    /// second step, and the first use of the pair of tokens stored for good. `sha256` is that of the body as sent.
    fn second_step(
        &self,
        caller: Caller<Self::Step>,
        sha256: [u8; 32],
    ) -> impl Future<Output = Looked<Self::Accepted>> + Send;

    /// Row 15a, after a wait and before row 15: the token, the device and the account looked up once more. No proof is
    /// checked and nothing is stored. The caller as it is now runs the request, and not the one from before the wait.
    fn still_allowed(
        &self,
        caller: Self::Accepted,
    ) -> impl Future<Output = Looked<Self::Accepted>> + Send;

    /// Ends the tokens of the caller's device.
    fn log_out(&self, caller: Self::Accepted) -> impl Future<Output = Told> + Send;

    /// The first half of a password change. `body` is as it was sent.
    fn password_start(
        &self,
        caller: Self::Accepted,
        body: Vec<u8>,
    ) -> impl Future<Output = Told> + Send;

    /// The second half. `body` has the record, so it is wiped.
    fn password_finish(
        &self,
        caller: Self::Accepted,
        body: Zeroizing<Vec<u8>>,
    ) -> impl Future<Output = Told> + Send;
}

/// What runs a request, but for uploads and downloads, which go to the [`Store`]. `read` and `run` may block: each runs in a blocking thread, and once it has begun to its end,
/// also when the client has left or the deadline has passed. One that has not begun by then never does.
pub trait Work: Send + Sync + 'static {
    type Accepted;
    /// What a body says.
    type Request: Send + 'static;

    /// Row 15: what the body says. It changes nothing. For the API it stands behind row 15a, so there is room for the
    /// values.
    ///
    /// # Errors
    /// The refusal of a body that says nothing that this route takes.
    fn read(&self, route: &Route, body: Vec<u8>) -> Result<Self::Request, Refusal>;

    /// Row 16. An answer of the API has at most [`MOST_ANSWER`] bytes. `None` closes the connection without an answer.
    fn run(&self, route: Route, caller: Self::Accepted, request: Self::Request) -> Option<Answer>;

    #[cfg(test)]
    fn completion(
        &self,
        _: &Self::Accepted,
    ) -> Option<super::api::completion::Ticket<Self::Accepted>> {
        None
    }

    #[cfg(test)]
    fn transfer_first_access(
        &self,
        _: Route,
        _: Self::Accepted,
        _: super::api::completion::Ticket<Self::Accepted>,
    ) {
    }

    #[cfg(test)]
    fn run_with_completion(
        &self,
        route: Route,
        caller: Self::Accepted,
        request: Self::Request,
        _: Option<super::api::completion::Ticket<Self::Accepted>>,
    ) -> Option<Answer> {
        self.run(route, caller, request)
    }
}

/// An error, and so for `hyper` the word to close the connection without an answer. Nobody reads the text.
type Closed = &'static str;

/// Why there is no answer from the work.
pub enum Stop {
    Refused(Refusal),
    Closed,
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

/// What the fields of an answer say about the way to it.
pub struct Way {
    /// There once the first step has passed.
    pub(super) nonce: Option<Nonce>,
    /// Nobody will read the rest of the request.
    pub closes: bool,
}

pub struct Server<C, W, S> {
    /// The text of the address, for the URL that a proof is compared with.
    pub(super) base: String,
    pub limits: Limits,
    pub(super) checks: C,
    work: W,
    pub store: S,
    /// The requests of the API that run now.
    places: Places<String>,
    /// The downloads, apart from the others so that slow ones do not keep an account from its logout.
    downloads: Places<String>,
    /// Those of every other route, uploads aside.
    others: Places<String>,
    pub uploads: Places<AccountId>,
    /// The uploads and the downloads of the install.
    pub uploading: Arc<Semaphore>,
    downloading: Arc<Semaphore>,
    pub(super) ceiling: Arc<Ceiling>,
    /// The calls without a token of the install.
    pub(super) strangers: Arc<Semaphore>,
    /// One joining proof lookup per normalized transport peer.
    pub(super) joining_peers: Places<IpAddr>,
    /// One `/enrol/account` body of one account at once.
    pub(super) enrolments: Places<AccountId>,
}

/// Accepts connections and serves each in a task of its own. If this is dropped, the open ones go on.
pub async fn listen<L: Listener, C: Checks>(
    mut listener: L,
    settings: Settings,
    checks: C,
    work: impl Work<Accepted = C::Accepted>,
    store: impl Store,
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
    let server = Arc::new(Server {
        base: base.to_text(),
        limits,
        checks,
        work,
        store,
        places: Places::new(MAX_CONCURRENT_REQUESTS),
        downloads: Places::new(limits.others),
        others: Places::new(limits.others),
        uploads: Places::new(PER_ACCOUNT),
        uploading: Arc::new(Semaphore::new(limits.uploads)),
        downloading: Arc::new(Semaphore::new(limits.downloads)),
        ceiling: Ceiling::new(limits.ceiling),
        strangers: Arc::new(Semaphore::new(limits.strangers)),
        joining_peers: Places::new(1),
        enrolments: Places::new(1),
    });
    let mut said_full: Option<Instant> = None;
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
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
        let server = Arc::clone(&server);
        let service = service_fn(move |request| serve(Arc::clone(&server), request, peer.ip()));
        let stream = Io::new(stream, limits.write, limits.answer);
        let connection = builder.serve_connection(stream, service);
        tokio::spawn(async move {
            // The error can quote the peer (INV-7), and there is nobody to tell.
            drop(connection.await);
            drop(place);
        });
    }
}

/// One request, and the answer to it.
async fn serve<C: Checks, W: Work<Accepted = C::Accepted>, S: Store>(
    server: Arc<Server<C, W, S>>,
    request: Request<Incoming>,
    peer: IpAddr,
) -> Result<Response<Content>, Closed> {
    let (head, body) = request.into_parts();
    let mut way = Way {
        nonce: None,
        // Nobody will read the body of a request that is refused, however small it is. `hyper` also closes after
        // HTTP/1.0, and says neither.
        closes: head.version != Version::HTTP_11 || length(&body) != Some(0),
    };
    let (answer, share) = match server.answer(&head, body, &mut way, peer).await {
        Ok(answered) => answered,
        Err(Stop::Refused(refusal)) => (Answer::Refused(refusal), None),
        Err(Stop::Closed) => return Err("closed without an answer"),
    };
    let mut response = respond(answer, share, way.nonce, way.closes);
    // In the version of the request, or an old client that asks to keep the connection hears that it is kept.
    *response.version_mut() = head.version;
    Ok(response)
}

impl<C: Checks, W: Work<Accepted = C::Accepted>, S: Store> Server<C, W, S> {
    #[cfg(test)]
    pub(super) fn transfer_ticket(
        &self,
        caller: &C::Accepted,
    ) -> Option<super::api::completion::Ticket<C::Accepted>> {
        self.work.completion(caller)
    }

    #[cfg(test)]
    pub(super) fn complete_transfer(
        &self,
        route: Route,
        caller: C::Accepted,
        ticket: super::api::completion::Ticket<C::Accepted>,
    ) {
        self.work.transfer_first_access(route, caller, ticket);
    }

    /// The checks in their order, and then the work.
    async fn answer(
        self: &Arc<Self>,
        head: &Parts,
        body: Incoming,
        way: &mut Way,
        peer: IpAddr,
    ) -> Result<(Answer, Option<AnswerShare>), Stop> {
        self.served(head).await?;
        // The calls of an enrolment and its two files, and the calls without a token, each with an order of its own.
        if let Some(target) = path::enrol(&head.method, &head.uri) {
            let answer = joining::answer(self, target?, head, body, way, peer).await?;
            return Ok((answer, None));
        }
        // The three calls without a token have an order of their own from here on.
        if let Some(call) = path::open(&head.method, &head.uri) {
            let answer = open::answer(self, call?, head, body, way).await?;
            return Ok((answer, None));
        }
        let (route, token, proof) = self.before_the_proof(head).await?;
        // The path is all of the target: there is no query, and `hyper` has dropped a `#` and what is behind it.
        let url = format!("{}{}", self.base, head.uri.path());
        // The two paths of a new password want a token from a login (row 9).
        let purpose = match route {
            Route::PasswordStart | Route::PasswordFinish => Purpose::NewPassword,
            _ => Purpose::Any,
        };
        let first = self
            .checks
            .first_step(token, proof, head.method.as_str(), &url, purpose);
        match self.in_time(first).await? {
            FirstStep::Passed(caller, nonce) => {
                way.nonce = Some(nonce);
                self.with_a_caller(route, caller, head, body, way).await
            }
            FirstStep::Refused(ended, nonce) => {
                way.nonce = nonce;
                Err(Refusal::from(ended).into())
            }
        }
    }

    /// Rows 1b and 2.
    async fn served(&self, head: &Parts) -> Result<(), Refusal> {
        if head.version != Version::HTTP_11 || only(&head.headers, HOST).is_none() {
            return Err(Refusal::NotRequest);
        }
        if !self.in_time(self.checks.serving()).await? {
            return Err(Refusal::NotServing);
        }
        Ok(())
    }

    /// Rows 3 to 7, and of row 8 the bytes of the field.
    async fn before_the_proof<'a>(
        &self,
        head: &'a Parts,
    ) -> Result<(Route, C::Token, &'a str), Refusal> {
        let route = route(&head.method, &head.uri)?;
        let token = only(&head.headers, AUTHORIZATION)
            .and_then(credentials)
            .ok_or(Refusal::NoCredentials)?;
        let token = self.in_time(self.checks.token(token)).await??;
        let token = token.ok_or(Refusal::TokenNotValid)?;
        let proof = only(&head.headers, DPOP)
            .and_then(|proof| proof.to_str().ok())
            .filter(|proof| proof.bytes().all(|byte| byte.is_ascii_graphic()))
            .ok_or(Refusal::ProofNotValid)?;
        Ok((route, token, proof))
    }

    /// Rows 10 to 16. Whatever ends it before the work gives the place and the shares back.
    async fn with_a_caller(
        self: &Arc<Self>,
        route: Route,
        caller: Caller<C::Step>,
        head: &Parts,
        body: Incoming,
        way: &mut Way,
    ) -> Result<(Answer, Option<AnswerShare>), Stop> {
        let declared = length(&body);
        let (most, too_long) = after_the_proof(&route, &caller.account, &head.headers, declared)?;
        // Of row 12 what is behind the length: a place, and the share for the body and the text in its values.
        // Work goes on without its client, so without places one account could hold every thread.
        let most = declared.unwrap_or(most);
        let mut downloading = None;
        let places = match &route {
            Route::Upload { .. } => {
                let answer = self.upload(caller, declared, most, body, way).await?;
                return Ok((answer, None));
            }
            Route::Api => &self.places,
            Route::Download { .. } => {
                let place = Arc::clone(&self.downloading).try_acquire_owned();
                downloading = Some(place.map_err(|_| Refusal::NotServing)?);
                &self.downloads
            }
            Route::Session
            | Route::WebSocket
            | Route::Logout
            | Route::PasswordStart
            | Route::PasswordFinish => &self.others,
        };
        let account = caller.account.clone();
        let place = places
            .take(account.clone())
            .ok_or(Refusal::TooManyRequests)?;
        let share = self.ceiling.take(2 * most).ok_or(Refusal::NotServing)?;

        let Limits {
            piece, body: whole, ..
        } = self.limits;
        let body = match gather(body, most, piece, whole).await {
            Ok(body) => body,
            Err(Failure::TooLong) => return Err(too_long.into()),
            Err(Failure::Gone) => return Err(Stop::Closed),
        };
        way.closes = false;
        // Wiped wherever the request ends: it can be the record of a new password.
        let mut bytes = Zeroizing::new(body.bytes);

        let mut accepted = self.second_step(caller, body.sha256, way).await?;
        if matches!(
            route,
            Route::Logout | Route::PasswordStart | Route::PasswordFinish
        ) {
            let answer = self
                .of_the_login(route, accepted, bytes, (place, share), way)
                .await?;
            return Ok((answer, None));
        }
        if let Route::Download { blob, .. } = &route {
            let places = (place, downloading);
            let answer = self.download(accepted, &account, blob, places).await?;
            return Ok((answer, None));
        }

        #[cfg(test)]
        let ticket = (route == Route::Api)
            .then(|| self.work.completion(&accepted))
            .flatten();
        let mut answers = None;
        if route == Route::Api {
            let room = hold(bytes.len());
            let share;
            (share, accepted) = self.answers_share(&account, room, accepted, way).await?;
            answers = Some(share);
        }
        // The thread owns the place and the shares while it runs, and gives them back only if it comes to an end. What it
        // has read stands before them, so that it is gone first if nobody waits any more.
        let owned = (place, share);
        let (request, route, owned, mut answers) = self
            .blocking(move |server| {
                let request = server.work.read(&route, mem::take(&mut *bytes));
                (request, route, owned, answers)
            })
            .await
            // Nothing can have changed yet, so the client may know.
            .ok_or(Refusal::Fault)?;
        let request = request?;

        self.blocking(move |server| {
            #[cfg(not(test))]
            let answer = server.work.run(route, accepted, request);
            #[cfg(test)]
            let answer = server
                .work
                .run_with_completion(route, accepted, request, ticket);
            let mut answer = answer?;
            drop(owned);
            match (&mut answer, &mut answers) {
                (Answer::Done(bytes), Some(share)) if bytes.len() <= MOST_ANSWER => {
                    // Room that the bytes do not fill would be held and not counted.
                    bytes.shrink_to_fit();
                    share.shrink(bytes.len());
                }
                (Answer::Done(_), Some(_)) => {
                    return Some((Answer::Refused(Refusal::Fault), None));
                }
                _ => {}
            }
            Some((answer, answers))
        })
        .await
        .flatten()
        // Whether work that panics or takes too long has changed anything is not known, and `serverFail` would say
        // that it has not (RFC 8620, 3.6.2).
        .ok_or(Stop::Closed)
    }

    /// Row 16 of logout and of the two halves of a password change: questions to the checks, which need no thread. In a
    /// task of its own: a question that is sent goes on without its client, and holds the account's place, in `owned`,
    /// until it is answered.
    async fn of_the_login(
        self: &Arc<Self>,
        route: Route,
        accepted: C::Accepted,
        mut body: Zeroizing<Vec<u8>>,
        owned: impl Send + 'static,
        way: &mut Way,
    ) -> Result<Answer, Refusal> {
        let server = Arc::clone(self);
        let asked = tokio::spawn(async move {
            let told = match route {
                Route::Logout => server.in_time(server.checks.log_out(accepted)).await,
                Route::PasswordStart => {
                    let body = mem::take(&mut *body);
                    let start = server.checks.password_start(accepted, body);
                    server.in_time(start).await
                }
                _ => {
                    let finish = server.checks.password_finish(accepted, body);
                    server.in_time(finish).await
                }
            };
            drop(owned);
            told
        });
        let (answer, nonce) = asked.await.map_err(|_| Refusal::Fault)??;
        way.nonce = nonce.or(way.nonce.take());
        Ok(answer)
    }

    /// Row 14.
    pub async fn second_step(
        &self,
        caller: Caller<C::Step>,
        sha256: [u8; 32],
        way: &mut Way,
    ) -> Result<C::Accepted, Refusal> {
        let (accepted, nonce) = self
            .in_time(self.checks.second_step(caller, sha256))
            .await?;
        way.nonce = nonce.or(way.nonce.take());
        accepted.map_err(Refusal::from)
    }

    /// Row 15a, before the JSON is read: the share for the answer and for values that take `hold`, and the caller as it
    /// is after it.
    async fn answers_share(
        &self,
        account: &str,
        hold: usize,
        caller: C::Accepted,
        way: &mut Way,
    ) -> Result<(AnswerShare, C::Accepted), Refusal> {
        let mut share = pin!(self.ceiling.answer(account, hold));
        if let Poll::Ready(share) = poll_fn(|cx| Poll::Ready(share.as_mut().poll(cx))).await {
            return Ok((share, caller));
        }
        let share = timeout(self.limits.share, share).await;
        let share = share.map_err(|_| Refusal::NotServing)?;
        let (caller, nonce) = self.in_time(self.checks.still_allowed(caller)).await?;
        way.nonce = nonce.or(way.nonce.take());
        Ok((share, caller?))
    }

    /// The answer of a check. One that does not come in time is a fault of ours (SCR-064, decision 4).
    pub(super) async fn in_time<T>(&self, check: impl Future<Output = T>) -> Result<T, Refusal> {
        let answer = timeout(self.limits.check, check).await;
        answer.map_err(|_| Refusal::Fault)
    }

    /// Runs `work` in a blocking thread, and waits for it as long as the limits say. `None` if it panics or takes
    /// longer. Work that has begun then goes on to its end. Work that still waits for a thread never begins, also when
    /// the client has left: the right to it may have ended since.
    async fn blocking<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Self) -> T + Send + 'static,
    ) -> Option<T> {
        let server = Arc::clone(self);
        // Unlike the handle of a task, a set that is dropped takes back what has not begun.
        let mut running = JoinSet::new();
        running.spawn_blocking(move || work(&server));
        let done = timeout(self.limits.work, running.join_next()).await;
        done.ok()??.ok()
    }
}

/// The declared length of a body, 0 for a request without one, and `None` for a chunked one.
pub(super) fn length(body: &Incoming) -> Option<usize> {
    let bytes = body.size_hint().exact()?;
    Some(usize::try_from(bytes).unwrap_or(usize::MAX))
}

/// Rows 10 to 12: the account in the path, the fields of the body, the declared length. The most bytes that the body
/// may have, and the refusal of a longer one.
fn after_the_proof(
    route: &Route,
    caller: &str,
    headers: &HeaderMap,
    length: Option<usize>,
) -> Result<(usize, Refusal), Refusal> {
    if let Route::Upload { account } | Route::Download { account, .. } = route
        && account != caller
    {
        return Err(Refusal::Forbidden);
    }
    let (kind, wrong_kind, most, too_long) = match route {
        Route::Api => (
            "application/json",
            Refusal::NotJson,
            MAX_SIZE_REQUEST,
            Refusal::RequestTooLong,
        ),
        Route::Upload { .. } => (
            "application/octet-stream",
            Refusal::NotRequest,
            MAX_SIZE_UPLOAD,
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
                Ok((0, Refusal::NotRequest))
            } else {
                Err(Refusal::NotRequest)
            };
        }
    };
    fields_of_a_body(headers, kind, wrong_kind, length, most, too_long)?;
    Ok((most, too_long))
}

/// Row 11 where a body belongs, and the declared length of row 12.
pub(super) fn fields_of_a_body(
    headers: &HeaderMap,
    kind: &str,
    wrong_kind: Refusal,
    length: Option<usize>,
    most: usize,
    too_long: Refusal,
) -> Result<(), Refusal> {
    if only(headers, CONTENT_TYPE).is_none_or(|here| here != kind) {
        return Err(wrong_kind);
    }
    // A coding of the transfer is one of the body by another door.
    let chunked = |value: &HeaderValue| value == "chunked";
    if headers.contains_key(CONTENT_ENCODING)
        || headers.contains_key(TRANSFER_ENCODING)
            && !only(headers, TRANSFER_ENCODING).is_some_and(chunked)
    {
        return Err(Refusal::NotRequest);
    }
    if length.is_some_and(|bytes| bytes > most) {
        return Err(too_long);
    }
    Ok(())
}

/// The value of a field that is there exactly once.
pub(super) fn only(headers: &HeaderMap, name: HeaderName) -> Option<&HeaderValue> {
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
