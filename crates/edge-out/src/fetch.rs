//! The fetch of an MTA-STS policy, and the policy state of one attempt (SCR-109, sections 1, 2 and 6; card T23b4a).
//!
//! One `GET` on port 443 of an address that was looked up and checked. No redirect is followed, nothing is kept on
//! disk and nothing is logged.

use std::convert::Infallible;
use std::future::{Future, poll_fn};
use std::io;
use std::net::IpAddr;
use std::pin::{Pin, pin};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::client::conn::http1::Builder;
use hyper::rt::{self, ReadBufCursor};
use hyper::{Method, Request, Response, StatusCode, Version, header};
use inkfold_mta::TlsRequirement;
use inkfold_mta::hosts::{PolicyTxt, Resolver, policy_host, policy_txt};
use inkfold_mta::sts::{self, Policy, PolicyId, read_policy, read_txt};
use inkfold_mta::sts_cache::{Cache, Counted, Look, Record, State};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::client::Stream;
use crate::{connect, tls};

/// SCR-109, section 6: "Policy body, headers, time | 64 KiB, 8 KiB, 60 s".
pub const BODY: usize = 65_536;
pub const HEAD: usize = 8_192;
pub const TIME: Duration = Duration::from_secs(60);
/// SCR-109, section 6: "TXT records of `_mta-sts`, joined | 4 KiB in all".
pub const TXT: usize = 4_096;

const PATH: &str = "/.well-known/mta-sts.txt";
/// The most that one read takes from the stream.
const PIECE: usize = 4_096;
/// The most that one exchange reads, framing and all, so that the bound is ours by count (T23b4a, OP-13 b).
const RAW: usize = 4 * (HEAD + BODY);

/// A connection to port 443. Only this module takes it apart, so it cannot reach the mail conversation.
pub struct PolicyStream<S = TcpStream>(S);

impl<S> PolicyStream<S> {
    pub(crate) const fn new(stream: S) -> Self {
        Self(stream)
    }
}

impl connect::Settled for State {}

/// The state of `domain` for one attempt: the TXT lookup, [`Cache::look`], and the fetch where one is due. `now`
/// is the time since the start of the process.
pub async fn settle<R: Resolver>(
    resolver: &R,
    domain: &str,
    own: &[IpAddr],
    client: &tls::Client,
    cache: &Mutex<Cache>,
    now: impl Fn() -> Duration,
) -> (State, Counted) {
    let open = |address| open_tcp(address, own);
    settle_by(resolver, domain, own, client, cache, now, open).await
}

/// The policy of `domain`, or `None`: "could not be fetched". It ends within [`TIME`].
pub async fn fetch<R: Resolver>(
    resolver: &R,
    domain: &str,
    own: &[IpAddr],
    client: &tls::Client,
) -> Option<Policy> {
    let open = |address| open_tcp(address, own);
    fetch_by(resolver, domain, own, client, open).await
}

async fn open_tcp(address: IpAddr, own: &[IpAddr]) -> Option<TcpStream> {
    connect::policy(address, own)
        .await
        .ok()
        .map(|stream| stream.0)
}

/// The domain as it is asked for, without its final dot. `None`: a label is empty, or `shake` would not take the
/// name of the policy host: not ASCII (the A-label is the caller's), an address, too long or no host name.
fn asked_for(domain: &str) -> Option<&str> {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    let named = !domain.split('.').any(str::is_empty)
        && tls::server_name(&format!("mta-sts.{domain}")).is_some();
    named.then_some(domain)
}

/// [`settle`] with the opener of the connection as an argument, as in [`fetch_by`].
async fn settle_by<R: Resolver, S: Stream, F: Future<Output = Option<S>>>(
    resolver: &R,
    domain: &str,
    own: &[IpAddr],
    client: &tls::Client,
    cache: &Mutex<Cache>,
    now: impl Fn() -> Duration,
    open: impl Fn(IpAddr) -> F,
) -> (State, Counted) {
    let Some(domain) = asked_for(domain) else {
        let counted = Counted {
            not_fetched: true,
            ..Counted::default()
        };
        return (State::NotFetched, counted);
    };
    let read = record_id(policy_txt(resolver, domain).await);
    let record = match &read {
        Ok(Some(id)) => Record::Id(id),
        Ok(None) => Record::NoRecord,
        Err(()) => Record::LookupError,
    };
    let look = lock(cache).look(domain, &record, now());
    let (state, mut counted) = match (look, record) {
        (Look::Settled(state), _) => (state, Counted::default()),
        (Look::Fetch, Record::Id(id)) => {
            let policy = fetch_by(resolver, domain, own, client, open).await;
            lock(cache).fetched(domain, id, policy, now())
        }
        // `look` asks for no fetch without an id.
        (Look::Fetch, _) => (State::NotFetched, Counted::default()),
    };
    // `look` counts nothing, so its "could not be fetched" is counted here.
    counted.not_fetched |= matches!(state, State::NotFetched);
    (state, counted)
}

/// The `id` that the records name. `Err`: the lookup failed, or gave more than is read. Never "no record".
fn record_id(txt: PolicyTxt) -> Result<Option<PolicyId>, ()> {
    let records = match txt {
        PolicyTxt::Records(records) => records,
        PolicyTxt::None => return Ok(None),
        PolicyTxt::LookupError => return Err(()),
    };
    let strings: Vec<Vec<&[u8]>> = records
        .iter()
        .map(|record| record.iter().map(Vec::as_slice).collect())
        .collect();
    let records: Vec<&[&[u8]]> = strings.iter().map(Vec::as_slice).collect();
    read_txt(&records, &mut sts::Budget::new(TXT)).map_err(drop)
}

/// Both calls of the cache are short and neither is held across a wait.
fn lock(cache: &Mutex<Cache>) -> MutexGuard<'_, Cache> {
    cache.lock().unwrap_or_else(PoisonError::into_inner)
}

/// [`fetch`] with the opener of the connection as an argument: a test passes a pipe in memory.
async fn fetch_by<R: Resolver, S: Stream, F: Future<Output = Option<S>>>(
    resolver: &R,
    domain: &str,
    own: &[IpAddr],
    client: &tls::Client,
    open: impl Fn(IpAddr) -> F,
) -> Option<Policy> {
    let domain = asked_for(domain)?;
    let fetched = async {
        let hosts = policy_host(resolver, domain, own).await?;
        // Only a failure to connect moves on to the next address: one host is asked once.
        let mut stream = None;
        for &address in hosts.addresses() {
            stream = open(address).await;
            if stream.is_some() {
                break;
            }
        }
        let host = format!("mta-sts.{domain}");
        let stream = client.shake(TlsRequirement::Pkix, &host, stream?).await?;
        let body = exchange(&host, stream).await?;
        read_policy(&body, &mut sts::Budget::new(BODY)).ok()
    };
    timeout(TIME, fetched).await.ok().flatten()
}

/// One request on `stream`, and the body of the answer if it may be a policy. The connection is driven here, so
/// that the end of this future drops it.
async fn exchange<S: Stream>(host: &str, stream: S) -> Option<Vec<u8>> {
    let request = Request::builder()
        .method(Method::GET)
        .uri(PATH)
        .header(header::HOST, host)
        .body(Empty)
        .ok()?;
    let (mut sender, connection) = Builder::new()
        .max_header_size(HEAD)
        // Tied to `HEAD`: the method panics below its documented minimum of 8,192.
        .max_buf_size(HEAD)
        .title_case_headers(true)
        .handshake(Io { stream, left: RAW })
        .await
        .ok()?;
    let mut connection = pin!(connection);
    let mut answer = pin!(async {
        let response = sender.send_request(request).await.ok()?;
        policy_body(response).await
    });
    let mut driven = true;
    poll_fn(|cx| {
        // How it ended reaches `answer` too. A future that ended is not polled again.
        if driven && connection.as_mut().poll(cx).is_ready() {
            driven = false;
        }
        answer.as_mut().poll(cx)
    })
    .await
}

async fn policy_body(response: Response<Incoming>) -> Option<Vec<u8>> {
    let headers = response.headers();
    if response.version() != Version::HTTP_11
        || response.status() != StatusCode::OK
        || headers.contains_key(header::CONTENT_ENCODING)
        // One field of exactly `chunked`, or none.
        || headers
            .get_all(header::TRANSFER_ENCODING)
            .iter()
            .enumerate()
            .any(|(i, coding)| i > 0 || !coding.as_bytes().eq_ignore_ascii_case(b"chunked"))
    {
        return None;
    }
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let (Some(content_type), None) = (types.next(), types.next()) else {
        return None;
    };
    let media = content_type.as_bytes().split(|&b| b == b';').next()?;
    if !media.trim_ascii().eq_ignore_ascii_case(b"text/plain") {
        return None;
    }
    let mut body = response.into_body();
    // A `Content-Length` above the bound ends it before a byte of the body.
    if body.size_hint().lower() > BODY as u64 {
        return None;
    }
    let mut got = Vec::new();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        // Trailers are dropped.
        if let Ok(data) = frame.ok()?.into_data() {
            if data.len() > BODY - got.len() {
                return None;
            }
            got.extend_from_slice(&data);
        }
    }
    Some(got)
}

/// "no request body".
struct Empty;

impl Body for Empty {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(0)
    }
}

/// A `tokio` stream as `hyper` reads and writes one. It has no timer: the one bound is [`TIME`].
struct Io<S> {
    stream: S,
    /// How much more may be read.
    left: usize,
}

impl<S: AsyncRead + Unpin> rt::Read for Io<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut to: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        // One copy more than needed: to read into `to` itself takes `unsafe`.
        let mut piece = [0; PIECE];
        let mut piece = ReadBuf::new(&mut piece[..PIECE.min(to.remaining())]);
        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut piece))?;
        let Some(left) = self.left.checked_sub(piece.filled().len()) else {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        };
        self.left = left;
        to.put_slice(piece.filled());
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> rt::Write for Io<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        from: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
