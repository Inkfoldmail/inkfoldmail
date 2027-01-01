//! The TCP connect to an address that was checked (SCR-109, sections 1 and 6; card T23b4b).
//!
//! Here is no name and no resolver: one address, one connect, and no second one.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use inkfold_mta::addresses::{Address, check};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::fetch::PolicyStream;

/// SCR-109, section 6: "TCP connect | 30 s".
pub const CONNECT: Duration = Duration::from_secs(30);

/// Mail to another server.
const MAIL: u16 = 25;
/// The fetch of an MTA-STS policy.
const POLICY: u16 = 443;

/// The policy state of the recipient domain is settled. Card T23b4a implements it for `sts_cache::State`, and
/// nothing else does.
pub trait Settled {}

/// Why there is no connection. It has no address in it (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoConnection {
    /// The address is not a public one, or it is the edge's own.
    NotPublic,
    Failed,
    TimedOut,
}

/// A connection on port 25. Only `mail` and `mail_by` make one. It reads and writes as its socket does.
pub struct MailStream<S = TcpStream>(S);

#[cfg(test)]
impl<S> MailStream<S> {
    /// For the `Debug` test of the attempt.
    pub(crate) const fn for_debug(stream: S) -> Self {
        Self(stream)
    }
}

impl<S> fmt::Debug for MailStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MailStream(..)")
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MailStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MailStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Port 25. `address` is the one of `hosts::Step::Connect`.
///
/// # Errors
///
/// [`NoConnection`]; with [`NoConnection::NotPublic`] no socket was made.
pub async fn mail(
    address: IpAddr,
    own: &[IpAddr],
    settled: &impl Settled,
) -> Result<MailStream, NoConnection> {
    mail_by(address, own, settled, TcpStream::connect).await
}

/// Port 443, for the fetch alone.
///
/// # Errors
///
/// As [`mail`].
pub async fn policy(address: IpAddr, own: &[IpAddr]) -> Result<PolicyStream, NoConnection> {
    policy_by(address, own, TcpStream::connect).await
}

/// [`mail`] and [`policy`] with the opener of the socket as an argument: a test reads the port and counts the calls.
pub(crate) async fn mail_by<S, F: Future<Output = io::Result<S>>>(
    address: IpAddr,
    own: &[IpAddr],
    _settled: &impl Settled,
    open: impl Fn(SocketAddr) -> F,
) -> Result<MailStream<S>, NoConnection> {
    checked(address, own, MAIL, open).await.map(MailStream)
}

async fn policy_by<S, F: Future<Output = io::Result<S>>>(
    address: IpAddr,
    own: &[IpAddr],
    open: impl Fn(SocketAddr) -> F,
) -> Result<PolicyStream<S>, NoConnection> {
    checked(address, own, POLICY, open)
        .await
        .map(PolicyStream::new)
}

/// The walk has checked the address already. SCR-109, section 1: "The same check guards every connection on
/// port 25".
async fn checked<S, F: Future<Output = io::Result<S>>>(
    address: IpAddr,
    own: &[IpAddr],
    port: u16,
    open: impl Fn(SocketAddr) -> F,
) -> Result<S, NoConnection> {
    match check(address, own) {
        Address::Public => bounded(open(SocketAddr::new(address, port))).await,
        Address::NotPublic | Address::Own => Err(NoConnection::NotPublic),
    }
}

async fn bounded<T>(connect: impl Future<Output = io::Result<T>>) -> Result<T, NoConnection> {
    match timeout(CONNECT, connect).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(_)) => Err(NoConnection::Failed),
        Err(_) => Err(NoConnection::TimedOut),
    }
}

#[cfg(test)]
mod tests;
