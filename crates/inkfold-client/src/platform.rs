//! What the app gives. The traits ask for no `Send` and no runtime: in a web page a request and a signature by the
//! platform's key are promises.

use std::fmt;
use std::time::Duration;

use inkfold_crypto::wrap::{Key, KeyType};
use zeroize::Zeroizing;

/// The most bytes that the body of an answer may have: the server's own limit for an answer of the API.
pub const MAX_ANSWER: usize = 16_777_216;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

impl Method {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// One request, to be sent exactly as it is.
pub struct Request<'a> {
    pub method: Method,
    /// The base address and the path. The proof is over these characters, so nothing may be spelled anew.
    pub url: &'a str,
    /// All fields but those of HTTP itself, such as `Host` and `Content-Length`.
    pub fields: Vec<(&'static str, Zeroizing<String>)>,
    /// `None` is a request without a body.
    pub body: Option<&'a [u8]>,
}

/// The method and no value (INV-7).
impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Request({}, ..)", self.method.as_str())
    }
}

/// What came back, whatever its status is.
pub struct Response {
    pub status: u16,
    /// Names in any case. A field that was sent twice is here twice. One that is no UTF-8 is left out.
    pub fields: Vec<(String, String)>,
    pub body: Zeroizing<Vec<u8>>,
}

/// The status and no value (INV-7).
impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Response({}, ..)", self.status)
    }
}

/// A timeout, a closed connection and a failed handshake alike. The server may have done what was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoAnswer;

/// Sends one request. It has the time limit. **It never repeats a request and never follows a redirect.**
pub trait Transport {
    /// It stops reading above [`MAX_ANSWER`] bytes and gives [`NoAnswer`].
    fn send(&self, request: Request<'_>) -> impl Future<Output = Result<Response, NoAnswer>>;
}

/// The platform did not sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoSignature;

/// The Ed25519 key of this device. The code need not be able to read it.
pub trait DeviceKey {
    fn public(&self) -> [u8; 32];

    /// The 64 bytes of RFC 8032 over `message`, with no hash before it.
    fn sign(&self, message: &[u8]) -> impl Future<Output = Result<Vec<u8>, NoSignature>>;
}

/// The store could not be read or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreFailed;

/// One record. Whatever shares it, another window or process included, sees the same one.
pub trait Store {
    type Hold<'a>: Hold
    where
        Self: 'a;

    /// The whole record as it was last replaced, never a part of one. `None` before the first time. It does not
    /// wait for a hold, so what it gives can be old by the time it is used, unless the caller has the hold.
    fn read(&self) -> impl Future<Output = Result<Option<Zeroizing<Vec<u8>>>, StoreFailed>>;

    /// Waits until nobody else holds the store. Dropping the hold lets go, and so does the end of a process.
    fn hold(&self) -> impl Future<Output = Result<Self::Hold<'_>, StoreFailed>>;
}

/// The exclusive right to replace the record of a [`Store`].
pub trait Hold {
    /// All of it or nothing, also if the process ends in between. It is kept safely before this is done.
    fn replace(&mut self, record: &[u8]) -> impl Future<Output = Result<(), StoreFailed>>;
}

pub trait Clock {
    /// Seconds since 1970, as this device believes.
    fn now(&self) -> u64;

    fn wait(&self, time: Duration) -> impl Future<Output = ()>;
}

/// This device does not have that key open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotAvailable;

/// The opened keys of the account. It never says where they come from.
pub trait AccountKeys {
    /// The key has the type that was `wanted`.
    fn key(
        &self,
        wanted: KeyType,
    ) -> impl Future<Output = Result<Key<Zeroizing<Vec<u8>>>, NotAvailable>>;
}
