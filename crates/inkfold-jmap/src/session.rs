//! The Session object as the bytes of `GET /.well-known/jmap`, with its state (SCR-060, decision 2).

use std::net::{Ipv4Addr, Ipv6Addr};

use inkfold_wire::{
    Account, AccountCapabilities, AccountId, Capabilities, CoreCapability, Empty, Error,
    FixedBytes, Session, SubmissionCapability, UnsignedInt, WebSocketCapability, write,
};
use sha2::{Digest, Sha256};

use crate::door::{MAX_CALLS, MAX_OBJECTS};
use crate::method::{ADMIN, CORE, CRYPTO, SUBMISSION, WEBSOCKET};

/// `maxSizeRequest`: the most bytes of a request to `/jmap` (SCR-060, decision 2).
pub const MAX_SIZE_REQUEST: usize = 1_048_576;
/// `maxSizeUpload`: 72 MiB (B5.6).
pub const MAX_SIZE_UPLOAD: usize = 75_497_472;
/// `maxConcurrentUpload`, for each account (B5.6).
pub const MAX_CONCURRENT_UPLOAD: usize = 4;
/// `maxConcurrentRequests`, for each account and for `/jmap` only (SCR-060, decision 2).
pub const MAX_CONCURRENT_REQUESTS: usize = 4;
/// Seven days, in seconds (SCR-061).
const MAX_DELAYED_SEND: usize = 604_800;

/// What a server may serve besides core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    Submission,
    WebSocket,
    Crypto,
    Admin,
}

impl Capability {
    const fn name(self) -> &'static str {
        match self {
            Self::Submission => SUBMISSION,
            Self::WebSocket => WEBSOCKET,
            Self::Crypto => CRYPTO,
            Self::Admin => ADMIN,
        }
    }
}

/// What this server serves. The Session and the check of `using` both take it from here, so they cannot
/// disagree. Core is always in it (RFC 8620, section 2).
#[derive(Clone, Debug)]
pub struct Served(Vec<&'static str>);

impl Served {
    /// Core and `besides`. Name only what has a method or an endpoint here.
    #[must_use]
    pub fn new(besides: &[Capability]) -> Self {
        let besides = besides.iter().map(|capability| capability.name());
        Self([CORE].into_iter().chain(besides).collect())
    }

    /// The names that `using` may have, for [`serve`](crate::serve).
    #[must_use]
    pub fn names(&self) -> &[&'static str] {
        &self.0
    }

    /// `value`, if the capability is served.
    fn with<T>(&self, capability: Capability, value: T) -> Option<T> {
        self.0.contains(&capability.name()).then_some(value)
    }
}

/// The address that every client uses, such as `https://vault.example.org` or `https://192.0.2.7:8443`.
// No `Debug`: the address must not reach a log (INV-7).
#[derive(Clone)]
pub struct BaseAddress {
    /// The host, and the port if it is not the default one.
    authority: String,
}

impl BaseAddress {
    /// None unless `address` is in the one form of SCR-045: `https://`, a host in lower case, a port only if it
    /// is not 443, and nothing after it. The host is one that a URL parser leaves as it is, since clients sign
    /// the address that theirs gives them.
    #[must_use]
    pub fn new(address: &str) -> Option<Self> {
        let authority = address.strip_prefix("https://")?;
        let port = if let Some(rest) = authority.strip_prefix('[') {
            let (ip, port) = rest.split_once(']')?;
            is_ipv6(ip).then_some(port)?
        } else {
            let (host, port) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
            is_host(host).then_some(port)?
        };
        if !port.is_empty() {
            let digits = port.strip_prefix(':')?;
            let number: u16 = digits.parse().ok()?;
            if number == 0 || number == 443 || number.to_string() != digits {
                return None;
            }
        }
        Some(Self {
            authority: authority.to_owned(),
        })
    }

    /// The text that [`new`](Self::new) takes.
    #[must_use]
    pub fn to_text(&self) -> String {
        format!("https://{}", self.authority)
    }
}

/// An IPv4 address inside IPv6 is refused: Rust and a URL parser write it in two ways.
fn is_ipv6(text: &str) -> bool {
    text.parse::<Ipv6Addr>()
        .is_ok_and(|ip| ip.to_ipv4_mapped().is_none() && ip.to_string() == text)
}

/// A name, or an IPv4 address. A URL parser takes every host for an address whose last label is a number.
fn is_host(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    let is_number = last.bytes().all(|byte| byte.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()));
    if is_number {
        return host
            .parse::<Ipv4Addr>()
            .is_ok_and(|ip| ip.to_string() == host);
    }
    host.split('.').all(is_label)
}

fn is_label(label: &str) -> bool {
    !label.is_empty()
        && label
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// The Session of one caller.
// No `Debug`: the bytes have the login name (INV-7).
#[derive(Clone)]
pub struct WrittenSession {
    /// The body of the answer.
    pub bytes: Vec<u8>,
    /// The `state` in it, and the `sessionState` of every response (`Response::finish`).
    pub state: FixedBytes<32>,
}

/// Writes the Session of the caller: `account` and `login` are the caller's own (INV-11).
///
/// # Errors
///
/// [`Error::Unwritable`], a fault of ours.
pub fn session(
    base: &BaseAddress,
    account: AccountId,
    login: &str,
    served: &Served,
) -> Result<WrittenSession, Error> {
    let authority = &base.authority;
    let mut session = Session {
        capabilities: Capabilities {
            core: Some(CoreCapability {
                max_size_upload: number(MAX_SIZE_UPLOAD)?,
                max_concurrent_upload: number(MAX_CONCURRENT_UPLOAD)?,
                max_size_request: number(MAX_SIZE_REQUEST)?,
                max_concurrent_requests: number(MAX_CONCURRENT_REQUESTS)?,
                max_calls_in_request: number(MAX_CALLS)?,
                max_objects_in_get: number(MAX_OBJECTS)?,
                max_objects_in_set: number(MAX_OBJECTS)?,
                collation_algorithms: [],
            }),
            submission: served.with(Capability::Submission, Empty {}),
            websocket: served.with(
                Capability::WebSocket,
                WebSocketCapability {
                    url: format!("wss://{authority}/jmap/ws"),
                    supports_push: true,
                },
            ),
            crypto: served.with(Capability::Crypto, Empty {}),
            admin: served.with(Capability::Admin, Empty {}),
        },
        account_id: account,
        account: Account {
            name: login.to_owned(),
            is_personal: true,
            is_read_only: false,
            capabilities: AccountCapabilities {
                submission: served.with(
                    Capability::Submission,
                    SubmissionCapability {
                        max_delayed_send: number(MAX_DELAYED_SEND)?,
                        submission_extensions: Empty {},
                    },
                ),
                crypto: served.with(Capability::Crypto, Empty {}),
            },
        },
        username: login.to_owned(),
        api_url: format!("https://{authority}/jmap"),
        download_url: format!(
            "https://{authority}/jmap/download/{{accountId}}/{{blobId}}/{{type}}/{{name}}"
        ),
        upload_url: format!("https://{authority}/jmap/upload/{{accountId}}"),
        // Not in the bytes that are hashed.
        state: FixedBytes([0; 32]),
    };
    session.state = FixedBytes(Sha256::digest(session.without_state()?).into());
    Ok(WrittenSession {
        bytes: write(&session)?,
        state: session.state,
    })
}

fn number(limit: usize) -> Result<UnsignedInt, Error> {
    u64::try_from(limit)
        .map_err(|_| Error::Unwritable)?
        .try_into()
}
