//! The Session object as a client reads it. **Members that are not known are passed over, at every level** (RFC 8620,
//! section 2; SCR-060, decision 2), which is why this is not `inkfold_wire::Session`.

use std::collections::BTreeMap;
use std::fmt;

use inkfold_wire::{AccountId, Budget, FixedBytes, UnsignedInt, read};
use serde::Deserialize;

use crate::calls::API_PATH;
use crate::errors::Fault;

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests;

/// The path of the Session below the base address.
pub const SESSION_PATH: &str = "/.well-known/jmap";

/// Room for much more than version 1 sends.
const SESSION: Budget = Budget {
    bytes: 65_536,
    items: 2048,
    depth: 16,
};

/// What the vault says about itself and about the one account of the caller. A capability that is `None` or `false`
/// is one that the server does not have: the app hides what needs it.
pub struct SessionObject {
    pub account_id: AccountId,
    pub username: String,
    pub core: Option<CoreLimits>,
    /// `maxDelayedSend` in seconds, if the account can send.
    pub max_delayed_send: Option<UnsignedInt>,
    pub submission: bool,
    pub crypto: bool,
    pub admin: bool,
    pub websocket: Option<WebSocket>,
    pub api_url: String,
    pub download_url: String,
    pub upload_url: String,
    /// Each API answer repeats it. If it differs, read the Session again.
    pub state: FixedBytes<32>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreLimits {
    pub max_size_upload: UnsignedInt,
    pub max_concurrent_upload: UnsignedInt,
    pub max_size_request: UnsignedInt,
    pub max_concurrent_requests: UnsignedInt,
    pub max_calls_in_request: UnsignedInt,
    pub max_objects_in_get: UnsignedInt,
    pub max_objects_in_set: UnsignedInt,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebSocket {
    pub url: String,
    pub supports_push: bool,
}

/// The name of the type and no value (INV-7).
impl fmt::Debug for SessionObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionObject")
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Parts {
    capabilities: Capabilities,
    accounts: BTreeMap<AccountId, Account>,
    username: String,
    api_url: String,
    download_url: String,
    upload_url: String,
    state: FixedBytes<32>,
}

/// Presence is all that counts for the empty ones.
#[derive(Deserialize)]
struct Present {}

#[derive(Deserialize)]
struct Capabilities {
    #[serde(rename = "urn:ietf:params:jmap:core")]
    core: Option<CoreLimits>,
    #[serde(rename = "urn:ietf:params:jmap:submission")]
    submission: Option<Present>,
    #[serde(rename = "urn:ietf:params:jmap:websocket")]
    websocket: Option<WebSocket>,
    #[serde(rename = "urn:x-inkfoldmail:crypto")]
    crypto: Option<Present>,
    #[serde(rename = "urn:x-inkfoldmail:admin")]
    admin: Option<Present>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Account {
    account_capabilities: AccountCapabilities,
}

#[derive(Deserialize)]
struct AccountCapabilities {
    #[serde(rename = "urn:ietf:params:jmap:submission")]
    submission: Option<Sending>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Sending {
    max_delayed_send: UnsignedInt,
}

impl SessionObject {
    /// `base` is the base address of the [`Exchange`](crate::Exchange).
    ///
    /// # Errors
    ///
    /// [`Fault`]: not a Session, not exactly one account, or an `apiUrl` that is not `base` and `/jmap`. Calls go
    /// there and nowhere else.
    pub fn read(body: &[u8], base: &str) -> Result<Self, Fault> {
        let mut budget = SESSION;
        let parts: Parts = read(body, &mut budget).map_err(|_| Fault)?;
        let mut accounts = parts.accounts.into_iter();
        let (Some((account_id, account)), None) = (accounts.next(), accounts.next()) else {
            return Err(Fault);
        };
        if parts.api_url.strip_prefix(base) != Some(API_PATH) {
            return Err(Fault);
        }
        Ok(Self {
            account_id,
            username: parts.username,
            core: parts.capabilities.core,
            max_delayed_send: account
                .account_capabilities
                .submission
                .map(|sending| sending.max_delayed_send),
            submission: parts.capabilities.submission.is_some(),
            crypto: parts.capabilities.crypto.is_some(),
            admin: parts.capabilities.admin.is_some(),
            websocket: parts.capabilities.websocket,
            api_url: parts.api_url,
            download_url: parts.download_url,
            upload_url: parts.upload_url,
            state: parts.state,
        })
    }
}
