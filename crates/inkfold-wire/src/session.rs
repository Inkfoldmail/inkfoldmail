//! The Session object (SCR-060, decision 2; RFC 8620, section 2). The members are written in the order of the
//! fields here, which is the order of the example in SCR-060.

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{AccountId, Error, FixedBytes, UnsignedInt, never_null, write};

/// What the vault says about itself and about the one account of the caller (INV-11). All numbers and texts are
/// the caller's.
///
/// It refuses unknown members, so it is no reader for a client, which has to ignore them (RFC 8620, section 2;
/// SCR-060, decision 2).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Parts<FixedBytes<32>>", into = "Parts<FixedBytes<32>>")]
pub struct Session {
    pub capabilities: Capabilities,
    /// The only key of `accounts`, and every value of `primaryAccounts`.
    pub account_id: AccountId,
    pub account: Account,
    pub username: String,
    pub api_url: String,
    pub download_url: String,
    pub upload_url: String,
    /// The SHA-256 of [`without_state`](Self::without_state). This crate has no hash, so it does not check it.
    pub state: FixedBytes<32>,
}

/// What the vault serves. `using` of a request may name exactly these.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    /// A served Session always has it (RFC 8620, section 2).
    #[serde(
        rename = "urn:ietf:params:jmap:core",
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub core: Option<CoreCapability>,
    #[serde(
        rename = "urn:ietf:params:jmap:submission",
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub submission: Option<Empty>,
    #[serde(
        rename = "urn:ietf:params:jmap:websocket",
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub websocket: Option<WebSocketCapability>,
    #[serde(
        rename = "urn:x-inkfoldmail:crypto",
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub crypto: Option<Empty>,
    #[serde(
        rename = "urn:x-inkfoldmail:admin",
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub admin: Option<Empty>,
}

/// The object without members, `{}`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

/// The limits of the vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CoreCapability {
    pub max_size_upload: UnsignedInt,
    pub max_concurrent_upload: UnsignedInt,
    pub max_size_request: UnsignedInt,
    pub max_concurrent_requests: UnsignedInt,
    pub max_calls_in_request: UnsignedInt,
    pub max_objects_in_get: UnsignedInt,
    pub max_objects_in_set: UnsignedInt,
    /// Always `[]`: the vault sorts no text.
    pub collation_algorithms: [String; 0],
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WebSocketCapability {
    pub url: String,
    pub supports_push: bool,
}

/// The caller's own account.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Account {
    pub name: String,
    pub is_personal: bool,
    pub is_read_only: bool,
    #[serde(rename = "accountCapabilities")]
    pub capabilities: AccountCapabilities,
}

/// What the methods of the account serve. Each one here gets its entry in `primaryAccounts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountCapabilities {
    #[serde(
        rename = "urn:ietf:params:jmap:submission",
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub submission: Option<SubmissionCapability>,
    #[serde(
        rename = "urn:x-inkfoldmail:crypto",
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub crypto: Option<Empty>,
}

/// RFC 8621, section 1.3.2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubmissionCapability {
    /// In seconds.
    pub max_delayed_send: UnsignedInt,
    /// Always `{}`: there are none.
    pub submission_extensions: Empty,
}

/// A Session in JSON. `S` is the type of `state`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Parts<S> {
    capabilities: Capabilities,
    accounts: BTreeMap<AccountId, Account>,
    primary_accounts: PrimaryAccounts,
    username: String,
    api_url: String,
    download_url: String,
    upload_url: String,
    state: S,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryAccounts {
    #[serde(
        rename = "urn:ietf:params:jmap:submission",
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    submission: Option<AccountId>,
    #[serde(
        rename = "urn:x-inkfoldmail:crypto",
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    crypto: Option<AccountId>,
}

impl PrimaryAccounts {
    fn of(id: AccountId, capabilities: &AccountCapabilities) -> Self {
        Self {
            submission: capabilities.submission.as_ref().map(|_| id),
            crypto: capabilities.crypto.as_ref().map(|_| id),
        }
    }
}

impl Session {
    /// The object with `"state":""`, whatever `state` is. The state is the SHA-256 of these bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`].
    pub fn without_state(&self) -> Result<Vec<u8>, Error> {
        write(&self.clone().into_parts(""))
    }

    fn into_parts<S>(self, state: S) -> Parts<S> {
        Parts {
            capabilities: self.capabilities,
            primary_accounts: PrimaryAccounts::of(self.account_id, &self.account.capabilities),
            accounts: BTreeMap::from([(self.account_id, self.account)]),
            username: self.username,
            api_url: self.api_url,
            download_url: self.download_url,
            upload_url: self.upload_url,
            state,
        }
    }
}

/// The name of the type and no value (INV-7): the login name and the addresses are free text.
impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session")
    }
}

impl From<Session> for Parts<FixedBytes<32>> {
    fn from(session: Session) -> Self {
        let state = session.state.clone();
        session.into_parts(state)
    }
}

/// [`Error::WrongShape`] for no account or two, and for `primaryAccounts` that do not name the account once for
/// each of its capabilities.
impl TryFrom<Parts<FixedBytes<32>>> for Session {
    type Error = Error;

    fn try_from(parts: Parts<FixedBytes<32>>) -> Result<Self, Error> {
        let mut accounts = parts.accounts.into_iter();
        let (Some((account_id, account)), None) = (accounts.next(), accounts.next()) else {
            return Err(Error::WrongShape);
        };
        if parts.primary_accounts != PrimaryAccounts::of(account_id, &account.capabilities) {
            return Err(Error::WrongShape);
        }
        Ok(Self {
            capabilities: parts.capabilities,
            account_id,
            account,
            username: parts.username,
            api_url: parts.api_url,
            download_url: parts.download_url,
            upload_url: parts.upload_url,
            state: parts.state,
        })
    }
}
