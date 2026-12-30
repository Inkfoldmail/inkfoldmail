//! The messages of the WebSocket: the two that a client may send (SCR-060, decision 9) and the one that the
//! vault sends (SCR-053, decision 6). RFC 8887, 4.3, has more: requests, responses and `pushState` are refused.
//!
//! `@type` is read as a string and compared by hand. A derived enum also takes `{"StateChange":null}`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{AccountId, Error, Given, State, never_null};

const ENABLE: &str = "WebSocketPushEnable";
const DISABLE: &str = "WebSocketPushDisable";
const STATE_CHANGE: &str = "StateChange";

/// Asks for a [`StateChange`] now and at each change. It is read and written as a [`ClientMessage`].
///
/// No `Debug`: the names are free text (INV-7).
#[derive(Clone, PartialEq, Eq)]
pub struct PushEnable {
    /// The names of the types, unknown ones included. `None` is `null` in JSON and means all types.
    pub data_types: Option<Vec<String>>,
}

/// Ends what a [`PushEnable`] began. It is read and written as a [`ClientMessage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PushDisable;

/// All that a client may say.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Message", into = "Message")]
pub enum ClientMessage {
    Enable(PushEnable),
    Disable(PushDisable),
}

/// A [`ClientMessage`] in JSON.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Message {
    #[serde(rename = "@type")]
    kind: String,
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    data_types: Given<Vec<String>>,
}

impl From<ClientMessage> for Message {
    fn from(message: ClientMessage) -> Self {
        let (kind, data_types) = match message {
            ClientMessage::Enable(PushEnable { data_types }) => {
                (ENABLE, data_types.map_or(Given::Null, Given::Value))
            }
            ClientMessage::Disable(PushDisable) => (DISABLE, Given::Absent),
        };
        Self {
            kind: kind.to_owned(),
            data_types,
        }
    }
}

/// [`Error::WrongShape`] for another `@type`, for an enable without `dataTypes` and for a disable with it.
impl TryFrom<Message> for ClientMessage {
    type Error = Error;

    fn try_from(message: Message) -> Result<Self, Error> {
        let data_types = match (message.kind.as_str(), message.data_types) {
            (ENABLE, Given::Null) => None,
            (ENABLE, Given::Value(names)) => Some(names),
            (DISABLE, Given::Absent) => return Ok(Self::Disable(PushDisable)),
            _ => return Err(Error::WrongShape),
        };
        Ok(Self::Enable(PushEnable { data_types }))
    }
}

/// The newest states of one account, for one or both of the types that have `/changes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Parts", into = "Parts")]
pub struct StateChange {
    account: AccountId,
    mailbox: Option<State>,
    email: Option<State>,
}

impl StateChange {
    /// `None` without any state: such a message does not exist.
    #[must_use]
    pub fn new(account: AccountId, mailbox: Option<State>, email: Option<State>) -> Option<Self> {
        (mailbox.is_some() || email.is_some()).then_some(Self {
            account,
            mailbox,
            email,
        })
    }

    #[must_use]
    pub const fn account(&self) -> AccountId {
        self.account
    }

    /// The state of `Mailbox`.
    #[must_use]
    pub const fn mailbox(&self) -> Option<State> {
        self.mailbox
    }

    /// The state of `EncryptedEmail`.
    #[must_use]
    pub const fn email(&self) -> Option<State> {
        self.email
    }
}

/// A [`StateChange`] in JSON.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Parts {
    #[serde(rename = "@type")]
    kind: String,
    changed: BTreeMap<AccountId, States>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct States {
    #[serde(
        rename = "Mailbox",
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    mailbox: Option<State>,
    #[serde(
        rename = "EncryptedEmail",
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    email: Option<State>,
}

impl From<StateChange> for Parts {
    fn from(change: StateChange) -> Self {
        let states = States {
            mailbox: change.mailbox,
            email: change.email,
        };
        Self {
            kind: STATE_CHANGE.to_owned(),
            changed: BTreeMap::from([(change.account, states)]),
        }
    }
}

/// [`Error::WrongShape`] for another `@type`, for no account or two, and for no state.
impl TryFrom<Parts> for StateChange {
    type Error = Error;

    fn try_from(parts: Parts) -> Result<Self, Error> {
        let mut changed = parts.changed.into_iter();
        let (STATE_CHANGE, Some((account, states)), None) =
            (parts.kind.as_str(), changed.next(), changed.next())
        else {
            return Err(Error::WrongShape);
        };
        Self::new(account, states.mailbox, states.email).ok_or(Error::WrongShape)
    }
}
