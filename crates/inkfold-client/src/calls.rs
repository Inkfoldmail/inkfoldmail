//! Typed calls go in, typed answers come out, and a lost answer is never taken for a failure
//! (`docs/api/ui-endpoints.md`, 7.2 and 8.7).
//!
//! The arguments and the objects are `inkfold-wire`'s strict types. `properties` is always sent, so a member that a
//! later server adds does not reach them.

use std::collections::BTreeSet;
use std::marker::PhantomData;

use inkfold_wire::{
    AccountId, AliasGet, AliasGetAnswer, AliasId, AliasProperty, AliasSet, AnyId, Arguments,
    Budget, Changes, ChangesArgs, CreationId, DeviceGet, DeviceGetAnswer, DeviceId, DeviceProperty,
    DeviceRenewCert, DeviceRenewCertAnswer, DeviceRevoke, DeviceSet, EmailGet, EmailGetAnswer,
    EmailId, EmailProperty, EmailQuery, EmailQueryAnswer, EmailSet, FixedBytes, Get, Given, KeyGet,
    KeyGetAnswer, KeyLookupAnswer, KeyLookupQuery, KeyProperty, KeySet, MailboxGet,
    MailboxGetAnswer, MailboxId, MailboxObject, MailboxProperty, MailboxSet, MethodErrorType,
    PushGet, PushGetAnswer, PushObject, PushProperty, PushSet, QuotaGet, QuotaGetAnswer,
    QuotaProperty, State, SubmissionGet, SubmissionGetAnswer, SubmissionId, SubmissionObject,
    SubmissionProperty, SubmissionSet, ThreadGet, ThreadGetAnswer, ThreadId, ThreadProperty,
    Updated, read, write,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::errors::{EntryError, Fault, method_error};
use crate::exchange::{Call, Exchange, Outcome, Refusal};
use crate::platform::{Clock, DeviceKey, MAX_ANSWER, Method as Verb, StoreFailed, Transport};
use crate::proof::NotSent;

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod tests;

const API_PATH: &str = "/jmap";

/// The server's limits (`docs/api/ui-endpoints.md`, 9, point 6).
const MAX_REQUEST: usize = 1_048_576;
const MAX_ENTRIES: usize = 256;

/// For one answer. `items` is far above 256 objects or 4,096 ids, and keeps a hostile answer from filling memory.
const ANSWER: Budget = Budget {
    bytes: MAX_ANSWER,
    items: 1_048_576,
    depth: 16,
};

const CORE: &str = "urn:ietf:params:jmap:core";
const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
const CRYPTO: &str = "urn:x-inkfoldmail:crypto";

/// What to do after a lost answer to a call that writes, by what it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reread {
    /// `Mailbox/changes`, then send only what is still missing.
    Mailbox,
    /// `EncryptedEmail/changes`, then the same.
    EncryptedEmail,
    /// Send the same request again, unchanged, with [`send`]'s `repeat_of`. After `alreadyExists`, `/get`.
    Submission,
    /// Compare with `Key/get`.
    Key,
    /// `Device/get`, then decide.
    Device,
    /// `Alias/get`, then decide.
    Alias,
    /// `PushSubscription/get`, then decide.
    Push,
}

/// "A write is under way", kept where a restart finds it. Whoever owns the record of the [`Store`](crate::Store)
/// implements it (cards T51c and T51d).
pub trait Writes {
    /// Names one request. Two requests under way have two marks.
    type Mark: Clone;

    /// Kept safely before this is done.
    fn begin(&self, types: &[Reread]) -> impl Future<Output = Result<Self::Mark, StoreFailed>>;

    /// The request is settled.
    fn end(&self, mark: &Self::Mark) -> impl Future<Output = Result<(), StoreFailed>>;
}

mod sealed {
    use super::Reread;

    pub trait Form {
        const NAME: &'static str;
        const CAPABILITY: &'static str;
        const WRITES: Option<Reread>;
        /// It has `ifInState`, and a request has at most one of it.
        const GUARDED: bool = false;
        /// The ids of a `/get`, or the entries of a `/set`.
        fn entries(&self) -> usize;
        fn arguments(self) -> Result<Vec<u8>, inkfold_wire::Error>;
    }
}

/// A call that a [`Request`] takes. Each is one method of the API.
pub trait ApiMethod: sealed::Form {
    type Answer: DeserializeOwned;
}

/// The arguments of a `/get`. **`properties` is not optional.**
pub struct Fetch<L, P> {
    pub account_id: AccountId,
    pub ids: L,
    pub properties: Vec<P>,
}

/// A `Mailbox/set` or an `EncryptedEmail/set`. **`ifInState` is not optional**; what `set` has there is replaced.
pub struct IfInState<S> {
    pub set: S,
    pub state: State,
}

/// `Mailbox/changes`.
pub struct MailboxChanges(pub ChangesArgs);

/// `EncryptedEmail/changes`.
pub struct EmailChanges(pub ChangesArgs);

/// The answer to a `/set`. A method that has no such member leaves it empty.
#[derive(Deserialize)]
#[serde(
    deny_unknown_fields,
    rename_all = "camelCase",
    bound(deserialize = "Id: Deserialize<'de> + Ord, O: Deserialize<'de>")
)]
pub struct SetAnswer<Id, O = ()> {
    pub account_id: AccountId,
    pub old_state: Option<State>,
    pub new_state: Option<State>,
    #[serde(default)]
    pub created: std::collections::BTreeMap<CreationId, O>,
    #[serde(default)]
    pub not_created: std::collections::BTreeMap<CreationId, EntryError>,
    #[serde(default)]
    pub updated: std::collections::BTreeMap<Id, Updated>,
    #[serde(default)]
    pub not_updated: std::collections::BTreeMap<Id, EntryError>,
    #[serde(default)]
    pub destroyed: Vec<Id>,
    #[serde(default)]
    pub not_destroyed: std::collections::BTreeMap<Id, EntryError>,
}

/// The answer to `Device/revoke`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RevokeAnswer {
    pub account_id: AccountId,
    pub revoked: Vec<DeviceId>,
    pub not_revoked: std::collections::BTreeMap<DeviceId, EntryError>,
}

trait Count {
    fn count(&self) -> usize;
}

impl<T> Count for Vec<T> {
    fn count(&self) -> usize {
        self.len()
    }
}

impl<T: Count> Count for Option<T> {
    fn count(&self) -> usize {
        self.as_ref().map_or(0, Count::count)
    }
}

impl<K, V> Count for std::collections::BTreeMap<K, V> {
    fn count(&self) -> usize {
        self.len()
    }
}

macro_rules! method {
    ($type:ty => $answer:ty, $name:literal, $capability:ident, $writes:expr, |$s:ident| $entries:expr) => {
        impl sealed::Form for $type {
            const NAME: &'static str = $name;
            const CAPABILITY: &'static str = $capability;
            const WRITES: Option<Reread> = $writes;
            fn entries(&self) -> usize {
                let $s = self;
                $entries
            }
            fn arguments(self) -> Result<Vec<u8>, inkfold_wire::Error> {
                write(&self)
            }
        }
        impl ApiMethod for $type {
            type Answer = $answer;
        }
    };
}

/// The type of the wire is named, so that each `/get` stays the one that the server reads.
macro_rules! fetch {
    ($wire:ty, $ids:ty, $property:ty => $answer:ty, $name:literal, $capability:ident) => {
        impl sealed::Form for Fetch<$ids, $property> {
            const NAME: &'static str = $name;
            const CAPABILITY: &'static str = $capability;
            const WRITES: Option<Reread> = None;
            fn entries(&self) -> usize {
                self.ids.count()
            }
            fn arguments(self) -> Result<Vec<u8>, inkfold_wire::Error> {
                let get: $wire = Get {
                    account_id: self.account_id,
                    ids: self.ids,
                    properties: Given::Value(self.properties),
                };
                write(&get)
            }
        }
        impl ApiMethod for Fetch<$ids, $property> {
            type Answer = $answer;
        }
    };
}

fetch!(MailboxGet, Option<Vec<MailboxId>>, MailboxProperty => MailboxGetAnswer, "Mailbox/get", CRYPTO);
fetch!(EmailGet, Vec<EmailId>, EmailProperty => EmailGetAnswer, "EncryptedEmail/get", CRYPTO);
fetch!(ThreadGet, Vec<ThreadId>, ThreadProperty => ThreadGetAnswer, "Thread/get", CRYPTO);
fetch!(SubmissionGet, Option<Vec<SubmissionId>>, SubmissionProperty => SubmissionGetAnswer, "EmailSubmission/get", SUBMISSION);
fetch!(KeyGet, Option<Vec<AnyId>>, KeyProperty => KeyGetAnswer, "Key/get", CRYPTO);
fetch!(DeviceGet, Option<Vec<DeviceId>>, DeviceProperty => DeviceGetAnswer, "Device/get", CRYPTO);
fetch!(AliasGet, Option<Vec<AliasId>>, AliasProperty => AliasGetAnswer, "Alias/get", CRYPTO);
fetch!(PushGet, Option<Vec<DeviceId>>, PushProperty => PushGetAnswer, "PushSubscription/get", CORE);
fetch!(QuotaGet, Option<Vec<AnyId>>, QuotaProperty => QuotaGetAnswer, "Quota/get", CRYPTO);

method!(MailboxChanges => Changes<MailboxId>, "Mailbox/changes", CRYPTO, None, |_s| 0);
method!(EmailChanges => Changes<EmailId>, "EncryptedEmail/changes", CRYPTO, None, |_s| 0);
method!(EmailQuery => EmailQueryAnswer, "EncryptedEmail/query", CRYPTO, None, |_s| 0);
method!(KeyLookupQuery => KeyLookupAnswer, "KeyLookup/query", CRYPTO, None, |_s| 0);
method!(SubmissionSet => SetAnswer<SubmissionId, SubmissionObject>, "EmailSubmission/set", SUBMISSION,
    Some(Reread::Submission), |s| s.create.count() + s.update.count());
method!(KeySet => SetAnswer<AnyId>, "Key/set", CRYPTO, Some(Reread::Key), |s| s.update.len());
method!(DeviceSet => SetAnswer<DeviceId>, "Device/set", CRYPTO, Some(Reread::Device), |s| s.update.len());
method!(DeviceRevoke => RevokeAnswer, "Device/revoke", CRYPTO, Some(Reread::Device), |s| s.ids.len());
method!(DeviceRenewCert => DeviceRenewCertAnswer, "Device/renewCert", CRYPTO, Some(Reread::Device), |_s| 0);
method!(AliasSet => SetAnswer<AliasId>, "Alias/set", CRYPTO, Some(Reread::Alias), |s| s.update.len());
method!(PushSet => SetAnswer<DeviceId, PushObject>, "PushSubscription/set", CORE, Some(Reread::Push),
    |s| s.create.count() + s.destroy.count());

impl Serialize for MailboxChanges {
    fn serialize<S: serde::Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(output)
    }
}

impl Serialize for EmailChanges {
    fn serialize<S: serde::Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(output)
    }
}

impl sealed::Form for IfInState<MailboxSet> {
    const NAME: &'static str = "Mailbox/set";
    const CAPABILITY: &'static str = CRYPTO;
    const WRITES: Option<Reread> = Some(Reread::Mailbox);
    const GUARDED: bool = true;
    fn entries(&self) -> usize {
        self.set.create.count() + self.set.update.count() + self.set.destroy.count()
    }
    fn arguments(mut self) -> Result<Vec<u8>, inkfold_wire::Error> {
        self.set.if_in_state = Given::Value(self.state);
        write(&self.set)
    }
}

impl ApiMethod for IfInState<MailboxSet> {
    type Answer = SetAnswer<MailboxId, MailboxObject>;
}

impl sealed::Form for IfInState<EmailSet> {
    const NAME: &'static str = "EncryptedEmail/set";
    const CAPABILITY: &'static str = CRYPTO;
    const WRITES: Option<Reread> = Some(Reread::EncryptedEmail);
    const GUARDED: bool = true;
    fn entries(&self) -> usize {
        self.set.update.count() + self.set.destroy.count()
    }
    fn arguments(mut self) -> Result<Vec<u8>, inkfold_wire::Error> {
        self.set.if_in_state = Given::Value(self.state);
        write(&self.set)
    }
}

impl ApiMethod for IfInState<EmailSet> {
    type Answer = SetAnswer<EmailId>;
}

/// Why a call is not in the request. The request is as it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
    /// The request would be above 1,048,576 bytes.
    TooLarge,
    /// The call has more than 256 ids or entries.
    TooManyEntries,
    /// A second `Mailbox/set` or `EncryptedEmail/set`: its `ifInState` could not hold.
    SecondGuarded,
    /// An argument that JSON cannot hold.
    Unwritable,
}

/// Where the answer to one call of a [`Request`] is.
pub struct CallRef<A> {
    index: usize,
    answer: PhantomData<fn() -> A>,
}

struct Written {
    name: &'static str,
    capability: &'static str,
    writes: Option<Reread>,
    arguments: Zeroizing<Vec<u8>>,
}

/// The calls of one `POST /jmap`. No `Debug` (INV-7).
#[derive(Default)]
pub struct ApiRequest {
    calls: Vec<Written>,
}

impl ApiRequest {
    /// # Errors
    ///
    /// [`Unfit`].
    pub fn add<M: ApiMethod>(&mut self, method: M) -> Result<CallRef<M::Answer>, Unfit> {
        if method.entries() > MAX_ENTRIES {
            return Err(Unfit::TooManyEntries);
        }
        if M::GUARDED && self.calls.iter().any(|call| call.name == M::NAME) {
            return Err(Unfit::SecondGuarded);
        }
        let arguments = method.arguments().map_err(|_| Unfit::Unwritable)?;
        self.calls.push(Written {
            name: M::NAME,
            capability: M::CAPABILITY,
            writes: M::WRITES,
            arguments: Zeroizing::new(arguments),
        });
        if self.body().len() > MAX_REQUEST {
            self.calls.pop();
            return Err(Unfit::TooLarge);
        }
        Ok(CallRef {
            index: self.calls.len() - 1,
            answer: PhantomData,
        })
    }

    /// `using` and `methodCalls`. Names and call ids are ours, and need no escape.
    fn body(&self) -> Zeroizing<Vec<u8>> {
        let using: BTreeSet<&str> = std::iter::once(CORE)
            .chain(self.calls.iter().map(|call| call.capability))
            .collect();
        let using: Vec<_> = using.into_iter().collect();
        let mut body = Zeroizing::new(
            [
                r#"{"using":[""#,
                &using.join(r#"",""#),
                r#""],"methodCalls":["#,
            ]
            .concat()
            .into_bytes(),
        );
        for (index, call) in self.calls.iter().enumerate() {
            if index > 0 {
                body.push(b',');
            }
            body.extend_from_slice([r#"[""#, call.name, r#"","#].concat().as_bytes());
            body.extend_from_slice(&call.arguments);
            body.extend_from_slice(format!(r#","c{index}"]"#).as_bytes());
        }
        body.extend_from_slice(b"]}");
        body
    }

    /// What the request writes, each once. Empty if it only reads.
    #[must_use]
    pub fn writes(&self) -> Vec<Reread> {
        let types: BTreeSet<_> = self.calls.iter().filter_map(|call| call.writes).collect();
        types.into_iter().collect()
    }

    /// Reads the body of the answer to this request, and matches by call id.
    ///
    /// # Errors
    ///
    /// [`Fault`].
    pub fn read_answer(&self, body: &[u8]) -> Result<Answers, Fault> {
        /// Members that are not known are passed over.
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Seen {
            method_responses: Vec<inkfold_wire::Call>,
            session_state: FixedBytes<32>,
        }
        let mut budget = ANSWER;
        let seen: Seen = read(body, &mut budget).map_err(|_| Fault)?;
        let mut slots: Vec<Option<(bool, Arguments)>> = self.calls.iter().map(|_| None).collect();
        for inkfold_wire::Call(name, arguments, id) in seen.method_responses {
            let index = (0..self.calls.len())
                .find(|index| id == format!("c{index}"))
                .ok_or(Fault)?;
            let failed = name == "error";
            if (!failed && name != self.calls[index].name) || slots[index].is_some() {
                return Err(Fault);
            }
            slots[index] = Some((failed, arguments));
        }
        if slots.iter().any(Option::is_none) {
            return Err(Fault);
        }
        Ok(Answers {
            slots,
            session_state: seen.session_state,
        })
    }
}

/// The answers to the calls of one request. No `Debug` (INV-7).
pub struct Answers {
    slots: Vec<Option<(bool, Arguments)>>,
    /// If it differs from the `state` of the Session, read the Session again.
    pub session_state: FixedBytes<32>,
}

impl Answers {
    /// The answer to a call, or why the whole call failed. It is there once.
    ///
    /// # Errors
    ///
    /// [`Fault`]: the arguments are not what the method answers with.
    pub fn take<A: DeserializeOwned>(
        &mut self,
        call: &CallRef<A>,
    ) -> Result<Result<A, MethodErrorType>, Fault> {
        let slot = self.slots.get_mut(call.index).and_then(Option::take);
        let (failed, arguments) = slot.ok_or(Fault)?;
        if failed {
            /// Members that are not known are passed over.
            #[derive(Deserialize)]
            struct Failed {
                #[serde(rename = "type")]
                kind: String,
            }
            let failed: Failed = arguments.into_type().map_err(|_| Fault)?;
            return Ok(Err(method_error(&failed.kind)));
        }
        arguments.into_type().map(Ok).map_err(|_| Fault)
    }
}

/// A request whose effect is not known.
pub struct Lost<M> {
    /// Empty if it only read: send it again when you like.
    pub reread: Vec<Reread>,
    /// Still under way. [`Writes::end`] it once the changes are read.
    pub mark: Option<M>,
}

/// What became of a request.
pub enum Sent<M> {
    Answered(Answers),
    /// Not done. For a repeat, the first try stays as unknown as it was.
    Refused(Refusal),
    /// Not done: the token. The same for a repeat.
    InvalidToken {
        /// The `Date` of the answer.
        date: Option<u64>,
    },
    /// No answer, or `500` (R11).
    NotKnown(Lost<M>),
    /// An answer that cannot be taken for one.
    Fault(Lost<M>),
}

/// The request did not leave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotBegun {
    Proof(NotSent),
    /// The mark could not be kept.
    Store(StoreFailed),
}

/// Sends a request once: nothing is repeated but for a new nonce or a wrong clock. A request that writes is marked in
/// `writes` before it leaves, and the mark is taken out with its answer. A dropped future leaves the mark.
///
/// `repeat_of` is what an earlier [`Sent::NotKnown`] gave for **the same** request.
///
/// # Errors
///
/// [`NotBegun`].
pub async fn send<T: Transport, K: DeviceKey, C: Clock, W: Writes>(
    exchange: &Exchange<T, K, C>,
    writes: &W,
    token: &str,
    request: &ApiRequest,
    repeat_of: Option<&Lost<W::Mark>>,
) -> Result<Sent<W::Mark>, NotBegun> {
    let types = request.writes();
    let mark = match repeat_of.and_then(|lost| lost.mark.clone()) {
        Some(mark) => Some(mark),
        None if types.is_empty() => None,
        None => Some(writes.begin(&types).await.map_err(NotBegun::Store)?),
    };
    let body = request.body();
    let call = Call {
        method: Verb::Post,
        path: API_PATH,
        token: Some(token),
        body: Some(("application/json", &body)),
        after_lost_answer: repeat_of.is_some() && !types.is_empty(),
    };
    // A refusal of a repeat says nothing about the first try.
    let settled = repeat_of.is_none();
    // What is not known about this request. Its mark stays.
    let lost = |reread| Lost {
        reread,
        mark: mark.clone(),
    };
    let (sent, done) = match exchange.send(&call).await {
        Ok(Outcome::Answer(answer)) => {
            if let Ok(answers) = request.read_answer(&answer.body) {
                (Ok(Sent::Answered(answers)), true)
            } else {
                (Ok(Sent::Fault(lost(types))), false)
            }
        }
        Ok(Outcome::Refused(refusal)) => (Ok(Sent::Refused(refusal)), settled),
        Ok(Outcome::InvalidToken { date }) => (Ok(Sent::InvalidToken { date }), settled),
        Ok(Outcome::NotKnown) => (Ok(Sent::NotKnown(lost(types))), false),
        Err(not_sent) => (Err(NotBegun::Proof(not_sent)), settled),
    };
    if done && let Some(mark) = &mark {
        // A mark that stays costs one more read of the changes. The answer is not held back for it.
        writes.end(mark).await.ok();
    }
    sent
}
