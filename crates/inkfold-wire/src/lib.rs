#![forbid(unsafe_code)]
//! Strict JSON, the error names and the text forms of the JMAP API (spec B4, B5.6), and the [`RoutingRecord`]
//! of B5.2; the envelope of a request and a response, and what the JMAP methods have in common (SCR-060,
//! SCR-061), with the objects of `Mailbox`, `EncryptedEmail`, `Thread`, `EmailSubmission`, `Key`, `Quota`,
//! `Device`, `PushSubscription`, `Alias` and `KeyLookup`; and the messages of the WebSocket. The objects of the
//! administration (SCR-073) are `Account…`, `Audit…` and `Domain…`. The bodies of `/enrol/*`, `/link/*` and
//! `/recovery/*`, `Invite/set` and the texts of the two QR codes are those of SCR-070, SCR-071 and SCR-101. The
//! secret in such a text is held by the caller, as `Zeroizing`, and by no type of this crate. `TokenText` holds a
//! token and wipes it on drop. The bodies of `/auth/*` are those of SCR-060.
//!
//! An object in an answer is called `…Object`, because the [`Mailbox`] of this crate is that of the routing
//! record. A type cannot say which members were asked for: whoever answers a `/get` gives exactly those.
//!
//! [`read`] is the only way in for JSON from outside. It refuses what a lax parser lets through: a key given
//! twice, a number that does not fit, and anything over the [`Budget`].
//!
//! # The duties of every type that is read
//!
//! **Each struct, and each enum with fields, carries `#[serde(deny_unknown_fields)]`.** [`read`] cannot see
//! whether a type does, and a type without it drops unknown fields without a word. Each type comes with a
//! test that an unknown field is refused.
//!
//! **No array for an object** (SCR-048). [`read`] refuses an array where a struct or a struct variant is asked
//! for: it has no field names, so nothing would notice an unknown field or two fields that changed places.
//! `serde` stores some values first and reads them again from its own copy, where [`read`] cannot refuse
//! anything. So:
//!
//! - A type that is read uses no `tag`, `content`, `untagged` or `flatten` in a `#[serde(…)]` attribute, on the
//!   type, on a variant or on a field. One variant marked `untagged` opens its whole enum: its ordinary
//!   variants then take an array for an object too. `flatten` does not work together with
//!   `deny_unknown_fields` either.
//! - A stored value, such as a `serde_json::Value`, is read into a type only through this crate.
//! - A wire type holds first-party types and those of `std` only. A type from another dependency may store a
//!   value inside its own reader, and no search of our sources sees that: such a type gets a refusal test of
//!   its own.
//! - A reader written by hand takes no array for an object.
//!
//! A wire type that is an array is a tuple, a tuple struct, or a struct with `#[serde(from = "…")]` and a tuple.
//!
//! **The key type of a map has exactly one text for each value:** `String`, or a type that reads one spelling
//! only. [`read`] compares the texts of the keys. When two texts give one value, the later member replaces
//! the earlier one without an error. So there is no `#[serde(alias)]` on an enum that is a key, and no
//! 128-bit integer key, for which `0` and `-0` are the same.
//!
//! **No 128-bit integers and no floats.** `-0` is read into an `i128` and refused for every smaller integer.
//! A float is rounded, may become infinite, and is then written as `null`.
//!
//! # Fields that may be left out or be `null` (SCR-061, 1.2)
//!
//! `serde` reads a plain `Option` field from `null` **and** when it is missing. So a field of the API is one of
//! four kinds, and never a bare `Option`:
//!
//! | The field | Type | `#[serde(…)]` |
//! |---|---|---|
//! | is required | `T` | nothing |
//! | is required, may be `null` | `Option<T>` | `deserialize_with = "Option::deserialize"`, and no `default` |
//! | may be left out, is never `null` | `Option<T>` | `default, deserialize_with = "never_null", skip_serializing_if = "Option::is_none"` |
//! | may be left out, may be `null` | [`Given<T>`](Given) | `default, skip_serializing_if = "Given::is_absent"` |
//!
//! A field whose type is a type parameter is read by `deserialize_with` too, as `ids` in [`Get`]: the parameter
//! may stand for an `Option`.
//!
//! **A closed list of texts is read from a string**, never by a derived reader, which also takes
//! `{"inbox":null}` for `"inbox"`. The macro `closed_list` in `src/jmap.rs` makes such an enum.
//!
//! **Nothing of the input in a `Debug` text (INV-7).** The `P` of [`Get`] is a closed list, never a `String`. A
//! type with a free text, such as an address, has no derived `Debug`. One with a push handle, a wrapped key, a login,
//! the name of a domain or the address of a key lookup has none at all.
//!
//! **An answer is written from its type and never from a stored value**, whose members come back in the order of
//! the alphabet. So [`Arguments`] has no writer.
//!
//! # Patches (SCR-061, 1.6)
//!
//! - A patch whose keys are all whole members (`"sort"`) is a derived struct, its fields of the kinds above.
//! - A patch with keys such as `"keywords/$seen"` is read by a visitor written by hand: first the key, then the
//!   type of the value that this key names. It asks for a map, so an array is an error. [`read`] has already
//!   refused a key given twice.
//!
//! # Which type stands for which value (SCR-053)
//!
//! | Value | Type | In JSON |
//! |---|---|---|
//! | account id | [`AccountId`] | `"00010203-0405-0607-0809-0a0b0c0d0e0f"` |
//! | blob id | [`BlobId`] | `"b9f00102030405060708090a0b0c0d0e"` |
//! | device id | [`DeviceId`] | as a blob id |
//! | email id | [`EmailId`] | `"e7Q"`, which is 250 |
//! | mailbox id | [`MailboxId`] | `"m1"`, which is 1 |
//! | state | [`State`] | `"s4K2"`, which is 4738 |
//! | bytes | [`Bytes`] | `"VkUB"`, which is `56 45 01` |
//! | bytes of a fixed length, such as `edgeSig` | [`FixedBytes`] | as bytes |
//! | bytes with limits to their number | [`BytesBetween`] | as bytes |
//! | submission id | [`SubmissionId`] | as a blob id |
//! | creation id | [`CreationId`] | 1 to 255 of `A-Z a-z 0-9 - _` |
//! | id of an object that exists once | [`Singleton`] | `"singleton"` |
//! | id asked for, of such an object | [`AnyId`] | as a creation id |
//! | the value in a map that is a set | [`True`] | `true` |
//! | the `accountId` of an administration call | [`Install`] | `"install"` |
//! | domain id | [`DomainId`] | `"1"` |
//! | integer | [`Int`] | a number from −(2^53 − 1) to 2^53 − 1 |
//! | integer that is never negative | [`UnsignedInt`] | a number from 0 to 2^53 − 1 |
//! | integer with limits | [`Between`] | a number |
//!
//! **One value has one text.** Each type reads exactly the text that it writes, once the escapes of JSON are
//! decoded. The ids and the state can be keys of a map.
//!
//! **A wire struct of the API uses [`Int`] or [`UnsignedInt`], never a bare `u64`, `i64`, `usize` or `isize`.**
//! [`read`] does not see a forgotten one. A test searches all of `src/` for these words, for the `NonZero` types
//! and for `serde_json`, and has a list of the files that may use some of them. It does not see an alias from
//! another file. A narrower type, such as `u32`, keeps its own range. JSON outside the API, such as the claims of
//! a proof, is not bound by this.

mod bytes;
mod envelope;
mod error_name;
mod ids;
mod integers;
mod jmap;
mod joining;
mod json;
mod login;
mod objects;
mod problem;
mod routing;
mod session;
mod socket;
mod text;

pub use bytes::{Bytes, BytesBetween, FixedBytes};
pub use envelope::{Answer, Arguments, Call, Request, Response};
pub use error_name::ErrorName;
pub use ids::{
    AccountId, AnyId, BlobId, CreationId, DeviceId, EmailId, MailboxId, Singleton, State,
    SubmissionId,
};
pub use integers::{Between, Int, UnsignedInt};
pub use jmap::{
    AccountGet, AccountGetAnswer, AccountObject, AccountOffboard, AccountOffboardAnswer,
    AccountPatch, AccountProperty, AccountQuery, AccountQueryAnswer, AccountRole, AccountSet,
    AccountSetAnswer, AccountState, AccountStateOrder, AdminDeviceRevoke, AdminDeviceRevokeAnswer,
    AliasGet, AliasGetAnswer, AliasId, AliasObject, AliasPatch, AliasProperty, AliasSet,
    AliasSetAnswer, AliasState, AuditAction, AuditEntry, AuditLogQuery, AuditLogQueryAnswer,
    Cancel, Changes, ChangesArgs, DeviceGet, DeviceGetAnswer, DeviceObject, DevicePatch,
    DeviceProperty, DeviceRenewCert, DeviceRenewCertAnswer, DeviceRevoke, DeviceRevokeAnswer,
    DeviceSet, DeviceSetAnswer, DomainCreate, DomainCreated, DomainGet, DomainGetAnswer, DomainId,
    DomainObject, DomainPatch, DomainProperty, DomainSet, DomainSetAnswer, DomainState,
    EmailFilter, EmailGet, EmailGetAnswer, EmailObject, EmailPatch, EmailProperty, EmailQuery,
    EmailQueryAnswer, EmailSet, EmailSetAnswer, EmailSort, EmailSortProperty, EncLabel, EncName,
    False, Get, GetAnswer, GetAnswerWithState, Given, Install, KeyBundle, KeyGet, KeyGetAnswer,
    KeyHashes, KeyLookupAnswer, KeyLookupQuery, KeyObject, KeyPatch, KeyProperty, KeySet,
    KeySetAnswer, Keyword, Kill, LookupAddress, MailboxCreate, MailboxGet, MailboxGetAnswer,
    MailboxObject, MailboxPatch, MailboxProperty, MailboxRole, MailboxSet, MailboxSetAnswer,
    MailboxSort, MethodError, MethodErrorType, PushCreate, PushGet, PushGetAnswer, PushObject,
    PushProperty, PushSet, PushSetAnswer, QuotaGet, QuotaGetAnswer, QuotaObject, QuotaProperty,
    RecipientCount, SetError, SetErrorName, SignedDeviceList, SubmissionCreate, SubmissionFailure,
    SubmissionGet, SubmissionGetAnswer, SubmissionObject, SubmissionPatch, SubmissionProperty,
    SubmissionSet, SubmissionSetAnswer, SubmissionState, ThreadGet, ThreadGetAnswer, ThreadId,
    ThreadObject, ThreadProperty, True, Updated, WrappedAik, WrappedArks, WrappedMek,
    WrappedOpenpgp, WrappedThreadHmac, never_null,
};
pub use joining::{
    ENROL_ACCOUNT_BODY, EnrolAccount, EnrolmentBinding, Handover, Host, InviteCreate,
    InviteCreated, InviteSet, InviteSetAnswer, InviteText, LINK_APPROVE_BODY, LINK_BODY,
    LinkApprove, LinkApproved, LinkCollected, LinkCreate, LinkCreateAnswer, LinkDevice,
    LinkPending, LinkPendingAnswer, LinkReveal, LinkText, RECOVERY_DEVICE_BODY,
    RECOVERY_WRAP_ANSWER, RecoveryDevice, RecoveryHashes, RecoveryWrapAnswer, RegistrationStart,
    RegistrationStartAnswer, SMALL_BODY,
};
pub use json::{Budget, Error, read, write};
pub use login::{
    Dpop, LoginFinish, LoginStart, LoginStartAnswer, PasswordFinish, RefreshRequest, TokenPair,
    TokenText,
};
pub use problem::{LimitName, Problem, ProblemKind, ProblemName};
pub use routing::{Mailbox, RoutingError, RoutingRecord, SizeBucket};
pub use session::{
    Account, AccountCapabilities, Capabilities, CoreCapability, Empty, Session,
    SubmissionCapability, WebSocketCapability,
};
pub use socket::{ClientMessage, PushDisable, PushEnable, StateChange};
