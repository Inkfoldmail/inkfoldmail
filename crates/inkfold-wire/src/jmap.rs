//! What the objects of the JMAP methods have in common (SCR-061, sections 1 and 7), and its objects
//! (sections 2 to 5 and 8 to 13); the objects of the administration (SCR-073, change 3).

mod admin;
mod alias;
mod device;
mod email;
mod errors;
mod fields;
mod key;
mod lookup;
mod mailbox;
mod methods;
mod push;
mod quota;
mod submission;
mod thread;

pub use admin::{
    AccountGet, AccountGetAnswer, AccountObject, AccountOffboard, AccountOffboardAnswer,
    AccountPatch, AccountProperty, AccountQuery, AccountQueryAnswer, AccountRole, AccountSet,
    AccountSetAnswer, AccountState, AccountStateOrder, AdminDeviceRevoke, AdminDeviceRevokeAnswer,
    AuditAction, AuditEntry, AuditLogQuery, AuditLogQueryAnswer, DomainCreate, DomainCreated,
    DomainGet, DomainGetAnswer, DomainId, DomainObject, DomainPatch, DomainProperty, DomainSet,
    DomainSetAnswer, DomainState, Install,
};
pub use alias::{
    AliasGet, AliasGetAnswer, AliasId, AliasObject, AliasPatch, AliasProperty, AliasSet,
    AliasSetAnswer, AliasState, EncLabel, Kill,
};
pub use device::{
    DeviceGet, DeviceGetAnswer, DeviceObject, DevicePatch, DeviceProperty, DeviceRenewCert,
    DeviceRenewCertAnswer, DeviceRevoke, DeviceRevokeAnswer, DeviceSet, DeviceSetAnswer,
};
pub use email::{
    EmailFilter, EmailGet, EmailGetAnswer, EmailObject, EmailPatch, EmailProperty, EmailQuery,
    EmailQueryAnswer, EmailSet, EmailSetAnswer, EmailSort, EmailSortProperty, False, Keyword,
};
pub use errors::{MethodError, MethodErrorType, SetError, SetErrorName};
pub use fields::{Given, True, never_null};
pub use key::{
    KeyBundle, KeyGet, KeyGetAnswer, KeyHashes, KeyObject, KeyPatch, KeyProperty, KeySet,
    KeySetAnswer, SignedDeviceList, WrappedAik, WrappedArks, WrappedMek, WrappedOpenpgp,
    WrappedThreadHmac,
};
pub use lookup::{KeyLookupAnswer, KeyLookupQuery, LookupAddress};
pub use mailbox::{
    EncName, MailboxCreate, MailboxGet, MailboxGetAnswer, MailboxObject, MailboxPatch,
    MailboxProperty, MailboxRole, MailboxSet, MailboxSetAnswer, MailboxSort, Updated,
};
pub use methods::{Changes, ChangesArgs, Get, GetAnswer, GetAnswerWithState};
pub use push::{
    PushCreate, PushGet, PushGetAnswer, PushObject, PushProperty, PushSet, PushSetAnswer,
};
pub use quota::{QuotaGet, QuotaGetAnswer, QuotaObject, QuotaProperty};
pub use submission::{
    Cancel, RecipientCount, SubmissionCreate, SubmissionFailure, SubmissionGet,
    SubmissionGetAnswer, SubmissionObject, SubmissionPatch, SubmissionProperty, SubmissionSet,
    SubmissionSetAnswer, SubmissionState,
};
pub use thread::{ThreadGet, ThreadGetAnswer, ThreadId, ThreadObject, ThreadProperty};

/// An enum whose values are texts. It is read from a string only: a derived enum also takes `{"inbox":null}`
/// for `"inbox"`.
macro_rules! closed_list {
    ($(#[$meta:meta])* pub enum $name:ident { $($variant:ident = $text:literal,)* }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum $name {
            $($variant,)*
        }

        impl $name {
            /// The text of the value, as it stands in JSON between the quotes.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)*
                }
            }

            /// The value that has this text. There is no second list of the names.
            #[must_use]
            pub fn from_name(text: &str) -> Option<Self> {
                match text {
                    $($text => Some(Self::$variant),)*
                    _ => None,
                }
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
                output.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
                let text = <String as ::serde::Deserialize>::deserialize(input)?;
                let value = Self::from_name(&text);
                // A text of its own: one of `serde` would quote the input (INV-7).
                value.ok_or_else(|| ::serde::de::Error::custom("not a name of the list"))
            }
        }
    };
}

use closed_list;
