//! What the objects of the JMAP methods have in common (SCR-061, sections 1 and 7), and the objects of its
//! Part 1 (sections 2 to 5).

mod email;
mod errors;
mod fields;
mod key;
mod mailbox;
mod methods;
mod submission;
mod thread;

pub use email::{
    EmailFilter, EmailGet, EmailGetAnswer, EmailObject, EmailPatch, EmailProperty, EmailQuery,
    EmailQueryAnswer, EmailSet, EmailSetAnswer, EmailSort, EmailSortProperty, False, Keyword,
};
pub use errors::{MethodError, MethodErrorType, SetError, SetErrorName};
pub use fields::{Given, True, never_null};
pub use key::{KeyGet, KeyGetAnswer, KeyObject, KeyProperty};
pub use mailbox::{
    EncName, MailboxCreate, MailboxGet, MailboxGetAnswer, MailboxObject, MailboxPatch,
    MailboxProperty, MailboxRole, MailboxSet, MailboxSetAnswer, MailboxSort, Updated,
};
pub use methods::{Changes, ChangesArgs, Get, GetAnswer, GetAnswerWithState};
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

            fn from_name(text: &str) -> Option<Self> {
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
