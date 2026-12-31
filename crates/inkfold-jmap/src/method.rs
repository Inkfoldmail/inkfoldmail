/// A JMAP method of B5.6 and SCR-061. The list is closed. The admin methods of B5.10 are not in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    MailboxGet,
    MailboxChanges,
    MailboxSet,
    EncryptedEmailGet,
    EncryptedEmailQuery,
    EncryptedEmailChanges,
    EncryptedEmailSet,
    EncryptedEmailImport,
    ThreadGet,
    EmailSubmissionGet,
    EmailSubmissionSet,
    KeyGet,
    KeySet,
    DeviceGet,
    DeviceSet,
    DeviceRevoke,
    DeviceRenewCert,
    AliasGet,
    AliasSet,
    KeyLookupQuery,
    FeedbackSet,
    PushSubscriptionGet,
    PushSubscriptionSet,
    QuotaGet,
}

pub(crate) const CORE: &str = "urn:ietf:params:jmap:core";
pub(crate) const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
pub(crate) const WEBSOCKET: &str = "urn:ietf:params:jmap:websocket";
pub(crate) const CRYPTO: &str = "urn:x-inkfoldmail:crypto";
pub(crate) const ADMIN: &str = "urn:x-inkfoldmail:admin";

/// Every method with its name in a request and its one capability (SCR-061, ruling 2). A method that
/// is not here cannot be called.
pub(crate) static METHODS: &[(&str, Method, &str)] = &[
    ("Mailbox/get", Method::MailboxGet, CRYPTO),
    ("Mailbox/changes", Method::MailboxChanges, CRYPTO),
    ("Mailbox/set", Method::MailboxSet, CRYPTO),
    ("EncryptedEmail/get", Method::EncryptedEmailGet, CRYPTO),
    ("EncryptedEmail/query", Method::EncryptedEmailQuery, CRYPTO),
    (
        "EncryptedEmail/changes",
        Method::EncryptedEmailChanges,
        CRYPTO,
    ),
    ("EncryptedEmail/set", Method::EncryptedEmailSet, CRYPTO),
    (
        "EncryptedEmail/import",
        Method::EncryptedEmailImport,
        CRYPTO,
    ),
    ("Thread/get", Method::ThreadGet, CRYPTO),
    (
        "EmailSubmission/get",
        Method::EmailSubmissionGet,
        SUBMISSION,
    ),
    (
        "EmailSubmission/set",
        Method::EmailSubmissionSet,
        SUBMISSION,
    ),
    ("Key/get", Method::KeyGet, CRYPTO),
    ("Key/set", Method::KeySet, CRYPTO),
    ("Device/get", Method::DeviceGet, CRYPTO),
    ("Device/set", Method::DeviceSet, CRYPTO),
    ("Device/revoke", Method::DeviceRevoke, CRYPTO),
    ("Device/renewCert", Method::DeviceRenewCert, CRYPTO),
    ("Alias/get", Method::AliasGet, CRYPTO),
    ("Alias/set", Method::AliasSet, CRYPTO),
    ("KeyLookup/query", Method::KeyLookupQuery, CRYPTO),
    ("Feedback/set", Method::FeedbackSet, CRYPTO),
    ("PushSubscription/get", Method::PushSubscriptionGet, CORE),
    ("PushSubscription/set", Method::PushSubscriptionSet, CORE),
    ("Quota/get", Method::QuotaGet, CRYPTO),
];

impl Method {
    /// The method of this name, if its capability is one of `using`.
    pub(crate) fn find(name: &str, using: &[String]) -> Option<Self> {
        let (_, method, capability) = METHODS.iter().find(|row| row.0 == name)?;
        using
            .iter()
            .any(|asked| asked == capability)
            .then_some(*method)
    }

    /// Whether a call of it changes something, so that the device is looked up again before it (INV-4).
    #[must_use]
    pub fn changes_state(self) -> bool {
        match self {
            Self::MailboxSet
            | Self::EncryptedEmailSet
            | Self::EncryptedEmailImport
            | Self::EmailSubmissionSet
            | Self::KeySet
            | Self::DeviceSet
            | Self::DeviceRevoke
            | Self::DeviceRenewCert
            | Self::AliasSet
            | Self::FeedbackSet
            | Self::PushSubscriptionSet => true,
            Self::MailboxGet
            | Self::MailboxChanges
            | Self::EncryptedEmailGet
            | Self::EncryptedEmailQuery
            | Self::EncryptedEmailChanges
            | Self::ThreadGet
            | Self::EmailSubmissionGet
            | Self::KeyGet
            | Self::DeviceGet
            | Self::AliasGet
            | Self::KeyLookupQuery
            | Self::PushSubscriptionGet
            | Self::QuotaGet => false,
        }
    }

    /// In the list, but not in version 1 (SCR-061, 3.5 and 14): no handler sees a call of it.
    pub(crate) fn is_deferred(self) -> bool {
        matches!(self, Self::EncryptedEmailImport | Self::FeedbackSet)
    }
}
