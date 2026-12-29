/// A JMAP method of B5.6. The list is closed. The admin methods of B5.10 are not in it.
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

/// Every method with its name in a request. A method that is not here cannot be called.
pub(crate) static METHODS: &[(&str, Method)] = &[
    ("Mailbox/get", Method::MailboxGet),
    ("Mailbox/changes", Method::MailboxChanges),
    ("Mailbox/set", Method::MailboxSet),
    ("EncryptedEmail/get", Method::EncryptedEmailGet),
    ("EncryptedEmail/query", Method::EncryptedEmailQuery),
    ("EncryptedEmail/changes", Method::EncryptedEmailChanges),
    ("EncryptedEmail/set", Method::EncryptedEmailSet),
    ("EncryptedEmail/import", Method::EncryptedEmailImport),
    ("Thread/get", Method::ThreadGet),
    ("EmailSubmission/set", Method::EmailSubmissionSet),
    ("Key/get", Method::KeyGet),
    ("Key/set", Method::KeySet),
    ("Device/get", Method::DeviceGet),
    ("Device/set", Method::DeviceSet),
    ("Device/revoke", Method::DeviceRevoke),
    ("Device/renewCert", Method::DeviceRenewCert),
    ("Alias/get", Method::AliasGet),
    ("Alias/set", Method::AliasSet),
    ("KeyLookup/query", Method::KeyLookupQuery),
    ("Feedback/set", Method::FeedbackSet),
    ("PushSubscription/get", Method::PushSubscriptionGet),
    ("PushSubscription/set", Method::PushSubscriptionSet),
    ("Quota/get", Method::QuotaGet),
];

impl Method {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        let (_, method) = METHODS.iter().find(|(known, _)| *known == name)?;
        Some(*method)
    }
}
