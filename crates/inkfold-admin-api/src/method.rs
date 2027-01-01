/// An administration method of version 1 (SCR-073, change 1). The list is closed: every other name of
/// B5.10 is an unknown method. Organisation recovery is not in version 1 and has no code here (INV-12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminMethod {
    AccountGet,
    AccountQuery,
    AccountSet,
    AuditLogQuery,
    DomainGet,
    DeviceRevoke,
    AccountOffboard,
    /// SCR-070, decision 10. Run by `vault-core`, not by [`handle`](crate::handle).
    InviteSet,
}

/// Every method with its name in a request.
static METHODS: &[(&str, AdminMethod)] = &[
    ("Account/get", AdminMethod::AccountGet),
    ("Account/query", AdminMethod::AccountQuery),
    ("Account/set", AdminMethod::AccountSet),
    ("AuditLog/query", AdminMethod::AuditLogQuery),
    ("Domain/get", AdminMethod::DomainGet),
    ("Device/revoke", AdminMethod::DeviceRevoke),
    ("Account/offboard", AdminMethod::AccountOffboard),
    ("Invite/set", AdminMethod::InviteSet),
];

impl AdminMethod {
    pub(crate) fn find(name: &str) -> Option<Self> {
        METHODS.iter().find(|row| row.0 == name).map(|row| row.1)
    }
}
