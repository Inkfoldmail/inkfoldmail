use std::fmt;

use crate::method::Method;

#[cfg(test)]
mod tests;

/// The roles of B5.10, the lowest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Member,
    Admin,
    Owner,
}

/// Whose data a method reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    OwnAccount,
}

/// A row: the method, the lowest role that may call it, and the scope.
type Row = (Method, Role, Scope);

/// The authorisation table (B5.6). A method without a row is refused.
static TABLE: &[Row] = &[
    (Method::MailboxGet, Role::Member, Scope::OwnAccount),
    (Method::MailboxChanges, Role::Member, Scope::OwnAccount),
    (Method::MailboxSet, Role::Member, Scope::OwnAccount),
    (Method::EncryptedEmailGet, Role::Member, Scope::OwnAccount),
    (Method::EncryptedEmailQuery, Role::Member, Scope::OwnAccount),
    (
        Method::EncryptedEmailChanges,
        Role::Member,
        Scope::OwnAccount,
    ),
    (Method::EncryptedEmailSet, Role::Member, Scope::OwnAccount),
    (
        Method::EncryptedEmailImport,
        Role::Member,
        Scope::OwnAccount,
    ),
    (Method::ThreadGet, Role::Member, Scope::OwnAccount),
    (Method::EmailSubmissionSet, Role::Member, Scope::OwnAccount),
    (Method::KeyGet, Role::Member, Scope::OwnAccount),
    (Method::KeySet, Role::Member, Scope::OwnAccount),
    (Method::DeviceGet, Role::Member, Scope::OwnAccount),
    (Method::DeviceSet, Role::Member, Scope::OwnAccount),
    (Method::DeviceRevoke, Role::Member, Scope::OwnAccount),
    (Method::DeviceRenewCert, Role::Member, Scope::OwnAccount),
    (Method::AliasGet, Role::Member, Scope::OwnAccount),
    (Method::AliasSet, Role::Member, Scope::OwnAccount),
    (Method::KeyLookupQuery, Role::Member, Scope::OwnAccount),
    (Method::FeedbackSet, Role::Member, Scope::OwnAccount),
    (Method::PushSubscriptionGet, Role::Member, Scope::OwnAccount),
    (Method::PushSubscriptionSet, Role::Member, Scope::OwnAccount),
    (Method::QuotaGet, Role::Member, Scope::OwnAccount),
];

/// What the `DPoP` check found out about the calling device (INV-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceStanding {
    Registered,
    Revoked,
    NotProven,
}

/// Who calls. The door trusts this value: build it after both steps of the `DPoP` check (SCR-045) have
/// passed, with the standing looked up for the second one.
///
/// The account id and the role come from the checked token only, after the second step, and never from the
/// request. Whoever builds a `Caller` must never give `""` or `"install"` as its account: the door has no rule
/// for them, and would let a call that names the same id through.
// No `Debug`: the account id must not reach a log (INV-7).
#[derive(Clone, Copy)]
pub struct Caller<'a> {
    pub account: &'a str,
    pub role: Role,
    pub device: DeviceStanding,
}

/// A call that passed every check. Only the door makes one.
pub struct AllowedCall<'a> {
    method: Method,
    account: &'a str,
}

impl<'a> AllowedCall<'a> {
    #[must_use]
    pub fn method(&self) -> Method {
        self.method
    }

    /// The caller's own account, the only one the call may touch (INV-11).
    #[must_use]
    pub fn account(&self) -> &'a str {
        self.account
    }
}

/// What runs the calls that the door lets through.
pub trait Handlers {
    type Answer;

    fn handle(&mut self, call: AllowedCall<'_>) -> Self::Answer;
}

/// Why a call was refused. It carries nothing of the input (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    RevokedDevice,
    UnprovenDevice,
    UnknownMethod,
    /// The method has no row in the authorisation table.
    NoRow,
    RoleTooLow,
    NoAccount,
    /// The same for an account that exists and for one that does not (INV-11).
    NotOwnAccount,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RevokedDevice => "the device is revoked",
            Self::UnprovenDevice => "the device is not proven",
            Self::UnknownMethod => "no such method",
            Self::NoRow => "the method has no authorisation row",
            Self::RoleTooLow => "the role is too low",
            Self::NoAccount => "the call names no account",
            Self::NotOwnAccount => "the account is not the caller's",
        })
    }
}

impl std::error::Error for Refusal {}

/// Judges one method call, by the name and the account id it gives, and runs it when it is allowed.
///
/// # Errors
///
/// The first check that fails, in the order of [`Refusal`]. The handlers have not seen the call then.
pub fn call<H: Handlers>(
    caller: Caller<'_>,
    method: &str,
    account: Option<&str>,
    handlers: &mut H,
) -> Result<H::Answer, Refusal> {
    let allowed = judge(TABLE, caller, method, account)?;
    Ok(handlers.handle(allowed))
}

fn judge<'a>(
    table: &[Row],
    caller: Caller<'a>,
    method: &str,
    account: Option<&str>,
) -> Result<AllowedCall<'a>, Refusal> {
    match caller.device {
        DeviceStanding::Registered => {}
        DeviceStanding::Revoked => return Err(Refusal::RevokedDevice),
        DeviceStanding::NotProven => return Err(Refusal::UnprovenDevice),
    }
    let method = Method::from_name(method).ok_or(Refusal::UnknownMethod)?;
    let row = table.iter().find(|row| row.0 == method);
    let (_, lowest, scope) = row.ok_or(Refusal::NoRow)?;
    if caller.role < *lowest {
        return Err(Refusal::RoleTooLow);
    }
    let account = account.ok_or(Refusal::NoAccount)?;
    match scope {
        Scope::OwnAccount if account == caller.account => {}
        Scope::OwnAccount => return Err(Refusal::NotOwnAccount),
    }
    Ok(AllowedCall {
        method,
        account: caller.account,
    })
}
