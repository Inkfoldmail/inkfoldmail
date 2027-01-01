use inkfold_tenancy::system::{AccountId, Role};

use crate::method::AdminMethod;

#[cfg(test)]
mod tests;

/// The most objects in one call (B5.6).
const MAX_OBJECTS: usize = 256;

/// The accounts that a call may act on, or whose entries it may see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    All,
    AllButSelf,
    /// Accounts with the role member, and never the caller's own.
    Members,
    /// The caller's own account.
    Own,
    /// The role may not call the method.
    None,
}

/// The authorisation table for administration (SCR-073, change 2): one row for each method and role. It has
/// no column for a web session: SCR-082 decides that, and until then no administration call comes from one.
///
/// Three rules are finer than a row, and the handlers hold them: an owner may change the `quotaBytes` of the
/// own account; an administrator grants neither `admin` nor `owner`; an `AuditLog/query` shows the entry
/// `reuseRevoked` only to the account it is about.
pub const ADMIN_TABLE: &[(AdminMethod, Role, Reach)] = &[
    (AdminMethod::AccountGet, Role::Owner, Reach::All),
    (AdminMethod::AccountGet, Role::Admin, Reach::All),
    (AdminMethod::AccountGet, Role::Member, Reach::Own),
    (AdminMethod::AccountQuery, Role::Owner, Reach::All),
    (AdminMethod::AccountQuery, Role::Admin, Reach::All),
    (AdminMethod::AccountQuery, Role::Member, Reach::Own),
    (AdminMethod::AccountSet, Role::Owner, Reach::AllButSelf),
    (AdminMethod::AccountSet, Role::Admin, Reach::Members),
    (AdminMethod::AccountSet, Role::Member, Reach::None),
    (AdminMethod::AuditLogQuery, Role::Owner, Reach::All),
    (AdminMethod::AuditLogQuery, Role::Admin, Reach::All),
    (AdminMethod::AuditLogQuery, Role::Member, Reach::Own),
    (AdminMethod::DomainGet, Role::Owner, Reach::All),
    (AdminMethod::DomainGet, Role::Admin, Reach::All),
    (AdminMethod::DomainGet, Role::Member, Reach::All),
    // The CEO allowed these two on 2026-12-29 (SCR-073, question B): revoke the devices of another account
    // and stop its addresses. No more than that: not adding a device, no password, no recovery, no reading.
    (AdminMethod::DeviceRevoke, Role::Owner, Reach::AllButSelf),
    (AdminMethod::DeviceRevoke, Role::Admin, Reach::Members),
    (AdminMethod::DeviceRevoke, Role::Member, Reach::None),
    (AdminMethod::AccountOffboard, Role::Owner, Reach::AllButSelf),
    (AdminMethod::AccountOffboard, Role::Admin, Reach::Members),
    (AdminMethod::AccountOffboard, Role::Member, Reach::None),
    // The target of an invite is not there yet, so the row only opens the method: `InviteScope` judges the role
    // that is given (SCR-070, decision 10).
    (AdminMethod::InviteSet, Role::Owner, Reach::All),
    (AdminMethod::InviteSet, Role::Admin, Reach::Members),
    (AdminMethod::InviteSet, Role::Member, Reach::None),
];

/// A call that [`judge`] let through. Nothing else makes one.
#[derive(Debug, PartialEq, Eq)]
pub struct Allowed {
    method: AdminMethod,
    reach: Reach,
}

impl Allowed {
    #[must_use]
    pub fn method(&self) -> AdminMethod {
        self.method
    }

    /// Never [`Reach::None`].
    #[must_use]
    pub fn reach(&self) -> Reach {
        self.reach
    }
}

/// Why a call was refused, in the order of the checks (SCR-061, 1.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    UnknownMethod,
    /// The table has no row for this method and role, or more than one. A fault of ours.
    NoRow,
    RoleTooLow,
    TooManyObjects,
}

/// Decides whether `role` may call the method `name` for this number of objects.
///
/// # Errors
///
/// The first check that fails, in the order of [`Refusal`].
pub fn judge(role: Role, name: &str, objects: usize) -> Result<Allowed, Refusal> {
    judge_by(ADMIN_TABLE, role, name, objects)
}

fn judge_by(
    table: &[(AdminMethod, Role, Reach)],
    role: Role,
    name: &str,
    objects: usize,
) -> Result<Allowed, Refusal> {
    let method = AdminMethod::find(name).ok_or(Refusal::UnknownMethod)?;
    let mut rows = table.iter().filter(|row| row.0 == method && row.1 == role);
    let (Some(&(_, _, reach)), None) = (rows.next(), rows.next()) else {
        return Err(Refusal::NoRow);
    };
    if reach == Reach::None {
        return Err(Refusal::RoleTooLow);
    }
    if objects > MAX_OBJECTS {
        return Err(Refusal::TooManyObjects);
    }
    Ok(Allowed { method, reach })
}

/// Whether `reach` lets `actor` act on `target`, an account with the role `target_role`.
#[must_use]
pub fn reaches(reach: Reach, actor: AccountId, target: AccountId, target_role: Role) -> bool {
    match reach {
        Reach::All => true,
        Reach::AllButSelf => actor != target,
        // The own account too: the caller's role may have changed since the door read it.
        Reach::Members => actor != target && target_role == Role::Member,
        Reach::Own => actor == target,
        Reach::None => false,
    }
}
