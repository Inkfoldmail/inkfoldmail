//! The administration (SCR-073, change 3): `Account/get`, `/query`, `/set`, `/offboard`, `Device/revoke` with
//! `"install"`, `AuditLog/query`, `Domain/get` and `Domain/set` (SCR-003, part a, decision 4). None of these
//! types has a state.
//!
//! What holds a login or the name of a domain has no `Debug`, so that none comes into a log (INV-7).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::device::one_to_sixteen;
use super::{Get, GetAnswer, Given, SetError, Updated, closed_list, never_null};
use crate::text::{TextForm, text_form};
use crate::{AccountId, Between, Budget, CreationId, DeviceId, Error, UnsignedInt, read};

/// The `accountId` of every administration call and of its answer: `install`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Install;

text_form!(Install);

impl TextForm for Install {
    fn text(&self) -> String {
        "install".to_owned()
    }

    fn parse(text: &str) -> Option<Self> {
        (text == "install").then_some(Self)
    }
}

/// A domain: its number in decimal digits, as a text.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainId(pub UnsignedInt);

text_form!(DomainId);

impl TextForm for DomainId {
    fn text(&self) -> String {
        self.0.get().to_string()
    }

    fn parse(text: &str) -> Option<Self> {
        let mut budget = Budget {
            bytes: text.len(),
            items: 0,
            depth: 0,
        };
        let id = Self(read(text.as_bytes(), &mut budget).ok()?);
        // JSON allows white space around a number.
        (id.text() == text).then_some(id)
    }
}

closed_list! {
    /// The members of an [`AccountObject`].
    pub enum AccountProperty {
        Id = "id",
        Login = "login",
        Role = "role",
        State = "state",
        QuotaBytes = "quotaBytes",
        QuotaPending = "quotaPending",
        Updated = "updated",
    }
}

closed_list! {
    /// What an account may do in the install.
    pub enum AccountRole {
        Owner = "owner",
        Admin = "admin",
        Member = "member",
    }
}

closed_list! {
    /// Where an account stands (spec B5.10).
    pub enum AccountState {
        Invited = "invited",
        Active = "active",
        Suspended = "suspended",
        Offboarding = "offboarding",
        Deleted = "deleted",
    }
}

closed_list! {
    /// The two states that `Account/set` can order.
    pub enum AccountStateOrder {
        Active = "active",
        Suspended = "suspended",
    }
}

/// The arguments of `Account/get`.
pub type AccountGet = Get<Option<Vec<AccountId>>, AccountProperty, Install>;

/// The answer to `Account/get`.
pub type AccountGetAnswer = GetAnswer<AccountObject, AccountId, Install>;

/// An account as the administration sees it. A member that was not asked for is left out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccountObject {
    pub id: AccountId,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub login: Option<String>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub role: Option<AccountRole>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub state: Option<AccountState>,
    /// The limit in force.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub quota_bytes: Option<UnsignedInt>,
    /// A limit that was ordered and has not taken effect yet. `null` if there is none.
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub quota_pending: Given<UnsignedInt>,
    /// Whole seconds since 1970-01-01 UTC.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub updated: Option<UnsignedInt>,
}

/// The arguments of `Account/query`. There is no filter and no sort.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccountQuery {
    pub account_id: Install,
    /// Left out, it is 0.
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub position: Option<UnsignedInt>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<Between<1, 256>>,
}

/// The answer to `Account/query`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccountQueryAnswer {
    pub account_id: Install,
    pub position: UnsignedInt,
    /// In the order of the ids.
    pub ids: Vec<AccountId>,
    pub total: UnsignedInt,
}

/// The arguments of `Account/set`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccountSet {
    pub account_id: Install,
    pub update: BTreeMap<AccountId, AccountPatch>,
}

/// What changes in an account: the limit alone, or the role and the state. The other database can refuse a
/// limit after the rest is done, and an entry is done whole or not at all.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PatchParts", into = "PatchParts")]
pub enum AccountPatch {
    /// `{"quotaBytes":10737418240}`
    Quota(UnsignedInt),
    /// `{"role":"admin","state":"active"}`, each of which may be left out.
    Standing {
        role: Option<AccountRole>,
        state: Option<AccountStateOrder>,
    },
}

/// A patch in JSON.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PatchParts {
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    role: Option<AccountRole>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    state: Option<AccountStateOrder>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    quota_bytes: Option<UnsignedInt>,
}

impl From<AccountPatch> for PatchParts {
    fn from(patch: AccountPatch) -> Self {
        let (role, state, quota_bytes) = match patch {
            AccountPatch::Quota(limit) => (None, None, Some(limit)),
            AccountPatch::Standing { role, state } => (role, state, None),
        };
        Self {
            role,
            state,
            quota_bytes,
        }
    }
}

/// [`Error::WrongShape`] for `quotaBytes` beside another key.
impl TryFrom<PatchParts> for AccountPatch {
    type Error = Error;

    fn try_from(parts: PatchParts) -> Result<Self, Error> {
        match (parts.role, parts.state, parts.quota_bytes) {
            (None, None, Some(limit)) => Ok(Self::Quota(limit)),
            (role, state, None) => Ok(Self::Standing { role, state }),
            _ => Err(Error::WrongShape),
        }
    }
}

/// The answer to `Account/set`. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccountSetAnswer {
    pub account_id: Install,
    /// For a limit: the order is taken. It may still be [`AccountObject::quota_pending`].
    pub updated: BTreeMap<AccountId, Updated>,
    pub not_updated: BTreeMap<AccountId, SetError>,
}

/// The arguments of `Device/revoke` with `"install"`: devices of other accounts. The member's own call is
/// [`DeviceRevoke`](super::DeviceRevoke).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AdminDeviceRevoke {
    pub account_id: Install,
    /// 1 to 16.
    #[serde(deserialize_with = "one_to_sixteen")]
    pub ids: Vec<DeviceId>,
}

/// The answer to it. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AdminDeviceRevokeAnswer {
    pub account_id: Install,
    pub revoked: Vec<DeviceId>,
    pub not_revoked: BTreeMap<DeviceId, SetError>,
}

/// The arguments of `Account/offboard`. There is no way back from it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccountOffboard {
    pub account_id: Install,
    /// 1 to 16.
    #[serde(deserialize_with = "one_to_sixteen")]
    pub ids: Vec<AccountId>,
}

/// The answer to `Account/offboard`. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccountOffboardAnswer {
    pub account_id: Install,
    pub offboarded: Vec<AccountId>,
    pub not_offboarded: BTreeMap<AccountId, SetError>,
}

closed_list! {
    /// What was done (SCR-072, change 5, numbers 1 to 7; SCR-070, decision 10, numbers 8 and 9; SCR-003, part a,
    /// decision 7, numbers 10 and 11).
    pub enum AuditAction {
        AccountSuspended = "accountSuspended",
        AccountReactivated = "accountReactivated",
        RoleChanged = "roleChanged",
        QuotaChanged = "quotaChanged",
        DeviceRevoked = "deviceRevoked",
        ReuseRevoked = "reuseRevoked",
        OffboardingStarted = "offboardingStarted",
        InviteMade = "inviteMade",
        InviteWithdrawn = "inviteWithdrawn",
        DomainAdded = "domainAdded",
        DomainActivated = "domainActivated",
    }
}

/// The arguments of `AuditLog/query`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuditLogQuery {
    pub account_id: Install,
    /// The [`AuditEntry::seq`] before which the list begins. Left out or `null`: the newest entry is the first.
    #[serde(default, skip_serializing_if = "Given::is_absent")]
    pub before: Given<UnsignedInt>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<Between<1, 256>>,
}

/// The answer to `AuditLog/query`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuditLogQueryAnswer {
    pub account_id: Install,
    pub list: Vec<AuditEntry>,
    pub has_more: bool,
}

/// An entry of the log. Every member is there. The type does not check which action has which of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuditEntry {
    pub seq: UnsignedInt,
    /// Whole seconds since 1970-01-01 UTC.
    pub at: UnsignedInt,
    /// Who did it. `null` if the vault acted by itself.
    #[serde(deserialize_with = "Option::deserialize")]
    pub actor: Option<AccountId>,
    pub action: AuditAction,
    /// To whom it was done. `null` for an entry about a domain.
    #[serde(deserialize_with = "Option::deserialize")]
    pub account: Option<AccountId>,
    /// The new role, for [`AuditAction::RoleChanged`], and that of the invite, for [`AuditAction::InviteMade`]. No
    /// other action has one.
    #[serde(deserialize_with = "Option::deserialize")]
    pub role: Option<AccountRole>,
    /// The new limit, for [`AuditAction::QuotaChanged`] only.
    #[serde(deserialize_with = "Option::deserialize")]
    pub quota_bytes: Option<UnsignedInt>,
    /// The domain, for [`AuditAction::DomainAdded`] and [`AuditAction::DomainActivated`].
    #[serde(deserialize_with = "Option::deserialize")]
    pub domain: Option<DomainId>,
}

closed_list! {
    /// The members of a [`DomainObject`].
    pub enum DomainProperty {
        Id = "id",
        Name = "name",
        State = "state",
    }
}

closed_list! {
    /// Where a domain stands (spec B5.5).
    pub enum DomainState {
        Pending = "pending",
        Active = "active",
        Disabled = "disabled",
    }
}

/// The arguments of `Domain/get`.
pub type DomainGet = Get<Option<Vec<DomainId>>, DomainProperty, Install>;

/// The answer to `Domain/get`.
pub type DomainGetAnswer = GetAnswer<DomainObject, DomainId, Install>;

/// A domain of the install. A member that was not asked for is left out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DomainObject {
    pub id: DomainId,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub name: Option<String>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub state: Option<DomainState>,
}

/// The arguments of `Domain/set`. Nothing is removed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DomainSet {
    pub account_id: Install,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub create: Option<BTreeMap<CreationId, DomainCreate>>,
    #[serde(
        default,
        deserialize_with = "never_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub update: Option<BTreeMap<DomainId, DomainPatch>>,
}

/// A new domain. The type does not judge the name: the vault does, for this entry alone.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DomainCreate {
    pub name: String,
}

/// What changes in a domain. A word that is no state is refused here; which states may be ordered, the vault says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DomainPatch {
    pub state: DomainState,
}

/// A domain that was made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DomainCreated {
    pub id: DomainId,
    pub state: DomainState,
}

/// The answer to `Domain/set`. Every member is there, empty when there is nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DomainSetAnswer {
    pub account_id: Install,
    pub created: BTreeMap<CreationId, DomainCreated>,
    pub not_created: BTreeMap<CreationId, SetError>,
    pub updated: BTreeMap<DomainId, Updated>,
    pub not_updated: BTreeMap<DomainId, SetError>,
}
