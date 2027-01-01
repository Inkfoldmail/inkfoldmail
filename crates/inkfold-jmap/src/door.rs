use std::fmt;

use inkfold_wire::{
    Answer, Arguments, Budget, Call, Error, MethodError, MethodErrorType, Request, Response, read,
};

use crate::method::{ADMIN, Method};
use crate::session::MAX_SIZE_REQUEST;

#[cfg(test)]
mod tests;

/// The most calls in one request (B5.6, `maxCallsInRequest`).
pub(crate) const MAX_CALLS: usize = 16;
/// The most objects in one call (B5.6, `maxObjectsInGet` and `maxObjectsInSet`).
pub(crate) const MAX_OBJECTS: usize = 256;
/// Once the answers of a request have more bytes than this, no later call is run (SCR-060, decision 2; SCR-143). It is
/// the share of an answer, less one full answer (SCR-061), the call ids, which one request holds, and the framing.
const MAX_ANSWERED: usize = 16_777_216 - 8_388_608 - MAX_SIZE_REQUEST - 1_024;

/// The `accountId` of an administration call (SCR-073, change 2).
const INSTALL: &str = "install";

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
    (Method::EmailSubmissionGet, Role::Member, Scope::OwnAccount),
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
/// against them, and would let a call that names the same id through.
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

/// A call to `"install"` for the administration methods. Only the door makes one, for a registered device.
///
/// **Nothing about the role or the number of objects is judged yet:** [`Handlers::administer`] does that. It is
/// no [`AllowedCall`], so it opens no account's data.
// No `Debug`: the account id must not reach a log (INV-7).
pub struct AdminCall<'a> {
    name: &'a str,
    account: &'a str,
    role: Role,
    objects: usize,
}

impl<'a> AdminCall<'a> {
    /// A name for which [`Handlers::administers`] said yes.
    #[must_use]
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// The account of the caller, from the [`Caller`] and never from the arguments.
    #[must_use]
    pub fn account(&self) -> &'a str {
        self.account
    }

    /// The role of the caller, from the [`Caller`].
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }

    /// How many objects the call names, as the door counts them. It can be more than 256.
    #[must_use]
    pub fn objects(&self) -> usize {
        self.objects
    }
}

/// What runs the calls that the door lets through.
pub trait Handlers {
    /// Runs one call. The arguments are strict JSON and nothing more: their type is still to be asked for, with
    /// `arguments.into_type()`, and what does not fit is `invalidArguments`. After that come `ifInState` or
    /// `sinceState`, and then the method's own checks (SCR-061, 1.7).
    ///
    /// # Errors
    ///
    /// Why the whole call failed. An answer that cannot be written is `serverFail`, which says that the call
    /// changed nothing (RFC 8620, 3.6.2). So a `/set` writes its [`Answer`] before it commits.
    fn handle(
        &mut self,
        call: AllowedCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType>;

    /// Whether `name` is an administration method. It decides only for a call with `accountId` `"install"` and
    /// the admin capability in `using`. After a no the call is judged like any other.
    #[must_use]
    fn administers(&self, _name: &str) -> bool {
        false
    }

    /// Judges and runs one administration call: the role first (`forbidden`), then more than 256 objects
    /// (`requestTooLarge`), then the arguments (SCR-061, 1.7). The door has judged neither of the first two.
    ///
    /// # Errors
    ///
    /// As for [`Handlers::handle`].
    fn administer(
        &mut self,
        _call: AdminCall<'_>,
        _arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        Err(MethodErrorType::UnknownMethod)
    }
}

/// Why a whole request was refused. No call of it ran. It carries nothing of the input (INV-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestRefusal {
    RevokedDevice,
    UnprovenDevice,
    /// The body is no request. Or, with [`Error::Unwritable`], the response could not be written: that is a
    /// fault of ours, and the only refusal after which calls may have run.
    Json(Error),
    TooManyCalls,
    /// `using` has a name that the Session does not show.
    UnknownCapability,
}

impl fmt::Display for RequestRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RevokedDevice => "the device is revoked",
            Self::UnprovenDevice => "the device is not proven",
            Self::Json(error) => return error.fmt(f),
            Self::TooManyCalls => "the request has too many calls",
            Self::UnknownCapability => "the request uses an unknown capability",
        })
    }
}

impl std::error::Error for RequestRefusal {}

/// Why the door refused one call, in the order of its checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// Also a method whose capability is not in `using`.
    UnknownMethod,
    /// The method has no row in the authorisation table.
    NoRow,
    RoleTooLow,
    NoAccount,
    /// The same for an account that exists and for one that does not (INV-11).
    NotOwnAccount,
}

/// The names of SCR-060, decision 3.
impl From<Refusal> for MethodErrorType {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::UnknownMethod => Self::UnknownMethod,
            Refusal::NoRow => Self::ServerFail,
            Refusal::RoleTooLow | Refusal::NotOwnAccount => Self::Forbidden,
            Refusal::NoAccount => Self::InvalidArguments,
        }
    }
}

/// A request that has passed every check that needs no caller. Only [`read_request`] makes one.
// No `Debug`: it has the whole input (INV-7).
pub struct ReadRequest(Request);

/// Reads the body of a request and runs its calls: [`read_request`] and [`run_request`], for a caller that is known
/// before the body is read. `served` has the names of the capabilities that the Session shows.
///
/// # Errors
///
/// The first check of the request that fails, in the order of [`RequestRefusal`]. A device that is not
/// registered is refused before a byte of the body is read (INV-4).
pub fn serve<H: Handlers>(
    caller: Caller<'_>,
    body: &[u8],
    budget: &mut Budget,
    served: &[&str],
    handlers: &mut H,
) -> Result<Response, RequestRefusal> {
    must_stand(caller.device)?;
    run_request(caller, read_request(body, budget, served)?, handlers)
}

/// The first half of [`serve`]: the JSON, the number of calls, and `using`. It runs nothing.
///
/// # Errors
///
/// The first of these checks that fails.
pub fn read_request(
    body: &[u8],
    budget: &mut Budget,
    served: &[&str],
) -> Result<ReadRequest, RequestRefusal> {
    let request: Request = read(body, budget).map_err(RequestRefusal::Json)?;
    if request.method_calls.len() > MAX_CALLS {
        return Err(RequestRefusal::TooManyCalls);
    }
    let known = |name: &String| served.contains(&name.as_str());
    if !request.using.iter().all(known) {
        return Err(RequestRefusal::UnknownCapability);
    }
    Ok(ReadRequest(request))
}

/// The second half of [`serve`]: judges each call and runs the allowed ones in their order. A refused call does not
/// stop the next (RFC 8620, 3.6.2).
///
/// # Errors
///
/// A device that is not registered, before any call has run (INV-4). Or a response that cannot be written.
pub fn run_request<H: Handlers>(
    caller: Caller<'_>,
    request: ReadRequest,
    handlers: &mut H,
) -> Result<Response, RequestRefusal> {
    must_stand(caller.device)?;
    let ReadRequest(Request {
        using,
        method_calls,
    }) = request;
    let mut response = Response::default();
    for Call(name, arguments, id) in method_calls {
        // First, so that it says nothing about the method or the account (SCR-060, decision 3).
        let answer = if response.written() > MAX_ANSWERED {
            Err(MethodErrorType::RequestTooLarge)
        } else {
            run(caller, &using, &name, arguments, handlers)
        };
        let pushed = match answer {
            Ok(answer) => response.push(&name, &answer, &id),
            Err(kind) => Answer::of(&MethodError { kind })
                .and_then(|answer| response.push("error", &answer, &id)),
        };
        pushed.map_err(RequestRefusal::Json)?;
    }
    Ok(response)
}

fn must_stand(device: DeviceStanding) -> Result<(), RequestRefusal> {
    match device {
        DeviceStanding::Registered => Ok(()),
        DeviceStanding::Revoked => Err(RequestRefusal::RevokedDevice),
        DeviceStanding::NotProven => Err(RequestRefusal::UnprovenDevice),
    }
}

fn run<H: Handlers>(
    caller: Caller<'_>,
    using: &[String],
    name: &str,
    arguments: Arguments,
    handlers: &mut H,
) -> Result<Answer, MethodErrorType> {
    let account = arguments.text("accountId");
    let objects = objects(name, &arguments);
    if account == Some(INSTALL)
        && using.iter().any(|asked| asked == ADMIN)
        && handlers.administers(name)
    {
        let call = AdminCall {
            name,
            account: caller.account,
            role: caller.role,
            objects,
        };
        return handlers.administer(call, arguments);
    }
    let allowed = judge(TABLE, caller, using, name, account)?;
    if objects > MAX_OBJECTS {
        return Err(MethodErrorType::RequestTooLarge);
    }
    if allowed.method.is_deferred() {
        return Err(MethodErrorType::UnknownMethod);
    }
    handlers.handle(allowed, arguments)
}

/// How many objects a call names. An id that stands twice counts twice.
fn objects(name: &str, arguments: &Arguments) -> usize {
    if name == "Invite/set" {
        return arguments.count("create") + arguments.count("destroy");
    }
    let members: &[&str] =
        if name.ends_with("/get") || name == "Device/revoke" || name == "Account/offboard" {
            &["ids"]
        } else if name.ends_with("/set") {
            &["create", "update", "destroy"]
        } else {
            &[]
        };
    members.iter().map(|member| arguments.count(member)).sum()
}

fn judge<'a>(
    table: &[Row],
    caller: Caller<'a>,
    using: &[String],
    method: &str,
    account: Option<&str>,
) -> Result<AllowedCall<'a>, Refusal> {
    let method = Method::find(method, using).ok_or(Refusal::UnknownMethod)?;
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
