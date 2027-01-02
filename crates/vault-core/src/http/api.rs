//! The API call and the Session (SCR-060, decisions 2 and 3): what `POST /jmap` and `GET /.well-known/jmap` answer. The
//! login name and the methods are behind traits.

use inkfold_jmap::{
    BaseAddress, Caller, DeviceStanding, Handlers, MAX_SIZE_REQUEST, ReadRequest, RequestRefusal,
    Role, Served, WrittenSession, read_request, run_request, session,
};
use inkfold_wire::{AccountId, Budget, DeviceId, Error, FixedBytes, Response};

use super::answer::{Answer, Refusal};
use super::ceiling::MOST_ITEMS;
use super::path::Route;
use super::serve::Work;

#[cfg(test)]
pub(crate) mod completion;

/// The most lists and objects inside each other in a request (SCR-060, decision 2).
const MOST_LEVELS: usize = 16;

/// What the API needs of a caller whose second step has passed. So its device is registered and not revoked.
// No `Debug`, here or on what implements it: it names the account (INV-7).
pub trait Member {
    fn account(&self) -> AccountId;
    fn role(&self) -> Role;
    /// The device that proved itself. It is looked up again before a call that changes state.
    fn device(&self) -> DeviceId;

    /// Whether the checked token came from a login. Only the real gate projects this
    /// in the application. Existing fixture callers have no login authority.
    #[cfg(test)]
    fn is_login_origin(&self) -> bool {
        false
    }
}

/// The login name could not be read.
pub struct NoLogin;

/// `account.login` of `system.db`. Card T20d3 has the real one.
pub trait Logins: Send + Sync + 'static {
    /// # Errors
    /// [`NoLogin`], a fault of ours.
    fn login(&self, account: AccountId) -> Result<String, NoLogin>;
}

/// Makes the handlers of one request. Card T18b2c has the real one.
pub trait Methods: Send + Sync + 'static {
    type Caller: Member + Send + Sync + 'static;
    type OfOne: Handlers;

    fn of(&self, caller: &Self::Caller) -> Self::OfOne;

    #[cfg(test)]
    fn completion(&self, _: &Self::Caller) -> Option<completion::Ticket<Self::Caller>> {
        None
    }

    #[cfg(test)]
    fn committed(_: Self::OfOne) -> Option<completion::Candidate> {
        None
    }
}

/// The [`Work`] of the vault. Logout and the password never come here: they are calls of
/// [`Checks`](super::serve::Checks). There is no WebSocket until card T20c4: its path is not known (OP-45).
// No `Debug`: the address must not reach a log (INV-7).
pub struct Api<L, M> {
    base: BaseAddress,
    served: Served,
    logins: L,
    methods: M,
}

struct PendingResponse {
    response: Result<Response, RequestRefusal>,
    state: FixedBytes<32>,
    #[cfg(test)]
    bundle: Option<completion::Candidate>,
}

impl<L: Logins, M: Methods> Api<L, M> {
    /// `base` is the address in the [`Settings`](super::serve::Settings) of the same vault. `served` names only what
    /// has a method or an endpoint here.
    pub fn new(base: BaseAddress, served: Served, logins: L, methods: M) -> Self {
        Self {
            base,
            served,
            logins,
            methods,
        }
    }

    fn session(&self, caller: &M::Caller) -> Result<WrittenSession, Refusal> {
        let account = caller.account();
        let login = self.logins.login(account);
        let login = login.map_err(|NoLogin| Refusal::Fault)?;
        session(&self.base, account, &login, &self.served).map_err(|_| Refusal::Fault)
    }

    fn call(&self, checked: &M::Caller, request: ReadRequest) -> Result<PendingResponse, Refusal> {
        // First: a fault here says that no call has run.
        let state = self.session(checked)?.state;
        let account = checked.account().to_text();
        let role = checked.role();
        let mut handlers = self.methods.of(checked);
        let caller = Caller {
            account: &account,
            role,
            device: DeviceStanding::Registered,
        };
        let response = run_request(caller, request, &mut handlers);
        Ok(PendingResponse {
            response,
            state,
            #[cfg(test)]
            bundle: M::committed(handlers),
        })
    }
}

impl<L: Logins, M: Methods> Work for Api<L, M> {
    type Accepted = M::Caller;
    /// `None` for a route whose body nobody reads yet.
    type Request = Option<ReadRequest>;

    fn read(&self, route: &Route, body: Vec<u8>) -> Result<Self::Request, Refusal> {
        if *route != Route::Api {
            return Ok(None);
        }
        let mut budget = Budget {
            bytes: MAX_SIZE_REQUEST,
            items: MOST_ITEMS,
            depth: MOST_LEVELS,
        };
        Ok(Some(read_request(&body, &mut budget, self.served.names())?))
    }

    fn run(&self, route: Route, caller: M::Caller, request: Self::Request) -> Option<Answer> {
        Some(self.run_request(
            route,
            caller,
            request,
            #[cfg(test)]
            None,
        ))
    }

    #[cfg(test)]
    fn completion(&self, caller: &M::Caller) -> Option<completion::Ticket<M::Caller>> {
        self.methods.completion(caller)
    }

    #[cfg(test)]
    fn run_with_completion(
        &self,
        route: Route,
        caller: M::Caller,
        request: Self::Request,
        ticket: Option<completion::Ticket<M::Caller>>,
    ) -> Option<Answer> {
        Some(self.run_request(route, caller, request, ticket))
    }
}

impl<L: Logins, M: Methods> Api<L, M> {
    fn run_request(
        &self,
        route: Route,
        caller: M::Caller,
        request: Option<ReadRequest>,
        #[cfg(test)] ticket: Option<completion::Ticket<M::Caller>>,
    ) -> Answer {
        let done = match (route, request) {
            (Route::Api, Some(request)) => self.call(&caller, request).and_then(|done| {
                #[cfg(test)]
                if let Some(ticket) = ticket
                    && ticket.complete(caller, done.bundle)
                {
                    return Err(Refusal::Fault);
                }
                done.response
                    .map_err(once_begun)?
                    .finish(&done.state)
                    .map_err(|_| Refusal::Fault)
            }),
            (Route::Session, _) => self.session(&caller).map(|session| session.bytes),
            (Route::WebSocket, _) => Err(Refusal::UnknownPath),
            // An upload and a download never come here.
            (
                Route::Api
                | Route::Upload { .. }
                | Route::Download { .. }
                | Route::Logout
                | Route::PasswordStart
                | Route::PasswordFinish,
                _,
            ) => Err(Refusal::Fault),
        };
        #[cfg(not(test))]
        drop(caller);
        done.map_or_else(Answer::Refused, Answer::Done)
    }
}

/// Why [`run_request`] gave no response. Calls may have run by then, so nothing but the two refusals of the device, which
/// stand before the first call, may say that the request was at fault.
pub(super) fn once_begun(refusal: RequestRefusal) -> Refusal {
    match refusal {
        RequestRefusal::RevokedDevice | RequestRefusal::UnprovenDevice => refusal.into(),
        RequestRefusal::Json(_)
        | RequestRefusal::TooManyCalls
        | RequestRefusal::UnknownCapability => Refusal::Fault,
    }
}

/// SCR-060, decision 3, "The request". No wildcard arm: a new refusal does not compile until it has an answer.
impl From<RequestRefusal> for Refusal {
    fn from(refusal: RequestRefusal) -> Self {
        match refusal {
            RequestRefusal::RevokedDevice => Self::Revoked,
            RequestRefusal::UnprovenDevice => Self::ProofNotValid,
            RequestRefusal::Json(Error::Malformed | Error::DuplicateKey) => Self::NotJson,
            RequestRefusal::Json(Error::BytesSpent | Error::ItemsSpent | Error::DepthSpent) => {
                Self::RequestTooLong
            }
            RequestRefusal::Json(Error::WrongShape) => Self::NotRequest,
            RequestRefusal::Json(Error::Unwritable) => Self::Fault,
            RequestRefusal::TooManyCalls => Self::TooManyCalls,
            RequestRefusal::UnknownCapability => Self::UnknownCapability,
        }
    }
}
