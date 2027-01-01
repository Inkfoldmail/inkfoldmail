//! The table of endpoints (SCR-060, decision 1).

use std::fmt;

use hyper::{Method, Uri};

use super::answer::Refusal;

/// The endpoints for a request with a token. Login and refresh are in [`Open`]: they have another order.
#[derive(Clone, PartialEq, Eq)]
pub enum Route {
    Session,
    Api,
    /// The texts of ids are as received. Nobody has judged them.
    Upload {
        account: String,
    },
    Download {
        account: String,
        blob: String,
    },
    WebSocket,
    Logout,
    PasswordStart,
    PasswordFinish,
}

impl Route {
    /// The one method of the path.
    fn method(&self) -> &'static str {
        match self {
            Self::Session | Self::Download { .. } | Self::WebSocket => "GET",
            Self::Api
            | Self::Upload { .. }
            | Self::Logout
            | Self::PasswordStart
            | Self::PasswordFinish => "POST",
        }
    }
}

/// The name only: the texts are the input's (INV-7).
impl fmt::Debug for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Session => "Session",
            Self::Api => "Api",
            Self::Upload { .. } => "Upload",
            Self::Download { .. } => "Download",
            Self::WebSocket => "WebSocket",
            Self::Logout => "Logout",
            Self::PasswordStart => "PasswordStart",
            Self::PasswordFinish => "PasswordFinish",
        })
    }
}

/// Rows 3 and 4 of the order: the path, the method, the query.
pub fn route(method: &Method, target: &Uri) -> Result<Route, Refusal> {
    // `path` alone hides `http://other` in front of it.
    if target.scheme().is_some() || target.authority().is_some() {
        return Err(Refusal::UnknownPath);
    }
    let route = find(target.path()).ok_or(Refusal::UnknownPath)?;
    if method != route.method() {
        return Err(Refusal::WrongMethod(route.method()));
    }
    if target.query().is_some() {
        return Err(Refusal::NotRequest);
    }
    Ok(route)
}

/// The calls without a token (SCR-060, decision 5).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Open {
    LoginStart,
    LoginFinish,
    Refresh,
}

/// Rows 3 and 4 for them: `None` if the target is none of the three.
pub fn open(method: &Method, target: &Uri) -> Option<Result<Open, Refusal>> {
    if target.scheme().is_some() || target.authority().is_some() {
        return None;
    }
    let call = match target.path() {
        "/auth/login/start" => Open::LoginStart,
        "/auth/login/finish" => Open::LoginFinish,
        "/auth/refresh" => Open::Refresh,
        _ => return None,
    };
    Some(if method != Method::POST {
        Err(Refusal::WrongMethod("POST"))
    } else if target.query().is_some() {
        Err(Refusal::NotRequest)
    } else {
        Ok(call)
    })
}

/// The paths of an enrolment (card T37e2): the three calls without a device, and the two files.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Enrol {
    Call(EnrolCall),
    Page,
    Install,
}

/// A call of an enrolment. Its path fixes the kind of key that may sign it (SCR-070, decision 5).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EnrolCall {
    PasswordStart,
    Account,
    Activate,
}

/// Rows 3 and 4 for them: `None` if the target is none of the five.
pub fn enrol(method: &Method, target: &Uri) -> Option<Result<Enrol, Refusal>> {
    if target.scheme().is_some() || target.authority().is_some() {
        return None;
    }
    let found = match target.path() {
        "/enrol/password/start" => Enrol::Call(EnrolCall::PasswordStart),
        "/enrol/account" => Enrol::Call(EnrolCall::Account),
        "/enrol/activate" => Enrol::Call(EnrolCall::Activate),
        "/.well-known/inkfoldmail/enrol" => Enrol::Page,
        "/.well-known/inkfoldmail/install" => Enrol::Install,
        _ => return None,
    };
    let takes = match found {
        Enrol::Call(_) => Method::POST,
        Enrol::Page | Enrol::Install => Method::GET,
    };
    Some(if *method != takes {
        Err(Refusal::WrongMethod(if takes == Method::GET {
            "GET"
        } else {
            "POST"
        }))
    } else if target.query().is_some() {
        Err(Refusal::NotRequest)
    } else {
        Ok(found)
    })
}

/// Compares the path as received, before any decoding: decoded, `/` and `%2F` look alike.
fn find(path: &str) -> Option<Route> {
    Some(match path {
        "/.well-known/jmap" => Route::Session,
        "/jmap" => Route::Api,
        "/jmap/ws" => Route::WebSocket,
        "/auth/logout" => Route::Logout,
        "/auth/password/start" => Route::PasswordStart,
        "/auth/password/finish" => Route::PasswordFinish,
        _ => {
            if let Some(account) = path.strip_prefix("/jmap/upload/") {
                Route::Upload {
                    account: segment(account)?,
                }
            } else {
                let ids = path
                    .strip_prefix("/jmap/download/")?
                    .strip_suffix("/application%2Foctet-stream/blob")?;
                let (account, blob) = ids.split_once('/')?;
                Route::Download {
                    account: segment(account)?,
                    blob: segment(blob)?,
                }
            }
        }
    })
}

fn segment(text: &str) -> Option<String> {
    (!text.is_empty() && !text.contains('/')).then(|| text.to_owned())
}
