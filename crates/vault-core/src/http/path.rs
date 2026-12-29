//! The table of endpoints (SCR-060, decision 1).

use std::fmt;

use hyper::{Method, Uri};

use super::answer::Refusal;

/// The endpoints for a request with a token. Login and refresh are not here: they have another order (T22d4).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Route<'a> {
    Session,
    Api,
    /// The texts of ids are as received. Nobody has judged them.
    Upload {
        account: &'a str,
    },
    Download {
        account: &'a str,
        blob: &'a str,
    },
    WebSocket,
    Logout,
    PasswordStart,
    PasswordFinish,
}

impl Route<'_> {
    /// The one method of the path.
    fn method(self) -> &'static str {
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
impl fmt::Debug for Route<'_> {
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
pub fn route<'a>(method: &Method, target: &'a Uri) -> Result<Route<'a>, Refusal> {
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

/// Compares the path as received, before any decoding: decoded, `/` and `%2F` look alike.
fn find(path: &str) -> Option<Route<'_>> {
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

fn segment(text: &str) -> Option<&str> {
    (!text.is_empty() && !text.contains('/')).then_some(text)
}
