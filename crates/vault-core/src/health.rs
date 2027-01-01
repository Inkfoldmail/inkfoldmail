//! `/healthz` over HTTP/1.1 on a Unix socket (B5.9; card T20d1a). It says how the process is, and holds no name and no
//! id. The wall is the directory of the socket: no caller is asked who it is (T20, OP-22).

use std::convert::Infallible;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixListener as Bound;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering::SeqCst};
use std::time::Duration;

use hyper::body::Incoming;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::server::conn::http1::Builder;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use inkfold_obs::warn;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

use crate::http::io::Io;
use crate::start::step;

/// At once. The next waits in the kernel's queue (a judgment).
const CONNECTIONS: usize = 4;
/// From the connection to the end of the answer (a judgment).
const REQUEST: Duration = Duration::from_secs(5);
/// After an `accept` that failed.
const PAUSE: Duration = Duration::from_secs(1);
/// The name of the socket in its directory (SCR-059, S1).
pub const SOCKET: &str = "socket";

/// How the process is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Starting,
    /// With the progress (card T20d2).
    Migrating,
    Serving,
    Degraded,
}

/// Why a process that serves is degraded. Each comes and goes by itself.
#[derive(Clone, Copy, Debug)]
pub enum Trouble {
    /// The idle call does not return.
    Idle = 1,
    /// A sweep does not return.
    Sweep = 2,
    /// The reserve file is not as it should be.
    Reserve = 4,
}

pub struct Health {
    state: AtomicU8,
    troubles: AtomicU8,
    /// The databases migrated in the high half, and all that are to be in the low one.
    progress: AtomicU64,
}

impl Health {
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(State::Starting as u8),
            troubles: AtomicU8::new(0),
            progress: AtomicU64::new(0),
        }
    }

    pub fn set(&self, state: State) {
        self.state.store(state as u8, SeqCst);
    }

    /// `done` of `all` databases are migrated.
    pub fn migrating(&self, done: u32, all: u32) {
        let progress = u64::from(done) << 32 | u64::from(all);
        self.progress.store(progress, SeqCst);
        self.set(State::Migrating);
    }

    pub fn trouble(&self, cause: Trouble, on: bool) {
        if on {
            self.troubles.fetch_or(cause as u8, SeqCst);
        } else {
            self.troubles.fetch_and(!(cause as u8), SeqCst);
        }
    }

    pub fn state(&self) -> State {
        let state = self.state.load(SeqCst);
        if state == State::Migrating as u8 {
            State::Migrating
        } else if state != State::Serving as u8 && state != State::Degraded as u8 {
            State::Starting
        } else if state == State::Degraded as u8 || self.troubles.load(SeqCst) != 0 {
            State::Degraded
        } else {
            State::Serving
        }
    }

    fn answer(&self) -> (StatusCode, String) {
        let not_yet = StatusCode::SERVICE_UNAVAILABLE;
        match self.state() {
            State::Serving => (StatusCode::OK, r#"{"state":"serving"}"#.into()),
            State::Degraded => (StatusCode::OK, r#"{"state":"degraded"}"#.into()),
            State::Starting => (not_yet, r#"{"state":"starting"}"#.into()),
            State::Migrating => {
                let progress = self.progress.load(SeqCst);
                let (done, all) = (progress >> 32, progress & u64::from(u32::MAX));
                let body = format!(r#"{{"state":"migrating","done":{done},"all":{all}}}"#);
                (not_yet, body)
            }
        }
    }
}

/// SCR-059, S3 and S4, with the lock of the directory held: a socket that lies there is a dead one and is removed,
/// anything else of that name stays and ends the start.
pub fn bind(directory: &Path) -> Option<UnixListener> {
    let path = directory.join(SOCKET);
    match fs::symlink_metadata(&path) {
        Ok(found) if found.file_type().is_socket() => fs::remove_file(&path).ok()?,
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        _ => return None,
    }
    let listener = Bound::bind(&path).ok()?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).ok()?;
    listener.set_nonblocking(true).ok()?;
    UnixListener::from_std(listener).ok()
}

/// Answers until the process ends.
pub async fn serve(listener: UnixListener, health: Arc<Health>) {
    let places = Arc::new(Semaphore::new(CONNECTIONS));
    loop {
        // The semaphore is never closed.
        let Ok(place) = Arc::clone(&places).acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            warn!("accept on the health socket failed");
            sleep(PAUSE).await;
            continue;
        };
        step("health-task");
        let health = Arc::clone(&health);
        tokio::spawn(async move {
            connection(stream, health).await;
            drop(place);
        });
    }
}

/// One request, and the end.
async fn connection(stream: UnixStream, health: Arc<Health>) {
    let service = service_fn(move |request: Request<Incoming>| {
        std::future::ready(Ok::<_, Infallible>(respond(&health, &request)))
    });
    let connection = Builder::new()
        .keep_alive(false)
        .serve_connection(Io::new(stream, REQUEST, REQUEST), service);
    // There is nobody to tell of an error, and it can quote the caller.
    let _ended = timeout(REQUEST, connection).await;
}

fn respond(health: &Health, request: &Request<Incoming>) -> Response<String> {
    let (status, body) = if request.method() == Method::GET && request.uri().path() == "/healthz" {
        health.answer()
    } else {
        (StatusCode::NOT_FOUND, String::new())
    };
    let json = !body.is_empty();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    if json {
        let json = HeaderValue::from_static("application/json");
        response.headers_mut().insert(CONTENT_TYPE, json);
    }
    response
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream as Caller;
    use std::time::Instant;

    use tokio::runtime::Builder as Runtime;

    use super::*;

    /// Four that send nothing take all places. The fifth waits, and is answered when they are cut.
    #[test]
    fn a_health_client_that_sends_nothing_is_cut() {
        let name = format!("t20d-health-{}", std::process::id());
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(SOCKET);
        let runtime = Runtime::new_current_thread().enable_all().build().unwrap();
        let listener = runtime.block_on(async { bind(&directory).unwrap() });
        let health = Arc::new(Health::new());
        health.set(State::Serving);
        let callers = std::thread::spawn(move || {
            // The timeouts first: macOS refuses one on a socket whose other end is gone.
            let connect = || {
                let caller = Caller::connect(&path).unwrap();
                caller.set_read_timeout(Some(3 * REQUEST)).unwrap();
                caller
            };
            let mut silent: Vec<_> = (0..CONNECTIONS).map(|_| connect()).collect();
            let since = Instant::now();
            let mut fifth = connect();
            fifth
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: v\r\n\r\n")
                .unwrap();
            let mut answer = String::new();
            fifth.read_to_string(&mut answer).unwrap();
            let waited = since.elapsed();
            for caller in &mut silent {
                assert_eq!(caller.read_to_end(&mut Vec::new()).unwrap(), 0);
            }
            (answer, waited)
        });
        runtime.block_on(async {
            tokio::spawn(serve(listener, health));
            while !callers.is_finished() {
                sleep(Duration::from_millis(20)).await;
            }
        });
        let (answer, waited) = callers.join().unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
        assert!(waited >= Duration::from_millis(4_500), "{waited:?}");
        std::fs::remove_dir_all(directory).unwrap();
    }
}
