//! The clients joined (card T20d3): the listener of `client.listen` with TLS (T20c5), the check of the caller (T22d4),
//! the API with the real methods (T18b2), and upload and download (T20d3a). **Everything here stands on the one
//! `AccountStore` and the one `SystemDb` of the start**, and on no second one. Only a test install has a key for
//! clients, so only such a build has this module.
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

use std::future::Future;
use std::net::{SocketAddr, TcpListener as Bound};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use inkfold_config::{Access, Error, Verified};
use inkfold_jmap::{BaseAddress, Capability, HANDLERS, Served};
use inkfold_obs::{Registry, warn};
use inkfold_store::AccountStore;
use inkfold_tenancy::system::SystemDb;
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::account_locks::AccountLocks;
use crate::administration::Administration;
use crate::callers::{Callers, Enrolling};
use crate::enrol::Edge;
use crate::http::api::Api;
use crate::http::serve::{Limits, Settings, listen};
use crate::http::tls::{self, Tls};
use crate::logins::{self, Logins};
use crate::methods::StoreMethods;
use crate::reserve::Fill;
use crate::standing::SystemStanding;
use crate::unlock::client_certificate;
use crate::upload_store::UploadStore;

#[cfg(test)]
mod tests;

/// Of `vault-auth` (SCR-074, part 3).
const AUTH_UID: u32 = 47_202;
/// How long an upload is kept (J-10, a working reading).
const LIVES: Duration = Duration::from_hours(24);

/// What `main` takes from the configuration for the clients, and where `vault-auth` is.
#[derive(Clone)]
pub struct Clients {
    pub listen: SocketAddr,
    /// A host name: the address that clients are shown is `https://` and this.
    pub api_name: String,
    /// `client.web` is set. The page is not served yet.
    pub web: bool,
    pub access: Access,
    pub certificate: Vec<u8>,
    pub auth_socket: PathBuf,
    pub auth_uid: u32,
}

impl Clients {
    /// Step 2 of the start, from the configuration alone.
    ///
    /// # Errors
    /// [`Error::Value`] for a field that is missing.
    pub fn of(config: &Verified) -> Result<Self, Error> {
        let client = config.client()?;
        Ok(Self {
            listen: client.listen,
            api_name: client.api_name.as_str().to_owned(),
            web: client.web.is_some(),
            access: config.access()?,
            certificate: client_certificate(config)?,
            auth_socket: Path::new(crate::AUTH).join("socket"),
            auth_uid: AUTH_UID,
        })
    }

    /// The port that may be bound: none in public mode (INV-8).
    pub fn port(&self) -> Option<u16> {
        matches!(self.access, Access::Tailnet).then_some(self.listen.port())
    }

    /// Whether the port is one that only a privileged process may bind (OP-43). The network maps 443.
    pub fn below_1024(&self) -> bool {
        (1..1024).contains(&self.listen.port())
    }

    /// The settings of TLS, which takes the only copy of the key that it makes. Before any port is bound.
    pub fn tls(&self, key: &Zeroizing<Vec<u8>>) -> Option<Arc<ServerConfig>> {
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.to_vec()));
        tls::config(key, self.certificate.clone().into()).ok()
    }
}

/// Why no client is answered, though the start goes on. One line for each.
#[derive(Clone, Copy)]
pub enum Held {
    PublicMode,
    Restored,
    RoutesUnconfirmed,
    BothMarks,
}

/// Whether clients are held back, and by what. It writes the one line that says so.
pub fn held(clients: &Clients, restored: bool, routes_unconfirmed: bool) -> Option<Held> {
    // `mode_allows` writes its own line.
    if !tls::mode_allows(clients.access) {
        return Some(Held::PublicMode);
    }
    let held = match (restored, routes_unconfirmed) {
        (false, false) => return None,
        (true, false) => Held::Restored,
        (false, true) => Held::RoutesUnconfirmed,
        (true, true) => Held::BothMarks,
    };
    match held {
        Held::Restored => {
            warn!("the listener for clients is not opened: the mark restored is there");
        }
        Held::RoutesUnconfirmed => {
            warn!("the listener for clients is not opened: the mark routes-unconfirmed is there");
        }
        Held::BothMarks => warn!(
            "the listener for clients is not opened: the marks restored and routes-unconfirmed are there"
        ),
        Held::PublicMode => {}
    }
    Some(held)
}

/// The socket of `client.listen`, bound. The caller has looked at [`held`] first.
pub fn bind(address: SocketAddr) -> Option<TcpListener> {
    let bound = Bound::bind(address).ok()?;
    bound.set_nonblocking(true).ok()?;
    TcpListener::from_std(bound).ok()
}

/// What the start lends to the clients. The `Arc`s are its own, and no second store or database is made.
pub struct Parts<'a> {
    pub data: &'a Path,
    pub locks: &'a Arc<AccountLocks>,
    pub edge: Arc<dyn Edge>,
    pub system: &'a Arc<SystemDb>,
    pub store: &'a Arc<AccountStore>,
    pub random: Fill,
    pub wall: fn() -> SystemTime,
    pub registry: &'a Registry,
}

/// Serves clients on `bound`, for ever. `None` if a part cannot be made, before anybody is answered.
pub fn serve(
    clients: &Clients,
    bound: TcpListener,
    tls: Arc<ServerConfig>,
    parts: &Parts<'_>,
) -> Option<impl Future<Output = ()> + Send + use<>> {
    if clients.web {
        warn!("the web page is not served: this version has no page");
    }
    let base = BaseAddress::new(&format!("https://{}", clients.api_name))?;
    let settings = Settings::new(base.clone(), Limits::START)?;
    let auth = logins::Settings {
        socket: clients.auth_socket.clone(),
        uid: clients.auth_uid,
        pool: logins::Settings::START,
    };
    let logins = Logins::new(auth, parts.registry).ok()?;
    let wall = parts.wall;
    // Whole seconds since 1970. A clock before that gives 0.
    let clock = move || {
        wall()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    };
    let callers = Callers::new(
        Arc::clone(parts.system),
        logins,
        Arc::clone(parts.store),
        // The vault serves accounts from here on, whatever the link does (OP-7).
        Arc::new(AtomicBool::new(true)),
        clock,
        parts.registry,
        Enrolling {
            data: parts.data.to_path_buf(),
            edge: Arc::clone(&parts.edge),
            locks: Arc::clone(parts.locks),
        },
    )?;
    let standing = Arc::new(SystemStanding(Arc::clone(parts.system)));
    let methods = StoreMethods::new(Arc::clone(parts.store), standing, HANDLERS)
        .with_key_get(Arc::clone(parts.system))
        .with_device_get()
        .with_device_set()
        .with_invites(Administration {
            system: Arc::clone(parts.system),
            data: parts.data.to_path_buf(),
            wall,
        });
    let served = Served::new(&[
        Capability::Submission,
        Capability::Crypto,
        Capability::Admin,
    ]);
    let api = Api::new(base, served, Arc::clone(parts.system), methods);
    let random = parts.random;
    let blobs = move || {
        let mut name = [0; 16];
        random(&mut name).then_some(name)
    };
    let uploads = UploadStore::new(Arc::clone(parts.store), blobs, LIVES);
    let listener = Tls::new(bound, tls);
    Some(async move { listen(listener, settings, callers, api, uploads).await })
}
