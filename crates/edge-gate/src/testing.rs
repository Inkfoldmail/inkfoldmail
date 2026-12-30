//! What the tests of several modules share.

use std::net::SocketAddr;

use tokio::runtime::Builder;

use crate::settings::{Settings, VaultNames};

#[path = "../tests/shared/mod.rs"]
pub mod shared;

pub use shared::hello_for;

/// Two names at `vault`, and any other at `public`.
pub fn settings(vault: SocketAddr, public: SocketAddr) -> Settings {
    let names = ["mail-api.example.org", "mail-api.example.net"];
    let names = names.map(|name| (name.to_owned(), vault)).to_vec();
    let names = VaultNames::new(names, None).ok().unwrap();
    Settings::new("127.0.0.1:0".parse().unwrap(), names, public)
}

/// Runs `test` on a clock that jumps ahead whenever all tasks wait. Not for real sockets.
pub fn paused<T>(test: impl Future<Output = T>) -> T {
    let mut runtime = Builder::new_current_thread();
    runtime
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(test)
}
