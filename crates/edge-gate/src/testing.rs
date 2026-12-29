//! What the tests of several modules share.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::runtime::Builder;

use crate::limits::Numbers;
use crate::settings::{Settings, VaultNames};

/// The numbers of the CTO's ruling 1 on card T39.
pub fn settings(vault: SocketAddr, public: SocketAddr) -> Settings {
    Settings {
        listen: "127.0.0.1:0".parse().unwrap(),
        vault_names: VaultNames::new(vec![
            "mail-api.example.org".into(),
            "mail-api.example.net".into(),
        ])
        .ok()
        .unwrap(),
        vault,
        public,
        numbers: Numbers {
            open: 2_000,
            open_per_network: 1_000,
            failures: 10,
            window: Duration::from_mins(15),
            hello_deadline: Duration::from_secs(10),
        },
        hello_bytes: 16_384,
        hello_items: 128,
        connect_deadline: Duration::from_secs(10),
        copy_buffer: 8_192,
        idle: Duration::from_mins(30),
    }
}

/// The recorded `ClientHello` of curl with another name of the same length in it.
pub fn hello_for(name: &str) -> Vec<u8> {
    let mut hello = include_bytes!("../tests/data/curl").to_vec();
    let recorded = b"mail-api.example.org";
    assert_eq!(name.len(), recorded.len());
    let at = hello
        .windows(recorded.len())
        .position(|part| part == recorded)
        .unwrap();
    hello[at..at + name.len()].copy_from_slice(name.as_bytes());
    hello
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
