//! The join without a running server (card T20d3): what stands on the one store and the one `system.db`, and what
//! `Standing` says of a device that the gate cannot be asked about.

use std::time::SystemTime;

use inkfold_obs::Registry;
use inkfold_tenancy::system::{self as tenancy, ReusedDevice};
use inkfold_wire::{AccountId, DeviceId};

use super::*;
use crate::callers::tests::fixture::{ANNA, OWNER, PHONE, plain_store, system_db};
use crate::http::tls::tests::{CLIENT_KEY, VALID, certificate};
use crate::methods::Standing;

fn folder(name: &str) -> PathBuf {
    let data = std::env::temp_dir().join(format!("t20d3-{name}-{}", std::process::id()));
    std::fs::create_dir(&data).unwrap();
    data
}

fn clients(listen: &str) -> Clients {
    Clients {
        listen: listen.parse().unwrap(),
        api_name: "vault.example.org".to_owned(),
        web: false,
        access: Access::Tailnet,
        certificate: certificate(CLIENT_KEY, VALID),
        auth_socket: "/nowhere/socket".into(),
        auth_uid: AUTH_UID,
    }
}

#[test]
fn inv_4_standing_reads_the_row_as_it_is_now() {
    let data = folder("standing");
    let db = Arc::new(system_db(&data.join("system.db")));
    let standing = SystemStanding(Arc::clone(&db));
    let stands = |device, account| standing.stands(DeviceId(device), AccountId(account)).ok();
    assert_eq!(stands(PHONE, ANNA), Some(true));
    assert_eq!(stands(PHONE, OWNER), Some(false));
    assert_eq!(stands([0x99; 16], ANNA), Some(false));
    db.revoke(ReusedDevice::new(tenancy::DeviceId(PHONE)), 1_798_000_001)
        .unwrap();
    assert_eq!(stands(PHONE, ANNA), Some(false));
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn one_store_and_one_pool() {
    let data = folder("one-store");
    let system = Arc::new(system_db(&data.join("system.db")));
    let store = plain_store(&data);
    // The store makes no second one of itself, and what joins holds this one and this database.
    let before = (Arc::strong_count(&store), Arc::strong_count(&system));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let clients = clients("127.0.0.1:0");
    let bound = bind(clients.listen).unwrap();
    let tls = clients.tls(&Zeroizing::new(CLIENT_KEY.to_vec())).unwrap();
    let locks = Arc::new(AccountLocks::default());
    let parts = Parts {
        data: &data,
        locks: &locks,
        edge: Arc::new(crate::enrol::NoEdge),
        system: &system,
        store: &store,
        random: |_| true,
        wall: SystemTime::now,
        registry: &Registry::default(),
    };
    let serving = serve(&clients, bound, tls, &parts).unwrap();
    // The joining gate and enrolment also hold the same database, and enrolment holds the same account store.
    let after = (Arc::strong_count(&store), Arc::strong_count(&system));
    assert_eq!((after.0 - before.0, after.1 - before.1), (4, 8));
    assert_eq!(Arc::strong_count(&locks), 2);
    drop(serving);
    assert_eq!(Arc::strong_count(&locks), 1);
    assert_eq!(
        (Arc::strong_count(&store), Arc::strong_count(&system)),
        before
    );
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn what_holds_the_listener_back() {
    let tailnet = clients("127.0.0.1:443");
    assert!(tailnet.below_1024());
    for (port, below) in [(0, false), (1, true), (1023, true), (1024, false)] {
        assert_eq!(
            clients(&format!("127.0.0.1:{port}")).below_1024(),
            below,
            "{port}"
        );
    }
    assert_eq!(tailnet.port(), Some(443));
    let public = Clients {
        access: Access::Public,
        ..tailnet.clone()
    };
    assert_eq!(public.port(), None);
    assert!(matches!(
        held(&public, false, false),
        Some(Held::PublicMode)
    ));
    assert!(held(&tailnet, false, false).is_none());
    assert!(matches!(held(&tailnet, true, false), Some(Held::Restored)));
    assert!(matches!(
        held(&tailnet, false, true),
        Some(Held::RoutesUnconfirmed)
    ));
    assert!(matches!(held(&tailnet, true, true), Some(Held::BothMarks)));
}
