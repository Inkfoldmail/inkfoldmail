//! Card T35a: after `offboard` the gate refuses a token made before. The standing of the device is what a real
//! `system.db` says, as `vault-core` will hand it to the gate; the keys and tokens are the fixture's.

use std::path::PathBuf;

use inkfold_tenancy::system::{
    self as tenancy, AdminScope, Founding, InviteScope, Joining, Lifetime, NewInvite, QuotaLimit,
    SystemDb,
};

use super::fixture::*;
use super::*;

const AT: i64 = 1_798_000_000;
const OWNER: tenancy::AccountId = tenancy::AccountId([9; 16]);
const OWNERS: tenancy::DeviceId = tenancy::DeviceId([9; 16]);

fn invite(account: tenancy::AccountId, login: &str, role: tenancy::Role) -> NewInvite {
    NewInvite {
        account,
        has_folder: false,
        key: [account.0[0]; 32],
        login: login.to_owned(),
        role,
        quota: QuotaLimit::new(1).unwrap(),
        outbound_per_day: QuotaLimit::new(1).unwrap(),
        lifetime: Lifetime::new(3600).unwrap(),
    }
}

fn join(db: &SystemDb, account: tenancy::AccountId, device: tenancy::DeviceId) {
    let joining = Joining::new(db, account);
    let key = [account.0[0]; 32];
    joining
        .first_device(device, &[1; 32], &key, AT)
        .unwrap()
        .unwrap();
    joining.activate(AT).unwrap().unwrap();
}

#[test]
fn inv_4_a_token_made_before_an_offboarding_is_refused() {
    let exe = std::env::current_exe().unwrap();
    let dir: PathBuf = exe
        .parent()
        .unwrap()
        .join(format!("offboarded-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("system.db");
    let founding = Founding::create(&path, AT).unwrap();
    // A fixed test key of 32 zero bytes: this crate has no `zeroize` to name its type.
    founding
        .found(
            &Default::default(),
            &["example.org".to_owned()],
            &invite(OWNER, "o@example.org", tenancy::Role::Owner),
            AT,
        )
        .unwrap()
        .unwrap();
    drop(founding);
    let db = SystemDb::open(&path).unwrap();
    join(&db, OWNER, OWNERS);
    let (alice, phone) = (tenancy::AccountId(ALICE.0), tenancy::DeviceId(PHONE.0));
    InviteScope::new(&db, OWNER, OWNERS)
        .set_invites(
            &[invite(alice, "a@example.org", tenancy::Role::Member)],
            &[],
            AT,
            |made, _| made[0].is_ok(),
        )
        .unwrap();
    join(&db, alice, phone);

    let (vault, pair) = Vault::logged_in();
    let _caller = good(vault.request(&pair.access_token, Purpose::Any, NOW));

    AdminScope::new(&db, OWNER, OWNERS)
        .offboard(&[alice], AT, |outcomes| outcomes[0].is_ok())
        .unwrap();
    let stored = db.device(phone).unwrap().unwrap();
    assert_eq!(stored.state, tenancy::AccountState::Offboarding);
    let mut state = vault.state();
    state.device(PHONE).revoked = stored.revoked;
    state.device(PHONE).state = AccountState::Offboarding;
    drop(state);

    let used = vault.uses(&pair.access_token, NOW);
    assert_eq!(used, Some((Refusal::Revoked, false)));
    let refreshed = refusal(vault.refresh(&pair.refresh_token, NOW));
    assert_eq!(refreshed.map(|no| no.0), Some(Refusal::Revoked));
    std::fs::remove_dir_all(&dir).unwrap();
}
