//! Two real UIDs and a third one, which only root can give. The `musl` job of CI runs this.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::Command;

use super::*;

/// Says to this program that it is a caller, and where the socket is.
const SOCKET: &str = "KEYD_TEST_SOCKET";
const NAME: &str = "serve::tests::uids::each_real_uid_gets_what_its_role_may_have";
const SMTPD: u32 = 47_101;
const OUT: u32 = 47_102;
const NOBODY: u32 = 47_103;

/// What a caller under `uid` reads, in its own process.
fn call(socket: PathBuf, uid: u32) {
    let running = Running {
        path: socket,
        mine: uid,
        entries: Arc::default(),
        kept: Arc::default(),
    };
    let mut client = match uid {
        OUT => Client::connect(&running.other()),
        _ => running.connect(),
    };
    // The file belongs to root, so its `Drop` must not run.
    std::mem::forget(running);
    match uid {
        SMTPD => {
            assert!(client.signs());
            // Longer than any request of its own.
            client.send(&dkim::example());
            assert_eq!(client.reply(), Reply::Closed);
        }
        OUT => {
            assert!(matches!(
                client.ask_dkim(&dkim::example()),
                dkim::DkimReply::Fields(_)
            ));
            assert_eq!(client.ask(SCHEME, &HASH), NOT_ALLOWED);
            assert_eq!(client.reply(), Reply::Closed);
        }
        _ => assert_eq!(client.ask(SCHEME, &HASH), Reply::Closed),
    }
}

#[test]
#[ignore = "needs root"]
fn each_real_uid_gets_what_its_role_may_have() {
    if let Some(socket) = std::env::var_os(SOCKET) {
        // Its own file says who this process is.
        let own = new_path();
        fs::write(&own, "").unwrap();
        let uid = fs::metadata(&own).unwrap().uid();
        fs::remove_file(&own).unwrap();
        return call(socket.into(), uid);
    }
    let running = dkim::start(FakeAudit::default(), |settings| {
        settings.edge_smtpd.uid = SMTPD;
        settings.edge_out.uid = OUT;
    });
    assert_eq!(running.mine, 0, "this test needs root");
    for path in [&running.path, &running.other()] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o666)).unwrap();
    }
    for uid in [SMTPD, OUT, NOBODY] {
        let child = Command::new(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--ignored"])
            .env(SOCKET, &running.path)
            .uid(uid)
            .output()
            .unwrap();
        assert!(child.status.success(), "{uid}: {child:?}");
    }
    wait_until(|| running.entries().len() == 5);
    let entry = |caller, operation, outcome| Entry {
        caller,
        operation,
        outcome,
        count: 1,
    };
    let sign = Some(Operation::SignTls);
    let expected = [
        entry(Caller::Known(Role::EdgeSmtpd), sign, Outcome::Signed),
        entry(Caller::Known(Role::EdgeSmtpd), None, Outcome::OverBudget),
        entry(
            Caller::Known(Role::EdgeOut),
            Some(Operation::SignDkim),
            Outcome::Signed,
        ),
        entry(Caller::Known(Role::EdgeOut), sign, Outcome::NotAllowed),
        entry(Caller::Uid(NOBODY), None, Outcome::UnknownCaller),
    ];
    assert_eq!(running.entries(), expected);
}
