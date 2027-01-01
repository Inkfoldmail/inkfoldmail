#![forbid(unsafe_code)]
//! The binary as a process. Never `doctor` with a right command line: that would open a socket.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStringExt;
use std::process::{Command, Output};

const USAGE: &str = "usage: inkfoldmail doctor --domain <name> --edge-ipv4 <addr> [--edge-ipv6 <addr>] --resolver <addr> [--dnsbl-zen <zone>] [--dnsbl-barracuda <zone>] [--dnsbl-spamcop <zone>]\n       inkfoldmail doctor --vault <dir> [--web-name <name> --ca-account <uri> --edge-ipv4 <addr> [--edge-ipv6 <addr>] --resolver <addr>]\n       inkfoldmail init vault --vault <dir>\n           (every folder above <dir> is root's, and only root may write in it)\n";

fn run(words: &[&OsStr]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_inkfoldmail"))
        .args(words)
        .output()
}

#[test]
fn init_is_not_built_yet() {
    // Keep the T44a test name while the remainder of init waits for T44e2b (SCR-180).
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("init-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_inkfoldmail"))
        .arg("init")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        output.stdout,
        b"Mail domains, one a line; an empty line ends the list:\n"
    );
    assert_eq!(
        output.stderr,
        b"inkfoldmail: the input ended before the questions did; nothing was written\n"
    );
    assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn init_vault_not_as_root_is_refused() {
    use std::os::unix::fs::MetadataExt;
    // As root the command would go on: the ignored test below is the one for that.
    if std::fs::metadata("/proc/self").is_ok_and(|found| found.uid() == 0) {
        return;
    }
    let output = run(&[
        "init".as_ref(),
        "vault".as_ref(),
        "--vault".as_ref(),
        "/nonexistent/vault".as_ref(),
    ])
    .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert_eq!(output.stderr, b"inkfoldmail: init vault: run it as root\n");
}

/// Without a web name nothing is asked, so no socket is opened.
#[test]
fn the_vault_form_without_a_web_name_ends_with_the_two_web_lines() {
    let output = run(&[
        "doctor".as_ref(),
        "--vault".as_ref(),
        "/nonexistent".as_ref(),
    ])
    .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.ends_with(
        b"\nNOT CHECKED  web address: no web name was given\nNOT CHECKED  CAA: no web name was given\n"
    ));
}

#[test]
fn a_wrong_command_line_prints_the_usage() {
    let not_unicode = OsString::from_vec(vec![b'x', 0xff]);
    let wrong: [&[&OsStr]; 5] = [
        &[],
        &["secret-word".as_ref()],
        &["doctor".as_ref()],
        &[
            "doctor".as_ref(),
            "--domain".as_ref(),
            "secret-word".as_ref(),
        ],
        &["doctor".as_ref(), "--domain".as_ref(), &not_unicode],
    ];
    for words in wrong {
        let output = run(words).unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stdout, b"");
        assert_eq!(output.stderr, USAGE.as_bytes());
    }
}

#[test]
fn the_old_option_data_is_a_wrong_command_line() {
    let output = run(&[
        "doctor".as_ref(),
        "--data".as_ref(),
        "/nonexistent".as_ref(),
    ])
    .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout, b"");
    assert_eq!(output.stderr, USAGE.as_bytes());
}

/// The folder that `--vault` names is the one looked at, and not one below it.
#[test]
fn the_vault_form_finds_auth_in_the_given_folder() {
    let vault = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("vault-{}", std::process::id()));
    std::fs::create_dir_all(vault.join("auth")).unwrap();
    let output = run(&["doctor".as_ref(), "--vault".as_ref(), vault.as_ref()]).unwrap();
    std::fs::remove_dir_all(&vault).unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("  rights of auth: "), "{text}");
    assert!(!text.contains("the directory auth is missing"), "{text}");
}

/// Owners and modes with the real ids, and both databases opened by the users that own them.
///
/// It runs itself again as `vault-core` and as `vault-auth`, so this test binary must lie where those users can
/// run it. The vault is made in `/var/lib`, which is root's and closed to others.
#[test]
#[ignore = "needs root, to give files to other users; run with --ignored as root"]
fn init_vault_as_root_gives_each_file_to_its_user() {
    use inkfold_authsvc::database::AuthDb;
    use inkfold_authsvc::tokens::Rules;
    use inkfold_tenancy::system::Founding;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    use std::path::Path;

    const NAME: &str = "init_vault_as_root_gives_each_file_to_its_user";
    const RULES: Rules = Rules {
        access_seconds: 900,
        refresh_seconds: 2_592_000,
        late_seconds: 120,
        max_access: 32,
    };

    if let Some(vault) = std::env::var_os("T44E3_VAULT") {
        let vault = Path::new(&vault);
        let system = Founding::open(&vault.join("data/system.db")).map(drop);
        let auth = AuthDb::open(&vault.join("auth/auth.db"), RULES, 2_000_000_000).map(drop);
        match std::fs::metadata("/proc/self").unwrap().uid() {
            47_201 => {
                system.unwrap();
                assert!(auth.is_err());
            }
            47_202 => {
                auth.unwrap();
                assert!(std::fs::read(vault.join("data/system.db")).is_err());
            }
            other => panic!("run as {other}"),
        }
        assert!(std::fs::read_dir(vault.join("backup")).is_err());
        return;
    }

    // The folder of temporary files is open to all, so no vault may be made in it.
    let open = Path::new("/tmp").join(format!("t44e3-{}", std::process::id()));
    let output = run(&[
        "init".as_ref(),
        "vault".as_ref(),
        "--vault".as_ref(),
        open.as_os_str(),
    ])
    .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("every folder above"));
    assert!(!open.exists());

    let vault = Path::new("/var/lib").join(format!("t44e3-{}", std::process::id()));
    let output = run(&[
        "init".as_ref(),
        "vault".as_ref(),
        "--vault".as_ref(),
        vault.as_os_str(),
    ])
    .unwrap();
    assert_eq!(output.status.code(), Some(0), "{:?}", output.stderr);
    for (name, id, mode) in [
        ("", 0, 0o755),
        ("data", 47_201, 0o755),
        ("data/accounts", 47_201, 0o700),
        ("data/tls", 47_201, 0o700),
        ("data/snapshots", 47_201, 0o700),
        ("data/system.db", 47_201, 0o600),
        ("auth", 47_202, 0o700),
        ("auth/auth.db", 47_202, 0o600),
        ("backup", 0, 0o700),
    ] {
        let found = std::fs::symlink_metadata(vault.join(name)).unwrap();
        assert_eq!(
            (found.uid(), found.gid(), found.mode() & 0o7777),
            (id, id, mode),
            "{name}"
        );
    }
    // `doctor` agrees with what was made.
    let report = run(&["doctor".as_ref(), "--vault".as_ref(), vault.as_os_str()]).unwrap();
    let report = String::from_utf8(report.stdout).unwrap();
    for line in [
        "system database",
        "login database",
        "rights of auth",
        "owners",
        "vault's folder",
        "rights of backup",
        "old login folder",
        "copies below data",
        "logins in data",
    ] {
        assert!(report.contains(&format!("PASS  {line}:")), "{report}");
    }
    for id in [47_201, 47_202] {
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", NAME])
            .env("T44E3_VAULT", &vault)
            .uid(id)
            .gid(id)
            .status()
            .unwrap();
        assert!(status.success(), "as {id}");
    }
    std::fs::remove_dir_all(&vault).unwrap();
}
