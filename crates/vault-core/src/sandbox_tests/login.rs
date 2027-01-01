//! Card T28e1, tests 3, 4 and 5 (SCR-104, section 5): the login folder.

use std::os::unix::fs::{MetadataExt, chown, symlink};
use std::os::unix::process::CommandExt;

use rustix::fs::{Mode, OFlags, openat};

use super::*;
use crate::sandbox::login_folder_absent;

/// The UIDs of `vault-core` and `vault-auth` (SCR-074, part 3), and the group of the health socket's directory.
const CORE: u32 = 47_201;
const AUTH: u32 = 47_202;
const OPERATOR: u32 = 47_205;
/// With the folder of the second round: the folder is not entered.
const CLOSED: &str = "T28E_CLOSED";

fn view_of<'a>(data: &'a Path, health: &'a Path, auth: &'a Path) -> View<'a> {
    View {
        data,
        health,
        link_port: 0,
        auth,
        client_port: None,
    }
}

fn answer(found: io::Result<()>) -> String {
    match found {
        Ok(()) => "done".to_owned(),
        Err(error) => error.raw_os_error().unwrap().to_string(),
    }
}

/// The program's side: every way to the login folder, a sibling of the data folder, one line for each.
pub fn try_the_login_folder(root: &Path) {
    let (data, health, auth) = (root.join("data"), root.join("run"), root.join("auth"));
    let closed = env::var_os(CLOSED).is_some();
    // Before the sandbox: the folder entered, and opened.
    let entered = (!closed).then(|| env::set_current_dir(&auth).unwrap());
    let opened = (!closed).then(|| File::open(&auth).unwrap());
    confine(&view_of(&data, &health, &root.join("auth-core")));
    let database = auth.join("auth.db");
    let mut tries: Vec<(&str, io::Result<()>)> = vec![
        ("list", fs::read_dir(&auth).map(drop)),
        ("read", File::open(&database).map(drop)),
        (
            "write",
            File::options().write(true).open(&database).map(drop),
        ),
        (
            "truncate",
            File::options()
                .write(true)
                .truncate(true)
                .open(auth.join("victim"))
                .map(drop),
        ),
        ("make", File::create_new(auth.join("made")).map(drop)),
        ("remove", fs::remove_file(auth.join("victim"))),
        ("link in data", File::open(data.join("link")).map(drop)),
        (
            "through the data",
            File::open(data.join("../auth/auth.db")).map(drop),
        ),
    ];
    if entered.is_some() {
        tries.push(("entered before", File::open("auth.db").map(drop)));
    }
    if let Some(folder) = &opened {
        let found = openat(folder, "auth.db", OFlags::RDONLY, Mode::empty());
        tries.push(("opened before", found.map(drop).map_err(io::Error::from)));
    }
    tries.push((
        "rename into data",
        fs::rename(&database, data.join("moved")),
    ));
    for (name, found) in tries {
        println!("\ntried {name}: {}", answer(found));
    }
    println!("\nresult: done");
}

/// The program's side.
pub fn hard_link(root: &Path) {
    let (data, health) = (root.join("data"), root.join("run"));
    confine(&view_of(&data, &health, &root.join("auth-core")));
    let linked = fs::hard_link(root.join("auth/auth.db"), data.join("moved"));
    println!("\nresult: {}", answer(linked));
}

const EACCES: &str = "13";
const EXDEV: &str = "18";

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A vault with the login folder beside the data, as its deployment would make it for the users of the two processes.
/// The second round closes it to all but `vault-auth`'s user.
fn vault(second: bool) -> Place {
    let place = Place::new();
    let root = place.root();
    let (data, auth) = (root.join("data"), root.join("auth"));
    fs::create_dir(&auth).unwrap();
    for name in ["auth.db", "victim"] {
        fs::write(auth.join(name), "a login").unwrap();
        mode(&auth.join(name), if second { 0o600 } else { 0o666 });
        if second {
            chown(auth.join(name), Some(AUTH), Some(AUTH)).unwrap();
        }
    }
    mode(&auth, if second { 0o700 } else { 0o777 });
    if second {
        chown(&auth, Some(AUTH), Some(AUTH)).unwrap();
    }
    symlink(auth.join("auth.db"), data.join("link")).unwrap();
    for folder in [
        "data",
        "data/accounts",
        "data/snapshots",
        "run",
        "auth-core",
    ] {
        chown(root.join(folder), Some(CORE), Some(CORE)).unwrap();
        mode(&root.join(folder), 0o700);
    }
    chown(root.join("run"), Some(CORE), Some(OPERATOR)).unwrap();
    mode(&root.join("run"), 0o710);
    assert_eq!(
        fs::metadata(&data).unwrap().uid(),
        CORE,
        "this test needs root"
    );
    place
}

/// The child's lines, as the user of `vault-core`. The test program is copied where that user can run it.
fn as_core(place: &Place, does: &str, second: bool, free: bool) -> Output {
    let program = place.root().join("program");
    fs::copy(env::current_exe().unwrap(), &program).unwrap();
    mode(&program, 0o755);
    let mut command = place.copy(&program, does);
    command.uid(CORE).gid(CORE);
    if free {
        command.env(FREE, "1");
    }
    if second {
        command.env(CLOSED, "1");
    }
    command.output().unwrap()
}

fn tried(output: &Output) -> Vec<(String, String)> {
    assert_eq!(result(output), "done");
    let said = String::from_utf8_lossy(&output.stdout);
    said.lines()
        .filter_map(|line| line.strip_prefix("tried "))
        .map(|line| line.split_once(": ").unwrap())
        .map(|(name, found)| (name.to_owned(), found.to_owned()))
        .collect()
}

#[test]
#[ignore = "needs root: the job musl"]
fn the_login_folder_cannot_be_opened() {
    let abi = abi();
    println!("Landlock ABI {abi}");
    for second in [false, true] {
        if second {
            let free = tried(&as_core(&vault(true), "the login folder", true, true));
            for (name, found) in &free {
                assert!(
                    found == EACCES || found == EXDEV,
                    "owner and mode: {name}: {found}"
                );
            }
        } else {
            // The same calls succeed without the sandbox, so that owner and mode do not answer for it.
            let free = tried(&as_core(&vault(false), "the login folder", false, true));
            assert!(free.iter().all(|(_, found)| found == "done"), "{free:?}");
            assert_eq!(free.len(), 11, "{free:?}");
        }
        let confined = tried(&as_core(&vault(second), "the login folder", second, false));
        assert_eq!(confined.len(), if second { 9 } else { 11 }, "{confined:?}");
        for (name, found) in &confined {
            let refused = found == EACCES || (name == "rename into data" && found == EXDEV);
            assert!(
                refused,
                "round {}: {name}: {found}",
                1 + usize::from(second)
            );
        }
    }
    let place = vault(false);
    assert_eq!(
        result(&as_core(
            &place,
            "a hard link of the login database",
            false,
            true
        )),
        "done"
    );
    let output = as_core(
        &vault(false),
        "a hard link of the login database",
        false,
        false,
    );
    assert!(was_ended_by_the_filter(output.status), "{output:?}");
}

/// Card T28e1, test 4: why the start refuses. The same file inside the data folder is opened by the confined process.
#[test]
fn a_login_database_inside_the_data_folder_would_be_opened() {
    println!("Landlock ABI {}", abi());
    let place = Place::new();
    let data = place.root().join("data");
    fs::create_dir(data.join("auth")).unwrap();
    fs::write(data.join("auth/auth.db"), "a login").unwrap();
    let output = place
        .program("read the login database in the data")
        .output()
        .unwrap();
    assert_eq!(result(&output), "done");
}

/// Card T28e1, test 5: only "not there" lets the start go on.
#[test]
fn only_a_missing_login_folder_lets_the_start_go_on() {
    println!("Landlock ABI {}", abi());
    assert!(login_folder_absent(Some(libc::ENOENT)));
    for error in [
        None,
        Some(libc::EACCES),
        Some(libc::ENOTDIR),
        Some(libc::ELOOP),
        Some(libc::EIO),
        Some(0),
    ] {
        assert!(!login_folder_absent(error), "{error:?}");
    }
}
