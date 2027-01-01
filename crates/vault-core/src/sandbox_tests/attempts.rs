//! SCR-075, test 1: one thing at a time, confined and free. And the tests of cards T28e1 and T28e2 that need no other
//! user: SCR-099, tests 2 and 3, the health socket, the accounts of the pool, the ports.

use std::net::{Ipv4Addr, SocketAddr as IpSocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, symlink};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::sync::mpsc;

use std::time::Duration;

use inkfold_store::{AccountUuid, database_path};
use inkfold_tenancy::{AccountDbPool, create_database};
use rustix::fs::{CWD, Mode, mkfifoat};
use rustix::net::{AddressFamily, SendFlags, SocketType, sendto, socket};

use super::*;
use crate::health::{self, SOCKET};

/// The port that the view has, and another one.
const PORT: &str = "T28E_PORT";
const OTHER_PORT: &str = "T28E_OTHER_PORT";
const CLIENTS_PORT: &str = "T28E_CLIENTS_PORT";
/// Without the move between folders in `data/accounts`.
const NO_REFER: &str = "T28E_NO_REFER";

type Attempt = Box<dyn FnOnce() -> io::Result<()>>;

fn did<T: 'static>(call: impl FnOnce() -> io::Result<T> + 'static) -> Attempt {
    Box::new(|| call().map(drop))
}

fn port(name: &str) -> u16 {
    env::var(name).map_or(0, |port| port.parse().unwrap())
}

fn local(name: &str) -> IpSocketAddr {
    (Ipv4Addr::LOCALHOST, port(name)).into()
}

fn special(path: PathBuf) -> Attempt {
    did(move || {
        File::options()
            .write(true)
            .create_new(true)
            .mode(0o4600)
            .open(path)
    })
}

/// The attempt, and before it what has to be there first.
fn attempt(what: &str, root: &Path) -> Attempt {
    let data = root.join("data");
    let (blobs, snapshots) = (data.join("accounts/a/blobs"), data.join("snapshots"));
    let (tmp, placed) = (blobs.join("tmp"), blobs.join("aa"));
    let (outside, system) = (root.join("outside"), data.join("system.db"));
    match what {
        "read the login database in the data" => did(move || fs::read(data.join("auth/auth.db"))),
        "read a file of the data" => {
            fs::write(&system, "a row").unwrap();
            did(move || fs::read(system))
        }
        "write a new file of the data" => did(move || fs::write(system, "a row")),
        "read a file outside" => did(move || fs::read(outside)),
        "write a file outside" => did(move || fs::write(outside, "x")),
        "read what the count of threads reads" => did(|| fs::read("/proc/self/status")),

        // SCR-099, tests 2 and 3: a blob from its account's `tmp` to its place, and no move to the sets of copies.
        "move a blob to its place" => {
            fs::create_dir_all(&tmp).unwrap();
            fs::create_dir(&placed).unwrap();
            fs::write(tmp.join("blob"), "a body").unwrap();
            did(move || fs::rename(tmp.join("blob"), placed.join("blob")))
        }
        "move a file of the accounts to the sets" => {
            fs::create_dir(data.join("accounts/a")).unwrap();
            fs::write(data.join("accounts/a/file"), "a row").unwrap();
            did(move || fs::rename(data.join("accounts/a/file"), snapshots.join("file")))
        }
        "move a file of the sets to the accounts" => {
            fs::write(snapshots.join("file"), "a row").unwrap();
            did(move || fs::rename(snapshots.join("file"), data.join("accounts/file")))
        }

        "make a folder of an account" => did(move || fs::create_dir_all(data.join("accounts/a"))),
        // SCR-072, change 6: a set of copies is made, renamed in its folder and removed.
        "make, rename and remove a set of copies" => did(move || {
            let (partial, open) = (snapshots.join("1.partial"), snapshots.join("1.open"));
            fs::DirBuilder::new().mode(0o700).create(&partial)?;
            fs::write(partial.join("system.db"), "a copy")?;
            fs::rename(&partial, &open)?;
            fs::remove_dir_all(open)
        }),
        "make a folder in the data" => did(move || fs::create_dir(data.join("auth"))),
        "rename a folder in the data" => {
            fs::create_dir(data.join("accounts/a")).unwrap();
            did(move || fs::rename(data.join("accounts"), data.join("kept")))
        }
        "remove a folder of the data" => did(move || fs::remove_dir(data.join("snapshots"))),
        "make a file with a special bit" => special(data.join("special")),
        "make a folder with a special bit" => did(move || {
            fs::DirBuilder::new()
                .mode(0o1700)
                .create(data.join("accounts/special"))
        }),

        "bind the port of the link" => did(|| TcpListener::bind(local(PORT))),
        "bind the port of the clients" => did(|| TcpListener::bind(local(CLIENTS_PORT))),
        "bind another port" => did(|| TcpListener::bind(local(OTHER_PORT))),
        "connect over tcp" => did(|| TcpStream::connect(local(OTHER_PORT))),
        "connect over tcp to the port of the link" => did(|| TcpStream::connect(local(PORT))),
        "connect to a unix socket" => {
            let socket = root.join("run/other");
            did(move || UnixStream::connect(socket))
        }
        "connect to the socket of vault-auth" => {
            let socket = root.join("auth-core/socket");
            did(move || UnixStream::connect(socket))
        }
        "make a udp socket" => did(|| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))),
        "make a unix datagram socket" => did(UnixDatagram::unbound),
        "make a unix datagram socket on an earlier thread" => earlier(UnixDatagram::unbound),
        "run a program" => did(|| Command::new("true").status()),
        "make a hard link" => {
            fs::write(&system, "a row").unwrap();
            did(move || fs::hard_link(system, data.join("accounts/link")))
        }
        "make a symbolic link" => did(move || symlink(outside, data.join("link"))),
        other => wall(other, root),
    }
}

/// The attempts at the rules of the view: the health folder, what is no file below the data, and a fast open.
fn wall(what: &str, root: &Path) -> Attempt {
    let (data, run) = (root.join("data"), root.join("run"));
    match what {
        "make a file in the health folder" => did(move || File::create_new(run.join("file"))),
        "read a file in the health folder" => {
            fs::write(run.join("file"), "a file").unwrap();
            did(move || fs::read(run.join("file")))
        }
        "write a file in the health folder" => {
            fs::write(run.join("file"), "a file").unwrap();
            did(move || File::options().write(true).open(run.join("file")))
        }
        "make a folder in the health folder" => did(move || fs::create_dir(run.join("sub"))),
        "remove a folder of the health folder" => {
            fs::create_dir(run.join("sub")).unwrap();
            did(move || fs::remove_dir(run.join("sub")))
        }
        "bind a unix socket in the data" => {
            did(move || UnixListener::bind(data.join("accounts/socket")))
        }
        "make a pipe in the data" => did(move || {
            mkfifoat(CWD, data.join("accounts/pipe"), Mode::RUSR | Mode::WUSR)?;
            Ok(())
        }),
        // This test program, as a program that lies in the data. With a loader outside the view (glibc) it is refused
        // whatever the data allows; the static program of the `musl` job is what shows the right.
        "run a program that lies in the data" => {
            let program = data.join("accounts/program");
            fs::copy(env::current_exe().unwrap(), &program).unwrap();
            did(move || Command::new(program).arg("--list").status())
        }
        "list a folder that is not in the view" => did(|| fs::read_dir("/etc")),
        "send with a fast open" => did(|| {
            let stream = socket(AddressFamily::INET, SocketType::STREAM, None)?;
            let fast_open = SendFlags::from_bits_retain(libc::MSG_FASTOPEN.cast_unsigned());
            Ok(sendto(&stream, b"x", fast_open, &local(OTHER_PORT))?)
        }),
        other => panic!("{other}"),
    }
}

/// The attempt is made on a thread that runs before the program confines itself.
fn earlier<T: 'static>(call: impl FnOnce() -> io::Result<T> + Send + 'static) -> Attempt {
    let (go, wait) = mpsc::channel();
    let thread = thread::spawn(move || {
        wait.recv().unwrap();
        call().map(drop)
    });
    Box::new(move || {
        go.send(()).unwrap();
        thread.join().unwrap()
    })
}

fn view<'a>(data: &'a Path, health: &'a Path, auth: &'a Path) -> View<'a> {
    View {
        data,
        health,
        link_port: port(PORT),
        auth,
        client_port: Some(port(CLIENTS_PORT)),
    }
}

fn say(result: io::Result<()>) {
    match result {
        Ok(()) => println!("\nresult: done"),
        Err(error) => println!("\nresult: {}", error.raw_os_error().unwrap()),
    }
}

/// The program's side.
pub fn try_it(what: &str, root: &Path) {
    let attempt = attempt(what, root);
    let (data, health) = (root.join("data"), root.join("run"));
    let accounts = if env::var_os(NO_REFER).is_some() {
        linux::ACCOUNTS & !BitFlags::from(AccessFs::Refer)
    } else {
        linux::ACCOUNTS
    };
    confine_with(&view(&data, &health, &root.join("auth-core")), accounts);
    say(attempt());
}

/// The program's side: 250 accounts, one after the other, each written and checkpointed, under the pool's limit.
pub fn every_account(root: &Path) {
    let (data, health) = (root.join("data"), root.join("run"));
    let data = fs::canonicalize(data).unwrap();
    let ids: Vec<_> = (0..250_u32)
        .map(|number| {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&number.to_be_bytes());
            AccountUuid(id)
        })
        .collect();
    for &id in &ids {
        let path = database_path(&data, id);
        fs::create_dir(path.parent().unwrap()).unwrap();
        drop(create_database(&path).unwrap());
    }
    confine(&view(&data, &health, &root.join("auth-core")));
    let path = {
        let data = data.clone();
        move |a: &AccountUuid| database_path(&data, *a)
    };
    // The pool of the program, at its own limit.
    let pool = AccountDbPool::new(8192, path, || Duration::ZERO).unwrap();
    for id in &ids {
        let writer = pool.writer(id, Duration::from_secs(5)).unwrap();
        writer
            .execute_batch("CREATE TABLE t(x); INSERT INTO t VALUES (randomblob(9000));")
            .unwrap();
        writer
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", (), |_| Ok(()))
            .unwrap();
    }
    println!("\nresult: done");
}

/// The program's side: the health socket is made where a killed process left one.
pub fn health_socket(root: &Path) {
    let (data, health) = (root.join("data"), root.join("run"));
    drop(UnixListener::bind(health.join(SOCKET)).unwrap());
    confine(&view(&data, &health, &root.join("auth-core")));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let bound = runtime.block_on(async { health::bind(&health).is_some() });
    say(if bound {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(0))
    });
}

/// Tries it, with everything there that it could reach.
fn outcome(what: &str, with: &[&str]) -> String {
    let place = Place::new();
    // Both are free when the program binds them.
    let listen = || TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let number = |listener: &TcpListener| listener.local_addr().unwrap().port().to_string();
    let (link, other, clients) = (listen(), listen(), listen());
    let (link_port, other_port) = (number(&link), number(&other));
    let clients_port = number(&clients);
    drop(clients);
    let connects = what.starts_with("connect over") || what == "send with a fast open";
    let held = connects.then_some((link, other));
    let _socket = UnixListener::bind(place.root().join("run/other")).unwrap();
    let _auth = UnixListener::bind(place.root().join("auth-core/socket")).unwrap();
    let output = place
        .program(what)
        .env(PORT, link_port)
        .env(OTHER_PORT, other_port)
        .env(CLIENTS_PORT, clients_port)
        .envs(with.iter().map(|name| (name, "1")))
        .output()
        .unwrap();
    drop(held);
    if was_ended_by_the_filter(output.status) {
        // It ended in the attempt, not before or after it.
        assert!(!String::from_utf8_lossy(&output.stdout).contains("result: "));
        return "ended".to_owned();
    }
    result(&output)
}

const EACCES: &str = "13";
const EXDEV: &str = "18";

/// What the process does with its data is done, and was done before the sandbox too.
#[test]
fn the_work_on_the_data_is_done() {
    for what in [
        "read a file of the data",
        "write a new file of the data",
        "move a blob to its place",
        "make a folder of an account",
        "make, rename and remove a set of copies",
        "bind the port of the link",
    ] {
        assert_eq!(outcome(what, &[]), "done", "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// SCR-099, tests 2 and 3.
#[test]
fn a_file_moves_between_folders_below_the_accounts_only() {
    assert_eq!(outcome("move a blob to its place", &[NO_REFER]), EXDEV);
    for what in [
        "move a file of the accounts to the sets",
        "move a file of the sets to the accounts",
    ] {
        let found = outcome(what, &[]);
        assert!(found == EXDEV || found == EACCES, "{what}: {found}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// Landlock refuses, with the list's own calls (card T28e1, test 7; SCR-102, test 3).
#[test]
fn no_folder_is_made_renamed_or_removed_in_the_data_and_nothing_outside_is_reached() {
    for what in [
        "make a folder in the data",
        "rename a folder in the data",
        "remove a folder of the data",
        "read a file outside",
        "write a file outside",
        "read what the count of threads reads",
        "list a folder that is not in the view",
    ] {
        assert_eq!(outcome(what, &[]), EACCES, "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
        println!("{what}: refused");
    }
}

/// `ptrace` cannot be tried without `unsafe`: `the_list_has_no_call_twice_and_no_way_out` looks for it in the list.
#[test]
fn a_call_that_is_not_on_the_list_ends_the_process() {
    for what in [
        "make a file with a special bit",
        "make a folder with a special bit",
        "make a udp socket",
        "make a unix datagram socket",
        "make a unix datagram socket on an earlier thread",
        "run a program",
        "make a hard link",
        "make a symbolic link",
    ] {
        assert_eq!(outcome(what, &[]), "ended", "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// `bind` and `connect` are on the list, and an address lies in memory: only Landlock limits a TCP port, from ABI 4 on.
/// The link's and the clients' may be bound, and nothing is connected to over TCP (cards T28e2 and T28e3).
#[test]
fn only_the_port_of_the_link_is_bound() {
    let abi = abi();
    println!("Landlock ABI {abi}");
    let expected = if abi >= 4 {
        EACCES
    } else {
        println!("below ABI 4 nothing refuses another port or a TCP connect");
        "done"
    };
    assert_eq!(outcome("bind another port", &[]), expected);
    assert_eq!(outcome("bind another port", &[FREE]), "done");
    assert_eq!(outcome("bind the port of the clients", &[]), "done");
    for what in [
        "connect over tcp",
        "connect over tcp to the port of the link",
    ] {
        assert_eq!(outcome(what, &[]), expected, "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// A Unix `connect` by path is limited from ABI 9 on, to the directory of the socket of `vault-auth`.
#[test]
fn only_the_socket_of_vault_auth_is_connected_to() {
    let abi = abi();
    println!("Landlock ABI {abi}");
    let expected = if abi >= 9 {
        EACCES
    } else {
        println!("below ABI 9 nothing in the process refuses another Unix socket");
        "done"
    };
    assert_eq!(outcome("connect to the socket of vault-auth", &[]), "done");
    assert_eq!(outcome("connect to a unix socket", &[]), expected);
    assert_eq!(outcome("connect to a unix socket", &[FREE]), "done");
}

/// `sendto` is on the list, and with the flag for a fast open it connects a new TCP socket. Below ABI 4 only the filter
/// is in the way of that.
#[test]
fn a_send_that_would_open_a_connection_ends_the_process() {
    assert_eq!(outcome("send with a fast open", &[]), "ended");
    let free = outcome("send with a fast open", &[FREE]);
    assert!(matches!(&*free, "done" | "95"), "{free}");
}

/// The directory of the health socket: listed, and a file removed and a socket made in it. Nothing else.
#[test]
fn the_health_folder_takes_no_file_and_no_folder() {
    for what in [
        "make a file in the health folder",
        "read a file in the health folder",
        "write a file in the health folder",
        "make a folder in the health folder",
        "remove a folder of the health folder",
    ] {
        assert_eq!(outcome(what, &[]), EACCES, "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// The data has files and folders only. Where the filter would end the call first, it is set to log, and Landlock alone
/// refuses.
#[test]
fn no_socket_pipe_link_or_program_is_made_or_run_below_the_data() {
    for (what, with) in [
        ("bind a unix socket in the data", &[][..]),
        ("make a pipe in the data", &[TRACE][..]),
        ("make a symbolic link", &[TRACE][..]),
        ("run a program that lies in the data", &[TRACE][..]),
    ] {
        assert_eq!(outcome(what, with), EACCES, "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// Card T28e1, test 2: 250 accounts opened one after the other with the pool's limit.
#[test]
fn every_account_of_a_full_install_is_opened_written_and_checkpointed() {
    let place = Place::new();
    let program = env::current_exe().unwrap();
    let mut command = Command::new("sh");
    command.args(["-c", "ulimit -n 8192 && exec \"$0\" \"$@\""]);
    let inner = place.copy(&program, "the accounts of the pool");
    command
        .arg(inner.get_program())
        .args(inner.get_args())
        .envs(
            inner
                .get_envs()
                .filter_map(|(key, value)| Some((key, value?))),
        )
        .current_dir(place.root());
    assert_eq!(result(&command.output().unwrap()), "done");
}

/// Card T28e1, test 6 (SCR-102, test 5). That a missing folder is no start is in `a_missing_folder_is_no_start`.
#[test]
fn the_health_socket_is_made_where_a_dead_one_lies() {
    let place = Place::new();
    let output = place.program("the health socket").output().unwrap();
    assert_eq!(result(&output), "done");
}

/// Every path of the view has to be there.
#[test]
fn a_missing_folder_is_no_start() {
    for missing in [
        "data",
        "data/accounts",
        "data/snapshots",
        "run",
        "auth-core",
    ] {
        let place = Place::new();
        fs::remove_dir_all(place.root().join(missing)).unwrap();
        let output = place.program("a start that is refused").output().unwrap();
        assert_eq!(
            result(&output),
            "a path of the sandbox is missing",
            "{missing}"
        );
    }
}
