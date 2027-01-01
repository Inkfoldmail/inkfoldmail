//! Test 1: one thing at a time, confined and free.

use std::fs::OpenOptions;
use std::io::IsTerminal;
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::sync::mpsc;

use super::*;

/// A TCP port on which somebody listens.
const PORT: &str = "T28D_PORT";

type Attempt = Box<dyn FnOnce() -> io::Result<()>>;

fn did<T: 'static>(call: impl FnOnce() -> io::Result<T> + 'static) -> Attempt {
    Box::new(|| call().map(drop))
}

/// The attempt, and before it what has to be there first.
fn attempt(what: &str, root: &Path) -> Attempt {
    let (folder, socket) = (folder(root), socket(root));
    // A file of the database, and one that lies where only a socket belongs.
    let inside = folder.join("file");
    fs::write(&inside, "inside").unwrap();
    let beside = socket.join("file");
    fs::write(&beside, "beside").unwrap();
    let new_inside = folder.join("new");
    let new_socket = socket.join("new");
    let beside_new = socket.join("new");
    let system = data(root).join("system.db");
    let accounts = data(root).join("accounts");
    let new_data = data(root).join("new");
    let foreign = outside(root).join("file");
    let new_outside = outside(root).join("new");
    let mode = |mode| {
        let inside = inside.clone();
        did(move || fs::set_permissions(inside, Permissions::from_mode(mode)))
    };
    let opened = |path: PathBuf, flags| {
        did(move || {
            let mut options = OpenOptions::new();
            options.read(true).custom_flags(flags).open(path)
        })
    };
    let created = |path: PathBuf, mode| {
        did(move || {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true).mode(mode).open(path)
        })
    };

    match what {
        "make a file in the folder" => did(|| File::create_new(new_inside)),
        "write a file in the folder" => did(|| OpenOptions::new().append(true).open(inside)),
        "cut a file in the folder" => {
            did(|| OpenOptions::new().write(true).open(inside)?.set_len(1))
        }
        "remove a file in the folder" => did(|| fs::remove_file(inside)),
        "lock the folder" => did(|| File::open(folder)?.try_lock().map_err(io::Error::from)),
        "set the mode of a file" => mode(0o666),
        "make a socket" => did(|| UnixListener::bind(new_socket)),
        "remove a file beside a socket" => did(|| fs::remove_file(beside)),

        "read the system database" => did(|| fs::read(system)),
        "write the system database" => did(|| OpenOptions::new().append(true).open(system)),
        "remove the system database" => did(|| fs::remove_file(system)),
        "list the accounts" => did(|| File::open(accounts)),
        "make a file in the data folder" => did(|| File::create_new(new_data)),
        "read a file outside" => did(|| fs::read(foreign)),
        "write a file outside" => did(|| OpenOptions::new().append(true).open(foreign)),
        "make a file outside" => did(|| File::create_new(new_outside)),
        "make a socket outside" => did(|| UnixListener::bind(new_outside)),
        "make a file beside a socket" => did(|| File::create_new(beside_new)),
        "read a file beside a socket" => did(|| fs::read(beside)),
        "read outside on an earlier thread" => earlier(|| fs::read(foreign)),

        "empty a file of the folder at its opening" => opened(inside, libc::O_TRUNC),
        "empty a file outside at its opening" => opened(foreign, libc::O_TRUNC),
        "make a file with the set-user-id bit" => created(new_inside, 0o4600),
        "make a file with the set-group-id bit" => created(new_inside, 0o2600),
        "make a file with the sticky bit" => created(new_inside, 0o1600),
        "make a directory" => did(|| fs::create_dir(new_inside)),
        "make a symbolic link" => did(|| symlink("nothing", new_inside)),
        "make a hard link" => did(|| fs::hard_link(inside, new_inside)),
        "move a file" => did(|| fs::rename(inside, new_inside)),
        "set the set-user-id bit" => mode(0o4666),
        "set the set-group-id bit" => mode(0o2666),
        "set the sticky bit" => mode(0o1666),

        "connect over tcp" => {
            let port: u16 = env::var(PORT).unwrap().parse().unwrap();
            did(move || TcpStream::connect((Ipv4Addr::LOCALHOST, port)))
        }
        "listen on tcp" => did(|| TcpListener::bind((Ipv4Addr::LOCALHOST, 0))),
        "make a udp socket" => did(|| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))),
        "make a udp socket on an earlier thread" => {
            earlier(|| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
        }
        "make a unix datagram socket" => did(UnixDatagram::unbound),
        "connect to a foreign socket" => {
            let path = outside(root).join("socket");
            did(move || UnixStream::connect(path))
        }
        "connect to an abstract socket" => {
            let name = SocketAddr::from_abstract_name(abstract_name(root)).unwrap();
            did(move || UnixStream::connect_addr(&name))
        }
        "run a program" => did(|| Command::new("true").status()),
        "signal another process" => {
            let mut other = Command::new("sleep");
            // It outlives a program that the filter ends, and must not hold its output open.
            let other = other.arg("20").stdout(Stdio::null()).stderr(Stdio::null());
            let mut other = other.spawn().unwrap();
            did(move || {
                other.kill()?;
                other.wait()
            })
        }
        "command a device" => did(|| {
            // It answers by `ioctl`.
            let _is_one = io::stdin().is_terminal();
            Ok(())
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

fn abstract_name(root: &Path) -> Vec<u8> {
    root.file_name().unwrap().as_encoded_bytes().to_vec()
}

/// The program's side.
pub fn try_it(what: &str, root: &Path) {
    let attempt = attempt(what, root);
    confine(root);
    match attempt() {
        Ok(()) => println!("\nresult: done"),
        Err(error) => println!("\nresult: {}", error.raw_os_error().unwrap()),
    }
}

/// Tries it with everything there that it could reach.
fn outcome(what: &str, with: &[&str]) -> String {
    let place = Place::new();
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let _foreign = UnixListener::bind(outside(place.root()).join("socket")).unwrap();
    let name = SocketAddr::from_abstract_name(abstract_name(place.root())).unwrap();
    let _abstract = UnixListener::bind_addr(&name).unwrap();
    let output = place
        .program(what)
        .env(PORT, tcp.local_addr().unwrap().port().to_string())
        .envs(with.iter().map(|name| (name, "1")))
        .output()
        .unwrap();
    if was_ended_by_the_filter(output.status) {
        // It ended in the attempt, not before or after it.
        assert!(!String::from_utf8_lossy(&output.stdout).contains("result: "));
        return "ended".to_owned();
    }
    result(&output)
}

const EPERM: &str = "1";
const EACCES: &str = "13";

#[test]
fn what_the_work_needs_is_done() {
    for what in [
        "make a file in the folder",
        "write a file in the folder",
        "cut a file in the folder",
        "remove a file in the folder",
        "lock the folder",
        "set the mode of a file",
        "make a socket",
        "remove a file beside a socket",
    ] {
        assert_eq!(outcome(what, &[]), "done", "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// These calls are on the list, so only Landlock holds them. `/data` is the folder of `vault-core` (SCR-104).
#[test]
fn a_path_outside_the_view_is_refused() {
    for what in [
        "read the system database",
        "write the system database",
        "remove the system database",
        "list the accounts",
        "make a file in the data folder",
        "read a file outside",
        "write a file outside",
        "make a file outside",
        "make a socket outside",
        // In the view, with no right to make or read a file there.
        "make a file beside a socket",
        "read a file beside a socket",
    ] {
        assert_eq!(outcome(what, &[]), EACCES, "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// The table of SCR-075, decision 7: the kernel's version decides what Landlock refuses. The filter only logs here but
/// for the first row, whose calls are on the list.
#[test]
fn what_a_later_landlock_refuses() {
    let abi = abi();
    for (what, with, since, refused) in [
        ("read outside on an earlier thread", &[][..], 8, EACCES),
        ("connect over tcp", &[TRACE], 4, EACCES),
        ("connect to an abstract socket", &[TRACE], 6, EPERM),
        ("connect to a foreign socket", &[TRACE], 9, EACCES),
    ] {
        let expected = if abi >= since {
            refused
        } else {
            println!("Landlock {abi} is below {since}: not shown to be refused: {what}");
            "done"
        };
        assert_eq!(outcome(what, with), expected, "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// `ptrace` cannot be tried without `unsafe`: `the_list_has_no_call_twice_and_no_way_out` looks for it in the list.
#[test]
fn a_call_that_is_not_on_the_list_ends_the_process() {
    for what in [
        "connect over tcp",
        "listen on tcp",
        "make a udp socket",
        "make a udp socket on an earlier thread",
        "make a unix datagram socket",
        "connect to a foreign socket",
        "connect to an abstract socket",
        "empty a file of the folder at its opening",
        "empty a file outside at its opening",
        "make a file with the set-user-id bit",
        "make a file with the set-group-id bit",
        "make a file with the sticky bit",
        "make a directory",
        "make a symbolic link",
        "make a hard link",
        "move a file",
        "set the set-user-id bit",
        "set the set-group-id bit",
        "set the sticky bit",
        "run a program",
        "signal another process",
        "command a device",
    ] {
        assert_eq!(outcome(what, &[]), "ended", "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}
