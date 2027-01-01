//! Tests 1 and 2: one thing at a time, confined and free.

use std::fs::OpenOptions;
use std::io::IsTerminal;
use std::net::{Ipv4Addr, SocketAddr as IpSocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::sync::mpsc;

use tokio::net::TcpSocket;

use super::*;

/// A port, for TCP and UDP, on which the DNS stands, and one of somebody else.
const PORT: &str = "T28C_PORT";
const OTHER_PORT: &str = "T28C_OTHER_PORT";
/// The directory in which something is tried. The one of [`HERE`] is named by `.`.
const IN: &str = "T28C_IN";

type Attempt = Box<dyn FnOnce() -> io::Result<()>>;

fn did<T: 'static>(call: impl FnOnce() -> io::Result<T> + 'static) -> Attempt {
    Box::new(|| call().map(drop))
}

fn port(name: &str) -> IpSocketAddr {
    let port: u16 = env::var(name).unwrap().parse().unwrap();
    (Ipv4Addr::LOCALHOST, port).into()
}

/// The attempt, and before it what has to be there first.
fn attempt(what: &str, root: &Path) -> Attempt {
    let directory = match env::var(IN).unwrap() {
        here if here == HERE => PathBuf::from("."),
        other => root.join(other),
    };
    let (file, new) = (directory.join("file"), directory.join("new"));
    let mut options = OpenOptions::new();
    match what {
        "read a file" => did(|| fs::read(file)),
        "read a file on an earlier thread" => earlier(|| fs::read(file)),
        "open the directory" => did(|| File::open(directory)),
        "connect to a socket" => did(move || UnixStream::connect(directory.join("socket"))),

        "make a file" => did(|| File::create_new(new)),
        "make a nameless file" => did(move || {
            let options = options.write(true).custom_flags(libc::O_TMPFILE);
            options.open(directory)
        }),
        "open a file for writing" => did(move || options.write(true).open(file)),
        "empty a file by reading it" => did(move || {
            // `O_RDONLY` and `O_TRUNC`, which `OpenOptions::truncate` refuses.
            options.read(true).custom_flags(libc::O_TRUNC).open(file)
        }),
        "make a directory" => did(|| fs::create_dir(new)),
        "make a symbolic link" => did(|| symlink("nothing", new)),
        "make a hard link" => did(|| fs::hard_link(file, new)),
        "make a socket" => did(|| UnixListener::bind(new)),
        "move a file" => did(|| fs::rename(file, new)),
        "remove a file" => did(|| fs::remove_file(file)),
        "set the mode of a file" => {
            did(|| fs::set_permissions(file, Permissions::from_mode(0o600)))
        }

        "connect to the port of the dns" => connects(port(PORT)),
        "connect to another port" => connects(port(OTHER_PORT)),
        "bind a tcp port" => did(|| TcpSocket::new_v4()?.bind((Ipv4Addr::LOCALHOST, 0).into())),
        "send a datagram to the port of the dns" => sends(port(PORT)),
        "send a datagram to another port" => sends(port(OTHER_PORT)),
        _ => attempt_on_processes_and_sockets(what, root),
    }
}

/// None of these is on the list, but for the abstract socket.
fn attempt_on_processes_and_sockets(what: &str, root: &Path) -> Attempt {
    match what {
        "connect to an abstract socket" => {
            let name = SocketAddr::from_abstract_name(abstract_name(root)).unwrap();
            did(move || UnixStream::connect_addr(&name))
        }
        // `std` names no protocol, and tokio does.
        "make a tcp socket without its protocol" => {
            let dns = port(PORT);
            did(move || TcpStream::connect(dns))
        }
        // Neighbours of what `STARTTLS` needs: another `ioctl`, and another option of `SOL_SOCKET`.
        "ask how much a file has to read" => {
            let file = root.join(ROUTES).join("file");
            did(move || {
                let asked = rustix::io::ioctl_fionread(File::open(file)?);
                asked.map_err(|error| io::Error::from_raw_os_error(error.raw_os_error()))
            })
        }
        "reuse an address" => did(|| TcpSocket::new_v4()?.set_reuseaddr(true)),
        "make a unix datagram socket" => did(UnixDatagram::unbound),
        "make a unix datagram socket on an earlier thread" => earlier(UnixDatagram::unbound),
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

/// As the resolver connects.
fn connects(to: IpSocketAddr) -> Attempt {
    did(move || {
        let mut builder = tokio::runtime::Builder::new_current_thread();
        let runtime = builder.enable_all().build()?;
        runtime.block_on(async { TcpSocket::new_v4()?.connect(to).await })
    })
}

fn sends(to: IpSocketAddr) -> Attempt {
    did(move || UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?.send_to(b"a question", to))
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
    confine(root, port(PORT).port());
    match attempt() {
        Ok(()) => println!("\nresult: done"),
        Err(error) => println!("\nresult: {}", error.raw_os_error().unwrap()),
    }
}

/// UDP and TCP on one port, which must be free for both.
pub fn both() -> (UdpSocket, TcpListener, String) {
    (0..100)
        .find_map(|_| {
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let address = udp.local_addr().unwrap();
            let tcp = TcpListener::bind(address).ok()?;
            Some((udp, tcp, address.port().to_string()))
        })
        .expect("no port is free for both")
}

/// Tries it in `directory`, with everything there that it could reach.
fn tried(what: &str, directory: &str, with: &[&str]) -> (String, Place) {
    let place = Place::new();
    let (_udp, _tcp, dns) = both();
    let (_other_udp, _other_tcp, other) = both();
    let _sockets = [SPOOL, KEYD, OUTSIDE]
        .map(|directory| UnixListener::bind(place.root().join(directory).join("socket")).unwrap());
    let name = SocketAddr::from_abstract_name(abstract_name(place.root())).unwrap();
    let _abstract = UnixListener::bind_addr(&name).unwrap();
    let output = place
        .program(what)
        .env(PORT, dns)
        .env(OTHER_PORT, other)
        .env(IN, directory)
        .envs(with.iter().map(|name| (name, "1")))
        .output()
        .unwrap();
    if was_ended_by_the_filter(output.status) {
        // It ended in the attempt, not before or after it.
        assert!(!String::from_utf8_lossy(&output.stdout).contains("result: "));
        return ("ended".to_owned(), place);
    }
    (result(&output), place)
}

fn outcome(what: &str, directory: &str, with: &[&str]) -> String {
    tried(what, directory, with).0
}

const EPERM: &str = "1";
const EACCES: &str = "13";

#[test]
fn what_the_work_needs_is_done() {
    for (what, directory) in [
        ("read a file", ROUTES),
        ("read a file", KEYS),
        ("connect to a socket", SPOOL),
        ("connect to a socket", KEYD),
        ("connect to the port of the dns", OUTSIDE),
        ("send a datagram to the port of the dns", OUTSIDE),
    ] {
        for with in [&[][..], &[FREE]] {
            let done = outcome(what, directory, with);
            assert_eq!(done, "done", "{what}, {directory}, {with:?}");
        }
    }
}

/// These calls are on the list, so only Landlock holds them.
#[test]
fn what_lies_outside_the_view_is_not_opened() {
    for (what, directory) in [
        ("read a file", OUTSIDE),
        ("read a file", HERE),
        ("read a file", SPOOL),
        ("read a file", KEYD),
        ("open the directory", OUTSIDE),
        // It reads a file by its name (SCR-088, decision 7).
        ("open the directory", ROUTES),
        // Neither is this one listed (card T33c).
        ("open the directory", KEYS),
    ] {
        assert_eq!(outcome(what, directory, &[]), EACCES, "{what}, {directory}");
        assert_eq!(outcome(what, directory, &[FREE]), "done", "{what}");
    }
}

/// INV-1, in `/tmp`, in the view and in the current directory. Two walls: the filter ends the process, and with the filter
/// only logging Landlock still refuses.
#[test]
fn inv_1_no_file_and_no_name_is_made() {
    let abi = abi();
    for directory in [OUTSIDE, ROUTES, KEYS, HERE] {
        for what in [
            "make a file",
            "make a nameless file",
            "open a file for writing",
            "empty a file by reading it",
            "make a directory",
            "make a symbolic link",
        ] {
            let empties = what.starts_with("empty");
            let content = |place: &Place| fs::read(place.root().join(directory).join("file"));
            let there = |place: &Place| {
                place.root().join(directory).join("new").is_symlink()
                    || place.root().join(directory).join("new").exists()
            };

            let (ended, place) = tried(what, directory, &[]);
            assert_eq!(ended, "ended", "{what}, {directory}");
            assert_eq!(content(&place).unwrap(), directory.as_bytes(), "{what}");
            assert!(!there(&place), "{what}");

            let alone = tried(what, directory, &[TRACE]).0;
            // Landlock looks at truncation from ABI 3 on.
            let refused = if empties && abi < 3 { "done" } else { EACCES };
            assert_eq!(alone, refused, "Landlock alone: {what}, {directory}");

            let (done, place) = tried(what, directory, &[FREE]);
            assert_eq!(done, "done", "{what}, {directory}");
            assert_eq!(content(&place).unwrap().is_empty(), empties, "{what}");
            assert_eq!(
                there(&place),
                what.starts_with("make a") && !what.contains("nameless")
            );
            println!("{what}, {directory}: held by the filter; by Landlock alone: {alone}");
        }
    }
    // `bind` is on the list for the resolver, so only Landlock holds this one.
    for directory in [OUTSIDE, ROUTES, KEYS, HERE, SPOOL, KEYD] {
        let what = "make a socket";
        let (refused, place) = tried(what, directory, &[]);
        assert_eq!(refused, EACCES, "{what}, {directory}");
        assert!(!place.root().join(directory).join("new").exists());
        assert_eq!(outcome(what, directory, &[FREE]), "done", "{what}");
        println!("{what}, {directory}: held by Landlock");
    }
}

/// The table of SCR-075, decision 7, with the row of SCR-102: the kernel's version decides what Landlock refuses. All
/// these calls are on the list but for `O_TRUNC`, which `inv_1_no_file_and_no_name_is_made` has.
#[test]
fn what_a_later_landlock_refuses() {
    let abi = abi();
    for (what, since, refused) in [
        ("read a file on an earlier thread", 8, EACCES),
        ("connect to another port", 4, EACCES),
        ("bind a tcp port", 4, EACCES),
        ("send a datagram to another port", 10, EACCES),
        ("connect to an abstract socket", 6, EPERM),
        ("connect to a socket", 9, EACCES),
    ] {
        let expected = if abi >= since {
            refused
        } else {
            println!("Landlock {abi} is below {since}: nothing in the process refuses it: {what}");
            "done"
        };
        assert_eq!(outcome(what, OUTSIDE, &[]), expected, "{what}");
        assert_eq!(outcome(what, OUTSIDE, &[FREE]), "done", "{what}");
    }
}

/// `ptrace` cannot be tried without `unsafe`: `the_list_has_no_call_twice_and_no_way_out` looks for it in the list.
#[test]
fn a_call_that_is_not_on_the_list_ends_the_process() {
    for what in [
        "make a hard link",
        "move a file",
        "remove a file",
        "set the mode of a file",
        "make a tcp socket without its protocol",
        "make a unix datagram socket",
        "make a unix datagram socket on an earlier thread",
        "run a program",
        "signal another process",
        "command a device",
        "ask how much a file has to read",
        "reuse an address",
    ] {
        assert_eq!(outcome(what, OUTSIDE, &[]), "ended", "{what}");
        assert_eq!(outcome(what, OUTSIDE, &[FREE]), "done", "{what}");
    }
}

/// With the filter only logging, Landlock refuses these in the folder of the key bundles too (card T33c).
#[test]
fn the_folder_of_the_keys_takes_no_change() {
    for what in ["move a file", "remove a file", "make a hard link"] {
        let (refused, place) = tried(what, KEYS, &[TRACE]);
        assert_ne!(refused, "done", "{what}");
        assert!(place.root().join(KEYS).join("file").exists(), "{what}");
    }
}
