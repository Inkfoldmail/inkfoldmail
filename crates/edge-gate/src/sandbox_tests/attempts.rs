//! Test 1: one thing at a time, confined and free.

use std::io::IsTerminal;
use std::net::{Ipv4Addr, SocketAddr as IpSocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::sync::mpsc;

use tokio::net::TcpSocket;

use super::*;

/// The port of a place that the gate sends to, and of another.
const PORT: &str = "T28F_PORT";
const OTHER_PORT: &str = "T28F_OTHER_PORT";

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
    let (file, new, socket) = (root.join("file"), root.join("new"), root.join("socket"));
    let directory = root.to_owned();
    match what {
        "read a file" => did(|| fs::read(file)),
        "read what the count of threads reads" => did(|| fs::read("/proc/self/status")),
        "open a directory" => did(|| File::open(directory)),
        "make a file" => did(|| File::create_new(new)),
        "look at a file" => did(|| fs::metadata(file)),
        "make a directory" => did(|| fs::create_dir(new)),
        "move a file" => did(|| fs::rename(file, new)),
        "remove a file" => did(|| fs::remove_file(file)),

        "make a unix socket" => did(UnixDatagram::unbound),
        "make a unix socket on an earlier thread" => earlier(UnixDatagram::unbound),
        "connect to a unix socket" => did(|| UnixStream::connect(socket)),
        "bind a unix socket" => did(|| UnixListener::bind(new)),
        "make a udp socket" => did(|| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))),
        "listen on a new port" => did(|| TcpListener::bind((Ipv4Addr::LOCALHOST, 0))),
        // tokio's `TcpSocket` names the protocol, and the gate's `TcpStream::connect` does not.
        "make a tcp socket with its protocol" => did(TcpSocket::new_v4),

        "connect to a configured port" => connects(port(PORT)),
        "connect to another port" => connects(port(OTHER_PORT)),
        "connect to another port on an earlier thread" => {
            let to = port(OTHER_PORT);
            earlier(move || TcpStream::connect(to))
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

fn connects(to: IpSocketAddr) -> Attempt {
    did(move || TcpStream::connect(to))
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

/// The program's side.
pub fn try_it(what: &str, root: &Path) {
    let attempt = attempt(what, root);
    confine(&[port(PORT).port()]);
    match attempt() {
        Ok(()) => println!("\nresult: done"),
        Err(error) => println!("\nresult: {}", error.raw_os_error().unwrap()),
    }
}

/// Tries it, with everything there that it could reach.
fn outcome(what: &str, with: &[&str]) -> String {
    let place = Place::new();
    let listen = || TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (configured, other) = (listen(), listen());
    let port = |listener: &TcpListener| listener.local_addr().unwrap().port().to_string();
    let _socket = UnixListener::bind(place.root().join("socket")).unwrap();
    let output = place
        .program(what)
        .env(PORT, port(&configured))
        .env(OTHER_PORT, port(&other))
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

const EACCES: &str = "13";

/// Two walls: the filter ends the process, and with the filter only logging Landlock still refuses.
#[test]
fn no_file_is_opened_or_made() {
    for what in [
        "read a file",
        "read what the count of threads reads",
        "open a directory",
        "make a file",
    ] {
        assert_eq!(outcome(what, &[]), "ended", "{what}");
        assert_eq!(outcome(what, &[TRACE]), EACCES, "Landlock alone: {what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
        println!("{what}: ended by the filter; by Landlock alone: {EACCES}");
    }
}

/// `ptrace` cannot be tried without `unsafe`: `the_list_has_no_call_twice_and_no_way_out` looks for it in the list.
#[test]
fn a_call_that_is_not_on_the_list_ends_the_process() {
    for what in [
        "look at a file",
        "make a directory",
        "move a file",
        "remove a file",
        "make a unix socket",
        "make a unix socket on an earlier thread",
        "connect to a unix socket",
        "bind a unix socket",
        "make a udp socket",
        "listen on a new port",
        "make a tcp socket with its protocol",
        "run a program",
        "signal another process",
        "command a device",
    ] {
        assert_eq!(outcome(what, &[]), "ended", "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// `connect` is on the list, and its address lies in memory: only Landlock limits the port.
#[test]
fn only_the_configured_ports_are_connected_to() {
    assert_eq!(outcome("connect to a configured port", &[]), "done");
    let abi = abi();
    for (what, since) in [
        ("connect to another port", 4),
        ("connect to another port on an earlier thread", 8),
    ] {
        let expected = if abi >= since {
            EACCES
        } else {
            println!("Landlock {abi} is below {since}: nothing in the process refuses it: {what}");
            "done"
        };
        assert_eq!(outcome(what, &[]), expected, "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
        println!("Landlock {abi}: {what}: {expected}");
    }
}
