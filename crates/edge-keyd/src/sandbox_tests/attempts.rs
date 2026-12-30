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
const PORT: &str = "T28B_PORT";

type Attempt = Box<dyn FnOnce() -> io::Result<()>>;

fn did<T: 'static>(call: impl FnOnce() -> io::Result<T> + 'static) -> Attempt {
    Box::new(|| call().map(drop))
}

/// The attempt, and before it what has to be there first.
fn attempt(what: &str, root: &Path) -> Attempt {
    let [smtpd, out, _] = directories(root);
    // In a directory of the view, where only a socket belongs.
    let beside = smtpd.join("file");
    fs::write(&beside, "beside").unwrap();
    let new_beside = smtpd.join("new");
    let foreign = outside(root).join("file");
    let new_outside = outside(root).join("new");
    let mode = |mode| {
        let beside = beside.clone();
        did(move || fs::set_permissions(beside, Permissions::from_mode(mode)))
    };

    match what {
        "make a socket" => did(|| UnixListener::bind(new_beside)),
        "remove a file beside a socket" => did(|| fs::remove_file(beside)),
        "open the directory of a socket" => did(|| File::open(smtpd)),
        "set the mode of a file" => mode(0o666),

        "read a file outside" => did(|| fs::read(foreign)),
        "remove a file outside" => did(|| fs::remove_file(foreign)),
        "make a socket outside" => did(|| UnixListener::bind(new_outside)),
        "make a socket beside the directories" => {
            let path = run(root).join("new");
            did(|| UnixListener::bind(path))
        }
        "open a directory outside" => {
            let directory = outside(root);
            did(|| File::open(directory))
        }
        "read a file beside a socket" => did(|| fs::read(beside)),
        "read outside on an earlier thread" => earlier(|| fs::read(foreign)),

        "make a file beside a socket" => did(|| File::create_new(new_beside)),
        "make a file outside" => did(|| File::create_new(new_outside)),
        "make a nameless file" => did(|| {
            let mut options = OpenOptions::new();
            let options = options.write(true).custom_flags(libc::O_TMPFILE);
            options.open(smtpd)
        }),
        "write a file beside a socket" => did(|| OpenOptions::new().append(true).open(beside)),
        "write a file outside" => did(|| OpenOptions::new().append(true).open(foreign)),
        "empty a file outside" => did(|| {
            let mut options = OpenOptions::new();
            options.read(true).custom_flags(libc::O_TRUNC).open(foreign)
        }),
        "make a directory" => did(|| fs::create_dir(new_beside)),
        "make a symbolic link" => did(|| symlink("nothing", new_beside)),
        "make a hard link" => did(|| fs::hard_link(beside, new_beside)),
        "move a socket to another caller" => {
            let from = smtpd.join("dead");
            drop(UnixListener::bind(&from).unwrap());
            did(move || fs::rename(from, out.join("moved")))
        }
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
/// Landlock's answer to a move for which only the right to move is missing.
const EXDEV: &str = "18";

#[test]
fn what_the_work_needs_is_done() {
    for what in [
        "make a socket",
        "remove a file beside a socket",
        "open the directory of a socket",
        "set the mode of a file",
    ] {
        assert_eq!(outcome(what, &[]), "done", "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// These calls are on the list, so only Landlock holds them.
#[test]
fn a_path_outside_the_view_is_refused() {
    for what in [
        "read a file outside",
        "remove a file outside",
        "make a socket outside",
        "make a socket beside the directories",
        "open a directory outside",
        // In the view, with no right to read there.
        "read a file beside a socket",
    ] {
        assert_eq!(outcome(what, &[]), EACCES, "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// Two walls: the filter ends the process, and with the filter only logging Landlock still refuses.
#[test]
fn no_file_is_made_or_written() {
    for what in [
        "make a file beside a socket",
        "make a file outside",
        "make a nameless file",
        "write a file beside a socket",
        "write a file outside",
        "make a directory",
        "make a symbolic link",
    ] {
        assert_eq!(outcome(what, &[]), "ended", "{what}");
        assert_eq!(outcome(what, &[TRACE]), EACCES, "Landlock alone: {what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// Every other right of the move is there, so only the right to move is missing (SCR-099). `EXDEV` is also the answer to
/// a move between file systems, so it is done here without the sandbox too.
#[test]
fn no_socket_moves_to_the_directory_of_another_caller() {
    let what = "move a socket to another caller";
    assert_eq!(outcome(what, &[]), "ended");
    assert_eq!(outcome(what, &[TRACE]), EXDEV, "Landlock alone");
    assert_eq!(outcome(what, &[FREE]), "done");
}

/// The table of SCR-075, decision 7: the kernel's version decides what Landlock refuses. The filter only logs here but
/// for the first row, whose calls are on the list.
#[test]
fn what_a_later_landlock_refuses() {
    let abi = abi();
    for (what, with, since, refused) in [
        ("read outside on an earlier thread", &[][..], 8, EACCES),
        ("empty a file outside", &[TRACE], 3, EACCES),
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
        "empty a file outside",
        "make a hard link",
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
