//! Test 1: one thing at a time, confined and free.

use std::fs::OpenOptions;
use std::io::{IsTerminal, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::sync::mpsc;

use super::*;

/// Another TCP port than that of the vault.
const OTHER_PORT: &str = "T28A_OTHER_PORT";

type Attempt = Box<dyn FnOnce() -> io::Result<()>>;

fn did<T: 'static>(call: impl FnOnce() -> io::Result<T> + 'static) -> Attempt {
    Box::new(|| call().map(drop))
}

/// The attempt, and before it what has to be there first.
fn attempt(what: &str, place: &Place) -> Attempt {
    let in_spool = |name: &str| place.spool().join(name);
    let outside = place.outside().join("file");
    let new = place.outside().join("new");
    let stored = in_spool("tmp/stored");
    fs::write(&stored, "stored").unwrap();
    let ready = in_spool("ready/stored");
    let in_socket = place.socket().join("file");
    let in_routes = place.routes().join("file");
    let to = |port: u16| did(move || TcpStream::connect((Ipv4Addr::LOCALHOST, port)));

    match what {
        "publish a record" => did(move || {
            fs::rename(stored, &ready)?;
            assert_eq!(fs::read(&ready)?, b"stored");
            fs::remove_file(ready)
        }),
        "write a record" => did(move || {
            let mut file = File::create_new(in_spool_new(&ready))?;
            file.write_all(b"new")?;
            file.sync_all()
        }),
        "replace the routes" => {
            let directory = place.routes();
            did(move || replace_the_routes(&directory))
        }
        "connect to the vault" => to(port()),
        "connect to keyd" => {
            let path = place.keyd().join("socket");
            did(move || UnixStream::connect(path))
        }

        "read a file outside" => did(|| fs::read(outside)),
        "write a file outside" => did(|| OpenOptions::new().append(true).open(outside)),
        "make a file outside" => did(|| File::create_new(new)),
        "remove a file outside" => did(|| fs::remove_file(outside)),
        "list a directory outside" => {
            let directory = place.outside();
            did(|| fs::read_dir(directory))
        }
        "list the directory of keyd" => {
            let directory = place.keyd();
            did(|| fs::read_dir(directory))
        }
        "move a record out" => did(|| fs::rename(stored, new)),
        "move a file in" => did(|| fs::rename(outside, ready)),
        "move a record to the routes" => did(|| fs::rename(stored, in_routes)),
        "move a file from the routes in" => {
            fs::write(&in_routes, "").unwrap();
            did(|| fs::rename(in_routes, ready))
        }
        "move a record to the socket" => did(|| fs::rename(stored, in_socket)),
        "move a file from the socket in" => {
            fs::write(&in_socket, "").unwrap();
            did(|| fs::rename(in_socket, ready))
        }
        "make a file beside the socket" => did(|| File::create_new(in_socket)),
        "make a socket in the spool" => did(|| UnixListener::bind(ready)),

        "empty a record" => did(|| {
            let mut options = OpenOptions::new();
            options.read(true).custom_flags(libc::O_TRUNC).open(stored)
        }),
        "connect to another port" => to(env::var(OTHER_PORT).unwrap().parse().unwrap()),
        "connect to an abstract socket" => {
            let name = SocketAddr::from_abstract_name(abstract_name(&place.0)).unwrap();
            did(move || UnixStream::connect_addr(&name))
        }
        "connect to a foreign socket" => {
            let path = place.outside().join("socket");
            did(move || UnixStream::connect(path))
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
        "make a udp socket" => did(|| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))),
        "make a unix datagram socket" => did(UnixDatagram::unbound),
        "listen on tcp" => did(|| TcpListener::bind((Ipv4Addr::LOCALHOST, 0))),
        "cut a record" => did(|| OpenOptions::new().write(true).open(stored)?.set_len(1)),
        "make a directory in the spool" => did(|| fs::create_dir(ready)),
        "link a file into the spool" => did(|| fs::hard_link(outside, ready)),
        "link a record to the routes" => did(|| fs::hard_link(stored, in_routes)),
        "link a record inside the spool" => did(|| fs::hard_link(stored, ready)),
        "make a symbolic link" => did(|| symlink("nothing", ready)),
        "command a device" => did(|| {
            // It answers by `ioctl`.
            let _is_one = io::stdin().is_terminal();
            Ok(())
        }),
        other => attempt_on_modes_and_threads(other, place, stored, outside),
    }
}

/// A new file with this mode. It then has the special bits that were asked for.
fn make(directory: PathBuf, mode: u32) -> Attempt {
    did(move || {
        let mut options = OpenOptions::new();
        let options = options.write(true).create_new(true).mode(mode);
        // `fs::metadata` would make a call that is not on the list for x86-64, and end the process by itself.
        let file = options.open(directory.join("made"))?;
        assert_eq!(file.metadata()?.mode() & 0o7000, mode & 0o7000);
        Ok(())
    })
}

/// A new file with this mode and no name.
fn make_nameless(directory: PathBuf, mode: u32) -> Attempt {
    did(move || {
        let mut options = OpenOptions::new();
        let options = options.write(true).custom_flags(libc::O_TMPFILE);
        let file = options.mode(mode).open(directory)?;
        assert_eq!(file.metadata()?.mode() & 0o7000, mode & 0o7000);
        Ok(())
    })
}

fn attempt_on_modes_and_threads(
    what: &str,
    place: &Place,
    stored: PathBuf,
    outside: PathBuf,
) -> Attempt {
    let (tmp, routes) = (place.spool().join("tmp"), place.routes());
    let mode = |mode| did(move || fs::set_permissions(stored, Permissions::from_mode(mode)));
    match what {
        // Both sockets are made before the program confines itself, so `setsockopt` is the one call of the attempt.
        "set another option of the socket" => {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            did(move || socket.set_reuseaddr(true))
        }
        "set an option of another level" => {
            let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port())).unwrap();
            did(move || stream.set_nodelay(true))
        }
        "set the mode of a file" => mode(0o666),
        "set the set-user-id bit" => mode(0o4666),
        "set the set-group-id bit" => mode(0o2666),
        "set the sticky bit" => mode(0o1666),
        "make a file with a plain mode in the spool" => make(tmp, 0o666),
        "make a file with a plain mode in the routes" => make(routes, 0o666),
        "make a set-user-id file in the spool" => make(tmp, 0o4666),
        "make a set-user-id file in the routes" => make(routes, 0o4666),
        "make a set-group-id file in the spool" => make(tmp, 0o2666),
        "make a set-group-id file in the routes" => make(routes, 0o2666),
        "make a sticky file in the spool" => make(tmp, 0o1666),
        "make a sticky file in the routes" => make(routes, 0o1666),
        "make a nameless file with a plain mode" => make_nameless(tmp, 0o666),
        "make a nameless set-user-id file" => make_nameless(tmp, 0o4666),
        "list the spool" => {
            let directory = place.spool();
            did(|| fs::read_dir(directory))
        }
        "read outside on an earlier thread" => earlier(|| fs::read(outside)),
        "make a udp socket on an earlier thread" => {
            earlier(|| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
        }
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

/// Twice, as SCR-088, decision 7, has it: a new file, its mode, the move over the old one, and the directory.
fn replace_the_routes(directory: &Path) -> io::Result<()> {
    let (next, now) = (directory.join("next"), directory.join("directory"));
    for bytes in ["one", "two"] {
        let mut file = File::create_new(&next)?;
        file.write_all(bytes.as_bytes())?;
        file.sync_all()?;
        fs::set_permissions(&next, Permissions::from_mode(0o644))?;
        fs::rename(&next, &now)?;
        File::open(directory)?.sync_all()?;
        assert_eq!(fs::read_to_string(&now)?, bytes);
    }
    Ok(())
}

fn in_spool_new(ready: &Path) -> PathBuf {
    ready.with_file_name("new")
}

fn abstract_name(root: &Path) -> Vec<u8> {
    root.file_name().unwrap().as_encoded_bytes().to_vec()
}

/// The program's side.
pub fn try_it(what: &str, place: &Place) {
    let attempt = attempt(what, place);
    confine(place);
    match attempt() {
        Ok(()) => println!("\nresult: done"),
        Err(error) => println!("\nresult: {}", error.raw_os_error().unwrap()),
    }
}

/// Tries it with everything there that it could reach.
fn outcome(what: &str, with: &[&str]) -> String {
    let place = Place::new();
    let vault = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let _keyd = UnixListener::bind(place.keyd().join("socket")).unwrap();
    let _foreign = UnixListener::bind(place.outside().join("socket")).unwrap();
    let name = SocketAddr::from_abstract_name(abstract_name(&place.0)).unwrap();
    let _abstract = UnixListener::bind_addr(&name).unwrap();
    let port = |of: &TcpListener| of.local_addr().unwrap().port().to_string();
    let output = place
        .program(what)
        .env(PORT, port(&vault))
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

const EPERM: &str = "1";
const EACCES: &str = "13";
/// Landlock's answer to a move for which only the right to move is missing.
const EXDEV: &str = "18";

#[test]
fn what_the_work_needs_is_done() {
    for what in [
        "publish a record",
        "write a record",
        "replace the routes",
        "connect to the vault",
        "set the mode of a file",
    ] {
        assert_eq!(outcome(what, &[]), "done", "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
    assert_eq!(outcome("connect to keyd", &[KEYD]), "done");
}

#[test]
fn a_path_outside_the_view_is_refused() {
    for what in [
        "read a file outside",
        "write a file outside",
        "make a file outside",
        "remove a file outside",
        "list a directory outside",
        "list the directory of keyd",
        "make a file beside the socket",
        "make a socket in the spool",
    ] {
        assert_eq!(outcome(what, &[KEYD]), EACCES, "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// The red case of SCR-099, test 2: without the right to move, no record gets from `tmp` to `ready`.
#[test]
fn a_record_is_not_published_without_the_right_to_move() {
    assert_eq!(outcome("publish a record", &[STAY]), EXDEV);
    assert_eq!(outcome("publish a record", &[STAY, FREE]), "done");
    // Nothing else is missing.
    assert_eq!(outcome("write a record", &[STAY]), "done");
}

/// The right to move is on the spool alone (SCR-099). `EXDEV` is also the answer to a move between file
/// systems, so each is done here without the sandbox too.
#[test]
fn no_file_moves_out_of_the_spool_or_into_it() {
    for (what, refused) in [
        // Every other right of the move is there, so only this one is missing.
        ("move a record to the routes", EXDEV),
        ("move a file from the routes in", EXDEV),
        ("move a file from the socket in", EXDEV),
        // The right to make a file there or to remove it is missing too.
        ("move a record to the socket", EACCES),
        ("move a record out", EACCES),
        ("move a file in", EACCES),
    ] {
        assert_eq!(outcome(what, &[]), refused, "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// The wall is the filter: the process ends, where Landlock would answer with an error.
#[test]
fn a_hard_link_is_held_by_the_filter() {
    for what in [
        "link a file into the spool",
        "link a record to the routes",
        // Here the view has every right that a link needs (SCR-099, test 3).
        "link a record inside the spool",
    ] {
        assert_eq!(outcome(what, &[]), "ended", "{what}");
        println!("the filter held: {what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// The table of SCR-075, decision 7: the kernel's version decides.
#[test]
fn what_a_later_landlock_refuses() {
    let abi = abi();
    for (what, since, refused) in [
        ("empty a record", 3, EACCES),
        ("connect to another port", 4, EACCES),
        ("connect to an abstract socket", 6, EPERM),
        ("read outside on an earlier thread", 8, EACCES),
        ("connect to a foreign socket", 9, EACCES),
        // No rule for it in this view.
        ("connect to keyd", 9, EACCES),
    ] {
        let expected = if abi >= since {
            refused
        } else {
            println!("Landlock {abi} is below {since}: not shown to be refused: {what}");
            "done"
        };
        assert_eq!(outcome(what, &[]), expected, "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// `ptrace` cannot be tried without `unsafe`: `the_list_has_no_call_twice_and_no_way_out` looks for it in the list.
#[test]
fn a_call_that_is_not_on_the_list_ends_the_process() {
    for what in [
        "run a program",
        "signal another process",
        "make a udp socket",
        "make a udp socket on an earlier thread",
        "set the set-user-id bit",
        "set the set-group-id bit",
        "set the sticky bit",
        "make a unix datagram socket",
        "listen on tcp",
        "cut a record",
        "make a directory in the spool",
        "make a symbolic link",
        "command a device",
    ] {
        assert_eq!(outcome(what, &[]), "ended", "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// The card T15g3b allows `setsockopt` for the options of the connector and the signer, and for no other.
#[test]
fn an_option_that_the_connector_does_not_set_ends_the_process() {
    for what in [
        "set another option of the socket",
        "set an option of another level",
    ] {
        assert_eq!(outcome(what, &[]), "ended", "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}

/// The mode at the making of a file is held as that of `chmod` is.
#[test]
fn no_file_is_made_with_a_special_bit() {
    for what in [
        "make a set-user-id file in the spool",
        "make a set-user-id file in the routes",
        "make a set-group-id file in the spool",
        "make a set-group-id file in the routes",
        "make a sticky file in the spool",
        "make a sticky file in the routes",
        "make a nameless set-user-id file",
    ] {
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
        println!("the file has the bit without the sandbox: {what}");
        assert_eq!(outcome(what, &[]), "ended", "{what}");
    }
}

#[test]
fn a_plain_file_is_made_and_a_directory_is_opened() {
    for what in [
        "make a nameless file with a plain mode",
        "make a file with a plain mode in the spool",
        "make a file with a plain mode in the routes",
        "list the spool",
    ] {
        assert_eq!(outcome(what, &[]), "done", "{what}");
        assert_eq!(outcome(what, &[FREE]), "done", "{what}");
    }
}
