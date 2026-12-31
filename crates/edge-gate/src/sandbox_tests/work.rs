//! Test 3: the real work, confined. The program is the gate alone; the clients, the vault and the pages are in the test,
//! which is not confined.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, ChildStdout};
use std::time::{Duration, Instant};

use tokio::net::TcpSocket;
use tokio::runtime::Builder;

use super::*;
use crate::testing::{hello_for, settings};

const VAULT_AT: &str = "T28F_VAULT";
const PAGES_AT: &str = "T28F_PAGES";
/// The log is filled before the gate serves.
const FULL: &str = "T28F_FULL";

const API_NAME: &str = "mail-api.example.org";
const OTHER_NAME: &str = "webmail1.example.org";

// The program's side.

/// In the order of SCR-074: the port, the sandbox, the log, the runtime.
pub fn gate() {
    let at = |name| env::var(name).unwrap().parse::<SocketAddr>().unwrap();
    let settings = settings(at(VAULT_AT), at(PAGES_AT));
    let socket = crate::bind(settings.listen).unwrap();
    // Before the sandbox: the program itself never asks for this, so the call is not on the list.
    println!("\nport {}", socket.local_addr().unwrap().port());
    // As `main` does.
    let _now = crate::clock::now();
    let abi = confine(&[at(VAULT_AT).port(), at(PAGES_AT).port()]);
    inkfold_obs::log_to_stderr("edge-gate").unwrap();
    if let Some(abi) = abi {
        abi.log();
    }
    if env::var_os(FULL).is_some() {
        for _ in 0..20_000 {
            inkfold_obs::info!("the pipe of the log is being filled");
        }
        let out = inkfold_obs::log_written_within(Duration::from_secs(1));
        println!("\nwritten {out}");
    }
    let mut builder = Builder::new_current_thread();
    let runtime = builder.enable_all().build().unwrap();
    let error = runtime.block_on(crate::gate::run(socket, settings));
    panic!("{error}");
}

// The test's side.

/// A running gate, and the two places behind it. Dropping it ends the gate.
struct World {
    gate: Child,
    said: BufReader<ChildStdout>,
    at: SocketAddr,
    vault: TcpListener,
    pages: TcpListener,
    _place: Place,
}

impl World {
    fn new(with: &[&str]) -> Self {
        let place = Place::new();
        let listen = || TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (vault, pages) = (listen(), listen());
        let address = |listener: &TcpListener| listener.local_addr().unwrap().to_string();
        let mut gate = place
            .program("the gate")
            .env(VAULT_AT, address(&vault))
            .env(PAGES_AT, address(&pages))
            .envs(with.iter().map(|name| (name, "1")))
            .stdout(Stdio::piped())
            // Nobody reads it, so it fills.
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let said = BufReader::new(gate.stdout.take().unwrap());
        let mut world = Self {
            gate,
            said,
            at: (Ipv4Addr::LOCALHOST, 0).into(),
            vault,
            pages,
            _place: place,
        };
        let port = world.says("port ").parse().unwrap();
        world.at.set_port(port);
        world
    }

    /// What the gate says behind `start`.
    fn says(&mut self, start: &str) -> String {
        for line in self.said.by_ref().lines() {
            if let Some(rest) = line.unwrap().strip_prefix(start) {
                return rest.to_owned();
            }
        }
        panic!("it ended: {}", why(self.gate.wait().unwrap()));
    }

    fn client(&self) -> TcpStream {
        let start = Instant::now();
        loop {
            match TcpStream::connect(self.at) {
                Ok(stream) => return limited(stream),
                // It does not listen yet.
                Err(error) => assert!(start.elapsed() < Duration::from_secs(20), "{error}"),
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// A client that asks for `name` talks with `to`, byte for byte in both directions.
    fn passes(&self, name: &str, to: &TcpListener) {
        let up = [hello_for(name), vec![0xa5; 100_000]].concat();
        let down: Vec<u8> = up.iter().rev().copied().collect();
        let mut client = self.client();
        let mut sender = client.try_clone().unwrap();
        let sent = up.clone();
        let sender = thread::spawn(move || {
            sender.write_all(&sent).unwrap();
            sender.shutdown(Shutdown::Write).unwrap();
        });
        to.set_nonblocking(true).unwrap();
        let start = Instant::now();
        let far = loop {
            if let Ok((far, _)) = to.accept() {
                break far;
            }
            assert!(start.elapsed() < Duration::from_secs(20), "nobody came");
            thread::sleep(Duration::from_millis(20));
        };
        far.set_nonblocking(false).unwrap();
        let mut far = limited(far);
        let mut got = Vec::new();
        far.read_to_end(&mut got).unwrap();
        assert!(got == up, "{name}");
        sender.join().unwrap();
        far.write_all(&down).unwrap();
        drop(far);
        got.clear();
        client.read_to_end(&mut got).unwrap();
        assert!(got == down, "{name}");
    }

    /// The gate has not ended, by the filter or otherwise.
    fn still_runs(&mut self) {
        let ended = self.gate.try_wait().unwrap();
        assert!(ended.is_none(), "{}", why(ended.unwrap()));
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.gate.kill().ok();
        self.gate.wait().ok();
    }
}

fn limited(stream: TcpStream) -> TcpStream {
    let limit = Some(Duration::from_secs(40));
    stream.set_read_timeout(limit).unwrap();
    stream.set_write_timeout(limit).unwrap();
    stream
}

/// Closed without a byte. A reset is an end too.
fn closed(mut stream: &TcpStream) {
    let mut bytes = Vec::new();
    let read = stream.read_to_end(&mut bytes);
    let waited = read.is_err_and(|error| error.kind() == ErrorKind::WouldBlock);
    assert!(!waited && bytes.is_empty());
}

#[test]
fn a_session_passes_byte_for_byte_to_the_vault_and_to_the_pages() {
    let mut world = World::new(&[]);
    world.passes(API_NAME, &world.vault);
    world.passes(OTHER_NAME, &world.pages);
    world.still_runs();
}

/// The hello deadline of 10 s ends it.
#[test]
fn a_client_that_sends_nothing_is_closed_without_a_byte() {
    let mut world = World::new(&[]);
    let client = world.client();
    let start = Instant::now();
    closed(&client);
    assert!(
        start.elapsed() >= Duration::from_secs(9),
        "{:?}",
        start.elapsed()
    );
    world.still_runs();
}

#[test]
fn a_log_whose_pipe_is_full_does_not_stop_the_work() {
    let mut world = World::new(&[FULL]);
    // Not all lines are out: the pipe is full.
    assert_eq!(world.says("written "), "false");
    world.passes(API_NAME, &world.vault);
    world.passes(OTHER_NAME, &world.pages);
    world.still_runs();
}

/// The numbers of B5.11 and of T39's ruling 1 that a minute can reach: 20 connections of one address, 200 of one /24,
/// and 2,000 in all, all of them open at once. The 1,000 open of one /24 takes five minutes and is not reached.
/// Test and gate each hold 2,000 descriptors.
#[test]
#[ignore = "needs a limit of 8192 descriptors; the musl job runs it"]
fn inv_5_the_limits_hold_at_their_full_numbers() {
    let mut world = World::new(&[]);
    let start = Instant::now();
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let from = |network: u8, address: u8| {
        let at = world.at;
        let stream = runtime.block_on(async {
            let socket = TcpSocket::new_v4()?;
            socket.bind((Ipv4Addr::new(127, 0, network, address), 0).into())?;
            socket.connect(at).await?.into_std()
        });
        let stream = stream.unwrap();
        stream.set_nonblocking(false).unwrap();
        limited(stream)
    };
    // The first one also waits for the gate to listen.
    drop(world.client());
    let mut held = Vec::new();
    for address in 1..=10 {
        held.extend((0..20).map(|_| from(1, address)));
        if address == 1 {
            // The 21st of one address.
            closed(&from(1, 1));
        }
    }
    // The 201st of one /24.
    closed(&from(1, 11));
    for network in 2..=10 {
        for address in 1..=10 {
            held.extend((0..20).map(|_| from(network, address)));
        }
    }
    // The one that waited for the gate counts as well.
    held.pop();
    assert_eq!(held.len(), 1_999);
    // A slow run stops here, before a deadline closes a held one and lets the next one in.
    let opened = start.elapsed();
    assert!(
        opened < Duration::from_secs(9),
        "too slow to open the 2,000: {opened:?}"
    );
    // The 2,001st in all.
    closed(&from(11, 1));
    let opening = start.elapsed();
    // Every held one is closed at its deadline, so up to here all were open at once.
    assert!(opening < Duration::from_secs(9), "{opening:?}");
    for stream in &held {
        closed(stream);
    }
    println!(
        "2000 admitted and held in {opening:?}; all closed after {:?}",
        start.elapsed()
    );
    world.still_runs();
}
