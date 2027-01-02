//! Real requests: a listener on loopback, and a client that writes and compares raw bytes. Every expected byte is
//! typed from SCR-060 and card T20c1, and none is taken from the code.

mod api;
mod blobs;
mod bodies;
mod ceiling;
mod fakes;
mod first_access;
mod library;
mod limits;
mod order;
mod paths;
mod push;
mod store;
mod transfers;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use inkfold_jmap::BaseAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use super::serve::{Limits, Settings, listen};
use crate::ports::Store;
use fakes::{ME, World};

const PROBLEM: (&str, &str) = ("content-type", "application/problem+json");

/// On the current-thread runtime. A test that hangs fails.
fn on_loopback<T>(work: impl Future<Output = T>) -> T {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().build().unwrap();
    runtime.block_on(async {
        let done = timeout(Duration::from_mins(1), work).await;
        done.expect("the test took longer than a minute")
    })
}

fn base() -> BaseAddress {
    BaseAddress::new("https://vault.example.org").unwrap()
}

/// A vault that listens, with fakes behind its traits.
struct Vault {
    address: SocketAddr,
    world: Arc<World>,
}

impl Vault {
    async fn start(world: World) -> Self {
        Self::with(world, Limits::START).await
    }

    async fn with(world: World, limits: Limits) -> Self {
        let world = Arc::new(world);
        Self::on(Arc::clone(&world), world, limits).await
    }

    /// On another store than that of the world.
    async fn on(world: Arc<World>, store: impl Store, limits: Limits) -> Self {
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = bound.local_addr().unwrap();
        let settings = Settings::new(base(), limits).unwrap();
        tokio::spawn(listen(
            bound,
            settings,
            Arc::clone(&world),
            Arc::clone(&world),
            store,
        ));
        Self { address, world }
    }

    async fn connect(&self) -> Client {
        Client(TcpStream::connect(self.address).await.unwrap())
    }

    /// The answer to one request on a connection of its own.
    async fn ask(&self, request: &Request) -> Reply {
        self.ask_bytes(&request.bytes()).await
    }

    async fn ask_bytes(&self, bytes: &[u8]) -> Reply {
        let mut client = self.connect().await;
        client.send(bytes).await;
        let reply = client.reply().await;
        // Otherwise the port of each stays taken for 30 s, and a few runs in a row use up all that a Mac has.
        client.0.set_zero_linger().unwrap();
        reply
    }

    /// Waits until a new connection gets its answer.
    async fn wait_until_free(&self) {
        let request = Request::new("GET", "/").bytes();
        loop {
            let mut client = self.connect().await;
            let mut first = [0];
            // A connection that is turned away can fail at each of the two.
            if client.0.write_all(&request).await.is_ok()
                && matches!(client.0.read(&mut first).await, Ok(1))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

struct Client(TcpStream);

impl Client {
    async fn send(&mut self, bytes: impl AsRef<[u8]>) {
        self.0.write_all(bytes.as_ref()).await.unwrap();
    }

    /// So many bytes, of which it holds a few at a time.
    async fn send_many(&mut self, mut bytes: usize) {
        let piece = vec![b'a'; 0x1_0000];
        while bytes > 0 {
            let now = bytes.min(piece.len());
            self.send(&piece[..now]).await;
            bytes -= now;
        }
    }

    /// The next answer, and not a byte behind it.
    async fn reply(&mut self) -> Reply {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let byte = self.0.read_u8().await;
            head.push(byte.expect("the connection ended before a whole answer"));
        }
        let head = String::from_utf8(head).unwrap();
        let mut lines = head.trim_end().split("\r\n");
        let status = lines.next().unwrap().to_owned();
        let mut fields: Vec<_> = lines
            .map(|line| {
                let (name, value) = line.split_once(": ").unwrap();
                (name.to_ascii_lowercase(), value.to_owned())
            })
            .collect();
        fields.sort();
        let length = fields.iter().find(|(name, _)| name == "content-length");
        let mut body = vec![0; length.map_or(0, |(_, value)| value.parse().unwrap())];
        self.0.read_exact(&mut body).await.unwrap();
        // Its value is the time; that it is there once is compared.
        for (name, value) in &mut fields {
            if name == "date" {
                assert!(value.ends_with(" GMT"), "{value}");
                value.clear();
            }
        }
        Reply {
            status,
            fields,
            body: String::from_utf8(body).unwrap(),
        }
    }

    /// The server has ended the connection, and nothing more came.
    async fn expect_end(&mut self) {
        let mut rest = Vec::new();
        self.0.read_to_end(&mut rest).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&rest), "");
    }
}

/// An answer. The names of its fields are in lower case and in order, and the value of `date` is left out.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reply {
    status: String,
    fields: Vec<(String, String)>,
    body: String,
}

impl Reply {
    /// An answer of ours: these fields, and those that every one of ours has.
    fn ours(status: &str, fields: &[(&str, &str)], body: &str) -> Self {
        let length = body.len().to_string();
        let mut all = vec![
            ("cache-control", "no-store"),
            ("content-length", length.as_str()),
            ("date", ""),
            ("x-content-type-options", "nosniff"),
        ];
        all.extend(fields);
        Self::exactly(status, &all, body)
    }

    fn exactly(status: &str, fields: &[(&str, &str)], body: &str) -> Self {
        let mut fields: Vec<_> = fields
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        fields.sort();
        Self {
            status: format!("HTTP/1.1 {status}"),
            fields,
            body: body.to_owned(),
        }
    }

    fn with(mut self, name: &str, value: &str) -> Self {
        self.fields.push((name.to_owned(), value.to_owned()));
        self.fields.sort();
        self
    }

    fn nonces(&self) -> usize {
        let names = self.fields.iter().map(|(name, _)| name);
        names.filter(|name| *name == "dpop-nonce").count()
    }
}

/// A request that a test can spoil.
#[derive(Clone)]
struct Request {
    method: &'static str,
    target: String,
    version: &'static str,
    fields: Vec<(&'static str, Vec<u8>)>,
    body: &'static str,
}

impl Request {
    /// One that passes every check on a path without a body.
    fn new(method: &'static str, target: &str) -> Self {
        Self {
            method,
            target: target.into(),
            version: "HTTP/1.1",
            fields: vec![
                ("Host", b"vault.example.org".into()),
                ("Authorization", b"DPoP example-access-token-1".into()),
                ("DPoP", b"example.proof.1".into()),
            ],
            body: "",
        }
    }

    fn with(mut self, name: &'static str, value: impl AsRef<[u8]>) -> Self {
        self.fields.push((name, value.as_ref().into()));
        self
    }

    fn without(mut self, name: &str) -> Self {
        self.fields.retain(|(here, _)| *here != name);
        self
    }

    fn body(mut self, body: &'static str) -> Self {
        self.body = body;
        self.with("Content-Length", body.len().to_string())
    }

    fn bytes(&self) -> Vec<u8> {
        let mut bytes =
            format!("{} {} {}\r\n", self.method, self.target, self.version).into_bytes();
        for (name, value) in &self.fields {
            bytes.extend([name.as_bytes(), b": ", value, b"\r\n"].concat());
        }
        bytes.extend(b"\r\n");
        bytes.extend(self.body.bytes());
        bytes
    }
}

fn api() -> Request {
    Request::new("POST", "/jmap").with("Content-Type", "application/json")
}

fn upload() -> Request {
    Request::new("POST", &format!("/jmap/upload/{ME}"))
        .with("Content-Type", "application/octet-stream")
}
