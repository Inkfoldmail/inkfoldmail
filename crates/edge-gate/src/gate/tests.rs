use std::collections::VecDeque;
use std::future::pending;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

use super::*;
use crate::settings::VaultNames;
use crate::testing::{hello_for, paused, settings};

const VAULT: &str = "mail-api.example.org";
const OTHER: &str = "webmail1.example.org";

/// Runs `test` with real sockets, and fails if it hangs.
fn sockets(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let test = async { timeout(Duration::from_secs(60), test).await };
    runtime.unwrap().block_on(test).unwrap();
}

/// As `main` does it.
async fn run(settings: Settings) -> io::Error {
    match crate::bind(settings.listen) {
        Ok(socket) => super::run(socket, settings).await,
        Err(error) => error,
    }
}

/// A running gate, and the two places behind it.
struct World {
    gate: SocketAddr,
    vault: TcpListener,
    public: TcpListener,
}

impl World {
    async fn new(change: impl FnOnce(&mut Settings)) -> Self {
        let bind = || TcpListener::bind("127.0.0.1:0");
        let (listener, vault, public) = (
            bind().await.unwrap(),
            bind().await.unwrap(),
            bind().await.unwrap(),
        );
        let mut settings = settings(vault.local_addr().unwrap(), public.local_addr().unwrap());
        change(&mut settings);
        let gate = listener.local_addr().unwrap();
        tokio::spawn(async move { listen(listener, settings).await });
        Self {
            gate,
            vault,
            public,
        }
    }

    /// A client that has sent `input`.
    async fn client(&self, input: &[u8]) -> TcpStream {
        let mut client = TcpStream::connect(self.gate).await.unwrap();
        // A refused connection may already be gone.
        let _refused = client.write_all(input).await;
        client
    }

    /// A client that sends `input` gets no byte and is closed.
    async fn refuses(&self, input: &[u8]) {
        assert_eq!(rest(&mut self.client(input).await).await, b"");
    }
}

/// Everything until the end, which may be a reset.
async fn rest(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let _reset = stream.read_to_end(&mut bytes).await;
    bytes
}

async fn takes(listener: &TcpListener, expected: &[u8]) -> TcpStream {
    let mut stream = listener.accept().await.unwrap().0;
    let mut bytes = vec![0; expected.len()];
    stream.read_exact(&mut bytes).await.unwrap();
    assert!(bytes == expected);
    stream
}

#[test]
fn inv_13_each_name_reaches_its_place_and_the_rest_reaches_none() {
    sockets(async {
        let world = World::new(|_| ()).await;
        let nameless = include_bytes!("../../fuzz/seeds/no-name");
        let mut cut = hello_for(VAULT);
        // The name's extension says that it is one byte longer.
        let at = cut
            .windows(20)
            .position(|part| part == VAULT.as_bytes())
            .unwrap();
        cut[at - 1] += 1;
        for input in [
            &nameless[..],
            b"GET / HTTP/1.1\r\n\r\n",
            &cut,
            &[22, 3, 1, 0x40, 0],
        ] {
            world.refuses(input).await;
        }
        // So these are the first connections that arrive.
        for name in [VAULT, "MAIL-api.Example.ORG", "mail-api.example.net"] {
            let _client = world.client(&hello_for(name)).await;
            takes(&world.vault, &hello_for(name)).await;
        }
        for name in [OTHER, "mail-api.example.com", "mail_api.example.org"] {
            let _client = world.client(&hello_for(name)).await;
            takes(&world.public, &hello_for(name)).await;
        }
    });
}

#[test]
fn inv_13_each_vault_name_reaches_its_own_address_and_never_the_other() {
    sockets(async {
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let web_at = web.local_addr().unwrap();
        for with_api in [true, false] {
            let world = World::new(|settings| {
                let vault = settings.vault_names.address(VAULT.as_bytes()).unwrap();
                let mut api = vec![(VAULT.to_owned(), vault)];
                api.retain(|_| with_api);
                let web = Some((OTHER.to_owned(), web_at));
                settings.vault_names = VaultNames::new(api, web).ok().unwrap();
            })
            .await;
            // One after the other, so a connection at the wrong place would be the next one there.
            let _client = world.client(&hello_for(OTHER)).await;
            takes(&web, &hello_for(OTHER)).await;
            let _client = world.client(&hello_for(VAULT)).await;
            let place = if with_api {
                &world.vault
            } else {
                &world.public
            };
            takes(place, &hello_for(VAULT)).await;
            let _client = world.client(&hello_for("webmail2.example.org")).await;
            takes(&world.public, &hello_for("webmail2.example.org")).await;
        }
    });
}

#[test]
fn inv_13_both_directions_arrive_byte_for_byte() {
    let bytes = |seed: usize| -> Vec<u8> {
        (0..1_000_003_usize)
            .map(|n| ((n * seed) >> 7).to_le_bytes()[0])
            .collect()
    };
    let (up, down) = ([hello_for(VAULT), bytes(31)].concat(), bytes(77));
    for client_ends_first in [true, false] {
        sockets(async {
            let world = World::new(|_| ()).await;
            let mut client = TcpStream::connect(world.gate).await.unwrap();
            let one = async {
                // The first write holds more than the ClientHello.
                client.write_all(&up).await.unwrap();
                if client_ends_first {
                    client.shutdown().await.unwrap();
                }
                let got = rest(&mut client).await;
                assert!(got == down);
                client
                    .write_all(b"after")
                    .await
                    .err()
                    .filter(|_| client_ends_first)
            };
            let two = async {
                let mut far = world.vault.accept().await.unwrap().0;
                if client_ends_first {
                    assert!(rest(&mut far).await == up);
                    far.write_all(&down).await.unwrap();
                    return;
                }
                far.write_all(&down).await.unwrap();
                far.shutdown().await.unwrap();
                let mut got = vec![0; up.len() + 5];
                far.read_exact(&mut got).await.unwrap();
                assert!(got == [&up[..], b"after"].concat());
            };
            both(one, two).await;
        });
    }
}

/// `tokio::join!` is a macro of a feature that this crate leaves out.
async fn both<A, B>(one: impl Future<Output = A>, two: impl Future<Output = B>) {
    let (mut one, mut two) = (Box::pin(one), Box::pin(two));
    let (mut first, mut second) = (false, false);
    std::future::poll_fn(|cx| {
        first = first || one.as_mut().poll(cx).is_ready();
        second = second || two.as_mut().poll(cx).is_ready();
        if first && second {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

#[test]
fn an_error_on_one_side_closes_the_other() {
    sockets(async {
        let world = World::new(|_| ()).await;
        let mut client = world.client(&hello_for(VAULT)).await;
        let far = takes(&world.vault, &hello_for(VAULT)).await;
        far.set_zero_linger().unwrap();
        drop(far);
        assert_eq!(rest(&mut client).await, b"");
        let client = world.client(&hello_for(VAULT)).await;
        let mut far = takes(&world.vault, &hello_for(VAULT)).await;
        client.set_zero_linger().unwrap();
        drop(client);
        assert_eq!(rest(&mut far).await, b"");
    });
}

#[test]
fn there_is_no_way_round_a_vault_that_is_down() {
    sockets(async {
        let mut world = World::new(|_| ()).await;
        // Nothing listens there any more.
        world.vault = TcpListener::bind("127.0.0.1:0").await.unwrap();
        world.refuses(&hello_for(VAULT)).await;
        let _client = world.client(&hello_for(OTHER)).await;
        takes(&world.public, &hello_for(OTHER)).await;
    });
}

#[test]
fn the_twenty_first_connection_is_closed_before_a_byte_is_read() {
    sockets(async {
        let world = World::new(|_| ()).await;
        for _ in 0..20 {
            // The vault is reached, so none of these is a failure.
            let _client = world.client(&hello_for(VAULT)).await;
            takes(&world.vault, &hello_for(VAULT)).await;
        }
        world.refuses(b"").await;
        world.refuses(&hello_for(VAULT)).await;
    });
}

#[test]
fn ten_failures_ban_the_address() {
    sockets(async {
        let world = World::new(|_| ()).await;
        for _ in 0..9 {
            world.refuses(b"GET /").await;
        }
        let _client = world.client(&hello_for(VAULT)).await;
        takes(&world.vault, &hello_for(VAULT)).await;
        world.refuses(b"GET /").await;
        world.refuses(&hello_for(VAULT)).await;
    });
}

#[test]
fn inv_5_a_connection_that_ends_gives_its_place_back() {
    sockets(async {
        let world = World::new(|settings| settings.numbers.open = 1).await;
        let mut client = world.client(&hello_for(VAULT)).await;
        let far = takes(&world.vault, &hello_for(VAULT)).await;
        world.refuses(&hello_for(VAULT)).await;
        drop(far);
        client.shutdown().await.unwrap();
        assert_eq!(rest(&mut client).await, b"");
        // The place is free once the task has ended, a moment after the client saw the end.
        sleep(Duration::from_millis(200)).await;
        let _client = world.client(&hello_for(VAULT)).await;
        takes(&world.vault, &hello_for(VAULT)).await;
    });
}

#[test]
fn run_binds_the_address_of_the_settings() {
    sockets(async {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut settings = settings(taken.local_addr().unwrap(), taken.local_addr().unwrap());
        settings.listen = taken.local_addr().unwrap();
        assert_eq!(run(settings).await.kind(), ErrorKind::AddrInUse);
    });
}

#[test]
fn the_port_may_be_bound_again_at_once() {
    let socket = crate::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    assert!(socket.reuseaddr().unwrap());
}

#[test]
fn inv_5_a_far_side_that_does_not_accept_is_given_up_after_the_connect_deadline() {
    paused(async {
        let vault: SocketAddr = "192.0.2.1:8443".parse().unwrap();
        let settings = settings(vault, "127.0.0.1:1".parse().unwrap());
        let limits = Arc::new(Mutex::new(Limits::new(settings.numbers)));
        let place = Place::take(&limits, vault.ip()).unwrap();
        let (mut near, client) = duplex(1 << 14);
        near.write_all(&hello_for(VAULT)).await.unwrap();
        let start = Instant::now();
        let connect = |far| async move {
            assert_eq!(far, vault);
            pending::<io::Result<DuplexStream>>().await
        };
        serve(client, start, &place, &settings, connect).await;
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        assert_eq!(near.read(&mut [0]).await.unwrap(), 0);
    });
}

/// Hands out what it holds, and then nothing.
struct Script(VecDeque<io::Result<DuplexStream>>);

impl Listener for Script {
    type Stream = DuplexStream;

    async fn accept(&mut self) -> io::Result<(DuplexStream, IpAddr)> {
        match self.0.pop_front() {
            Some(next) => next.map(|stream| (stream, IpAddr::from([192, 0, 2, 1]))),
            None => pending().await,
        }
    }
}

#[test]
fn an_accept_that_fails_does_not_end_the_gate() {
    paused(async {
        let start = Instant::now();
        let nowhere = "127.0.0.1:1".parse().unwrap();
        let mut clients = Vec::new();
        let mut client = || {
            let (near, gate) = duplex(64);
            clients.push(near);
            Ok(gate)
        };
        let script = Script(VecDeque::from([
            Err(ErrorKind::ConnectionAborted.into()),
            Err(ErrorKind::ConnectionReset.into()),
            Err(ErrorKind::Interrupted.into()),
            client(),
            Err(io::Error::other("no free file descriptor")),
            client(),
        ]));
        tokio::spawn(async move { listen(script, settings(nowhere, nowhere)).await });
        for (mut client, seconds) in clients.into_iter().zip([0, 1]) {
            client.write_all(b"GET /").await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(start.elapsed(), Duration::from_secs(seconds));
        }
    });
}

#[test]
fn the_clock_goes_on() {
    let before = clock::now();
    std::thread::sleep(Duration::from_millis(20));
    let passed = clock::now().checked_sub(before).unwrap();
    assert!((20..5_000).contains(&passed.as_millis()), "{passed:?}");
}
