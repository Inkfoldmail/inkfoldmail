use std::cell::RefCell;
use std::future::{Ready, pending, ready};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::pin::pin;

use tokio::time::{Instant, advance};

use super::*;

struct Known;
impl Settled for Known {}

/// A listener on loopback that does not wait in `accept`.
fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn nobody_came(listener: &TcpListener) -> bool {
    listener.accept().err().map(|error| error.kind()) == Some(ErrorKind::WouldBlock)
}

/// An opener that makes no socket: it keeps what it was asked for, and fails. Every test with an address outside
/// loopback takes this one.
#[derive(Default)]
struct Asked(RefCell<Vec<SocketAddr>>);

impl Asked {
    fn open(&self, to: SocketAddr) -> Ready<io::Result<()>> {
        self.0.borrow_mut().push(to);
        ready(Err(ErrorKind::ConnectionRefused.into()))
    }
}

#[tokio::test]
async fn a_refused_address_gets_no_socket() {
    let (listener, beside) = listen();
    // The own address is one that would be public if it were not the edge's.
    let own: [IpAddr; 1] = ["2a00::4".parse().unwrap()];
    let asked = Asked::default();
    for text in [
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "192.168.1.1",
        "2a00::4",
        "::ffff:127.0.0.1",
        "::ffff:198.41.0.4",
    ] {
        let address: IpAddr = text.parse().unwrap();
        let mail = mail_by(address, &own, &Known, |to| asked.open(to)).await;
        assert_eq!(mail.err(), Some(NoConnection::NotPublic), "{text}");
        let policy = policy_by(address, &own, |to| asked.open(to)).await;
        assert_eq!(policy.err(), Some(NoConnection::NotPublic), "{text}");
    }
    assert_eq!(*asked.0.borrow(), []);

    // The two of the product, on loopback alone.
    for address in [IpAddr::V4(Ipv4Addr::LOCALHOST), Ipv6Addr::LOCALHOST.into()] {
        let mail = mail(address, &own, &Known).await;
        assert_eq!(mail.err(), Some(NoConnection::NotPublic), "{address}");
        let policy = policy(address, &own).await;
        assert_eq!(policy.err(), Some(NoConnection::NotPublic), "{address}");
    }
    let there = checked(beside.ip(), &own, beside.port(), TcpStream::connect).await;
    assert_eq!(there.err(), Some(NoConnection::NotPublic));
    assert!(nobody_came(&listener));
}

#[tokio::test]
async fn mail_goes_to_port_25_and_the_policy_fetch_to_443() {
    let address: IpAddr = "2a00::4".parse().unwrap();
    let asked = Asked::default();
    let mail = mail_by(address, &[], &Known, |to| asked.open(to)).await;
    assert_eq!(mail.err(), Some(NoConnection::Failed));
    assert_eq!(*asked.0.borrow(), [SocketAddr::new(address, 25)]);

    let asked = Asked::default();
    let policy = policy_by(address, &[], |to| asked.open(to)).await;
    assert_eq!(policy.err(), Some(NoConnection::Failed));
    assert_eq!(*asked.0.borrow(), [SocketAddr::new(address, 443)]);
}

#[tokio::test]
async fn a_failed_connect_is_not_tried_again() {
    let address: IpAddr = "2a00::4".parse().unwrap();
    let asked = Asked::default();
    let failed = checked(address, &[], 25, |to| asked.open(to)).await;
    assert_eq!(failed.err(), Some(NoConnection::Failed));
    assert_eq!(asked.0.borrow().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_connect_ends_at_30_s_and_not_before() {
    let began = Instant::now();
    let connect = tokio::spawn(bounded(std::future::pending::<io::Result<()>>()));
    tokio::task::yield_now().await;
    advance(Duration::from_millis(29_999)).await;
    tokio::task::yield_now().await;
    assert!(!connect.is_finished());
    // The second bound is the test's own: without one of ours it would not end.
    let ended = timeout(Duration::from_secs(60), connect).await.unwrap();
    assert_eq!(ended.unwrap(), Err(NoConnection::TimedOut));
    assert_eq!(began.elapsed(), Duration::from_secs(30));
}

/// The bound is on the way that `mail` and `policy` take, not only in `bounded`.
#[tokio::test(start_paused = true)]
async fn a_connect_of_mail_and_of_the_policy_fetch_ends_at_30_s() {
    let address: IpAddr = "2a00::4".parse().unwrap();
    let never = |_| pending::<io::Result<()>>();
    for port in [25, 443] {
        let began = Instant::now();
        let mut connect = pin!(async {
            match port {
                25 => mail_by(address, &[], &Known, never).await.map(drop),
                _ => policy_by(address, &[], never).await.map(drop),
            }
        });
        let early = timeout(Duration::from_millis(29_999), &mut connect).await;
        assert!(early.is_err(), "{port}");
        // The second bound is the test's own: without one of ours it would not end.
        let ended = timeout(Duration::from_secs(60), connect).await.unwrap();
        assert_eq!(ended, Err(NoConnection::TimedOut), "{port}");
        assert_eq!(began.elapsed(), Duration::from_secs(30), "{port}");
    }
}

#[tokio::test]
async fn one_connection_to_the_address_given() {
    let (listener, to) = listen();
    let stream = bounded(TcpStream::connect(to)).await.unwrap();
    assert_eq!(stream.peer_addr().unwrap(), to);
    let (_, from) = listener.accept().unwrap();
    assert_eq!(from, stream.local_addr().unwrap());
    assert!(nobody_came(&listener));

    drop(listener);
    let refused = bounded(TcpStream::connect(to)).await;
    assert_eq!(refused.err(), Some(NoConnection::Failed));
}
