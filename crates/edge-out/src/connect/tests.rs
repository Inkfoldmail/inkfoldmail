use std::io::ErrorKind;
use std::net::{Ipv4Addr, TcpListener};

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

/// The clock is paused: a connect that does start ends as `Failed` or `TimedOut`, never as `NotPublic`.
#[tokio::test(start_paused = true)]
async fn a_refused_address_gets_no_socket() {
    let (listener, beside) = listen();
    // The own address is one that would be public if it were not the edge's.
    let own: [IpAddr; 1] = ["2a00::4".parse().unwrap()];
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
        let mail = mail(address, &own, &Known).await;
        assert_eq!(mail.err(), Some(NoConnection::NotPublic), "{text}");
        let policy = policy(address, &own).await;
        assert_eq!(policy.err(), Some(NoConnection::NotPublic), "{text}");
    }
    let there = checked(beside.ip(), &own, beside.port()).await;
    assert_eq!(there.err(), Some(NoConnection::NotPublic));
    assert!(nobody_came(&listener));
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

#[tokio::test]
async fn one_connection_to_the_address_given() {
    let (listener, to) = listen();
    let stream = open(to).await.unwrap();
    assert_eq!(stream.peer_addr().unwrap(), to);
    let (_, from) = listener.accept().unwrap();
    assert_eq!(from, stream.local_addr().unwrap());
    assert!(nobody_came(&listener));

    drop(listener);
    assert_eq!(open(to).await.err(), Some(NoConnection::Failed));
}
