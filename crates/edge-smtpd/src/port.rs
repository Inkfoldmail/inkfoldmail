//! The port of mail: bound without listening, and then no capability is left (SCR-074, part 1, step 3).

use std::io::ErrorKind;
use std::net::SocketAddr;

use tokio::net::TcpSocket;

const NOT_ALLOWED: &str =
    "the port of edge.smtp_listen: a port below 1024 needs the capability NET_BIND_SERVICE";
const TAKEN: &str = "the port of edge.smtp_listen is taken";
const NOT_BOUND: &str = "the address of edge.smtp_listen cannot be bound on this host";
const NOT_GIVEN_UP: &str = "the capabilities could not be given up";

/// Binds `address`. A connection is refused until somebody calls `listen`. Needs no runtime and starts no thread.
pub fn bind(address: SocketAddr) -> Result<TcpSocket, &'static str> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    };
    let bound = socket.and_then(|socket| {
        // Without it connections that have just ended would hold up a start again.
        socket.set_reuseaddr(true)?;
        v6_only(&socket, address)?;
        socket.bind(address)?;
        Ok(socket)
    });
    bound.map_err(|error| match error.kind() {
        ErrorKind::PermissionDenied => NOT_ALLOWED,
        ErrorKind::AddrInUse => TAKEN,
        _ => NOT_BOUND,
    })
}

/// What `[::]` takes is set here and not by the host: IPv6 alone.
#[cfg(target_os = "linux")]
fn v6_only(socket: &TcpSocket, address: SocketAddr) -> std::io::Result<()> {
    if address.is_ipv6() {
        rustix::net::sockopt::set_ipv6_v6only(socket, true)?;
    }
    Ok(())
}

/// Off Linux nothing listens: `memory::lock` has refused before.
#[cfg(not(target_os = "linux"))]
#[expect(clippy::unnecessary_wraps, reason = "as on Linux")]
fn v6_only(_: &TcpSocket, _: SocketAddr) -> std::io::Result<()> {
    Ok(())
}

/// Empties the ambient, effective, permitted and inheritable set, and reads them back, the ambient one for
/// `NET_BIND_SERVICE`: the system can be asked about one capability at a time there. It holds for the calling thread and
/// those that it starts later, so it is called before there is another one.
#[cfg(target_os = "linux")]
pub fn give_up_capabilities() -> Result<(), &'static str> {
    use rustix::thread::{
        CapabilitySet, CapabilitySets, capabilities, capability_is_in_ambient_set,
        clear_ambient_capability_set, set_capabilities,
    };

    let none = CapabilitySets {
        effective: CapabilitySet::empty(),
        permitted: CapabilitySet::empty(),
        inheritable: CapabilitySet::empty(),
    };
    let given_up = clear_ambient_capability_set().is_ok()
        && set_capabilities(None, none).is_ok()
        && capabilities(None) == Ok(none)
        && capability_is_in_ambient_set(CapabilitySet::NET_BIND_SERVICE) == Ok(false);
    given_up.then_some(()).ok_or(NOT_GIVEN_UP)
}

#[cfg(not(target_os = "linux"))]
pub fn give_up_capabilities() -> Result<(), &'static str> {
    Err(NOT_GIVEN_UP)
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_bound_port_is_held_and_refuses_connections_until_it_listens() {
        for any in ["127.0.0.1:0", "[::1]:0"] {
            let socket = bind(any.parse().unwrap()).unwrap();
            let address = socket.local_addr().unwrap();
            assert!(socket.reuseaddr().unwrap(), "{any}");
            let refused = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap_err();
            if cfg!(target_os = "linux") {
                assert_eq!(refused.kind(), ErrorKind::ConnectionRefused, "{any}");
            }
            let other = match address {
                SocketAddr::V4(_) => TcpSocket::new_v4(),
                SocketAddr::V6(_) => TcpSocket::new_v6(),
            };
            let taken = other.unwrap().bind(address).unwrap_err();
            assert_eq!(taken.kind(), ErrorKind::AddrInUse, "{any}");

            let mut builder = tokio::runtime::Builder::new_current_thread();
            let runtime = builder.enable_io().build().unwrap();
            let _listener = runtime.block_on(async { socket.listen(1) }).unwrap();
            TcpStream::connect(address).unwrap();
        }
    }

    /// Whatever the host's setting says (`net.ipv6.bindv6only`).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_unspecified_ipv6_address_takes_ipv6_alone() {
        let socket = bind("[::]:0".parse().unwrap()).unwrap();
        assert!(rustix::net::sockopt::ipv6_v6only(&socket).unwrap());
    }

    #[test]
    fn a_port_that_cannot_be_bound_is_a_refusal_with_its_reason() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = bind(listener.local_addr().unwrap());
        assert_eq!(taken.unwrap_err(), TAKEN);
        // An address for documentation (RFC 5737), which no host has.
        let nowhere = bind("192.0.2.1:2525".parse().unwrap());
        assert_eq!(nowhere.unwrap_err(), NOT_BOUND);
    }

    /// Without a capability to give up. With a real one: `tests/start.rs`.
    #[test]
    fn capabilities_are_given_up_on_linux_only() {
        let expected = if cfg!(target_os = "linux") {
            Ok(())
        } else {
            Err(NOT_GIVEN_UP)
        };
        assert_eq!(give_up_capabilities(), expected);
    }
}
