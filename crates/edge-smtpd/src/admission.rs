//! Who may connect: `min(300, 20 + N)` sessions in all, 5 from one network (B5.1).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};

const PER_NETWORK: usize = 5;

/// The sessions that are open now.
pub struct Admission {
    most: usize,
    open: Mutex<HashMap<IpAddr, usize>>,
}

/// The place of one session. Dropping it frees the place.
pub struct Place<'a> {
    admission: &'a Admission,
    network: IpAddr,
}

impl Admission {
    pub fn new(accounts: usize) -> Self {
        Self {
            most: accounts.saturating_add(20).min(300),
            open: Mutex::default(),
        }
    }

    /// `None` if there are too many sessions in all, or from the network of `peer`.
    pub fn enter(&self, peer: IpAddr) -> Option<Place<'_>> {
        let network = network(peer);
        let mut open = self.open();
        let here = open.get(&network).copied().unwrap_or_default();
        if here >= PER_NETWORK || open.values().sum::<usize>() >= self.most {
            return None;
        }
        open.insert(network, here + 1);
        Some(Place {
            admission: self,
            network,
        })
    }

    fn open(&self) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        // Nothing can panic between two changes, so the counts are right even then.
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut open = self.admission.open();
        match open.get_mut(&self.network) {
            Some(here) if *here > 1 => *here -= 1,
            _ => {
                open.remove(&self.network);
            }
        }
    }
}

/// The first address of the /24 or the /64. An IPv4 address written as IPv6 counts as IPv4.
pub(crate) fn network(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V4(ip) => Ipv4Addr::from_bits(ip.to_bits() & (!0 << 8)).into(),
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & (!0 << 64)).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn enter_all<'a>(admission: &'a Admission, peers: &[&str]) -> Vec<Place<'a>> {
        peers
            .iter()
            .map(|peer| admission.enter(ip(peer)).unwrap())
            .collect()
    }

    #[test]
    fn inv_5_five_sessions_of_one_ipv4_24_and_no_sixth() {
        let admission = Admission::new(100);
        let mut places = enter_all(
            &admission,
            &[
                "192.0.2.0",
                "192.0.2.1",
                "192.0.2.1",
                "::ffff:192.0.2.9",
                "192.0.2.255",
            ],
        );
        assert!(admission.enter(ip("192.0.2.77")).is_none());
        assert!(admission.enter(ip("::ffff:192.0.2.77")).is_none());
        assert!(admission.enter(ip("192.0.3.0")).is_some());
        assert!(admission.enter(ip("192.0.1.255")).is_some());
        places.pop();
        let _fifth = admission.enter(ip("192.0.2.77")).unwrap();
        assert!(admission.enter(ip("192.0.2.77")).is_none());
    }

    #[test]
    fn inv_5_five_sessions_of_one_ipv6_64_and_no_sixth() {
        let admission = Admission::new(100);
        let _places = enter_all(
            &admission,
            &[
                "2001:db8:0:1::",
                "2001:db8:0:1::1",
                "2001:db8:0:1::1",
                "2001:db8:0:1:8000::",
                "2001:db8:0:1:ffff:ffff:ffff:ffff",
            ],
        );
        assert!(admission.enter(ip("2001:db8:0:1::7")).is_none());
        assert!(admission.enter(ip("2001:db8:0:2::")).is_some());
        assert!(admission.enter(ip("2001:db8::")).is_some());
    }

    #[test]
    fn inv_5_sessions_in_all() {
        for (accounts, most) in [
            (0, 20),
            (5, 25),
            (279, 299),
            (280, 300),
            (281, 300),
            (1_000, 300),
            (usize::MAX, 300),
        ] {
            let admission = Admission::new(accounts);
            let peer = |n: u32| IpAddr::from(Ipv4Addr::from_bits(n << 8));
            let mut places: Vec<_> = (0..most)
                .map(|n| admission.enter(peer(n)).unwrap())
                .collect();
            assert!(admission.enter(peer(most)).is_none(), "{accounts}");
            places.pop();
            assert!(admission.enter(peer(most)).is_some(), "{accounts}");
            drop(places);
            assert!(admission.open().is_empty(), "nothing is kept of a network");
        }
    }
}
