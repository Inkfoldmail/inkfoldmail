//! Who may connect (B5.11): the rates, the bans, and how many connections are open. Pure: the caller brings
//! the time, as the time since some fixed moment.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// The three limits of B5.11 count the connections admitted in this time.
const MINUTE: Duration = Duration::from_mins(1);
const PER_ADDRESS: usize = 20;
/// Of a /24 or a /48.
const PER_NETWORK: usize = 200;
const IN_ALL: usize = 2_000;
const BAN: Duration = Duration::from_mins(15);

/// The numbers that the spec does not give (card T39, open point 1).
#[derive(Clone, Copy)]
pub struct Numbers {
    /// Open connections in all.
    pub open: usize,
    /// Open connections of one /24 or /48.
    pub open_per_network: usize,
    /// This many failures in `window` make a ban.
    pub failures: usize,
    pub window: Duration,
    /// The longest time from the accept to a failure.
    pub hello_deadline: Duration,
}

pub struct Limits {
    numbers: Numbers,
    /// Every connection admitted in the last minute, the oldest first. At most `IN_ALL`.
    admitted: VecDeque<(Duration, IpAddr)>,
    /// The open connections by network. At most `numbers.open` entries.
    open: HashMap<IpAddr, usize>,
    /// Every failure in the last `window`, the oldest first. At most `most_failures`.
    failures: VecDeque<(Duration, IpAddr)>,
    /// The last failure of each banned address. At most `most_bans`.
    bans: HashMap<IpAddr, Duration>,
}

impl Limits {
    pub fn new(numbers: Numbers) -> Self {
        Self {
            numbers,
            admitted: VecDeque::new(),
            open: HashMap::new(),
            failures: VecDeque::new(),
            bans: HashMap::new(),
        }
    }

    /// Whether `peer` may connect now. If so, it counts, and `closed` must follow once.
    pub fn admit(&mut self, peer: IpAddr, now: Duration) -> bool {
        let peer = peer.to_canonical();
        let network = network(peer);
        forget(&mut self.admitted, now, MINUTE);
        // The cheapest checks first: a flood is refused without a look at the queue.
        if self.admitted.len() >= IN_ALL || self.banned(peer, now) {
            return false;
        }
        let here = self.open.get(&network).copied().unwrap_or_default();
        if here >= self.numbers.open_per_network
            || self.open.values().sum::<usize>() >= self.numbers.open
        {
            return false;
        }
        let count = |same: &dyn Fn(IpAddr) -> bool| {
            self.admitted
                .iter()
                .filter(|(_, other)| same(*other))
                .count()
        };
        if count(&|other| other == peer) >= PER_ADDRESS
            || count(&|other| self::network(other) == network) >= PER_NETWORK
        {
            return false;
        }
        self.admitted.push_back((now, peer));
        self.open.insert(network, here + 1);
        true
    }

    /// An admitted connection of `peer` has ended.
    pub fn closed(&mut self, peer: IpAddr) {
        let network = network(peer.to_canonical());
        match self.open.get_mut(&network) {
            Some(here) if *here > 1 => *here -= 1,
            _ => {
                self.open.remove(&network);
            }
        }
    }

    /// An admitted connection of `peer` ended without a whole `ClientHello`.
    pub fn failed(&mut self, peer: IpAddr, now: Duration) {
        let peer = peer.to_canonical();
        forget(&mut self.failures, now, self.numbers.window);
        self.bans.retain(|_, last| now.saturating_sub(*last) < BAN);
        if self.failures.len() >= self.most_failures() {
            self.failures.pop_front();
        }
        self.failures.push_back((now, peer));
        let failures = self.failures.iter().filter(|(_, other)| *other == peer);
        let enough = failures.count() >= self.numbers.failures;
        if let Some(last) = self.bans.get_mut(&peer) {
            // It was already open when the ban began.
            *last = now;
        } else if enough && self.bans.len() < self.most_bans() {
            self.bans.insert(peer, now);
        }
    }

    fn banned(&self, peer: IpAddr, now: Duration) -> bool {
        let last = self.bans.get(&peer);
        last.is_some_and(|last| now.saturating_sub(*last) < BAN)
    }

    /// Each failure in the window was admitted in the window or in the hello deadline before it, and each
    /// minute admits `IN_ALL`. So nothing is ever dropped to make room.
    fn most_failures(&self) -> usize {
        admitted_in(self.numbers.window + self.numbers.hello_deadline)
    }

    /// A live ban had its last failure less than `BAN` ago. It began at most a hello deadline before that, since
    /// a banned address opens nothing new, and it took `failures` in the window before it began.
    fn most_bans(&self) -> usize {
        let time = BAN + self.numbers.window + self.numbers.hello_deadline * 2;
        admitted_in(time) / self.numbers.failures.max(1)
    }
}

/// The most connections that can be admitted in `time`.
fn admitted_in(time: Duration) -> usize {
    let minutes = time.as_nanos().div_ceil(MINUTE.as_nanos());
    usize::try_from(minutes)
        .unwrap_or(usize::MAX)
        .saturating_mul(IN_ALL)
}

/// Drops what is `age` old or older.
fn forget(queue: &mut VecDeque<(Duration, IpAddr)>, now: Duration, age: Duration) {
    while queue
        .front()
        .is_some_and(|(then, _)| now.saturating_sub(*then) >= age)
    {
        queue.pop_front();
    }
}

/// The first address of the /24 or the /48.
fn network(peer: IpAddr) -> IpAddr {
    match peer {
        IpAddr::V4(ip) => Ipv4Addr::from_bits(ip.to_bits() & (!0 << 8)).into(),
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & (!0 << 80)).into(),
    }
}

#[cfg(test)]
mod tests;
