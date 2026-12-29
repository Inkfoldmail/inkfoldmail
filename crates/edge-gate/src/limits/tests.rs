use super::*;

const NUMBERS: Numbers = Numbers {
    open: 2_000,
    open_per_network: 1_000,
    failures: 10,
    window: Duration::from_mins(15),
    hello_deadline: Duration::from_secs(10),
};
const JUST: Duration = Duration::from_nanos(1);
/// The machine has been up for a while.
const START: Duration = Duration::from_hours(5);

fn just_before(time: Duration) -> Duration {
    time.checked_sub(JUST).unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// An address in a network of its own.
fn far(n: usize) -> IpAddr {
    Ipv4Addr::from_bits(u32::try_from(n << 8 | 1).unwrap()).into()
}

/// Admits a connection that ends at once.
fn passes(limits: &mut Limits, peer: IpAddr, now: Duration) -> bool {
    let admitted = limits.admit(peer, now);
    if admitted {
        limits.closed(peer);
    }
    admitted
}

/// `most` connections of `peers`, one a millisecond, are admitted and the next is not, until a minute after
/// the first.
fn holds(most: usize, peers: impl Fn(usize) -> IpAddr) {
    let mut limits = Limits::new(NUMBERS);
    let at = |n: usize| START + Duration::from_millis(n as u64);
    for n in 0..most {
        assert!(passes(&mut limits, peers(n), at(n)), "{n}");
    }
    // Refusals do not count, so they do not move the end.
    for _ in 0..30 {
        assert!(!passes(&mut limits, peers(most), at(most)));
    }
    assert!(!passes(
        &mut limits,
        peers(most),
        just_before(START + MINUTE)
    ));
    assert!(passes(&mut limits, peers(most), START + MINUTE));
    assert!(!passes(&mut limits, peers(most), START + MINUTE));
}

#[test]
fn twenty_connections_a_minute_from_one_address() {
    holds(20, |_| ip("192.0.2.1"));
    holds(20, |_| ip("2001:db8::1"));
    // The same address in its two spellings.
    holds(20, |n| ip(["192.0.2.1", "::ffff:192.0.2.1"][n % 2]));
}

#[test]
fn another_address_is_not_held_up() {
    let mut limits = Limits::new(NUMBERS);
    for _ in 0..20 {
        assert!(passes(&mut limits, ip("192.0.2.1"), START));
    }
    assert!(!passes(&mut limits, ip("192.0.2.1"), START));
    assert!(passes(&mut limits, ip("192.0.2.2"), START));
}

#[test]
fn two_hundred_a_minute_from_one_24() {
    let peer = |third: u8, n: usize| IpAddr::from([192, 0, third, u8::try_from(n % 250).unwrap()]);
    holds(200, |n| peer(2, n));
    let mut limits = Limits::new(NUMBERS);
    assert!((0..200).all(|n| passes(&mut limits, peer(2, n), START)));
    assert!(!passes(&mut limits, peer(2, 255 % 250), START));
    assert!(passes(&mut limits, peer(3, 0), START));
    assert!(passes(&mut limits, peer(1, 249), START));
}

#[test]
fn two_hundred_a_minute_from_one_48() {
    // They differ in the bits after the 48th only.
    let peer = |third: u16, n: usize| {
        let n = u16::try_from(n).unwrap();
        IpAddr::from([0x2001, 0xdb8, third, n << 8 | 0x8000, 0, 0, 0, n])
    };
    holds(200, |n| peer(7, n % 100));
    let mut limits = Limits::new(NUMBERS);
    assert!((0..200).all(|n| passes(&mut limits, peer(7, n % 100), START)));
    assert!(!passes(&mut limits, peer(7, 101), START));
    assert!(passes(&mut limits, peer(6, 0), START));
    assert!(passes(&mut limits, peer(8, 0), START));
}

#[test]
fn two_thousand_a_minute_in_all() {
    holds(2_000, far);
}

#[test]
fn ten_failures_in_the_window_ban_for_fifteen_minutes_from_the_last() {
    let peer = ip("192.0.2.1");
    let mut limits = Limits::new(NUMBERS);
    let gap = Duration::from_mins(1);
    for n in 0..10 {
        assert!(passes(&mut limits, peer, START + gap * n), "{n}");
        limits.failed(peer, START + gap * n);
    }
    let last = START + gap * 9;
    assert!(!passes(&mut limits, peer, last));
    assert!(!passes(&mut limits, ip("::ffff:192.0.2.1"), last));
    // Not its neighbour.
    assert!(passes(&mut limits, ip("192.0.2.2"), last));
    // A refused attempt does not make it longer.
    for n in 1..15 {
        assert!(!passes(&mut limits, peer, last + gap * n));
    }
    assert!(!passes(&mut limits, peer, just_before(last + BAN)));
    assert!(passes(&mut limits, peer, last + BAN));
    // It starts again from nothing.
    limits.failed(peer, last + BAN);
    assert!(passes(&mut limits, peer, last + BAN));
}

#[test]
fn a_failure_during_the_ban_makes_it_longer() {
    let peer = ip("192.0.2.1");
    let mut limits = Limits::new(NUMBERS);
    for _ in 0..10 {
        limits.failed(peer, START);
    }
    let later = START + Duration::from_secs(9);
    limits.failed(peer, later);
    assert!(!passes(&mut limits, peer, just_before(later + BAN)));
    assert!(passes(&mut limits, peer, later + BAN));
}

#[test]
fn a_failure_that_left_the_window_does_not_count() {
    let peer = ip("2001:db8::1");
    let mut limits = Limits::new(NUMBERS);
    let old = START + NUMBERS.window;
    limits.failed(peer, START);
    for _ in 0..9 {
        limits.failed(peer, old);
    }
    assert!(passes(&mut limits, peer, old));
    limits.failed(ip("2001:db8::2"), old);
    assert!(passes(&mut limits, peer, old), "of another address");
    limits.failed(peer, old);
    assert!(!passes(&mut limits, peer, old));
    // One nanosecond earlier it does count.
    let mut limits = Limits::new(NUMBERS);
    limits.failed(peer, START);
    for _ in 0..9 {
        limits.failed(peer, just_before(old));
    }
    assert!(!passes(&mut limits, peer, old));
}

#[test]
fn inv_5_the_tables_stay_small_under_a_flood_and_no_live_ban_is_lost() {
    // 15 minutes and 10 seconds are 16 minutes begun, 30 minutes and 20 seconds are 31.
    let limits = Limits::new(NUMBERS);
    assert_eq!(
        (limits.most_failures(), limits.most_bans()),
        (32_000, 6_200)
    );
    // A connection can fail a whole deadline after the ban began: 32 minutes.
    let hello_deadline = MINUTE;
    let limits = Limits::new(Numbers {
        hello_deadline,
        ..NUMBERS
    });
    assert_eq!(limits.most_bans(), 6_400);
    // Smaller tables, or the test takes minutes: one minute, and 16 minutes.
    let mut limits = Limits::new(Numbers {
        window: MINUTE,
        hello_deadline: Duration::ZERO,
        failures: 1_000,
        ..NUMBERS
    });
    let (most_failures, most_bans) = (2_000, 32);
    let banned = ip("2001:db8::1");
    for _ in 0..1_000 {
        limits.failed(banned, START);
    }
    for n in 0..33_000 {
        limits.failed(far(n / 1_000), START);
        assert!(limits.failures.len() <= most_failures);
        assert!(limits.bans.len() <= most_bans);
    }
    assert_eq!(limits.failures.len(), most_failures);
    assert_eq!(limits.bans.len(), most_bans);
    assert!(!passes(&mut limits, banned, START));
    for n in 0..5_000 {
        passes(&mut limits, far(n), START);
        assert!(limits.admitted.len() <= 2_000);
    }
    // What is too old goes.
    limits.failed(banned, START + BAN);
    assert_eq!((limits.failures.len(), limits.bans.len()), (1, 0));
}

#[test]
fn a_time_that_is_not_whole_minutes_counts_as_the_next() {
    let minutes = |n: u64| Duration::from_mins(n);
    assert_eq!(admitted_in(minutes(2)), 4_000);
    assert_eq!(admitted_in(minutes(2) + JUST), 6_000);
}

/// Peers that no rate stops: each of the `networks` in turn, always another address, over many minutes.
fn open(limits: &mut Limits, count: usize, networks: usize) -> usize {
    let admitted = |n: &usize| {
        let peer = Ipv6Addr::from_bits(((n % networks) as u128 + 1) << 80 | *n as u128);
        limits.admit(
            peer.into(),
            START + MINUTE * u32::try_from(n / 100).unwrap(),
        )
    };
    (0..count).filter(admitted).count()
}

#[test]
fn inv_5_open_connections_in_all() {
    let mut limits = Limits::new(NUMBERS);
    assert_eq!(open(&mut limits, 2_100, 1_000), 2_000);
    let later = START + Duration::from_hours(24);
    let peer = ip("192.0.2.1");
    assert!(!limits.admit(peer, later));
    limits.closed(Ipv6Addr::from_bits(1 << 80).into());
    assert!(limits.admit(peer, later));
    assert!(!limits.admit(peer, later));
}

#[test]
fn inv_5_open_connections_of_one_network() {
    let mut limits = Limits::new(NUMBERS);
    assert_eq!(open(&mut limits, 1_100, 1), 1_000);
    let later = START + Duration::from_hours(24);
    let peer = Ipv6Addr::from_bits(1 << 80 | 7 << 70).into();
    assert!(!limits.admit(peer, later));
    assert!(limits.admit(ip("192.0.2.1"), later));
    limits.closed(peer);
    assert!(limits.admit(peer, later));
    assert!(!limits.admit(peer, later));
    for _ in 0..1_000 {
        limits.closed(peer);
    }
    limits.closed(ip("::ffff:192.0.2.1"));
    assert!(limits.open.is_empty(), "nothing is kept of a network");
}
