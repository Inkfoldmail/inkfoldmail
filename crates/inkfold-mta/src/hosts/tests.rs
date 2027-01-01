//! The table of card T23b3 over a fake resolver, with tests 3, 4, 9, 12, 14, 15 and 16 of SCR-109.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use inkfold_testkit::{Answer as Said, FakeDns, Question, Record, Records};

use super::*;
use crate::sts::{Budget as Bytes, Policy, read_policy};

mod loopback;

/// A resolver over [`FakeDns`]. The fake follows aliases itself, so the zone says here which names are aliases.
#[derive(Clone)]
struct Fake {
    dns: FakeDns,
    zone: Vec<(String, Record)>,
}

impl Fake {
    fn new(zone: Vec<(String, Record)>) -> Self {
        let dns = FakeDns::new(zone.clone());
        Self { dns, zone }
    }

    fn alias(&self, name: &str) -> Option<String> {
        self.zone.iter().find_map(|(at, record)| match record {
            Record::Alias(target) if bare(at).eq_ignore_ascii_case(bare(name)) => {
                Some(target.clone())
            }
            _ => None,
        })
    }

    fn ask<T>(&self, question: Question, pick: impl Fn(Records) -> Vec<T>) -> Answer<T> {
        let name = match &question {
            Question::Txt(name) | Question::Mx(name) | Question::A(name) | Question::Aaaa(name) => {
                name.clone()
            }
            Question::Ptr(_) => unreachable!("never asked"),
        };
        let said = self.dns.ask(question, Duration::from_secs(5));
        if let Some(target) = self.alias(&name) {
            return Answer::Alias(target);
        }
        match said {
            Said::Records(records) => Answer::Records(pick(records)),
            Said::NoSuchName => Answer::NoSuchName,
            Said::NoData => Answer::NoRecords,
            Said::Code(_) | Said::NoAnswer | Said::Hangs => Answer::LookupError,
        }
    }

    /// How often the name was asked for one type.
    fn asked(&self, question: &Question) -> usize {
        let asked = self.dns.asked();
        asked.iter().filter(|(q, _)| q == question).count()
    }
}

#[expect(clippy::unused_async_trait_impl, reason = "a fake answers at once")]
impl Resolver for Fake {
    async fn mx(&self, name: &str) -> Answer<Mx> {
        self.ask(Question::Mx(name.into()), |records| match records {
            Records::Mx(mx) => mx
                .into_iter()
                .map(|(preference, host)| Mx { preference, host })
                .collect(),
            _ => Vec::new(),
        })
    }

    async fn a(&self, name: &str) -> Answer<Ipv4Addr> {
        self.ask(Question::A(name.into()), |records| match records {
            Records::A(a) => a,
            _ => Vec::new(),
        })
    }

    async fn aaaa(&self, name: &str) -> Answer<Ipv6Addr> {
        self.ask(Question::Aaaa(name.into()), |records| match records {
            Records::Aaaa(a) => a,
            _ => Vec::new(),
        })
    }

    async fn txt(&self, name: &str) -> Answer<Txt> {
        self.ask(Question::Txt(name.into()), |records| match records {
            Records::Txt(texts) => texts.into_iter().map(|text| vec![text]).collect(),
            _ => Vec::new(),
        })
    }
}

fn run<T>(work: impl Future<Output = T>) -> T {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_all().build().unwrap().block_on(work)
}

const DOMAIN: &str = "example.org";
/// Our edge.
const OWN_NAMES: [&str; 1] = ["edge.example.net"];
const OWN_ADDRESSES: [IpAddr; 1] = [IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4))];
const OURS: Own<'static> = Own {
    names: &OWN_NAMES,
    addresses: &OWN_ADDRESSES,
};

fn mx(preference: u16, host: &str) -> (String, Record) {
    (DOMAIN.into(), Record::Mx(preference, host.into()))
}

fn a(name: &str, address: &str) -> (String, Record) {
    (name.into(), Record::A(address.parse().unwrap()))
}

fn aaaa(name: &str, address: &str) -> (String, Record) {
    (name.into(), Record::Aaaa(address.parse().unwrap()))
}

fn alias(name: &str, target: &str) -> (String, Record) {
    (name.into(), Record::Alias(target.into()))
}

fn code(name: &str) -> (String, Record) {
    (name.into(), Record::Code(2))
}

fn empty(name: &str) -> (String, Record) {
    (name.into(), Record::Empty)
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// A public address that tells hosts apart.
fn public(host: u8, number: u8) -> String {
    format!("198.41.{host}.{number}")
}

fn host(number: u8) -> String {
    format!("mx{number}.example.org")
}

/// Records of equal preference keep the order of the zone.
fn in_order() -> impl FnMut() -> u64 {
    let mut next = 0;
    move || {
        next += 1;
        next
    }
}

fn start<'a>(fake: &Fake, domain: &str, policy: Option<&'a Policy>) -> Result<Walk<'a>, NoHost> {
    run(walk(fake, domain, OURS, policy, in_order()))
}

/// What a walk did when every connect was started and none gave a delivery.
#[derive(Debug, PartialEq, Eq)]
struct Done {
    looked_up: Vec<String>,
    connected: Vec<IpAddr>,
    end: NoHost,
}

fn drive(fake: &Fake, walk: &mut Walk<'_>) -> Done {
    let (mut looked_up, mut connected) = (Vec::new(), Vec::new());
    loop {
        match walk.next_step() {
            Step::LookUp(name) => {
                let name = name.to_owned();
                let answer = run(look_up_host(fake, &name));
                walk.looked_up(&answer);
                looked_up.push(bare(&name).to_owned());
            }
            Step::Connect(address) => {
                connected.push(address);
                walk.connecting();
            }
            Step::End(end) => {
                return Done {
                    looked_up,
                    connected,
                    end,
                };
            }
        }
        assert!(looked_up.len() + connected.len() < 100, "the walk goes on");
    }
}

fn attempt(zone: Vec<(String, Record)>) -> Result<Done, NoHost> {
    attempt_under(zone, None)
}

fn attempt_under(zone: Vec<(String, Record)>, policy: Option<&Policy>) -> Result<Done, NoHost> {
    let fake = Fake::new(zone);
    let mut walk = start(&fake, DOMAIN, policy)?;
    Ok(drive(&fake, &mut walk))
}

fn done(looked_up: &[&str], connected: &[&str], end: NoHost) -> Done {
    Done {
        looked_up: looked_up.iter().map(|&name| name.to_owned()).collect(),
        connected: connected.iter().map(|&text| ip(text)).collect(),
        end,
    }
}

#[test]
fn an_address_literal_is_refused_before_any_lookup() {
    for domain in ["[198.41.0.9]", "[IPv6:2a00::9]"] {
        let fake = Fake::new(vec![]);
        let refused = start(&fake, domain, None).map(|_| ());
        assert_eq!(refused, Err(NoHost::AddressLiteral));
        assert_eq!(fake.dns.asked().len(), 0);
    }
}

#[test]
fn no_such_domain_a_lookup_error_and_no_records_are_apart() {
    let other = vec![a("other.example.net", "198.41.0.9")];
    assert_eq!(attempt(other), Err(NoHost::NoSuchDomain));
    for broken in [code(DOMAIN), (DOMAIN.into(), Record::Silent)] {
        assert_eq!(attempt(vec![broken]), Err(NoHost::MxLookupFailed));
    }
    // No MX record: the domain itself is the one host.
    let implicit = attempt(vec![a(DOMAIN, "198.41.0.9")]);
    assert_eq!(
        implicit,
        Ok(done(&[DOMAIN], &["198.41.0.9"], NoHost::NoneLeft))
    );
    assert_eq!(
        attempt(vec![empty(DOMAIN)]),
        Ok(done(&[DOMAIN], &[], NoHost::NoAddresses))
    );
}

#[test]
fn a_null_mx() {
    for roots in [
        vec![mx(0, ".")],
        vec![mx(10, ".")],
        vec![mx(0, "."), mx(5, ".")],
    ] {
        assert_eq!(attempt(roots), Err(NoHost::NullMx));
    }
    // Beside other records the root is dropped.
    let beside = attempt(vec![
        mx(0, "."),
        mx(10, &host(1)),
        a(&host(1), "198.41.1.1"),
    ]);
    assert_eq!(
        beside,
        Ok(done(&[&host(1)], &["198.41.1.1"], NoHost::NoneLeft))
    );
}

#[test]
fn hosts_go_by_preference_and_equal_ones_by_the_callers_randomness() {
    let zone = vec![mx(20, &host(3)), mx(10, &host(1)), mx(10, &host(2))];
    let fake = Fake::new(zone);
    let order = |numbers: [u64; 3]| {
        let mut numbers = numbers.into_iter();
        let mut walk = run(walk(&fake, DOMAIN, OURS, None, || numbers.next().unwrap())).unwrap();
        drive(&fake, &mut walk).looked_up
    };
    assert_eq!(order([1, 2, 3]), [host(1), host(2), host(3)]);
    assert_eq!(order([1, 3, 2]), [host(2), host(1), host(3)]);
}

#[test]
fn our_own_name_at_each_preference() {
    let ours = "EDGE.example.net.";
    let zone = |place: usize| {
        let mut names = [host(1), host(2), host(3)];
        names[place] = ours.into();
        let mut zone: Vec<_> = (1..)
            .zip(&names)
            .map(|(n, name)| mx(10 * n, name))
            .collect();
        zone.extend((1..=3).map(|n| a(&host(n), &public(n, 1))));
        zone
    };
    assert_eq!(attempt(zone(0)), Err(NoHost::OwnHost));
    assert_eq!(attempt(zone(1)).unwrap().looked_up, [host(1)]);
    assert_eq!(attempt(zone(2)).unwrap().looked_up, [host(1), host(2)]);
    // Every host of the same preference goes, also one that stands before it.
    let same = vec![mx(10, &host(1)), mx(10, "edge.example.net")];
    assert_eq!(attempt(same), Err(NoHost::OwnHost));
    // The domain that has no MX and is us.
    let fake = Fake::new(vec![a("edge.example.net", "198.41.0.9")]);
    let own = start(&fake, "edge.example.net", None).map(|_| ());
    assert_eq!(own, Err(NoHost::OwnHost));
}

#[test]
fn our_name_is_removed_before_the_16_are_kept() {
    let mut zone: Vec<_> = (1..=16).map(|n| mx(10, &host(n))).collect();
    zone.push(mx(10, "edge.example.net"));
    assert_eq!(attempt(zone), Err(NoHost::OwnHost));
}

#[test]
fn sixteen_records_are_kept_and_not_one_more() {
    for (records, kept) in [(16_u8, 16), (17, 16)] {
        let mut zone: Vec<_> = (1..=records).map(|n| mx(u16::from(n), &host(n))).collect();
        zone.extend((1..=records).map(|n| empty(&host(n))));
        let done = attempt(zone).unwrap();
        assert_eq!(done.looked_up.len(), kept);
        assert_eq!(done.looked_up.last(), Some(&host(16)));
        assert_eq!(done.end, NoHost::NoAddresses);
    }
}

#[test]
fn five_hosts_are_tried_and_no_sixth() {
    for hosts in [5, 6] {
        let mut zone: Vec<_> = (1..=hosts).map(|n| mx(u16::from(n), &host(n))).collect();
        zone.extend((1..=hosts).map(|n| a(&host(n), &public(n, 1))));
        let done = attempt(zone).unwrap();
        assert_eq!((done.looked_up.len(), done.connected.len()), (5, 5));
        assert_eq!(done.end, NoHost::NoneLeft);
    }
}

#[test]
fn a_host_that_is_passed_over_is_not_tried() {
    let mut zone: Vec<_> = (1..=6).map(|n| mx(u16::from(n), &host(n))).collect();
    zone.extend((2..=6).map(|n| a(&host(n), &public(n, 1))));
    zone.push(empty(&host(1)));
    let done = attempt(zone).unwrap();
    assert_eq!((done.looked_up.len(), done.connected.len()), (6, 5));
}

#[test]
fn four_addresses_of_a_host_in_turn_from_the_two_families() {
    let name = host(1);
    let v4 = |n| a(&name, &public(1, n));
    let v6 = |n| aaaa(&name, &format!("2a00::{n}"));
    let connected = |records: Vec<(String, Record)>| {
        let mut zone = vec![mx(1, &name)];
        zone.extend(records);
        attempt(zone).unwrap().connected
    };
    let addresses = |texts: &[&str]| texts.iter().map(|text| ip(text)).collect::<Vec<_>>();
    assert_eq!(
        connected(vec![v4(1), v4(2), v4(3), v6(1), v6(2), v6(3)]),
        addresses(&["198.41.1.1", "2a00::1", "198.41.1.2", "2a00::2"])
    );
    // Where one family has fewer, the other fills up.
    assert_eq!(
        connected(vec![v4(1), v4(2), v4(3), v4(4), v4(5), v6(1)]),
        addresses(&["198.41.1.1", "2a00::1", "198.41.1.2", "198.41.1.3"])
    );
    assert_eq!(connected(vec![v4(1), v4(2), v4(3), v4(4)]).len(), 4);
    assert_eq!(connected(vec![v4(1), v4(2), v4(3), v4(4), v4(5)]).len(), 4);
    // What is not public is dropped before the 4 are taken.
    assert_eq!(
        connected(vec![a(&name, "10.0.0.1"), v4(1), v4(2), v4(3), v4(4)]),
        addresses(&["198.41.1.1", "198.41.1.2", "198.41.1.3", "198.41.1.4"])
    );
}

#[test]
fn eight_addresses_are_connected_to_and_no_ninth() {
    let mut zone: Vec<_> = (1..=3).map(|n| mx(u16::from(n), &host(n))).collect();
    for n in 1..=3 {
        zone.extend((1..=4).map(|at| a(&host(n), &public(n, at))));
    }
    let done = attempt(zone).unwrap();
    assert_eq!(done.connected.len(), 8);
    assert_eq!(done.looked_up, [host(1), host(2)]);
    assert_eq!(done.end, NoHost::NoneLeft);
    // 4 + 3 + 1: the ninth is the second address of the third host.
    let mut zone: Vec<_> = (1..=3).map(|n| mx(u16::from(n), &host(n))).collect();
    zone.extend((1..=4).map(|at| a(&host(1), &public(1, at))));
    zone.extend((1..=3).map(|at| a(&host(2), &public(2, at))));
    zone.extend((1..=4).map(|at| a(&host(3), &public(3, at))));
    let done = attempt(zone).unwrap();
    assert_eq!(done.connected.len(), 8);
    assert_eq!(done.connected.last(), Some(&ip("198.41.3.1")));
}

/// `d0` is the domain, `d1` to `d{length}` the names it leads to.
fn chain(length: u8) -> Vec<(String, Record)> {
    (0..length)
        .map(|n| {
            let from = if n == 0 {
                DOMAIN.into()
            } else {
                format!("d{n}.example.org")
            };
            alias(&from, &format!("d{}.example.org", n + 1))
        })
        .collect()
}

#[test]
fn eight_aliases_are_followed_for_mx_and_no_ninth() {
    let mut zone = chain(8);
    let last = "d8.example.org";
    zone.push((last.into(), Record::Mx(1, host(1))));
    zone.push(a(&host(1), "198.41.1.1"));
    let followed = attempt(zone).unwrap();
    assert_eq!(followed.looked_up, [host(1)]);
    let mut zone = chain(9);
    zone.push(("d9.example.org".into(), Record::Mx(1, host(1))));
    assert_eq!(attempt(zone), Err(NoHost::MxLookupFailed));
    // A target that does not exist is a domain that does not exist.
    assert_eq!(attempt(chain(1)), Err(NoHost::NoSuchDomain));
}

#[test]
fn an_alias_is_no_host() {
    // A domain without MX records that is an alias.
    let target = "other.example.net";
    let domain = vec![alias(DOMAIN, target), a(target, "198.41.0.9")];
    let fake = Fake::new(domain);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    assert_eq!(
        drive(&fake, &mut walk),
        done(&[DOMAIN], &[], NoHost::NoneLeft)
    );
    assert_eq!(walk.aliases(), 1);
    assert_eq!(fake.asked(&Question::A(target.into())), 0);
    // An MX target that is an alias is passed over for the next.
    let zone = vec![
        mx(1, &host(1)),
        mx(2, &host(2)),
        alias(&host(1), target),
        a(target, "198.41.0.9"),
        a(&host(2), "198.41.2.1"),
    ];
    let passed = attempt(zone).unwrap();
    assert_eq!(passed.connected, [ip("198.41.2.1")]);
}

#[test]
fn a_lookup_error_of_one_family_passes_the_host_over() {
    for family in [Question::A(host(1)), Question::Aaaa(host(1))] {
        let fake = Fake::new(vec![
            mx(1, &host(1)),
            a(&host(1), "198.41.1.1"),
            aaaa(&host(1), "2a00::1"),
        ]);
        let mut walk = start(&fake, DOMAIN, None).unwrap();
        // The other family answers, and this one does not.
        let mut answer = run(look_up_host(&fake, &host(1)));
        match family {
            Question::A(_) => answer.a = Answer::LookupError,
            _ => answer.aaaa = Answer::LookupError,
        }
        assert_eq!(walk.next_step(), Step::LookUp(&host(1)));
        walk.looked_up(&answer);
        assert_eq!(walk.next_step(), Step::End(NoHost::NoneLeft));
    }
    // An alias that one family alone shows is an alias.
    let fake = Fake::new(vec![mx(1, &host(1)), a(&host(1), "198.41.1.1")]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    let mut answer = run(look_up_host(&fake, &host(1)));
    answer.aaaa = Answer::Alias("other.example.net".into());
    assert_ne!(walk.next_step(), Step::End(NoHost::NoneLeft));
    walk.looked_up(&answer);
    assert_eq!(walk.next_step(), Step::End(NoHost::NoneLeft));
    assert_eq!(walk.aliases(), 1);
}

#[test]
fn hosts_whose_addresses_are_all_dropped() {
    let zone = |second: &str| {
        vec![
            mx(1, &host(1)),
            mx(2, &host(2)),
            a(&host(1), "10.0.0.1"),
            aaaa(&host(1), "::ffff:198.41.0.9"),
            a(&host(2), second),
        ]
    };
    // One host: the next is used.
    let fake = Fake::new(zone("198.41.2.1"));
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    assert_eq!(drive(&fake, &mut walk).connected, [ip("198.41.2.1")]);
    assert_eq!(walk.without_public_address(), 1);
    // Every host: a bounce, and a dropped address is no lookup error.
    let fake = Fake::new(zone("127.0.0.1"));
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    assert_eq!(drive(&fake, &mut walk).end, NoHost::NoAddresses);
    assert_eq!(walk.without_public_address(), 2);
    // A host without any address record is not counted as one with none public.
    let fake = Fake::new(vec![mx(1, &host(1)), empty(&host(1))]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    assert_eq!(drive(&fake, &mut walk).end, NoHost::NoAddresses);
    assert_eq!(walk.without_public_address(), 0);
    // With a host in lookup error beside it, the message waits.
    let mixed = vec![
        mx(1, &host(1)),
        mx(2, &host(2)),
        code(&host(1)),
        empty(&host(2)),
    ];
    assert_eq!(attempt(mixed).unwrap().end, NoHost::NoneLeft);
}

/// Our address, which our name does not show.
const OUR_ADDRESS: &str = "198.41.0.4";

#[test]
fn our_own_address_at_each_preference() {
    let zone = |place: u8| {
        let mut zone: Vec<_> = (1..=3).map(|n| mx(u16::from(n), &host(n))).collect();
        zone.extend((1..=3).map(|n| {
            if n == place {
                a(&host(n), OUR_ADDRESS)
            } else {
                a(&host(n), &public(n, 1))
            }
        }));
        attempt(zone).unwrap()
    };
    assert_eq!(zone(1), done(&[&host(1)], &[], NoHost::OwnHost));
    let second = done(&[&host(1), &host(2)], &["198.41.1.1"], NoHost::NoneLeft);
    assert_eq!(zone(2), second);
    assert_eq!(zone(3).connected, [ip("198.41.1.1"), ip("198.41.2.1")]);
}

#[test]
fn our_own_address_removes_the_same_preference_too() {
    // The first of the two was tried before the address was seen, and stays tried.
    let zone = vec![
        mx(5, &host(1)),
        mx(5, &host(2)),
        mx(5, &host(3)),
        a(&host(1), "198.41.1.1"),
        a(&host(2), OUR_ADDRESS),
        a(&host(3), "198.41.3.1"),
    ];
    assert_eq!(
        attempt(zone),
        Ok(done(
            &[&host(1), &host(2)],
            &["198.41.1.1"],
            NoHost::NoneLeft
        ))
    );
    // A lookup error of the same preference is removed with it.
    let zone = vec![
        mx(5, &host(1)),
        mx(5, &host(2)),
        code(&host(1)),
        a(&host(2), OUR_ADDRESS),
    ];
    assert_eq!(attempt(zone).unwrap().end, NoHost::OwnHost);
}

/// The CTO's rulings of 2026-12-31 on a better host before our own address.
#[test]
fn a_better_host_in_a_transient_state_delays_before_our_own_address() {
    let behind = |better: (String, Record)| {
        vec![
            mx(1, &host(1)),
            mx(2, &host(2)),
            better,
            a(&host(2), OUR_ADDRESS),
        ]
    };
    let target = "other.example.net";
    for better in [alias(&host(1), target), code(&host(1))] {
        assert_eq!(attempt(behind(better)).unwrap().end, NoHost::NoneLeft);
    }
    // One that had no address, or no public one, leaves a bounce: our own.
    for better in [empty(&host(1)), a(&host(1), "10.0.0.1")] {
        assert_eq!(attempt(behind(better)).unwrap().end, NoHost::OwnHost);
    }
}

#[test]
fn a_better_host_and_our_own_name() {
    let behind =
        |better: (String, Record)| vec![mx(1, &host(1)), mx(2, "edge.example.net"), better];
    assert_eq!(
        attempt(behind(code(&host(1)))).unwrap().end,
        NoHost::NoneLeft
    );
    assert_eq!(
        attempt(behind(empty(&host(1)))).unwrap().end,
        NoHost::OwnHost
    );
}

#[test]
fn our_own_address_is_seen_among_all_answers() {
    // As the fifth address, which would not be kept.
    let mut zone = vec![mx(1, &host(1))];
    zone.extend((1..=4).map(|n| a(&host(1), &public(1, n))));
    zone.push(a(&host(1), OUR_ADDRESS));
    assert_eq!(attempt(zone).unwrap().end, NoHost::OwnHost);
    // In the mapped form.
    let zone = vec![mx(1, &host(1)), aaaa(&host(1), "::ffff:198.41.0.4")];
    assert_eq!(attempt(zone).unwrap().end, NoHost::OwnHost);
    // Beside a lookup error of the other family.
    let fake = Fake::new(vec![mx(1, &host(1)), aaaa(&host(1), "::ffff:198.41.0.4")]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    let mut answer = run(look_up_host(&fake, &host(1)));
    answer.a = Answer::LookupError;
    assert_ne!(walk.next_step(), Step::End(NoHost::OwnHost));
    walk.looked_up(&answer);
    assert_eq!(walk.next_step(), Step::End(NoHost::OwnHost));
}

#[test]
fn a_host_that_the_policy_does_not_allow_is_not_looked_up_and_delays() {
    let text = b"version: STSv1\r\nmode: enforce\r\nmx: mx2.example.org\r\nmax_age: 60\r\n";
    let policy = read_policy(text, &mut Bytes::new(1024)).unwrap();
    let zone = |second: (String, Record)| {
        vec![
            mx(1, &host(1)),
            mx(2, &host(2)),
            a(&host(1), "198.41.1.1"),
            second,
        ]
    };
    let allowed = attempt_under(zone(a(&host(2), "198.41.2.1")), Some(&policy));
    assert_eq!(
        allowed,
        Ok(done(&[&host(2)], &["198.41.2.1"], NoHost::NoneLeft))
    );
    // The one that is allowed has no address: still no bounce.
    let none = attempt_under(zone(empty(&host(2))), Some(&policy)).unwrap();
    assert_eq!(none.end, NoHost::NoneLeft);
}

#[test]
fn an_mx_target_is_looked_up_as_a_name() {
    let fake = Fake::new(vec![mx(1, "198.41.1.1")]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    let done = drive(&fake, &mut walk);
    assert_eq!(done.connected.len(), 0);
    assert_eq!(fake.asked(&Question::A("198.41.1.1".into())), 1);
}

/// Test 3 of SCR-109, the resolver half.
#[test]
fn the_checked_address_is_connected_to_after_one_question() {
    let mut fake = Fake::new(vec![mx(1, &host(1)), a(&host(1), "198.41.1.1")]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    assert_eq!(walk.next_step(), Step::LookUp(&host(1)));
    walk.looked_up(&run(look_up_host(&fake, &host(1))));
    // A second question would now get the loopback address.
    fake.zone = vec![a(&host(1), "127.0.0.1")];
    fake.dns.set_zone(fake.zone.clone());
    assert_eq!(walk.next_step(), Step::Connect(ip("198.41.1.1")));
    walk.connecting();
    assert_eq!(walk.next_step(), Step::End(NoHost::NoneLeft));
    assert_eq!(fake.asked(&Question::A(host(1))), 1);
}

#[test]
fn a_step_stays_until_the_caller_tells_what_happened() {
    let fake = Fake::new(vec![
        mx(1, &host(1)),
        a(&host(1), "198.41.1.1"),
        a(&host(1), "198.41.1.2"),
    ]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    // Nothing to connect to yet.
    walk.connecting();
    assert_eq!(walk.next_step(), Step::LookUp(&host(1)));
    assert_eq!(walk.next_step(), Step::LookUp(&host(1)));
    let answer = run(look_up_host(&fake, &host(1)));
    walk.looked_up(&answer);
    walk.looked_up(&answer);
    for address in ["198.41.1.1", "198.41.1.2"] {
        assert_eq!(walk.next_step(), Step::Connect(ip(address)));
        assert_eq!(walk.next_step(), Step::Connect(ip(address)));
        walk.connecting();
    }
    assert_eq!(walk.next_step(), Step::End(NoHost::NoneLeft));
}

#[test]
fn an_answer_before_any_step_leads_to_no_connect() {
    let text = b"version: STSv1\r\nmode: enforce\r\nmx: mx2.example.org\r\nmax_age: 60\r\n";
    let policy = read_policy(text, &mut Bytes::new(1024)).unwrap();
    let fake = Fake::new(vec![
        mx(1, &host(1)),
        mx(2, &host(2)),
        a(&host(1), "198.41.1.1"),
        a(&host(2), "198.41.2.1"),
    ]);
    let mut walk = start(&fake, DOMAIN, Some(&policy)).unwrap();
    walk.looked_up(&run(look_up_host(&fake, &host(1))));
    assert_eq!(walk.next_step(), Step::LookUp(&host(2)));
}

#[test]
fn an_answer_told_twice_is_not_applied_to_the_next_host() {
    let fake = Fake::new(vec![
        mx(1, &host(1)),
        mx(2, &host(2)),
        empty(&host(1)),
        a(&host(2), "198.41.2.1"),
    ]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    assert_eq!(walk.next_step(), Step::LookUp(&host(1)));
    let answer = run(look_up_host(&fake, &host(1)));
    walk.looked_up(&answer);
    walk.looked_up(&answer);
    assert_eq!(walk.next_step(), Step::LookUp(&host(2)));
    walk.looked_up(&run(look_up_host(&fake, &host(2))));
    assert_eq!(walk.next_step(), Step::Connect(ip("198.41.2.1")));
}

#[test]
fn out_of_time_ends_the_walk() {
    let fake = Fake::new(vec![mx(1, &host(1)), a(&host(1), "198.41.1.1")]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    walk.out_of_time();
    assert_eq!(walk.next_step(), Step::End(NoHost::NoneLeft));
    let answer = run(look_up_host(&fake, &host(1)));
    walk.looked_up(&answer);
    walk.connecting();
    assert_eq!(walk.next_step(), Step::End(NoHost::NoneLeft));
    // A walk that has ended keeps its reason.
    let fake = Fake::new(vec![mx(1, &host(1)), empty(&host(1))]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    assert_eq!(drive(&fake, &mut walk).end, NoHost::NoAddresses);
    walk.out_of_time();
    assert_eq!(walk.next_step(), Step::End(NoHost::NoAddresses));
}

fn given(addresses: &[&str]) -> HostAnswer {
    HostAnswer {
        a: Answer::Records(addresses.iter().map(|t| t.parse().unwrap()).collect()),
        aaaa: Answer::NoRecords,
    }
}

#[test]
fn a_late_answer_after_out_of_time_changes_nothing() {
    let fake = Fake::new(vec![mx(1, &host(1)), mx(2, &host(2))]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    assert_eq!(walk.next_step(), Step::LookUp(&host(1)));
    walk.out_of_time();
    // Our own address: without the check of the end this would be a bounce.
    walk.looked_up(&given(&["198.41.0.4"]));
    assert_eq!(walk.next_step(), Step::End(NoHost::NoneLeft));
}

#[test]
fn an_answer_during_the_connects_changes_nothing() {
    let fake = Fake::new(vec![mx(1, &host(1)), mx(2, &host(2))]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    assert_eq!(walk.next_step(), Step::LookUp(&host(1)));
    walk.looked_up(&given(&["198.41.1.1", "198.41.1.2"]));
    assert_eq!(walk.next_step(), Step::Connect(ip("198.41.1.1")));
    walk.looked_up(&given(&["198.41.9.9"]));
    walk.looked_up(&given(&["198.41.0.4"]));
    assert_eq!(walk.next_step(), Step::Connect(ip("198.41.1.1")));
    walk.connecting();
    walk.looked_up(&given(&["198.41.9.9"]));
    assert_eq!(walk.next_step(), Step::Connect(ip("198.41.1.2")));
    walk.connecting();
    walk.looked_up(&given(&["198.41.9.9"]));
    assert_eq!(walk.next_step(), Step::LookUp(&host(2)));
}

/// Test 9 of SCR-109: the fake's list of questions holds nothing but these. The trait has no other.
#[test]
fn no_other_question_is_asked() {
    let fake = Fake::new(vec![mx(1, &host(1)), a(&host(1), "198.41.1.1")]);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    drive(&fake, &mut walk);
    let asked: Vec<_> = fake.dns.asked().into_iter().map(|(q, _)| q).collect();
    assert_eq!(
        asked,
        [
            Question::Mx(DOMAIN.into()),
            Question::A(host(1)),
            Question::Aaaa(host(1))
        ]
    );
}

fn txt(name: &str, text: &[u8]) -> (String, Record) {
    (name.into(), Record::Txt(text.to_vec()))
}

const STS: &str = "_mta-sts.example.org";

fn asked_txt(zone: Vec<(String, Record)>) -> PolicyTxt {
    run(policy_txt(&Fake::new(zone), DOMAIN))
}

#[test]
fn the_txt_record_of_a_policy() {
    let record = b"v=STSv1; id=1";
    assert_eq!(
        asked_txt(vec![txt(STS, record)]),
        PolicyTxt::Records(vec![vec![record.to_vec()]])
    );
    assert_eq!(asked_txt(vec![empty(STS)]), PolicyTxt::None);
    assert_eq!(asked_txt(vec![a(DOMAIN, "198.41.0.9")]), PolicyTxt::None);
    for broken in [code(STS), (STS.into(), Record::Silent)] {
        assert_eq!(asked_txt(vec![broken]), PolicyTxt::LookupError);
    }
}

#[test]
fn the_txt_record_behind_aliases() {
    for (length, followed) in [(8, true), (9, false)] {
        let mut zone = vec![alias(STS, "t1.example.net")];
        zone.extend((1..length).map(|n| {
            alias(
                &format!("t{n}.example.net"),
                &format!("t{}.example.net", n + 1),
            )
        }));
        zone.push(txt(&format!("t{length}.example.net"), b"v=STSv1; id=1"));
        let answer = asked_txt(zone);
        assert_eq!(
            matches!(answer, PolicyTxt::Records(_)),
            followed,
            "{length}"
        );
        assert_eq!(answer == PolicyTxt::LookupError, !followed);
    }
}

#[test]
fn txt_records_of_4096_bytes_and_16_records_and_no_more() {
    let of = |lengths: &[usize]| {
        let zone = lengths.iter().map(|&length| txt(STS, &vec![b'a'; length]));
        matches!(asked_txt(zone.collect()), PolicyTxt::Records(_))
    };
    assert!(of(&[4096]));
    assert!(!of(&[4097]));
    assert!(of(&[4000, 96]));
    assert!(!of(&[4000, 97]));
    assert!(of(&[1; 16]));
    assert!(!of(&[1; 17]));
    let seventeen = (0..17).map(|_| txt(STS, b"a")).collect();
    assert_eq!(asked_txt(seventeen), PolicyTxt::LookupError);
}

/// A resolver that gives these TXT records, each as its strings.
struct Texts(Vec<Txt>);

#[expect(clippy::unused_async_trait_impl, reason = "a fake answers at once")]
impl Resolver for Texts {
    async fn mx(&self, _: &str) -> Answer<Mx> {
        unreachable!("never asked")
    }
    async fn a(&self, _: &str) -> Answer<Ipv4Addr> {
        unreachable!("never asked")
    }
    async fn aaaa(&self, _: &str) -> Answer<Ipv6Addr> {
        unreachable!("never asked")
    }
    async fn txt(&self, _: &str) -> Answer<Txt> {
        Answer::Records(self.0.clone())
    }
}

#[test]
fn every_string_of_a_txt_record_counts_against_the_bytes() {
    for (second, fits) in [(96, true), (97, false)] {
        let texts = Texts(vec![vec![vec![b'a'; 4000], vec![b'a'; second]]]);
        let answer = run(policy_txt(&texts, DOMAIN));
        assert_eq!(matches!(answer, PolicyTxt::Records(_)), fits, "{second}");
        assert_eq!(answer == PolicyTxt::LookupError, !fits);
    }
}

fn policy_addresses(zone: Vec<(String, Record)>) -> Option<Vec<IpAddr>> {
    let found = run(policy_host(&Fake::new(zone), DOMAIN, &OWN_ADDRESSES));
    found.map(|host| host.addresses().to_vec())
}

const POLICY_HOST: &str = "mta-sts.example.org";

/// Test 12 of SCR-109, the lookup half: a policy host delegated behind a CNAME.
#[test]
fn a_delegated_policy_host() {
    let zone = vec![
        alias(POLICY_HOST, "hosted.example.net"),
        a("hosted.example.net", "198.41.5.1"),
        aaaa("hosted.example.net", "2a00::5"),
    ];
    assert_eq!(
        policy_addresses(zone),
        Some(vec![ip("198.41.5.1"), ip("2a00::5")])
    );
    let mut eight = vec![alias(POLICY_HOST, "p1.example.net")];
    eight.extend((1..8).map(|n| {
        alias(
            &format!("p{n}.example.net"),
            &format!("p{}.example.net", n + 1),
        )
    }));
    eight.push(a("p8.example.net", "198.41.5.1"));
    assert_eq!(policy_addresses(eight), Some(vec![ip("198.41.5.1")]));
    let mut nine = vec![alias(POLICY_HOST, "p1.example.net")];
    nine.extend((1..9).map(|n| {
        alias(
            &format!("p{n}.example.net"),
            &format!("p{}.example.net", n + 1),
        )
    }));
    nine.push(a("p9.example.net", "198.41.5.1"));
    assert_eq!(policy_addresses(nine), None);
}

#[test]
fn the_addresses_of_a_policy_host() {
    let v4 = |n| a(POLICY_HOST, &public(5, n));
    assert_eq!(
        policy_addresses(vec![
            a(POLICY_HOST, OUR_ADDRESS),
            a(POLICY_HOST, "127.0.0.1"),
            v4(1),
            v4(2),
            v4(3),
            v4(4),
            v4(5),
        ]),
        Some((1..=4).map(|n| ip(&public(5, n))).collect())
    );
    assert_eq!(policy_addresses(vec![a(POLICY_HOST, "10.0.0.1")]), None);
    assert_eq!(policy_addresses(vec![a(POLICY_HOST, OUR_ADDRESS)]), None);
    assert_eq!(policy_addresses(vec![empty(POLICY_HOST)]), None);
    assert_eq!(policy_addresses(vec![code(POLICY_HOST)]), None);
}

#[test]
fn a_lookup_error_of_one_family_fails_the_policy_host() {
    /// The fake, with one family broken.
    struct Broken(Fake, bool);
    impl Resolver for Broken {
        async fn mx(&self, name: &str) -> Answer<Mx> {
            self.0.mx(name).await
        }
        async fn a(&self, name: &str) -> Answer<Ipv4Addr> {
            if self.1 {
                Answer::LookupError
            } else {
                self.0.a(name).await
            }
        }
        async fn aaaa(&self, name: &str) -> Answer<Ipv6Addr> {
            if self.1 {
                self.0.aaaa(name).await
            } else {
                Answer::LookupError
            }
        }
        async fn txt(&self, name: &str) -> Answer<Txt> {
            self.0.txt(name).await
        }
    }
    let zone = vec![a(POLICY_HOST, "198.41.5.1"), aaaa(POLICY_HOST, "2a00::5")];
    for a_broken in [true, false] {
        let broken = Broken(Fake::new(zone.clone()), a_broken);
        assert_eq!(run(policy_host(&broken, DOMAIN, &[])), None);
    }
}

#[test]
fn inv_7_no_debug_text_shows_a_name_or_an_address() {
    let zone = vec![
        mx(1, "secret-host.example.org"),
        a("secret-host.example.org", "198.41.77.77"),
        txt(STS, b"v=STSv1; id=secret"),
        a(POLICY_HOST, "198.41.77.77"),
    ];
    let fake = Fake::new(zone);
    let mut texts = Vec::new();
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    texts.push(format!("{:?}", walk.next_step()));
    texts.push(format!("{walk:?}"));
    let answer = run(look_up_host(&fake, "secret-host.example.org"));
    texts.push(format!("{answer:?}"));
    walk.looked_up(&answer);
    texts.push(format!("{:?}", walk.next_step()));
    texts.push(format!("{walk:?}"));
    texts.push(format!("{:?}", run(fake.mx(DOMAIN))));
    texts.push(format!("{:?}", Answer::<()>::Alias("secret".into())));
    texts.push(format!(
        "{:?}",
        Mx {
            preference: 1,
            host: "secret".into()
        }
    ));
    let policy = format!("{:?}", run(policy_txt(&fake, DOMAIN)));
    // The records would show as numbers, which the words below do not find.
    assert_eq!(policy, "Records(1)");
    texts.push(policy);
    texts.push(format!("{:?}", run(policy_host(&fake, DOMAIN, &[]))));
    texts.push(format!(
        "{:?}",
        Own {
            names: &["secret"],
            addresses: &[ip("198.41.77.77")]
        }
    ));
    texts.push(format!(
        "{:?}",
        DnsResolver::new(SocketAddr::from(([198, 41, 77, 77], 53))).unwrap()
    ));
    texts.push(format!("{ResolverUnusable:?} {ResolverUnusable}"));
    assert_eq!(texts.len(), 13);
    for text in texts {
        for secret in ["secret", "example", "198", "77"] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}

#[test]
fn the_limits_of_one_question() {
    assert_eq!((TRY_TIME, TRIES), (Duration::from_secs(5), 2));
    let resolver = run(async { DnsResolver::new(SocketAddr::from(([127, 0, 0, 1], 53))) });
    assert_eq!(resolver.unwrap().bound, Duration::from_secs(10));
}

/// Card T24f2a: the preference of the host that the open step is about, and that of the best host, which stays.
#[test]
fn the_walk_tells_the_preference_of_the_open_host_and_the_best_delay() {
    // The best host is an alias and is passed over; the next has two addresses.
    let (first, second) = (host(1), host(2));
    let zone = vec![
        mx(10, &first),
        mx(20, &second),
        alias(&first, "elsewhere.example.net"),
        a(&second, &public(2, 1)),
        a(&second, &public(2, 2)),
    ];
    let fake = Fake::new(zone);
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    let both = |walk: &Walk<'_>| (walk.preference(), walk.best());
    assert_eq!(both(&walk), (None, Some(10)));
    for (preference, looked_up) in [(10, &first), (20, &second)] {
        assert!(matches!(walk.next_step(), Step::LookUp(name) if bare(name) == looked_up));
        assert_eq!(both(&walk), (Some(preference), Some(10)));
        let answer = run(look_up_host(&fake, looked_up));
        walk.looked_up(&answer);
    }
    for _ in 0..2 {
        assert!(matches!(walk.next_step(), Step::Connect(_)));
        assert_eq!(both(&walk), (Some(20), Some(10)));
        walk.connecting();
    }
    assert!(matches!(walk.next_step(), Step::End(NoHost::NoneLeft)));
    assert_eq!(both(&walk), (None, Some(10)));

    // The end comes while a host is open: it has no preference to tell any more.
    let mut walk = start(&fake, DOMAIN, None).unwrap();
    assert!(matches!(walk.next_step(), Step::LookUp(_)));
    walk.out_of_time();
    assert_eq!(both(&walk), (None, Some(10)));
}
