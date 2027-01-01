//! Test 2 of SCR-109: every row of the pinned registries and every block of the request's list, an address inside it
//! and the addresses beside it. The registry rows are read from the files.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{Address, check};

const IPV4: &str =
    include_str!("../../../../vectors/third-party/addresses/iana-ipv4-special-registry-1.csv");
const IPV6: &str =
    include_str!("../../../../vectors/third-party/addresses/iana-ipv6-special-registry-1.csv");

/// The list of SCR-109, section 1. IPv6 outside `2000::/3` is refused besides.
const LIST: [&str; 19] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
];

/// A block as whether it is IPv4, and the numbers of its first and last address.
fn block(text: &str) -> (bool, u128, u128) {
    let (address, length) = text.split_once('/').unwrap();
    let length: u32 = length.parse().unwrap();
    let (v4, bits, width) = match address.parse().unwrap() {
        IpAddr::V4(a) => (true, u128::from(a.to_bits()), 32),
        IpAddr::V6(a) => (false, a.to_bits(), 128),
    };
    let host = if length == 0 {
        u128::MAX
    } else {
        (1_u128 << (width - length)) - 1
    };
    (v4, bits & !host, bits | host)
}

fn address(v4: bool, bits: u128) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from_bits(u32::try_from(bits).unwrap()))
    } else {
        IpAddr::V6(Ipv6Addr::from_bits(bits))
    }
}

/// What the request's text says.
fn expected(v4: bool, bits: u128) -> Address {
    let inside = |text: &str| {
        let (other, first, last) = block(text);
        other == v4 && (first..=last).contains(&bits)
    };
    if LIST.iter().any(|text| inside(text)) || (!v4 && !inside("2000::/3")) {
        Address::NotPublic
    } else {
        Address::Public
    }
}

fn verdict(v4: bool, bits: u128) -> Address {
    check(address(v4, bits), &[])
}

/// The cells of one line of the registry: a quoted cell may hold commas.
fn cells(line: &str) -> Vec<String> {
    let mut cells = vec![String::new()];
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => cells.push(String::new()),
            _ => cells.last_mut().unwrap().push(c),
        }
    }
    cells
}

/// Without the footnote mark, such as ` [1]`.
fn unmarked(cell: &str) -> &str {
    cell.split(" [").next().unwrap().trim()
}

/// Every block of both files, with whether the registry calls it globally reachable.
fn rows() -> Vec<(String, bool)> {
    let mut rows = Vec::new();
    for file in [IPV4, IPV6] {
        for line in file.lines().skip(1) {
            let cells = cells(line);
            let reachable = unmarked(&cells[8]) == "True";
            for text in cells[0].split(',') {
                rows.push((unmarked(text).to_owned(), reachable));
            }
        }
    }
    rows
}

#[test]
fn every_row_of_the_registries() {
    let rows = rows();
    assert_eq!(rows.len(), 26 + 25, "blocks of the pinned files");
    let mut public = Vec::new();
    let mut reachable_and_refused = Vec::new();
    for (text, reachable) in &rows {
        let (v4, first, last) = block(text);
        for bits in [first, last] {
            if *reachable {
                assert_eq!(verdict(v4, bits), expected(v4, bits), "{text}");
            } else {
                assert_eq!(verdict(v4, bits), Address::NotPublic, "{text}");
            }
        }
        if *reachable {
            if verdict(v4, first) == Address::Public {
                public.push(text.as_str());
            } else {
                reachable_and_refused.push(text.as_str());
            }
        }
    }
    // Of all the blocks, these alone may be connected to.
    assert_eq!(
        public,
        [
            "192.31.196.0/24",
            "192.52.193.0/24",
            "192.175.48.0/24",
            "2620:4f:8000::/48"
        ]
    );
    // The nine blocks of ruling 8 are refused.
    for nine in [
        "192.0.0.9/32",
        "192.0.0.10/32",
        "2001:1::1/128",
        "2001:1::2/128",
        "2001:1::3/128",
        "2001:3::/32",
        "2001:4:112::/48",
        "2001:20::/28",
        "2001:30::/28",
    ] {
        assert!(reachable_and_refused.contains(&nine), "{nine}");
    }
}

#[test]
fn the_addresses_beside_every_block() {
    let rows = rows();
    let texts = rows.iter().map(|(text, _)| text.as_str());
    let mut public = 0;
    for text in texts.chain(LIST).chain(["2000::/3"]) {
        let (v4, first, last) = block(text);
        let top = if v4 { u128::from(u32::MAX) } else { u128::MAX };
        let beside = [first.checked_sub(1), last.checked_add(1)];
        for bits in beside.into_iter().flatten().filter(|bits| *bits <= top) {
            assert_eq!(verdict(v4, bits), expected(v4, bits), "beside {text}");
            public += usize::from(expected(v4, bits) == Address::Public);
        }
    }
    assert!(public > 40, "{public}");
}

#[test]
fn every_block_of_the_list_is_refused_and_has_a_public_neighbour() {
    for text in LIST {
        let (v4, first, last) = block(text);
        for bits in [first, last] {
            assert_eq!(verdict(v4, bits), Address::NotPublic, "{text}");
        }
        // Below 240/4 there is only multicast, and above it nothing.
        if text != "240.0.0.0/4" {
            let beside = [first.checked_sub(1), last.checked_add(1)];
            let mut beside = beside.into_iter().flatten();
            assert!(
                beside.any(|bits| verdict(v4, bits) == Address::Public),
                "{text}"
            );
        }
    }
}

#[test]
fn mapped_forms_and_what_lies_outside_2000_are_refused() {
    for text in [
        "::ffff:8.8.8.8",
        "::ffff:127.0.0.1",
        "::8.8.8.8",
        "64:ff9b::808:808",
        "ff02::1",
        "4000::1",
        "1fff::1",
    ] {
        let address = text.parse().unwrap();
        assert_eq!(check(address, &[]), Address::NotPublic, "{text}");
    }
    for text in ["8.8.8.8", "2000::1", "2a00:1450::1"] {
        let address = text.parse().unwrap();
        assert_eq!(check(address, &[]), Address::Public, "{text}");
    }
}

#[test]
fn the_edges_own_addresses() {
    let own: [IpAddr; 2] = ["198.41.0.4".parse().unwrap(), "2a00::4".parse().unwrap()];
    for text in ["198.41.0.4", "2a00::4", "::ffff:198.41.0.4"] {
        let address = text.parse().unwrap();
        assert_eq!(check(address, &own), Address::Own, "{text}");
    }
    // Our side in the mapped form.
    let mapped = ["::ffff:198.41.0.4".parse().unwrap()];
    let address = "198.41.0.4".parse().unwrap();
    assert_eq!(check(address, &mapped), Address::Own);
    for text in ["198.41.0.5", "2a00::5"] {
        let address = text.parse().unwrap();
        assert_eq!(check(address, &own), Address::Public, "{text}");
    }
}
