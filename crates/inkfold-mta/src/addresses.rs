//! Whether an address may be connected to (SCR-109, section 1): **refused unless public**. It holds for both ports.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// What one address is to the sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Address {
    Public,
    NotPublic,
    /// An address of this edge.
    Own,
}

/// The refused IPv4 blocks, each with its prefix length.
const REFUSED_V4: [(Ipv4Addr, u32); 15] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// The refused blocks inside `2000::/3`. Everything outside `2000::/3` is refused too.
const REFUSED_V6: [(Ipv6Addr, u32); 4] = [
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

/// Judges one address. `own` holds the addresses of this edge. An IPv4-mapped IPv6 form is never public.
#[must_use]
pub fn check(address: IpAddr, own: &[IpAddr]) -> Address {
    if own
        .iter()
        .any(|ours| ours.to_canonical() == address.to_canonical())
    {
        return Address::Own;
    }
    let public = match address {
        IpAddr::V4(v4) => !REFUSED_V4.iter().any(|&(block, length)| {
            v4.to_bits() >> (32 - length) == block.to_bits() >> (32 - length)
        }),
        IpAddr::V6(v6) => {
            v6.to_bits() >> 125 == 1
                && !REFUSED_V6.iter().any(|&(block, length)| {
                    v6.to_bits() >> (128 - length) == block.to_bits() >> (128 - length)
                })
        }
    };
    if public {
        Address::Public
    } else {
        Address::NotPublic
    }
}

#[cfg(test)]
mod tests;
