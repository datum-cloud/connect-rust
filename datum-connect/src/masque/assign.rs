// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Building the [`Network`] from the provider's assignment and routes.

use std::cmp::Ordering;
use std::net::{IpAddr, Ipv6Addr};

use ipnet::Ipv6Net;

use super::capsule::{AddressRange, AssignedAddress, MAX_CAPSULE, Malformed};
use crate::network::{INNER_MTU, Network};

/// Returns the first IPv6 prefix in an assignment, ignoring IPv4 ones.
pub(crate) fn first_v6_prefix(assigned: &[AssignedAddress]) -> Option<Ipv6Net> {
    assigned.iter().find_map(|a| match a.addr {
        IpAddr::V6(addr) => Ipv6Net::new(addr, a.prefix_len).ok().map(|n| n.trunc()),
        IpAddr::V4(_) => None,
    })
}

/// Builds the network: the address is the first one after the prefix's own
/// (the prefix's own for a /128), the MTU is 1280, and the routes are the
/// IPv6 ranges, each split into the smallest set of prefixes that covers it
/// exactly. IPv4 ranges and the IP protocol are dropped. The ranges come
/// from [`validate`]d advertisements; a range that ends before it starts is
/// skipped all the same.
pub(crate) fn build(prefix: Ipv6Net, ranges: &[AddressRange]) -> Network {
    let base = u128::from(prefix.network());
    let address = if prefix.prefix_len() < 128 {
        Ipv6Addr::from(base + 1)
    } else {
        prefix.network()
    };
    Network {
        prefix,
        address,
        routes: routes(ranges),
        mtu: INNER_MTU,
    }
}

/// The most IPv6 ranges a ROUTE_ADVERTISEMENT can carry. Each takes 34
/// bytes (version, start, end, protocol), and a capsule is at most
/// [`MAX_CAPSULE`] bytes. The capsule limit is the only bound on the number
/// of ranges: IPv4 ones take 10 bytes each, so at most 6553 fit.
pub(crate) const MAX_V6_RANGES: usize = (MAX_CAPSULE / 34) as usize;

/// The most prefixes the IPv6 ranges of one ROUTE_ADVERTISEMENT may split
/// into. It is above [`MAX_V6_RANGES`], so every advertisement that fits in
/// a capsule and whose ranges are each one prefix is accepted. Only ranges
/// that are not aligned prefixes, each of which can split into up to 254,
/// can reach it. It bounds the work of building the routes and the routes
/// an application installs.
pub(crate) const MAX_ROUTES: usize = 4096;

const _: () = assert!(MAX_ROUTES >= MAX_V6_RANGES);

/// Checks a ROUTE_ADVERTISEMENT's ranges against RFC 9484, section 4.7.3,
/// and this client's limits. Each range must start at or before its end.
/// For a range A that precedes a range B, A's IP version must not be above
/// B's; with equal versions A's IP protocol must not be above B's; and with
/// both equal A must end strictly before B starts. The RFC's optional check
/// for a protocol-0 range that overlaps another protocol's is not made:
/// the protocol is dropped and overlapping routes merge.
pub(crate) fn validate(ranges: &[AddressRange]) -> Result<(), Malformed> {
    let mut routes = 0usize;
    let mut prev: Option<&AddressRange> = None;
    for r in ranges {
        match (r.start, r.end) {
            (IpAddr::V4(s), IpAddr::V4(e)) if s <= e => {}
            (IpAddr::V6(s), IpAddr::V6(e)) if s <= e => {
                cover(u128::from(s), u128::from(e), |_| routes += 1);
                if routes > MAX_ROUTES {
                    return Err(Malformed("address ranges split into too many routes"));
                }
            }
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                return Err(Malformed("address range ends before it starts"));
            }
            _ => return Err(Malformed("address range mixes IP versions")),
        }
        if let Some(p) = prev {
            // IpAddr orders every IPv4 address before every IPv6 one, as
            // the RFC orders the versions.
            let ordered = match p.start.is_ipv6().cmp(&r.start.is_ipv6()) {
                Ordering::Less => true,
                Ordering::Greater => false,
                Ordering::Equal => match p.protocol.cmp(&r.protocol) {
                    Ordering::Less => true,
                    Ordering::Greater => false,
                    Ordering::Equal => p.end < r.start,
                },
            };
            if !ordered {
                return Err(Malformed("address ranges out of order or overlapping"));
            }
        }
        prev = Some(r);
    }
    Ok(())
}

fn routes(ranges: &[AddressRange]) -> Vec<Ipv6Net> {
    let mut out = Vec::new();
    for r in ranges {
        if let (IpAddr::V6(s), IpAddr::V6(e)) = (r.start, r.end) {
            let (s, e) = (u128::from(s), u128::from(e));
            if s <= e {
                cover(s, e, |net| out.push(net));
            }
        }
    }
    out.sort_by(|a, b| {
        a.network()
            .cmp(&b.network())
            .then(a.prefix_len().cmp(&b.prefix_len()))
    });
    // Drop prefixes contained in an earlier one.
    let mut kept: Vec<Ipv6Net> = Vec::with_capacity(out.len());
    for p in out {
        if kept.last().is_some_and(|k| k.contains(&p)) {
            continue;
        }
        kept.push(p);
    }
    kept
}

/// Calls `emit` with each of the aligned prefixes that cover `[lo, hi]`
/// exactly, in address order.
fn cover(mut lo: u128, hi: u128, mut emit: impl FnMut(Ipv6Net)) {
    loop {
        // The largest block aligned at lo that ends at or before hi.
        let mut host_bits = if lo == 0 { 128 } else { lo.trailing_zeros() };
        while host_bits > 0 {
            let last = if host_bits == 128 {
                u128::MAX
            } else {
                lo + ((1u128 << host_bits) - 1)
            };
            if last <= hi {
                break;
            }
            host_bits -= 1;
        }
        // host_bits is at most 128, so the prefix length is valid.
        if let Ok(net) = Ipv6Net::new(Ipv6Addr::from(lo), (128 - host_bits) as u8) {
            emit(net);
        }
        if host_bits == 128 {
            return;
        }
        let Some(next) = lo.checked_add(1u128 << host_bits) else {
            return;
        };
        if next > hi {
            return;
        }
        lo = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(s: &str, e: &str) -> AddressRange {
        AddressRange {
            start: s.parse().unwrap(),
            end: e.parse().unwrap(),
            protocol: 0,
        }
    }

    fn nets(v: &[&str]) -> Vec<Ipv6Net> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    // MASQUE-19: the contract's worked example.
    #[test]
    fn contract_example() {
        let nw = build(
            "2001:db8:1::/96".parse().unwrap(),
            &[range(
                "2001:db8:ff::",
                "2001:db8:ff:ffff:ffff:ffff:ffff:ffff",
            )],
        );
        assert_eq!(nw.address, "2001:db8:1::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(nw.routes, nets(&["2001:db8:ff::/48"]));
        assert_eq!(nw.mtu, 1280);
    }

    #[test]
    fn first_v6_prefix_ignores_v4_and_masks() {
        let a = [
            AssignedAddress {
                addr: "192.0.2.1".parse().unwrap(),
                prefix_len: 32,
            },
            AssignedAddress {
                addr: "2001:db8::5".parse().unwrap(),
                prefix_len: 96,
            },
            AssignedAddress {
                addr: "2001:db9::".parse().unwrap(),
                prefix_len: 96,
            },
        ];
        assert_eq!(first_v6_prefix(&a), Some("2001:db8::/96".parse().unwrap()));
        assert_eq!(first_v6_prefix(&a[..1]), None);
    }

    #[test]
    fn host_prefix_uses_its_own_address() {
        let nw = build("2001:db8::7/128".parse().unwrap(), &[]);
        assert_eq!(nw.address, "2001:db8::7".parse::<Ipv6Addr>().unwrap());
        assert!(nw.routes.is_empty());
    }

    #[test]
    fn unaligned_range_splits_exactly() {
        let nw = build(
            "2001:db8::/96".parse().unwrap(),
            &[range("2001:db8::1", "2001:db8::6")],
        );
        assert_eq!(
            nw.routes,
            nets(&[
                "2001:db8::1/128",
                "2001:db8::2/127",
                "2001:db8::4/127",
                "2001:db8::6/128"
            ])
        );
    }

    #[test]
    fn whole_space_and_drops() {
        let whole = range("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
        let v4 = range("192.0.2.0", "192.0.2.255");
        // IPv4 ranges come first, and are dropped.
        assert_eq!(validate(&[v4, whole]), Ok(()));
        let nw = build("2001:db8::/96".parse().unwrap(), &[v4, whole]);
        assert_eq!(nw.routes, nets(&["::/0"]));

        // RFC 9484, section 4.7.3: each of these is malformed, where it
        // used to be merged or dropped.
        for bad in [
            // Overlapping.
            vec![whole, range("2001:db8::", "2001:db8::ff")],
            // Ends before it starts.
            vec![range("2001:db8::9", "2001:db8::1")],
            vec![range("192.0.2.9", "192.0.2.1")],
            // IPv4 after IPv6.
            vec![range("2001:db8::", "2001:db8::ff"), v4],
        ] {
            assert!(validate(&bad).is_err(), "{bad:?}");
        }
    }

    fn proto(mut r: AddressRange, protocol: u8) -> AddressRange {
        r.protocol = protocol;
        r
    }

    #[test]
    fn ordering_follows_rfc_9484() {
        let a = range("2001:db8::", "2001:db8::ff");
        let b = range("2001:db8::100", "2001:db8::1ff");
        let v4a = range("192.0.2.0", "192.0.2.127");
        let v4b = range("192.0.2.128", "192.0.2.255");
        for good in [
            vec![],
            vec![a],
            vec![a, b],
            vec![v4a, v4b, a, b],
            // The protocol orders before the addresses, so a later protocol
            // may start over, or repeat a range.
            vec![proto(b, 6), proto(a, 17)],
            vec![a, proto(a, 6), proto(a, 17)],
            // The version orders before the protocol.
            vec![proto(v4a, 17), proto(a, 6)],
            // A single address.
            vec![range("2001:db8::1", "2001:db8::1")],
        ] {
            assert_eq!(validate(&good), Ok(()), "{good:?}");
        }
        for bad in [
            vec![b, a],
            vec![a, a],
            // The end must be strictly below the next start.
            vec![a, range("2001:db8::ff", "2001:db8::1ff")],
            vec![v4b, v4a],
            vec![v4a, v4a],
            vec![proto(a, 17), proto(b, 6)],
            vec![proto(a, 17), b],
            vec![a, v4a],
            vec![proto(a, 6), proto(v4a, 17)],
            // Out of order further along.
            vec![v4a, a, b, a],
        ] {
            assert!(validate(&bad).is_err(), "{bad:?}");
        }
        let mixed = AddressRange {
            start: "192.0.2.1".parse().unwrap(),
            end: "2001:db8::1".parse().unwrap(),
            protocol: 0,
        };
        assert!(validate(&[mixed]).is_err());
    }

    fn singles(n: usize) -> Vec<AddressRange> {
        // Every other address, so no two ranges touch or merge.
        (0..n as u128)
            .map(|i| {
                let ip = IpAddr::V6(Ipv6Addr::from((0x2001_0db8u128 << 96) + 2 * i));
                AddressRange {
                    start: ip,
                    end: ip,
                    protocol: 0,
                }
            })
            .collect()
    }

    // Only the capsule limit bounds the number of ranges.
    #[test]
    fn range_count_is_not_capped() {
        let many = singles(MAX_V6_RANGES);
        assert_eq!(validate(&many), Ok(()));
        let nw = build("2001:db8::/96".parse().unwrap(), &many);
        assert_eq!(nw.routes.len(), MAX_V6_RANGES);
        let v4: Vec<AddressRange> = (0..6553u32)
            .map(|i| {
                let ip = IpAddr::V4(std::net::Ipv4Addr::from(0xc000_0000 + 2 * i));
                AddressRange {
                    start: ip,
                    end: ip,
                    protocol: 0,
                }
            })
            .collect();
        assert_eq!(validate(&v4), Ok(()));
    }

    #[test]
    fn route_count_is_capped() {
        // ::1 to ffff:…:fffe splits into 254 prefixes, the most one range
        // can.
        let worst = |protocol| AddressRange {
            start: "::1".parse().unwrap(),
            end: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe".parse().unwrap(),
            protocol,
        };
        let mut n = 0;
        cover(1, u128::MAX - 1, |_| n += 1);
        assert_eq!(n, 254);

        let fits = MAX_ROUTES / 254;
        let ok: Vec<AddressRange> = (0..fits as u8).map(worst).collect();
        assert_eq!(validate(&ok), Ok(()));
        // The protocol is dropped, so the copies merge.
        assert_eq!(
            build("2001:db8::/96".parse().unwrap(), &ok).routes.len(),
            254
        );
        let over: Vec<AddressRange> = (0..=fits as u8).map(worst).collect();
        assert!(validate(&over).is_err());

        // Exactly at the cap, and one over.
        assert_eq!(validate(&singles(MAX_ROUTES)), Ok(()));
        assert_eq!(
            build("2001:db8::/96".parse().unwrap(), &singles(MAX_ROUTES))
                .routes
                .len(),
            MAX_ROUTES
        );
        assert!(validate(&singles(MAX_ROUTES + 1)).is_err());
    }

    #[test]
    fn single_address_at_top() {
        let mut out = Vec::new();
        cover(u128::MAX, u128::MAX, |n| out.push(n));
        assert_eq!(out, nets(&["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"]));
    }
}
