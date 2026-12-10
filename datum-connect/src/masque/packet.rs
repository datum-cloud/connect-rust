// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The rules every packet from the device passes before it enters the
//! tunnel.

use std::net::Ipv6Addr;

use bytes::{BufMut, Bytes, BytesMut};
use ipnet::Ipv6Net;

use crate::network::{INNER_MTU, Network};

const IPV6_HEADER: usize = 40;
const ICMPV6: u8 = 58;
const PACKET_TOO_BIG: u8 = 2;

/// What to do with a packet from the device.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Send this copy of the packet, its hop limit decremented.
    Send(Bytes),
    /// Don't send it; count it as dropped.
    Drop(&'static str),
    /// Don't send it, because its destination is outside every assigned
    /// route; count it as dropped.
    OffRoute(Ipv6Addr),
    /// Don't send it; write this ICMPv6 Packet Too Big back to the device.
    TooBig(Bytes),
}

/// Whether `dst` is inside one of `routes`, which are sorted by address
/// and don't overlap, as [`super::assign::build`] makes them. A binary
/// search keeps the per-packet check at about 12 steps for
/// [`super::assign::MAX_ROUTES`] routes.
fn in_routes(routes: &[Ipv6Net], dst: Ipv6Addr) -> bool {
    // The last route that starts at or before dst is the only one that can
    // contain it.
    let i = routes.partition_point(|r| r.network() <= dst);
    i > 0 && routes[i - 1].contains(&dst)
}

/// Applies the contract's packet rules to `pkt`, in order: IPv6 only, a
/// source inside the prefix, a destination inside a route, a hop limit that
/// stays above zero, and a size the path can carry (`max` bytes).
pub(crate) fn outbound(pkt: &[u8], net: &Network, max: usize) -> Verdict {
    if pkt.len() < IPV6_HEADER || pkt[0] >> 4 != 6 {
        return Verdict::Drop("not an IPv6 packet");
    }
    let src = addr(&pkt[8..24]);
    let dst = addr(&pkt[24..40]);
    if !net.prefix.contains(&src) {
        return Verdict::Drop("source outside the assigned prefix");
    }
    if !in_routes(&net.routes, dst) {
        return Verdict::OffRoute(dst);
    }
    if pkt[7] <= 1 {
        return Verdict::Drop("hop limit would reach zero");
    }
    if pkt.len() > max {
        return Verdict::TooBig(packet_too_big(pkt));
    }
    let mut out = BytesMut::from(pkt);
    out[7] -= 1;
    Verdict::Send(out.freeze())
}

fn addr(b: &[u8]) -> Ipv6Addr {
    let mut a = [0u8; 16];
    a.copy_from_slice(b);
    Ipv6Addr::from(a)
}

/// Builds an ICMPv6 Packet Too Big (RFC 4443, section 3.2) for `pkt`, from
/// its destination back to its source, reporting an MTU of 1280 and quoting
/// as much of `pkt` as fits in 1280 bytes.
pub(crate) fn packet_too_big(pkt: &[u8]) -> Bytes {
    let quote = (INNER_MTU as usize - IPV6_HEADER - 8).min(pkt.len());
    let icmp_len = 8 + quote;
    let src = &pkt[24..40];
    let dst = &pkt[8..24];
    let mut b = BytesMut::with_capacity(IPV6_HEADER + icmp_len);
    b.put_u32(6 << 28);
    b.put_u16(icmp_len as u16);
    b.put_u8(ICMPV6);
    b.put_u8(64);
    b.extend_from_slice(src);
    b.extend_from_slice(dst);
    b.put_u8(PACKET_TOO_BIG);
    b.put_u8(0);
    b.put_u16(0); // checksum, filled in below
    b.put_u32(u32::from(INNER_MTU));
    b.extend_from_slice(&pkt[..quote]);
    let sum = icmpv6_checksum(src, dst, &b[IPV6_HEADER..]);
    b[IPV6_HEADER + 2..IPV6_HEADER + 4].copy_from_slice(&sum.to_be_bytes());
    b.freeze()
}

/// The ICMPv6 checksum over the IPv6 pseudo-header and `msg`.
pub(crate) fn icmpv6_checksum(src: &[u8], dst: &[u8], msg: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut add = |b: &[u8]| {
        for chunk in b.chunks(2) {
            let word = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_be_bytes([chunk[0], 0])
            };
            sum += u32::from(word);
        }
    };
    add(src);
    add(dst);
    add(&(msg.len() as u32).to_be_bytes());
    add(&[0, 0, 0, ICMPV6]);
    add(msg);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn net() -> Network {
        Network {
            prefix: "2001:db8:1::/96".parse().unwrap(),
            address: "2001:db8:1::1".parse().unwrap(),
            routes: vec!["2001:db8:ff::/48".parse().unwrap()],
            mtu: 1280,
        }
    }

    pub(crate) fn ipv6(src: &str, dst: &str, len: usize, hop: u8) -> Vec<u8> {
        let mut p = vec![0u8; len.max(IPV6_HEADER)];
        p[0] = 0x60;
        let payload = (p.len() - IPV6_HEADER) as u16;
        p[4..6].copy_from_slice(&payload.to_be_bytes());
        p[6] = 17;
        p[7] = hop;
        p[8..24].copy_from_slice(&src.parse::<Ipv6Addr>().unwrap().octets());
        p[24..40].copy_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
        p
    }

    #[test]
    fn sends_with_hop_limit_decremented() {
        let p = ipv6("2001:db8:1::1", "2001:db8:ff::9", 100, 64);
        let Verdict::Send(out) = outbound(&p, &net(), 1500) else {
            panic!("not sent")
        };
        assert_eq!(out[7], 63);
        assert_eq!(&out[8..], &p[8..]);
    }

    // MASQUE-17 and MASQUE-22 at unit level.
    #[test]
    fn drops_outside_prefix_and_routes() {
        let n = net();
        assert!(matches!(
            outbound(&ipv6("2001:db8:2::1", "2001:db8:ff::9", 60, 64), &n, 1500),
            Verdict::Drop(_)
        ));
        assert_eq!(
            outbound(&ipv6("2001:db8:1::1", "2001:db8:fe::9", 60, 64), &n, 1500),
            Verdict::OffRoute("2001:db8:fe::9".parse().unwrap())
        );
        assert!(matches!(outbound(&[0x45; 60], &n, 1500), Verdict::Drop(_)));
        assert!(matches!(outbound(&[0x60; 10], &n, 1500), Verdict::Drop(_)));
    }

    // The binary search answers as a scan of every route does, at and
    // around the edges of each route, with routes as the provider's
    // ranges build them.
    #[test]
    fn route_lookup_matches_a_scan() {
        use crate::masque::assign;
        use crate::masque::capsule::AddressRange;
        use std::net::IpAddr;

        let v6 = |x: u128| IpAddr::V6(Ipv6Addr::from(x));
        let base = 0x2001_0db8u128 << 96;
        // Unaligned, disjoint ranges with gaps, so the routes mix lengths.
        let ranges: Vec<AddressRange> = (0..64u128)
            .map(|i| AddressRange {
                start: v6(base + (i << 40) + i + 1),
                end: v6(base + (i << 40) + (1 << 32) + 3 * i),
                protocol: 0,
            })
            .collect();
        assert_eq!(assign::validate(&ranges), Ok(()));
        let routes = assign::build("2001:db8:1::/96".parse().unwrap(), &ranges).routes;
        assert!(routes.len() > 1000, "{} routes", routes.len());
        let scan = |a: Ipv6Addr| routes.iter().any(|r| r.contains(&a));
        for r in &routes {
            let (lo, hi) = (u128::from(r.network()), u128::from(r.broadcast()));
            for a in [
                lo.wrapping_sub(1),
                lo,
                lo + 1,
                hi - 1,
                hi,
                hi.wrapping_add(1),
            ] {
                let a = Ipv6Addr::from(a);
                assert_eq!(in_routes(&routes, a), scan(a), "{a}");
            }
        }
        assert!(!in_routes(&[], Ipv6Addr::UNSPECIFIED));
        let all: Vec<Ipv6Net> = vec!["::/0".parse().unwrap()];
        assert!(in_routes(&all, Ipv6Addr::UNSPECIFIED));
        assert!(in_routes(&all, Ipv6Addr::from(u128::MAX)));
    }

    // MASQUE-15 at unit level.
    #[test]
    fn drops_expiring_hop_limit() {
        for hop in [0, 1] {
            assert!(matches!(
                outbound(
                    &ipv6("2001:db8:1::1", "2001:db8:ff::9", 60, hop),
                    &net(),
                    1500
                ),
                Verdict::Drop(_)
            ));
        }
    }

    // MASQUE-16 at unit level.
    #[test]
    fn too_big_gets_packet_too_big() {
        let p = ipv6("2001:db8:1::1", "2001:db8:ff::9", 1400, 64);
        let Verdict::TooBig(ptb) = outbound(&p, &net(), 1300) else {
            panic!("not too big")
        };
        assert_eq!(ptb.len(), 1280);
        assert_eq!(ptb[6], ICMPV6);
        assert_eq!(&ptb[8..24], &p[24..40]);
        assert_eq!(&ptb[24..40], &p[8..24]);
        assert_eq!(ptb[40], PACKET_TOO_BIG);
        assert_eq!(
            u32::from_be_bytes([ptb[44], ptb[45], ptb[46], ptb[47]]),
            1280
        );
        assert_eq!(&ptb[48..], &p[..1280 - 48]);
        // A message carrying its correct checksum sums to zero.
        assert_eq!(icmpv6_checksum(&ptb[8..24], &ptb[24..40], &ptb[40..]), 0);
    }

    #[test]
    fn small_too_big_quotes_whole_packet() {
        let p = ipv6("2001:db8:1::1", "2001:db8:ff::9", 200, 64);
        let ptb = packet_too_big(&p);
        assert_eq!(ptb.len(), 40 + 8 + 200);
        assert_eq!(icmpv6_checksum(&ptb[8..24], &ptb[24..40], &ptb[40..]), 0);
    }
}
