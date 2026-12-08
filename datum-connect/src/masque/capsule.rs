// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The HTTP capsules CONNECT-IP uses (RFC 9297, RFC 9484), and QUIC
//! variable-length integers.
//!
//! Everything here parses data from the provider, so every length is checked
//! and nothing panics on malformed input.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::assign;

/// The DATAGRAM capsule (RFC 9297).
pub(crate) const DATAGRAM: u64 = 0x00;
/// The ADDRESS_ASSIGN capsule (RFC 9484).
pub(crate) const ADDRESS_ASSIGN: u64 = 0x01;
/// The ROUTE_ADVERTISEMENT capsule (RFC 9484).
pub(crate) const ROUTE_ADVERTISEMENT: u64 = 0x03;

/// The `SESSION_END` capsule: the provider says why it ends a session.
/// Datum's own capsule types are above `0x3fffffff`, so it travels as an
/// 8-byte varint.
pub(crate) const SESSION_END: u64 = 0x6761_6c02;

/// The reason in a `SESSION_END` capsule's value: its first varint. Bytes
/// after it are ignored, and an empty or truncated value gives no reason (0).
pub(crate) fn session_end_reason(value: &[u8]) -> u64 {
    get_varint(value).map_or(0, |(reason, _)| reason)
}

/// The longest capsule value accepted. A longer one is malformed.
pub(crate) const MAX_CAPSULE: u64 = 64 * 1024;

/// The largest value a QUIC variable-length integer holds.
const VARINT_MAX: u64 = (1 << 62) - 1;

/// A capsule or field that breaks the encoding rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Malformed(pub(crate) &'static str);

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "malformed capsule: {}", self.0)
    }
}

/// The encoded length of `v` as a varint.
pub(crate) fn varint_len(v: u64) -> usize {
    match v {
        0..=63 => 1,
        64..=16383 => 2,
        16384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// Appends `v` as a varint. Values above 2^62-1 are clamped; no caller
/// passes one.
pub(crate) fn put_varint(buf: &mut impl BufMut, v: u64) {
    let v = v.min(VARINT_MAX);
    match varint_len(v) {
        1 => buf.put_u8(v as u8),
        2 => buf.put_u16(0x4000 | v as u16),
        4 => buf.put_u32(0x8000_0000 | v as u32),
        _ => buf.put_u64(0xc000_0000_0000_0000 | v),
    }
}

/// Reads a varint from the front of `b`: the value and its length, or
/// `None` if `b` is too short.
pub(crate) fn get_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    if b.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for byte in &b[1..len] {
        v = (v << 8) | u64::from(*byte);
    }
    Some((v, len))
}

/// Reads a varint from `b` and advances it.
fn take_varint(b: &mut Bytes) -> Result<u64, Malformed> {
    let (v, n) = get_varint(b).ok_or(Malformed("truncated varint"))?;
    b.advance(n);
    Ok(v)
}

/// Splits a byte stream into capsules.
#[derive(Default)]
pub(crate) struct Decoder {
    buf: BytesMut,
}

impl Decoder {
    /// Adds bytes read from the stream.
    pub(crate) fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Returns the next whole capsule's type and value, `None` if more
    /// bytes are needed, or an error if the stream is malformed.
    pub(crate) fn next(&mut self) -> Result<Option<(u64, Bytes)>, Malformed> {
        let Some((typ, tn)) = get_varint(&self.buf) else {
            return Ok(None);
        };
        let Some((len, ln)) = get_varint(&self.buf[tn..]) else {
            return Ok(None);
        };
        if len > MAX_CAPSULE {
            return Err(Malformed("capsule too long"));
        }
        let total = tn + ln + len as usize;
        if self.buf.len() < total {
            return Ok(None);
        }
        let mut capsule = self.buf.split_to(total).freeze();
        capsule.advance(tn + ln);
        Ok(Some((typ, capsule)))
    }
}

/// Appends a DATAGRAM capsule carrying `packet` on context ID 0.
pub(crate) fn put_datagram_capsule(buf: &mut BytesMut, packet: &[u8]) {
    put_varint(buf, DATAGRAM);
    put_varint(buf, 1 + packet.len() as u64);
    buf.put_u8(0); // context ID 0
    buf.extend_from_slice(packet);
}

/// Splits an HTTP Datagram payload into its context ID and the rest.
pub(crate) fn split_context(mut payload: Bytes) -> Result<(u64, Bytes), Malformed> {
    let ctx = take_varint(&mut payload)?;
    Ok((ctx, payload))
}

/// One entry of an ADDRESS_ASSIGN capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AssignedAddress {
    pub(crate) addr: IpAddr,
    pub(crate) prefix_len: u8,
}

/// One entry of a ROUTE_ADVERTISEMENT capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AddressRange {
    pub(crate) start: IpAddr,
    pub(crate) end: IpAddr,
    pub(crate) protocol: u8,
}

fn take_addr(b: &mut Bytes) -> Result<IpAddr, Malformed> {
    if b.is_empty() {
        return Err(Malformed("truncated IP version"));
    }
    match b.get_u8() {
        4 => {
            if b.len() < 4 {
                return Err(Malformed("truncated IPv4 address"));
            }
            let mut a = [0u8; 4];
            b.copy_to_slice(&mut a);
            Ok(IpAddr::V4(Ipv4Addr::from(a)))
        }
        6 => {
            if b.len() < 16 {
                return Err(Malformed("truncated IPv6 address"));
            }
            let mut a = [0u8; 16];
            b.copy_to_slice(&mut a);
            Ok(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => Err(Malformed("unknown IP version")),
    }
}

fn take_u8(b: &mut Bytes, what: &'static str) -> Result<u8, Malformed> {
    if b.is_empty() {
        return Err(Malformed(what));
    }
    Ok(b.get_u8())
}

/// Parses an ADDRESS_ASSIGN capsule's value.
pub(crate) fn parse_address_assign(mut v: Bytes) -> Result<Vec<AssignedAddress>, Malformed> {
    let mut out = Vec::new();
    while !v.is_empty() {
        let _request_id = take_varint(&mut v)?;
        let addr = take_addr(&mut v)?;
        let prefix_len = take_u8(&mut v, "truncated prefix length")?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix_len > max {
            return Err(Malformed("prefix length too long"));
        }
        out.push(AssignedAddress { addr, prefix_len });
    }
    Ok(out)
}

/// Parses a ROUTE_ADVERTISEMENT capsule's value. Ranges that break the
/// rules of RFC 9484, section 4.7.3 (a start above the end, or ranges out
/// of order or overlapping), or whose IPv6 ranges split into more than
/// [`assign::MAX_ROUTES`] prefixes, make the capsule malformed. The
/// capsule limit bounds the number of ranges.
pub(crate) fn parse_route_advertisement(mut v: Bytes) -> Result<Vec<AddressRange>, Malformed> {
    let mut out = Vec::new();
    while !v.is_empty() {
        let start = take_addr(&mut v)?;
        // The end address carries no version byte of its own: it has the
        // start's version.
        let end = match start {
            IpAddr::V4(_) => {
                if v.len() < 4 {
                    return Err(Malformed("truncated IPv4 range end"));
                }
                let mut a = [0u8; 4];
                v.copy_to_slice(&mut a);
                IpAddr::V4(Ipv4Addr::from(a))
            }
            IpAddr::V6(_) => {
                if v.len() < 16 {
                    return Err(Malformed("truncated IPv6 range end"));
                }
                let mut a = [0u8; 16];
                v.copy_to_slice(&mut a);
                IpAddr::V6(Ipv6Addr::from(a))
            }
        };
        let protocol = take_u8(&mut v, "truncated IP protocol")?;
        out.push(AddressRange {
            start,
            end,
            protocol,
        });
    }
    assign::validate(&out)?;
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn capsule(typ: u64, value: &[u8]) -> Vec<u8> {
        let mut b = BytesMut::new();
        put_varint(&mut b, typ);
        put_varint(&mut b, value.len() as u64);
        b.extend_from_slice(value);
        b.to_vec()
    }

    pub(crate) fn assign_v6(addr: Ipv6Addr, len: u8) -> Vec<u8> {
        let mut v = vec![0u8, 6];
        v.extend_from_slice(&addr.octets());
        v.push(len);
        v
    }

    pub(crate) fn range_v6(start: Ipv6Addr, end: Ipv6Addr, proto: u8) -> Vec<u8> {
        let mut v = vec![6u8];
        v.extend_from_slice(&start.octets());
        v.extend_from_slice(&end.octets());
        v.push(proto);
        v
    }

    #[test]
    fn varint_round_trip() {
        for v in [
            0,
            1,
            63,
            64,
            16383,
            16384,
            1_073_741_823,
            1_073_741_824,
            VARINT_MAX,
        ] {
            let mut b = BytesMut::new();
            put_varint(&mut b, v);
            assert_eq!(b.len(), varint_len(v));
            assert_eq!(get_varint(&b), Some((v, b.len())));
            assert_eq!(get_varint(&b[..b.len() - 1]), None);
        }
    }

    #[test]
    fn decoder_splits_across_chunks() {
        let mut stream = capsule(
            ADDRESS_ASSIGN,
            &assign_v6("2001:db8::".parse().unwrap(), 96),
        );
        stream.extend(capsule(0x99, b"unknown"));
        let mut d = Decoder::default();
        let mut got = Vec::new();
        for byte in &stream {
            d.push(&[*byte]);
            while let Some(c) = d.next().unwrap() {
                got.push(c);
            }
        }
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, ADDRESS_ASSIGN);
        assert_eq!(got[1], (0x99, Bytes::from_static(b"unknown")));
    }

    // The contract's example: reason 1 is `c0 00 00 00 67 61 6c 02 01 01`.
    #[test]
    fn session_end_capsule_matches_the_contract_example() {
        let bytes = [0xc0, 0, 0, 0, 0x67, 0x61, 0x6c, 0x02, 0x01, 0x01];
        let mut d = Decoder::default();
        d.push(&bytes);
        let (typ, value) = d.next().unwrap().unwrap();
        assert_eq!(typ, SESSION_END);
        assert_eq!(session_end_reason(&value), 1);
        assert_eq!(capsule(SESSION_END, &[1]), bytes);
    }

    #[test]
    fn session_end_reason_ignores_trailing_bytes_and_empty_values() {
        assert_eq!(session_end_reason(&[]), 0);
        assert_eq!(session_end_reason(&[3]), 3);
        assert_eq!(session_end_reason(&[2, 9, 9, 9]), 2);
        // Any encoding of the reason: 3 as a two-byte varint.
        assert_eq!(session_end_reason(&[0x40, 3]), 3);
        // A truncated varint is no reason.
        assert_eq!(session_end_reason(&[0x40]), 0);
    }

    // Every encoding of a type and a length is accepted, minimal or not.
    #[test]
    fn decoder_accepts_every_varint_encoding() {
        let mut d = Decoder::default();
        // Type 0x41 in 4 bytes, length 2 in 2 bytes.
        d.push(&[0x80, 0, 0, 0x41, 0x40, 2, 7, 8]);
        assert_eq!(d.next().unwrap(), Some((0x41, Bytes::from_static(&[7, 8]))));
    }

    #[test]
    fn decoder_rejects_overlong() {
        let mut b = BytesMut::new();
        put_varint(&mut b, DATAGRAM);
        put_varint(&mut b, MAX_CAPSULE + 1);
        let mut d = Decoder::default();
        d.push(&b);
        assert!(d.next().is_err());
    }

    #[test]
    fn parses_address_assign() {
        let mut v = assign_v6("2001:db8:1::".parse().unwrap(), 96);
        v.extend_from_slice(&[1, 4, 192, 0, 2, 1, 32]);
        let got = parse_address_assign(Bytes::from(v)).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].prefix_len, 96);
        assert!(got[1].addr.is_ipv4());
    }

    #[test]
    fn rejects_bad_address_assign() {
        for bad in [
            vec![0u8],                  // no version
            vec![0, 6, 1, 2],           // short address
            vec![0, 5, 1, 2, 3, 4, 32], // unknown version
            vec![0, 4, 1, 2, 3, 4, 33], // prefix too long
            vec![0, 4, 1, 2, 3, 4],     // no prefix length
        ] {
            assert!(parse_address_assign(Bytes::from(bad)).is_err());
        }
    }

    #[test]
    fn parses_route_advertisement() {
        let v = range_v6(
            "2001:db8::".parse().unwrap(),
            "2001:db8::ff".parse().unwrap(),
            17,
        );
        let got = parse_route_advertisement(Bytes::from(v)).unwrap();
        assert_eq!(got[0].protocol, 17);
        assert!(parse_route_advertisement(Bytes::from_static(&[6, 0, 0])).is_err());
    }

    fn range_v4(start: [u8; 4], end: [u8; 4], proto: u8) -> Vec<u8> {
        let mut v = vec![4u8];
        v.extend_from_slice(&start);
        v.extend_from_slice(&end);
        v.push(proto);
        v
    }

    // RFC 9484, section 4.7.3: a start above the end, and ranges out of
    // order or overlapping, are malformed.
    #[test]
    fn route_advertisement_enforces_rfc_9484_ordering() {
        let a = |p| {
            range_v6(
                "2001:db8::".parse().unwrap(),
                "2001:db8::ff".parse().unwrap(),
                p,
            )
        };
        let b = |p| {
            range_v6(
                "2001:db8:1::".parse().unwrap(),
                "2001:db8:1::ff".parse().unwrap(),
                p,
            )
        };
        let v4 = range_v4([192, 0, 2, 0], [192, 0, 2, 255], 0);
        let parse = |parts: &[Vec<u8>]| parse_route_advertisement(Bytes::from(parts.concat()));

        assert_eq!(parse(&[]).unwrap().len(), 0);
        assert_eq!(parse(&[v4.clone(), a(0), b(0)]).unwrap().len(), 3);
        assert_eq!(parse(&[b(6), a(17)]).unwrap().len(), 2);

        for bad in [
            vec![b(0), a(0)],       // addresses out of order
            vec![a(0), a(0)],       // overlapping
            vec![a(17), b(6)],      // protocols out of order
            vec![a(0), v4.clone()], // IPv4 after IPv6
            vec![range_v6(
                "2001:db8::9".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
                0,
            )],
            vec![range_v4([192, 0, 2, 9], [192, 0, 2, 1], 0)],
        ] {
            let err = parse(&bad).unwrap_err();
            assert!(
                err.0.contains("out of order") || err.0.contains("ends before"),
                "{err}"
            );
        }
    }

    /// A range of one IPv6 address, every other address from 2001:db8::,
    /// so no two ranges touch.
    fn single_v6(i: u128) -> Vec<u8> {
        let ip = Ipv6Addr::from((0x2001_0db8u128 << 96) + 2 * i);
        range_v6(ip, ip, 0)
    }

    /// Reads one whole capsule from `wire`.
    fn decode(wire: &[u8]) -> Result<Option<(u64, Bytes)>, Malformed> {
        let mut d = Decoder::default();
        d.push(wire);
        d.next()
    }

    // The contract limits a capsule to 64 KiB and sets no limit on the
    // ranges in it. More than 256 ranges used to make the capsule
    // malformed, so a provider that sent them made the client reconnect
    // over and over.
    #[test]
    fn route_advertisement_ranges_fill_a_capsule() {
        let parse = |v: Vec<u8>| parse_route_advertisement(Bytes::from(v)).map(|r| r.len());

        assert_eq!(parse((0..257).flat_map(single_v6).collect()), Ok(257));

        // As many IPv6 ranges as fit in a capsule, through the decoder.
        let n = assign::MAX_V6_RANGES as u128;
        let full: Vec<u8> = (0..n).flat_map(single_v6).collect();
        assert!(full.len() as u64 <= MAX_CAPSULE);
        assert!(full.len() as u64 + 34 > MAX_CAPSULE);
        let (typ, value) = decode(&capsule(ROUTE_ADVERTISEMENT, &full))
            .unwrap()
            .unwrap();
        assert_eq!(typ, ROUTE_ADVERTISEMENT);
        assert_eq!(parse(value.to_vec()), Ok(assign::MAX_V6_RANGES));

        // And as many IPv4 ranges.
        let v4: Vec<u8> = (0..(MAX_CAPSULE / 10) as u32)
            .flat_map(|i| {
                let a = (0xc000_0000 + 2 * i).to_be_bytes();
                range_v4(a, a, 0)
            })
            .collect();
        assert!(v4.len() as u64 <= MAX_CAPSULE);
        assert_eq!(parse(v4), Ok((MAX_CAPSULE / 10) as usize));

        // One more IPv6 range makes the capsule too long.
        let over: Vec<u8> = (0..=n).flat_map(single_v6).collect();
        assert!(over.len() as u64 > MAX_CAPSULE);
        assert_eq!(
            decode(&capsule(ROUTE_ADVERTISEMENT, &over)),
            Err(Malformed("capsule too long"))
        );
    }

    #[test]
    fn route_advertisement_routes_are_capped() {
        // ::1 to ffff:…:fffe splits into 254 prefixes, the most one range
        // can. Each copy has its own protocol, so they are in order.
        let worst = |p| {
            range_v6(
                "::1".parse().unwrap(),
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe".parse().unwrap(),
                p,
            )
        };
        let copies = assign::MAX_ROUTES / 254;
        let rest = assign::MAX_ROUTES % 254;
        // Single addresses after the copies make up the rest.
        let advert = |singles: usize| -> Vec<u8> {
            let mut v: Vec<u8> = (0..copies as u8).flat_map(worst).collect();
            for i in 0..singles as u128 {
                let mut r = single_v6(i);
                *r.last_mut().unwrap() = copies as u8;
                v.extend(r);
            }
            v
        };
        let at = advert(rest);
        assert!(at.len() as u64 <= MAX_CAPSULE);
        assert_eq!(
            parse_route_advertisement(Bytes::from(at)).map(|r| r.len()),
            Ok(copies + rest)
        );
        assert_eq!(
            parse_route_advertisement(Bytes::from(advert(rest + 1))),
            Err(Malformed("address ranges split into too many routes"))
        );
    }

    #[test]
    fn datagram_capsule_and_context() {
        let mut b = BytesMut::new();
        put_datagram_capsule(&mut b, b"pkt");
        let mut d = Decoder::default();
        d.push(&b);
        let (typ, v) = d.next().unwrap().unwrap();
        assert_eq!(typ, DATAGRAM);
        assert_eq!(split_context(v).unwrap(), (0, Bytes::from_static(b"pkt")));
    }
}
