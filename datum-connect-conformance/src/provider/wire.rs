// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The provider's side of the wire: capsules and varints, written apart from
//! the SDK's codec so the two check each other.

use std::net::Ipv6Addr;

use bytes::{BufMut, Bytes, BytesMut};
use ipnet::Ipv6Net;

pub(crate) const DATAGRAM: u64 = 0x00;
pub(crate) const ADDRESS_ASSIGN: u64 = 0x01;
pub(crate) const ROUTE_ADVERTISEMENT: u64 = 0x03;

pub(crate) fn put_varint(b: &mut BytesMut, v: u64) {
    if v < 1 << 6 {
        b.put_u8(v as u8);
    } else if v < 1 << 14 {
        b.put_u16(0x4000 | v as u16);
    } else if v < 1 << 30 {
        b.put_u32(0x8000_0000 | v as u32);
    } else {
        b.put_u64(0xc000_0000_0000_0000 | v);
    }
}

pub(crate) fn get_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    if b.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for x in &b[1..len] {
        v = (v << 8) | u64::from(*x);
    }
    Some((v, len))
}

/// Encodes one capsule.
pub fn capsule(typ: u64, value: &[u8]) -> Bytes {
    let mut b = BytesMut::new();
    put_varint(&mut b, typ);
    put_varint(&mut b, value.len() as u64);
    b.extend_from_slice(value);
    b.freeze()
}

/// The `SESSION_END` capsule type.
pub const SESSION_END: u64 = 0x6761_6c02;

/// A `SESSION_END` capsule with this value.
pub fn session_end_capsule(value: &[u8]) -> Bytes {
    capsule(SESSION_END, value)
}

/// An ADDRESS_ASSIGN capsule assigning `prefix`, or only an IPv4 address
/// when `prefix` is `None`.
pub fn address_assign(prefix: Option<Ipv6Net>) -> Bytes {
    let mut v = BytesMut::new();
    put_varint(&mut v, 0); // request ID
    match prefix {
        Some(p) => {
            v.put_u8(6);
            v.extend_from_slice(&p.network().octets());
            v.put_u8(p.prefix_len());
        }
        None => {
            v.put_u8(4);
            v.extend_from_slice(&[192, 0, 2, 1]);
            v.put_u8(32);
        }
    }
    capsule(ADDRESS_ASSIGN, &v)
}

/// A ROUTE_ADVERTISEMENT capsule with one range per prefix, any protocol,
/// in increasing order as RFC 9484, section 4.7.3 requires.
pub fn route_advertisement(routes: &[Ipv6Net]) -> Bytes {
    let mut routes = routes.to_vec();
    routes.sort_by_key(Ipv6Net::network);
    let mut v = BytesMut::new();
    for r in &routes {
        v.put_u8(6);
        v.extend_from_slice(&r.network().octets());
        v.extend_from_slice(&r.broadcast().octets());
        v.put_u8(0);
    }
    capsule(ROUTE_ADVERTISEMENT, &v)
}

/// A DATAGRAM capsule carrying `packet` on context ID 0.
pub(crate) fn datagram_capsule(packet: &[u8]) -> Bytes {
    let mut v = Vec::with_capacity(packet.len() + 1);
    v.push(0);
    v.extend_from_slice(packet);
    capsule(DATAGRAM, &v)
}

/// A QUIC variable-length integer.
pub fn varint(v: u64) -> Bytes {
    let mut b = BytesMut::new();
    put_varint(&mut b, v);
    b.freeze()
}

/// An HTTP/3 Datagram (RFC 9297): the quarter stream ID, then the payload,
/// which for CONNECT-IP starts with a context ID.
pub fn h3_datagram(quarter: u64, context: u64, payload: &[u8]) -> Bytes {
    let mut b = BytesMut::new();
    put_varint(&mut b, quarter);
    put_varint(&mut b, context);
    b.extend_from_slice(payload);
    b.freeze()
}

/// Splits a capsule stream.
#[derive(Default)]
pub(crate) struct Decoder(BytesMut);

impl Decoder {
    pub(crate) fn push(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }

    pub(crate) fn next(&mut self) -> Option<(u64, Bytes)> {
        let (typ, tn) = get_varint(&self.0)?;
        let (len, ln) = get_varint(&self.0[tn..])?;
        let total = tn + ln + len as usize;
        if self.0.len() < total {
            return None;
        }
        let c = self.0.split_to(total).freeze();
        Some((typ, c.slice(tn + ln..)))
    }
}

/// Builds an IPv6 UDP packet of `len` bytes, with the given hop limit.
pub fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, len: usize, hop_limit: u8) -> Vec<u8> {
    let len = len.max(48);
    let mut p = vec![0u8; len];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
    p[6] = 17;
    p[7] = hop_limit;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    p
}

/// The ICMPv6 checksum (RFC 4443, section 2.3) of the message in the IPv6
/// packet `packet`, computed over the pseudo-header and the message with
/// its checksum field taken as zero. `None` if `packet` is too short to
/// hold an ICMPv6 header.
pub fn icmpv6_checksum(packet: &[u8]) -> Option<u16> {
    let msg = packet.get(40..)?;
    if msg.len() < 4 {
        return None;
    }
    let mut data = Vec::with_capacity(40 + msg.len() + 1);
    data.extend_from_slice(&packet[8..40]); // source and destination
    data.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    data.extend_from_slice(&[0, 0, 0, 58]); // next header: ICMPv6
    data.extend_from_slice(msg);
    data[40 + 2] = 0;
    data[40 + 3] = 0;
    if data.len() % 2 == 1 {
        data.push(0);
    }
    let mut sum: u64 = 0;
    for i in (0..data.len()).step_by(2) {
        sum += u64::from(u16::from_be_bytes([data[i], data[i + 1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    Some(!(sum as u16))
}

/// Answers a packet with the same packet, source and destination swapped.
pub fn echo(packet: &[u8]) -> Vec<Vec<u8>> {
    if packet.len() < 40 {
        return Vec::new();
    }
    let mut p = packet.to_vec();
    let (src, dst) = (packet[8..24].to_vec(), packet[24..40].to_vec());
    p[8..24].copy_from_slice(&dst);
    p[24..40].copy_from_slice(&src);
    vec![p]
}
