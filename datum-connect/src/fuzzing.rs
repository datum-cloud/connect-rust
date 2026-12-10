// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Entry points for the fuzz targets in `fuzz/`. Not part of the API: the
//! `fuzzing` feature exists only for them.
//!
//! Each entry point asserts what must hold for every input, so a fuzzer
//! finds wrong answers as well as panics. The tests below run the entry
//! points on stable over generated inputs, and keep the seed corpora in
//! `fuzz/seeds/` current.

use std::net::{IpAddr, Ipv6Addr};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};

use crate::credential::read_grant;
use crate::error::ErrorKind;
use crate::masque::{assign, capsule, packet, request};
use crate::network::{INNER_MTU, Network, Transport};

/// Feeds `data` to the capsule reader in chunks whose sizes come from the
/// data, and parses every capsule it yields the way a session does.
pub fn capsule_stream(data: &[u8]) {
    let Some((&split, data)) = data.split_first() else {
        return;
    };
    let step = usize::from(split).max(1);
    let mut dec = capsule::Decoder::default();
    for chunk in data.chunks(step) {
        dec.push(chunk);
        loop {
            match dec.next() {
                Ok(Some((typ, value))) => {
                    assert!(
                        value.len() as u64 <= capsule::MAX_CAPSULE,
                        "capsule of {} bytes is over the limit",
                        value.len()
                    );
                    parse(typ, value);
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
}

fn parse(typ: u64, value: Bytes) {
    match typ {
        capsule::DATAGRAM => {
            let len = value.len();
            if let Ok((_, rest)) = capsule::split_context(value) {
                assert!(rest.len() < len, "a context ID takes at least a byte");
            }
        }
        capsule::ADDRESS_ASSIGN => {
            let _ = capsule::parse_address_assign(value).map(|a| assign::first_v6_prefix(&a));
        }
        capsule::ROUTE_ADVERTISEMENT => {
            if let Ok(ranges) = capsule::parse_route_advertisement(value) {
                check_ranges(&ranges);
            }
        }
        _ => {}
    }
}

/// What every accepted ROUTE_ADVERTISEMENT satisfies: RFC 9484, section
/// 4.7.3, and the client's limits.
fn check_ranges(ranges: &[capsule::AddressRange]) {
    // A range takes at least 10 bytes, and a capsule at most MAX_CAPSULE.
    assert!(
        ranges.len() as u64 <= capsule::MAX_CAPSULE / 10,
        "{} ranges accepted",
        ranges.len()
    );
    assert_eq!(assign::validate(ranges), Ok(()), "accepted but not valid");
    for r in ranges {
        assert!(
            r.start <= r.end,
            "accepted a range that ends before it starts"
        );
        assert_eq!(
            r.start.is_ipv6(),
            r.end.is_ipv6(),
            "accepted a range that mixes IP versions"
        );
    }
    for w in ranges.windows(2) {
        let (a, b) = (&w[0], &w[1]);
        let key = |r: &capsule::AddressRange| (r.start.is_ipv6(), r.protocol);
        assert!(key(a) <= key(b), "accepted ranges out of order");
        if key(a) == key(b) {
            assert!(a.end < b.start, "accepted overlapping ranges");
        }
    }
}

/// Parses an ADDRESS_ASSIGN and a ROUTE_ADVERTISEMENT value, split where
/// the first byte says, and builds the network from them.
pub fn network(data: &[u8]) {
    let Some((&split, data)) = data.split_first() else {
        return;
    };
    let at = usize::from(split).min(data.len());
    let (a, r) = data.split_at(at);
    let Ok(assigned) = capsule::parse_address_assign(Bytes::copy_from_slice(a)) else {
        return;
    };
    let Ok(ranges) = capsule::parse_route_advertisement(Bytes::copy_from_slice(r)) else {
        return;
    };
    check_ranges(&ranges);
    let Some(prefix) = assign::first_v6_prefix(&assigned) else {
        return;
    };
    let n = assign::build(prefix, &ranges);
    assert_eq!(n.prefix, prefix);
    assert_eq!(n.mtu, INNER_MTU);
    assert!(
        n.prefix.contains(&n.address),
        "address outside the prefix: {n}"
    );
    assert!(
        n.routes.len() <= assign::MAX_ROUTES,
        "{} routes built",
        n.routes.len()
    );
    let v6: Vec<(Ipv6Addr, Ipv6Addr)> = ranges
        .iter()
        .filter_map(|x| match (x.start, x.end) {
            (IpAddr::V6(s), IpAddr::V6(e)) => Some((s, e)),
            _ => None,
        })
        .collect();
    assert_eq!(n.routes.is_empty(), v6.is_empty());
    // The routes cover the advertised ranges and nothing else.
    for route in &n.routes {
        assert_eq!(route.trunc(), *route, "route {route} has host bits set");
        let covered = v6
            .iter()
            .any(|(s, e)| *s <= route.network() && route.broadcast() <= *e);
        assert!(covered, "route {route} not covered by an advertised range");
    }
    for (s, e) in &v6 {
        for end in [s, e] {
            assert!(
                n.routes.iter().any(|r| r.contains(end)),
                "advertised address {end} has no route"
            );
        }
    }
    for w in n.routes.windows(2) {
        assert!(
            w[0].broadcast() < w[1].network(),
            "routes {} and {} overlap or are out of order",
            w[0],
            w[1]
        );
    }
}

/// The network [`packet_filter`] checks packets against.
fn filter_network() -> Network {
    Network {
        prefix: "2001:db8:1::/96".parse().expect("valid prefix"),
        address: "2001:db8:1::1".parse().expect("valid address"),
        routes: vec!["2001:db8:ff::/48".parse().expect("valid prefix")],
        mtu: INNER_MTU,
    }
}

/// The Internet checksum of `data` (RFC 1071), written apart from the
/// SDK's so the two check each other.
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u64 = 0;
    let mut i = 0;
    while i < data.len() {
        let hi = u64::from(data[i]);
        let lo = data.get(i + 1).copied().map_or(0, u64::from);
        sum += (hi << 8) | lo;
        i += 2;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Runs the outbound packet rules on `data`, with a fixed network and a
/// path size from the first two bytes, and checks the verdict against the
/// rules.
pub fn packet_filter(data: &[u8]) {
    let Some((head, pkt)) = data.split_first_chunk::<2>() else {
        return;
    };
    let max = usize::from(u16::from_be_bytes(*head));
    let net = filter_network();

    // The contract's rules, in order, restated for the check.
    let ipv6 = pkt.len() >= 40 && pkt[0] >> 4 == 6;
    let addr = |at: usize| {
        let mut a = [0u8; 16];
        a.copy_from_slice(&pkt[at..at + 16]);
        Ipv6Addr::from(a)
    };
    let allowed = ipv6
        && net.prefix.contains(&addr(8))
        && net.routes.iter().any(|r| r.contains(&addr(24)))
        && pkt[7] > 1;

    match packet::outbound(pkt, &net, max) {
        packet::Verdict::Drop(_) | packet::Verdict::OffRoute(_) => {
            assert!(!allowed, "dropped a packet the rules allow");
        }
        packet::Verdict::Send(out) => {
            assert!(allowed, "sent a packet the rules forbid");
            assert!(
                pkt.len() <= max,
                "sent {} bytes over a path of {max}",
                pkt.len()
            );
            assert_eq!(out.len(), pkt.len(), "sending changed the length");
            assert_eq!(out[7], pkt[7] - 1, "hop limit not decremented by one");
            assert!(out[7] >= 1, "sent with a hop limit of zero");
            assert_eq!(&out[..7], &pkt[..7], "sending changed the header");
            assert_eq!(&out[8..], &pkt[8..], "sending changed the packet");
        }
        packet::Verdict::TooBig(reply) => {
            assert!(allowed, "answered a packet the rules forbid");
            assert!(pkt.len() > max, "Packet Too Big for a packet that fits");
            // RFC 4443, section 3.2: as much of the packet as fits in the
            // minimum IPv6 MTU.
            let quote = pkt.len().min(usize::from(INNER_MTU) - 48);
            assert_eq!(reply.len(), 48 + quote, "wrong reply length");
            assert!(reply.len() <= usize::from(INNER_MTU));
            assert_eq!(reply[0] >> 4, 6, "reply is not IPv6");
            assert_eq!(
                usize::from(u16::from_be_bytes([reply[4], reply[5]])),
                reply.len() - 40,
                "wrong payload length"
            );
            assert_eq!(reply[6], 58, "reply is not ICMPv6");
            assert!(reply[7] >= 1, "reply has no hop limit");
            assert_eq!(
                &reply[8..24],
                &pkt[24..40],
                "reply not from the destination"
            );
            assert_eq!(&reply[24..40], &pkt[8..24], "reply not to the source");
            assert_eq!((reply[40], reply[41]), (2, 0), "not Packet Too Big, code 0");
            assert_eq!(
                u32::from_be_bytes([reply[44], reply[45], reply[46], reply[47]]),
                u32::from(INNER_MTU),
                "wrong MTU"
            );
            assert_eq!(&reply[48..], &pkt[..quote], "reply misquotes the packet");
            // A message that carries its correct checksum sums, with the
            // pseudo-header, to zero.
            let msg = &reply[40..];
            let mut sum = Vec::with_capacity(40 + msg.len());
            sum.extend_from_slice(&reply[8..40]);
            sum.extend_from_slice(&(msg.len() as u32).to_be_bytes());
            sum.extend_from_slice(&[0, 0, 0, 58]);
            sum.extend_from_slice(msg);
            assert_eq!(internet_checksum(&sum), 0, "wrong ICMPv6 checksum");
        }
    }
}

/// Maps a provider's refusal to an error: the first byte picks the status
/// and the transport, and each following line is one
/// `galactic-contract-versions` header value.
pub fn refusal(data: &[u8]) {
    const STATUSES: [u16; 8] = [400, 401, 403, 404, 421, 429, 500, 503];
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let code = STATUSES[usize::from(pick) % STATUSES.len()];
    let transport = if pick & 0x80 == 0 {
        Transport::H3
    } else {
        Transport::H2
    };
    let mut headers = HeaderMap::new();
    if !rest.is_empty() {
        for line in rest.split(|b| *b == b'\n') {
            if let Ok(v) = HeaderValue::from_bytes(line) {
                headers.append(request::CONTRACT_VERSIONS_HEADER, v);
            }
        }
    }
    let Ok(status) = StatusCode::from_u16(code) else {
        return;
    };
    let r = request::refusal(status, &headers, transport);
    let text = r.error.to_string();
    assert!(!text.is_empty());
    match (code, r.error.kind()) {
        (401 | 403, ErrorKind::CredentialRefused) => assert!(!r.try_other_transport),
        (400, ErrorKind::IncompatibleContract { supported }) => {
            assert!(!headers.is_empty(), "incompatible without the header");
            assert!(!r.try_other_transport);
            for v in supported {
                assert!(!v.is_empty(), "empty version listed");
                assert_eq!(v.trim(), v, "version {v:?} not trimmed");
                assert!(!v.contains(','), "version {v:?} not split");
            }
            // Every listed version comes from a header the provider sent.
            let sent: Vec<&str> = headers
                .get_all(request::CONTRACT_VERSIONS_HEADER)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            for v in supported {
                assert!(
                    sent.iter().any(|s| s.contains(v.as_str())),
                    "version {v:?} is in no header"
                );
            }
        }
        (400, ErrorKind::ProviderStatus { status }) => {
            assert!(headers.is_empty(), "the versions header was ignored");
            assert_eq!(*status, 400);
            assert!(!r.try_other_transport);
        }
        (404 | 421, ErrorKind::ProviderStatus { status }) => {
            assert_eq!(*status, code);
            assert!(!r.try_other_transport);
        }
        (429 | 500 | 503, ErrorKind::ProviderStatus { status }) => {
            assert_eq!(*status, code);
            assert!(r.try_other_transport);
        }
        (code, kind) => panic!("status {code} mapped to {kind:?}"),
    }
}

/// Reads `data` as a grant, as a grant file or variable is read.
pub fn grant(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(g) = read_grant(text) else {
        return;
    };
    let token = g.credential.expose();
    assert!(!token.is_empty(), "read an empty credential");
    assert_eq!(token.trim(), token, "credential not trimmed");
    assert!(g.vpc.as_deref() != Some(""), "an empty VPC is no VPC");
    if !text.trim().starts_with('{') {
        // Not a JSON object: the text is the credential.
        assert_eq!(token, text.trim());
        assert!(g.vpc.is_none(), "a bare credential names no VPC");
    }
}

/// Runs the fuzz entry points on stable, over pseudo-random inputs and
/// inputs built from valid ones, so they stay correct between fuzzing
/// runs, which need nightly. Also builds the seed corpora.
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::*;
    use crate::masque::capsule::tests::{assign_v6, capsule, range_v6};
    use crate::masque::packet::tests::ipv6;

    type Target = fn(&[u8]);

    const TARGETS: [(&str, Target); 5] = [
        ("capsules", capsule_stream),
        ("network", network),
        ("packet_filter", packet_filter),
        ("refusal", refusal),
        ("grant", grant),
    ];

    fn v6(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn range_v4(start: [u8; 4], end: [u8; 4], proto: u8) -> Vec<u8> {
        let mut v = vec![4u8];
        v.extend_from_slice(&start);
        v.extend_from_slice(&end);
        v.push(proto);
        v
    }

    fn assign_v4(addr: [u8; 4], len: u8) -> Vec<u8> {
        let mut v = vec![0u8, 4];
        v.extend_from_slice(&addr);
        v.push(len);
        v
    }

    /// A `packet_filter` input: the path size, then the packet.
    fn filtered(max: u16, packet: &[u8]) -> Vec<u8> {
        [&max.to_be_bytes()[..], packet].concat()
    }

    /// A `network` input: where the assignment ends, then both values.
    fn assigned(assign: &[u8], routes: &[u8]) -> Vec<u8> {
        [&[assign.len() as u8][..], assign, routes].concat()
    }

    /// A few small inputs per target, named, that reach past each target's
    /// first checks. `fuzz/seeds/<target>/<name>` holds each one.
    fn seeds() -> BTreeMap<&'static str, Vec<(&'static str, Vec<u8>)>> {
        let assign = assign_v6(v6("2001:db8:1::"), 96);
        let route = range_v6(
            v6("2001:db8:ff::"),
            v6("2001:db8:ff:ffff:ffff:ffff:ffff:ffff"),
            0,
        );
        // In the order RFC 9484, section 4.7.3 requires: IPv4 first, then
        // by IP protocol, then by address.
        let ordered = [
            range_v4([192, 0, 2, 0], [192, 0, 2, 255], 0),
            range_v6(v6("2001:db8:30::"), v6("2001:db8:30::2"), 0),
            route.clone(),
            range_v6(v6("2001:db8:20::"), v6("2001:db8:20::ffff"), 17),
        ]
        .concat();
        let misordered = [
            route.clone(),
            range_v6(v6("2001:db8:30::"), v6("2001:db8:30::2"), 0),
        ]
        .concat();
        let overlapping = [
            range_v6(v6("2001:db8:30::"), v6("2001:db8:30::5"), 0),
            range_v6(v6("2001:db8:30::3"), v6("2001:db8:30::9"), 0),
        ]
        .concat();
        // All of a /48 but its first and last address: 158 prefixes.
        let wide = range_v6(
            v6("2001:db8:40::1"),
            v6("2001:db8:40:ffff:ffff:ffff:ffff:fffe"),
            0,
        );
        let both_families = [assign_v4([192, 0, 2, 1], 32), assign.clone()].concat();
        let packet = ipv6("2001:db8:1::1", "2001:db8:ff::9", 60, 64);
        let datagram = [&[0u8][..], &packet[..]].concat();

        let stream = |step: u8, capsules: &[Vec<u8>]| [vec![step], capsules.concat()].concat();
        let mut out = BTreeMap::new();
        out.insert(
            "capsules",
            vec![
                (
                    "session_start",
                    stream(64, &[capsule(1, &assign), capsule(3, &route)]),
                ),
                (
                    "byte_at_a_time",
                    stream(1, &[capsule(1, &assign), capsule(3, &ordered)]),
                ),
                ("datagram", stream(7, &[capsule(0, &datagram)])),
                (
                    "unknown_then_routes",
                    stream(16, &[capsule(0x2a, b"unknown"), capsule(3, &ordered)]),
                ),
                ("both_families", stream(5, &[capsule(1, &both_families)])),
                ("routes_misordered", stream(32, &[capsule(3, &misordered)])),
                (
                    "routes_overlapping",
                    stream(32, &[capsule(3, &overlapping)]),
                ),
                (
                    "assign_bad_version",
                    stream(3, &[capsule(1, &[0, 7, 1, 2])]),
                ),
            ],
        );
        out.insert(
            "network",
            vec![
                ("one_route", assigned(&assign, &route)),
                ("no_routes", assigned(&assign, &[])),
                (
                    "single_address",
                    assigned(&assign_v6(v6("2001:db8:1::5"), 128), &route),
                ),
                ("ordered_ranges", assigned(&both_families, &ordered)),
                ("wide_range", assigned(&assign, &wide)),
                ("misordered", assigned(&assign, &misordered)),
            ],
        );
        out.insert(
            "packet_filter",
            vec![
                ("sent", filtered(1500, &packet)),
                (
                    "too_big",
                    filtered(1280, &ipv6("2001:db8:1::1", "2001:db8:ff::9", 1400, 64)),
                ),
                (
                    "too_big_small_path",
                    filtered(100, &ipv6("2001:db8:1::1", "2001:db8:ff::9", 101, 2)),
                ),
                (
                    "hop_limit_expiring",
                    filtered(1500, &ipv6("2001:db8:1::1", "2001:db8:ff::9", 60, 1)),
                ),
                (
                    "outside_prefix",
                    filtered(1500, &ipv6("2001:db8:2::1", "2001:db8:ff::9", 60, 64)),
                ),
                (
                    "outside_routes",
                    filtered(1500, &ipv6("2001:db8:1::1", "2001:db8:99::1", 60, 64)),
                ),
                ("ipv4", filtered(1500, &[0x45; 40])),
            ],
        );
        let refused = |pick: u8, lines: &str| [&[pick][..], lines.as_bytes()].concat();
        out.insert(
            "refusal",
            vec![
                ("incompatible", refused(0, "0.2, 0.3")),
                ("incompatible_two_headers", refused(0x80, "0.2\n1.0 ,, 1.1")),
                ("bad_request", vec![0]),
                ("unauthorized", vec![1]),
                ("forbidden_h2", vec![0x82]),
                ("misdirected", vec![4]),
                ("unavailable", refused(7, "0.1")),
            ],
        );
        let text = |s: &str| s.as_bytes().to_vec();
        out.insert(
            "grant",
            vec![
                (
                    "grant",
                    text(r#"{"credential":"seed-token","vpc":"ns/vpc"}"#),
                ),
                ("no_vpc", text("{\"credential\":\"seed-token\"}\n")),
                (
                    "other_fields",
                    text(r#"{"version":1,"vpc":"","credential":" seed-token ","expires":null}"#),
                ),
                ("bare", text("seed-token\n")),
                ("no_credential", text(r#"{"vpc":"ns/vpc"}"#)),
                ("cut_short", text(r#"{"credential":"seed-to"#)),
            ],
        );
        out
    }

    fn generated() -> Vec<Vec<u8>> {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let bases: Vec<Vec<u8>> = seeds().into_values().flatten().map(|(_, v)| v).collect();
        let mut out = Vec::new();
        for i in 0..6000 {
            let len = (next() % 300) as usize;
            let mut v: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if i % 3 != 0 {
                // A valid input with a few bytes changed, and sometimes
                // random bytes after it.
                let mut base = bases[(next() % bases.len() as u64) as usize].clone();
                for _ in 0..next() % 4 {
                    let at = (next() % base.len() as u64) as usize;
                    base[at] = base[at].wrapping_add(next() as u8);
                }
                if i % 3 == 1 {
                    v.clear();
                }
                v = [base, v].concat();
            }
            out.push(v);
        }
        out
    }

    #[test]
    fn entry_points_hold_on_generated_inputs() {
        for input in generated() {
            for (_, target) in TARGETS {
                target(&input);
            }
        }
    }

    // The checks are worth nothing if no input reaches them: the seeds
    // must get the verdicts their names say.
    #[test]
    fn seeds_reach_what_they_are_for() {
        let seeds = seeds();
        let get = |target: &str, name: &str| {
            seeds[target]
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        let verdict = |name: &str| {
            let input = get("packet_filter", name);
            let max = usize::from(u16::from_be_bytes([input[0], input[1]]));
            packet::outbound(&input[2..], &filter_network(), max)
        };
        assert!(matches!(verdict("sent"), packet::Verdict::Send(_)));
        for name in ["too_big", "too_big_small_path"] {
            assert!(
                matches!(verdict(name), packet::Verdict::TooBig(_)),
                "{name}"
            );
        }
        for name in ["hop_limit_expiring", "outside_prefix", "ipv4"] {
            assert!(matches!(verdict(name), packet::Verdict::Drop(_)), "{name}");
        }
        assert!(matches!(
            verdict("outside_routes"),
            packet::Verdict::OffRoute(_)
        ));

        let routes = |name: &str| {
            let input = get("network", name);
            let at = usize::from(input[0]) + 1;
            capsule::parse_route_advertisement(Bytes::copy_from_slice(&input[at..]))
        };
        assert_eq!(routes("ordered_ranges").unwrap().len(), 4);
        assert_eq!(routes("wide_range").unwrap().len(), 1);
        assert!(routes("misordered").is_err());

        assert!(read_grant(std::str::from_utf8(&get("grant", "grant")).unwrap()).is_ok());
        assert!(read_grant(std::str::from_utf8(&get("grant", "bare")).unwrap()).is_ok());
        assert!(read_grant(std::str::from_utf8(&get("grant", "cut_short")).unwrap()).is_err());

        for (target, list) in &seeds {
            assert!(TARGETS.iter().any(|(t, _)| t == target), "{target}");
            for (name, input) in list {
                assert!(input.len() <= 2048, "{target}/{name} is not small");
            }
        }
    }

    fn seeds_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fuzz/seeds")
    }

    /// The seed corpora in `fuzz/seeds/` are what [`seeds`] builds, one
    /// directory per fuzz target. To write them again after changing
    /// [`seeds`]:
    ///
    /// ```sh
    /// DATUM_CONNECT_WRITE_FUZZ_SEEDS=1 cargo test -p datum-connect --features fuzzing seed_corpora
    /// ```
    #[test]
    fn seed_corpora_are_current() {
        let dir = seeds_dir();
        let write = std::env::var_os("DATUM_CONNECT_WRITE_FUZZ_SEEDS").is_some();
        if !write && !dir.exists() {
            // The crate was built outside the repository, as a published
            // package is.
            return;
        }
        let seeds = seeds();
        for (target, run) in TARGETS {
            let target_dir = dir.join(target);
            let want = &seeds[target];
            if write {
                let _ = std::fs::remove_dir_all(&target_dir);
                std::fs::create_dir_all(&target_dir).unwrap();
                for (name, input) in want {
                    std::fs::write(target_dir.join(name), input).unwrap();
                }
            }
            let mut have: Vec<String> = std::fs::read_dir(&target_dir)
                .unwrap_or_else(|e| panic!("{}: {e}", target_dir.display()))
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            have.sort();
            let mut names: Vec<&str> = want.iter().map(|(n, _)| *n).collect();
            names.sort_unstable();
            assert_eq!(have, names, "fuzz/seeds/{target} is out of date");
            for (name, input) in want {
                let on_disk = std::fs::read(target_dir.join(name)).unwrap();
                assert_eq!(&on_disk, input, "fuzz/seeds/{target}/{name} is out of date");
                run(&on_disk);
            }
        }
        let mut dirs: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        dirs.sort();
        let mut targets: Vec<&str> = TARGETS.iter().map(|(t, _)| *t).collect();
        targets.sort_unstable();
        assert_eq!(dirs, targets, "fuzz/seeds has a directory for no target");
    }
}
