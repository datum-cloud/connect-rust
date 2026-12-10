// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Contract scenarios MASQUE-01 to MASQUE-27: the MASQUE tunnel over both
//! transports, against the test provider.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use common::*;
use datum_connect::credential::{BearerToken, Callback, Static};
use datum_connect::masque::{self, HttpMode};
use datum_connect::{Backoff, Client, Config, ErrorKind, Event, State, Transport};
use datum_connect_conformance::provider::SESSION_END_NEWER_SESSION;
use datum_connect_conformance::provider::wire;
use datum_connect_conformance::{H3Mode, ProviderOptions, TestProvider};
use ipnet::Ipv6Net;
use std::net::Ipv6Addr;

const BOTH: [HttpMode; 2] = [HttpMode::H3, HttpMode::H2];

fn net(s: &str) -> Ipv6Net {
    s.parse().unwrap()
}

fn transports(p: &TestProvider) -> Vec<Transport> {
    p.requests().iter().map(|r| r.transport).collect()
}

/// A client on HTTP/2 after HTTP/3 was refused with 503, its fallback event,
/// and the provider, now serving HTTP/3 as `then`.
async fn on_fallback(cfg: impl FnOnce(&mut masque::Config), then: H3Mode) -> (Harness, Event) {
    let p = provider().await;
    p.set_h3(H3Mode::Refuse(503));
    let mut c = masque_config(&p, HttpMode::Auto);
    cfg(&mut c);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with(p, c, cred);
    let e = h.wait(State::Fallback).await;
    h.provider.set_h3(then);
    (h, e)
}

/// Collects events for `d`.
async fn events_for(h: &mut Harness, d: Duration) -> Vec<Event> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + d;
    while let Ok(Some(e)) = tokio::time::timeout_at(deadline, h.events.recv()).await {
        out.push(e);
    }
    out
}

#[tokio::test]
async fn masque_01_config_without_authority_or_vpc_rejected() {
    for (authority, vpc) in [("", "ns/vpc"), ("example.com", ""), ("", "")] {
        let err = Client::new(
            Config::new(
                masque::Config::new(authority, vpc),
                Arc::new(Static::new("t").unwrap()),
            )
            .with_backoff(backoff()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), &ErrorKind::InvalidConfig);
    }
}

async fn forwards_both_ways(mode: HttpMode, transport: Transport) {
    let mut h = Harness::new(mode).await;
    let up = h.wait(State::Up).await;
    assert_eq!(up.path.unwrap().transport, transport);
    let n = up.network.unwrap();
    assert_eq!(n.prefix, net(PREFIX));
    assert_eq!(n.address, SRC);
    let sent = h.send(DST, 300, 64).await;
    let got = h.recv().await;
    assert_eq!(got.len(), 300);
    assert_eq!(&got[8..24], &sent[24..40]);
    assert_eq!(&got[24..40], &sent[8..24]);
    // The provider sends without being asked.
    assert!(h.provider.inject(wire::ipv6_packet(DST, SRC, 120, 30)));
    assert_eq!(h.recv().await.len(), 120);
    assert_eq!(h.provider.admitted(), vec![transport]);
    h.stop().await;
}

#[tokio::test]
async fn masque_02_assigned_and_forwards_over_h3() {
    forwards_both_ways(HttpMode::H3, Transport::H3).await;
}

#[tokio::test]
async fn masque_03_assigned_and_forwards_over_h2() {
    forwards_both_ways(HttpMode::H2, Transport::H2).await;
}

// Not a contract scenario. The provider accepts only X25519MLKEM768, so the
// tunnel comes up only if the client offers post-quantum key exchange.
#[tokio::test]
async fn post_quantum_key_exchange_on_both_transports() {
    for (mode, transport) in [(HttpMode::H3, Transport::H3), (HttpMode::H2, Transport::H2)] {
        let p = TestProvider::start(ProviderOptions {
            post_quantum_only: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let cfg = masque_config(&p, mode);
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with(p, cfg, cred);
        let up = h.wait(State::Up).await;
        assert_eq!(up.path.unwrap().transport, transport);
        assert_eq!(h.provider.admitted(), vec![transport]);
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_04_refusals_map_to_errors() {
    // (status, contract header, expected kind, transports tried)
    let cases: Vec<(u16, bool, ErrorKind, Vec<Transport>)> = vec![
        (401, false, ErrorKind::Revoked, vec![Transport::H3]),
        (403, false, ErrorKind::Revoked, vec![Transport::H3]),
        (
            400,
            true,
            ErrorKind::IncompatibleContract {
                supported: vec!["0.1".into()],
            },
            vec![Transport::H3],
        ),
        (
            400,
            false,
            ErrorKind::ProviderStatus { status: 400 },
            vec![Transport::H3],
        ),
        (
            404,
            false,
            ErrorKind::ProviderStatus { status: 404 },
            vec![Transport::H3],
        ),
        (
            421,
            false,
            ErrorKind::ProviderStatus { status: 421 },
            vec![Transport::H3],
        ),
        (
            500,
            false,
            ErrorKind::ProviderStatus { status: 500 },
            vec![Transport::H3, Transport::H2],
        ),
    ];
    for (status, contract, kind, tried) in cases {
        let p = provider().await;
        let headers = if contract {
            vec![("galactic-contract-versions".into(), "0.1".into())]
        } else {
            vec![]
        };
        p.refuse(Some((status, headers)));
        let cfg = masque_config(&p, HttpMode::Auto);
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with(p, cfg, cred);
        let mut err = None;
        while err.is_none() {
            let e = h.next_event().await;
            if matches!(e.state, State::Down | State::Revoked | State::Incompatible) {
                err = e.error;
            }
        }
        let err = err.unwrap();
        assert_eq!(err.kind(), &kind, "status {status}: {err}");
        assert_eq!(transports(&h.provider), tried, "status {status}");
        h.client.stop();
        let _ = h.result().await;
    }
}

#[tokio::test]
async fn masque_05_h3_unanswered_or_503_falls_back() {
    for mode in [H3Mode::Unanswered, H3Mode::Refuse(503)] {
        let p = provider().await;
        p.set_h3(mode);
        let cfg = masque_config(&p, HttpMode::Auto);
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with(p, cfg, cred);
        let e = h.wait(State::Fallback).await;
        let path = e.path.unwrap();
        assert_eq!((path.transport, path.fallback), (Transport::H2, true));
        assert!(e.network.is_some());
        let sent = h.send(DST, 100, 64).await;
        assert_eq!(&h.recv().await[8..24], &sent[24..40]);
        assert_eq!(h.provider.admitted(), vec![Transport::H2]);
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_06_reconnect_while_skipping_h3_goes_to_h2() {
    let (mut h, _) = on_fallback(
        |c| c.h3_retry = Some(Duration::from_secs(10)),
        H3Mode::Refuse(503),
    )
    .await;
    assert_eq!(transports(&h.provider), vec![Transport::H3, Transport::H2]);
    h.provider.end_session();
    h.wait(State::Down).await;
    h.wait(State::Fallback).await;
    assert_eq!(
        transports(&h.provider),
        vec![Transport::H3, Transport::H2, Transport::H2]
    );
    h.stop().await;
}

#[tokio::test]
async fn masque_06_network_change_ends_the_h3_skip() {
    let (mut h, _) = on_fallback(
        |c| c.h3_retry = Some(Duration::from_secs(10)),
        H3Mode::Refuse(503),
    )
    .await;
    assert_eq!(transports(&h.provider), vec![Transport::H3, Transport::H2]);
    // HTTP/3 is being skipped for 10s, but the host's network changed: it
    // gets another try.
    h.client.network_changed();
    h.wait(State::Down).await;
    h.wait(State::Fallback).await;
    assert_eq!(
        transports(&h.provider),
        vec![Transport::H3, Transport::H2, Transport::H3, Transport::H2]
    );
    h.stop().await;
}

#[tokio::test]
async fn masque_07_moves_back_to_h3_and_keeps_address() {
    // Expire the HTTP/3 skip window before the HTTP/2 handshake finishes.
    let (mut h, fb) = on_fallback(
        |cfg| cfg.h3_retry = Some(Duration::from_nanos(1)),
        H3Mode::Normal,
    )
    .await;
    let up = h.wait(State::Up).await;
    assert_eq!(up.path.unwrap().transport, Transport::H3);
    assert!(!up.path.unwrap().fallback);
    assert_eq!(up.network.unwrap().address, fb.network.unwrap().address);
    assert_eq!(h.provider.admitted(), vec![Transport::H2, Transport::H3]);
    assert_eq!(h.client.stats().reconnects, 0);
    let sent = h.send(DST, 100, 64).await;
    assert_eq!(&h.recv().await[8..24], &sent[24..40]);
    h.stop().await;
}

#[tokio::test]
async fn masque_08_failed_move_keeps_h2_and_waits_longer() {
    let (mut h, _) = on_fallback(|_| {}, H3Mode::Refuse(503)).await;
    let p = &h.provider;
    until("three moves back", || {
        transports(p)
            .iter()
            .filter(|t| **t == Transport::H3)
            .count()
            >= 4
    })
    .await;
    let h3: Vec<Instant> = p
        .requests()
        .iter()
        .filter(|r| r.transport == Transport::H3)
        .map(|r| r.at)
        .collect();
    // After the initial try, waits of 500ms, then 1s, then 2s. Each wait
    // is a floor on its gap, and a wait that didn't grow would leave the
    // gaps equal: half the growth tells the two apart with room for a slow
    // run.
    let gaps: Vec<Duration> = h3.windows(2).map(|w| w[1] - w[0]).collect();
    for (g, w) in gaps.iter().zip([500, 1000, 2000]) {
        assert!(g.as_millis() >= w, "{gaps:?}");
    }
    assert!(gaps[1] > gaps[0] + Duration::from_millis(250), "{gaps:?}");
    assert!(gaps[2] > gaps[1] + Duration::from_millis(500), "{gaps:?}");
    // The HTTP/2 session stayed.
    assert_eq!(h.provider.admitted(), vec![Transport::H2]);
    assert_eq!(h.client.state(), State::Fallback);
    let evs = events_for(&mut h, Duration::from_millis(100)).await;
    assert!(evs.iter().all(|e| e.state == State::Fallback));
    h.stop().await;
}

#[tokio::test]
async fn masque_09_no_move_back_when_fixed_or_off() {
    // Fixed HTTP/2: never HTTP/3.
    let mut h = Harness::new(HttpMode::H2).await;
    h.wait(State::Up).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(transports(&h.provider), vec![Transport::H2]);
    h.stop().await;
    // Auto with moving back off.
    let (h, _) = on_fallback(|c| c.h3_retry = None, H3Mode::Normal).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(transports(&h.provider), vec![Transport::H3, Transport::H2]);
    assert_eq!(h.client.state(), State::Fallback);
    h.stop().await;
}

#[tokio::test]
async fn masque_10_move_back_refusing_credential_reconnects_with_fresh_one() {
    let p = provider().await;
    p.set_h3(H3Mode::Refuse(503));
    let calls = Arc::new(AtomicU32::new(0));
    let c = calls.clone();
    let old = p.token();
    let source = Arc::new(Callback::new(move || {
        let i = c.fetch_add(1, Ordering::SeqCst);
        let t = if i == 0 {
            old.clone()
        } else {
            "fresh-token".into()
        };
        async move { BearerToken::new(t) }
    }));
    let cfg = masque_config(&p, HttpMode::Auto);
    let mut h = Harness::with(p, cfg, source);
    h.wait(State::Fallback).await;
    h.provider.rotate_token("fresh-token");
    h.provider.set_h3(H3Mode::Normal);
    let d = h.wait(State::Down).await;
    assert_eq!(d.error.unwrap().kind(), &ErrorKind::CredentialRefused);
    let up = h.wait(State::Up).await;
    assert_eq!(up.path.unwrap().transport, Transport::H3);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let r = h.provider.requests();
    let statuses: Vec<_> = r.iter().map(|r| (r.transport, r.status)).collect();
    assert_eq!(
        statuses,
        vec![
            (Transport::H3, 503),
            (Transport::H2, 200),
            (Transport::H3, 403),
            (Transport::H3, 200),
        ]
    );
    h.stop().await;
}

#[tokio::test]
async fn masque_11_provider_ending_h2_on_successful_move_loses_nothing() {
    let (mut h, _) = on_fallback(|_| {}, H3Mode::Normal).await;
    h.wait(State::Up).await;
    // The provider allows one session: admitting HTTP/3 ended HTTP/2.
    assert_eq!(h.provider.admitted(), vec![Transport::H2, Transport::H3]);
    assert!(h.provider.has_session());
    let evs = events_for(&mut h, Duration::from_millis(1500)).await;
    assert!(
        evs.iter().all(|e| e.state == State::Up),
        "{:?}",
        evs.iter().map(|e| e.state).collect::<Vec<_>>()
    );
    assert_eq!(h.client.stats().reconnects, 0);
    h.stop().await;
}

#[tokio::test]
async fn masque_12_provider_ending_h2_when_move_fails_reconnects() {
    let (mut h, _) = on_fallback(|_| {}, H3Mode::Unanswered).await;
    // The move starts after h3_retry and hangs on the unanswered UDP.
    tokio::time::sleep(Duration::from_millis(700)).await;
    // As the provider does when it admits a new session of the same client.
    h.provider.end_session_with(SESSION_END_NEWER_SESSION);
    let d = h.wait(State::Down).await;
    let err = d.error.unwrap().to_string();
    assert!(err.contains("moving back"), "{err}");
    h.wait(State::Fallback).await;
    h.stop().await;
}

#[tokio::test]
async fn masque_13_provider_ending_session_reconnects() {
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        assert!(h.provider.end_session());
        let d = h.wait(State::Down).await;
        assert!(d.error.is_some());
        h.wait(State::Up).await;
        assert_eq!(h.provider.admitted().len(), 2);
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_14_idle_session_stays_and_silent_provider_ends_it() {
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        // Idle past the 2s silence limit: keep-alives hold it up.
        let evs = events_for(&mut h, Duration::from_secs(3)).await;
        assert!(
            evs.is_empty(),
            "{mode:?}: {:?}",
            evs.iter().map(|e| e.state).collect::<Vec<_>>()
        );
        h.provider.set_silent(true);
        let t = Instant::now();
        h.wait(State::Down).await;
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "{mode:?}: {:?}",
            t.elapsed()
        );
        h.provider.set_silent(false);
        h.wait(State::Up).await;
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_15_hop_limit_decremented_and_expiring_dropped() {
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        h.send(DST, 100, 64).await;
        h.recv().await;
        assert_eq!(h.provider.received()[0][7], 63);
        h.send(DST, 100, 1).await;
        until("dropped", || h.client.stats().dropped == 1).await;
        assert!(h.quiet_for(Duration::from_millis(200)).await);
        assert_eq!(h.provider.received().len(), 1);
        assert_eq!(h.client.state(), State::Up);
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_16_too_big_answered_with_packet_too_big() {
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        // The contract's inner MTU always fits.
        h.send(DST, 1280, 64).await;
        assert_eq!(h.recv().await.len(), 1280, "{mode:?}");
        let sent = h.send(DST, 1600, 64).await;
        let ptb = h.recv().await;
        // As large as the minimum MTU allows (RFC 4443, section 3.2).
        assert_eq!(ptb.len(), 1280, "{mode:?}");
        assert_eq!(ptb[0] >> 4, 6, "{mode:?}: IPv6");
        let payload = u16::from_be_bytes(ptb[4..6].try_into().unwrap());
        assert_eq!(usize::from(payload), ptb.len() - 40, "{mode:?}");
        assert_eq!(ptb[6], 58, "{mode:?}: ICMPv6");
        // From the address the packet was for, back to its sender.
        assert_eq!(&ptb[8..24], &sent[24..40], "{mode:?}: source");
        assert_eq!(&ptb[24..40], &sent[8..24], "{mode:?}: destination");
        assert_eq!((ptb[40], ptb[41]), (2, 0), "Packet Too Big, code 0");
        let checksum = u16::from_be_bytes(ptb[42..44].try_into().unwrap());
        assert_eq!(Some(checksum), wire::icmpv6_checksum(&ptb), "{mode:?}");
        assert_eq!(u32::from_be_bytes(ptb[44..48].try_into().unwrap()), 1280);
        // It quotes the packet as it was sent.
        assert_eq!(&ptb[48..], &sent[..1280 - 48], "{mode:?}");
        assert_eq!(h.provider.received().len(), 1);
        assert_eq!(h.client.state(), State::Up);
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_17_outside_prefix_dropped_and_counted() {
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        let p = wire::ipv6_packet("2001:db8:2::1".parse().unwrap(), DST, 100, 64);
        h.tx.send(p).await.unwrap();
        until("dropped", || h.client.stats().dropped == 1).await;
        h.send(DST, 100, 64).await;
        h.recv().await;
        assert_eq!(h.provider.received().len(), 1);
        assert_eq!(h.client.state(), State::Up);
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_26_received_packets_outside_the_prefix_are_dropped_and_counted() {
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        // A packet from the provider to an address outside the assigned
        // prefix, then one to the client's own address.
        assert!(h.provider.inject(wire::ipv6_packet(DST, OUTSIDE, 100, 64)));
        assert!(h.provider.inject(wire::ipv6_packet(DST, SRC, 100, 64)));
        let got = h.recv().await;
        assert_eq!(
            &got[24..40],
            &SRC.octets(),
            "{mode:?}: only the inside packet arrives"
        );
        assert!(h.quiet_for(Duration::from_millis(200)).await, "{mode:?}");
        let stats = h.client.stats();
        assert_eq!((stats.dropped, stats.packets_in), (1, 1), "{mode:?}");
        assert_eq!(h.client.state(), State::Up);
        h.stop().await;
    }
}

/// Each HTTP setting, and the transport its sessions use: automatic mode
/// starts on HTTP/3 and falls back only when HTTP/3 fails.
const MODES: [(HttpMode, Transport); 3] = [
    (HttpMode::H3, Transport::H3),
    (HttpMode::H2, Transport::H2),
    (HttpMode::Auto, Transport::H3),
];

#[tokio::test]
async fn masque_27_no_assignment_reports_down_and_retries_with_backoff() {
    for (mode, transport) in MODES {
        let p = provider().await;
        p.set_opening(false, false);
        let cfg = masque_config(&p, mode).with_test_timers(
            Duration::from_millis(500),
            Duration::from_secs(2),
            Duration::from_millis(300),
            Duration::from_millis(200),
            Duration::from_secs(1),
        );
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with_backoff(
            p,
            cfg,
            cred,
            Backoff::new(Duration::from_millis(400), Duration::from_millis(400)),
        );
        let d = h.wait(State::Down).await;
        let down = Instant::now();
        assert_eq!(
            d.error.unwrap().kind(),
            &ErrorKind::NoAssignment,
            "{mode:?}"
        );
        // It retries, after the backoff, on the same path: a session that
        // was admitted but assigned nothing never falls back to HTTP/2.
        let p = &h.provider;
        until("a retry", || p.requests().len() >= 2).await;
        let r = h.provider.requests();
        assert_eq!(
            (r[0].transport, r[1].transport),
            (transport, transport),
            "{mode:?}"
        );
        assert!(r[1].at >= down + Duration::from_millis(350), "{mode:?}");
        h.provider.set_opening(true, true);
        let up = h.wait(State::Up).await;
        assert_eq!(up.path.unwrap().transport, transport, "{mode:?}");
        assert!(
            h.provider.admitted().iter().all(|t| *t == transport),
            "{mode:?}: {:?}",
            h.provider.admitted()
        );
        h.stop().await;
    }
}

// A move whose new session assigns nothing fails, and the old session,
// still up, carries on.
#[tokio::test]
async fn masque_27_a_move_without_an_assignment_keeps_the_old_session() {
    let (mut h, fb) = on_fallback(|_| {}, H3Mode::Normal).await;
    // HTTP/3 sessions from now on assign nothing, and admitting one leaves
    // the HTTP/2 session up.
    h.provider.set_opening(false, false);
    h.provider.set_keep_previous(true);
    let p = &h.provider;
    until("a move back", || transports(p).contains(&Transport::H3)).await;
    // The assignment wait is 1s, and the next move comes at least 1s after
    // the first one fails.
    let evs = events_for(&mut h, Duration::from_millis(1200)).await;
    // Refuse later moves, so none can take the open session from HTTP/2.
    h.provider.set_h3(H3Mode::Refuse(503));
    assert!(
        evs.iter().all(|e| e.state == State::Fallback),
        "{:?}",
        evs.iter().map(|e| e.state).collect::<Vec<_>>()
    );
    assert_eq!(h.client.state(), State::Fallback);
    assert_eq!(h.client.stats().reconnects, 0);
    assert_eq!(h.provider.admitted()[..2], [Transport::H2, Transport::H3]);
    // The HTTP/2 session still forwards both ways, on the same network.
    assert_eq!(h.client.network(), fb.network);
    let sent = h.send(DST, 100, 64).await;
    assert_eq!(&h.recv().await[8..24], &sent[24..40]);
    h.stop().await;
}

#[tokio::test]
async fn masque_18_malformed_capsule_ends_session() {
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        // An unknown capsule type is ignored: the route update behind it on
        // the same stream arrives, on the same session.
        h.provider
            .send_raw_capsule(wire::capsule(0x2a, b"whatever"));
        h.provider.advertise(vec![net(ROUTE), net(ROUTE_2)]);
        let e = h.wait(State::Up).await;
        assert_eq!(
            e.network.unwrap().routes,
            vec![net(ROUTE_2), net(ROUTE)],
            "{mode:?}"
        );
        assert_eq!(h.provider.admitted().len(), 1, "{mode:?}");
        assert_eq!(h.client.stats().reconnects, 0, "{mode:?}");
        // An address assignment with IP version 7 is malformed.
        h.provider
            .send_raw_capsule(wire::capsule(wire_types::ADDRESS_ASSIGN, &[0, 7, 1, 2]));
        let d = h.wait(State::Down).await;
        let err = d.error.unwrap().to_string();
        assert!(err.contains("malformed"), "{mode:?}: {err}");
        h.wait(State::Up).await;
        assert_eq!(h.provider.admitted().len(), 2, "{mode:?}");
        h.stop().await;
    }
}

mod wire_types {
    pub(crate) const ADDRESS_ASSIGN: u64 = 0x01;
    pub(crate) const ROUTE_ADVERTISEMENT: u64 = 0x03;
}

/// A ROUTE_ADVERTISEMENT with one IPv4 range, then the IPv6 ranges in the
/// order given, all for one IP protocol.
fn ranges_capsule(ranges: &[(&str, &str)]) -> bytes::Bytes {
    let ranges: Vec<(Ipv6Addr, Ipv6Addr)> = ranges
        .iter()
        .map(|(s, e)| (s.parse().unwrap(), e.parse().unwrap()))
        .collect();
    addr_ranges_capsule(&ranges)
}

fn addr_ranges_capsule(ranges: &[(Ipv6Addr, Ipv6Addr)]) -> bytes::Bytes {
    let mut v = Vec::new();
    v.push(4);
    v.extend_from_slice(&[192, 0, 2, 0, 192, 0, 2, 255, 0]);
    for (s, e) in ranges {
        v.push(6);
        v.extend_from_slice(&s.octets());
        v.extend_from_slice(&e.octets());
        v.push(17);
    }
    wire::capsule(wire_types::ROUTE_ADVERTISEMENT, &v)
}

#[tokio::test]
async fn masque_19_network_built_from_assignment_and_routes() {
    let mut h = Harness::new(HttpMode::H2).await;
    let up = h.wait(State::Up).await;
    let n = up.network.unwrap();
    assert_eq!(n.prefix, net(PREFIX));
    assert_eq!(n.address, SRC);
    assert_eq!(n.routes, vec![net(ROUTE)]);
    assert_eq!(n.mtu, 1280);
    // A range that is not one prefix becomes the smallest exact cover; the
    // IPv4 range and the protocol are dropped.
    h.provider.send_raw_capsule(ranges_capsule(&[
        ("2001:db8:30::", "2001:db8:30::2"),
        ("2001:db8:ff::", "2001:db8:ff:ffff:ffff:ffff:ffff:ffff"),
    ]));
    let e = h.wait(State::Up).await;
    assert_eq!(
        e.network.unwrap().routes,
        // Sorted, so equal networks compare equal.
        vec![
            net("2001:db8:30::/127"),
            net("2001:db8:30::2/128"),
            net(ROUTE)
        ]
    );
    assert_eq!(h.provider.admitted().len(), 1);
    h.stop().await;

    // A /128 uses its own address.
    let p = TestProvider::start(ProviderOptions {
        prefix: net("2001:db8:1::5/128"),
        ..Default::default()
    })
    .await
    .unwrap();
    let cfg = masque_config(&p, HttpMode::H3);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with(p, cfg, cred);
    let n = h.wait(State::Up).await.network.unwrap();
    assert_eq!(
        n.address,
        "2001:db8:1::5".parse::<std::net::Ipv6Addr>().unwrap()
    );
    h.stop().await;

    // No routes is a valid network, after the route grace.
    let p = TestProvider::start(ProviderOptions {
        advertise: false,
        ..Default::default()
    })
    .await
    .unwrap();
    let cfg = masque_config(&p, HttpMode::H2);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with(p, cfg, cred);
    let n = h.wait(State::Up).await.network.unwrap();
    assert!(n.routes.is_empty());
    h.stop().await;
}

// RFC 9484, section 4.7.3: ranges are in increasing order and don't
// overlap, and a ROUTE_ADVERTISEMENT that breaks either rule is malformed
// and ends the session.
#[tokio::test]
async fn masque_19_misordered_or_overlapping_ranges_end_session() {
    let cases: [(&str, &[(&str, &str)]); 4] = [
        (
            "out of order",
            &[
                ("2001:db8:ff::", "2001:db8:ff:ffff:ffff:ffff:ffff:ffff"),
                ("2001:db8:30::", "2001:db8:30::2"),
            ],
        ),
        (
            "overlapping",
            &[
                ("2001:db8:30::", "2001:db8:30::5"),
                ("2001:db8:30::3", "2001:db8:30::9"),
            ],
        ),
        (
            "repeated",
            &[
                ("2001:db8:30::", "2001:db8:30::2"),
                ("2001:db8:30::", "2001:db8:30::2"),
            ],
        ),
        ("start after end", &[("2001:db8:30::9", "2001:db8:30::2")]),
    ];
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        let up = h.wait(State::Up).await;
        for (i, (what, ranges)) in cases.iter().enumerate() {
            h.provider.send_raw_capsule(ranges_capsule(ranges));
            let d = h.wait(State::Down).await;
            let err = d.error.unwrap().to_string();
            assert!(err.contains("malformed"), "{mode:?}, {what}: {err}");
            // The reconnect has the provider's own routes, not these.
            let e = h.wait(State::Up).await;
            assert_eq!(e.network, up.network, "{mode:?}, {what}");
            assert_eq!(h.provider.admitted().len(), i + 2, "{mode:?}, {what}");
        }
        h.stop().await;
    }
}

/// `n` single-address ranges, in order and apart.
fn single_address_ranges(n: u16) -> Vec<(Ipv6Addr, Ipv6Addr)> {
    (0..n)
        .map(|i| {
            let a = Ipv6Addr::new(0x2001, 0xdb8, 0x30, 0, 0, 0, 0, 2 * i);
            (a, a)
        })
        .collect()
}

/// `n` ranges, in order and apart, that each take 158 prefixes to cover:
/// all of a /48 but its first and last address.
fn wide_ranges(n: u16) -> Vec<(Ipv6Addr, Ipv6Addr)> {
    (0..n)
        .map(|i| {
            (
                Ipv6Addr::new(0x2001, 0xdb8, 0x100 + i, 0, 0, 0, 0, 1),
                Ipv6Addr::new(
                    0x2001,
                    0xdb8,
                    0x100 + i,
                    0xffff,
                    0xffff,
                    0xffff,
                    0xffff,
                    0xfffe,
                ),
            )
        })
        .collect()
}

// The contract limits a capsule to 64 KiB and no more: a
// ROUTE_ADVERTISEMENT holds as many ranges as fit. A provider still can't
// make a client build an unbounded routing table: ranges that expand to
// more than 4096 routes are malformed and end the session, and so is a
// capsule over 64 KiB.
#[tokio::test]
async fn masque_19_route_advertisement_limits() {
    let mut h = Harness::new(HttpMode::H2).await;
    h.wait(State::Up).await;
    // At the limits, on the same session. `addr_ranges_capsule` adds a
    // 10-byte IPv4 range, so 1926 IPv6 ranges of 34 bytes fill the
    // capsule: 65494 bytes. 1928 make 65562, over the 65536 limit.
    let full = single_address_ranges(1926);
    h.provider.send_raw_capsule(addr_ranges_capsule(&full));
    let e = h.wait(State::Up).await;
    assert_eq!(e.network.unwrap().routes.len(), 1926);
    // 146 single addresses and 25 ranges of 158 routes: 4096 routes.
    let routes = |singles| {
        let mut r = single_address_ranges(singles);
        r.extend(wide_ranges(25));
        r
    };
    h.provider
        .send_raw_capsule(addr_ranges_capsule(&routes(146)));
    let e = h.wait(State::Up).await;
    assert_eq!(e.network.unwrap().routes.len(), 4096);
    assert_eq!(h.provider.admitted().len(), 1);
    // Past them.
    let cases = [
        ("4097 routes", addr_ranges_capsule(&routes(147))),
        (
            "a capsule over 64 KiB",
            addr_ranges_capsule(&single_address_ranges(1928)),
        ),
    ];
    for (i, (what, capsule)) in cases.into_iter().enumerate() {
        h.provider.send_raw_capsule(capsule);
        let d = h.wait(State::Down).await;
        let err = d.error.unwrap().to_string();
        assert!(err.contains("malformed"), "{what}: {err}");
        h.wait(State::Up).await;
        assert_eq!(h.provider.admitted().len(), i + 2, "{what}");
    }
    h.stop().await;
}

#[tokio::test]
async fn masque_19_no_assignment_is_an_error() {
    let p = TestProvider::start(ProviderOptions {
        assign: false,
        ..Default::default()
    })
    .await
    .unwrap();
    let cfg = masque_config(&p, HttpMode::H2);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with(p, cfg, cred);
    let d = h.wait(State::Down).await;
    assert_eq!(d.error.unwrap().kind(), &ErrorKind::NoAssignment);
    h.stop().await;
}

#[tokio::test]
async fn masque_20_new_routes_reported_without_reconnect() {
    for (mode, state) in [(HttpMode::H3, State::Up), (HttpMode::H2, State::Up)] {
        let mut h = Harness::new(mode).await;
        h.wait(state).await;
        h.provider.advertise(vec![net(ROUTE), net(ROUTE_2)]);
        let e = h.wait(state).await;
        assert_eq!(
            e.network.as_ref().unwrap().routes,
            vec![net(ROUTE_2), net(ROUTE)]
        );
        assert_eq!(h.client.network(), e.network);
        // The new route works at once.
        h.send(DST_2, 100, 64).await;
        h.recv().await;
        assert_eq!(h.provider.admitted().len(), 1);
        assert_eq!(h.client.stats().reconnects, 0);
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_21_new_assignment_changes_address_and_none_reconnects() {
    for (mode, transport) in MODES {
        let p = provider().await;
        let cfg = masque_config(&p, mode);
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with_backoff(
            p,
            cfg,
            cred,
            Backoff::new(Duration::from_millis(400), Duration::from_millis(400)),
        );
        h.wait(State::Up).await;
        h.provider.assign(Some(net(PREFIX_2)));
        let e = h.wait(State::Up).await;
        let n = e.network.unwrap();
        assert_eq!(
            n.address,
            "2001:db8:2::1".parse::<std::net::Ipv6Addr>().unwrap()
        );
        // The old address is outside the prefix now.
        h.send(DST, 100, 64).await;
        until("dropped", || h.client.stats().dropped == 1).await;
        let p = wire::ipv6_packet(n.address, DST, 100, 64);
        h.tx.send(p).await.unwrap();
        h.recv().await;
        assert_eq!(h.provider.admitted().len(), 1);
        // An assignment with no IPv6 prefix ends the session with
        // NoAssignment, and the client reconnects on the same path after
        // the backoff.
        h.provider.assign(None);
        let d = h.wait(State::Down).await;
        let down = Instant::now();
        assert_eq!(
            d.error.unwrap().kind(),
            &ErrorKind::NoAssignment,
            "{mode:?}"
        );
        let up = h.wait(State::Up).await;
        assert_eq!(up.path.unwrap().transport, transport, "{mode:?}");
        assert_eq!(h.provider.admitted(), vec![transport; 2], "{mode:?}");
        let r = h.provider.requests();
        assert!(r[1].at >= down + Duration::from_millis(350), "{mode:?}");
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_22_outside_routes_dropped_and_counted() {
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        h.send(OUTSIDE, 100, 64).await;
        until("dropped", || h.client.stats().dropped == 1).await;
        assert!(h.provider.received().is_empty());
        h.send(DST, 100, 64).await;
        h.recv().await;
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_23_every_request_carries_contract_version() {
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        h.provider.end_session();
        h.wait(State::Up).await;
        let r = h.provider.requests();
        assert_eq!(r.len(), 2);
        for r in r {
            assert_eq!(
                r.contract_version.as_deref(),
                Some(datum_connect::CONTRACT_VERSION)
            );
            assert_eq!(r.sdk_version.as_deref(), Some(datum_connect::SDK_VERSION));
        }
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_24_no_sdk_version_is_admitted() {
    for mode in BOTH {
        let p = provider().await;
        let cfg = masque_config(&p, mode).without_sdk_version();
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with(p, cfg, cred);
        h.wait(State::Up).await;
        let r = &h.provider.requests()[0];
        assert!(r.sdk_version.is_none());
        assert_eq!(
            r.contract_version.as_deref(),
            Some(datum_connect::CONTRACT_VERSION)
        );
        h.stop().await;
    }
}

#[tokio::test]
async fn masque_25_refused_contract_version_is_incompatible() {
    for mode in [HttpMode::Auto, HttpMode::H2] {
        let p = TestProvider::start(ProviderOptions {
            contract_versions: vec!["0.1".into(), "0.4".into()],
            ..Default::default()
        })
        .await
        .unwrap();
        let cfg = masque_config(&p, mode);
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with(p, cfg, cred);
        let e = h.wait(State::Incompatible).await;
        let want = ErrorKind::IncompatibleContract {
            supported: vec!["0.1".into(), "0.4".into()],
        };
        assert_eq!(e.error.unwrap().kind(), &want);
        assert_eq!(h.result().await.unwrap_err().kind(), &want);
        assert_eq!(h.client.state(), State::Incompatible);
        assert_eq!(h.provider.requests().len(), 1, "{mode:?}");
    }
}

// What follows is not in the contract's scenario list: it covers what a
// client must do with a provider that is wrong, which the contract leaves
// to RFC 9484, RFC 9297, RFC 9220 and RFC 8441.

/// Waits for the next `down` and returns its error.
async fn down_error(h: &mut Harness) -> datum_connect::Error {
    h.wait(State::Down).await.error.expect("down has an error")
}

/// Whether the client stays out of `up` and `fallback` for `d`.
async fn stays_down(h: &mut Harness, d: Duration) -> bool {
    events_for(h, d)
        .await
        .iter()
        .all(|e| !matches!(e.state, State::Up | State::Fallback))
}

#[tokio::test]
async fn untrusted_certificate_is_refused_on_both_transports() {
    // A certificate for the right name, from a root the client doesn't have.
    let stranger = provider().await;
    for mode in BOTH {
        let p = provider().await;
        let mut cfg = masque_config(&p, mode);
        cfg.root_cas_pem = Some(stranger.root_ca_pem().as_bytes().to_vec());
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with(p, cfg, cred);
        let err = down_error(&mut h).await;
        assert_eq!(err.kind(), &ErrorKind::Transient, "{mode:?}: {err}");
        assert!(
            stays_down(&mut h, Duration::from_millis(500)).await,
            "{mode:?}"
        );
        // No request, so no credential, reached the provider.
        assert!(h.provider.requests().is_empty(), "{mode:?}");
        h.stop().await;
    }
}

#[tokio::test]
async fn certificate_for_another_name_is_refused_on_both_transports() {
    for mode in BOTH {
        let p = provider().await;
        let mut cfg = masque_config(&p, mode);
        // The provider's certificate is for localhost only.
        cfg.server_name = Some("provider.example".into());
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with(p, cfg, cred);
        let err = down_error(&mut h).await;
        assert_eq!(err.kind(), &ErrorKind::Transient, "{mode:?}: {err}");
        assert!(
            stays_down(&mut h, Duration::from_millis(500)).await,
            "{mode:?}"
        );
        assert!(h.provider.requests().is_empty(), "{mode:?}");
        h.stop().await;
    }
}

#[tokio::test]
async fn provider_without_extended_connect_gets_no_request() {
    for mode in BOTH {
        let p = TestProvider::start(ProviderOptions {
            extended_connect: false,
            ..Default::default()
        })
        .await
        .unwrap();
        let cfg = masque_config(&p, mode);
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with(p, cfg, cred);
        let err = down_error(&mut h).await;
        assert_eq!(err.kind(), &ErrorKind::Transient, "{mode:?}: {err}");
        if mode == HttpMode::H2 {
            // HTTP/2 SETTINGS arrive before the client has to decide.
            assert!(err.to_string().contains("Extended CONNECT"), "{err}");
        }
        // RFC 8441 and RFC 9220: no Extended CONNECT before the provider's
        // SETTINGS allow it.
        assert!(h.provider.requests().is_empty(), "{mode:?}");
        h.stop().await;
    }
}

#[tokio::test]
async fn h3_provider_without_datagrams_is_not_used() {
    let options = || ProviderOptions {
        h3_datagrams: false,
        ..Default::default()
    };
    // Fixed to HTTP/3: the session can't carry packets, so it is not up.
    let p = TestProvider::start(options()).await.unwrap();
    let cfg = masque_config(&p, HttpMode::H3);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with(p, cfg, cred);
    let err = down_error(&mut h).await;
    assert_eq!(err.kind(), &ErrorKind::Transient, "{err}");
    assert!(err.to_string().contains("Datagram"), "{err}");
    h.stop().await;

    // Auto: HTTP/2 carries the tunnel instead.
    let p = TestProvider::start(options()).await.unwrap();
    let cfg = masque_config(&p, HttpMode::Auto);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with(p, cfg, cred);
    let e = h.wait(State::Fallback).await;
    let path = e.path.unwrap();
    assert_eq!((path.transport, path.fallback), (Transport::H2, true));
    let sent = h.send(DST, 100, 64).await;
    assert_eq!(&h.recv().await[8..24], &sent[24..40]);
    h.stop().await;
}

#[tokio::test]
async fn provider_admission_rules_reach_the_client() {
    for mode in BOTH {
        // Another VPC than the credential is for: 403, so the credential
        // counts as refused, and as revoked once the source returns it again.
        let p = provider().await;
        let mut cfg = masque_config(&p, mode);
        cfg.vpc = "conformance-ns/another-vpc".into();
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with(p, cfg, cred);
        let e = h.wait(State::Revoked).await;
        assert_eq!(e.error.unwrap().kind(), &ErrorKind::Revoked, "{mode:?}");
        assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Revoked);
        let statuses = h.provider.request_log().statuses();
        assert_eq!(statuses, vec![403], "{mode:?}");
        assert!(h.provider.admitted().is_empty(), "{mode:?}");

        // An authority the provider doesn't serve: 421, a configuration
        // problem the other transport would not fix.
        let p = provider().await;
        let mut cfg = masque_config(&p, mode);
        cfg.authority = "another.example:443".into();
        cfg.server_name = Some("localhost".into());
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with(p, cfg, cred);
        let err = down_error(&mut h).await;
        assert_eq!(
            err.kind(),
            &ErrorKind::ProviderStatus { status: 421 },
            "{mode:?}: {err}"
        );
        let statuses = h.provider.request_log().statuses();
        assert_eq!(statuses[0], 421, "{mode:?}");
        assert!(h.provider.admitted().is_empty(), "{mode:?}");
        h.stop().await;
    }
}

// RFC 9297: an HTTP Datagram belongs to the request stream its quarter
// stream ID names, and RFC 9484 carries packets on context ID 0 only. A
// client skips everything else without ending the session.
#[tokio::test]
async fn h3_datagrams_for_other_streams_and_contexts_are_skipped() {
    let mut h = Harness::new(HttpMode::H3).await;
    h.wait(State::Up).await;
    let packet = |len| wire::ipv6_packet(DST, SRC, len, 30);
    let p = &h.provider;
    // Another request stream's.
    let pkt = packet(101);
    assert!(p.inject_h3_datagram(move |q| wire::h3_datagram(q + 1, 0, &pkt)));
    // Another context's.
    let pkt = packet(102);
    assert!(p.inject_h3_datagram(move |q| wire::h3_datagram(q, 1, &pkt)));
    // No context ID.
    assert!(p.inject_h3_datagram(wire::varint));
    // A context ID cut short.
    assert!(p.inject_h3_datagram(|q| [&wire::varint(q)[..], &[0x40u8][..]].concat().into()));
    // A quarter stream ID cut short, and nothing at all.
    assert!(p.inject_h3_datagram(|_| bytes::Bytes::from_static(&[0x40])));
    assert!(p.inject_h3_datagram(|_| bytes::Bytes::new()));
    // This session's, on context ID 0.
    assert!(p.inject(packet(120)));
    assert_eq!(h.recv().await.len(), 120);
    assert!(h.quiet_for(Duration::from_millis(300)).await);
    assert_eq!(h.client.stats().packets_in, 1);
    assert_eq!(h.client.state(), State::Up);
    // The session still forwards.
    let sent = h.send(DST, 100, 64).await;
    assert_eq!(&h.recv().await[8..24], &sent[24..40]);
    assert_eq!(h.provider.admitted().len(), 1);
    h.stop().await;
}

#[tokio::test]
async fn h2_datagram_capsules_for_other_contexts_are_skipped() {
    let mut h = Harness::new(HttpMode::H2).await;
    h.wait(State::Up).await;
    let mut other = vec![1]; // context ID 1
    other.extend_from_slice(&wire::ipv6_packet(DST, SRC, 101, 30));
    assert!(h.provider.send_raw_capsule(wire::capsule(0x00, &other)));
    assert!(h.provider.inject(wire::ipv6_packet(DST, SRC, 120, 30)));
    assert_eq!(h.recv().await.len(), 120);
    assert!(h.quiet_for(Duration::from_millis(300)).await);
    assert_eq!(h.client.stats().packets_in, 1);
    assert_eq!(h.client.state(), State::Up);
    assert_eq!(h.provider.admitted().len(), 1);
    h.stop().await;
}

// A packet from the provider that is not an IPv6 packet for this client is
// dropped; it never ends the session.
#[tokio::test]
async fn invalid_inbound_packets_are_dropped() {
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        // Empty, IPv4, and an IPv6 header cut short.
        assert!(h.provider.inject(Vec::new()));
        assert!(h.provider.inject(vec![0x45; 60]));
        assert!(h.provider.inject(vec![0x60; 20]));
        assert!(h.provider.inject(wire::ipv6_packet(DST, SRC, 120, 30)));
        assert_eq!(h.recv().await.len(), 120, "{mode:?}");
        assert!(h.quiet_for(Duration::from_millis(300)).await, "{mode:?}");
        assert_eq!(h.client.state(), State::Up, "{mode:?}");
        assert_eq!(h.provider.admitted().len(), 1, "{mode:?}");
        h.stop().await;
    }
}
