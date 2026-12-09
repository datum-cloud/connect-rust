// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Contract scenarios DEV-01 to DEV-03: devices, against the test provider.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use datum_connect::credential::Static;
use datum_connect::masque::HttpMode;
use datum_connect::{Client, Config, Device, ErrorKind, State};
use datum_connect_conformance::provider::{SESSION_END_REPLACED, wire};

/// The payload size of the packets DEV-01 sends, and the bytes one takes
/// on an HTTP/2 stream: a DATAGRAM capsule's type, two-byte length and
/// context ID come to four more.
const HELD_PACKET: usize = 1000;
const HELD_CAPSULE: usize = HELD_PACKET + 4;
/// HTTP/2's initial flow-control window (RFC 9113, section 6.9.2), which
/// the provider leaves at the default.
const H2_WINDOW: usize = 65_535;

/// A packet whose payload starts with `seq`.
fn numbered(seq: u16) -> Bytes {
    let mut p = wire::ipv6_packet(SRC, DST, HELD_PACKET, 64);
    p[40..42].copy_from_slice(&seq.to_be_bytes());
    Bytes::from(p)
}

fn seq_of(packet: &[u8]) -> u16 {
    u16::from_be_bytes([packet[40], packet[41]])
}

// The client reads a packet from the device, the session fails before the
// packet is sent, and the next tunnel sends it.
//
// To make a send fail at a known packet, the provider admits an HTTP/2
// session and never reads from it. The stream's flow-control window fills
// after `H2_WINDOW / HELD_CAPSULE` packets; the next one is read from the
// device and waits for room that never comes. Then the provider ends the
// session, and that packet has to be the first the next session carries.
#[tokio::test]
async fn dev_01_packets_read_during_reconnect_reach_next_tunnel() {
    let p = provider().await;
    p.set_stall_h2_reads(true);
    let cfg = masque_config(&p, HttpMode::H2);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with(p, cfg, cred);
    h.wait(State::Up).await;

    // More packets than the window holds, fed as the client takes them.
    let total: u16 = 100;
    let fit = (H2_WINDOW / HELD_CAPSULE) as u64;
    assert!(fit + 2 < u64::from(total));
    let tx = h.tx.clone();
    let feeder = tokio::spawn(async move {
        for seq in 0..total {
            tx.send(numbered(seq)).await.unwrap();
        }
    });
    // The client sent the packets that fit, and the next waits for room.
    until("the window to fill", || h.client.stats().packets_out == fit).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(h.client.stats().packets_out, fit);
    assert_eq!(h.client.state(), State::Up);
    assert!(h.provider.received().is_empty());

    // The session ends under the waiting packet, and the next one reads.
    h.provider.set_stall_h2_reads(false);
    assert!(h.provider.end_session());
    h.wait(State::Down).await;
    h.wait(State::Up).await;
    tokio::time::timeout(WAIT, feeder).await.unwrap().unwrap();
    let want = usize::from(total) - fit as usize;
    let p = &h.provider;
    until("the rest of the packets", || p.received().len() >= want).await;

    // The packets the dead session took are gone, as with any session that
    // ends. The one the client had read but not sent is first on the new
    // session, and every later one follows, once each and in order.
    let got: Vec<u16> = h.provider.received().iter().map(|p| seq_of(p)).collect();
    let expected: Vec<u16> = (fit as u16..total).collect();
    assert_eq!(got, expected);
    assert_eq!(h.client.stats().dropped, 0);
    assert_eq!(h.provider.admitted().len(), 2);
    h.stop().await;
}

// A packet the application queues while there is no tunnel waits in the
// device, and the next tunnel sends it.
#[tokio::test]
async fn packets_queued_while_down_reach_the_next_tunnel() {
    let mut h = Harness::new(HttpMode::H2).await;
    h.wait(State::Up).await;
    h.provider.refuse(Some((500, vec![])));
    h.provider.end_session();
    h.wait(State::Down).await;
    let sent = h.send(DST, 100, 64).await;
    // Several attempts fail while the packet waits.
    let p = &h.provider;
    until("failed attempts", || p.requests().len() >= 4).await;
    assert!(h.provider.received().is_empty());
    h.provider.refuse(None);
    h.wait(State::Up).await;
    let got = h.recv().await;
    assert_eq!(&got[8..24], &sent[24..40]);
    assert_eq!(h.provider.received().len(), 1);
    h.stop().await;
}

/// Fills a one-packet device queue the application doesn't read, then has
/// the provider send a second packet, which waits for room.
async fn fill_the_queue(h: &Harness) {
    assert!(h.provider.inject(wire::ipv6_packet(DST, SRC, 100, 64)));
    assert!(h.provider.inject(wire::ipv6_packet(DST, SRC, 101, 64)));
    until("the first packet", || h.client.stats().packets_in == 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
}

// A session the provider ends with reason 1 reports `replaced` while a
// packet from it still waits for room in the device's queue.
#[tokio::test]
async fn replaced_is_reported_while_the_device_is_full() {
    for mode in [HttpMode::H3, HttpMode::H2] {
        let mut h = Harness::with_queue(mode, 1).await;
        h.wait(State::Up).await;
        fill_the_queue(&h).await;
        assert!(h.provider.end_session_with(SESSION_END_REPLACED));
        let e = h.wait(State::Replaced).await;
        assert_eq!(e.error.unwrap().kind(), &ErrorKind::Replaced);
        assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Replaced);
        // The queue still holds the first packet; the second never came.
        assert_eq!(h.rx.try_recv().map(|p| p.len()), Some(100), "{mode:?}");
        assert!(h.rx.try_recv().is_none(), "{mode:?}");
        assert_eq!(h.client.stats().packets_in, 1);
    }
}

// A packet waiting for room in the device's queue was checked against the
// old prefix. After the provider assigns a new one, draining the queue
// must not deliver it.
#[tokio::test]
async fn a_new_prefix_cancels_a_delivery_waiting_for_the_device() {
    for mode in [HttpMode::H3, HttpMode::H2] {
        let mut h = Harness::with_queue(mode, 1).await;
        h.wait(State::Up).await;
        fill_the_queue(&h).await;
        let moved: ipnet::Ipv6Net = PREFIX_2.parse().unwrap();
        h.provider.assign(Some(moved));
        let n = h.wait(State::Up).await.network.unwrap();
        assert_eq!(n.prefix, moved);
        assert_eq!(h.recv().await.len(), 100);
        assert!(
            h.quiet_for(Duration::from_millis(300)).await,
            "{mode:?}: the packet for the old prefix was delivered"
        );
        assert_eq!(h.client.stats().dropped, 1);
        // Packets for the new address go through.
        assert!(
            h.provider
                .inject(wire::ipv6_packet(DST, n.address, 102, 64))
        );
        assert_eq!(h.recv().await.len(), 102);
        h.stop().await;
    }
}

#[tokio::test]
async fn dev_02_device_failure_ends_attempt() {
    let p = provider().await;
    let client = Client::new(
        Config::new(
            masque_config(&p, HttpMode::H2),
            Arc::new(Static::new(p.token()).unwrap()),
        )
        .with_backoff(backoff()),
    )
    .unwrap();
    let mut events = client.events();
    let (dev, tx, _rx) = Device::packets(4);
    let c = client.clone();
    let run = tokio::spawn(async move { c.run(dev).await });
    wait_state(&mut events, State::Up).await;
    // The application closes its end: the device fails.
    drop(tx);
    let d = wait_state(&mut events, State::Down).await;
    assert_eq!(d.error.unwrap().kind(), &ErrorKind::Device);
    until("session closed", || !p.has_session()).await;
    // It reconnects, after the backoff.
    until("a second session", || p.requests().len() >= 2).await;
    let r = p.requests();
    assert!(r[1].at - r[0].at >= std::time::Duration::from_millis(40));
    client.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test]
async fn dev_03_stopping_client_leaves_device_open() {
    let p = provider().await;
    let client = Client::new(
        Config::new(
            masque_config(&p, HttpMode::H2),
            Arc::new(Static::new(p.token()).unwrap()),
        )
        .with_backoff(backoff()),
    )
    .unwrap();
    let mut events = client.events();
    let (dev, tx, mut rx) = Device::packets(4);
    let c = client.clone();
    let d = dev.clone();
    let run = tokio::spawn(async move { c.run(d).await });
    wait_state(&mut events, State::Up).await;
    client.stop();
    run.await.unwrap().unwrap();
    // Both ends still work.
    tx.try_send(Bytes::from(wire::ipv6_packet(SRC, DST, 64, 64)))
        .unwrap();
    assert!(rx.try_recv().is_none());
    // And the device can be run again.
    let c = client.clone();
    let run = tokio::spawn(async move { c.run(dev).await });
    wait_state(&mut events, State::Up).await;
    let got = tokio::time::timeout(WAIT, rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.len(), 64);
    client.stop();
    run.await.unwrap().unwrap();
}
