// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Contract scenarios SESSION-01 to SESSION-13: how a session ends and how a
//! move to a new session goes, against the test provider.
//!
//! The 5 seconds the contract gives a move to complete are shortened through
//! the test timers, as the suite's other waits are.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::*;
use datum_connect::credential::{BearerToken, Callback, Static};
use datum_connect::masque::{self, HttpMode};
use datum_connect::{Backoff, ErrorKind, Event, State, Transport};
use datum_connect_conformance::provider::wire;
use datum_connect_conformance::provider::{
    SESSION_END_CREDENTIAL, SESSION_END_NEWER_SESSION, SESSION_END_REPLACED,
};
use datum_connect_conformance::{H3Mode, TestProvider};
use ipnet::Ipv6Net;

const BOTH: [HttpMode; 2] = [HttpMode::H3, HttpMode::H2];

fn net(s: &str) -> Ipv6Net {
    s.parse().unwrap()
}

fn transports(p: &TestProvider) -> Vec<Transport> {
    p.requests().iter().map(|r| r.transport).collect()
}

fn counting(tokens: Vec<String>) -> (Arc<Callback>, Arc<AtomicU32>) {
    let calls = Arc::new(AtomicU32::new(0));
    let c = calls.clone();
    let tokens = Arc::new(tokens);
    let source = Callback::new(move || {
        let i = c.fetch_add(1, Ordering::SeqCst) as usize;
        let t = tokens[i.min(tokens.len() - 1)].clone();
        async move { BearerToken::new(t) }
    });
    (Arc::new(source), calls)
}

/// A client on HTTP/2 after HTTP/3 was refused with 503, its fallback event,
/// and the provider, now serving HTTP/3 as `then`. `cfg` can change the
/// MASQUE configuration.
async fn on_fallback(
    backoff: Backoff,
    cfg: impl FnOnce(masque::Config) -> masque::Config,
    then: H3Mode,
) -> (Harness, Event) {
    let p = provider().await;
    p.set_h3(H3Mode::Refuse(503));
    let c = cfg(masque_config(&p, HttpMode::Auto));
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with_backoff(p, c, cred, backoff);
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

/// Waits for `down`, failing on an `up` or `fallback` before it.
async fn down_without_up(h: &mut Harness, what: &str) -> Event {
    loop {
        let e = h.next_event().await;
        match e.state {
            State::Down => return e,
            State::Up | State::Fallback => panic!("{what}: {} before down", e.state),
            _ => {}
        }
    }
}

/// The move to HTTP/3 starts `h3_retry` (500ms) after the fallback; this
/// gives it time to start and hang on an HTTP/3 the provider leaves
/// unanswered.
async fn move_in_progress() {
    tokio::time::sleep(Duration::from_millis(700)).await;
}

#[tokio::test]
async fn session_01_reason_1_reports_replaced_and_ends_the_run() {
    // Outside a move, on both transports.
    for mode in BOTH {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        assert!(h.provider.end_session_with(SESSION_END_REPLACED));
        let e = h.wait(State::Replaced).await;
        assert_eq!(e.error.unwrap().kind(), &ErrorKind::Replaced);
        assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Replaced);
        assert_eq!(h.client.state(), State::Replaced);
        assert_eq!(h.provider.requests().len(), 1, "{mode:?}: no reconnect");
    }

    // The old session of a move: the move hangs on an unanswered HTTP/3.
    let (mut h, _) = on_fallback(backoff(), |c| c, H3Mode::Unanswered).await;
    move_in_progress().await;
    assert!(h.provider.end_session_with(SESSION_END_REPLACED));
    h.wait(State::Replaced).await;
    assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Replaced);
    assert_eq!(h.client.state(), State::Replaced);

    // The new session of a move: the provider admits it, then ends it as
    // another client's before it delivers its network.
    let (mut h, _) = on_fallback(
        backoff(),
        |c| {
            c.with_test_timers(
                Duration::from_millis(500),
                Duration::from_secs(2),
                Duration::from_secs(5),
                Duration::from_millis(200),
                Duration::from_secs(5),
            )
        },
        H3Mode::Normal,
    )
    .await;
    h.provider.set_opening(false, false);
    let p = &h.provider;
    until("the HTTP/3 session", || p.admitted().len() == 2).await;
    assert!(h.provider.end_session_with(SESSION_END_REPLACED));
    h.wait(State::Replaced).await;
    assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Replaced);
    assert_eq!(h.provider.admitted(), vec![Transport::H2, Transport::H3]);
}

#[tokio::test]
async fn session_02_reason_2_refetches_the_credential() {
    for mode in BOTH {
        // After `up`, a different credential reconnects at once, well
        // inside a 30s backoff.
        let p = provider().await;
        let (source, calls) = counting(vec![p.token(), "rotated".into()]);
        let cfg = masque_config(&p, mode);
        let mut h = Harness::with_backoff(p, cfg, source, long_backoff());
        h.wait(State::Up).await;
        h.provider.rotate_token("rotated");
        let t = Instant::now();
        assert!(h.provider.end_session_with(SESSION_END_CREDENTIAL));
        let d = h.wait(State::Down).await;
        assert_eq!(d.error.unwrap().kind(), &ErrorKind::CredentialRefused);
        h.wait(State::Up).await;
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "{mode:?}: {:?}",
            t.elapsed()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2, "{mode:?}");
        let statuses: Vec<_> = h.provider.requests().iter().map(|r| r.status).collect();
        assert_eq!(statuses, vec![200, 200], "{mode:?}");
        h.stop().await;

        // After `up`, the same credential waits out the backoff.
        let p = provider().await;
        let cfg = masque_config(&p, mode);
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with_backoff(
            p,
            cfg,
            cred,
            Backoff::new(Duration::from_secs(1), Duration::from_secs(1)),
        );
        h.wait(State::Up).await;
        let t = Instant::now();
        assert!(h.provider.end_session_with(SESSION_END_CREDENTIAL));
        let d = h.wait(State::Down).await;
        assert_eq!(d.error.unwrap().kind(), &ErrorKind::CredentialRefused);
        h.wait(State::Up).await;
        assert!(
            t.elapsed() >= Duration::from_millis(900),
            "{mode:?}: {:?}",
            t.elapsed()
        );
        h.stop().await;

        // A session that never reached `up` waits out the backoff, also
        // for a different credential.
        let p = provider().await;
        p.set_opening(false, false);
        let (source, calls) = counting(vec![p.token(), "rotated".into()]);
        let cfg = masque_config(&p, mode).with_test_timers(
            Duration::from_millis(500),
            Duration::from_secs(2),
            Duration::from_secs(5),
            Duration::from_millis(200),
            Duration::from_secs(1),
        );
        let mut h = Harness::with_backoff(
            p,
            cfg,
            source,
            Backoff::new(Duration::from_secs(1), Duration::from_secs(1)),
        );
        let p = &h.provider;
        until("the session", || p.has_session()).await;
        h.provider.set_opening(true, true);
        h.provider.rotate_token("rotated");
        let t = Instant::now();
        assert!(h.provider.end_session_with(SESSION_END_CREDENTIAL));
        let d = h.wait(State::Down).await;
        let err = d.error.unwrap();
        assert_eq!(err.kind(), &ErrorKind::CredentialRefused, "{mode:?}: {err}");
        h.wait(State::Up).await;
        assert!(
            t.elapsed() >= Duration::from_millis(900),
            "{mode:?}: {:?}",
            t.elapsed()
        );
        // The credential was fetched once for the reason, and that one was
        // used after the wait: the source was not asked a third time.
        assert_eq!(calls.load(Ordering::SeqCst), 2, "{mode:?}");
        h.stop().await;

        // The same, when the session ends after its prefix and before its
        // routes: the ended session is never announced.
        let p = provider().await;
        p.set_opening(true, false);
        let (source, calls) = counting(vec![p.token(), "rotated".into()]);
        let cfg = masque_config(&p, mode).with_test_timers(
            Duration::from_millis(500),
            Duration::from_secs(2),
            Duration::from_secs(5),
            Duration::from_secs(30),
            Duration::from_secs(1),
        );
        let mut h = Harness::with_backoff(
            p,
            cfg,
            source,
            Backoff::new(Duration::from_secs(1), Duration::from_secs(1)),
        );
        let p = &h.provider;
        until("the session", || p.has_session()).await;
        h.provider.set_opening(true, true);
        h.provider.rotate_token("rotated");
        let t = Instant::now();
        assert!(h.provider.end_session_with(SESSION_END_CREDENTIAL));
        let d = down_without_up(&mut h, &format!("{mode:?}")).await;
        let err = d.error.unwrap();
        assert_eq!(err.kind(), &ErrorKind::CredentialRefused, "{mode:?}: {err}");
        let up = h.wait(State::Up).await;
        assert!(!up.network.unwrap().routes.is_empty(), "{mode:?}");
        assert!(
            t.elapsed() >= Duration::from_millis(900),
            "{mode:?}: {:?}",
            t.elapsed()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2, "{mode:?}");
        // Both sessions on the configured transport.
        let want = if mode == HttpMode::H2 {
            Transport::H2
        } else {
            Transport::H3
        };
        assert_eq!(h.provider.admitted(), vec![want; 2], "{mode:?}");
        h.stop().await;
    }
}

#[tokio::test]
async fn session_03_no_reason_or_an_unknown_one_reconnects_with_backoff() {
    let one_then_more = Bytes::from_static(&[1, 9, 9]);
    // What the provider ends the session with, whether the client ends
    // the run as replaced, and a name for the failure message.
    let cases: Vec<(&str, Option<Bytes>, bool, bool)> = vec![
        ("reason 0", Some(wire::varint(0)), false, false),
        ("unknown reason", Some(wire::varint(77)), false, false),
        ("empty SESSION_END", Some(Bytes::new()), false, false),
        ("no SESSION_END", None, false, false),
        ("reset after reason 1", Some(wire::varint(1)), true, false),
        (
            "reason 0 and more bytes",
            Some(Bytes::from_static(&[0, 9, 9])),
            false,
            false,
        ),
        // The bytes after the reason are ignored: this is reason 1.
        ("reason 1 and more bytes", Some(one_then_more), false, true),
    ];
    for mode in BOTH {
        for (what, value, reset, replaced) in cases.clone() {
            let p = provider().await;
            let cfg = masque_config(&p, mode);
            let cred = Arc::new(Static::new(p.token()).unwrap());
            let mut h = Harness::with_backoff(
                p,
                cfg,
                cred,
                Backoff::new(Duration::from_millis(500), Duration::from_millis(500)),
            );
            h.wait(State::Up).await;
            assert!(h.provider.end_session_raw(value, reset), "{mode:?}: {what}");
            if replaced {
                h.wait(State::Replaced).await;
                assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Replaced);
                continue;
            }
            let d = h.wait(State::Down).await;
            assert_eq!(
                d.error.unwrap().kind(),
                &ErrorKind::Transient,
                "{mode:?}: {what}"
            );
            h.wait(State::Up).await;
            let r = h.provider.requests();
            assert_eq!(r.len(), 2, "{mode:?}: {what}");
            // The second request waited out the backoff.
            assert!(
                r[1].at - r[0].at >= Duration::from_millis(400),
                "{mode:?}: {what}: {:?}",
                r[1].at - r[0].at
            );
            h.stop().await;
        }
    }
}

#[tokio::test]
async fn session_04_reason_3_during_a_move_is_part_of_the_move() {
    // The tunnel carries no packets: the old session's end can't be told
    // apart from the move by anything but its reason.
    let (mut h, _) = on_fallback(backoff(), |c| c, H3Mode::Normal).await;
    let up = h.wait(State::Up).await;
    assert_eq!(up.path.unwrap().transport, Transport::H3);
    // The provider allows one session: admitting HTTP/3 ended HTTP/2, with
    // reason 3 because both sessions are this client's.
    assert_eq!(h.provider.admitted(), vec![Transport::H2, Transport::H3]);
    let evs = events_for(&mut h, Duration::from_millis(1500)).await;
    assert!(
        evs.iter().all(|e| e.state == State::Up),
        "{:?}",
        evs.iter().map(|e| e.state).collect::<Vec<_>>()
    );
    assert_eq!(h.client.stats().reconnects, 0);
    assert_eq!(h.client.state(), State::Up);
    assert!(h.provider.has_session());
    h.stop().await;
}

#[tokio::test]
async fn session_05_failed_or_late_move_reconnects_with_backoff() {
    // The new session hangs, and the old one ends with reason 3.
    let (mut h, _) = on_fallback(backoff(), |c| c, H3Mode::Unanswered).await;
    move_in_progress().await;
    assert!(h.provider.end_session_with(SESSION_END_NEWER_SESSION));
    let d = h.wait(State::Down).await;
    let err = d.error.unwrap();
    assert_eq!(err.kind(), &ErrorKind::Transient, "{err}");
    assert!(err.to_string().contains("moving back"), "{err}");
    h.wait(State::Fallback).await;
    h.stop().await;

    // The new session is refused while the old one is still up: the move
    // fails and the client stays on HTTP/2. When that session then ends
    // with reason 3, nothing is moving, so the client reconnects with
    // backoff.
    let (mut h, _) = on_fallback(backoff(), |c| c, H3Mode::Refuse(503)).await;
    let p = &h.provider;
    until("the refused move", || {
        p.requests()
            .iter()
            .filter(|r| r.transport == Transport::H3)
            .count()
            >= 2
    })
    .await;
    assert_eq!(h.client.state(), State::Fallback);
    assert!(h.provider.end_session_with(SESSION_END_NEWER_SESSION));
    let d = h.wait(State::Down).await;
    assert_eq!(d.error.unwrap().kind(), &ErrorKind::Transient);
    h.wait(State::Fallback).await;
    h.stop().await;

    // The new session is admitted but doesn't deliver its network within
    // the time a move has once the old session ended.
    let (mut h, _) = on_fallback(
        backoff(),
        |c| {
            c.with_test_timers(
                Duration::from_millis(500),
                Duration::from_secs(2),
                Duration::from_secs(5),
                Duration::from_millis(200),
                Duration::from_millis(500),
            )
        },
        H3Mode::Normal,
    )
    .await;
    h.provider.set_opening(false, false);
    let t = Instant::now();
    let d = h.wait(State::Down).await;
    let err = d.error.unwrap().to_string();
    assert!(err.contains("didn't follow"), "{err}");
    // The old session ended when HTTP/3 was admitted, about 500ms after the
    // fallback, and the client waited out the move's time after that.
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    h.provider.set_opening(true, true);
    h.wait(State::Up).await;
    h.stop().await;
}

#[tokio::test]
async fn session_06_move_with_a_different_network_switches_the_rules() {
    let (mut h, fallback) = on_fallback(backoff(), |c| c, H3Mode::Unanswered).await;
    let old = fallback.network.unwrap();
    assert_eq!(old.address, SRC);
    // Later sessions get another prefix; the open one keeps its own.
    h.provider.assign_later(net(PREFIX_2));
    h.provider.set_h3(H3Mode::Normal);
    let up = h.wait(State::Up).await;
    let moved = up.network.unwrap();
    assert_eq!(up.path.unwrap().transport, Transport::H3);
    assert_ne!(moved.address, old.address);
    assert_eq!(moved.prefix, net(PREFIX_2));
    assert_eq!(h.client.network().unwrap(), moved);
    assert_eq!(h.client.stats().reconnects, 0);

    // The packet rules apply to the new network at once: the old address
    // is outside the new prefix, and the new one is inside it.
    let stale = Bytes::from(wire::ipv6_packet(old.address, DST, 100, 64));
    h.tx.send(stale).await.unwrap();
    until("the stale packet dropped", || h.client.stats().dropped == 1).await;
    assert!(h.provider.received().is_empty());
    let fresh = Bytes::from(wire::ipv6_packet(moved.address, DST, 100, 64));
    h.tx.send(fresh).await.unwrap();
    h.recv().await;
    assert_eq!(h.provider.received().len(), 1);
    h.stop().await;
}

#[tokio::test]
async fn session_07_network_change_during_a_move_reconnects_at_once() {
    let (mut h, _) = on_fallback(long_backoff(), |c| c, H3Mode::Unanswered).await;
    move_in_progress().await;
    assert!(h.provider.has_session());
    let t = Instant::now();
    h.client.network_changed();
    let d = h.wait(State::Down).await;
    assert_eq!(d.error.unwrap().kind(), &ErrorKind::NetworkChanged);
    // Both sessions are gone: the HTTP/2 session closed, and the move's
    // HTTP/3 attempt with it.
    let p = &h.provider;
    until("the HTTP/2 session to close", || !p.has_session()).await;
    // At once, though the backoff is 30s: it comes back up on HTTP/2 once
    // the unanswered HTTP/3 gives way.
    h.wait(State::Fallback).await;
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    assert_eq!(h.provider.admitted(), vec![Transport::H2, Transport::H2]);
    h.stop().await;
}

#[tokio::test]
async fn session_08_every_session_carries_the_clients_id() {
    // One client, many sessions: reconnects, and a move from HTTP/2 to
    // HTTP/3.
    let mut ids = Vec::new();
    let mut h = Harness::new(HttpMode::H2).await;
    h.wait(State::Up).await;
    h.provider.end_session();
    h.wait(State::Up).await;
    h.provider.end_session();
    h.wait(State::Up).await;
    let first: Vec<_> = h
        .provider
        .requests()
        .into_iter()
        .map(|r| r.client_id)
        .collect();
    h.stop().await;

    let (mut m, _) = on_fallback(backoff(), |c| c, H3Mode::Normal).await;
    m.wait(State::Up).await;
    assert_eq!(
        transports(&m.provider),
        vec![Transport::H3, Transport::H2, Transport::H3]
    );
    let moved: Vec<_> = m
        .provider
        .requests()
        .into_iter()
        .map(|r| r.client_id)
        .collect();
    m.stop().await;

    for run in [&first, &moved] {
        let id = run[0].clone().expect("a client ID on the first request");
        assert_eq!(id.len(), 22, "{id}");
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "unpadded base64url: {id}"
        );
        assert!(
            run.iter().all(|i| i.as_deref() == Some(id.as_str())),
            "{run:?}"
        );
        ids.push(id);
    }
    assert_eq!(first.len(), 3);

    // A new client, a different ID.
    assert_ne!(ids[0], ids[1]);
    let h2 = Harness::new(HttpMode::H2).await;
    let mut h2 = h2;
    h2.wait(State::Up).await;
    let again = h2.provider.requests()[0].client_id.clone().unwrap();
    assert!(!ids.contains(&again));
    h2.stop().await;
}

#[tokio::test]
async fn session_09_reason_3_outside_a_move_reconnects_with_backoff() {
    for mode in BOTH {
        let p = provider().await;
        let cfg = masque_config(&p, mode);
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let mut h = Harness::with_backoff(
            p,
            cfg,
            cred,
            Backoff::new(Duration::from_millis(500), Duration::from_millis(500)),
        );
        h.wait(State::Up).await;
        assert!(h.provider.end_session_with(SESSION_END_NEWER_SESSION));
        let d = h.wait(State::Down).await;
        assert_eq!(d.error.unwrap().kind(), &ErrorKind::Transient, "{mode:?}");
        h.wait(State::Up).await;
        let r = h.provider.requests();
        assert_eq!(r.len(), 2, "{mode:?}");
        assert!(r[1].at - r[0].at >= Duration::from_millis(400), "{mode:?}");
        assert_eq!(h.client.stats().reconnects, 1, "{mode:?}");
        h.stop().await;
    }
}

/// How many requests the provider answered on `transport` with this
/// status.
fn count_requests(p: &TestProvider, transport: Transport, status: u16) -> usize {
    p.requests()
        .iter()
        .filter(|r| r.transport == transport && r.status == status)
        .count()
}

#[tokio::test]
async fn session_10_old_session_ending_without_reason_1_or_2_lets_the_move_finish() {
    // Reason 0, no SESSION_END, and a reset: the move goes on, and it
    // completes within the time it has after the old session's end.
    let cases: [(&str, Option<Bytes>, bool); 3] = [
        ("reason 0", Some(wire::varint(0)), false),
        ("no SESSION_END", None, false),
        ("reset", None, true),
    ];
    for (what, value, reset) in cases {
        let (mut h, _) = on_fallback(backoff(), |c| c, H3Mode::Normal).await;
        // The provider takes its time over HTTP/3: the move is under way,
        // and the old session ends before it is admitted.
        h.provider.set_h3_delay(Duration::from_millis(600));
        move_in_progress().await;
        assert!(h.provider.end_session_raw(value, reset), "{what}");
        let up = h.wait(State::Up).await;
        assert_eq!(up.path.unwrap().transport, Transport::H3, "{what}");
        assert_eq!(h.client.stats().reconnects, 0, "{what}");
        let evs = events_for(&mut h, Duration::from_millis(1200)).await;
        assert!(
            evs.iter().all(|e| e.state == State::Up),
            "{what}: {:?}",
            evs.iter().map(|e| e.state).collect::<Vec<_>>()
        );
        assert_eq!(
            h.provider.admitted(),
            vec![Transport::H2, Transport::H3],
            "{what}"
        );
        h.stop().await;
    }
}

#[tokio::test]
async fn session_11_old_session_ending_with_reason_2_abandons_the_move() {
    let p = provider().await;
    p.set_h3(H3Mode::Refuse(503));
    let (source, calls) = counting(vec![p.token(), "rotated".into()]);
    let cfg = masque_config(&p, HttpMode::Auto);
    let mut h = Harness::with_backoff(p, cfg, source, long_backoff());
    h.wait(State::Fallback).await;
    // The move hangs on an unanswered HTTP/3; later attempts get a 503.
    h.provider.set_h3(H3Mode::Unanswered);
    h.provider.rotate_token("rotated");
    move_in_progress().await;
    h.provider.set_h3(H3Mode::Refuse(503));
    let t = Instant::now();
    assert!(h.provider.end_session_with(SESSION_END_CREDENTIAL));
    // Acts as reason 2 does: down with CredentialRefused, and, as the
    // session had been up and the credential is a different one, back at
    // once though the backoff is 30s.
    let d = h.wait(State::Down).await;
    assert_eq!(d.error.unwrap().kind(), &ErrorKind::CredentialRefused);
    h.wait(State::Fallback).await;
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    h.stop().await;
}

#[tokio::test]
async fn session_12_failed_move_keeps_the_old_session_unless_the_credential_is_refused() {
    // Refused with a contract version, and with a 404: the move fails, and
    // the old session and the run stay.
    let refusals: [(u16, Vec<(String, String)>); 2] = [
        (
            400,
            vec![("galactic-contract-versions".into(), "0.1".into())],
        ),
        (404, vec![]),
    ];
    for (status, headers) in refusals {
        let (mut h, _) = on_fallback(backoff(), |c| c, H3Mode::Normal).await;
        h.provider.refuse(Some((status, headers)));
        let p = &h.provider;
        until("the refused move", || {
            count_requests(p, Transport::H3, status) >= 1
        })
        .await;
        let evs = events_for(&mut h, Duration::from_millis(500)).await;
        assert!(
            evs.is_empty(),
            "{status}: {:?}",
            evs.iter().map(|e| e.state).collect::<Vec<_>>()
        );
        assert_eq!(h.client.state(), State::Fallback, "{status}");
        assert!(h.provider.has_session(), "{status}: the old session stays");
        assert_eq!(h.client.stats().reconnects, 0, "{status}");
        h.stop().await;
    }

    // Refused credential: both sessions close, `down` with
    // `CredentialRefused`, and a reconnect after the backoff with the
    // credential the source then returns.
    let p = provider().await;
    p.set_h3(H3Mode::Refuse(503));
    let (source, _) = counting(vec![p.token(), "rotated".into()]);
    let cfg = masque_config(&p, HttpMode::Auto);
    let mut h = Harness::with_backoff(
        p,
        cfg,
        source,
        Backoff::new(Duration::from_secs(1), Duration::from_secs(1)),
    );
    h.wait(State::Fallback).await;
    h.provider.rotate_token("rotated");
    h.provider.set_h3(H3Mode::Normal);
    let d = h.wait(State::Down).await;
    assert_eq!(d.error.unwrap().kind(), &ErrorKind::CredentialRefused);
    let at = Instant::now();
    let p = &h.provider;
    until("both sessions to close", || !p.has_session()).await;
    h.wait(State::Up).await;
    assert!(
        at.elapsed() >= Duration::from_millis(800),
        "{:?}",
        at.elapsed()
    );
    h.stop().await;
}

#[tokio::test]
async fn session_13_new_session_ending_with_reason_2_abandons_the_move() {
    let p = provider().await;
    p.set_h3(H3Mode::Refuse(503));
    let (source, calls) = counting(vec![p.token(), "rotated".into()]);
    let cfg = masque_config(&p, HttpMode::Auto).with_test_timers(
        Duration::from_millis(500),
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_millis(200),
        Duration::from_secs(5),
    );
    let mut h = Harness::with_backoff(p, cfg, source, long_backoff());
    h.wait(State::Fallback).await;
    // The new session is admitted but delivers no network yet.
    h.provider.set_opening(false, false);
    h.provider.set_h3(H3Mode::Normal);
    let p = &h.provider;
    until("the HTTP/3 session", || p.admitted().len() == 2).await;
    h.provider.set_opening(true, true);
    h.provider.rotate_token("rotated");
    let t = Instant::now();
    assert!(h.provider.end_session_with(SESSION_END_CREDENTIAL));
    let d = h.wait(State::Down).await;
    assert_eq!(d.error.unwrap().kind(), &ErrorKind::CredentialRefused);
    // As reason 2 on any session: back at once with the different
    // credential, though the backoff is 30s.
    h.wait(State::Up).await;
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    h.stop().await;

    // The same, when the new session ends after its prefix and before its
    // routes: the move does not announce it.
    let p = provider().await;
    p.set_h3(H3Mode::Refuse(503));
    let (source, calls) = counting(vec![p.token(), "rotated".into()]);
    let cfg = masque_config(&p, HttpMode::Auto).with_test_timers(
        Duration::from_millis(500),
        Duration::from_secs(2),
        Duration::from_secs(5),
        Duration::from_secs(30),
        Duration::from_secs(5),
    );
    let mut h = Harness::with_backoff(p, cfg, source, long_backoff());
    h.wait(State::Fallback).await;
    h.provider.set_opening(true, false);
    h.provider.set_h3(H3Mode::Normal);
    let p = &h.provider;
    until("the HTTP/3 session", || p.admitted().len() == 2).await;
    h.provider.set_opening(true, true);
    h.provider.rotate_token("rotated");
    let t = Instant::now();
    assert!(h.provider.end_session_with(SESSION_END_CREDENTIAL));
    let d = down_without_up(&mut h, "move").await;
    assert_eq!(d.error.unwrap().kind(), &ErrorKind::CredentialRefused);
    h.wait(State::Up).await;
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    h.stop().await;
}
