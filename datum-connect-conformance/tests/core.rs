// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Contract scenarios CORE-01 to CORE-26: the client, its states and events,
//! reconnects and credentials, against the test provider.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use datum_connect::credential::{BearerToken, BoxFuture, Callback, CredentialSource, File, Static};
use datum_connect::masque::{self, HttpMode};
use datum_connect::{Backoff, Client, Config, Device, Error, ErrorKind, Events, State, Transport};
use datum_connect_conformance::RequestLog;

/// Waits until `n` attempts after the first have started.
async fn retries(events: &mut Events, n: usize) {
    for _ in 0..=n {
        wait_state(events, State::Connecting).await;
    }
}

/// Waits for the provider's `n`th request (from 1) and returns when it
/// arrived. The provider stamps requests as they arrive, so the times don't
/// depend on when this test gets to run.
async fn request_at(h: &Harness, n: usize) -> Instant {
    let p = &h.provider;
    until("a request", || p.requests().len() >= n).await;
    p.requests()[n - 1].at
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

#[tokio::test]
async fn core_01_missing_or_malformed_config_fails() {
    let p = provider().await;
    let cases: Vec<(masque::Config, Backoff)> = vec![
        (masque::Config::new("", "ns/vpc"), backoff()),
        (masque::Config::new(p.authority(), ""), backoff()),
        (masque::Config::new(p.authority(), "no-slash"), backoff()),
        // Values that could never be sent: a VPC that is not a header
        // value, and an authority that is not a URI authority.
        (masque::Config::new(p.authority(), "ns/vpc\r"), backoff()),
        (masque::Config::new(p.authority(), "ns/v\npc"), backoff()),
        (
            {
                let mut c = masque_config(&p, HttpMode::Auto);
                c.authority = "not an authority".into();
                c.server_name = Some("localhost".into());
                c
            },
            backoff(),
        ),
        (
            {
                let mut c = masque_config(&p, HttpMode::Auto);
                c.root_cas_pem = Some(b"garbage".to_vec());
                c
            },
            backoff(),
        ),
        (
            masque_config(&p, HttpMode::Auto),
            Backoff::new(Duration::ZERO, Duration::ZERO),
        ),
    ];
    for (masque, backoff) in cases {
        let what = format!("{masque:?} {backoff:?}");
        let err = match Client::new(
            Config::new(masque, Arc::new(Static::new("t").unwrap())).with_backoff(backoff),
        ) {
            Ok(_) => panic!("accepted: {what}"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), &ErrorKind::InvalidConfig, "{what}");
    }
}

#[tokio::test]
async fn core_02_state_and_network_follow_transitions() {
    let mut h = Harness::new(HttpMode::H2).await;
    assert!(matches!(h.client.state(), State::Down | State::Connecting));
    let c = h.wait(State::Connecting).await;
    assert!(c.network.is_none() && c.error.is_none());
    let up = h.wait(State::Up).await;
    assert_eq!(up.network, h.client.network());
    assert!(up.network.is_some());
    h.provider.end_session();
    let down = h.wait(State::Down).await;
    assert!(down.network.is_none());
    assert!(down.error.is_some());
    h.wait(State::Up).await;
    h.client.stop();
    h.result().await.unwrap();
    assert_eq!(h.client.state(), State::Down);
    assert!(h.client.network().is_none());
}

#[tokio::test]
async fn core_03_transient_failure_reconnects_with_backoff() {
    let p = provider().await;
    p.refuse(Some((500, vec![])));
    let cfg = masque_config(&p, HttpMode::H2);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let backoff = Backoff::new(Duration::from_millis(100), Duration::from_millis(800));
    let mut h = Harness::with_backoff(p, cfg, cred, backoff);
    request_at(&h, 6).await;
    // Each request follows the one before by the backoff and the time to
    // connect, so the backoff is a floor that scheduling can't break.
    let gaps = request_gaps(&h.provider);
    for (g, w) in gaps.iter().zip([100, 200, 400, 800, 800]) {
        assert!(g.as_millis() >= w, "gaps {gaps:?}");
    }
    // Capped at the maximum: doubling once more would have waited 1.6s.
    assert!(gaps[4] < Duration::from_millis(1600), "gaps {gaps:?}");
    h.provider.refuse(None);
    h.wait(State::Up).await;
    h.stop().await;
}

#[tokio::test]
async fn core_04_backoff_grows_while_tunnels_drop_soon_after_up() {
    let mut h = Harness::new(HttpMode::H2).await;
    let mut waits = Vec::new();
    for i in 0..4 {
        h.wait(State::Up).await;
        // From before the session ends to the next request's arrival: the
        // backoff lies between the two, whenever this test gets to run.
        let ended = Instant::now();
        h.provider.end_session();
        waits.push(request_at(&h, i + 2).await - ended);
    }
    for (g, w) in waits.iter().zip([50, 100, 200, 400]) {
        assert!(g.as_millis() >= w, "waits {waits:?}");
    }
    h.wait(State::Up).await;
    h.stop().await;
}

#[tokio::test]
async fn core_05_backoff_resets_after_stable_tunnel() {
    let p = provider().await;
    let cfg = masque_config(&p, HttpMode::H2);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let backoff = Backoff::new(Duration::from_millis(50), Duration::from_secs(30));
    let mut h = Harness::with_backoff(p, cfg, cred, backoff);
    h.client.set_stable_after(Duration::from_millis(300));
    h.wait(State::Up).await;
    // Grow the backoff with tunnels that drop at once: waits of 50, 100,
    // 200 and 400ms, so the next would be 800ms.
    for _ in 0..4 {
        h.provider.end_session();
        h.wait(State::Up).await;
    }
    // This one stays past the stable window.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let ended = Instant::now();
    h.provider.end_session();
    let wait = request_at(&h, 6).await - ended;
    // Back to 50ms: well short of the 800ms a backoff that kept growing
    // would wait.
    assert!(wait < Duration::from_millis(600), "{wait:?}");
    h.wait(State::Up).await;
    h.stop().await;
}

#[tokio::test]
async fn core_06_stable_window_counts_from_first_up() {
    let p = provider().await;
    p.refuse(Some((500, vec![])));
    let cfg = masque_config(&p, HttpMode::Auto);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let backoff = Backoff::new(Duration::from_millis(50), Duration::from_millis(1600));
    let mut h = Harness::with_backoff(p, cfg, cred, backoff);
    let stable_window = Duration::from_millis(1200);
    h.client.set_stable_after(stable_window);
    // Grow the backoff to its maximum: waits of 50, 100, 200, 400 and
    // 800ms, so the next is 1.6s.
    retries(&mut h.events, 5).await;
    // Up on HTTP/2 first, then on HTTP/3 within the same attempt.
    h.provider
        .set_h3(datum_connect_conformance::H3Mode::Refuse(503));
    h.provider.refuse(None);
    h.wait(State::Fallback).await;
    // Keep HTTP/3 unavailable until the HTTP/2 session has passed the stable
    // window, then end the new HTTP/3 session as soon as it comes up.
    tokio::time::sleep(stable_window).await;
    h.provider.set_h3(datum_connect_conformance::H3Mode::Normal);
    h.wait(State::Up).await;
    let h3_admission = h
        .provider
        .requests()
        .into_iter()
        .rev()
        .find(|request| request.transport == Transport::H3 && request.status == 200)
        .expect("HTTP/3 admission");
    let seen = h.provider.requests().len();
    let ended = Instant::now();
    h.provider.end_session();
    h.wait(State::Down).await;
    assert!(h3_admission.at.elapsed() < stable_window);
    let wait = request_at(&h, seen + 1).await - ended;
    // Back to 50ms: well short of the 1.6s the grown backoff would wait.
    assert!(wait < Duration::from_millis(1000), "{wait:?}");
    h.wait(State::Up).await;
    h.stop().await;
}

#[tokio::test]
async fn core_07_refused_credential_refetched_once_and_tried_at_once() {
    let p = provider().await;
    let (source, calls) = counting(vec!["stale".into(), p.token()]);
    let cfg = masque_config(&p, HttpMode::H2);
    let mut h = Harness::with_backoff(p, cfg, source, long_backoff());
    h.wait(State::Up).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let r = h.provider.requests();
    assert_eq!(
        r.iter().map(|r| r.status).collect::<Vec<_>>(),
        vec![403, 200]
    );
    // Tried at once: well inside the 30s backoff.
    assert!(r[1].at - r[0].at < Duration::from_secs(5));
    h.stop().await;
}

/// A file source that, once the provider has refused a credential, reads
/// the file only after the test has rewritten it. Without it the refetch
/// that follows a refusal would race the test's write.
struct RotatedAfterRefusal {
    file: File,
    log: RequestLog,
    rewritten: Arc<AtomicBool>,
}

impl CredentialSource for RotatedAfterRefusal {
    fn credential(&self) -> BoxFuture<'_, Result<BearerToken, Error>> {
        Box::pin(async move {
            while self.log.statuses().contains(&403) && !self.rewritten.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            self.file.credential().await
        })
    }
}

#[tokio::test]
async fn core_08_rotated_credential_picked_up_after_refusal() {
    let p = provider().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    std::fs::write(&path, p.token()).unwrap();
    let rewritten = Arc::new(AtomicBool::new(false));
    let source = Arc::new(RotatedAfterRefusal {
        file: File::new(&path),
        log: p.request_log(),
        rewritten: rewritten.clone(),
    });
    let cfg = masque_config(&p, HttpMode::H2);
    let mut h = Harness::with(p, cfg, source);
    h.wait(State::Up).await;
    h.provider.rotate_token("rotated-token");
    h.provider.end_session();
    // The reconnect reads the old credential from the file and is refused.
    // Only then does the file change, before the refetch reads it.
    let p = &h.provider;
    until("the refusal", || p.request_log().statuses().contains(&403)).await;
    std::fs::write(&path, "rotated-token").unwrap();
    rewritten.store(true, Ordering::SeqCst);
    h.wait(State::Up).await;
    let statuses = h.provider.request_log().statuses();
    assert_eq!(statuses, vec![200, 403, 200]);
    assert_eq!(h.provider.admitted().len(), 2);
    h.stop().await;
}

#[tokio::test]
async fn core_09_same_credential_after_refusal_revokes() {
    let p = provider().await;
    let cfg = masque_config(&p, HttpMode::H2);
    let mut h = Harness::with(p, cfg, Arc::new(Static::new("wrong").unwrap()));
    let e = h.wait(State::Revoked).await;
    assert_eq!(e.error.unwrap().kind(), &ErrorKind::Revoked);
    assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Revoked);
    assert_eq!(h.provider.requests().len(), 1);
}

#[tokio::test]
async fn core_10_fresh_credential_refused_too_revokes() {
    let p = provider().await;
    let (source, calls) = counting(vec!["wrong-1".into(), "wrong-2".into()]);
    let cfg = masque_config(&p, HttpMode::H2);
    let mut h = Harness::with(p, cfg, source);
    h.wait(State::Revoked).await;
    assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Revoked);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(h.provider.requests().len(), 2);
}

#[tokio::test]
async fn core_11_revoked_credential_ends_run() {
    let mut h = Harness::new(HttpMode::H2).await;
    h.wait(State::Up).await;
    h.provider.rotate_token("someone-else");
    h.provider.end_session();
    h.wait(State::Revoked).await;
    let err = h.result().await.unwrap_err();
    assert_eq!(err.kind(), &ErrorKind::Revoked);
    // The client's own credential, which the provider no longer accepts,
    // is the secret the error must not carry.
    assert_ne!(h.provider.token(), TOKEN);
    let text = format!("{err} {err:?}");
    assert!(!text.contains(TOKEN), "{text}");
}

#[tokio::test]
async fn core_12_replaced_session_ends_run() {
    // The provider says, with a `SESSION_END`, that another client took
    // over.
    for mode in [HttpMode::H3, HttpMode::H2] {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        assert!(
            h.provider
                .end_session_with(datum_connect_conformance::provider::SESSION_END_REPLACED)
        );
        let e = h.wait(State::Replaced).await;
        assert_eq!(e.error.unwrap().kind(), &ErrorKind::Replaced);
        assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Replaced);
        assert_eq!(h.client.state(), State::Replaced);
        // The run ended: no second session.
        assert_eq!(h.provider.requests().len(), 1, "{mode:?}");
    }

    // And for real: a second client takes over the connector, so the
    // provider ends the first one's session as another client's.
    let mut h = Harness::new(HttpMode::H2).await;
    h.wait(State::Up).await;
    let cred = Arc::new(Static::new(h.provider.token()).unwrap());
    let other = Client::new(Config::new(masque_config(&h.provider, HttpMode::H2), cred)).unwrap();
    let (dev, _tx, _rx) = Device::packets(8);
    let run = {
        let c = other.clone();
        tokio::spawn(async move { c.run(dev).await })
    };
    h.wait(State::Replaced).await;
    assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Replaced);
    until("the other client to come up", || other.state() == State::Up).await;
    other.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test]
async fn core_13_terminal_state_stays_after_run_ends() {
    let p = provider().await;
    let cfg = masque_config(&p, HttpMode::H2);
    let mut h = Harness::with(p, cfg, Arc::new(Static::new("wrong").unwrap()));
    h.wait(State::Revoked).await;
    h.result().await.unwrap_err();
    assert_eq!(h.client.state(), State::Revoked);
    h.client.stop();
    h.client.network_changed();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(h.client.state(), State::Revoked);
    assert!(h.events.try_recv().is_none());
}

#[tokio::test]
async fn core_14_credential_source_failure_retried_with_backoff() {
    let p = provider().await;
    let token = p.token();
    let calls = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let c = calls.clone();
    let source = Arc::new(Callback::new(move || {
        let i = {
            let mut calls = c.lock().unwrap();
            calls.push(Instant::now());
            calls.len() - 1
        };
        let token = token.clone();
        async move {
            if i < 2 {
                Err(Error::new(ErrorKind::Transient, "keychain locked"))
            } else {
                BearerToken::new(token)
            }
        }
    }));
    let cfg = masque_config(&p, HttpMode::H2);
    let mut h = Harness::with(p, cfg, source);
    let d = h.wait(State::Down).await;
    let error = d.error.unwrap();
    assert_eq!(error.kind(), &ErrorKind::Transient);
    assert_eq!(error.to_string(), "credential source failed");
    h.wait(State::Up).await;
    // The source is asked again after 50ms, then after 100ms: the times it
    // was called don't depend on when this test gets to run.
    let calls = calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 3);
    let gaps: Vec<Duration> = calls.windows(2).map(|w| w[1] - w[0]).collect();
    for (g, w) in gaps.iter().zip([50, 100]) {
        assert!(g.as_millis() >= w, "gaps {gaps:?}");
    }
    h.stop().await;
}

#[tokio::test]
async fn core_15_no_credential_is_a_source_failure_also_on_refetch() {
    let p = provider().await;
    let (source, calls) = counting(vec!["".into(), "stale".into(), " ".into(), p.token()]);
    let cfg = masque_config(&p, HttpMode::H2);
    let mut h = Harness::with(p, cfg, source);
    // The empty first credential fails before any request.
    h.wait(State::Down).await;
    // The refetch after the 403 is empty too: down, not revoked.
    let mut downs = 1;
    loop {
        let e = h.next_event().await;
        match e.state {
            State::Down => downs += 1,
            State::Up => break,
            State::Revoked => panic!("revoked on an empty refetch"),
            _ => {}
        }
    }
    assert_eq!(downs, 2);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    h.stop().await;
}

#[tokio::test]
async fn core_16_stop_during_backoff_is_prompt() {
    let p = provider().await;
    p.refuse(Some((500, vec![])));
    let cfg = masque_config(&p, HttpMode::H2);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with_backoff(p, cfg, cred, long_backoff());
    h.wait(State::Down).await;
    let t = Instant::now();
    h.client.stop();
    h.result().await.unwrap();
    // Prompt: seconds, where waiting out the backoff would take 30.
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
}

#[tokio::test]
async fn core_17_stop_during_credential_fetch() {
    let p = provider().await;
    let source = Arc::new(Callback::new(std::future::pending));
    let cfg = masque_config(&p, HttpMode::H2);
    let mut h = Harness::with(p, cfg, source);
    h.wait(State::Connecting).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    h.client.stop();
    h.result().await.unwrap();
    assert_eq!(h.client.state(), State::Down);
}

#[tokio::test]
async fn core_18_stop_while_up() {
    let mut h = Harness::new(HttpMode::Auto).await;
    h.wait(State::Up).await;
    assert!(h.provider.has_session());
    h.client.stop();
    h.result().await.unwrap();
    assert_eq!(h.client.state(), State::Down);
    assert!(h.client.network().is_none());
    // The provider sees the session end too, and no new one follows.
    let p = &h.provider;
    until("the provider's session to close", || !p.has_session()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!h.provider.has_session());
    assert_eq!(h.provider.admitted().len(), 1);
}

#[tokio::test]
async fn stop_before_the_run_is_first_polled_ends_it() {
    let p = provider().await;
    let client = Client::new(
        Config::new(
            masque_config(&p, HttpMode::H2),
            Arc::new(Static::new(p.token()).unwrap()),
        )
        .with_backoff(backoff()),
    )
    .unwrap();
    // Stop between the call and the first poll.
    let (dev, _tx, _rx) = Device::packets(4);
    let run = client.run(dev);
    client.stop();
    tokio::time::timeout(WAIT, run)
        .await
        .expect("a run stopped before its first poll never ended")
        .unwrap();
    // The same through a spawned task, which is polled later still.
    let (dev, _tx, _rx) = Device::packets(4);
    let c = client.clone();
    let run = tokio::spawn(async move { c.run(dev).await });
    tokio::task::yield_now().await;
    client.stop();
    tokio::time::timeout(WAIT, run)
        .await
        .expect("a stopped run never ended")
        .unwrap()
        .unwrap();
    assert!(p.requests().is_empty());
    // A run the caller drops unpolled leaves the client free to run again.
    let (dev, _tx, _rx) = Device::packets(4);
    drop(client.run(dev));
    let (dev, _tx, _rx) = Device::packets(4);
    let mut events = client.events();
    let c = client.clone();
    let run = tokio::spawn(async move { c.run(dev).await });
    wait_state(&mut events, State::Up).await;
    client.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test]
async fn core_19_network_change_ends_tunnel_and_reconnects_at_once() {
    let p = provider().await;
    let cfg = masque_config(&p, HttpMode::Auto);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with_backoff(p, cfg, cred, long_backoff());
    h.wait(State::Up).await;
    h.client.network_changed();
    let d = h.wait(State::Down).await;
    assert_eq!(d.error.unwrap().kind(), &ErrorKind::NetworkChanged);
    let t = Instant::now();
    h.wait(State::Connecting).await;
    // At once: well inside the 30s backoff.
    assert!(t.elapsed() < Duration::from_secs(5));
    h.wait(State::Up).await;
    assert_eq!(h.provider.admitted().len(), 2);
    h.stop().await;
}

#[tokio::test]
async fn core_20_network_change_cuts_backoff_short() {
    let p = provider().await;
    p.refuse(Some((500, vec![])));
    let cfg = masque_config(&p, HttpMode::H2);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with_backoff(p, cfg, cred, long_backoff());
    h.wait(State::Down).await;
    h.provider.refuse(None);
    let t = Instant::now();
    h.client.network_changed();
    h.wait(State::Up).await;
    assert!(t.elapsed() < Duration::from_secs(5));
    h.stop().await;
}

#[tokio::test]
async fn core_21_network_change_while_not_running_does_nothing() {
    let p = provider().await;
    let client = Client::new(
        Config::new(
            masque_config(&p, HttpMode::H2),
            Arc::new(Static::new(p.token()).unwrap()),
        )
        .with_backoff(backoff()),
    )
    .unwrap();
    client.network_changed();
    let mut events = client.events();
    let (dev, _tx, _rx) = Device::packets(4);
    let c = client.clone();
    let run = tokio::spawn(async move { c.run(dev).await });
    wait_state(&mut events, State::Up).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(p.admitted().len(), 1);
    client.stop();
    run.await.unwrap().unwrap();
}

#[tokio::test]
async fn core_22_concurrent_network_changes_count_as_one() {
    let mut h = Harness::new(HttpMode::H2).await;
    h.wait(State::Up).await;
    let threads: Vec<_> = (0..16)
        .map(|_| {
            let c = h.client.clone();
            std::thread::spawn(move || c.network_changed())
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    h.wait(State::Up).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(h.provider.admitted().len(), 2);
    h.stop().await;
}

#[tokio::test]
async fn core_23_slow_reader_loses_oldest_events() {
    let p = provider().await;
    p.refuse(Some((500, vec![])));
    let cfg = masque_config(&p, HttpMode::H2);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with(p, cfg, cred);
    // Subscribed before the run's task first runs, like `h.events`: both
    // are offered every event.
    let mut lagging = h.client.events();
    let key = |e: &datum_connect::Event| (e.state, e.error.as_ref().map(ToString::to_string));
    let mut all = Vec::new();
    let mut status = 500;
    while all.len() < 40 {
        let e = h.next_event().await;
        if e.state == State::Down {
            // A new status for the next attempt, so its event differs from
            // the ones before and an old event can't pass for a new one.
            status += 1;
            h.provider.refuse(Some((status, vec![])));
        }
        all.push(key(&e));
    }
    h.client.stop();
    h.result().await.unwrap();
    while let Some(e) = h.events.try_recv() {
        all.push(key(&e));
    }
    assert_eq!(h.events.missed(), 0, "the prompt reader lost events");
    let mut got = Vec::new();
    while let Some(e) = lagging.try_recv() {
        got.push(key(&e));
    }
    // The slow reader has the newest events and lost exactly the oldest.
    assert!(!got.is_empty() && got.len() <= 16, "{}", got.len());
    assert_eq!(lagging.missed() as usize, all.len() - got.len());
    assert_eq!(got[..], all[all.len() - got.len()..]);
    assert!(all[1].1.is_some(), "{:?}", all[1]);
    assert!(!got.contains(&all[1]), "the oldest failure is still there");
}

#[tokio::test]
async fn core_24_slow_reader_still_sees_up_after_many_failures() {
    let p = provider().await;
    p.refuse(Some((500, vec![])));
    let cfg = masque_config(&p, HttpMode::H2);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with(p, cfg, cred);
    let mut lagging = h.client.events();
    for _ in 0..12 {
        h.wait(State::Down).await;
    }
    h.provider.refuse(None);
    h.wait(State::Up).await;
    let mut last = None;
    while let Some(e) = lagging.try_recv() {
        last = Some(e.state);
    }
    assert!(lagging.missed() > 0);
    assert_eq!(last, Some(State::Up));
    h.stop().await;
}

#[tokio::test]
async fn core_25_counters_count_traffic_and_reconnects() {
    let mut h = Harness::new(HttpMode::H2).await;
    h.wait(State::Up).await;
    for _ in 0..3 {
        h.send(DST, 100, 64).await;
        h.recv().await;
    }
    // From outside the prefix: dropped.
    let bad = datum_connect_conformance::provider::wire::ipv6_packet(OUTSIDE, DST, 100, 64);
    h.tx.send(bad).await.unwrap();
    until("dropped", || h.client.stats().dropped == 1).await;
    let s = h.client.stats();
    assert_eq!((s.packets_out, s.bytes_out), (3, 300));
    assert_eq!((s.packets_in, s.bytes_in), (3, 300));
    assert_eq!(s.path.unwrap().transport, Transport::H2);
    h.provider.end_session();
    h.wait(State::Up).await;
    assert_eq!(h.client.stats().reconnects, 1);
    assert_eq!(h.client.stats().packets_out, 3);
    h.stop().await;
}

#[tokio::test]
async fn core_26_fallback_path_reports_fallback() {
    let p = provider().await;
    p.set_h3(datum_connect_conformance::H3Mode::Unanswered);
    let cfg = masque_config(&p, HttpMode::Auto);
    let cred = Arc::new(Static::new(p.token()).unwrap());
    let mut h = Harness::with(p, cfg, cred);
    let e = h.wait(State::Fallback).await;
    let path = e.path.unwrap();
    assert_eq!(path.transport, Transport::H2);
    assert!(path.fallback);
    assert_eq!(h.client.state(), State::Fallback);
    h.stop().await;
}
