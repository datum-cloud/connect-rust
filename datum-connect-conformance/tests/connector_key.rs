// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Contract scenarios CRED-07 to CRED-13: the Connector-key credential
//! source and its refusal rules, against a provider that checks its tokens
//! as Galactic's MASQUE authority does. CRED-14 is in `redaction.rs`.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use datum_connect::credential::ConnectorKey;
use datum_connect::masque::HttpMode;
use datum_connect::{Client, Config, Error, ErrorKind, State, Transport};
use datum_connect_conformance::{AuthorizedKey, H3Mode};

// Galactic's interoperability vector, from
// internal/edge/masque/authority/keytoken_test.go in
// github.com/datum-cloud/galactic.
const VECTOR_VPC: &str = "tenant/vpc";
const VECTOR_AUD: &str = "gateway.example.com";
const VECTOR_IAT: u64 = 1_798_761_600;
const VECTOR_TOKEN: &str = concat!(
    "dck1.eyJrZXkiOiIwM2ExMDdiZmYzY2UxMGJlMWQ3MGRkMThlNzRiYzA5OTY3ZTRkNjMwOWJhNTBkNWYxZGRjODY2NDEy",
    "NTUzMWI4IiwidnBjIjoidGVuYW50L3ZwYyIsImF1ZCI6ImdhdGV3YXkuZXhhbXBsZS5jb20iLCJpYXQiOjE3OTg3NjE2MDAsImV4cCI6MTc5",
    "ODc2MTkwMCwibm9uY2UiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R3In0.1TBwQ76HHWymcrDmHg3FeDXkHe369HGsFjrs4gC01zcuyOn4T2tz",
    "b_ji6-fZ6NO-It4xHjVawODt9E8pk8L3DQ"
);

#[test]
fn cred_07_signs_galactics_test_vector() {
    let key = ConnectorKey::new(&KEY_SEED, KEY_ID, VECTOR_VPC).unwrap();
    let nonce: [u8; 16] = std::array::from_fn(|i| i as u8);
    let token = key.sign_at(VECTOR_AUD, VECTOR_IAT, &nonce).unwrap();
    assert_eq!(token.as_str(), VECTOR_TOKEN);
}

#[tokio::test]
async fn cred_07_signs_a_fresh_token_for_every_attempt() {
    let p = key_provider().await;
    // The endpoint is 127.0.0.1, so `aud` can only come from the authority.
    let cfg = masque_config(&p, HttpMode::Auto);
    let vpc = p.vpc();
    let source = Arc::new(key_source(&p));
    let mut h = Harness::with(p, cfg, source);
    h.wait(State::Up).await;
    h.client.network_changed();
    h.wait(State::Down).await;
    h.wait(State::Up).await;

    let claims: Vec<_> = h
        .provider
        .requests()
        .into_iter()
        .filter(|r| r.status == 200)
        .map(|r| r.key_claims.expect("a key token"))
        .collect();
    assert!(claims.len() >= 2, "{claims:?}");
    for c in &claims {
        assert_eq!(c.key, KEY_ID);
        assert_eq!(c.vpc, vpc);
        assert_eq!(c.aud, "localhost");
        assert!(c.exp > c.iat && c.exp - c.iat <= 300, "{c:?}");
    }
    let nonces: HashSet<_> = claims.iter().map(|c| c.nonce.clone()).collect();
    assert_eq!(nonces.len(), claims.len(), "a nonce was used twice");
    h.stop().await;
}

// A move back to HTTP/3 signs its own token rather than reusing the
// attempt's, which may have expired by the time the move comes.
#[tokio::test]
async fn cred_07_a_move_back_to_http3_signs_a_fresh_token() {
    let p = key_provider().await;
    p.set_h3(H3Mode::Refuse(503));
    let cfg = masque_config(&p, HttpMode::Auto);
    let source = Arc::new(key_source(&p));
    let mut h = Harness::with(p, cfg, source);
    h.wait(State::Fallback).await;
    h.provider.set_h3(H3Mode::Normal);
    h.wait(State::Up).await;

    let admitted: Vec<_> = h
        .provider
        .requests()
        .into_iter()
        .filter(|r| r.status == 200)
        .collect();
    let transports: Vec<_> = admitted.iter().map(|r| r.transport).collect();
    assert_eq!(transports, [Transport::H2, Transport::H3]);
    let h2 = admitted[0].key_claims.clone().expect("a key token");
    let h3 = admitted[1].key_claims.clone().expect("a key token");
    assert_ne!(h3.nonce, h2.nonce, "the move reused the attempt's token");
    assert!(h3.iat >= h2.iat, "{h2:?} {h3:?}");
    h.stop().await;
}

#[tokio::test]
async fn cred_08_bad_inputs_are_invalid_config() {
    let p = provider().await;
    let vpc = p.vpc();
    let bad_sources = [
        ConnectorKey::new(&KEY_SEED[..31], KEY_ID, vpc.as_str()),
        ConnectorKey::new(&[KEY_SEED.as_slice(), &[0]].concat(), KEY_ID, vpc.as_str()),
        ConnectorKey::new(&KEY_SEED, &KEY_ID.to_uppercase(), vpc.as_str()),
        ConnectorKey::new(&[9u8; 32], KEY_ID, vpc.as_str()),
    ];
    for r in bad_sources {
        assert_eq!(r.unwrap_err().kind(), &ErrorKind::InvalidConfig);
    }

    let client = |cfg: datum_connect::masque::Config, key: ConnectorKey| {
        Client::new(Config::new(cfg, Arc::new(key)))
    };
    let other_vpc = ConnectorKey::new(&KEY_SEED, KEY_ID, "other-ns/other-vpc").unwrap();
    let zero = key_source(&p).with_propagation(Duration::ZERO);
    for (cfg, key) in [
        (masque_config(&p, HttpMode::Auto), other_vpc),
        (masque_config(&p, HttpMode::Auto), zero),
        (
            datum_connect::masque::Config::new(format!("127.0.0.1:{}", p.port()), vpc.as_str()),
            key_source(&p),
        ),
        (
            datum_connect::masque::Config::new(format!("[::1]:{}", p.port()), vpc.as_str()),
            key_source(&p),
        ),
    ] {
        assert_eq!(
            client(cfg, key).unwrap_err().kind(),
            &ErrorKind::InvalidConfig
        );
    }
    assert!(client(masque_config(&p, HttpMode::Auto), key_source(&p)).is_ok());
}

/// Waits up to `limit` for the run to end, for scenarios longer than
/// [`WAIT`].
async fn result_within(h: &mut Harness, limit: Duration) -> Result<(), Error> {
    let run = h.run.take().expect("running");
    tokio::time::timeout(limit, run)
        .await
        .expect("run did not end")
        .expect("run panicked")
}

/// When the provider saw each request, from the first.
fn arrivals(h: &Harness) -> Vec<Duration> {
    let requests = h.provider.requests();
    let first = requests[0].at;
    requests.iter().map(|r| r.at - first).collect()
}

/// Whether `got` is within 400 ms after `want` seconds.
fn about(got: Duration, want: f64) -> bool {
    let want = Duration::from_secs_f64(want);
    got >= want && got < want + Duration::from_millis(400)
}

/// A retry wait starts when the previous refusal reaches the client. Local
/// request and scheduling delays apply once to that wait, rather than again
/// to every later wait. A refusal deadline is absolute, so its last arrival
/// stays measured from the first request.
fn assert_attempts(at: &[Duration], tries: &[f64], last_at_deadline: bool) {
    assert_eq!(at.len(), tries.len(), "{at:?}");
    assert!(about(at[0], tries[0]), "{at:?}");
    let timed = at.len() - usize::from(last_at_deadline);
    for i in 1..timed {
        let pause = tries[i] - tries[i - 1];
        assert!(about(at[i] - at[i - 1], pause), "{at:?}");
    }
    if last_at_deadline {
        let last = at.len() - 1;
        assert!(about(at[last], tries[last]), "{at:?}");
    }
}

#[test]
fn arrival_checks_do_not_accumulate_local_overhead() {
    // Arrivals from the Windows CI failure on 2026-12-19. Each retry wait
    // includes less than 100 ms of local overhead, but the sixth arrival is
    // 15 ms beyond the old cumulative 400 ms tolerance.
    let at = [
        0.0, 1.0798228, 3.1687123, 7.2448489, 15.3321232, 23.4156454, 30.0891113,
    ]
    .map(Duration::from_secs_f64);
    assert_attempts(&at, &[0.0, 1.0, 3.0, 7.0, 15.0, 23.0, 30.0], true);
}

#[test]
#[should_panic]
fn arrival_checks_reject_a_late_retry_wait() {
    let at = [0.0, 1.0, 3.5, 7.0].map(Duration::from_secs_f64);
    assert_attempts(&at, &[0.0, 1.0, 3.0, 7.0], false);
}

#[tokio::test]
async fn cred_09_refused_with_401_retries_then_comes_up() {
    let p = key_provider().await;
    // Not synced for 5 s: tries at 0, 1 and 3 s are refused, 7 s admitted.
    p.key_unknown_until(Some(Instant::now() + Duration::from_secs(5)));
    let cfg = masque_config(&p, HttpMode::H2);
    let source = Arc::new(key_source(&p));
    let mut h = Harness::with(p, cfg, source);
    let down = h.wait(State::Down).await.error.unwrap();
    assert_eq!(down.kind(), &ErrorKind::CredentialRefused);
    assert_eq!(down.http_status(), Some(401));
    h.wait(State::Up).await;
    let statuses: Vec<u16> = h.provider.requests().iter().map(|r| r.status).collect();
    assert_eq!(statuses, [401, 401, 401, 200]);
    let at = arrivals(&h);
    assert_attempts(&at, &[0.0, 1.0, 3.0, 7.0], false);
    h.stop().await;
}

/// A key the provider never knows, refused until `propagation` passes.
async fn refused_until_the_deadline(propagation: Option<Duration>, tries: &[f64]) {
    let p = provider().await;
    let cfg = masque_config(&p, HttpMode::H2);
    let mut source = key_source(&p);
    if let Some(d) = propagation {
        source = source.with_propagation(d);
    }
    let mut h = Harness::with(p, cfg, Arc::new(source));
    let r = result_within(&mut h, Duration::from_secs(45)).await;
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
    assert_eq!(h.client.state(), State::Revoked);
    let at = arrivals(&h);
    assert_attempts(&at, tries, true);
    assert!(h.provider.requests().iter().all(|r| r.status == 401));
}

#[tokio::test]
async fn cred_10_refused_at_the_default_deadline_revokes() {
    refused_until_the_deadline(None, &[0.0, 1.0, 3.0, 7.0, 15.0, 23.0, 30.0]).await;
}

#[tokio::test]
async fn cred_10_refused_at_a_configured_deadline_revokes() {
    refused_until_the_deadline(Some(Duration::from_secs(5)), &[0.0, 1.0, 3.0, 5.0]).await;
}

#[tokio::test]
async fn cred_11_refused_with_403_revokes_at_once() {
    let p = provider().await;
    // The key is authorized, but for another VPC.
    p.authorize_key(Some(AuthorizedKey {
        public_key: KEY_ID.to_owned(),
        vpc: "other-ns/other-vpc".to_owned(),
    }));
    let cfg = masque_config(&p, HttpMode::H2);
    let source = Arc::new(key_source(&p));
    let mut h = Harness::with(p, cfg, source);
    let revoked = h.wait(State::Revoked).await.error.unwrap();
    assert_eq!(revoked.kind(), &ErrorKind::Revoked);
    assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Revoked);
    let statuses: Vec<u16> = h.provider.requests().iter().map(|r| r.status).collect();
    assert_eq!(statuses, [403]);
}

#[tokio::test]
async fn cred_11_refused_with_403_on_a_move_revokes() {
    let p = key_provider().await;
    p.set_h3(H3Mode::Refuse(503));
    let cfg = masque_config(&p, HttpMode::Auto);
    let source = Arc::new(key_source(&p));
    let mut h = Harness::with(p, cfg, source);
    h.wait(State::Fallback).await;
    // The move back to HTTP/3 is refused with 403.
    h.provider.set_h3(H3Mode::Refuse(403));
    h.wait(State::Revoked).await;
    assert_eq!(h.result().await.unwrap_err().kind(), &ErrorKind::Revoked);
    let last = h.provider.requests().last().unwrap().clone();
    assert_eq!(last.status, 403);
}

#[tokio::test]
async fn cred_12_network_change_during_a_wait_keeps_the_deadline() {
    let p = provider().await;
    let cfg = masque_config(&p, HttpMode::H2);
    let source = Arc::new(key_source(&p).with_propagation(Duration::from_secs(6)));
    let mut h = Harness::with(p, cfg, source);
    // The second 401, at 1 s, starts a 2 s wait. Cut it short at 1.5 s.
    let log = h.provider.request_log();
    until("two refusals", || log.requests().len() == 2).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    h.client.network_changed();
    let r = result_within(&mut h, Duration::from_secs(20)).await;
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
    let at = arrivals(&h);
    // At once after the change, and the last try still at 6 s.
    assert!(about(at[2], 1.5), "{at:?}");
    assert!(about(*at.last().unwrap(), 6.0), "{at:?}");
}

#[tokio::test]
async fn cred_13_a_tunnel_that_comes_up_resets_the_deadline() {
    let p = key_provider().await;
    // Refused at 0 and 1 s; admitted at 3 s, the deadline.
    p.key_unknown_until(Some(Instant::now() + Duration::from_secs(2)));
    let cfg = masque_config(&p, HttpMode::H2);
    let source = Arc::new(key_source(&p).with_propagation(Duration::from_secs(3)));
    let mut h = Harness::with(p, cfg, source);
    h.wait(State::Up).await;
    let up = h.provider.requests().len();
    // Then the key goes away, and the session ends.
    h.provider.authorize_key(None);
    h.provider.end_session();
    let r = result_within(&mut h, Duration::from_secs(20)).await;
    assert_eq!(r.unwrap_err().kind(), &ErrorKind::Revoked);
    let requests = h.provider.requests();
    let later: Vec<Duration> = requests[up..]
        .iter()
        .map(|r| r.at - requests[up].at)
        .collect();
    // A full 3 s window again, from the first 401 after up.
    assert_eq!(later.len(), 3, "{later:?}");
    for (got, want) in later.iter().zip([0.0, 1.0, 3.0]) {
        assert!(about(*got, want), "{later:?}");
    }
}
