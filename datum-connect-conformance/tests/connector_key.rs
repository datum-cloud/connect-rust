// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The Connector-key credential source, against a provider that checks its
//! tokens as Galactic's MASQUE authority does.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use datum_connect::credential::ConnectorKey;
use datum_connect::masque::HttpMode;
use datum_connect::{Client, Config, ErrorKind, State};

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
fn connector_key_signs_galactics_test_vector() {
    let key = ConnectorKey::new(&KEY_SEED, KEY_ID, VECTOR_VPC).unwrap();
    let nonce: [u8; 16] = std::array::from_fn(|i| i as u8);
    let token = key.sign_at(VECTOR_AUD, VECTOR_IAT, &nonce).unwrap();
    assert_eq!(token.as_str(), VECTOR_TOKEN);
}

#[tokio::test]
async fn connector_key_signs_a_fresh_token_for_every_attempt() {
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

#[tokio::test]
async fn connector_key_bad_inputs_are_invalid_config() {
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
