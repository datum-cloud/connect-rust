// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The contract's logging rule, and CRED-14: no credential, grant,
//! Connector-key seed, signed token or authorization header in any log, at
//! any level. Runs sessions over both transports, refusals and a move
//! back, plus a failing credential source and a Connector key, with every
//! crate logging at TRACE. A Connector-key setup error and the source's
//! `Debug`, logged as an application would, are checked too.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use datum_connect::credential::{BearerToken, Callback, ConnectorKey, Static};
use datum_connect::masque::HttpMode;
use datum_connect::{Error, ErrorKind, State};
use datum_connect_conformance::H3Mode;

const SOURCE_ERROR_DETAIL: &str = "synthetic-credential-in-source-error";

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cred_14_no_credentials_or_key_secrets_in_trace_logs() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let token = "conformance-token";
    let wrong = "wrong-credential-value";

    // Up on each transport, with traffic.
    for mode in [HttpMode::H3, HttpMode::H2] {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        h.send(DST, 100, 64).await;
        h.recv().await;
        h.stop().await;
    }
    // A fallback and a move back.
    let p = provider().await;
    p.set_h3(H3Mode::Refuse(503));
    let cfg = masque_config(&p, HttpMode::Auto);
    let mut h = Harness::with(p, cfg, Arc::new(Static::new(token).unwrap()));
    h.wait(State::Fallback).await;
    h.provider.set_h3(H3Mode::Normal);
    h.wait(State::Up).await;
    h.stop().await;
    // A refused credential.
    let p = provider().await;
    let cfg = masque_config(&p, HttpMode::Auto);
    let mut h = Harness::with(p, cfg, Arc::new(Static::new(wrong).unwrap()));
    h.wait(State::Revoked).await;
    let _ = h.result().await;

    let p = provider().await;
    let cfg = masque_config(&p, HttpMode::Auto);
    let fetched = AtomicBool::new(false);
    let source = Callback::new(move || {
        let refetch = fetched.swap(true, Ordering::Relaxed);
        async move {
            if refetch {
                Err(Error::new(ErrorKind::InvalidConfig, SOURCE_ERROR_DETAIL))
            } else {
                BearerToken::new(wrong)
            }
        }
    });
    let mut h = Harness::with(p, cfg, Arc::new(source));
    let error = h.wait(State::Down).await.error.unwrap();
    assert_eq!(error.kind(), &ErrorKind::Transient);
    assert_eq!(error.to_string(), "credential source failed");
    h.stop().await;

    // A Connector key: accepted, then refused for a key the provider
    // doesn't know.
    let p = key_provider().await;
    let cfg = masque_config(&p, HttpMode::Auto);
    let source = Arc::new(key_source(&p));
    let mut h = Harness::with(p, cfg, source);
    h.wait(State::Up).await;
    h.stop().await;
    let p = provider().await;
    let cfg = masque_config(&p, HttpMode::Auto);
    let source = Arc::new(key_source(&p).with_propagation(Duration::from_secs(1)));
    let mut h = Harness::with(p, cfg, source);
    h.wait(State::Revoked).await;
    let _ = h.result().await;
    let seed_hex: String = KEY_SEED.iter().map(|b| format!("{b:02x}")).collect();

    // A setup error and a source, logged as an application would. The
    // seed's hex in the key ID slot, an easy swap since both are 64 hex
    // characters, is refused without the error quoting it.
    let swapped = ConnectorKey::new(&KEY_SEED, &seed_hex, "tenant/vpc").unwrap_err();
    assert_eq!(swapped.kind(), &ErrorKind::InvalidConfig);
    for printed in [swapped.to_string(), format!("{swapped:?}")] {
        assert!(!printed.contains(&seed_hex), "{printed}");
    }
    tracing::error!(error = %swapped, detail = ?swapped, "connector key setup failed");
    let source = ConnectorKey::new(&KEY_SEED, KEY_ID, "tenant/vpc").unwrap();
    tracing::info!(source = ?source, "connector key source");

    let out = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
    assert!(
        out.len() > 1000,
        "expected TRACE output, got {} bytes",
        out.len()
    );
    assert!(out.contains("credential source failed"));
    assert!(out.contains("connector key setup failed"));
    assert!(out.contains(KEY_ID), "the source's Debug was logged");
    for secret in [
        token,
        wrong,
        SOURCE_ERROR_DETAIL,
        "Bearer ",
        "dck1.",
        &seed_hex,
    ] {
        assert!(!out.contains(secret), "logs contain {secret:?}");
    }
}
