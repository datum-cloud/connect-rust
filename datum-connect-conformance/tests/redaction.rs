// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The contract's logging rule: no credential, grant or authorization header
//! in any log, at any level. Runs sessions over both transports, refusals
//! and a move back with every crate logging at TRACE, then searches the
//! output for the tokens.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use common::*;
use datum_connect::State;
use datum_connect::credential::Static;
use datum_connect::masque::TransportMode;
use datum_connect_conformance::H3Mode;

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
async fn no_credentials_in_trace_logs() {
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
    for mode in [TransportMode::H3, TransportMode::H2] {
        let mut h = Harness::new(mode).await;
        h.wait(State::Up).await;
        h.send(DST, 100, 64).await;
        h.recv().await;
        h.stop().await;
    }
    // A fallback and a move back.
    let p = provider().await;
    p.set_h3(H3Mode::Refuse(503));
    let cfg = masque_config(&p, TransportMode::Auto);
    let mut h = Harness::with(p, cfg, Arc::new(Static::new(token).unwrap()));
    h.wait(State::Fallback).await;
    h.provider.set_h3(H3Mode::Normal);
    h.wait(State::Up).await;
    h.stop().await;
    // A refused credential.
    let p = provider().await;
    let cfg = masque_config(&p, TransportMode::Auto);
    let mut h = Harness::with(p, cfg, Arc::new(Static::new(wrong).unwrap()));
    h.wait(State::Revoked).await;
    let _ = h.result().await;

    let out = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
    assert!(
        out.len() > 1000,
        "expected TRACE output, got {} bytes",
        out.len()
    );
    for secret in [token, wrong, "Bearer "] {
        assert!(!out.contains(secret), "logs contain {secret:?}");
    }
}
