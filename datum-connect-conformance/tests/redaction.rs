// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The contract's logging rule: no credential, grant or authorization header
//! in any log, at any level. Runs sessions over both transports, refusals
//! and a move back, plus a failing credential source, with every crate
//! logging at TRACE.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use common::*;
use datum_connect::credential::{BearerToken, Callback, Static};
use datum_connect::masque::TransportMode;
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

    let p = provider().await;
    let cfg = masque_config(&p, TransportMode::Auto);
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

    let out = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
    assert!(
        out.len() > 1000,
        "expected TRACE output, got {} bytes",
        out.len()
    );
    assert!(out.contains("credential source failed"));
    for secret in [token, wrong, SOURCE_ERROR_DETAIL, "Bearer "] {
        assert!(!out.contains(secret), "logs contain {secret:?}");
    }
}
