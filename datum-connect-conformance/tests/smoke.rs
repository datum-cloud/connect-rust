// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! A quick end-to-end check of both transports.

#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use datum_connect::masque::TransportMode;
use datum_connect::{State, Transport};

#[tokio::test]
async fn up_over_h3_and_h2() {
    for (mode, state, transport) in [
        (TransportMode::H3, State::Up, Transport::H3),
        (TransportMode::H2, State::Up, Transport::H2),
    ] {
        let mut h = Harness::new(mode).await;
        let up = h.wait(state).await;
        assert_eq!(up.path.unwrap().transport, transport);
        let sent = h.send(DST, 200, 64).await;
        let got = h.recv().await;
        assert_eq!(&got[8..24], &sent[24..40]);
        h.stop().await;
    }
}
