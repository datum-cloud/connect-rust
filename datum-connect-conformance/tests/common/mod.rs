// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! What every scenario shares: a provider, a client with short timers, a
//! packet I/O device, and waits that fail with a message instead of hanging.

#![allow(clippy::unwrap_used)]
#![allow(dead_code, unreachable_pub)]

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use datum_connect::credential::{ConnectorKey, CredentialSource, Static};
use datum_connect::device::{PacketReceiver, PacketSender};
use datum_connect::masque::{self, HttpMode};
use datum_connect::{Backoff, Client, Config, Device, Error, Event, Events, State};
use datum_connect_conformance::provider::wire;
use datum_connect_conformance::{AuthorizedKey, ProviderOptions, TestProvider};
use tokio::task::JoinHandle;

/// The longest any wait in a scenario may take.
pub const WAIT: Duration = Duration::from_secs(20);

/// The credential the provider accepts until a test rotates it.
pub const TOKEN: &str = "conformance-token";

// Fixtures use the documentation ranges (RFC 3849, RFC 5737).
/// The prefix the provider assigns by default.
pub const PREFIX: &str = "2001:db8:1::/96";
/// The client's address in [`PREFIX`].
pub const SRC: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
/// The route the provider advertises by default.
pub const ROUTE: &str = "2001:db8:ff::/48";
/// An address inside [`ROUTE`].
pub const DST: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xff, 0, 0, 0, 0, 9);
/// A second prefix, for a changed assignment.
pub const PREFIX_2: &str = "2001:db8:2::/96";
/// A second route, and an address inside it.
pub const ROUTE_2: &str = "2001:db8:40::/48";
pub const DST_2: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x40, 0, 0, 0, 0, 7);
/// An address outside every prefix and route the suite uses.
pub const OUTSIDE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x99, 0, 0, 0, 0, 1);

/// The seed of Galactic's Connector-key test vector: 0x00 to 0x1f.
pub const KEY_SEED: [u8; 32] = {
    let mut seed = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        seed[i] = i as u8;
        i += 1;
    }
    seed
};
/// The key ID of [`KEY_SEED`]: the lowercase hex of its public key.
pub const KEY_ID: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";

/// A provider that accepts the tokens of [`KEY_SEED`] for its VPC.
pub async fn key_provider() -> TestProvider {
    let p = provider().await;
    p.authorize_key(Some(AuthorizedKey {
        public_key: KEY_ID.to_owned(),
        vpc: p.vpc(),
    }));
    p
}

/// A Connector-key source of [`KEY_SEED`] for `p`'s VPC.
pub fn key_source(p: &TestProvider) -> ConnectorKey {
    ConnectorKey::new(&KEY_SEED, KEY_ID, p.vpc()).unwrap()
}

pub fn backoff() -> Backoff {
    Backoff::new(Duration::from_millis(50), Duration::from_millis(400))
}

/// A backoff long enough that anything "at once" is seconds ahead of it.
pub fn long_backoff() -> Backoff {
    Backoff::new(Duration::from_secs(30), Duration::from_secs(30))
}

/// A MASQUE configuration for `p` with the suite's short timers.
pub fn masque_config(p: &TestProvider, transport: HttpMode) -> masque::Config {
    p.masque_config()
        .with_test_timers(
            Duration::from_millis(500),
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_millis(200),
            Duration::from_secs(1),
        )
        .with_http(transport)
        .with_dial_timeout(Duration::from_secs(2))
        .with_h3_retry(Some(Duration::from_millis(500)))
}

pub struct Harness {
    pub provider: TestProvider,
    pub client: Client,
    pub events: Events,
    pub tx: PacketSender,
    pub rx: PacketReceiver,
    pub run: Option<JoinHandle<Result<(), Error>>>,
}

pub async fn provider() -> TestProvider {
    TestProvider::start(ProviderOptions::default())
        .await
        .expect("start provider")
}

impl Harness {
    /// A provider and a client with a static credential, not yet running.
    pub async fn new(transport: HttpMode) -> Harness {
        let p = provider().await;
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let cfg = masque_config(&p, transport);
        Self::with(p, cfg, cred)
    }

    pub fn with(
        provider: TestProvider,
        masque: masque::Config,
        credential: Arc<dyn CredentialSource>,
    ) -> Harness {
        Self::with_backoff(provider, masque, credential, backoff())
    }

    /// Like [`Harness::new`], with a device that queues at most `capacity`
    /// packets each way.
    pub async fn with_queue(transport: HttpMode, capacity: usize) -> Harness {
        let p = provider().await;
        let cred = Arc::new(Static::new(p.token()).unwrap());
        let cfg = masque_config(&p, transport);
        Self::start(p, cfg, cred, backoff(), capacity)
    }

    pub fn with_backoff(
        provider: TestProvider,
        masque: masque::Config,
        credential: Arc<dyn CredentialSource>,
        backoff: Backoff,
    ) -> Harness {
        Self::start(provider, masque, credential, backoff, 64)
    }

    fn start(
        provider: TestProvider,
        masque: masque::Config,
        credential: Arc<dyn CredentialSource>,
        backoff: Backoff,
        capacity: usize,
    ) -> Harness {
        let client =
            Client::new(Config::new(masque, credential).with_backoff(backoff)).expect("client");
        client.set_stable_after(Duration::from_secs(60));
        let events = client.events();
        let (dev, tx, rx) = Device::packets(capacity);
        let c = client.clone();
        let run = Some(tokio::spawn(async move { c.run(dev).await }));
        Harness {
            provider,
            client,
            events,
            tx,
            rx,
            run,
        }
    }

    /// Waits for an event in `state`, skipping others.
    pub async fn wait(&mut self, state: State) -> Event {
        wait_state(&mut self.events, state).await
    }

    /// Waits for the run to end and returns its result.
    pub async fn result(&mut self) -> Result<(), Error> {
        let run = self.run.take().expect("running");
        tokio::time::timeout(WAIT, run)
            .await
            .expect("run did not end")
            .expect("run panicked")
    }

    /// Stops the client and checks both sides agree: the run ends without
    /// an error, and the provider sees its session close.
    pub async fn stop(mut self) {
        self.client.stop();
        if self.run.is_some() {
            self.result().await.expect("stop is not an error");
        }
        let p = &self.provider;
        until("the provider's session to close", || !p.has_session()).await;
    }

    /// Waits for the next event, whatever its state.
    pub async fn next_event(&mut self) -> Event {
        next_event(&mut self.events).await
    }

    /// Sends a packet from the client's address to `dst`.
    pub async fn send(&self, dst: Ipv6Addr, len: usize, hop: u8) -> Vec<u8> {
        let p = wire::ipv6_packet(SRC, dst, len, hop);
        self.tx.send(Bytes::from(p.clone())).await.unwrap();
        p
    }

    /// Receives the next packet from the tunnel.
    pub async fn recv(&mut self) -> Bytes {
        tokio::time::timeout(WAIT, self.rx.recv())
            .await
            .expect("no packet from the tunnel")
            .expect("device closed")
    }

    /// Whether no packet arrives within `d`.
    pub async fn quiet_for(&mut self, d: Duration) -> bool {
        tokio::time::timeout(d, self.rx.recv()).await.is_err()
    }
}

/// Waits for the next event, whatever its state.
pub async fn next_event(events: &mut Events) -> Event {
    tokio::time::timeout(WAIT, events.recv())
        .await
        .unwrap_or_else(|_| panic!("no event within {WAIT:?}"))
        .expect("client gone")
}

pub async fn wait_state(events: &mut Events, state: State) -> Event {
    let fut = async {
        loop {
            let e = events.recv().await.expect("client gone");
            if e.state == state {
                return e;
            }
        }
    };
    tokio::time::timeout(WAIT, fut)
        .await
        .unwrap_or_else(|_| panic!("no {state} event within {WAIT:?}"))
}

/// The gaps between consecutive requests the provider saw.
pub fn request_gaps(p: &TestProvider) -> Vec<Duration> {
    let at: Vec<_> = p.requests().iter().map(|r| r.at).collect();
    at.windows(2).map(|w| w[1] - w[0]).collect()
}

/// Waits until `cond` holds.
pub async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    let fut = async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(WAIT, fut)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}
