// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The Datum Connect SDK: connect an application or a device outside Datum's
//! platform to a Galactic VPC (gVPC) through a MASQUE CONNECT-IP tunnel.
//!
//! The SDK implements the Datum Connect SDK contract, version
//! [`CONTRACT_VERSION`].
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use datum_connect::credential::GrantSource;
//! use datum_connect::{Client, Config, Device, State, masque};
//!
//! # async fn example() -> Result<(), datum_connect::Error> {
//! let client = Client::new(Config::new(
//!     masque::Config::new("masque.example.net", "tenant-ns/vpc"),
//!     Arc::new(GrantSource::file("/etc/datum/grant.json")),
//! ))?;
//!
//! let mut events = client.events();
//! tokio::spawn(async move {
//!     while let Some(e) = events.recv().await {
//!         if matches!(e.state, State::Up | State::Fallback) {
//!             println!("{}: {}", e.state, e.network.unwrap());
//!         }
//!     }
//! });
//!
//! // The application sends outbound packets through tx and reads inbound packets from rx.
//! let (device, _tx, _rx) = Device::packets(64);
//! // Ends on client.stop(), or with the terminal error.
//! client.run(device).await
//! # }
//! ```

#![deny(unsafe_code)]

mod client;
pub mod credential;
pub mod device;
mod error;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
pub mod masque;
#[cfg(feature = "netconfig")]
pub mod netconfig;
mod network;

pub use client::{Backoff, Client, Config, Event, Events, State};
pub use device::Device;
pub use error::{Error, ErrorKind};
pub use network::{INNER_MTU, Network, Path, Stats, Transport};

/// The version of the Datum Connect SDK contract this SDK meets. It is sent
/// to the provider on every connection.
pub const CONTRACT_VERSION: &str = "0.2";

/// The SDK's build version.
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");
