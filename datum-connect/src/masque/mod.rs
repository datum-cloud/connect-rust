// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The MASQUE CONNECT-IP tunnel (RFC 9484): HTTP/3, falling back to HTTP/2
//! and moving back to HTTP/3 without a reconnect.

pub(crate) mod assign;
pub(crate) mod capsule;
mod config;
mod h2;
mod h3;
pub(crate) mod packet;
pub(crate) mod request;
mod session;
mod tls;
mod tunnel;

pub use config::{Config, HttpMode};
pub(crate) use tunnel::Tunnel;

use crate::error::Error;

/// A failed attempt to open a session, and whether the other transport may
/// be tried.
#[derive(Debug)]
pub(crate) struct DialError {
    pub(crate) error: Error,
    pub(crate) try_other_transport: bool,
}

impl DialError {
    /// A failure the other HTTP version may get past. One the provider
    /// decided, such as a session ended for its credential or because
    /// another client took over, it won't. Nor will a session the provider
    /// admitted but assigned no IPv6 prefix: that ends the attempt with
    /// `NoAssignment`, and the next attempt comes after the backoff.
    pub(crate) fn new(error: Error) -> Self {
        let decided = error.is_terminal()
            || matches!(
                error.kind(),
                crate::ErrorKind::CredentialRefused | crate::ErrorKind::NoAssignment
            );
        Self {
            error,
            try_other_transport: !decided,
        }
    }
}
