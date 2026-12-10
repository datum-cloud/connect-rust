// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The Datum Connect SDK contract's conformance suite: a controllable test
//! provider, helpers the scenarios share, and the pinned contract they
//! come from.

pub mod contract;
pub mod provider;

pub use provider::{
    AuthorizedKey, H3Mode, KeyClaims, ProviderOptions, RequestLog, RequestRecord, TestProvider,
};
