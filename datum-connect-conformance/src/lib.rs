// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The Datum Connect SDK contract's conformance suite: a controllable test
//! provider, and helpers the scenarios share.

pub mod provider;

pub use provider::{H3Mode, ProviderOptions, RequestLog, RequestRecord, TestProvider};
