// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The flags the examples share: how to reach the MASQUE provider and which
//! credential to use. Every flag can also come from an environment
//! variable, so the examples run from a `.env` file without arguments. It
//! is example code, not part of the SDK's API.

use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Args;
use datum_connect::credential::GrantSource;
use datum_connect::masque::{self, TransportMode};

/// The shared settings.
#[derive(Debug, Args)]
pub(crate) struct Flags {
    /// host:port to dial; default the authority on port 443
    #[arg(long, env = "MASQUE_ENDPOINT")]
    endpoint: Option<String>,
    /// The :authority the provider expects, exactly as configured there
    #[arg(long, env = "MASQUE_AUTHORITY")]
    authority: String,
    /// TLS server name to verify; default the authority's host
    #[arg(long, env = "MASQUE_SERVER_NAME")]
    server_name: Option<String>,
    /// PEM file of the CA that signs the provider's certificate; default
    /// the platform's trust store
    #[arg(long = "ca", env = "MASQUE_CA_FILE")]
    ca_file: Option<PathBuf>,
    /// Galactic-VPC selector, namespace/name; default the grant JSON's vpc
    #[arg(long, env = "MASQUE_VPC")]
    vpc: Option<String>,
    /// File holding the credential or the grant JSON, reread on every
    /// connect
    #[arg(long, env = "MASQUE_CREDENTIAL_FILE")]
    credential_file: Option<PathBuf>,
    /// Environment variable holding the credential or the grant JSON, when
    /// no file is given
    #[arg(long, default_value = "MASQUE_CREDENTIAL")]
    credential_env: String,
    /// auto, h3 or h2
    #[arg(long, env = "MASQUE_TRANSPORT", default_value = "auto", value_parser = parse_transport)]
    pub(crate) transport: TransportMode,
    /// After falling back to HTTP/2, wait this long before moving back to
    /// HTTP/3, such as 30s or 2m; negative turns it off [default: 30s]
    #[arg(long, env = "MASQUE_H3_RETRY", allow_hyphen_values = true, value_parser = parse_h3_retry)]
    h3_retry: Option<H3Retry>,
    /// error, warn, info, debug or trace
    #[arg(long, env = "MASQUE_LOG_LEVEL", default_value = "info")]
    log_level: tracing::Level,
}

/// What the flags build: the MASQUE configuration and the credential
/// source.
pub(crate) struct Settings {
    pub(crate) masque: masque::Config,
    pub(crate) credential: Arc<GrantSource>,
}

impl Flags {
    /// Sends the SDK's logs, and the example's, to stderr at the
    /// `--log-level`.
    pub(crate) fn init_logging(&self) {
        tracing_subscriber::fmt()
            .with_max_level(self.log_level)
            .with_writer(std::io::stderr)
            .init();
    }

    /// Builds the MASQUE configuration and credential source. The VPC
    /// comes from `--vpc`, or else from the grant.
    pub(crate) async fn settings(&self) -> Result<Settings, Box<dyn Error>> {
        let credential = Arc::new(match &self.credential_file {
            Some(path) => GrantSource::file(path),
            None => GrantSource::env(&self.credential_env),
        });

        // The grant names its VPC, so --vpc is needed only to override it
        // or when the credential is bare.
        let vpc = match &self.vpc {
            Some(vpc) => vpc.clone(),
            None => credential.grant().await?.vpc.ok_or(
                "no VPC: set --vpc ($MASQUE_VPC), or use the grant JSON as the credential",
            )?,
        };

        let mut cfg = masque::Config::new(&self.authority, vpc);
        cfg.endpoint = self.endpoint.clone();
        cfg.server_name = self.server_name.clone();
        cfg.transport = self.transport;
        if let Some(path) = &self.ca_file {
            let pem = std::fs::read(path).map_err(|e| format!("--ca {}: {e}", path.display()))?;
            cfg.root_cas_pem = Some(pem);
        }
        match self.h3_retry {
            Some(H3Retry::Off) => cfg.h3_retry = None,
            Some(H3Retry::After(d)) => cfg.h3_retry = Some(d),
            None => {}
        }
        Ok(Settings {
            masque: cfg,
            credential,
        })
    }
}

/// The `--h3-retry` value.
#[derive(Debug, Clone, Copy)]
enum H3Retry {
    Off,
    After(Duration),
}

fn parse_transport(s: &str) -> Result<TransportMode, String> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(TransportMode::Auto),
        "h3" => Ok(TransportMode::H3),
        "h2" => Ok(TransportMode::H2),
        _ => Err("must be auto, h3 or h2".into()),
    }
}

fn parse_h3_retry(s: &str) -> Result<H3Retry, String> {
    if s.starts_with('-') {
        return Ok(H3Retry::Off);
    }
    match parse_duration(s)? {
        d if d.is_zero() => Err("must be more than zero, or negative to turn it off".into()),
        d => Ok(H3Retry::After(d)),
    }
}

/// Parses a duration such as `200ms`, `30s`, `1.5m` or `2h`.
pub(crate) fn parse_duration(s: &str) -> Result<Duration, String> {
    let bad = || format!("{s:?} is not a duration such as 200ms, 30s, 2m or 1h");
    let split = s.find(|c: char| c.is_ascii_alphabetic()).ok_or_else(bad)?;
    let (num, unit) = s.split_at(split);
    let n: f64 = num.parse().map_err(|_| bad())?;
    let secs = match unit {
        "ms" => n / 1000.0,
        "s" => n,
        "m" => n * 60.0,
        "h" => n * 3600.0,
        _ => return Err(bad()),
    };
    Duration::try_from_secs_f64(secs).map_err(|_| bad())
}
