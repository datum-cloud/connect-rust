// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The MASQUE tunnel's configuration.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderValue, Uri};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};

use super::request;
use crate::credential::Target;
use crate::error::Error;

/// Which HTTP versions the tunnel may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum HttpMode {
    /// HTTP/3, falling back to HTTP/2. The default.
    #[default]
    Auto,
    /// HTTP/3 only.
    H3,
    /// HTTP/2 only.
    H2,
}

/// The MASQUE tunnel's configuration: [`Config::new`] takes the required
/// fields, and the `with_` methods change the rest.
///
/// ```
/// use datum_connect::masque::{Config, HttpMode};
///
/// let config = Config::new("masque.example.net", "tenant-ns/vpc")
///     .with_endpoint("192.0.2.1:443")
///     .with_http(HttpMode::H2);
/// assert_eq!(config.endpoint.as_deref(), Some("192.0.2.1:443"));
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct Config {
    /// Required. The provider's authority, `host` or `host:port`, sent
    /// exactly as the provider expects it.
    pub authority: String,
    /// Required. The VPC to join, as `namespace/name`.
    pub vpc: String,
    /// Where to connect, as `host:port`, when it differs from the authority.
    pub endpoint: Option<String>,
    /// The TLS server name to verify, when it differs from the authority's
    /// host.
    pub server_name: Option<String>,
    /// PEM certificates that verify the provider, instead of the system's
    /// trust store.
    pub root_cas_pem: Option<Vec<u8>>,
    /// Which HTTP versions to use.
    pub http: HttpMode,
    /// How long a tunnel on HTTP/2 waits before trying to move back to
    /// HTTP/3, doubling after each failure up to 15 minutes. `None` never
    /// moves back. Zero is the same as `None`. Defaults to 30 seconds.
    pub h3_retry: Option<Duration>,
    /// Bounds one connection attempt: connecting and the request. Defaults
    /// to 15 seconds.
    pub dial_timeout: Duration,
    pub(crate) timers: Timers,
    pub(crate) send_sdk_version: bool,
}

/// The tunnel's internal waits. Only the conformance suite changes them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timers {
    /// How often an idle session proves the provider is there.
    pub(crate) keep_alive: Duration,
    /// How long a session lasts without hearing from the provider.
    pub(crate) idle: Duration,
    /// How long to wait for an IPv6 assignment.
    pub(crate) assignment_wait: Duration,
    /// How long to wait for routes once there is an address.
    pub(crate) route_grace: Duration,
    /// How long a move back to HTTP/3 may take once the HTTP/2 session
    /// ended.
    pub(crate) handoff_grace: Duration,
}

impl Default for Timers {
    fn default() -> Self {
        Self {
            keep_alive: Duration::from_secs(10),
            idle: Duration::from_secs(30),
            assignment_wait: Duration::from_secs(10),
            route_grace: Duration::from_secs(2),
            handoff_grace: Duration::from_secs(5),
        }
    }
}

impl Config {
    /// Shortens the tunnel's internal waits: keep-alive and silence, the
    /// waits for an assignment and routes, and the move-back handoff. For
    /// the conformance suite only.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn with_test_timers(
        mut self,
        keep_alive: Duration,
        idle: Duration,
        assignment_wait: Duration,
        route_grace: Duration,
        handoff_grace: Duration,
    ) -> Self {
        self.timers = Timers {
            keep_alive,
            idle,
            assignment_wait,
            route_grace,
            handoff_grace,
        };
        self
    }

    /// Leaves `galactic-sdk-version` out of requests, as an SDK that doesn't
    /// send it would. For the conformance suite only.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn without_sdk_version(mut self) -> Self {
        self.send_sdk_version = false;
        self
    }
}

impl Config {
    /// A configuration with the defaults and the two required fields.
    pub fn new(authority: impl Into<String>, vpc: impl Into<String>) -> Self {
        Self {
            authority: authority.into(),
            vpc: vpc.into(),
            endpoint: None,
            server_name: None,
            root_cas_pem: None,
            http: HttpMode::Auto,
            h3_retry: Some(DEFAULT_H3_RETRY),
            dial_timeout: DEFAULT_DIAL_TIMEOUT,
            timers: Timers::default(),
            send_sdk_version: true,
        }
    }

    /// Sets where to connect, as `host:port`, when it differs from the
    /// authority.
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// Sets the TLS server name to verify, when it differs from the
    /// authority's host.
    #[must_use]
    pub fn with_server_name(mut self, server_name: impl Into<String>) -> Self {
        self.server_name = Some(server_name.into());
        self
    }

    /// Sets the PEM certificates that verify the provider, instead of the
    /// system's trust store.
    #[must_use]
    pub fn with_root_cas_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.root_cas_pem = Some(pem.into());
        self
    }

    /// Sets which HTTP versions to use.
    #[must_use]
    pub fn with_http(mut self, http: HttpMode) -> Self {
        self.http = http;
        self
    }

    /// Sets how long a tunnel on HTTP/2 waits before trying to move back to
    /// HTTP/3. `None` never moves back.
    #[must_use]
    pub fn with_h3_retry(mut self, h3_retry: Option<Duration>) -> Self {
        self.h3_retry = h3_retry;
        self
    }

    /// Sets the bound on one connection attempt.
    #[must_use]
    pub fn with_dial_timeout(mut self, dial_timeout: Duration) -> Self {
        self.dial_timeout = dial_timeout;
        self
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("authority", &self.authority)
            .field("vpc", &self.vpc)
            .field("endpoint", &self.endpoint)
            .field("server_name", &self.server_name)
            .field("root_cas_pem", &self.root_cas_pem.as_ref().map(|_| "[set]"))
            .field("http", &self.http)
            .field("h3_retry", &self.h3_retry)
            .field("dial_timeout", &self.dial_timeout)
            .finish()
    }
}

pub(crate) const DEFAULT_H3_RETRY: Duration = Duration::from_secs(30);
pub(crate) const MAX_H3_RETRY: Duration = Duration::from_secs(15 * 60);
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// A validated configuration.
#[derive(Clone)]
pub(crate) struct Resolved {
    /// The request's URI, built from the authority.
    pub(crate) uri: Uri,
    /// The VPC, as the value of its request header.
    pub(crate) vpc: HeaderValue,
    /// Host and port to connect to.
    pub(crate) endpoint: (String, u16),
    pub(crate) server_name: ServerName<'static>,
    pub(crate) roots: Option<Arc<RootCertStore>>,
    pub(crate) http: HttpMode,
    pub(crate) h3_retry: Option<Duration>,
    pub(crate) dial_timeout: Duration,
    pub(crate) timers: Timers,
    pub(crate) send_sdk_version: bool,
    /// The client's `galactic-client-id`, the same on every session.
    pub(crate) client_id: String,
}

/// Splits `host[:port]`, with IPv6 literals in brackets, defaulting the
/// port to 443. The host must be an IP address or a DNS name, which rules
/// out whitespace, control characters and anything else a URI or a
/// resolver would refuse on every dial.
fn split_host_port(s: &str, what: &str) -> Result<(String, u16), Error> {
    let bad = || Error::invalid_config(format!("masque: {what} {s:?} is not host[:port]"));
    if s.is_empty() || s.contains(['/', '@', '?', '#', ' ']) {
        return Err(bad());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(bad)?;
        host.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
        let port = match after {
            "" => 443,
            p => p
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .ok_or_else(bad)?,
        };
        return Ok((host.to_owned(), port));
    }
    match s.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            let port = port.parse().map_err(|_| bad())?;
            host_name(host).ok_or_else(bad)?;
            Ok((host.to_owned(), port))
        }
        Some(_) => Err(bad()), // an IPv6 literal without brackets
        None => {
            host_name(s).ok_or_else(bad)?;
            Ok((s.to_owned(), 443))
        }
    }
}

/// `host` as an IP address or a DNS name, if it is one.
fn host_name(host: &str) -> Option<ServerName<'static>> {
    ServerName::try_from(host.to_owned()).ok()
}

/// Whether `vpc` is `namespace/name` in visible ASCII: no whitespace, no
/// control characters and nothing a header value can't carry.
fn valid_vpc(vpc: &str) -> bool {
    let Some((ns, name)) = vpc.split_once('/') else {
        return false;
    };
    !ns.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && vpc.bytes().all(|b| b.is_ascii_graphic())
}

impl Config {
    /// The authority's host and the VPC, which a signing credential source
    /// binds its tokens to.
    pub(crate) fn target(&self) -> Result<Target, Error> {
        let (host, _) = split_host_port(&self.authority, "authority")?;
        Ok(Target::new(host, self.vpc.as_str()))
    }

    pub(crate) fn resolve(self) -> Result<Resolved, Error> {
        let (auth_host, auth_port) = split_host_port(&self.authority, "authority")?;
        let endpoint = match &self.endpoint {
            Some(e) => split_host_port(e, "endpoint")?,
            None => (auth_host.clone(), auth_port),
        };
        // Everything a dial builds from the configuration is built here,
        // so a configuration that resolves can't fail a dial by itself.
        let uri = Uri::builder()
            .scheme("https")
            .authority(self.authority.as_str())
            .path_and_query(request::PATH)
            .build()
            .map_err(|e| {
                Error::invalid_config(format!(
                    "masque: authority {:?} is not host[:port]",
                    self.authority
                ))
                .with_source(e)
            })?;
        if !valid_vpc(&self.vpc) {
            return Err(Error::invalid_config(format!(
                "masque: vpc {:?} must be namespace/name, without spaces or control characters",
                self.vpc
            )));
        }
        let vpc = HeaderValue::try_from(self.vpc.as_str()).map_err(|_| {
            Error::invalid_config(format!(
                "masque: vpc {:?} is not a valid header value",
                self.vpc
            ))
        })?;
        let sni = self.server_name.clone().unwrap_or(auth_host);
        let server_name = host_name(&sni).ok_or_else(|| {
            Error::invalid_config(format!("masque: server name {sni:?} is invalid"))
        })?;
        let roots = match &self.root_cas_pem {
            None => None,
            Some(pem) => {
                let certs = CertificateDer::pem_slice_iter(pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| Error::invalid_config("masque: root CAs are not valid PEM"))?;
                if certs.is_empty() {
                    return Err(Error::invalid_config(
                        "masque: root CAs hold no certificate",
                    ));
                }
                let mut store = RootCertStore::empty();
                for cert in certs {
                    store.add(cert).map_err(|e| {
                        Error::invalid_config("masque: a root CA is not a usable certificate")
                            .with_source(e)
                    })?;
                }
                Some(Arc::new(store))
            }
        };
        if self.dial_timeout.is_zero() {
            return Err(Error::invalid_config(
                "masque: dial timeout must be more than zero",
            ));
        }
        // An h3Retry of 0 turns the move back to HTTP/3 off, as `None` does.
        let h3_retry = self.h3_retry.filter(|d| !d.is_zero());
        Ok(Resolved {
            uri,
            vpc,
            endpoint,
            server_name,
            roots,
            http: self.http,
            h3_retry,
            dial_timeout: self.dial_timeout,
            timers: self.timers,
            send_sdk_version: self.send_sdk_version,
            client_id: request::new_client_id()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    // MASQUE-01: configuration without authority or vpc is rejected.
    #[test]
    fn masque_01_requires_authority_and_vpc() {
        for (a, v) in [
            ("", "ns/vpc"),
            ("masque.example.net", ""),
            ("masque.example.net", "novpc"),
            ("masque.example.net", "/vpc"),
            ("masque.example.net", "ns/"),
            ("masque.example.net", "a/b/c"),
            ("https://masque.example.net", "ns/vpc"),
            ("masque.example.net:notaport", "ns/vpc"),
            ("2001:db8::1", "ns/vpc"),
        ] {
            let err = Config::new(a, v).resolve().err().unwrap();
            assert_eq!(err.kind(), &ErrorKind::InvalidConfig, "{a} {v}");
        }
    }

    // A value that would fail every dial is rejected up front: anything
    // http::HeaderValue or http::Uri refuses, and control characters.
    #[test]
    fn rejects_what_a_dial_would_refuse() {
        let ok = "masque.example.net";
        let mut bad_vpcs: Vec<String> = [
            "ns/vpc\r",
            "ns/vpc\n",
            "ns/vpc\r\nx-injected: 1",
            "ns/v pc",
            "ns /vpc",
            "ns/vpc\t",
            "\tns/vpc",
            "ns/vpc\0",
            "ns/vpc\u{7f}",
            "ns/vpc\u{85}",
            "ns/vp\u{e9}",
            "ns/vpc\u{2028}",
        ]
        .map(str::to_owned)
        .to_vec();
        // Every byte a header value refuses, and every control character.
        for b in (0u8..=0x20).chain([0x7f]) {
            bad_vpcs.push(format!("ns/v{}c", char::from(b)));
        }
        for v in &bad_vpcs {
            let err = Config::new(ok, v.as_str()).resolve().err().unwrap();
            assert_eq!(err.kind(), &ErrorKind::InvalidConfig, "{v:?}");
        }

        let mut bad_hosts: Vec<String> = [
            "masque.example.net\r",
            "masque.example.net\n:443",
            "masque .example.net",
            "masque.example.net\t",
            "masque\0.example.net",
            "masque<.example.net",
            "masque\"example.net",
            "masque{}.example.net",
            "masque\\example.net",
            "masque^example.net",
            "masque`example.net",
            "masque|example.net",
            "masque%20example.net",
            "m\u{e4}sque.example.net",
            "masque.example.net:",
            "masque.example.net:65536",
            ":443",
            "[2001:db8::1",
            "[2001:db8::1]x",
            "[masque.example.net]",
            "[]:443",
            "user@masque.example.net",
            "masque.example.net/path",
            "masque.example.net?q",
            "masque.example.net#f",
            "masque..example.net",
        ]
        .map(str::to_owned)
        .to_vec();
        for b in (0u8..=0x20).chain([0x7f]) {
            bad_hosts.push(format!("masque{}.example.net", char::from(b)));
        }
        for h in &bad_hosts {
            // As the authority, with and without a separate server name,
            // and as the endpoint.
            let err = Config::new(h.as_str(), "ns/vpc").resolve().err().unwrap();
            assert_eq!(err.kind(), &ErrorKind::InvalidConfig, "authority {h:?}");
            let mut c = Config::new(h.as_str(), "ns/vpc");
            c.server_name = Some("provider.example".into());
            let err = c.resolve().err().unwrap();
            assert_eq!(err.kind(), &ErrorKind::InvalidConfig, "authority {h:?}");
            let mut c = Config::new(ok, "ns/vpc");
            c.endpoint = Some(h.clone());
            let err = c.resolve().err().unwrap();
            assert_eq!(err.kind(), &ErrorKind::InvalidConfig, "endpoint {h:?}");
        }
        for sni in ["provider.example\r", "provider example", "", "a/b"] {
            let mut c = Config::new(ok, "ns/vpc");
            c.server_name = Some(sni.into());
            let err = c.resolve().err().unwrap();
            assert_eq!(err.kind(), &ErrorKind::InvalidConfig, "server name {sni:?}");
        }
    }

    // What resolves is what a dial sends: the URI and the VPC header are
    // built once, here.
    #[test]
    fn resolved_carries_the_request_parts() {
        for (authority, uri) in [
            (
                "masque.example.net",
                "https://masque.example.net/.well-known/masque/ip/*/*/",
            ),
            (
                "masque.example.net:8443",
                "https://masque.example.net:8443/.well-known/masque/ip/*/*/",
            ),
            (
                "[2001:db8::1]:8443",
                "https://[2001:db8::1]:8443/.well-known/masque/ip/*/*/",
            ),
            ("192.0.2.1", "https://192.0.2.1/.well-known/masque/ip/*/*/"),
        ] {
            let r = Config::new(authority, "tenant-1/vpc_a.b")
                .resolve()
                .unwrap();
            assert_eq!(r.uri.to_string(), uri);
            assert_eq!(r.vpc, "tenant-1/vpc_a.b");
        }
    }

    #[test]
    fn rejects_roots_that_are_not_certificates() {
        // Valid PEM, but not a certificate a trust store can use.
        let mut c = Config::new("masque.example.net", "ns/vpc");
        c.root_cas_pem =
            Some(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_vec());
        let err = c.resolve().err().unwrap();
        assert_eq!(err.kind(), &ErrorKind::InvalidConfig);
    }

    #[test]
    fn resolves_defaults() {
        let r = Config::new("masque.example.net", "ns/vpc")
            .resolve()
            .unwrap();
        assert_eq!(r.endpoint, ("masque.example.net".to_owned(), 443));
        let mut c = Config::new("[2001:db8::1]:8443", "ns/vpc");
        c.server_name = Some("provider.example".into());
        let r = c.resolve().unwrap();
        assert_eq!(r.endpoint, ("2001:db8::1".to_owned(), 8443));
        let mut c = Config::new("masque.example.net", "ns/vpc");
        c.endpoint = Some("127.0.0.1:4433".into());
        assert_eq!(c.resolve().unwrap().endpoint, ("127.0.0.1".into(), 4433));
    }

    // An h3Retry of 0 turns the move back off, as `None` does.
    #[test]
    fn zero_h3_retry_turns_the_move_back_off() {
        let mut c = Config::new("masque.example.net", "ns/vpc");
        c.h3_retry = Some(Duration::ZERO);
        assert_eq!(c.resolve().unwrap().h3_retry, None);
    }

    #[test]
    fn rejects_bad_roots_and_timers() {
        let mut c = Config::new("masque.example.net", "ns/vpc");
        c.root_cas_pem = Some(b"not pem".to_vec());
        assert!(c.resolve().is_err());
        let mut c = Config::new("masque.example.net", "ns/vpc");
        c.dial_timeout = Duration::ZERO;
        assert!(c.resolve().is_err());
    }
}
