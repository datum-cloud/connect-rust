// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The CONNECT-IP request, and what the provider's answer means.

use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use zeroize::Zeroizing;

use super::config::Resolved;
use crate::credential::BearerToken;
use crate::error::{Error, ErrorKind};
use crate::network::Transport;
use crate::{CONTRACT_VERSION, SDK_VERSION};

/// The provider's scope-free URI template path.
pub(crate) const PATH: &str = "/.well-known/masque/ip/*/*/";

pub(crate) const VPC_HEADER: &str = "galactic-vpc";
pub(crate) const CONTRACT_VERSION_HEADER: &str = "galactic-contract-version";
pub(crate) const SDK_VERSION_HEADER: &str = "galactic-sdk-version";
pub(crate) const CONTRACT_VERSIONS_HEADER: &str = "galactic-contract-versions";

/// Builds the Extended CONNECT request. The `:protocol` pseudo-header is
/// set by the caller, as each HTTP version's crate carries it differently.
/// The URI and the VPC header were validated with the configuration, so
/// only the credential can fail here.
pub(crate) fn build(cfg: &Resolved, token: &BearerToken) -> Result<Request<()>, Error> {
    let mut req = Request::builder()
        .method(Method::CONNECT)
        .uri(cfg.uri.clone())
        .header("capsule-protocol", "?1")
        .header(http::header::AUTHORIZATION, authorization(token)?)
        .header(VPC_HEADER, cfg.vpc.clone())
        .header(CONTRACT_VERSION_HEADER, CONTRACT_VERSION);
    if cfg.send_sdk_version {
        req = req.header(SDK_VERSION_HEADER, SDK_VERSION);
    }
    req.body(())
        .map_err(|e| Error::transient("masque: build request").with_source(e))
}

const BEARER: &[u8] = b"Bearer ";

/// `Bearer <token>`, in a buffer that is wiped when dropped. It is sized up
/// front, as growing it would leave an unwiped copy behind.
fn bearer(token: &BearerToken) -> Zeroizing<Vec<u8>> {
    let token = token.expose().as_bytes();
    let mut buf = Zeroizing::new(Vec::with_capacity(BEARER.len() + token.len()));
    buf.extend_from_slice(BEARER);
    buf.extend_from_slice(token);
    buf
}

/// The authorization header, marked sensitive. The header value holds its
/// own copy of the token, which the HTTP crates own and do not wipe; the
/// copy made to build it is wiped.
fn authorization(token: &BearerToken) -> Result<HeaderValue, Error> {
    let mut value = HeaderValue::from_bytes(&bearer(token))
        .map_err(|_| Error::transient("masque: credential is not a valid header value"))?;
    value.set_sensitive(true);
    Ok(value)
}

/// A refused request: the error, and whether the other transport may be
/// tried.
#[derive(Debug)]
pub(crate) struct Refusal {
    pub(crate) error: Error,
    pub(crate) try_other_transport: bool,
}

/// Maps a provider's non-2xx response to the contract's errors.
pub(crate) fn refusal(status: StatusCode, headers: &HeaderMap, transport: Transport) -> Refusal {
    let code = status.as_u16();
    let refused = |kind, msg: String, try_other| Refusal {
        error: Error::new(kind, msg),
        try_other_transport: try_other,
    };
    match code {
        401 => refused(
            ErrorKind::CredentialRefused,
            format!("masque: provider refused the credential over {transport}: 401, expired"),
            false,
        ),
        403 => refused(
            ErrorKind::CredentialRefused,
            format!(
                "masque: provider refused the credential over {transport}: 403, rotated, disabled or retired, or the VPC doesn't match"
            ),
            false,
        ),
        400 if headers.contains_key(CONTRACT_VERSIONS_HEADER) => {
            let supported = supported_versions(headers);
            refused(
                ErrorKind::IncompatibleContract {
                    supported: supported.clone(),
                },
                format!(
                    "masque: provider doesn't support contract version {CONTRACT_VERSION}; it supports {}",
                    if supported.is_empty() {
                        "none listed".to_owned()
                    } else {
                        supported.join(", ")
                    }
                ),
                false,
            )
        }
        400 | 404 | 421 => refused(
            ErrorKind::ProviderStatus { status: code },
            format!(
                "masque: provider refused the request over {transport}: {code}, a configuration problem"
            ),
            false,
        ),
        _ => refused(
            ErrorKind::ProviderStatus { status: code },
            format!("masque: provider refused the request over {transport}: {code}"),
            true,
        ),
    }
}

fn supported_versions(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(CONTRACT_VERSIONS_HEADER)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masque::Config;

    fn status(code: u16, versions: Option<&str>, t: Transport) -> Refusal {
        let mut h = HeaderMap::new();
        if let Some(v) = versions {
            h.insert(CONTRACT_VERSIONS_HEADER, HeaderValue::from_str(v).unwrap());
        }
        refusal(StatusCode::from_u16(code).unwrap(), &h, t)
    }

    // MASQUE-04 and MASQUE-25: refusals map to errors, table first.
    #[test]
    fn refusal_table() {
        for t in [Transport::H3, Transport::H2] {
            for code in [401, 403] {
                let r = status(code, None, t);
                assert_eq!(r.error.kind(), &ErrorKind::CredentialRefused);
                assert!(!r.try_other_transport);
            }
            let r = status(400, Some("0.2, 1.0"), t);
            assert_eq!(
                r.error.kind(),
                &ErrorKind::IncompatibleContract {
                    supported: vec!["0.2".into(), "1.0".into()]
                }
            );
            assert!(!r.try_other_transport);
            for code in [400, 404, 421] {
                let r = status(code, None, t);
                assert_eq!(r.error.kind(), &ErrorKind::ProviderStatus { status: code });
                assert!(!r.try_other_transport);
            }
            for code in [500, 502, 503, 429] {
                let r = status(code, None, t);
                assert_eq!(r.error.kind(), &ErrorKind::ProviderStatus { status: code });
                assert!(r.try_other_transport);
            }
        }
    }

    #[test]
    fn request_carries_contract_headers() {
        let cfg = Config::new("masque.example.net", "ns/vpc")
            .resolve()
            .unwrap();
        let req = build(&cfg, &BearerToken::new("tok").unwrap()).unwrap();
        assert_eq!(req.method(), Method::CONNECT);
        assert_eq!(
            req.uri().to_string(),
            "https://masque.example.net/.well-known/masque/ip/*/*/"
        );
        let h = req.headers();
        assert_eq!(h["capsule-protocol"], "?1");
        assert_eq!(h[VPC_HEADER], "ns/vpc");
        assert_eq!(h[CONTRACT_VERSION_HEADER], CONTRACT_VERSION);
        assert_eq!(h[SDK_VERSION_HEADER], SDK_VERSION);
        assert_eq!(h[http::header::AUTHORIZATION], "Bearer tok");
        assert!(h[http::header::AUTHORIZATION].is_sensitive());
        assert!(!format!("{req:?}").contains("tok"));
    }

    // The copy of the token made for the header is in a wiped buffer that
    // never reallocates.
    #[test]
    fn bearer_intermediate_is_exact_and_wiped() {
        let token = BearerToken::new("s3cret-value").unwrap();
        let buf: Zeroizing<Vec<u8>> = bearer(&token);
        assert_eq!(&buf[..], b"Bearer s3cret-value");
        assert_eq!(buf.capacity(), buf.len());
        let value = authorization(&token).unwrap();
        assert_eq!(value, "Bearer s3cret-value");
        assert!(value.is_sensitive());
        assert!(!format!("{value:?}").contains("s3cret"));
    }

    // Any token the credential type accepts makes a request: with the URI
    // and the VPC checked in the configuration, a dial has nothing left to
    // refuse.
    #[test]
    fn any_accepted_token_builds() {
        let cfg = Config::new("masque.example.net", "ns/vpc")
            .resolve()
            .unwrap();
        for t in [
            "tok",
            "a b",
            "t\u{e9}",
            "\u{2028}x",
            "x\u{85}y",
            "~!@#$%^&*()",
        ] {
            let token = BearerToken::new(t).unwrap();
            assert!(build(&cfg, &token).is_ok(), "{t:?}");
        }
    }
}
