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
pub(crate) const CLIENT_ID_HEADER: &str = "galactic-client-id";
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
        .header(CONTRACT_VERSION_HEADER, CONTRACT_VERSION)
        .header(CLIENT_ID_HEADER, cfg.client_id.as_str());
    if cfg.send_sdk_version {
        req = req.header(SDK_VERSION_HEADER, SDK_VERSION);
    }
    req.body(())
        .map_err(|e| Error::transient("masque: build request").with_source(e))
}

/// A fresh `galactic-client-id`: 16 random bytes in unpadded base64url, 22
/// characters. A client makes one when it is created and sends it on every
/// session.
pub(crate) fn new_client_id() -> Result<String, Error> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| Error::invalid_config(format!("masque: no random source: {e}")))?;
    Ok(base64url(&bytes))
}

/// Unpadded base64url (RFC 4648, section 5).
pub(crate) fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        // A chunk of k bytes makes k + 1 characters.
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize]));
        }
    }
    out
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
        401 => Refusal {
            error: Error::credential_refused(
                401,
                format!(
                    "masque: provider refused the credential over {transport}: 401, not accepted: unknown, malformed, expired, or a key not known yet"
                ),
            ),
            try_other_transport: false,
        },
        403 => Refusal {
            error: Error::credential_refused(
                403,
                format!(
                    "masque: provider refused the credential over {transport}: 403, rotated, disabled or retired, or the VPC doesn't match"
                ),
            ),
            try_other_transport: false,
        },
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
                assert_eq!(r.error.http_status(), Some(code));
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
        assert_eq!(h[CLIENT_ID_HEADER].len(), 22);
        assert_eq!(h[http::header::AUTHORIZATION], "Bearer tok");
        assert!(h[http::header::AUTHORIZATION].is_sensitive());
        assert!(!format!("{req:?}").contains("tok"));
    }

    #[test]
    fn client_id_is_22_base64url_characters_and_differs() {
        let a = new_client_id().unwrap();
        assert_eq!(a.len(), 22);
        assert!(
            a.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_ne!(a, new_client_id().unwrap());
        assert_eq!(base64url(b"Man"), "TWFu");
        assert_eq!(base64url(b"Ma"), "TWE");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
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
