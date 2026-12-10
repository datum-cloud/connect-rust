// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The Connector-key source: it signs a short-lived `dck1` token with an
//! Ed25519 key for every attempt.
//!
//! The format is Galactic's MASQUE authority's:
//!
//! ```text
//! dck1.<P>.<S>
//! ```
//!
//! `P` is unpadded base64url of a JSON object with exactly the members
//! `key` (lowercase hex of the Ed25519 public key), `vpc` (the
//! `galactic-vpc` value), `aud` (the authority's host, lowercase, without a
//! port), `iat` and `exp` (Unix seconds, `exp - iat` at most 300) and
//! `nonce` (unpadded base64url of 16 random bytes). `S` is unpadded
//! base64url of the Ed25519 signature over the ASCII bytes `dck1.<P>`.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Serialize;
use zeroize::Zeroizing;

use super::{BearerToken, BoxFuture, CredentialSource, Target};
use crate::error::Error;
use crate::masque::request::base64url;

/// The tag that starts every Connector-key token.
const PREFIX: &str = "dck1.";

/// How long a token is valid: `exp - iat`. The authority accepts at most
/// 300 seconds.
pub const TOKEN_LIFETIME: Duration = Duration::from_secs(300);

/// The length of an Ed25519 seed, the private key a source takes.
pub const SEED_LEN: usize = 32;

/// Random bytes in each token's nonce. The authority wants at least 16.
const NONCE_LEN: usize = 16;

/// How long a Connector key refused with 401 is retried before it counts as
/// revoked, unless [`ConnectorKey::with_propagation`] sets another. The
/// platform's MASQUE authority picks up a newly authorized key on a 2-second
/// sync, so this is 15 times that.
pub const DEFAULT_PROPAGATION: Duration = Duration::from_secs(30);

/// Signs a new Connector-key token for every attempt, with an Ed25519 key
/// the platform authorized for a VPC.
///
/// Each token has a fresh nonce, `iat` set to the current time and `exp`
/// [`TOKEN_LIFETIME`] later. Its `vpc` is the source's VPC, and its `aud`
/// the host of the client's authority, which the client passes through
/// [`CredentialSource::credential_for`].
///
/// [`Client::new`](crate::Client::new) fails with
/// [`ErrorKind::InvalidConfig`](crate::ErrorKind::InvalidConfig) when the
/// source's VPC differs from the client's, when the authority's host is an
/// IP address, or when the propagation deadline is zero.
///
/// The seed is wiped from memory when the source is dropped. `Debug` prints
/// only the key ID and the VPC, and the client never logs a token.
pub struct ConnectorKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    key_id: String,
    vpc: String,
    propagation: Duration,
}

impl ConnectorKey {
    /// Returns a source that signs with the Ed25519 private key `seed`, the
    /// 32-byte seed of RFC 8032, for the key `key_id` authorized for `vpc`
    /// (`namespace/name`). The propagation deadline is
    /// [`DEFAULT_PROPAGATION`].
    ///
    /// The key ID is the lowercase hex of the key's 32-byte public key, as
    /// the platform names an authorized key and as the token carries it in
    /// `key`. It fails with
    /// [`ErrorKind::InvalidConfig`](crate::ErrorKind::InvalidConfig) when
    /// the seed is not 32 bytes, or when the key ID is not the public key
    /// of the seed.
    pub fn new(seed: &[u8], key_id: &str, vpc: impl Into<String>) -> Result<Self, Error> {
        let seed: [u8; SEED_LEN] = seed.try_into().map_err(|_| {
            Error::invalid_config(format!(
                "connector key: the private key must be a {SEED_LEN}-byte Ed25519 seed"
            ))
        })?;
        let seed = Zeroizing::new(seed);
        let public = public_key_id(&seed)?;
        // The message must not quote `key_id`: the seed's hex is also 64
        // characters, and a caller who swaps the two would see the seed in
        // the error, and from there in its logs. The derived public key is
        // not secret.
        if key_id != public {
            return Err(Error::invalid_config(format!(
                "connector key: the key ID is not the lowercase hex public key of the private key ({public})"
            )));
        }
        Ok(Self {
            seed,
            key_id: public,
            vpc: vpc.into(),
            propagation: DEFAULT_PROPAGATION,
        })
    }

    /// Sets how long a 401 is retried before the key counts as revoked. It
    /// must be more than zero.
    #[must_use]
    pub fn with_propagation(mut self, propagation: Duration) -> Self {
        self.propagation = propagation;
        self
    }

    /// The key ID: the lowercase hex public key.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The VPC the key is authorized for.
    pub fn vpc(&self) -> &str {
        &self.vpc
    }

    /// How long a 401 is retried before the key counts as revoked.
    pub fn propagation(&self) -> Duration {
        self.propagation
    }

    /// Signs a token for the host `aud` with a fixed issue time and nonce,
    /// so a test can compare it with a known one. For the conformance suite
    /// only.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn sign_at(&self, aud: &str, iat: u64, nonce: &[u8]) -> Result<Zeroizing<String>, Error> {
        sign(&self.seed, &self.key_id, &self.vpc, aud, iat, nonce)
    }

    /// Signs a token for `target`, issued now, with a fresh nonce.
    fn sign_now(&self, target: &Target) -> Result<BearerToken, Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::transient("connector key: the clock is before 1970"))?
            .as_secs();
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce)
            .map_err(|e| Error::transient(format!("connector key: no random source: {e}")))?;
        let token = sign(
            &self.seed,
            &self.key_id,
            &self.vpc,
            target.host(),
            now,
            &nonce,
        )?;
        BearerToken::new(token.as_str())
    }
}

impl fmt::Debug for ConnectorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorKey")
            .field("key_id", &self.key_id)
            .field("vpc", &self.vpc)
            .field("propagation", &self.propagation)
            .finish_non_exhaustive()
    }
}

impl CredentialSource for ConnectorKey {
    /// A Connector-key token is bound to the client's authority, so without
    /// a target there is nothing to sign: this fails. The client calls
    /// [`CredentialSource::credential_for`].
    fn credential(&self) -> BoxFuture<'_, Result<BearerToken, Error>> {
        Box::pin(async {
            Err(Error::transient(
                "connector key: a token needs the client's authority",
            ))
        })
    }

    fn credential_for<'a>(
        &'a self,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<BearerToken, Error>> {
        Box::pin(async move { self.sign_now(target) })
    }

    fn connector_key(&self) -> Option<&ConnectorKey> {
        Some(self)
    }
}

/// The lowercase hex public key of `seed`.
fn public_key_id(seed: &[u8; SEED_LEN]) -> Result<String, Error> {
    let pair = key_pair(seed)?;
    Ok(hex(pair.public_key().as_ref()))
}

fn key_pair(seed: &[u8; SEED_LEN]) -> Result<Ed25519KeyPair, Error> {
    Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| Error::invalid_config("connector key: not an Ed25519 seed"))
}

/// The token's payload. serde_json writes the members in this order, with
/// no whitespace, which is the order of Galactic's test vector.
#[derive(Serialize)]
struct Claims<'a> {
    key: &'a str,
    vpc: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
    nonce: &'a str,
}

/// Signs a Connector-key token. A pure function of its inputs, since
/// Ed25519 signatures are deterministic.
pub(crate) fn sign(
    seed: &[u8; SEED_LEN],
    key_id: &str,
    vpc: &str,
    aud: &str,
    iat: u64,
    nonce: &[u8],
) -> Result<Zeroizing<String>, Error> {
    let nonce = base64url(nonce);
    let claims = Claims {
        key: key_id,
        vpc,
        aud,
        iat,
        exp: iat + TOKEN_LIFETIME.as_secs(),
        nonce: &nonce,
    };
    let payload = serde_json::to_vec(&claims)
        .map_err(|e| Error::transient("connector key: encode the claims").with_source(e))?;
    let mut token = Zeroizing::new(format!("{PREFIX}{}", base64url(&payload)));
    let signature = key_pair(seed)?.sign(token.as_bytes());
    token.push('.');
    token.push_str(&base64url(signature.as_ref()));
    Ok(token)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    // Galactic's interoperability vector, from
    // internal/edge/masque/authority/keytoken_test.go in
    // github.com/datum-cloud/galactic: the key of seed 0x00, 0x01, ...,
    // 0x1f signing these claims must give VECTOR_TOKEN byte for byte.
    const VECTOR_KEY_ID: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const VECTOR_VPC: &str = "tenant/vpc";
    const VECTOR_AUD: &str = "gateway.example.com";
    const VECTOR_IAT: u64 = 1_798_761_600;
    const VECTOR_PAYLOAD: &str = concat!(
        r#"{"key":"03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8","#,
        r#""vpc":"tenant/vpc","aud":"gateway.example.com","iat":1798761600,"exp":1798761900,"#,
        r#""nonce":"AAECAwQFBgcICQoLDA0ODw"}"#
    );
    const VECTOR_TOKEN: &str = concat!(
        "dck1.eyJrZXkiOiIwM2ExMDdiZmYzY2UxMGJlMWQ3MGRkMThlNzRiYzA5OTY3ZTRkNjMwOWJhNTBkNWYxZGRjODY2NDEy",
        "NTUzMWI4IiwidnBjIjoidGVuYW50L3ZwYyIsImF1ZCI6ImdhdGV3YXkuZXhhbXBsZS5jb20iLCJpYXQiOjE3OTg3NjE2MDAsImV4cCI6MTc5",
        "ODc2MTkwMCwibm9uY2UiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R3In0.1TBwQ76HHWymcrDmHg3FeDXkHe369HGsFjrs4gC01zcuyOn4T2tz",
        "b_ji6-fZ6NO-It4xHjVawODt9E8pk8L3DQ"
    );

    fn vector_seed() -> [u8; SEED_LEN] {
        std::array::from_fn(|i| i as u8)
    }

    fn vector_nonce() -> [u8; NONCE_LEN] {
        std::array::from_fn(|i| i as u8)
    }

    #[test]
    fn matches_galactics_test_vector() {
        let seed = vector_seed();
        assert_eq!(public_key_id(&seed).unwrap(), VECTOR_KEY_ID);
        let token = sign(
            &seed,
            VECTOR_KEY_ID,
            VECTOR_VPC,
            VECTOR_AUD,
            VECTOR_IAT,
            &vector_nonce(),
        )
        .unwrap();
        assert_eq!(token.as_str(), VECTOR_TOKEN);
        let payload = VECTOR_TOKEN
            .strip_prefix(PREFIX)
            .and_then(|r| r.split_once('.'))
            .unwrap()
            .0;
        assert_eq!(payload, base64url(VECTOR_PAYLOAD.as_bytes()));
    }

    #[test]
    fn new_checks_the_seed_and_key_id() {
        let seed = vector_seed();
        let key = ConnectorKey::new(&seed, VECTOR_KEY_ID, VECTOR_VPC).unwrap();
        assert_eq!(key.key_id(), VECTOR_KEY_ID);

        let bad = [
            ConnectorKey::new(&seed[..31], VECTOR_KEY_ID, VECTOR_VPC),
            ConnectorKey::new(&[seed.as_slice(), &[0]].concat(), VECTOR_KEY_ID, VECTOR_VPC),
            ConnectorKey::new(&seed, &VECTOR_KEY_ID.to_uppercase(), VECTOR_VPC),
            ConnectorKey::new(&seed, "", VECTOR_VPC),
            ConnectorKey::new(&[7u8; SEED_LEN], VECTOR_KEY_ID, VECTOR_VPC),
        ];
        for r in bad {
            assert_eq!(r.unwrap_err().kind(), &ErrorKind::InvalidConfig);
        }
    }

    #[test]
    fn debug_never_prints_the_seed() {
        let key = ConnectorKey::new(&vector_seed(), VECTOR_KEY_ID, VECTOR_VPC).unwrap();
        let printed = format!("{key:?}");
        assert!(printed.contains(VECTOR_KEY_ID));
        assert!(!printed.contains("seed"));
        assert!(!printed.contains(&hex(&vector_seed())));
    }

    // CRED-14: the seed's hex passed as the key ID, an easy swap since both
    // are 64 hex characters, must not come back in the error.
    #[test]
    fn key_id_mismatch_never_prints_the_key_id() {
        let seed = vector_seed();
        let seed_hex = hex(&seed);
        let err = ConnectorKey::new(&seed, &seed_hex, VECTOR_VPC).unwrap_err();
        assert_eq!(err.kind(), &ErrorKind::InvalidConfig);
        for printed in [err.to_string(), format!("{err:?}")] {
            assert!(!printed.contains(&seed_hex), "{printed}");
            assert!(printed.contains("key ID"), "{printed}");
        }
    }

    #[tokio::test]
    async fn needs_a_target() {
        let key = ConnectorKey::new(&vector_seed(), VECTOR_KEY_ID, VECTOR_VPC).unwrap();
        assert_eq!(
            key.credential().await.unwrap_err().kind(),
            &ErrorKind::Transient
        );
    }

    #[tokio::test]
    async fn signs_a_fresh_token_for_every_attempt() {
        let key = ConnectorKey::new(&vector_seed(), VECTOR_KEY_ID, VECTOR_VPC).unwrap();
        let target = Target::new("Gateway.Example.COM", "ignored/vpc");
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let a = key.credential_for(&target).await.unwrap();
        let b = key.credential_for(&target).await.unwrap();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_ne!(a, b, "each token has its own nonce");

        for token in [a, b] {
            let (payload, signature) = token
                .expose()
                .strip_prefix(PREFIX)
                .and_then(|r| r.split_once('.'))
                .unwrap();
            let payload = decode(payload);
            let claims: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            let names: Vec<&str> = claims
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            let mut sorted = names.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, ["aud", "exp", "iat", "key", "nonce", "vpc"]);
            assert_eq!(claims["key"], VECTOR_KEY_ID);
            assert_eq!(claims["vpc"], VECTOR_VPC);
            assert_eq!(claims["aud"], "gateway.example.com");
            let iat = claims["iat"].as_u64().unwrap();
            assert!((before..=after).contains(&iat));
            assert_eq!(claims["exp"].as_u64().unwrap() - iat, 300);
            assert_eq!(decode(claims["nonce"].as_str().unwrap()).len(), NONCE_LEN);

            let signed = format!("{PREFIX}{}", base64url(&payload));
            let public = ring::signature::UnparsedPublicKey::new(
                &ring::signature::ED25519,
                key_pair(&vector_seed())
                    .unwrap()
                    .public_key()
                    .as_ref()
                    .to_vec(),
            );
            public
                .verify(signed.as_bytes(), &decode(signature))
                .unwrap();
        }
    }

    /// Decodes unpadded base64url, for the tests.
    fn decode(s: &str) -> Vec<u8> {
        let value = |c: u8| match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("not base64url: {c}"),
        };
        let mut out = Vec::new();
        for chunk in s.as_bytes().chunks(4) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, c)| n | (u32::from(value(*c)) << (18 - 6 * i)));
            for i in 0..chunk.len() - 1 {
                out.push((n >> (16 - 8 * i)) as u8);
            }
        }
        out
    }
}
