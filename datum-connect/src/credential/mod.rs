// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Credentials and the sources that supply them.
//!
//! The client asks its [`CredentialSource`] for a credential on every
//! connection attempt, and once more after the provider refuses one, so a
//! source that rereads a file or an environment variable picks up a rotated
//! credential without a restart. A [`ConnectorKey`] signs a new token for
//! every attempt, and for every later dial within one, such as a move back
//! to HTTP/3, since its tokens expire after [`TOKEN_LIFETIME`].

mod grant;
mod key;

use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::Error;

pub use grant::{Grant, GrantSource, read_grant};
pub use key::{ConnectorKey, DEFAULT_PROPAGATION, SEED_LEN, TOKEN_LIFETIME};

/// A boxed, sendable future, as [`CredentialSource`] returns.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A credential sent as an HTTP bearer token.
///
/// It never prints its value: `Debug` and `Display` show `[redacted]`. Two
/// tokens are equal when their values are, compared in constant time. The
/// value is wiped from memory when the token is dropped.
#[derive(Clone)]
pub struct BearerToken(Zeroizing<String>);

impl BearerToken {
    /// Returns a token, with surrounding whitespace removed. An empty token
    /// is an error.
    pub fn new(token: impl Into<String>) -> Result<Self, Error> {
        let raw = Zeroizing::new(token.into());
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Error::transient("credential: empty bearer token"));
        }
        if trimmed.bytes().any(|b| b.is_ascii_control()) {
            return Err(Error::transient(
                "credential: bearer token contains control characters",
            ));
        }
        Ok(Self(Zeroizing::new(trimmed.to_owned())))
    }

    /// The token's value, for building the authorization header only.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl PartialEq for BearerToken {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for BearerToken {}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerToken([redacted])")
    }
}

impl fmt::Display for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// What a client connects to, from its configuration: the authority's host
/// and the VPC. A source that signs its tokens, as [`ConnectorKey`] does,
/// binds each token to them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    host: String,
    vpc: String,
}

impl Target {
    /// A target of the authority host `host`, without a port, and the VPC
    /// `vpc`. The host is kept in lowercase.
    pub fn new(host: impl Into<String>, vpc: impl Into<String>) -> Self {
        Self {
            host: host.into().to_ascii_lowercase(),
            vpc: vpc.into(),
        }
    }

    /// The authority's host, lowercase, without a port.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The VPC, as `namespace/name`.
    pub fn vpc(&self) -> &str {
        &self.vpc
    }
}

/// Supplies a credential for every connection attempt.
///
/// A source that fails, or returns no credential, counts as a transient
/// failure: the client retries it with backoff.
pub trait CredentialSource: Send + Sync {
    /// Returns the credential to use for the next attempt.
    /// The client reports errors as a generic transient failure.
    fn credential(&self) -> BoxFuture<'_, Result<BearerToken, Error>>;

    /// Returns the credential to use for the next attempt on `target`. The
    /// client calls this one. By default it ignores the target and calls
    /// [`CredentialSource::credential`]; a source whose tokens are bound to
    /// the authority and the VPC, such as [`ConnectorKey`], overrides it.
    fn credential_for<'a>(
        &'a self,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<BearerToken, Error>> {
        let _ = target;
        self.credential()
    }

    /// The Connector key this source signs with, if it is one. The client
    /// checks the key against its configuration, and applies the
    /// Connector-key refusal rules to it. Other sources return `None`.
    fn connector_key(&self) -> Option<&ConnectorKey> {
        None
    }
}

/// Always returns the same credential.
#[derive(Debug, Clone)]
pub struct Static(BearerToken);

impl Static {
    /// Returns a source for `token`. An empty token is an error.
    pub fn new(token: impl Into<String>) -> Result<Self, Error> {
        BearerToken::new(token).map(Self)
    }
}

impl CredentialSource for Static {
    fn credential(&self) -> BoxFuture<'_, Result<BearerToken, Error>> {
        let token = self.0.clone();
        Box::pin(async move { Ok(token) })
    }
}

/// Reads the credential from a file on every attempt.
#[derive(Debug, Clone)]
pub struct File(PathBuf);

impl File {
    /// Returns a source that reads `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }
}

impl CredentialSource for File {
    fn credential(&self) -> BoxFuture<'_, Result<BearerToken, Error>> {
        Box::pin(async move { BearerToken::new(read_file(&self.0).await?.as_str()) })
    }
}

/// Reads the credential from an environment variable on every attempt.
#[derive(Debug, Clone)]
pub struct Env(String);

impl Env {
    /// Returns a source that reads the variable `name`.
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }
}

impl CredentialSource for Env {
    fn credential(&self) -> BoxFuture<'_, Result<BearerToken, Error>> {
        Box::pin(async move { BearerToken::new(read_env(&self.0)?.as_str()) })
    }
}

/// Asks application code for the credential on every attempt.
pub struct Callback {
    f: Arc<dyn Fn() -> BoxFuture<'static, Result<BearerToken, Error>> + Send + Sync>,
}

impl Callback {
    /// Returns a source that calls `f` for every attempt.
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<BearerToken, Error>> + Send + 'static,
    {
        Self {
            f: Arc::new(move || Box::pin(f())),
        }
    }
}

impl fmt::Debug for Callback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Callback")
    }
}

impl CredentialSource for Callback {
    fn credential(&self) -> BoxFuture<'_, Result<BearerToken, Error>> {
        (self.f)()
    }
}

impl<T: CredentialSource + ?Sized> CredentialSource for Arc<T> {
    fn credential(&self) -> BoxFuture<'_, Result<BearerToken, Error>> {
        (**self).credential()
    }

    fn credential_for<'a>(
        &'a self,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<BearerToken, Error>> {
        (**self).credential_for(target)
    }

    fn connector_key(&self) -> Option<&ConnectorKey> {
        (**self).connector_key()
    }
}

pub(crate) async fn read_file(path: &std::path::Path) -> Result<Zeroizing<String>, Error> {
    let bytes = Zeroizing::new(tokio::fs::read(path).await.map_err(|e| {
        Error::transient(format!("credential: read {}", path.display())).with_source(e)
    })?);
    std::str::from_utf8(&bytes)
        .map(|s| Zeroizing::new(s.to_owned()))
        .map_err(|_| Error::transient(format!("credential: {} is not UTF-8", path.display())))
}

pub(crate) fn read_env(name: &str) -> Result<Zeroizing<String>, Error> {
    match std::env::var(name) {
        Ok(v) => Ok(Zeroizing::new(v)),
        Err(std::env::VarError::NotPresent) => {
            Err(Error::transient(format!("credential: ${name} is not set")))
        }
        Err(std::env::VarError::NotUnicode(_)) => Err(Error::transient(format!(
            "credential: ${name} is not UTF-8"
        ))),
    }
}

#[cfg(test)]
#[allow(unsafe_code)] // std::env::set_var in tests
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    // CRED-01: two credentials are equal only when their tokens match.
    #[test]
    fn cred_01_equal_only_when_tokens_match() {
        let a = BearerToken::new("token-a").unwrap();
        assert_eq!(a, BearerToken::new("token-a").unwrap());
        assert_eq!(a, BearerToken::new(" token-a\n").unwrap());
        assert_ne!(a, BearerToken::new("token-b").unwrap());
        assert_ne!(a, BearerToken::new("token-a2").unwrap());
    }

    #[test]
    fn token_never_prints() {
        let t = BearerToken::new("s3cret").unwrap();
        assert!(!format!("{t:?}").contains("s3cret"));
        assert!(!format!("{t}").contains("s3cret"));
        assert!(!format!("{:?}", Static::new("s3cret").unwrap()).contains("s3cret"));
    }

    // CRED-02: a file source picks up a rotated file.
    #[tokio::test]
    async fn cred_02_file_picks_up_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "first\n").unwrap();
        let src = File::new(&path);
        assert_eq!(
            src.credential().await.unwrap(),
            BearerToken::new("first").unwrap()
        );
        std::fs::write(&path, "second").unwrap();
        assert_eq!(
            src.credential().await.unwrap(),
            BearerToken::new("second").unwrap()
        );
    }

    // CRED-03: an empty credential is an error, from any source.
    #[tokio::test]
    async fn cred_03_empty_is_an_error() {
        assert!(BearerToken::new("").is_err());
        assert!(BearerToken::new(" \n").is_err());
        assert!(Static::new("").is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "\n").unwrap();
        assert!(File::new(&path).credential().await.is_err());

        let var = "DATUM_CONNECT_TEST_CRED_03";
        // SAFETY: tests that touch this variable run only here.
        unsafe { std::env::set_var(var, "") };
        assert!(Env::new(var).credential().await.is_err());

        let cb = Callback::new(|| async { BearerToken::new("") });
        assert!(cb.credential().await.is_err());

        std::fs::write(&path, r#"{"credential": "", "vpc": "ns/vpc"}"#).unwrap();
        assert!(GrantSource::file(&path).credential().await.is_err());
    }

    // CRED-04: environment and callback sources.
    #[tokio::test]
    async fn cred_04_env_and_callback() {
        let var = "DATUM_CONNECT_TEST_CRED_04";
        let src = Env::new(var);
        // SAFETY: tests that touch this variable run only here.
        unsafe { std::env::remove_var(var) };
        assert_eq!(
            src.credential().await.unwrap_err().kind(),
            &ErrorKind::Transient
        );
        unsafe { std::env::set_var(var, "from-env") };
        assert_eq!(
            src.credential().await.unwrap(),
            BearerToken::new("from-env").unwrap()
        );
        unsafe { std::env::set_var(var, "rotated") };
        assert_eq!(
            src.credential().await.unwrap(),
            BearerToken::new("rotated").unwrap()
        );

        let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let c = calls.clone();
        let cb = Callback::new(move || {
            let n = c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move { BearerToken::new(format!("cb-{n}")) }
        });
        assert_eq!(
            cb.credential().await.unwrap(),
            BearerToken::new("cb-0").unwrap()
        );
        assert_eq!(
            cb.credential().await.unwrap(),
            BearerToken::new("cb-1").unwrap()
        );
    }
}
