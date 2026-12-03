// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::path::PathBuf;

use serde::Deserialize;
use zeroize::Zeroizing;

use super::{BearerToken, BoxFuture, CredentialSource, read_env, read_file};
use crate::error::Error;

/// The part of a grant that a client reads: the credential and, if the grant
/// names one, the VPC.
///
/// `Debug` never prints the credential.
#[derive(Clone)]
#[non_exhaustive]
pub struct Grant {
    /// The bearer credential.
    pub credential: BearerToken,
    /// The VPC the grant is for, as `namespace/name`, if the grant has one.
    pub vpc: Option<String>,
}

impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grant")
            .field("credential", &self.credential)
            .field("vpc", &self.vpc)
            .finish()
    }
}

#[derive(Deserialize)]
struct GrantJson {
    #[serde(default)]
    credential: Option<String>,
    #[serde(default)]
    vpc: Option<String>,
}

/// Reads a grant: JSON with `credential` and `vpc` fields, other fields
/// ignored. Text that is not a JSON object (does not start with `{`) is a
/// bare credential. A missing or empty credential is an error.
pub fn read_grant(text: &str) -> Result<Grant, Error> {
    let text = text.trim();
    if !text.starts_with('{') {
        return Ok(Grant {
            credential: BearerToken::new(text)?,
            vpc: None,
        });
    }
    let parsed: GrantJson = serde_json::from_str(text)
        // The serde error can quote the input, so it is not attached.
        .map_err(|e| {
            Error::transient(format!(
                "credential: grant is not valid JSON (line {}, column {})",
                e.line(),
                e.column()
            ))
        })?;
    let credential = Zeroizing::new(parsed.credential.unwrap_or_default());
    Ok(Grant {
        credential: BearerToken::new(credential.as_str())?,
        vpc: parsed.vpc.filter(|v| !v.is_empty()),
    })
}

#[derive(Debug, Clone)]
enum GrantLocation {
    File(PathBuf),
    Env(String),
}

/// Reads a [`Grant`] from a file or an environment variable on every
/// attempt, and supplies its credential.
#[derive(Debug, Clone)]
pub struct GrantSource(GrantLocation);

impl GrantSource {
    /// Returns a source that reads the grant from `path`.
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self(GrantLocation::File(path.into()))
    }

    /// Returns a source that reads the grant from the variable `name`.
    pub fn env(name: impl Into<String>) -> Self {
        Self(GrantLocation::Env(name.into()))
    }

    /// Reads and parses the grant now, so the application can take its VPC.
    pub async fn grant(&self) -> Result<Grant, Error> {
        let text = match &self.0 {
            GrantLocation::File(p) => read_file(p).await?,
            GrantLocation::Env(n) => read_env(n)?,
        };
        read_grant(&text)
    }
}

impl CredentialSource for GrantSource {
    fn credential(&self) -> BoxFuture<'_, Result<BearerToken, Error>> {
        Box::pin(async move { Ok(self.grant().await?.credential) })
    }
}

#[cfg(test)]
#[allow(unsafe_code)] // std::env::set_var in tests
mod tests {
    use super::*;

    // CRED-05: a grant and a bare credential are both read.
    #[tokio::test]
    async fn cred_05_grant_and_bare_credential() {
        let g = read_grant(r#"{"credential":"tok","vpc":"ns/vpc","expires":"x"}"#).unwrap();
        assert_eq!(g.credential, BearerToken::new("tok").unwrap());
        let g = read_grant("  bare-token\n").unwrap();
        assert_eq!(g.credential, BearerToken::new("bare-token").unwrap());
        assert_eq!(g.vpc, None);
        assert!(read_grant(r#"{"vpc":"ns/vpc"}"#).is_err());
        assert!(read_grant(r#"{"credential":"#).is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grant.json");
        std::fs::write(&path, r#"{"credential":"one","vpc":"ns/vpc"}"#).unwrap();
        let src = GrantSource::file(&path);
        assert_eq!(
            src.credential().await.unwrap(),
            BearerToken::new("one").unwrap()
        );
        std::fs::write(&path, "two").unwrap();
        assert_eq!(
            src.credential().await.unwrap(),
            BearerToken::new("two").unwrap()
        );
    }

    // CRED-06: the grant's VPC is available to the application.
    #[tokio::test]
    async fn cred_06_grant_vpc_available() {
        let var = "DATUM_CONNECT_TEST_CRED_06";
        // SAFETY: tests that touch this variable run only here.
        unsafe { std::env::set_var(var, r#"{"credential":"tok","vpc":"tenant/vpc-1"}"#) };
        let g = GrantSource::env(var).grant().await.unwrap();
        assert_eq!(g.vpc.as_deref(), Some("tenant/vpc-1"));
    }

    #[test]
    fn grant_debug_redacts() {
        let g = read_grant(r#"{"credential":"s3cret","vpc":"ns/vpc"}"#).unwrap();
        assert!(!format!("{g:?}").contains("s3cret"));
    }

    #[test]
    fn invalid_json_error_does_not_quote_input() {
        let e = read_grant(r#"{"credential": s3cret}"#).unwrap_err();
        assert!(!e.to_string().contains("s3cret"));
    }
}
