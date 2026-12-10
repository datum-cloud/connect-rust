// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The SDK's error type.

use std::fmt;
use std::sync::Arc;

/// What went wrong, as the contract's error kinds plus the few the SDK adds.
///
/// Match on it with [`Error::kind`] to tell the contract's kinds apart.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The provider refused the credential. The client refetches it once.
    CredentialRefused,
    /// The credential stays refused. Terminal.
    Revoked,
    /// Another client took over this connector. Terminal.
    Replaced,
    /// The provider doesn't support the contract version the SDK meets.
    /// Terminal.
    IncompatibleContract {
        /// The contract versions the provider supports.
        supported: Vec<String>,
    },
    /// The client ended a tunnel because the host network changed.
    NetworkChanged,
    /// The provider admitted the request but assigned no IPv6 address.
    NoAssignment,
    /// The provider refused the request with this HTTP status.
    ProviderStatus {
        /// The HTTP status code.
        status: u16,
    },
    /// The configuration is incomplete or malformed. From a dial it ends
    /// the run, without a terminal state.
    InvalidConfig,
    /// The client or device already has an active run.
    AlreadyRunning,
    /// The device failed, or needs privileges the process lacks.
    Device,
    /// The operation isn't available on this platform.
    Unsupported,
    /// Any other failure. The client retries it with backoff.
    Transient,
}

/// An SDK error: a kind, a message, and the error that caused it, if any.
///
/// Messages never contain a credential.
#[derive(Clone)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
    /// The reason of the `SESSION_END` capsule that ended the session, if
    /// that is what this error is.
    session_end: Option<u64>,
    /// The HTTP status of the provider's refusal of the credential, 401 or
    /// 403, if that is what this error is.
    refused_status: Option<u16>,
}

impl Error {
    /// Returns an error of the given kind.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            source: None,
            session_end: None,
            refused_status: None,
        }
    }

    /// Attaches the error that caused this one.
    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Arc::new(source));
        self
    }

    /// The kind of error.
    pub fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    /// The message, without the source chain.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The HTTP status of the provider's response, if the error is one:
    /// 401 or 403 for [`ErrorKind::CredentialRefused`] from a refused
    /// request, and the status of [`ErrorKind::ProviderStatus`].
    pub fn http_status(&self) -> Option<u16> {
        match self.kind {
            ErrorKind::ProviderStatus { status } => Some(status),
            _ => self.refused_status,
        }
    }

    /// The error for a credential the provider refused with `status`.
    pub(crate) fn credential_refused(status: u16, message: impl Into<String>) -> Self {
        let mut e = Self::new(ErrorKind::CredentialRefused, message);
        e.refused_status = Some(status);
        e
    }

    /// Whether the kind has a terminal state: `Revoked`, `Replaced` or
    /// `IncompatibleContract`. Each ends a run.
    ///
    /// It is not every error a run can return. `InvalidConfig` from a dial
    /// also ends a run, since retrying can't fix a configuration, but it
    /// has no terminal state: the client reports `down` with the error.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::Revoked | ErrorKind::Replaced | ErrorKind::IncompatibleContract { .. }
        )
    }

    /// The error for a session the provider ended with a `SESSION_END`
    /// capsule of this reason. Reason 1 is `Replaced`, and reason 2
    /// `CredentialRefused`; the rest are transient, and the client tells
    /// them apart by [`Error::session_end_reason`].
    pub(crate) fn session_ended(reason: u64) -> Self {
        let (kind, what) = match reason {
            1 => (
                ErrorKind::Replaced,
                "another client took over this connector",
            ),
            2 => (
                ErrorKind::CredentialRefused,
                "the credential expired or was retired",
            ),
            3 => (
                ErrorKind::Transient,
                "a newer session of this client took over",
            ),
            _ => (ErrorKind::Transient, "no reason given"),
        };
        let mut e = Self::new(kind, format!("masque: provider ended the session: {what}"));
        e.session_end = Some(reason);
        e
    }

    /// The reason of the `SESSION_END` that ended the session, if any.
    pub(crate) fn session_end_reason(&self) -> Option<u64> {
        self.session_end
    }

    pub(crate) fn invalid_config(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidConfig, message)
    }

    pub(crate) fn transient(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Transient, message)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if let Some(source) = &self.source {
            write!(f, ": {source}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Error")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .field("source", &self.source.as_ref().map(|s| s.to_string()))
            .field("session_end", &self.session_end)
            .field("refused_status", &self.refused_status)
            .finish()
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|s| s as &(dyn std::error::Error + 'static))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_kinds() {
        assert!(Error::new(ErrorKind::Revoked, "x").is_terminal());
        assert!(Error::new(ErrorKind::Replaced, "x").is_terminal());
        assert!(
            Error::new(
                ErrorKind::IncompatibleContract {
                    supported: vec!["0.2".into()]
                },
                "x"
            )
            .is_terminal()
        );
        assert!(!Error::new(ErrorKind::CredentialRefused, "x").is_terminal());
        assert!(!Error::new(ErrorKind::NetworkChanged, "x").is_terminal());
    }

    #[test]
    fn display_includes_source() {
        let e = Error::transient("dial").with_source(std::io::Error::other("refused"));
        assert_eq!(e.to_string(), "dial: refused");
    }
}
