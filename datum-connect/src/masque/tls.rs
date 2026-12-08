// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! TLS for both transports: TLS 1.3 only, verifying the provider against
//! the configured roots or the platform's trust store.

use std::sync::Arc;

use rustls::ClientConfig;
use rustls::crypto::CryptoProvider;

use super::config::Resolved;
use crate::error::Error;

// TODO: rustls 0.23.48 deprecates the ring provider's `default_provider()`
// (no post-quantum key exchange). Moving to the recommended provider changes
// the key exchange the tunnel offers, so it needs its own change, checked
// against the server side. Until then, keep the current behaviour.
#[allow(deprecated)]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Returns a client TLS configuration offering `alpn`.
pub(crate) fn client_config(cfg: &Resolved, alpn: &[u8]) -> Result<ClientConfig, Error> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::invalid_config("masque: TLS").with_source(e))?;
    let mut config = match &cfg.roots {
        // The store was built, and its certificates checked, with the
        // configuration.
        Some(roots) => builder
            .with_root_certificates(roots.clone())
            .with_no_client_auth(),
        None => {
            let verifier =
                rustls_platform_verifier::Verifier::new(provider()).map_err(verifier_error)?;
            builder
                .dangerous() // the platform verifier is not dangerous; this is rustls's only entry point for it
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth()
        }
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(config)
}

/// A platform verifier that could not be made. On Linux and other Unix
/// systems making one reads the system's trust store from disk, and fails
/// when no certificate could be loaded, which a store that is being
/// rewritten or is not mounted yet also causes. So it is retried, not a
/// configuration error that ends the run. Elsewhere it cannot fail.
fn verifier_error(e: rustls::Error) -> Error {
    Error::transient("masque: platform certificate verifier").with_source(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    // Dial-time InvalidConfig ends a run; an unreadable trust store must
    // not.
    #[test]
    fn platform_verifier_failure_is_retried() {
        let err = verifier_error(rustls::Error::General(
            "No CA certificates were loaded from the system".to_owned(),
        ));
        assert_eq!(err.kind(), &ErrorKind::Transient);
        assert!(!err.is_terminal());
        assert!(err.to_string().contains("No CA certificates"), "{err}");
    }
}
