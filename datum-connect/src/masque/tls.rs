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

/// The aws-lc-rs provider. Its key exchange groups start with the hybrid
/// post-quantum `X25519MLKEM768`. rustls sends a classical `X25519` share in
/// the same ClientHello, so a provider without ML-KEM still completes the
/// handshake without a retry.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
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

    // The tunnel offers post-quantum key exchange first, and keeps a
    // classical group for providers without ML-KEM.
    #[test]
    fn provider_prefers_post_quantum_key_exchange() {
        let groups: Vec<_> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups.first(),
            Some(&rustls::NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
        assert!(groups.contains(&rustls::NamedGroup::X25519), "{groups:?}");
    }
}
