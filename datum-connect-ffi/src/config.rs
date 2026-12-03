// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The client's configuration.

use std::ffi::c_char;
use std::sync::Mutex;
use std::time::Duration;

use sdk::Backoff;
use sdk::masque::{self, TransportMode};

use crate::base::datum_connect_status::{self, *};
use crate::util::{Fail, R, bytes_in, free, guard, handle, lock, out, str_in};

/// Which HTTP versions the tunnel uses.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum datum_connect_transport_mode {
    /// HTTP/3, falling back to HTTP/2. The default.
    DATUM_CONNECT_MODE_AUTO = 0,
    /// HTTP/3 only.
    DATUM_CONNECT_MODE_H3 = 1,
    /// HTTP/2 only.
    DATUM_CONNECT_MODE_H2 = 2,
}

/// A configuration being built. `datum_connect_client_new` copies it; free
/// it with `datum_connect_config_free` whenever convenient.
pub struct datum_connect_config {
    pub(crate) inner: Mutex<(masque::Config, Backoff)>,
}

/// Creates an empty configuration. `authority` and `vpc` are required.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_config_new(
    out_config: *mut *mut datum_connect_config,
) -> datum_connect_status {
    guard(|| {
        let cfg = Box::new(datum_connect_config {
            inner: Mutex::new((masque::Config::new("", ""), Backoff::default())),
        });
        // SAFETY: out-parameter contract.
        unsafe { out(out_config, Box::into_raw(cfg), "out_config") }
    })
}

/// Frees a configuration. NULL is ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_config_free(config: *mut datum_connect_config) {
    // SAFETY: a handle from datum_connect_config_new, freed once.
    unsafe { free(config) }
}

unsafe fn edit(
    config: *const datum_connect_config,
    f: impl FnOnce(&mut masque::Config, &mut Backoff) -> R,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let c = unsafe { handle(config, "config") }?;
        let mut g = lock(&c.inner);
        let (m, b) = &mut *g;
        f(m, b)
    })
}

/// Required. The provider's authority, `host` or `host:port`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_config_set_authority(
    config: *mut datum_connect_config,
    authority: *const c_char,
    len: usize,
) -> datum_connect_status {
    // SAFETY: string contract.
    unsafe {
        edit(config, |m, _| {
            m.authority = str_in(authority, len, "authority")?.to_owned();
            Ok(())
        })
    }
}

/// Required. The VPC to join, as `namespace/name`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_config_set_vpc(
    config: *mut datum_connect_config,
    vpc: *const c_char,
    len: usize,
) -> datum_connect_status {
    // SAFETY: string contract.
    unsafe {
        edit(config, |m, _| {
            m.vpc = str_in(vpc, len, "vpc")?.to_owned();
            Ok(())
        })
    }
}

/// Where to connect, `host:port`, when it differs from the authority. An
/// empty string clears it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_config_set_endpoint(
    config: *mut datum_connect_config,
    endpoint: *const c_char,
    len: usize,
) -> datum_connect_status {
    // SAFETY: string contract.
    unsafe {
        edit(config, |m, _| {
            let s = str_in(endpoint, len, "endpoint")?;
            m.endpoint = (!s.is_empty()).then(|| s.to_owned());
            Ok(())
        })
    }
}

/// The TLS server name to verify, when it differs from the authority's
/// host. An empty string clears it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_config_set_server_name(
    config: *mut datum_connect_config,
    server_name: *const c_char,
    len: usize,
) -> datum_connect_status {
    // SAFETY: string contract.
    unsafe {
        edit(config, |m, _| {
            let s = str_in(server_name, len, "server_name")?;
            m.server_name = (!s.is_empty()).then(|| s.to_owned());
            Ok(())
        })
    }
}

/// PEM certificates that verify the provider instead of the system's trust
/// store. An empty buffer clears them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_config_set_root_ca_pem(
    config: *mut datum_connect_config,
    pem: *const u8,
    len: usize,
) -> datum_connect_status {
    // SAFETY: buffer contract.
    unsafe {
        edit(config, |m, _| {
            let b = bytes_in(pem, len, "pem")?;
            m.root_cas_pem = (!b.is_empty()).then(|| b.to_vec());
            Ok(())
        })
    }
}

/// Which HTTP versions to use: a `datum_connect_transport_mode`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_config_set_transport(
    config: *mut datum_connect_config,
    mode: u32,
) -> datum_connect_status {
    // SAFETY: handle contract.
    unsafe {
        edit(config, |m, _| {
            m.transport = match mode {
                0 => TransportMode::Auto,
                1 => TransportMode::H3,
                2 => TransportMode::H2,
                _ => {
                    return Err(Fail::new(
                        DATUM_CONNECT_ERR_INVALID_ARGUMENT,
                        format!("unknown transport mode {mode}"),
                    ));
                }
            };
            Ok(())
        })
    }
}

/// How long a tunnel on HTTP/2 waits before trying HTTP/3 again, in
/// milliseconds. 0 never moves back. Defaults to 30 seconds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_config_set_h3_retry_ms(
    config: *mut datum_connect_config,
    ms: u64,
) -> datum_connect_status {
    // SAFETY: handle contract.
    unsafe {
        edit(config, |m, _| {
            m.h3_retry = (ms > 0).then(|| Duration::from_millis(ms));
            Ok(())
        })
    }
}

/// Bounds one connection attempt, in milliseconds. Defaults to 15 seconds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_config_set_dial_timeout_ms(
    config: *mut datum_connect_config,
    ms: u64,
) -> datum_connect_status {
    // SAFETY: handle contract.
    unsafe {
        edit(config, |m, _| {
            m.dial_timeout = Duration::from_millis(ms);
            Ok(())
        })
    }
}

/// The reconnect backoff, in milliseconds. Defaults to 1 and 30 seconds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_config_set_backoff_ms(
    config: *mut datum_connect_config,
    initial_ms: u64,
    max_ms: u64,
) -> datum_connect_status {
    // SAFETY: handle contract.
    unsafe {
        edit(config, |_, b| {
            *b = Backoff::new(
                Duration::from_millis(initial_ms),
                Duration::from_millis(max_ms),
            );
            Ok(())
        })
    }
}
