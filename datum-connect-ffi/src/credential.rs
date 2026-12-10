// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Credential sources.

use std::ffi::{c_char, c_void};
use std::sync::Arc;
use std::time::Duration;

use sdk::credential::{
    BearerToken, Callback, ConnectorKey, CredentialSource, Env, File, GrantSource, Static,
};
use sdk::{Error, ErrorKind};
use tokio::sync::oneshot;

use crate::base::datum_connect_status::{self, *};
use crate::util::{
    Fail, R, UserData, block_on, bytes_in, copy_out, free, guard, out_handle, str_in,
};

/// Where a client gets its credential. `datum_connect_client_new` keeps its
/// own reference; free it with `datum_connect_credential_source_free`
/// whenever convenient.
pub struct datum_connect_credential_source {
    pub(crate) inner: Arc<dyn CredentialSource>,
}

/// Writes a new source through `out_source`. A NULL `out_source` drops `s`.
pub(crate) unsafe fn new_source(
    out_source: *mut *mut datum_connect_credential_source,
    s: impl CredentialSource + 'static,
) -> R {
    let src = datum_connect_credential_source { inner: Arc::new(s) };
    // SAFETY: out-parameter contract.
    unsafe { out_handle(out_source, src, "out_source") }
}

/// A fixed token. An empty token is `DATUM_CONNECT_ERR_INVALID_CONFIG`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_credential_static(
    token: *const c_char,
    len: usize,
    out_source: *mut *mut datum_connect_credential_source,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: string contract.
        let t = unsafe { str_in(token, len, "token") }?;
        let s = Static::new(t)
            .map_err(|e| Fail::new(DATUM_CONNECT_ERR_INVALID_CONFIG, e.to_string()))?;
        // SAFETY: out-parameter contract.
        unsafe { new_source(out_source, s) }
    })
}

/// A token read from a file on every attempt, so a rotated file is picked
/// up.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_credential_file(
    path: *const c_char,
    len: usize,
    out_source: *mut *mut datum_connect_credential_source,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: string contract.
        let p = unsafe { str_in(path, len, "path") }?;
        // SAFETY: out-parameter contract.
        unsafe { new_source(out_source, File::new(p)) }
    })
}

/// A token read from an environment variable on every attempt.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_credential_env(
    name: *const c_char,
    len: usize,
    out_source: *mut *mut datum_connect_credential_source,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: string contract.
        let n = unsafe { str_in(name, len, "name") }?;
        // SAFETY: out-parameter contract.
        unsafe { new_source(out_source, Env::new(n)) }
    })
}

/// A grant, or a bare token, read from a file on every attempt.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_credential_grant_file(
    path: *const c_char,
    len: usize,
    out_source: *mut *mut datum_connect_credential_source,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: string contract.
        let p = unsafe { str_in(path, len, "path") }?;
        // SAFETY: out-parameter contract.
        unsafe { new_source(out_source, GrantSource::file(p)) }
    })
}

/// A grant, or a bare token, read from an environment variable on every
/// attempt.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_credential_grant_env(
    name: *const c_char,
    len: usize,
    out_source: *mut *mut datum_connect_credential_source,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: string contract.
        let n = unsafe { str_in(name, len, "name") }?;
        // SAFETY: out-parameter contract.
        unsafe { new_source(out_source, GrantSource::env(n)) }
    })
}

/// The default of `propagation_ms` for
/// `datum_connect_credential_connector_key`: 30 seconds.
pub const DATUM_CONNECT_KEY_PROPAGATION_DEFAULT_MS: u64 = 30_000;

/// A Connector key: signs a new token with an Ed25519 key for every
/// attempt. `seed` is the key's 32-byte Ed25519 private key seed (RFC 8032),
/// `key_id` the lowercase hex of its public key, and `vpc` the VPC it is
/// authorized for, as `namespace/name`. `propagation_ms` is how long a 401
/// is retried before the key counts as revoked; pass
/// `DATUM_CONNECT_KEY_PROPAGATION_DEFAULT_MS` for the default.
///
/// A seed that is not 32 bytes, or a key ID that is not the seed's public
/// key, is `DATUM_CONNECT_ERR_INVALID_CONFIG`. `datum_connect_client_new`
/// also fails with `DATUM_CONNECT_ERR_INVALID_CONFIG` when `vpc` is not the
/// configuration's VPC, the authority's host is an IP address, or
/// `propagation_ms` is 0. The library copies the seed; the caller should
/// wipe its own copy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_credential_connector_key(
    seed: *const u8,
    seed_len: usize,
    key_id: *const c_char,
    key_id_len: usize,
    vpc: *const c_char,
    vpc_len: usize,
    propagation_ms: u64,
    out_source: *mut *mut datum_connect_credential_source,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: buffer contract.
        let seed = unsafe { bytes_in(seed, seed_len, "seed") }?;
        // SAFETY: string contract.
        let key_id = unsafe { str_in(key_id, key_id_len, "key_id") }?;
        // SAFETY: string contract.
        let vpc = unsafe { str_in(vpc, vpc_len, "vpc") }?;
        let s = ConnectorKey::new(seed, key_id, vpc)
            .map_err(|e| Fail::new(DATUM_CONNECT_ERR_INVALID_CONFIG, e.to_string()))?
            .with_propagation(Duration::from_millis(propagation_ms));
        // SAFETY: out-parameter contract.
        unsafe { new_source(out_source, s) }
    })
}

/// Copies the VPC named by the grant in a file into `buf`. Returns
/// `DATUM_CONNECT_ERR_NOT_FOUND` when the grant names none, as a bare token
/// doesn't. It waits for the file to be read, so it must not be called from
/// a library callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_grant_file_vpc(
    path: *const c_char,
    len: usize,
    buf: *mut c_char,
    buf_len: usize,
    needed: *mut usize,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: string contract.
        let p = unsafe { str_in(path, len, "path") }?;
        let grant = block_on(GrantSource::file(p).grant())??;
        let vpc = grant
            .vpc
            .ok_or_else(|| Fail::new(DATUM_CONNECT_ERR_NOT_FOUND, "the grant names no VPC"))?;
        // SAFETY: buffer contract.
        unsafe { copy_out(&vpc, buf, buf_len, needed) }
    })
}

/// A request for a credential, passed to a `datum_connect_credential_fn`.
/// Answer it exactly once, with `datum_connect_credential_request_reply` or
/// `datum_connect_credential_request_fail`, from any thread; answering
/// frees it.
pub struct datum_connect_credential_request {
    tx: oneshot::Sender<Result<BearerToken, Error>>,
}

/// Called on a library thread when the client needs a credential. It may
/// answer `request` before returning, or later from any thread.
pub type datum_connect_credential_fn = Option<
    unsafe extern "C" fn(user_data: *mut c_void, request: *mut datum_connect_credential_request),
>;

/// A credential from the application. `callback` is called for every
/// attempt, with `user_data`, which must stay valid until every client using
/// this source is freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_credential_callback(
    callback: datum_connect_credential_fn,
    user_data: *mut c_void,
    out_source: *mut *mut datum_connect_credential_source,
) -> datum_connect_status {
    guard(|| {
        let f = callback.ok_or_else(|| crate::util::null("callback"))?;
        let ud = UserData::new(user_data);
        let source = Callback::new(move || {
            let (tx, rx) = oneshot::channel();
            let req = Box::into_raw(Box::new(datum_connect_credential_request { tx }));
            // SAFETY: the caller's function and data; it owns `req` now.
            unsafe { f(ud.ptr(), req) };
            async move {
                rx.await.unwrap_or_else(|_| {
                    Err(Error::new(
                        ErrorKind::Transient,
                        "credential callback: the request was dropped",
                    ))
                })
            }
        });
        // SAFETY: out-parameter contract.
        unsafe { new_source(out_source, source) }
    })
}

/// Answers `request` with a token, and frees it. A request the client no
/// longer needs is freed without effect. An empty or malformed token
/// answers the request with an error, and returns
/// `DATUM_CONNECT_ERR_INVALID_ARGUMENT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_credential_request_reply(
    request: *mut datum_connect_credential_request,
    token: *const c_char,
    len: usize,
) -> datum_connect_status {
    guard(|| {
        if request.is_null() {
            return Err(crate::util::null("request"));
        }
        // SAFETY: a request from the library, answered once.
        let req = unsafe { Box::from_raw(request) };
        // SAFETY: string contract.
        let token = unsafe { str_in(token, len, "token") }
            .map_err(|f| Error::new(ErrorKind::Transient, f.message))
            .and_then(BearerToken::new);
        let bad = token.as_ref().err().map(|e| e.to_string());
        let _ = req.tx.send(token);
        match bad {
            Some(m) => Err(Fail::new(DATUM_CONNECT_ERR_INVALID_ARGUMENT, m)),
            None => Ok(()),
        }
    })
}

/// Answers `request` with a generic credential-source failure and frees it.
/// `message` and `len` are reserved for ABI compatibility.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_credential_request_fail(
    request: *mut datum_connect_credential_request,
    message: *const c_char,
    len: usize,
) -> datum_connect_status {
    guard(|| {
        if request.is_null() {
            return Err(crate::util::null("request"));
        }
        // SAFETY: a request from the library, answered once.
        let req = unsafe { Box::from_raw(request) };
        let _ = (message, len);
        let _ = req.tx.send(Err(Error::new(
            ErrorKind::Transient,
            "credential callback failed",
        )));
        Ok(())
    })
}

/// Frees a credential source. NULL is ignored. Clients keep their own
/// reference.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_credential_source_free(
    source: *mut datum_connect_credential_source,
) {
    // SAFETY: a handle from this library, freed once.
    unsafe { free(source) }
}
