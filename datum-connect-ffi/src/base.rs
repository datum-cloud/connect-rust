// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Status codes, error messages, initialization and versions.

use std::ffi::{CStr, CString, c_char};
use std::sync::OnceLock;

use crate::util::{self, Fail, guard, shield};

/// The ABI version of this header. Adding functions keeps it; changing or
/// removing one increments it. On Linux it is also the number in the shared
/// library's name, `libdatum_connect.so.1`.
pub const DATUM_CONNECT_ABI_VERSION: u32 = 1;

/// What a call returned. `DATUM_CONNECT_OK` is success; the message for any
/// other status is available from `datum_connect_last_error_message` on the
/// same thread.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum datum_connect_status {
    /// Success.
    DATUM_CONNECT_OK = 0,
    /// The configuration is missing a field or has a malformed one.
    DATUM_CONNECT_ERR_INVALID_CONFIG = 1,
    /// The provider refused the credential.
    DATUM_CONNECT_ERR_CREDENTIAL_REFUSED = 2,
    /// The credential is revoked: the run ended.
    DATUM_CONNECT_ERR_REVOKED = 3,
    /// Another session replaced this one: the run ended.
    DATUM_CONNECT_ERR_REPLACED = 4,
    /// The provider doesn't support this SDK's contract version: the run
    /// ended.
    DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT = 5,
    /// The tunnel ended because the host's network changed.
    DATUM_CONNECT_ERR_NETWORK_CHANGED = 6,
    /// The provider assigned no IPv6 address.
    DATUM_CONNECT_ERR_NO_ASSIGNMENT = 7,
    /// The provider refused the request with an HTTP status.
    DATUM_CONNECT_ERR_PROVIDER_STATUS = 8,
    /// The device failed.
    DATUM_CONNECT_ERR_DEVICE = 9,
    /// A failure worth retrying.
    DATUM_CONNECT_ERR_TRANSIENT = 10,
    /// Not supported on this platform or build.
    DATUM_CONNECT_ERR_UNSUPPORTED = 11,
    /// The client or device has an active run, or the runtime has started.
    DATUM_CONNECT_ERR_ALREADY_RUNNING = 12,
    /// A required pointer was NULL.
    DATUM_CONNECT_ERR_NULL = 100,
    /// A string was not UTF-8.
    DATUM_CONNECT_ERR_UTF8 = 101,
    /// The buffer is too small; the needed size was written.
    DATUM_CONNECT_ERR_BUFFER_TOO_SMALL = 102,
    /// Nothing happened before the timeout.
    DATUM_CONNECT_ERR_TIMEOUT = 103,
    /// The packet queue is full; the packet was not queued.
    DATUM_CONNECT_ERR_FULL = 104,
    /// An argument is out of range.
    DATUM_CONNECT_ERR_INVALID_ARGUMENT = 105,
    /// The client was never started.
    DATUM_CONNECT_ERR_NOT_RUNNING = 106,
    /// There is no such value now, such as a network while not up.
    DATUM_CONNECT_ERR_NOT_FOUND = 107,
    /// The run has ended, or the client never started, and no event is
    /// queued.
    DATUM_CONNECT_ERR_STOPPED = 108,
    /// A function that waits was called from a library callback, on a
    /// library thread.
    DATUM_CONNECT_ERR_IN_CALLBACK = 109,
    /// The library panicked. The call had no effect, or a partial one.
    DATUM_CONNECT_ERR_PANIC = 199,
}

/// Options for `datum_connect_init`. Set `size` to
/// `sizeof(datum_connect_init_options)` and zero the rest before setting
/// fields: a library newer than the caller then reads only the fields the
/// caller knows.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct datum_connect_init_options {
    /// `sizeof(datum_connect_init_options)`, set by the caller.
    pub size: usize,
    /// How many threads the library runs on, 1 to 256. 0 means the default,
    /// 2.
    pub worker_threads: u32,
}

/// Sets the library's options. Call it before any other function, or not
/// at all. Once the library has started, it returns
/// `DATUM_CONNECT_ERR_ALREADY_RUNNING` and changes nothing. A `size` smaller
/// than its own field or a thread count above 256 is
/// `DATUM_CONNECT_ERR_INVALID_ARGUMENT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_init(
    options: *const datum_connect_init_options,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: a valid pointer or NULL; the struct starts with its size.
        let size = unsafe { util::struct_size(options.cast(), "options") }?;
        // A field the caller's struct is too small to hold keeps its
        // default.
        let mut opts = datum_connect_init_options {
            size: 0,
            worker_threads: 0,
        };
        let n = size.min(size_of::<datum_connect_init_options>());
        // SAFETY: the caller's struct holds `size >= n` readable bytes, and
        // every bit pattern is valid for these integer fields.
        unsafe {
            std::ptr::copy_nonoverlapping(options.cast::<u8>(), (&raw mut opts).cast::<u8>(), n);
        }
        if opts.worker_threads > util::MAX_WORKER_THREADS {
            return Err(Fail::new(
                datum_connect_status::DATUM_CONNECT_ERR_INVALID_ARGUMENT,
                format!(
                    "datum_connect_init: worker_threads is {}, above {}",
                    opts.worker_threads,
                    util::MAX_WORKER_THREADS
                ),
            ));
        }
        util::set_worker_threads((opts.worker_threads > 0).then_some(opts.worker_threads as usize))
    })
}

/// Copies the calling thread's most recent error message into `buf`, and
/// the size that holds all of it, with the NUL, into `needed` (which may be
/// NULL). When it doesn't fit, `buf` gets as much as fits, NUL-terminated,
/// and the call returns `DATUM_CONNECT_ERR_BUFFER_TOO_SMALL`. The call never
/// changes the message. Before any failure on this thread, the message is
/// empty.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_last_error_message(
    buf: *mut c_char,
    len: usize,
    needed: *mut usize,
) -> datum_connect_status {
    // Not through guard: a failure here must not replace the message.
    shield(datum_connect_status::DATUM_CONNECT_ERR_PANIC, || {
        let msg = util::last_error();
        // SAFETY: the caller's buffer contract.
        match unsafe { util::copy_out(&msg, buf, len, needed) } {
            Ok(()) => datum_connect_status::DATUM_CONNECT_OK,
            Err(f) => f.status,
        }
    })
}

/// The name of a status, such as `"DATUM_CONNECT_ERR_REVOKED"`. A static
/// string.
#[unsafe(no_mangle)]
pub extern "C" fn datum_connect_status_name(status: i32) -> *const c_char {
    shield(c"DATUM_CONNECT_ERR_UNKNOWN".as_ptr(), || {
        status_name(status).as_ptr()
    })
}

fn status_name(status: i32) -> &'static CStr {
    match status {
        0 => c"DATUM_CONNECT_OK",
        1 => c"DATUM_CONNECT_ERR_INVALID_CONFIG",
        2 => c"DATUM_CONNECT_ERR_CREDENTIAL_REFUSED",
        3 => c"DATUM_CONNECT_ERR_REVOKED",
        4 => c"DATUM_CONNECT_ERR_REPLACED",
        5 => c"DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT",
        6 => c"DATUM_CONNECT_ERR_NETWORK_CHANGED",
        7 => c"DATUM_CONNECT_ERR_NO_ASSIGNMENT",
        8 => c"DATUM_CONNECT_ERR_PROVIDER_STATUS",
        9 => c"DATUM_CONNECT_ERR_DEVICE",
        10 => c"DATUM_CONNECT_ERR_TRANSIENT",
        11 => c"DATUM_CONNECT_ERR_UNSUPPORTED",
        12 => c"DATUM_CONNECT_ERR_ALREADY_RUNNING",
        100 => c"DATUM_CONNECT_ERR_NULL",
        101 => c"DATUM_CONNECT_ERR_UTF8",
        102 => c"DATUM_CONNECT_ERR_BUFFER_TOO_SMALL",
        103 => c"DATUM_CONNECT_ERR_TIMEOUT",
        104 => c"DATUM_CONNECT_ERR_FULL",
        105 => c"DATUM_CONNECT_ERR_INVALID_ARGUMENT",
        106 => c"DATUM_CONNECT_ERR_NOT_RUNNING",
        107 => c"DATUM_CONNECT_ERR_NOT_FOUND",
        108 => c"DATUM_CONNECT_ERR_STOPPED",
        109 => c"DATUM_CONNECT_ERR_IN_CALLBACK",
        199 => c"DATUM_CONNECT_ERR_PANIC",
        _ => c"DATUM_CONNECT_ERR_UNKNOWN",
    }
}

/// The contract version this library meets, such as `"0.3"`. A static
/// string.
#[unsafe(no_mangle)]
pub extern "C" fn datum_connect_contract_version() -> *const c_char {
    static V: OnceLock<CString> = OnceLock::new();
    shield(c"".as_ptr(), || {
        V.get_or_init(|| CString::new(sdk::CONTRACT_VERSION).unwrap_or_default())
            .as_ptr()
    })
}

/// The SDK's build version, such as `"0.1.0"`. A static string.
#[unsafe(no_mangle)]
pub extern "C" fn datum_connect_sdk_version() -> *const c_char {
    static V: OnceLock<CString> = OnceLock::new();
    shield(c"".as_ptr(), || {
        V.get_or_init(|| CString::new(sdk::SDK_VERSION).unwrap_or_default())
            .as_ptr()
    })
}

/// The ABI version the library was built with: `DATUM_CONNECT_ABI_VERSION`.
#[unsafe(no_mangle)]
pub extern "C" fn datum_connect_abi_version() -> u32 {
    shield(DATUM_CONNECT_ABI_VERSION, || DATUM_CONNECT_ABI_VERSION)
}
