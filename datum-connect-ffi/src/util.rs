// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! What every exported function shares: the error slot, the panic guard,
//! argument and result conversion, and the runtime.

use std::cell::RefCell;
use std::ffi::{c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use sdk::ErrorKind;
use tokio::runtime::Runtime;

use crate::base::datum_connect_status::{self, *};

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

/// A failed call: its status and message.
#[derive(Debug)]
pub(crate) struct Fail {
    pub(crate) status: datum_connect_status,
    pub(crate) message: String,
}

impl Fail {
    pub(crate) fn new(status: datum_connect_status, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl From<sdk::Error> for Fail {
    fn from(e: sdk::Error) -> Self {
        Self::new(status_of(e.kind()), e.to_string())
    }
}

pub(crate) type R<T = ()> = Result<T, Fail>;

/// The status for an SDK error kind.
pub(crate) fn status_of(kind: &ErrorKind) -> datum_connect_status {
    match kind {
        ErrorKind::CredentialRefused => DATUM_CONNECT_ERR_CREDENTIAL_REFUSED,
        ErrorKind::Revoked => DATUM_CONNECT_ERR_REVOKED,
        ErrorKind::Replaced => DATUM_CONNECT_ERR_REPLACED,
        ErrorKind::IncompatibleContract { .. } => DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT,
        ErrorKind::NetworkChanged => DATUM_CONNECT_ERR_NETWORK_CHANGED,
        ErrorKind::NoAssignment => DATUM_CONNECT_ERR_NO_ASSIGNMENT,
        ErrorKind::ProviderStatus { .. } => DATUM_CONNECT_ERR_PROVIDER_STATUS,
        ErrorKind::InvalidConfig => DATUM_CONNECT_ERR_INVALID_CONFIG,
        ErrorKind::AlreadyRunning => DATUM_CONNECT_ERR_ALREADY_RUNNING,
        ErrorKind::Device => DATUM_CONNECT_ERR_DEVICE,
        ErrorKind::Unsupported => DATUM_CONNECT_ERR_UNSUPPORTED,
        _ => DATUM_CONNECT_ERR_TRANSIENT,
    }
}

pub(crate) fn set_last_error(message: &str) {
    LAST_ERROR.with(|e| {
        let mut e = e.borrow_mut();
        e.clear();
        e.push_str(message);
    });
}

pub(crate) fn last_error() -> String {
    LAST_ERROR.with(|e| e.borrow().clone())
}

/// Runs `f`, turning a failure into its status and a panic into
/// `DATUM_CONNECT_ERR_PANIC`, and recording the message for
/// `datum_connect_last_error_message`.
pub(crate) fn guard(f: impl FnOnce() -> R) -> datum_connect_status {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => DATUM_CONNECT_OK,
        Ok(Err(fail)) => {
            set_last_error(&fail.message);
            fail.status
        }
        Err(panic) => {
            let what = panic
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_owned());
            set_last_error(&format!("datum_connect: panic: {what}"));
            DATUM_CONNECT_ERR_PANIC
        }
    }
}

/// Runs `f` for a function that returns no status: a panic gives
/// `fallback` instead of crossing into the caller.
pub(crate) fn shield<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

/// Frees a handle. NULL is ignored, and a panic in a destructor stays here.
pub(crate) unsafe fn free<T>(p: *mut T) {
    if !p.is_null() {
        // SAFETY: a handle from this library, freed once.
        shield((), || drop(unsafe { Box::from_raw(p) }));
    }
}

pub(crate) fn null(what: &str) -> Fail {
    Fail::new(DATUM_CONNECT_ERR_NULL, format!("{what} is NULL"))
}

/// Borrows `len` bytes at `p`. NULL is allowed only when `len` is 0.
pub(crate) unsafe fn bytes_in<'a>(p: *const u8, len: usize, what: &str) -> R<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if p.is_null() {
        return Err(null(what));
    }
    // SAFETY: the caller passes `len` readable bytes at `p`.
    Ok(unsafe { std::slice::from_raw_parts(p, len) })
}

/// Borrows a UTF-8 string of `len` bytes at `p`.
pub(crate) unsafe fn str_in<'a>(p: *const c_char, len: usize, what: &str) -> R<&'a str> {
    // SAFETY: as for bytes_in.
    let b = unsafe { bytes_in(p.cast(), len, what)? };
    std::str::from_utf8(b)
        .map_err(|_| Fail::new(DATUM_CONNECT_ERR_UTF8, format!("{what} is not UTF-8")))
}

/// Borrows a handle.
pub(crate) unsafe fn handle<'a, T>(p: *const T, what: &str) -> R<&'a T> {
    // SAFETY: the caller passes a live handle from this library, or NULL.
    unsafe { p.as_ref() }.ok_or_else(|| null(what))
}

/// Writes `v` through an out-parameter.
pub(crate) unsafe fn out<T>(p: *mut T, v: T, what: &str) -> R {
    if p.is_null() {
        return Err(null(what));
    }
    // SAFETY: the caller passes a writable pointer.
    unsafe { p.write(v) };
    Ok(())
}

/// Fails when a required out-parameter is NULL. A constructor that opens
/// something calls it first, so a NULL destination leaves nothing open.
pub(crate) fn out_required<T>(p: *mut T, what: &str) -> R {
    if p.is_null() {
        return Err(null(what));
    }
    Ok(())
}

/// Moves `v` into a new handle written through an out-parameter. Rust owns
/// `v` until the write: a NULL `p` drops it here, so nothing leaks.
pub(crate) unsafe fn out_handle<T>(p: *mut *mut T, v: T, what: &str) -> R {
    out_required(p, what)?;
    // SAFETY: the caller passes a writable pointer, checked not NULL.
    unsafe { p.write(Box::into_raw(Box::new(v))) };
    Ok(())
}

/// Writes `v` through an out-parameter the caller may leave NULL.
pub(crate) unsafe fn out_opt<T>(p: *mut T, v: T) {
    if !p.is_null() {
        // SAFETY: the caller passes a writable pointer or NULL.
        unsafe { p.write(v) };
    }
}

/// Copies `s` and a terminating NUL into `buf`, and the size that holds
/// all of it into `needed`. A buffer too small gets as much as fits, cut at
/// a character boundary and still NUL-terminated, and
/// `DATUM_CONNECT_ERR_BUFFER_TOO_SMALL`. A NUL inside `s` is written as
/// U+FFFD, so the first NUL in `buf` is always the terminator.
pub(crate) unsafe fn copy_out(s: &str, buf: *mut c_char, len: usize, needed: *mut usize) -> R {
    let clean;
    let s = if s.contains('\0') {
        clean = s.replace('\0', "\u{FFFD}");
        clean.as_str()
    } else {
        s
    };
    let need = s.len() + 1;
    // SAFETY: `needed` is writable or NULL.
    unsafe { out_opt(needed, need) };
    let fits = !buf.is_null() && len >= need;
    if !buf.is_null() && len > 0 {
        let mut n = s.len().min(len - 1);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        // SAFETY: `buf` holds `len > n` writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(s.as_ptr(), buf.cast::<u8>(), n);
            *buf.add(n) = 0;
        }
    }
    if fits {
        Ok(())
    } else {
        Err(Fail::new(
            DATUM_CONNECT_ERR_BUFFER_TOO_SMALL,
            format!("a buffer of {need} bytes is needed"),
        ))
    }
}

/// Reads the leading `size` field of a caller's struct, which says how much
/// of the struct the caller knows. It must cover at least the field itself.
pub(crate) unsafe fn struct_size(p: *const usize, what: &str) -> R<usize> {
    if p.is_null() {
        return Err(null(what));
    }
    // SAFETY: the caller passes a struct that starts with its `size`.
    let size = unsafe { p.read() };
    if size < size_of::<usize>() {
        return Err(Fail::new(
            DATUM_CONNECT_ERR_INVALID_ARGUMENT,
            format!("{what}: set size to the size of the struct"),
        ));
    }
    Ok(size)
}

/// A caller's `user_data` pointer. The library only passes it back to the
/// caller's own function, from library threads; the caller makes that safe.
#[derive(Clone, Copy)]
pub(crate) struct UserData(*mut c_void);

// SAFETY: see above; the library never dereferences it.
unsafe impl Send for UserData {}
// SAFETY: as above.
unsafe impl Sync for UserData {}

impl UserData {
    pub(crate) fn new(p: *mut c_void) -> Self {
        Self(p)
    }

    /// The pointer. A method, so closures capture the whole `UserData`.
    pub(crate) fn ptr(self) -> *mut c_void {
        self.0
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The most worker threads `datum_connect_init` accepts.
pub(crate) const MAX_WORKER_THREADS: u32 = 256;
const DEFAULT_WORKER_THREADS: usize = 2;

/// The thread count `datum_connect_init` set. Its lock also orders
/// `datum_connect_init` against the runtime starting, so the two can't
/// interleave.
static WORKER_THREADS: Mutex<Option<usize>> = Mutex::new(None);
static RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// Sets the worker thread count, unless the runtime has started.
pub(crate) fn set_worker_threads(threads: Option<usize>) -> R {
    let mut slot = lock(&WORKER_THREADS);
    if RUNTIME.get().is_some() {
        return Err(Fail::new(
            DATUM_CONNECT_ERR_ALREADY_RUNNING,
            "datum_connect_init: the library has already started",
        ));
    }
    *slot = threads;
    Ok(())
}

/// The library's runtime, started on first use. A failure to start it is
/// not kept: the next call tries again.
pub(crate) fn runtime() -> R<&'static Runtime> {
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let slot = lock(&WORKER_THREADS);
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(slot.unwrap_or(DEFAULT_WORKER_THREADS))
        .thread_name("datum-connect")
        .enable_all()
        .build()
        .map_err(|e| {
            Fail::new(
                DATUM_CONNECT_ERR_TRANSIENT,
                format!("start the runtime: {e}"),
            )
        })?;
    Ok(RUNTIME.get_or_init(|| rt))
}

/// Whether the calling thread is running library code that called out to
/// the application, or is one of the library's own threads: a thread that
/// must not wait on the library.
pub(crate) fn in_library_thread() -> bool {
    tokio::runtime::Handle::try_current().is_ok()
}

pub(crate) fn refuse_in_callback() -> R {
    if in_library_thread() {
        return Err(Fail::new(
            DATUM_CONNECT_ERR_IN_CALLBACK,
            "this function waits: it must not be called from a library callback",
        ));
    }
    Ok(())
}

/// Waits for `f` on the calling thread. `DATUM_CONNECT_ERR_IN_CALLBACK`
/// from a library callback, where waiting would stall or deadlock the
/// library.
pub(crate) fn block_on<F: Future>(f: F) -> R<F::Output> {
    refuse_in_callback()?;
    Ok(runtime()?.block_on(f))
}

/// Waits for `f` for at most `timeout`; `None` waits forever. `Ok(None)`
/// when the time ran out.
pub(crate) fn block_on_timeout<F: Future>(timeout: Option<Duration>, f: F) -> R<Option<F::Output>> {
    match timeout {
        None => block_on(f).map(Some),
        Some(d) => block_on(async { tokio::time::timeout(d, f).await.ok() }),
    }
}

/// A timeout in milliseconds, where a negative one means forever.
pub(crate) fn timeout_of(ms: i64) -> Option<Duration> {
    u64::try_from(ms).ok().map(Duration::from_millis)
}
