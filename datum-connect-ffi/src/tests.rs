// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Tests of the C interface's contracts that need no provider: arguments,
//! buffers, statuses, and the client's lifecycle against an endpoint that
//! never answers. `tests/smoke.c` covers the rest against the test
//! provider.

#![allow(clippy::unwrap_used)]

use std::ffi::{CStr, c_char, c_void};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use sdk::{Error, ErrorKind, Event, Network, Path, State, Transport};

use crate::base::datum_connect_status::{self, *};
use crate::base::*;
use crate::client::*;
use crate::config::*;
use crate::credential::*;
use crate::device::*;
use crate::event::*;
use crate::log::*;
use crate::util;

/// A pointer a test hands to another thread.
struct Shared<T>(*mut T);
// SAFETY: the handles are safe to use from any thread.
unsafe impl<T> Send for Shared<T> {}
impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for Shared<T> {}

impl<T> Shared<T> {
    /// The pointer. A method, so closures capture the whole `Shared`.
    fn ptr(self) -> *mut T {
        self.0
    }
}

/// Runs `f` on another thread and fails if it takes longer than `secs`,
/// so a call that would hang fails the test instead.
fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(secs))
        .expect("the call did not return in time")
}

fn last_error() -> String {
    let mut buf = [0 as c_char; 512];
    // SAFETY: a writable buffer of the given size.
    unsafe { datum_connect_last_error_message(buf.as_mut_ptr(), buf.len(), null_mut()) };
    // SAFETY: the library NUL-terminated it.
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_str()
        .unwrap()
        .to_owned()
}

#[track_caller]
fn ok(s: datum_connect_status) {
    assert_eq!(s, DATUM_CONNECT_OK, "{}", last_error());
}

/// Calls a string-out function with a buffer of `len` bytes prefilled with
/// `0x55`, and returns its status, `needed`, and the buffer.
fn string_out(
    len: usize,
    f: impl FnOnce(*mut c_char, usize, *mut usize) -> datum_connect_status,
) -> (datum_connect_status, usize, Vec<u8>) {
    let mut buf = vec![0x55u8; len];
    let mut needed = usize::MAX;
    let s = f(buf.as_mut_ptr().cast(), len, &mut needed);
    (s, needed, buf)
}

fn text(buf: &[u8]) -> &str {
    CStr::from_bytes_until_nul(buf).unwrap().to_str().unwrap()
}

/// A configuration for an endpoint that never answers.
fn config() -> *mut datum_connect_config {
    let mut cfg = null_mut();
    // SAFETY: live strings and writable out-parameters throughout.
    unsafe {
        ok(datum_connect_config_new(&mut cfg));
        ok(datum_connect_config_set_authority(
            cfg,
            c"x.invalid".as_ptr(),
            9,
        ));
        ok(datum_connect_config_set_vpc(cfg, c"ns/vpc".as_ptr(), 6));
        ok(datum_connect_config_set_endpoint(
            cfg,
            c"127.0.0.1:9".as_ptr(),
            11,
        ));
        ok(datum_connect_config_set_backoff_ms(cfg, 1, 5));
    }
    cfg
}

fn static_credential() -> *mut datum_connect_credential_source {
    let mut cred = null_mut();
    // SAFETY: a live string and a writable out-parameter.
    ok(unsafe { datum_connect_credential_static(c"token".as_ptr(), 5, &mut cred) });
    cred
}

unsafe extern "C" fn drop_packet(_: *mut c_void, _: *const u8, _: usize) {}

fn packets(queue: usize) -> *mut datum_connect_device {
    let mut dev = null_mut();
    // SAFETY: a live function and a writable out-parameter.
    ok(unsafe { datum_connect_device_packets_new(Some(drop_packet), null_mut(), queue, &mut dev) });
    dev
}

/// A client that never comes up, with the credential source given or a
/// static one.
fn client_with(cred: Option<*mut datum_connect_credential_source>) -> *mut datum_connect_client {
    let cfg = config();
    let cred = cred.unwrap_or_else(static_credential);
    let mut client = null_mut();
    // SAFETY: live handles, each freed once.
    unsafe {
        ok(datum_connect_client_new(cfg, cred, &mut client));
        datum_connect_config_free(cfg);
        datum_connect_credential_source_free(cred);
    }
    client
}

fn client() -> *mut datum_connect_client {
    client_with(None)
}

fn wait(
    client: *const datum_connect_client,
    timeout_ms: i64,
) -> (datum_connect_status, datum_connect_status) {
    let mut result = DATUM_CONNECT_ERR_PANIC;
    // SAFETY: a live handle and a writable out-parameter.
    let s = unsafe { datum_connect_client_wait(client, timeout_ms, &mut result) };
    (s, result)
}

fn next_state(
    client: *const datum_connect_client,
    timeout_ms: i64,
) -> Result<datum_connect_state, datum_connect_status> {
    let mut ev = null_mut();
    // SAFETY: a live handle and a writable out-parameter.
    let s = unsafe { datum_connect_client_next_event(client, timeout_ms, &mut ev) };
    if s != DATUM_CONNECT_OK {
        return Err(s);
    }
    let mut state = datum_connect_state::DATUM_CONNECT_STATE_DOWN;
    // SAFETY: the event just returned, freed once.
    unsafe {
        ok(datum_connect_event_state(ev, &mut state));
        datum_connect_event_free(ev);
    }
    Ok(state)
}

fn event(e: Event) -> datum_connect_event {
    datum_connect_event { event: e }
}

fn plain(state: State) -> Event {
    Event::new(state)
}

// ---- strings and buffers ----

#[test]
fn copy_out_fits_exactly() {
    // SAFETY: a writable buffer of the given size.
    let (s, needed, buf) = string_out(4, |b, l, n| {
        match unsafe { util::copy_out("abc", b, l, n) } {
            Ok(()) => DATUM_CONNECT_OK,
            Err(f) => f.status,
        }
    });
    assert_eq!((s, needed), (DATUM_CONNECT_OK, 4));
    assert_eq!(&buf, b"abc\0");
}

#[test]
fn copy_out_truncates_and_terminates() {
    for (len, want) in [(3, "ab"), (1, ""), (2, "a")] {
        let (s, needed, buf) = string_out(len, |b, l, n| {
            // SAFETY: a writable buffer of the given size.
            unsafe { util::copy_out("abc", b, l, n) }
                .map_or_else(|f| f.status, |()| DATUM_CONNECT_OK)
        });
        assert_eq!(
            (s, needed),
            (DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, 4),
            "len {len}"
        );
        assert_eq!(text(&buf), want, "len {len}");
    }
}

#[test]
fn copy_out_cuts_at_a_character_boundary() {
    // "é" is two bytes: a buffer with room for one of them gets neither.
    let (s, needed, buf) = string_out(3, |b, l, n| {
        // SAFETY: a writable buffer of the given size.
        unsafe { util::copy_out("aé!", b, l, n) }.map_or_else(|f| f.status, |()| DATUM_CONNECT_OK)
    });
    assert_eq!((s, needed), (DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, 5));
    assert_eq!(text(&buf), "a");
}

#[test]
fn copy_out_reports_the_size_without_a_buffer() {
    let mut needed = 0;
    // SAFETY: NULL and zero-length buffers, which the function must take.
    let f = unsafe { util::copy_out("abc", null_mut(), 0, &mut needed) }.unwrap_err();
    assert_eq!((f.status, needed), (DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, 4));
    let mut byte = [0x55 as c_char; 1];
    // SAFETY: a zero-length buffer must not be written.
    let f = unsafe { util::copy_out("abc", byte.as_mut_ptr(), 0, null_mut()) }.unwrap_err();
    assert_eq!(f.status, DATUM_CONNECT_ERR_BUFFER_TOO_SMALL);
    assert_eq!(byte[0], 0x55);
}

#[test]
fn copy_out_never_writes_an_interior_nul() {
    let (s, needed, buf) = string_out(16, |b, l, n| {
        // SAFETY: a writable buffer of the given size.
        unsafe { util::copy_out("a\0b", b, l, n) }.map_or_else(|f| f.status, |()| DATUM_CONNECT_OK)
    });
    assert_eq!((s, needed), (DATUM_CONNECT_OK, "a\u{FFFD}b".len() + 1));
    assert_eq!(text(&buf), "a\u{FFFD}b");
}

#[test]
fn last_error_message_truncates_and_keeps_the_message() {
    // SAFETY: NULL where a handle is required.
    assert_eq!(
        unsafe { datum_connect_config_new(null_mut()) },
        DATUM_CONNECT_ERR_NULL
    );
    let full = last_error();
    assert_eq!(full, "out_config is NULL");

    let (s, needed, buf) = string_out(5, |b, l, n| {
        // SAFETY: a writable buffer of the given size.
        unsafe { datum_connect_last_error_message(b, l, n) }
    });
    assert_eq!(
        (s, needed),
        (DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, full.len() + 1)
    );
    assert_eq!(text(&buf), "out_");
    // The failed copy did not replace the message.
    assert_eq!(last_error(), full);

    // SAFETY: NULL buffers are allowed: only the size is wanted.
    let s = unsafe { datum_connect_last_error_message(null_mut(), 0, null_mut()) };
    assert_eq!(s, DATUM_CONNECT_ERR_BUFFER_TOO_SMALL);
}

#[test]
fn last_error_message_is_per_thread() {
    // SAFETY: NULL where a handle is required.
    assert_eq!(
        unsafe { datum_connect_config_new(null_mut()) },
        DATUM_CONNECT_ERR_NULL
    );
    assert_eq!(std::thread::spawn(last_error).join().unwrap(), "");
    assert_eq!(last_error(), "out_config is NULL");
}

// ---- statuses and versions ----

#[test]
fn every_status_has_its_name() {
    let all = [
        (DATUM_CONNECT_OK, "DATUM_CONNECT_OK"),
        (
            DATUM_CONNECT_ERR_INVALID_CONFIG,
            "DATUM_CONNECT_ERR_INVALID_CONFIG",
        ),
        (
            DATUM_CONNECT_ERR_CREDENTIAL_REFUSED,
            "DATUM_CONNECT_ERR_CREDENTIAL_REFUSED",
        ),
        (DATUM_CONNECT_ERR_REVOKED, "DATUM_CONNECT_ERR_REVOKED"),
        (DATUM_CONNECT_ERR_REPLACED, "DATUM_CONNECT_ERR_REPLACED"),
        (
            DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT,
            "DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT",
        ),
        (
            DATUM_CONNECT_ERR_NETWORK_CHANGED,
            "DATUM_CONNECT_ERR_NETWORK_CHANGED",
        ),
        (
            DATUM_CONNECT_ERR_NO_ASSIGNMENT,
            "DATUM_CONNECT_ERR_NO_ASSIGNMENT",
        ),
        (
            DATUM_CONNECT_ERR_PROVIDER_STATUS,
            "DATUM_CONNECT_ERR_PROVIDER_STATUS",
        ),
        (DATUM_CONNECT_ERR_DEVICE, "DATUM_CONNECT_ERR_DEVICE"),
        (DATUM_CONNECT_ERR_TRANSIENT, "DATUM_CONNECT_ERR_TRANSIENT"),
        (
            DATUM_CONNECT_ERR_UNSUPPORTED,
            "DATUM_CONNECT_ERR_UNSUPPORTED",
        ),
        (
            DATUM_CONNECT_ERR_ALREADY_RUNNING,
            "DATUM_CONNECT_ERR_ALREADY_RUNNING",
        ),
        (DATUM_CONNECT_ERR_NULL, "DATUM_CONNECT_ERR_NULL"),
        (DATUM_CONNECT_ERR_UTF8, "DATUM_CONNECT_ERR_UTF8"),
        (
            DATUM_CONNECT_ERR_BUFFER_TOO_SMALL,
            "DATUM_CONNECT_ERR_BUFFER_TOO_SMALL",
        ),
        (DATUM_CONNECT_ERR_TIMEOUT, "DATUM_CONNECT_ERR_TIMEOUT"),
        (DATUM_CONNECT_ERR_FULL, "DATUM_CONNECT_ERR_FULL"),
        (
            DATUM_CONNECT_ERR_INVALID_ARGUMENT,
            "DATUM_CONNECT_ERR_INVALID_ARGUMENT",
        ),
        (
            DATUM_CONNECT_ERR_NOT_RUNNING,
            "DATUM_CONNECT_ERR_NOT_RUNNING",
        ),
        (DATUM_CONNECT_ERR_NOT_FOUND, "DATUM_CONNECT_ERR_NOT_FOUND"),
        (DATUM_CONNECT_ERR_STOPPED, "DATUM_CONNECT_ERR_STOPPED"),
        (
            DATUM_CONNECT_ERR_IN_CALLBACK,
            "DATUM_CONNECT_ERR_IN_CALLBACK",
        ),
        (DATUM_CONNECT_ERR_PANIC, "DATUM_CONNECT_ERR_PANIC"),
    ];
    for (status, name) in all {
        // The name is the variant's own, so a new status can't be left out
        // of datum_connect_status_name without this failing.
        assert_eq!(format!("{status:?}"), name);
        // SAFETY: a static string.
        let got = unsafe { CStr::from_ptr(datum_connect_status_name(status as i32)) };
        assert_eq!(got.to_str().unwrap(), name);
    }
    for unknown in [-1, 13, 99, 110, 198, i32::MAX] {
        // SAFETY: a static string.
        let got = unsafe { CStr::from_ptr(datum_connect_status_name(unknown)) };
        assert_eq!(
            got.to_str().unwrap(),
            "DATUM_CONNECT_ERR_UNKNOWN",
            "{unknown}"
        );
    }
}

#[test]
fn versions() {
    // SAFETY: static strings.
    unsafe {
        assert_eq!(
            CStr::from_ptr(datum_connect_contract_version())
                .to_str()
                .unwrap(),
            sdk::CONTRACT_VERSION
        );
        assert_eq!(
            CStr::from_ptr(datum_connect_sdk_version())
                .to_str()
                .unwrap(),
            sdk::SDK_VERSION
        );
    }
    assert_eq!(datum_connect_abi_version(), DATUM_CONNECT_ABI_VERSION);
}

#[test]
fn a_panic_becomes_a_status() {
    let s = util::guard(|| -> util::R { panic!("boom") });
    assert_eq!(s, DATUM_CONNECT_ERR_PANIC);
    assert_eq!(last_error(), "datum_connect: panic: boom");
    assert_eq!(util::shield(7, || panic!("boom")), 7);
}

// ---- initialization ----

#[test]
fn init_rejects_bad_options() {
    // SAFETY: NULL, which the function must reject.
    assert_eq!(
        unsafe { datum_connect_init(null()) },
        DATUM_CONNECT_ERR_NULL
    );
    for (size, threads) in [
        (0, 1),
        (size_of::<usize>() - 1, 1),
        (size_of::<datum_connect_init_options>(), 257),
        (size_of::<datum_connect_init_options>(), u32::MAX),
    ] {
        let opts = datum_connect_init_options {
            size,
            worker_threads: threads,
        };
        // SAFETY: a live struct.
        let s = unsafe { datum_connect_init(&opts) };
        assert_eq!(
            s, DATUM_CONNECT_ERR_INVALID_ARGUMENT,
            "size {size} threads {threads}"
        );
    }
}

#[test]
fn init_after_start_is_refused() {
    util::runtime().map_err(|f| f.message).unwrap();
    for threads in [0, 4] {
        let opts = datum_connect_init_options {
            size: size_of::<datum_connect_init_options>(),
            worker_threads: threads,
        };
        // SAFETY: a live struct.
        assert_eq!(
            unsafe { datum_connect_init(&opts) },
            DATUM_CONNECT_ERR_ALREADY_RUNNING
        );
    }
    // A struct that holds only its size sets nothing, and is still told.
    let size = size_of::<usize>();
    // SAFETY: a struct of `size` bytes, as its first field says.
    let s = unsafe { datum_connect_init((&raw const size).cast()) };
    assert_eq!(s, DATUM_CONNECT_ERR_ALREADY_RUNNING);
}

// ---- configuration and credentials ----

#[test]
fn null_arguments_are_rejected() {
    let cfg = config();
    let cred = static_credential();
    let mut client = null_mut();
    let mut dev = null_mut();
    let mut src = null_mut();
    // SAFETY: NULL where a pointer is required, which each must reject.
    unsafe {
        assert_eq!(datum_connect_config_new(null_mut()), DATUM_CONNECT_ERR_NULL);
        assert_eq!(
            datum_connect_config_set_authority(null_mut(), c"a".as_ptr(), 1),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_config_set_vpc(cfg, null(), 3),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_config_set_root_ca_pem(cfg, null(), 3),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_config_set_http(null_mut(), 0),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_client_new(null(), cred, &mut client),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_client_new(cfg, null(), &mut client),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_client_new(cfg, cred, null_mut()),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_credential_static(null(), 3, &mut src),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_credential_static(c"t".as_ptr(), 1, null_mut()),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_credential_callback(None, null_mut(), &mut src),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_credential_request_reply(null_mut(), c"t".as_ptr(), 1),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_credential_request_fail(null_mut(), c"m".as_ptr(), 1),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_device_packets_new(None, null_mut(), 1, &mut dev),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_device_packets_new(Some(drop_packet), null_mut(), 1, null_mut()),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_device_packets_send(null(), [0u8].as_ptr(), 1),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_client_start(null(), null()),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(datum_connect_client_stop(null()), DATUM_CONNECT_ERR_NULL);
        assert_eq!(
            datum_connect_client_network_changed(null()),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(datum_connect_client_free(null_mut()), DATUM_CONNECT_OK);
        // An empty string needs no pointer.
        assert_eq!(
            datum_connect_config_set_endpoint(cfg, null(), 0),
            DATUM_CONNECT_OK
        );
        datum_connect_config_free(cfg);
        datum_connect_credential_source_free(cred);
    }
    assert!(client.is_null() && dev.is_null() && src.is_null());
}

/// Asserts that a call failed on the NULL out-parameter `what`.
#[track_caller]
fn rejected(what: &str, s: datum_connect_status) {
    assert_eq!(s, DATUM_CONNECT_ERR_NULL, "{what}");
    assert_eq!(last_error(), format!("{what} is NULL"));
}

#[test]
fn handle_constructors_reject_a_null_destination() {
    // SAFETY: live strings and functions, and NULL out-parameters, which
    // each must reject.
    unsafe {
        rejected("out_config", datum_connect_config_new(null_mut()));
        rejected(
            "out_source",
            datum_connect_credential_static(c"t".as_ptr(), 1, null_mut()),
        );
        rejected(
            "out_source",
            datum_connect_credential_file(c"/x".as_ptr(), 2, null_mut()),
        );
        rejected(
            "out_source",
            datum_connect_credential_env(c"X".as_ptr(), 1, null_mut()),
        );
        rejected(
            "out_source",
            datum_connect_credential_grant_file(c"/x".as_ptr(), 2, null_mut()),
        );
        rejected(
            "out_source",
            datum_connect_credential_grant_env(c"X".as_ptr(), 1, null_mut()),
        );
        rejected(
            "out_source",
            datum_connect_credential_callback(Some(refuse_credential), null_mut(), null_mut()),
        );
        rejected(
            "out_source",
            connector_key(&KEY_SEED, KEY_ID, "ns/vpc", 1, null_mut()),
        );
        rejected(
            "out_device",
            datum_connect_device_packets_new(Some(drop_packet), null_mut(), 1, null_mut()),
        );
        // Checked before the TUN interface is created, so this holds with
        // or without the privileges to create one.
        rejected(
            "out_device",
            datum_connect_device_tun_create(null(), 0, 1280, null_mut()),
        );
    }
}

#[cfg(unix)]
#[test]
fn device_from_fd_checks_the_destination_before_the_descriptor() {
    use std::os::fd::AsRawFd;
    let f = std::fs::File::open("/dev/null").unwrap();
    // SAFETY: an open descriptor and a NULL out-parameter, which must be
    // rejected before the descriptor is duplicated.
    rejected("out_device", unsafe {
        datum_connect_device_from_fd(f.as_raw_fd(), null_mut())
    });
}

#[test]
fn network_outputs_reject_a_null_destination() {
    let mut up = plain(State::Up);
    up.network = Some(Network::new(
        "2001:db8:1::/96".parse().unwrap(),
        "2001:db8:1::1".parse().unwrap(),
        Vec::new(),
    ));
    let e = event(up);
    // SAFETY: a live event and a NULL out-parameter.
    rejected("out_network", unsafe {
        datum_connect_event_network(&e, null_mut())
    });
}

/// A credential source that records being dropped.
struct DropFlag(std::sync::Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl sdk::credential::CredentialSource for DropFlag {
    fn credential(
        &self,
    ) -> sdk::credential::BoxFuture<'_, Result<sdk::credential::BearerToken, Error>> {
        unreachable!("never asked")
    }
}

#[test]
fn a_null_destination_drops_the_credential_source() {
    let dropped = std::sync::Arc::new(AtomicBool::new(false));
    // SAFETY: a NULL out-parameter, which must be rejected.
    let r = unsafe { new_source(null_mut(), DropFlag(dropped.clone())) };
    assert_eq!(r.unwrap_err().status, DATUM_CONNECT_ERR_NULL);
    assert!(dropped.load(Ordering::SeqCst), "the source leaked");
}

#[test]
fn free_ignores_null() {
    // SAFETY: NULL, which every _free ignores.
    unsafe {
        datum_connect_config_free(null_mut());
        datum_connect_credential_source_free(null_mut());
        datum_connect_device_free(null_mut());
        datum_connect_event_free(null_mut());
        datum_connect_network_free(null_mut());
        assert_eq!(datum_connect_client_free(null_mut()), DATUM_CONNECT_OK);
    }
}

#[test]
fn strings_must_be_utf8() {
    let cfg = config();
    let bad = [0xffu8, 0xfe];
    let p = bad.as_ptr().cast::<c_char>();
    let mut src = null_mut();
    let mut dev = null_mut();
    // SAFETY: live buffers of the given lengths.
    unsafe {
        assert_eq!(
            datum_connect_config_set_authority(cfg, p, 2),
            DATUM_CONNECT_ERR_UTF8
        );
        assert_eq!(
            datum_connect_config_set_vpc(cfg, p, 2),
            DATUM_CONNECT_ERR_UTF8
        );
        assert_eq!(
            datum_connect_config_set_endpoint(cfg, p, 2),
            DATUM_CONNECT_ERR_UTF8
        );
        assert_eq!(
            datum_connect_config_set_server_name(cfg, p, 2),
            DATUM_CONNECT_ERR_UTF8
        );
        assert_eq!(
            datum_connect_credential_static(p, 2, &mut src),
            DATUM_CONNECT_ERR_UTF8
        );
        assert_eq!(
            datum_connect_credential_file(p, 2, &mut src),
            DATUM_CONNECT_ERR_UTF8
        );
        assert_eq!(
            datum_connect_credential_env(p, 2, &mut src),
            DATUM_CONNECT_ERR_UTF8
        );
        assert_eq!(
            datum_connect_credential_grant_file(p, 2, &mut src),
            DATUM_CONNECT_ERR_UTF8
        );
        assert_eq!(
            datum_connect_credential_grant_env(p, 2, &mut src),
            DATUM_CONNECT_ERR_UTF8
        );
        assert_eq!(
            datum_connect_device_tun_create(p, 2, 1280, &mut dev),
            DATUM_CONNECT_ERR_UTF8
        );
        assert_eq!(last_error(), "name is not UTF-8");
        // The failed setters left the configuration as it was.
        let cred = static_credential();
        let mut client = null_mut();
        ok(datum_connect_client_new(cfg, cred, &mut client));
        ok(datum_connect_client_free(client));
        datum_connect_credential_source_free(cred);
        datum_connect_config_free(cfg);
    }
    assert!(src.is_null() && dev.is_null());
}

#[test]
fn config_is_validated() {
    let cred = static_credential();
    let mut client = null_mut();
    // SAFETY: live handles and writable out-parameters.
    unsafe {
        let mut empty = null_mut();
        ok(datum_connect_config_new(&mut empty));
        assert_eq!(
            datum_connect_client_new(empty, cred, &mut client),
            DATUM_CONNECT_ERR_INVALID_CONFIG
        );
        assert!(!last_error().is_empty());
        datum_connect_config_free(empty);

        let cfg = config();
        assert_eq!(
            datum_connect_config_set_http(cfg, 3),
            DATUM_CONNECT_ERR_INVALID_ARGUMENT
        );
        for mode in [
            datum_connect_http_mode::DATUM_CONNECT_MODE_AUTO,
            datum_connect_http_mode::DATUM_CONNECT_MODE_H3,
            datum_connect_http_mode::DATUM_CONNECT_MODE_H2,
        ] {
            ok(datum_connect_config_set_http(cfg, mode as u32));
        }
        ok(datum_connect_config_set_h3_retry_ms(cfg, 0));
        ok(datum_connect_config_set_dial_timeout_ms(cfg, 1000));
        // A backoff whose first wait is zero is refused by the client.
        ok(datum_connect_config_set_backoff_ms(cfg, 0, 5));
        assert_eq!(
            datum_connect_client_new(cfg, cred, &mut client),
            DATUM_CONNECT_ERR_INVALID_CONFIG
        );
        datum_connect_config_free(cfg);

        let mut src = null_mut();
        assert_eq!(
            datum_connect_credential_static(c"".as_ptr(), 0, &mut src),
            DATUM_CONNECT_ERR_INVALID_CONFIG
        );
        datum_connect_credential_source_free(cred);
    }
    assert!(client.is_null());
}

/// The seed of Galactic's test vector, 0x00 to 0x1f, and its key ID.
const KEY_SEED: [u8; 32] = {
    let mut seed = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        seed[i] = i as u8;
        i += 1;
    }
    seed
};
const KEY_ID: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";

/// A Connector-key source for the seed, key ID, VPC and propagation given.
fn connector_key(
    seed: &[u8],
    key_id: &str,
    vpc: &str,
    propagation_ms: u64,
    out: *mut *mut datum_connect_credential_source,
) -> datum_connect_status {
    // SAFETY: live buffers, and an out-parameter that is writable or NULL.
    unsafe {
        datum_connect_credential_connector_key(
            seed.as_ptr(),
            seed.len(),
            key_id.as_ptr().cast(),
            key_id.len(),
            vpc.as_ptr().cast(),
            vpc.len(),
            propagation_ms,
            out,
        )
    }
}

#[test]
fn connector_key_checks_its_inputs() {
    let mut src = null_mut();
    for (seed, key_id) in [
        (&KEY_SEED[..31], KEY_ID),
        (&KEY_SEED[..], &KEY_ID[..63]),
        (&[7u8; 32][..], KEY_ID),
    ] {
        assert_eq!(
            connector_key(seed, key_id, "ns/vpc", 30_000, &mut src),
            DATUM_CONNECT_ERR_INVALID_CONFIG
        );
        assert!(src.is_null());
        assert!(!last_error().is_empty());
    }

    // The seed's hex in the key ID slot is refused without the error
    // handing the seed back to the caller.
    let seed_hex: String = KEY_SEED.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        connector_key(&KEY_SEED, &seed_hex, "ns/vpc", 30_000, &mut src),
        DATUM_CONNECT_ERR_INVALID_CONFIG
    );
    assert!(src.is_null());
    let message = last_error();
    assert!(!message.is_empty());
    assert!(!message.contains(&seed_hex), "{message}");

    // The client checks the source against its configuration: the VPC,
    // an authority that is a host name, and a positive propagation.
    let cfg = config();
    let mut client = null_mut();
    for (vpc, propagation) in [
        ("ns/other", DATUM_CONNECT_KEY_PROPAGATION_DEFAULT_MS),
        ("ns/vpc", 0),
    ] {
        ok(connector_key(&KEY_SEED, KEY_ID, vpc, propagation, &mut src));
        // SAFETY: live handles and a writable out-parameter.
        unsafe {
            assert_eq!(
                datum_connect_client_new(cfg, src, &mut client),
                DATUM_CONNECT_ERR_INVALID_CONFIG
            );
            datum_connect_credential_source_free(src);
        }
        assert!(client.is_null());
    }
    ok(connector_key(
        &KEY_SEED,
        KEY_ID,
        "ns/vpc",
        DATUM_CONNECT_KEY_PROPAGATION_DEFAULT_MS,
        &mut src,
    ));
    // SAFETY: live handles and strings, each freed once.
    unsafe {
        ok(datum_connect_client_new(cfg, src, &mut client));
        datum_connect_client_free(client);
        ok(datum_connect_config_set_authority(
            cfg,
            c"192.0.2.1".as_ptr(),
            9,
        ));
        client = null_mut();
        assert_eq!(
            datum_connect_client_new(cfg, src, &mut client),
            DATUM_CONNECT_ERR_INVALID_CONFIG
        );
        assert!(client.is_null());
        datum_connect_credential_source_free(src);
        datum_connect_config_free(cfg);
    }
}

#[test]
fn grant_file_vpc() {
    let dir = std::env::temp_dir();
    let grant = dir.join(format!("dc-ffi-grant-{}.json", std::process::id()));
    let bare = dir.join(format!("dc-ffi-bare-{}.txt", std::process::id()));
    std::fs::write(&grant, r#"{"credential":"t","vpc":"tenant/vpc"}"#).unwrap();
    std::fs::write(&bare, "just-a-token\n").unwrap();
    let vpc = |path: &std::path::Path, len: usize| {
        let p = path.to_str().unwrap().to_owned();
        string_out(len, |b, l, n| {
            // SAFETY: a live string and a writable buffer.
            unsafe { datum_connect_grant_file_vpc(p.as_ptr().cast(), p.len(), b, l, n) }
        })
    };

    let (s, needed, buf) = vpc(&grant, 64);
    assert_eq!((s, needed), (DATUM_CONNECT_OK, 11), "{}", last_error());
    assert_eq!(text(&buf), "tenant/vpc");

    let (s, needed, buf) = vpc(&grant, 7);
    assert_eq!((s, needed), (DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, 11));
    assert_eq!(text(&buf), "tenant");

    assert_eq!(vpc(&bare, 64).0, DATUM_CONNECT_ERR_NOT_FOUND);
    assert_ne!(
        vpc(&dir.join("dc-ffi-no-such-file"), 64).0,
        DATUM_CONNECT_OK
    );

    std::fs::remove_file(grant).unwrap();
    std::fs::remove_file(bare).unwrap();
}

// ---- devices ----

#[test]
fn packet_queue_reports_full() {
    // SAFETY: live handles and buffers.
    unsafe {
        let mut dev = null_mut();
        assert_eq!(
            datum_connect_device_packets_new(Some(drop_packet), null_mut(), 0, &mut dev),
            DATUM_CONNECT_ERR_INVALID_ARGUMENT
        );
        let dev = packets(2);
        let pkt = [0x60u8; 40];
        ok(datum_connect_device_packets_send(
            dev,
            pkt.as_ptr(),
            pkt.len(),
        ));
        ok(datum_connect_device_packets_send(
            dev,
            pkt.as_ptr(),
            pkt.len(),
        ));
        // No client reads the queue, so the third packet finds it full.
        assert_eq!(
            datum_connect_device_packets_send(dev, pkt.as_ptr(), pkt.len()),
            DATUM_CONNECT_ERR_FULL
        );
        assert_eq!(
            datum_connect_device_packets_send(dev, null(), 4),
            DATUM_CONNECT_ERR_NULL
        );

        let (s, _, buf) = string_out(16, |b, l, n| datum_connect_device_name(dev, b, l, n));
        assert_eq!(s, DATUM_CONNECT_ERR_NOT_FOUND);
        // A failure that is not about the buffer leaves it alone.
        assert_eq!(buf[0], 0x55);
        datum_connect_device_free(dev);

        let mut dev = null_mut();
        let s = datum_connect_device_from_fd(-1, &mut dev);
        assert!(
            s == DATUM_CONNECT_ERR_INVALID_ARGUMENT || s == DATUM_CONNECT_ERR_UNSUPPORTED,
            "{s:?}"
        );
    }
}

// ---- events, networks and stats ----

#[test]
fn prefix_format() {
    let mut p = datum_connect_ip6_prefix {
        len: 96,
        ..Default::default()
    };
    p.addr[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 1]);
    // SAFETY: a live prefix and writable buffers.
    unsafe {
        let (s, needed, buf) =
            string_out(64, |b, l, n| datum_connect_ip6_prefix_format(&p, b, l, n));
        assert_eq!((s, needed), (DATUM_CONNECT_OK, 16));
        assert_eq!(text(&buf), "2001:db8:1::/96");

        let (s, needed, buf) =
            string_out(8, |b, l, n| datum_connect_ip6_prefix_format(&p, b, l, n));
        assert_eq!((s, needed), (DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, 16));
        assert_eq!(text(&buf), "2001:db");

        for len in [0u8, 128] {
            let q = datum_connect_ip6_prefix { len, ..p };
            let (s, ..) = string_out(64, |b, l, n| datum_connect_ip6_prefix_format(&q, b, l, n));
            assert_eq!(s, DATUM_CONNECT_OK, "len {len}");
        }
        for len in [129u8, 255] {
            let q = datum_connect_ip6_prefix { len, ..p };
            let (s, _, buf) =
                string_out(64, |b, l, n| datum_connect_ip6_prefix_format(&q, b, l, n));
            assert_eq!(s, DATUM_CONNECT_ERR_INVALID_ARGUMENT, "len {len}");
            assert_eq!(buf[0], 0x55);
        }
        let (s, ..) = string_out(64, |b, l, n| {
            datum_connect_ip6_prefix_format(null(), b, l, n)
        });
        assert_eq!(s, DATUM_CONNECT_ERR_NULL);
    }
}

#[test]
fn stats_are_written_by_size() {
    let c = client();
    let full = size_of::<datum_connect_stats>();
    // SAFETY: a live client, and structs of at least the size they claim.
    unsafe {
        assert_eq!(
            datum_connect_client_stats(c, null_mut()),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_client_stats(null(), null_mut()),
            DATUM_CONNECT_ERR_NULL
        );

        let mut st: datum_connect_stats = std::mem::zeroed();
        // The caller forgot the size.
        assert_eq!(
            datum_connect_client_stats(c, &mut st),
            DATUM_CONNECT_ERR_INVALID_ARGUMENT
        );

        st.size = full;
        st.packets_out = 99;
        st.transport = datum_connect_transport::DATUM_CONNECT_TRANSPORT_H3;
        ok(datum_connect_client_stats(c, &mut st));
        assert_eq!(st.size, full);
        assert_eq!(st.packets_out, 0);
        assert_eq!(
            st.transport,
            datum_connect_transport::DATUM_CONNECT_TRANSPORT_NONE
        );
        assert!(!st.fallback);

        // An older caller's smaller struct: only that much is written.
        let old = size_of::<usize>() + 2 * size_of::<u64>();
        let mut small = std::mem::MaybeUninit::<datum_connect_stats>::uninit();
        std::ptr::write_bytes(small.as_mut_ptr().cast::<u8>(), 0xaa, full);
        small.as_mut_ptr().cast::<usize>().write(old);
        ok(datum_connect_client_stats(c, small.as_mut_ptr()));
        let bytes = std::slice::from_raw_parts(small.as_ptr().cast::<u8>(), full);
        assert_eq!(small.as_ptr().cast::<usize>().read(), old);
        assert!(bytes[size_of::<usize>()..old].iter().all(|b| *b == 0));
        assert!(bytes[old..].iter().all(|b| *b == 0xaa));

        // A newer caller's larger struct: the library says how much it wrote.
        let mut big = [0u64; 32];
        big[0] = (32 * size_of::<u64>()) as u64;
        big[31] = 7;
        if size_of::<usize>() == size_of::<u64>() {
            ok(datum_connect_client_stats(c, big.as_mut_ptr().cast()));
            assert_eq!(big[0] as usize, full);
            assert_eq!(big[31], 7);
        }
        ok(datum_connect_client_free(c));
    }
}

#[test]
fn event_accessors() {
    let network = Network::new(
        "2001:db8:1::/96".parse().unwrap(),
        "2001:db8:1::1".parse().unwrap(),
        vec!["2001:db8:ff::/48".parse().unwrap()],
    );
    let mut up = plain(State::Fallback);
    up.network = Some(network);
    up.path = Some(Path::new(Transport::H2, true));
    let up = event(up);
    let mut refused = plain(State::Down);
    refused.error = Some(Error::new(
        ErrorKind::ProviderStatus { status: 503 },
        "the provider said 503",
    ));
    let refused = event(refused);
    let mut incompatible = plain(State::Incompatible);
    incompatible.error = Some(Error::new(
        ErrorKind::IncompatibleContract {
            supported: vec!["0.2".into(), "0.3".into()],
        },
        "contract 0.1 is not supported",
    ));
    let incompatible = event(incompatible);
    let name = |e: *const datum_connect_event| {
        // SAFETY: a live event or NULL.
        let p = unsafe { datum_connect_event_state_name(e) };
        // SAFETY: a static string when not NULL.
        (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_str().unwrap())
    };

    // SAFETY: live events, and writable or NULL out-parameters.
    unsafe {
        let mut state = datum_connect_state::DATUM_CONNECT_STATE_DOWN;
        assert_eq!(
            datum_connect_event_state(null(), &mut state),
            DATUM_CONNECT_ERR_NULL
        );
        assert_eq!(
            datum_connect_event_state(&up, null_mut()),
            DATUM_CONNECT_ERR_NULL
        );
        ok(datum_connect_event_state(&up, &mut state));
        assert_eq!(state, datum_connect_state::DATUM_CONNECT_STATE_FALLBACK);
        assert_eq!(name(&up), Some("fallback"));
        assert_eq!(name(&refused), Some("down"));
        assert_eq!(name(&incompatible), Some("incompatible"));
        assert_eq!(name(null()), None);

        // The path and the network of an up event.
        let mut transport = datum_connect_transport::DATUM_CONNECT_TRANSPORT_NONE;
        let mut fallback = false;
        ok(datum_connect_event_path(&up, &mut transport, &mut fallback));
        assert_eq!(
            (transport, fallback),
            (datum_connect_transport::DATUM_CONNECT_TRANSPORT_H2, true)
        );
        ok(datum_connect_event_path(&up, null_mut(), null_mut()));
        assert_eq!(
            datum_connect_event_path(&refused, &mut transport, &mut fallback),
            DATUM_CONNECT_ERR_NOT_FOUND
        );

        let mut net = null_mut();
        assert_eq!(
            datum_connect_event_network(&refused, &mut net),
            DATUM_CONNECT_ERR_NOT_FOUND
        );
        assert_eq!(
            datum_connect_event_network(&up, null_mut()),
            DATUM_CONNECT_ERR_NULL
        );
        ok(datum_connect_event_network(&up, &mut net));
        let mut prefix = datum_connect_ip6_prefix::default();
        ok(datum_connect_network_prefix(net, &mut prefix));
        assert_eq!((prefix.addr[0], prefix.len), (0x20, 96));
        let mut addr = [0u8; 16];
        ok(datum_connect_network_address(net, addr.as_mut_ptr()));
        assert_eq!(addr[15], 1);
        assert_eq!(
            datum_connect_network_address(net, null_mut()),
            DATUM_CONNECT_ERR_NULL
        );
        let mut mtu = 0;
        ok(datum_connect_network_mtu(net, &mut mtu));
        assert_eq!(mtu, 1280);
        let mut count = 0;
        ok(datum_connect_network_route_count(net, &mut count));
        assert_eq!(count, 1);
        ok(datum_connect_network_route(net, 0, &mut prefix));
        assert_eq!(prefix.len, 48);
        assert_eq!(
            datum_connect_network_route(net, 1, &mut prefix),
            DATUM_CONNECT_ERR_INVALID_ARGUMENT
        );
        let (s, needed, buf) =
            string_out(256, |b, l, n| datum_connect_network_format(net, b, l, n));
        assert_eq!(s, DATUM_CONNECT_OK);
        assert_eq!(needed, text(&buf).len() + 1);
        assert!(text(&buf).contains("2001:db8:1"), "{}", text(&buf));
        let (s, needed2, buf) = string_out(4, |b, l, n| datum_connect_network_format(net, b, l, n));
        assert_eq!((s, needed2), (DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, needed));
        assert_eq!(text(&buf).len(), 3);
        datum_connect_network_free(net);

        // Errors.
        let mut status = DATUM_CONNECT_OK;
        let mut http = 1u16;
        assert_eq!(
            datum_connect_event_error(&up, &mut status, &mut http),
            DATUM_CONNECT_ERR_NOT_FOUND
        );
        ok(datum_connect_event_error(&refused, &mut status, &mut http));
        assert_eq!((status, http), (DATUM_CONNECT_ERR_PROVIDER_STATUS, 503));
        ok(datum_connect_event_error(&refused, null_mut(), null_mut()));
        ok(datum_connect_event_error(
            &incompatible,
            &mut status,
            &mut http,
        ));
        assert_eq!((status, http), (DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT, 0));

        let (s, needed, buf) = string_out(256, |b, l, n| {
            datum_connect_event_error_message(&refused, b, l, n)
        });
        assert_eq!(s, DATUM_CONNECT_OK);
        assert!(
            text(&buf).contains("the provider said 503"),
            "{}",
            text(&buf)
        );
        let (s, needed2, _) = string_out(1, |b, l, n| {
            datum_connect_event_error_message(&refused, b, l, n)
        });
        assert_eq!((s, needed2), (DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, needed));
        let (s, ..) = string_out(256, |b, l, n| {
            datum_connect_event_error_message(&up, b, l, n)
        });
        assert_eq!(s, DATUM_CONNECT_ERR_NOT_FOUND);

        let (s, _, buf) = string_out(64, |b, l, n| {
            datum_connect_event_supported_versions(&incompatible, b, l, n)
        });
        assert_eq!(s, DATUM_CONNECT_OK);
        assert_eq!(text(&buf), "0.2,0.3");
        let (s, needed, buf) = string_out(4, |b, l, n| {
            datum_connect_event_supported_versions(&incompatible, b, l, n)
        });
        assert_eq!((s, needed), (DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, 8));
        assert_eq!(text(&buf), "0.2");
        let (s, ..) = string_out(64, |b, l, n| {
            datum_connect_event_supported_versions(&refused, b, l, n)
        });
        assert_eq!(s, DATUM_CONNECT_ERR_NOT_FOUND);
    }
}

// ---- the client's lifecycle ----

#[test]
fn an_idle_client() {
    let c = client();
    // SAFETY: a live client and writable out-parameters.
    unsafe {
        assert_eq!(
            wait(c, 0),
            (DATUM_CONNECT_ERR_NOT_RUNNING, DATUM_CONNECT_ERR_PANIC)
        );
        assert_eq!(
            wait(c, -1),
            (DATUM_CONNECT_ERR_NOT_RUNNING, DATUM_CONNECT_ERR_PANIC)
        );
        assert_eq!(
            datum_connect_client_wait(c, 0, null_mut()),
            DATUM_CONNECT_ERR_NULL
        );
        // With no run in progress, a reader is told so instead of waiting.
        assert_eq!(next_state(c, 0), Err(DATUM_CONNECT_ERR_STOPPED));
        assert_eq!(next_state(c, -1), Err(DATUM_CONNECT_ERR_STOPPED));
        assert_eq!(
            datum_connect_client_next_event(c, 0, null_mut()),
            DATUM_CONNECT_ERR_NULL
        );
        let mut state = datum_connect_state::DATUM_CONNECT_STATE_UP;
        ok(datum_connect_client_state(c, &mut state));
        assert_eq!(state, datum_connect_state::DATUM_CONNECT_STATE_DOWN);
        let mut net = null_mut();
        assert_eq!(
            datum_connect_client_network(c, &mut net),
            DATUM_CONNECT_ERR_NOT_FOUND
        );
        let mut missed = 1;
        ok(datum_connect_client_events_missed(c, &mut missed));
        assert_eq!(missed, 0);
        assert_eq!(
            datum_connect_client_events_missed(c, null_mut()),
            DATUM_CONNECT_ERR_NULL
        );
        // Neither does anything while the client is not running.
        ok(datum_connect_client_stop(c));
        ok(datum_connect_client_network_changed(c));
        ok(datum_connect_client_free(c));
    }
}

/// The blocker this guards against: a stop right after start was lost,
/// because the run only became stoppable once its task first ran.
#[test]
fn stop_right_after_start_ends_the_run() {
    let dev = Shared(packets(4));
    within(60, move || {
        for i in 0..200 {
            let c = client();
            // SAFETY: live handles.
            unsafe {
                ok(datum_connect_client_start(c, dev.ptr()));
                ok(datum_connect_client_stop(c));
                assert_eq!(
                    wait(c, 10_000),
                    (DATUM_CONNECT_OK, DATUM_CONNECT_OK),
                    "iteration {i}"
                );
                ok(datum_connect_client_free(c));
            }
        }
    });
    // SAFETY: no client uses the device now.
    unsafe { datum_connect_device_free(dev.ptr()) };
}

#[test]
fn free_right_after_start_returns() {
    let dev = Shared(packets(4));
    within(60, move || {
        for _ in 0..200 {
            let c = client();
            // SAFETY: live handles.
            unsafe {
                ok(datum_connect_client_start(c, dev.ptr()));
                ok(datum_connect_client_free(c));
            }
        }
    });
    // SAFETY: no client uses the device now.
    unsafe { datum_connect_device_free(dev.ptr()) };
}

#[test]
fn a_device_rejects_a_second_client_until_the_first_stops() {
    let dev = packets(4);
    let first = client();
    let second = client();
    // SAFETY: live handles, all freed after both runs stop.
    unsafe {
        ok(datum_connect_client_start(first, dev));
        assert_eq!(
            datum_connect_client_start(second, dev),
            DATUM_CONNECT_ERR_ALREADY_RUNNING
        );
        assert_eq!(
            wait(second, 0),
            (DATUM_CONNECT_ERR_NOT_RUNNING, DATUM_CONNECT_ERR_PANIC)
        );

        ok(datum_connect_client_stop(first));
        assert_eq!(wait(first, 10_000), (DATUM_CONNECT_OK, DATUM_CONNECT_OK));
        ok(datum_connect_client_start(second, dev));
        ok(datum_connect_client_stop(second));
        assert_eq!(wait(second, 10_000), (DATUM_CONNECT_OK, DATUM_CONNECT_OK));

        ok(datum_connect_client_free(first));
        ok(datum_connect_client_free(second));
        datum_connect_device_free(dev);
    }
}

#[test]
fn a_client_restarts_after_a_stop() {
    let dev = Shared(packets(4));
    within(60, move || {
        let c = client();
        // SAFETY: live handles.
        unsafe {
            for run in 0..3 {
                ok(datum_connect_client_start(c, dev.ptr()));
                assert_eq!(
                    datum_connect_client_start(c, dev.ptr()),
                    DATUM_CONNECT_ERR_ALREADY_RUNNING,
                    "run {run}"
                );
                assert_eq!(
                    wait(c, 0),
                    (DATUM_CONNECT_ERR_TIMEOUT, DATUM_CONNECT_ERR_PANIC)
                );
                assert_eq!(
                    wait(c, 20),
                    (DATUM_CONNECT_ERR_TIMEOUT, DATUM_CONNECT_ERR_PANIC)
                );
                assert_eq!(
                    next_state(c, 5_000),
                    Ok(datum_connect_state::DATUM_CONNECT_STATE_CONNECTING)
                );
                ok(datum_connect_client_network_changed(c));
                ok(datum_connect_client_stop(c));
                assert_eq!(
                    wait(c, 10_000),
                    (DATUM_CONNECT_OK, DATUM_CONNECT_OK),
                    "run {run}"
                );
                // The outcome stays until the next start.
                assert_eq!(wait(c, 0), (DATUM_CONNECT_OK, DATUM_CONNECT_OK));
                // What the run left queued, then the end.
                let mut left = Vec::new();
                let end = loop {
                    match next_state(c, -1) {
                        Ok(s) => left.push(s),
                        Err(s) => break s,
                    }
                };
                assert_eq!(end, DATUM_CONNECT_ERR_STOPPED);
                assert!(
                    left.iter()
                        .all(|s| *s != datum_connect_state::DATUM_CONNECT_STATE_UP),
                    "{left:?}"
                );
            }
            ok(datum_connect_client_free(c));
        }
    });
    // SAFETY: no client uses the device now.
    unsafe { datum_connect_device_free(dev.ptr()) };
}

/// A reader waiting forever is woken by the end of the run, and while it
/// waits the client's other functions go on.
#[test]
fn a_waiting_reader_blocks_nothing_and_is_woken_by_stop() {
    let dev = Shared(packets(4));
    let c = Shared(client());
    within(60, move || {
        // SAFETY: live handles; the reader is joined before the free.
        unsafe {
            ok(datum_connect_client_start(c.ptr(), dev.ptr()));
            let reader = std::thread::spawn(move || {
                let mut n = 0;
                loop {
                    match next_state(c.ptr(), -1) {
                        Ok(_) => n += 1,
                        Err(s) => return (s, n),
                    }
                }
            });
            let waiter = std::thread::spawn(move || wait(c.ptr(), -1));
            // Let both block; the dial to a port nobody answers goes on.
            std::thread::sleep(Duration::from_millis(200));

            let t = Instant::now();
            let mut missed = 1;
            ok(datum_connect_client_events_missed(c.ptr(), &mut missed));
            assert_eq!(next_state(c.ptr(), 0), Err(DATUM_CONNECT_ERR_TIMEOUT));
            assert_eq!(
                wait(c.ptr(), 0),
                (DATUM_CONNECT_ERR_TIMEOUT, DATUM_CONNECT_ERR_PANIC)
            );
            assert_eq!(next_state(c.ptr(), 50), Err(DATUM_CONNECT_ERR_TIMEOUT));
            let mut state = datum_connect_state::DATUM_CONNECT_STATE_DOWN;
            ok(datum_connect_client_state(c.ptr(), &mut state));
            let mut st: datum_connect_stats = std::mem::zeroed();
            st.size = size_of::<datum_connect_stats>();
            ok(datum_connect_client_stats(c.ptr(), &mut st));
            assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());

            ok(datum_connect_client_stop(c.ptr()));
            assert_eq!(waiter.join().unwrap(), (DATUM_CONNECT_OK, DATUM_CONNECT_OK));
            let (end, n) = reader.join().unwrap();
            assert_eq!(end, DATUM_CONNECT_ERR_STOPPED);
            assert!(n >= 1, "the reader saw no event");
            ok(datum_connect_client_free(c.ptr()));
        }
    });
    // SAFETY: no client uses the device now.
    unsafe { datum_connect_device_free(dev.ptr()) };
}

// ---- credential callback ----

/// Refuses every request, counting them in the `AtomicUsize` that
/// `user_data` points to, if any.
unsafe extern "C" fn refuse_credential(
    ud: *mut c_void,
    request: *mut datum_connect_credential_request,
) {
    // SAFETY: NULL, or a counter that outlives the source.
    if let Some(n) = unsafe { ud.cast::<AtomicUsize>().as_ref() } {
        n.fetch_add(1, Ordering::Relaxed);
    }
    // SAFETY: the request the library passed, answered once.
    let detail = c"synthetic-credential-in-callback-error";
    let s = unsafe {
        datum_connect_credential_request_fail(request, detail.as_ptr(), detail.to_bytes().len())
    };
    assert_eq!(s, DATUM_CONNECT_OK);
}

/// A source that fails goes down and retries; with a short backoff that is
/// also a quick way to fill the event queue.
#[test]
fn a_failed_credential_request_and_missed_events() {
    let dev = Shared(packets(4));
    within(60, move || {
        let requests = AtomicUsize::new(0);
        let mut cred = null_mut();
        // SAFETY: live handles and functions throughout; `requests`
        // outlives the client, which is freed below.
        unsafe {
            ok(datum_connect_credential_callback(
                Some(refuse_credential),
                std::ptr::from_ref(&requests).cast_mut().cast(),
                &mut cred,
            ));
            let c = client_with(Some(cred));
            ok(datum_connect_client_start(c, dev.ptr()));

            // The first two events: connecting, then down with the reason.
            let mut ev = null_mut();
            ok(datum_connect_client_next_event(c, 10_000, &mut ev));
            let mut state = datum_connect_state::DATUM_CONNECT_STATE_UP;
            ok(datum_connect_event_state(ev, &mut state));
            assert_eq!(state, datum_connect_state::DATUM_CONNECT_STATE_CONNECTING);
            let mut status = DATUM_CONNECT_OK;
            assert_eq!(
                datum_connect_event_error(ev, &mut status, null_mut()),
                DATUM_CONNECT_ERR_NOT_FOUND
            );
            datum_connect_event_free(ev);

            ok(datum_connect_client_next_event(c, 10_000, &mut ev));
            ok(datum_connect_event_state(ev, &mut state));
            assert_eq!(state, datum_connect_state::DATUM_CONNECT_STATE_DOWN);
            let mut http = 1u16;
            ok(datum_connect_event_error(ev, &mut status, &mut http));
            assert_eq!(status, DATUM_CONNECT_ERR_TRANSIENT);
            assert_eq!(http, 0);
            let (s, _, buf) = string_out(256, |b, l, n| {
                datum_connect_event_error_message(ev, b, l, n)
            });
            assert_eq!(s, DATUM_CONNECT_OK);
            assert_eq!(text(&buf), "credential source failed");
            datum_connect_event_free(ev);

            // Nobody reads while the client retries every few milliseconds:
            // the queue overflows, and the next read counts the loss.
            let deadline = Instant::now() + Duration::from_secs(20);
            while requests.load(Ordering::Relaxed) < 40 {
                assert!(Instant::now() < deadline, "the client stopped retrying");
                std::thread::sleep(Duration::from_millis(5));
            }
            let mut missed = 0;
            ok(datum_connect_client_events_missed(c, &mut missed));
            assert_eq!(missed, 0, "a loss is counted when the reader next reads");
            assert!(next_state(c, 0).is_ok());
            ok(datum_connect_client_events_missed(c, &mut missed));
            assert!(missed > 0);

            ok(datum_connect_client_free(c));
        }
    });
    // SAFETY: no client uses the device now.
    unsafe { datum_connect_device_free(dev.ptr()) };
}

// ---- event callback ----

#[derive(Default)]
struct Seen {
    calls: AtomicUsize,
    in_callback: AtomicUsize,
    client: AtomicPtr<datum_connect_client>,
    clear_from_inside: AtomicBool,
}

unsafe extern "C" fn count_event(ud: *mut c_void, event: *const datum_connect_event) {
    // SAFETY: the test's `Seen`, which outlives the callback.
    let seen = unsafe { &*ud.cast::<Seen>() };
    assert!(!event.is_null());
    seen.calls.fetch_add(1, Ordering::SeqCst);
    let c = seen.client.load(Ordering::SeqCst);
    if c.is_null() {
        return;
    }
    // Calls that wait are refused here, and the client is not freed.
    let mut result = DATUM_CONNECT_OK;
    let mut ev = null_mut();
    // SAFETY: the live client.
    unsafe {
        assert_eq!(
            datum_connect_client_wait(c, 1_000, &mut result),
            DATUM_CONNECT_ERR_IN_CALLBACK
        );
        assert_eq!(
            datum_connect_client_next_event(c, 1_000, &mut ev),
            DATUM_CONNECT_ERR_IN_CALLBACK
        );
        assert_eq!(datum_connect_client_free(c), DATUM_CONNECT_ERR_IN_CALLBACK);
        // Calls that don't wait are fine.
        assert_eq!(
            datum_connect_client_wait(c, 0, &mut result),
            DATUM_CONNECT_ERR_TIMEOUT
        );
        let mut state = datum_connect_state::DATUM_CONNECT_STATE_DOWN;
        assert_eq!(datum_connect_client_state(c, &mut state), DATUM_CONNECT_OK);
        if seen.clear_from_inside.load(Ordering::SeqCst) {
            // Clearing the callback from inside it must not wait for itself.
            assert_eq!(
                datum_connect_client_set_event_callback(c, None, null_mut()),
                DATUM_CONNECT_OK
            );
        }
    }
    seen.in_callback.fetch_add(1, Ordering::SeqCst);
}

fn wait_for(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The client retries every few milliseconds, so events keep coming.
fn busy_client() -> *mut datum_connect_client {
    let mut cred = null_mut();
    // SAFETY: a live function and a writable out-parameter.
    ok(unsafe {
        datum_connect_credential_callback(Some(refuse_credential), null_mut(), &mut cred)
    });
    client_with(Some(cred))
}

#[test]
fn event_callback_replace_and_clear() {
    let dev = Shared(packets(4));
    within(60, move || {
        let (first, second) = (Seen::default(), Seen::default());
        let ud = |s: &Seen| std::ptr::from_ref(s).cast_mut().cast::<c_void>();
        let c = busy_client();
        // SAFETY: live handles; `first` and `second` outlive their use.
        unsafe {
            assert_eq!(
                datum_connect_client_set_event_callback(null(), Some(count_event), null_mut()),
                DATUM_CONNECT_ERR_NULL
            );
            ok(datum_connect_client_set_event_callback(
                c,
                Some(count_event),
                ud(&first),
            ));
            ok(datum_connect_client_start(c, dev.ptr()));
            wait_for("the first callback", || {
                first.calls.load(Ordering::SeqCst) >= 3
            });

            // Replace: once the call returns, the old one is never called.
            ok(datum_connect_client_set_event_callback(
                c,
                Some(count_event),
                ud(&second),
            ));
            let frozen = first.calls.load(Ordering::SeqCst);
            wait_for("the second callback", || {
                second.calls.load(Ordering::SeqCst) >= 3
            });
            assert_eq!(first.calls.load(Ordering::SeqCst), frozen);

            // Clear: the same holds, and clearing twice is fine.
            ok(datum_connect_client_set_event_callback(c, None, null_mut()));
            let frozen = second.calls.load(Ordering::SeqCst);
            ok(datum_connect_client_set_event_callback(c, None, null_mut()));
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(second.calls.load(Ordering::SeqCst), frozen);

            // The pull queue is separate: it still has events.
            assert!(next_state(c, 5_000).is_ok());
            ok(datum_connect_client_free(c));
        }
    });
    // SAFETY: no client uses the device now.
    unsafe { datum_connect_device_free(dev.ptr()) };
}

#[test]
fn calls_that_wait_are_refused_in_a_callback() {
    let dev = Shared(packets(4));
    within(60, move || {
        let seen = Seen::default();
        let c = busy_client();
        seen.client.store(c, Ordering::SeqCst);
        let ud = std::ptr::from_ref(&seen).cast_mut().cast::<c_void>();
        // SAFETY: live handles; `seen` outlives the callback.
        unsafe {
            ok(datum_connect_client_set_event_callback(
                c,
                Some(count_event),
                ud,
            ));
            ok(datum_connect_client_start(c, dev.ptr()));
            wait_for("the callback", || {
                seen.in_callback.load(Ordering::SeqCst) >= 2
            });

            // From inside, the callback clears itself: that is its last call.
            seen.clear_from_inside.store(true, Ordering::SeqCst);
            let before = seen.in_callback.load(Ordering::SeqCst);
            wait_for("the clearing call", || {
                seen.in_callback.load(Ordering::SeqCst) > before
            });
            std::thread::sleep(Duration::from_millis(100));
            let frozen = seen.calls.load(Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(seen.calls.load(Ordering::SeqCst), frozen);

            // Free waits for the callback thread, with a callback installed.
            seen.clear_from_inside.store(false, Ordering::SeqCst);
            seen.client.store(null_mut(), Ordering::SeqCst);
            ok(datum_connect_client_set_event_callback(
                c,
                Some(count_event),
                ud,
            ));
            wait_for("the new callback", || {
                seen.calls.load(Ordering::SeqCst) > frozen
            });
            ok(datum_connect_client_free(c));
            let frozen = seen.calls.load(Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(seen.calls.load(Ordering::SeqCst), frozen);
        }
    });
    // SAFETY: no client uses the device now.
    unsafe { datum_connect_device_free(dev.ptr()) };
}

struct RestartDuringFree {
    client: *mut datum_connect_client,
    device: *mut datum_connect_device,
    entered: mpsc::Sender<()>,
    attempted: AtomicBool,
    status: mpsc::Sender<datum_connect_status>,
}

unsafe extern "C" fn restart_after_stop(ud: *mut c_void, _: *const datum_connect_event) {
    // SAFETY: the fixture retains the data and both handles until this call returns.
    let fixture = unsafe { &*ud.cast::<RestartDuringFree>() };
    if fixture.attempted.swap(true, Ordering::Relaxed) {
        return;
    }
    let _ = fixture.entered.send(());
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut outcome = DATUM_CONNECT_OK;
    // SAFETY: the live client is retained until callback quiescence.
    while unsafe { datum_connect_client_wait(fixture.client, 0, &mut outcome) }
        == DATUM_CONNECT_ERR_TIMEOUT
    {
        if Instant::now() >= deadline {
            let _ = fixture.status.send(DATUM_CONNECT_ERR_TIMEOUT);
            return;
        }
        std::thread::yield_now();
    }
    // SAFETY: both handles remain live for the current callback.
    let result = unsafe { datum_connect_client_start(fixture.client, fixture.device) };
    let _ = fixture.status.send(result);
}

#[test]
fn event_callback_cannot_restart_a_client_being_freed() {
    within(60, || {
        let client = busy_client();
        let device = packets(4);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (status_tx, status_rx) = mpsc::channel();
        let mut callback = Box::new(RestartDuringFree {
            client,
            device,
            entered: entered_tx,
            attempted: AtomicBool::new(false),
            status: status_tx,
        });
        // SAFETY: the fixture keeps both handles and the callback data valid.
        unsafe {
            ok(datum_connect_client_set_event_callback(
                client,
                Some(restart_after_stop),
                std::ptr::from_mut(callback.as_mut()).cast(),
            ));
            ok(datum_connect_client_start(client, device));
            entered_rx.recv_timeout(Duration::from_secs(20)).unwrap();
            ok(datum_connect_client_free(client));
            datum_connect_device_free(device);
        }
        assert_eq!(status_rx.try_recv().unwrap(), DATUM_CONNECT_ERR_STOPPED);
    });
}

struct ClearingCallback {
    client: AtomicPtr<datum_connect_client>,
    cleared: mpsc::Sender<datum_connect_status>,
    release: std::sync::Mutex<mpsc::Receiver<()>>,
}

unsafe extern "C" fn clear_and_wait(ud: *mut c_void, _: *const datum_connect_event) {
    // SAFETY: the fixture keeps the callback data alive until the client is freed.
    let callback = unsafe { &*ud.cast::<ClearingCallback>() };
    let client = callback.client.load(Ordering::Relaxed);
    // SAFETY: the fixture keeps the client live until this callback returns.
    let result = unsafe { datum_connect_client_set_event_callback(client, None, null_mut()) };
    let _ = callback.cleared.send(result);
    let _ = util::lock(&callback.release).recv_timeout(Duration::from_secs(20));
}

#[test]
fn concurrent_clear_waits_for_event_callback_that_cleared_itself() {
    let dev = Shared(packets(4));
    within(60, move || {
        let client = Shared(busy_client());
        let (cleared_tx, cleared_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let callback = Box::into_raw(Box::new(ClearingCallback {
            client: AtomicPtr::new(client.ptr()),
            cleared: cleared_tx,
            release: std::sync::Mutex::new(release_rx),
        }));
        // SAFETY: the handles and callback data are kept alive through all calls.
        unsafe {
            ok(datum_connect_client_start(client.ptr(), dev.ptr()));
            ok(datum_connect_client_set_event_callback(
                client.ptr(),
                Some(clear_and_wait),
                callback.cast(),
            ));
        }
        ok(cleared_rx.recv_timeout(Duration::from_secs(20)).unwrap());

        let (started_tx, started_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            // SAFETY: the fixture frees the client after joining this thread.
            let result =
                unsafe { datum_connect_client_set_event_callback(client.ptr(), None, null_mut()) };
            finished_tx.send(result).unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(20)).unwrap();
        let premature = finished_rx.recv_timeout(Duration::from_millis(100)).ok();
        release_tx.send(()).unwrap();
        thread.join().unwrap();
        // SAFETY: the other caller has joined and the event callback may return.
        ok(unsafe { datum_connect_client_free(client.ptr()) });
        // SAFETY: client_free has drained the callback and this is the original allocation.
        drop(unsafe { Box::from_raw(callback) });
        assert_eq!(premature, None, "clear returned before the callback did");
        ok(finished_rx.recv().unwrap());
    });
    // SAFETY: the client has been freed.
    unsafe { datum_connect_device_free(dev.ptr()) };
}

// ---- logging ----

struct LogProbe {
    records: AtomicUsize,
    /// While set, the callback stays in its call.
    hold: AtomicBool,
    held: AtomicBool,
    reenter: AtomicBool,
}

unsafe extern "C" fn probe_log(
    ud: *mut c_void,
    level: u32,
    target: *const c_char,
    target_len: usize,
    message: *const c_char,
    message_len: usize,
) {
    // SAFETY: the test's probe, which is never freed.
    let probe = unsafe { &*ud.cast::<LogProbe>() };
    assert!((1..=5).contains(&level));
    // SAFETY: the record's strings, valid for the call.
    let (target, message) = unsafe {
        (
            std::slice::from_raw_parts(target.cast::<u8>(), target_len),
            std::slice::from_raw_parts(message.cast::<u8>(), message_len),
        )
    };
    assert!(std::str::from_utf8(message).is_ok());
    // Other tests run clients meanwhile, and their records come here too.
    if std::str::from_utf8(target).unwrap() != module_path!() {
        return;
    }
    probe.records.fetch_add(1, Ordering::SeqCst);
    if probe.reenter.swap(false, Ordering::SeqCst) {
        // Setting the logger from inside a log callback must not wait for
        // this very call.
        // SAFETY: the same callback and data.
        let s = unsafe { datum_connect_set_log_callback(5, Some(probe_log), ud) };
        assert_eq!(s, DATUM_CONNECT_OK);
    }
    while probe.hold.load(Ordering::SeqCst) {
        probe.held.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The only test that touches the process-wide logger.
#[test]
fn log_callback_is_quiet_once_cleared() {
    let probe: &'static LogProbe = Box::leak(Box::new(LogProbe {
        records: AtomicUsize::new(0),
        hold: AtomicBool::new(false),
        held: AtomicBool::new(false),
        reenter: AtomicBool::new(false),
    }));
    let ud = Shared(std::ptr::from_ref(probe).cast_mut().cast::<c_void>());
    within(60, move || {
        // SAFETY: a live function, and data that is never freed.
        unsafe {
            assert_eq!(
                datum_connect_set_log_callback(6, Some(probe_log), ud.ptr()),
                DATUM_CONNECT_ERR_INVALID_ARGUMENT
            );
            ok(datum_connect_set_log_callback(
                datum_connect_log_level::DATUM_CONNECT_LOG_TRACE as u32,
                Some(probe_log),
                ud.ptr(),
            ));
        }
        tracing::info!("one");
        assert_eq!(probe.records.load(Ordering::SeqCst), 1);

        // Replacing the logger from inside the callback returns.
        probe.reenter.store(true, Ordering::SeqCst);
        tracing::info!("two");
        assert_eq!(probe.records.load(Ordering::SeqCst), 2);

        // A level filters.
        // SAFETY: as above.
        ok(unsafe {
            datum_connect_set_log_callback(
                datum_connect_log_level::DATUM_CONNECT_LOG_WARN as u32,
                Some(probe_log),
                ud.ptr(),
            )
        });
        tracing::info!("filtered");
        tracing::warn!("three");
        assert_eq!(probe.records.load(Ordering::SeqCst), 3);

        // Clearing waits for a delivery in progress on another thread.
        probe.hold.store(true, Ordering::SeqCst);
        let logger = std::thread::spawn(|| tracing::error!("four"));
        wait_for("the held delivery", || probe.held.load(Ordering::SeqCst));
        let (tx, rx) = mpsc::channel();
        let clearer = std::thread::spawn(move || {
            // SAFETY: clearing needs no function or data.
            let s = unsafe { datum_connect_set_log_callback(0, None, null_mut()) };
            let _ = tx.send(s);
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "the clear returned while the callback was still running"
        );
        probe.hold.store(false, Ordering::SeqCst);
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(20)).unwrap(),
            DATUM_CONNECT_OK
        );
        logger.join().unwrap();
        clearer.join().unwrap();

        // Cleared: nothing more arrives.
        let frozen = probe.records.load(Ordering::SeqCst);
        assert_eq!(frozen, 4);
        tracing::error!("dropped");
        assert_eq!(probe.records.load(Ordering::SeqCst), frozen);

        // DATUM_CONNECT_LOG_OFF with a callback is off too.
        // SAFETY: as above.
        ok(unsafe { datum_connect_set_log_callback(0, Some(probe_log), ud.ptr()) });
        tracing::error!("dropped");
        assert_eq!(probe.records.load(Ordering::SeqCst), frozen);
    });
}
