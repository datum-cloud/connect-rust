// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The Datum Connect SDK as a C library, `libdatum_connect`, declared in
//! `include/datum_connect.h`.
//!
//! Conventions, which hold for every function. `cbindgen.toml` repeats
//! them in the header: keep the two the same.
//!
//! - Every object is an opaque handle the library creates and frees.
//! - Every function that can fail returns a `datum_connect_status` and
//!   writes results through out-parameters. On failure,
//!   `datum_connect_last_error_message` gives the calling thread's error
//!   message.
//! - A required out-parameter that is NULL gives `DATUM_CONNECT_ERR_NULL`.
//!   A function that returns a new handle then leaves nothing to free and
//!   nothing open: a device constructor checks before it opens anything.
//! - Strings in are UTF-8 with an explicit length and need no terminating
//!   NUL. Strings out are UTF-8, copied, NUL-terminated, into the caller's
//!   buffer. A buffer too small gets as much as fits, still NUL-terminated,
//!   with `DATUM_CONNECT_ERR_BUFFER_TOO_SMALL` and the needed size. The
//!   first NUL in a string out is always its terminator: a NUL in the text
//!   itself is written as U+FFFD.
//! - Structs the caller fills or passes for filling
//!   (`datum_connect_init_options`, `datum_connect_stats`) start with a
//!   `size` field the caller sets to the struct's `sizeof`, so the library
//!   can add fields at the end.
//! - Pointers passed in must be valid for the call, and handles must come
//!   from this library and not be freed yet. Handles may be used from any
//!   thread at the same time, except by their `_free` function. No call
//!   holds a lock on a handle while it waits.
//! - No panic crosses into the caller: a panic inside the library becomes
//!   `DATUM_CONNECT_ERR_PANIC`, or the documented fallback of a function
//!   that returns no status (a static string, NULL, or nothing for a
//!   `_free`).
//! - Callbacks run on library threads unless their description says
//!   otherwise, and must return quickly. The `user_data` given with a
//!   callback must stay valid until the call that removes the callback has
//!   returned; each such function says which call that is.
//! - Functions that wait must not be called from a library callback:
//!   `datum_connect_client_wait` and `datum_connect_client_next_event` with
//!   a timeout other than 0, `datum_connect_client_free`,
//!   `datum_connect_network_apply` and `datum_connect_grant_file_vpc`. On a
//!   library thread they return `DATUM_CONNECT_ERR_IN_CALLBACK` without
//!   waiting.
//! - Functions that wait for a callback in progress to return
//!   (`datum_connect_client_free`, `datum_connect_client_set_event_callback`,
//!   `datum_connect_set_log_callback`) must not be called on a thread that
//!   the callback needs in order to return. Runtimes that run every callback on
//!   one thread, as Node.js does with its main thread, must make these
//!   calls, and any call that waits, from another thread: with koffi, an
//!   asynchronous call.
//! - The library runs on its own threads, started on first use. A process
//!   that forks must create clients only in the child.

// The safety contract is the one above, for every function; the header
// carries it once rather than on each declaration.
#![allow(clippy::missing_safety_doc, non_camel_case_types)]

pub mod base;
pub mod client;
pub mod config;
pub mod credential;
pub mod device;
pub mod event;
pub mod log;
pub mod netconfig;
#[cfg(test)]
mod tests;
mod util;
