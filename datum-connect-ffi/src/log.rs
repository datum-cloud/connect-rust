// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Forwarding the library's logs to the application.

use std::cell::Cell;
use std::ffi::{c_char, c_void};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::Registry;
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

use crate::base::datum_connect_status::{self, *};
use crate::util::{Fail, UserData, guard, lock};

/// Log levels, most severe first.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum datum_connect_log_level {
    /// No logs.
    DATUM_CONNECT_LOG_OFF = 0,
    /// Errors.
    DATUM_CONNECT_LOG_ERROR = 1,
    /// Warnings.
    DATUM_CONNECT_LOG_WARN = 2,
    /// Information.
    DATUM_CONNECT_LOG_INFO = 3,
    /// Debugging detail.
    DATUM_CONNECT_LOG_DEBUG = 4,
    /// Everything.
    DATUM_CONNECT_LOG_TRACE = 5,
}

/// Receives one log record, on whichever thread logged it: a library
/// thread, or the application's own thread inside a library call. It may be
/// called from several threads at once. `target` and `message` are UTF-8,
/// not NUL-terminated, and valid only during the call. Records never
/// contain credentials, grants or authorization headers.
pub type datum_connect_log_fn = Option<
    unsafe extern "C" fn(
        user_data: *mut c_void,
        level: u32,
        target: *const c_char,
        target_len: usize,
        message: *const c_char,
        message_len: usize,
    ),
>;

/// One installed callback, and how many deliveries to it are in progress.
struct Sink {
    f: unsafe extern "C" fn(*mut c_void, u32, *const c_char, usize, *const c_char, usize),
    ud: UserData,
    level: u32,
    in_flight: Mutex<usize>,
    idle: Condvar,
}

/// The current sink. A delivery counts itself in under this lock, so a
/// sink taken out of it has every delivery it will ever get counted.
static SINK: Mutex<Option<Arc<Sink>>> = Mutex::new(None);
/// The current sink's level, for the check every log statement makes.
static LEVEL: AtomicU32 = AtomicU32::new(0);
static INSTALLED: OnceLock<bool> = OnceLock::new();

thread_local! {
    /// How many log callbacks are running on this thread.
    static DELIVERING: Cell<usize> = const { Cell::new(0) };
}

/// One delivery in progress: it ends when this drops.
struct Delivery(Arc<Sink>);

impl Delivery {
    fn begin() -> Option<Self> {
        let sink = lock(&SINK).as_ref().map(|s| {
            *lock(&s.in_flight) += 1;
            s.clone()
        })?;
        DELIVERING.with(|d| d.set(d.get() + 1));
        Some(Self(sink))
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        DELIVERING.with(|d| d.set(d.get() - 1));
        let mut n = lock(&self.0.in_flight);
        *n -= 1;
        if *n == 0 {
            self.0.idle.notify_all();
        }
    }
}

fn level_num(l: &Level) -> u32 {
    match *l {
        Level::ERROR => 1,
        Level::WARN => 2,
        Level::INFO => 3,
        Level::DEBUG => 4,
        _ => 5,
    }
}

struct Forward;

#[derive(Default)]
struct Message(String, String);

impl Visit for Message {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        } else {
            let _ = write!(self.1, " {}={value}", field.name());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.1, " {}={value:?}", field.name());
        }
    }
}

impl<S: Subscriber> Layer<S> for Forward {
    fn enabled(&self, meta: &Metadata<'_>, _: Context<'_, S>) -> bool {
        level_num(meta.level()) <= LEVEL.load(Ordering::Relaxed)
    }

    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        // The sink's lock is not held during the call: the callback may
        // block (a JS runtime runs it on its own thread) or set a new
        // logger. The delivery is counted instead, so a caller replacing
        // the sink can wait for it.
        let Some(delivery) = Delivery::begin() else {
            return;
        };
        let s = &delivery.0;
        let level = level_num(event.metadata().level());
        if level > s.level {
            return;
        }
        let mut m = Message::default();
        event.record(&mut m);
        let text = m.0 + &m.1;
        let target = event.metadata().target();
        // SAFETY: the caller's function and data.
        unsafe {
            (s.f)(
                s.ud.ptr(),
                level,
                target.as_ptr().cast(),
                target.len(),
                text.as_ptr().cast(),
                text.len(),
            );
        }
    }
}

/// Sends the library's log records at or above `level` (a
/// `datum_connect_log_level`) to `callback`, with `user_data`; a NULL
/// callback or `DATUM_CONNECT_LOG_OFF` stops. It applies to the whole
/// process. Returns `DATUM_CONNECT_ERR_UNSUPPORTED` if another logger in
/// the same library copy got there first.
///
/// When it replaces or stops a callback, it waits for that callback's
/// calls in progress on other threads to return: once it has returned, the
/// old callback is not called again and its `user_data` may be freed. The
/// exception is a call from inside a log callback, which doesn't wait: the
/// old callback may then still be running on other threads for a moment.
/// Because it waits, a thread that the callback needs in order to return
/// must not make this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_set_log_callback(
    level: u32,
    callback: datum_connect_log_fn,
    user_data: *mut c_void,
) -> datum_connect_status {
    guard(|| {
        if level > datum_connect_log_level::DATUM_CONNECT_LOG_TRACE as u32 {
            return Err(Fail::new(
                DATUM_CONNECT_ERR_INVALID_ARGUMENT,
                format!("unknown log level {level}"),
            ));
        }
        let installed = *INSTALLED.get_or_init(|| {
            tracing::subscriber::set_global_default(Registry::default().with(Forward)).is_ok()
        });
        if !installed {
            return Err(Fail::new(
                DATUM_CONNECT_ERR_UNSUPPORTED,
                "another logger is installed in this process",
            ));
        }
        let new = match callback {
            Some(f) if level > 0 => Some(Arc::new(Sink {
                f,
                ud: UserData::new(user_data),
                level,
                in_flight: Mutex::new(0),
                idle: Condvar::new(),
            })),
            _ => None,
        };
        let old = {
            let mut slot = lock(&SINK);
            LEVEL.store(new.as_ref().map_or(0, |s| s.level), Ordering::Relaxed);
            std::mem::replace(&mut *slot, new)
        };
        // Callsites cache whether they are enabled: recompute them.
        tracing::callsite::rebuild_interest_cache();
        if let Some(old) = old {
            // This thread's own deliveries can't end while it waits here.
            if DELIVERING.with(Cell::get) == 0 {
                let mut n = lock(&old.in_flight);
                while *n > 0 {
                    n = old.idle.wait(n).unwrap_or_else(|e| e.into_inner());
                }
            }
        }
        Ok(())
    })
}
