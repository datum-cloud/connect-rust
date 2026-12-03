// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The client.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use sdk::{Client, Config, Error, ErrorKind, Event, Events};
use tokio::sync::{oneshot, watch};

use crate::base::datum_connect_status::{self, *};
use crate::config::datum_connect_config;
use crate::credential::datum_connect_credential_source;
use crate::device::datum_connect_device;
use crate::event::{
    datum_connect_event, datum_connect_network, datum_connect_state, datum_connect_stats,
    new_network, state_of, write_stats,
};
use crate::util::{
    Fail, R, UserData, block_on, block_on_timeout, guard, handle, lock, out, refuse_in_callback,
    runtime, set_last_error, status_of, timeout_of,
};

enum Run {
    Idle,
    Running,
    Done(Result<(), Error>),
}

/// What the client's handle shares with the task that reports a run's end.
struct Shared {
    run: Mutex<Run>,
    /// Whether a run is in progress. Everything that waits for the run to
    /// end waits on this, so no lock is held across a wait.
    active: watch::Sender<bool>,
}

impl Shared {
    fn running(&self) -> bool {
        matches!(*lock(&self.run), Run::Running)
    }

    /// Waits until no run is in progress.
    async fn ended(&self) {
        let mut active = self.active.subscribe();
        // The sender lives as long as `self`, so this can't fail.
        let _ = active.wait_for(|active| !*active).await;
    }
}

/// The thread that calls the application's event callback.
struct Worker {
    stop: oneshot::Sender<()>,
    thread: JoinHandle<()>,
}

impl Worker {
    /// Stops the thread and waits for a callback in progress to return.
    /// Called on the thread itself, from its callback, it doesn't wait.
    fn stop(self) {
        let _ = self.stop.send(());
        if self.thread.thread().id() != std::thread::current().id() {
            let _ = self.thread.join();
        }
    }
}

/// A client: one tunnel to one VPC, reconnecting until stopped.
pub struct datum_connect_client {
    client: Client,
    shared: Arc<Shared>,
    /// The queue `datum_connect_client_next_event` reads. An async lock: a
    /// reader holds it while it waits, and other callers never block on it.
    pull: tokio::sync::Mutex<Events>,
    /// `pull`'s count of lost events, readable while a reader waits.
    missed: AtomicU64,
    callback: Mutex<Option<Worker>>,
}

/// The pull queue while one reader holds it. Dropping it publishes the
/// count of lost events, also when the reader's wait is cancelled.
struct Pull<'a> {
    events: tokio::sync::MutexGuard<'a, Events>,
    missed: &'a AtomicU64,
}

impl Drop for Pull<'_> {
    fn drop(&mut self) {
        self.missed.store(self.events.missed(), Ordering::Relaxed);
    }
}

fn stopped() -> Fail {
    Fail::new(DATUM_CONNECT_ERR_STOPPED, "the client is not running")
}

impl datum_connect_client {
    /// The next event, waiting for one while a run is in progress.
    async fn next_event(&self) -> R<Event> {
        let mut active = self.shared.active.subscribe();
        let mut pull = Pull {
            events: self.pull.lock().await,
            missed: &self.missed,
        };
        loop {
            // Queued events come first: the events of a run that has ended
            // are all delivered before `DATUM_CONNECT_ERR_STOPPED`.
            if let Some(e) = pull.events.try_recv() {
                return Ok(e);
            }
            if !*active.borrow_and_update() {
                return Err(stopped());
            }
            tokio::select! {
                e = pull.events.recv() => return e.ok_or_else(stopped),
                _ = active.changed() => {}
            }
        }
    }

    /// The next event if one is queued, without waiting.
    fn try_next_event(&self) -> R<Event> {
        // Another reader holding the queue is waiting on it: it is empty.
        let none = || Fail::new(DATUM_CONNECT_ERR_TIMEOUT, "no event");
        let mut pull = Pull {
            events: self.pull.try_lock().map_err(|_| none())?,
            missed: &self.missed,
        };
        match pull.events.try_recv() {
            Some(e) => Ok(e),
            None if self.shared.running() => Err(none()),
            None => Err(stopped()),
        }
    }
}

/// Creates a client from a configuration and a credential source. A
/// missing or malformed field is `DATUM_CONNECT_ERR_INVALID_CONFIG`. The
/// client copies the configuration and keeps its own reference to the
/// source.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_new(
    config: *const datum_connect_config,
    credential: *const datum_connect_credential_source,
    out_client: *mut *mut datum_connect_client,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let cfg = unsafe { handle(config, "config") }?;
        // SAFETY: handle contract.
        let cred = unsafe { handle(credential, "credential") }?;
        if out_client.is_null() {
            return Err(crate::util::null("out_client"));
        }
        let (masque, backoff) = lock(&cfg.inner).clone();
        let client = {
            let _rt = runtime()?.enter();
            Client::new(Config::new(masque, cred.inner.clone()).with_backoff(backoff))?
        };
        let pull = tokio::sync::Mutex::new(client.events());
        let c = Box::new(datum_connect_client {
            client,
            shared: Arc::new(Shared {
                run: Mutex::new(Run::Idle),
                active: watch::Sender::new(false),
            }),
            pull,
            missed: AtomicU64::new(0),
            callback: Mutex::new(None),
        });
        // SAFETY: out-parameter contract.
        unsafe { out(out_client, Box::into_raw(c), "out_client") }
    })
}

/// Starts the client on `device` and returns at once. The run goes on
/// until `datum_connect_client_stop` or a terminal state;
/// `datum_connect_client_wait` gives its outcome. A client runs once at a
/// time: `DATUM_CONNECT_ERR_ALREADY_RUNNING` otherwise. Once a run has
/// ended, the client can be started again. The device must outlive the run.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_start(
    client: *const datum_connect_client,
    device: *const datum_connect_device,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let c = unsafe { handle(client, "client") }?;
        // SAFETY: handle contract.
        let d = unsafe { handle(device, "device") }?;
        let rt = runtime()?;
        let mut run = lock(&c.shared.run);
        if matches!(*run, Run::Running) {
            return Err(Fail::new(
                DATUM_CONNECT_ERR_ALREADY_RUNNING,
                "the client is already running",
            ));
        }
        // `run` claims the client now, not when the task first polls it,
        // so a `datum_connect_client_stop` right after this call ends the run.
        let running = c.client.run(d.device.clone());
        *run = Run::Running;
        c.shared.active.send_replace(true);
        let shared = c.shared.clone();
        rt.spawn(async move {
            // The run is its own task, so a panic in it is an outcome too.
            let outcome = tokio::spawn(running).await.unwrap_or_else(|e| {
                Err(Error::new(
                    ErrorKind::Transient,
                    format!("the run failed: {e}"),
                ))
            });
            *lock(&shared.run) = Run::Done(outcome);
            shared.active.send_replace(false);
        });
        Ok(())
    })
}

/// Asks the run to end. It returns at once; `datum_connect_client_wait`
/// waits for the end. A stop at any time after `datum_connect_client_start`
/// returned ends that run; with no run in progress it does nothing.
/// Stopping leaves the device open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_stop(
    client: *const datum_connect_client,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        unsafe { handle(client, "client") }?.client.stop();
        Ok(())
    })
}

/// Waits up to `timeout_ms` (0: don't wait; negative: forever) for the run
/// to end, and writes its outcome to `out_result`: `DATUM_CONNECT_OK` after
/// `datum_connect_client_stop`, or the error that ended it, such as
/// `DATUM_CONNECT_ERR_REVOKED` or, for a configuration that turned out
/// unusable when connecting, `DATUM_CONNECT_ERR_INVALID_CONFIG`, whose
/// message `datum_connect_last_error_message` then gives. Returns
/// `DATUM_CONNECT_ERR_TIMEOUT` if the run goes on, and
/// `DATUM_CONNECT_ERR_NOT_RUNNING` if the client never started. Once it has
/// reported the end of a run, that run calls the device's packet callback
/// no more. Several threads may wait at once. With a timeout other than 0
/// it must not be called from a library callback:
/// `DATUM_CONNECT_ERR_IN_CALLBACK`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_wait(
    client: *const datum_connect_client,
    timeout_ms: i64,
    out_result: *mut datum_connect_status,
) -> datum_connect_status {
    let mut message = None;
    let status = guard(|| {
        // SAFETY: handle contract.
        let c = unsafe { handle(client, "client") }?;
        if out_result.is_null() {
            return Err(crate::util::null("out_result"));
        }
        let timeout = timeout_of(timeout_ms);
        if timeout != Some(Duration::ZERO) && c.shared.running() {
            // No lock is held here: other calls on the client go on.
            block_on_timeout(timeout, c.shared.ended())?;
        }
        let outcome = match &*lock(&c.shared.run) {
            Run::Idle => {
                return Err(Fail::new(
                    DATUM_CONNECT_ERR_NOT_RUNNING,
                    "the client never started",
                ));
            }
            Run::Running => {
                return Err(Fail::new(
                    DATUM_CONNECT_ERR_TIMEOUT,
                    "the client is still running",
                ));
            }
            Run::Done(Ok(())) => DATUM_CONNECT_OK,
            Run::Done(Err(e)) => {
                message = Some(e.to_string());
                status_of(e.kind())
            }
        };
        // SAFETY: out-parameter contract.
        unsafe { out(out_result, outcome, "out_result") }
    });
    if let (DATUM_CONNECT_OK, Some(m)) = (status, message) {
        set_last_error(&m);
    }
    status
}

/// Takes the next event, waiting up to `timeout_ms` (0: don't wait;
/// negative: forever). Free the event with `datum_connect_event_free`. Each
/// client has one such queue, which holds the events since
/// `datum_connect_client_new`; a slow reader loses the oldest events, and
/// `datum_connect_client_events_missed` counts them.
///
/// Returns `DATUM_CONNECT_ERR_TIMEOUT` if none came in time, and
/// `DATUM_CONNECT_ERR_STOPPED` if the queue is empty and no run is in
/// progress: the client was never started, or its run has ended. The end of
/// a run wakes every waiting reader, also one waiting forever: each gets
/// the events still queued, the run's last one included, and then
/// `DATUM_CONNECT_ERR_STOPPED`. So a reader thread ends on
/// `DATUM_CONNECT_ERR_STOPPED`, and `datum_connect_client_stop` is what
/// ends it.
///
/// Several threads may read at once; each event goes to one of them. With
/// a timeout other than 0 it must not be called from a library callback:
/// `DATUM_CONNECT_ERR_IN_CALLBACK`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_next_event(
    client: *const datum_connect_client,
    timeout_ms: i64,
    out_event: *mut *mut datum_connect_event,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let c = unsafe { handle(client, "client") }?;
        if out_event.is_null() {
            return Err(crate::util::null("out_event"));
        }
        let e = match timeout_of(timeout_ms) {
            Some(Duration::ZERO) => c.try_next_event()?,
            timeout => block_on_timeout(timeout, c.next_event())?
                .ok_or_else(|| Fail::new(DATUM_CONNECT_ERR_TIMEOUT, "no event"))??,
        };
        // SAFETY: out-parameter contract.
        unsafe {
            out(
                out_event,
                Box::into_raw(Box::new(datum_connect_event { event: e })),
                "out_event",
            )
        }
    })
}

/// How many events `datum_connect_client_next_event` has lost to a slow
/// reader. A loss is counted when the reader next reads. It never waits.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_events_missed(
    client: *const datum_connect_client,
    out_missed: *mut u64,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let c = unsafe { handle(client, "client") }?;
        let missed = c.missed.load(Ordering::Relaxed);
        // SAFETY: out-parameter contract.
        unsafe { out(out_missed, missed, "out_missed") }
    })
}

/// Receives each event on a library thread, one call at a time. `event` is
/// valid only during the call. The function must return quickly, and must
/// not free the client or wait on it.
pub type datum_connect_event_fn =
    Option<unsafe extern "C" fn(user_data: *mut c_void, event: *const datum_connect_event)>;

/// Calls `callback` with each event from now on, with `user_data`; NULL
/// stops. This doesn't affect `datum_connect_client_next_event`, which has
/// its own queue.
///
/// When it replaces or stops a callback, it waits for that callback's call
/// in progress to return: once it has returned, the old callback is not
/// called again and its `user_data` may be freed.
/// `datum_connect_client_free` does the same. The exception is a call from
/// inside the event callback itself, which doesn't wait for the call it is
/// made from. Because it waits, a thread that the callback needs in order
/// to return must not make this call. Of calls made at the same time, the
/// last one wins.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_set_event_callback(
    client: *const datum_connect_client,
    callback: datum_connect_event_fn,
    user_data: *mut c_void,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let c = unsafe { handle(client, "client") }?;
        let rt = runtime()?;
        // Subscribed before the old callback stops, so no event falls
        // between the two.
        let mut events = c.client.events();
        let old = lock(&c.callback).take();
        if let Some(old) = old {
            old.stop();
        }
        let Some(f) = callback else {
            return Ok(());
        };
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let ud = UserData::new(user_data);
        let thread = std::thread::Builder::new()
            .name("datum-connect-events".into())
            .spawn(move || {
                rt.block_on(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = &mut stop_rx => return,
                            e = events.recv() => {
                                let Some(e) = e else { return };
                                let de = datum_connect_event { event: e };
                                // SAFETY: the caller's function and data.
                                unsafe { f(ud.ptr(), &de) };
                            }
                        }
                    }
                });
            })
            .map_err(|e| {
                Fail::new(
                    DATUM_CONNECT_ERR_TRANSIENT,
                    format!("start the event thread: {e}"),
                )
            })?;
        let new = Worker {
            stop: stop_tx,
            thread,
        };
        // A callback another thread installed meanwhile loses to this one.
        let raced = lock(&c.callback).replace(new);
        if let Some(raced) = raced {
            raced.stop();
        }
        Ok(())
    })
}

/// Tells the client the host's network changed. It ends the tunnel and
/// reconnects at once. Concurrent calls count as one; while the client is
/// not running, it does nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_network_changed(
    client: *const datum_connect_client,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        unsafe { handle(client, "client") }?
            .client
            .network_changed();
        Ok(())
    })
}

/// The client's current state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_state(
    client: *const datum_connect_client,
    out_state: *mut datum_connect_state,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let c = unsafe { handle(client, "client") }?;
        // SAFETY: out-parameter contract.
        unsafe { out(out_state, state_of(c.client.state()), "out_state") }
    })
}

/// The current network, as a new handle. `DATUM_CONNECT_ERR_NOT_FOUND`
/// while not up.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_network(
    client: *const datum_connect_client,
    out_network: *mut *mut datum_connect_network,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let c = unsafe { handle(client, "client") }?;
        let n = c
            .client
            .network()
            .ok_or_else(|| Fail::new(DATUM_CONNECT_ERR_NOT_FOUND, "the client is not up"))?;
        // SAFETY: out-parameter contract.
        unsafe { out(out_network, new_network(n), "out_network") }
    })
}

/// The client's counters. Set `out_stats->size` to
/// `sizeof(datum_connect_stats)` first; a `size` smaller than its own field
/// is `DATUM_CONNECT_ERR_INVALID_ARGUMENT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_stats(
    client: *const datum_connect_client,
    out_stats: *mut datum_connect_stats,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let c = unsafe { handle(client, "client") }?;
        // SAFETY: the caller's struct, which says its own size.
        unsafe { write_stats(out_stats, &c.client.stats()) }
    })
}

/// Stops the client, waits for the run to end and for an event callback
/// in progress to return, and frees it. NULL is ignored. Once it has
/// returned, the client's event callback and, for its run, the device's
/// packet callback are not called again. Readers waiting in
/// `datum_connect_client_next_event` are woken by the run's end, but the
/// handle must not be in use by another thread when this is called: end
/// them with `datum_connect_client_stop` first. Must not be called from a
/// library callback: that is `DATUM_CONNECT_ERR_IN_CALLBACK`, and the
/// client is not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_client_free(
    client: *mut datum_connect_client,
) -> datum_connect_status {
    if client.is_null() {
        return DATUM_CONNECT_OK;
    }
    guard(|| -> R {
        refuse_in_callback()?;
        // SAFETY: a handle from this library, freed once.
        let c = unsafe { Box::from_raw(client) };
        c.client.stop();
        if c.shared.running() {
            block_on(c.shared.ended())?;
        }
        let worker = lock(&c.callback).take();
        if let Some(worker) = worker {
            worker.stop();
        }
        Ok(())
    })
}
