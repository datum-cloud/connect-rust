// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The client: its states, events, reconnects and credential refetches.

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{Notify, broadcast};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::credential::{BearerToken, BoxFuture, ConnectorKey, CredentialSource, Target};
use crate::device::{Device, DeviceClaim, DeviceLink};
use crate::error::{Error, ErrorKind};
use crate::masque;
use crate::network::{Network, Path, Stats};

/// How many events a slow reader can fall behind before it loses the oldest.
const EVENT_BUFFER: usize = 16;

/// How long a tunnel must stay up, from the first `up` of its attempt, for
/// the backoff to start over.
const STABLE_AFTER: Duration = Duration::from_secs(60);

/// The wait after a Connector key's first 401. It doubles after each
/// further 401, up to [`KEY_RETRY_MAX`].
const KEY_RETRY_FIRST: Duration = Duration::from_secs(1);
/// The longest wait between a Connector key's retries after a 401.
const KEY_RETRY_MAX: Duration = Duration::from_secs(8);

/// Where a client is in its lifecycle. The names are the contract's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum State {
    /// An attempt is starting.
    Connecting,
    /// Forwarding on the preferred path.
    Up,
    /// Forwarding on a fallback path, such as MASQUE over HTTP/2.
    Fallback,
    /// Not forwarding: waiting to reconnect, or idle.
    Down,
    /// The credential stays refused. Terminal.
    Revoked,
    /// Another session took over. Terminal.
    Replaced,
    /// The provider doesn't support the SDK's contract version. Terminal.
    Incompatible,
}

impl State {
    /// The contract's name for the state, such as `"up"`.
    pub fn as_str(self) -> &'static str {
        match self {
            State::Connecting => "connecting",
            State::Up => "up",
            State::Fallback => "fallback",
            State::Down => "down",
            State::Revoked => "revoked",
            State::Replaced => "replaced",
            State::Incompatible => "incompatible",
        }
    }

    /// Whether the state ends a run.
    pub fn is_terminal(self) -> bool {
        matches!(self, State::Revoked | State::Replaced | State::Incompatible)
    }

    fn for_terminal(kind: &ErrorKind) -> State {
        match kind {
            ErrorKind::Replaced => State::Replaced,
            ErrorKind::IncompatibleContract { .. } => State::Incompatible,
            _ => State::Revoked,
        }
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One state change, with the network, path or error that goes with it.
///
/// The client makes events: an application only reads them.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Event {
    /// The new state.
    pub state: State,
    /// The network, for `Up` and `Fallback`.
    pub network: Option<Network>,
    /// The path, for `Up` and `Fallback`.
    pub path: Option<Path>,
    /// Why, for `Down` and the terminal states.
    pub error: Option<Error>,
}

impl Event {
    /// An event with only a state, for tests that need one without a
    /// client.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn new(state: State) -> Self {
        Self::plain(state)
    }

    fn plain(state: State) -> Self {
        Self {
            state,
            network: None,
            path: None,
            error: None,
        }
    }

    fn failed(state: State, error: Error) -> Self {
        Self {
            error: Some(error),
            ..Self::plain(state)
        }
    }
}

/// The wait between attempts: it starts at `initial` and doubles up to `max`.
///
/// ```
/// use std::time::Duration;
///
/// use datum_connect::Backoff;
///
/// let backoff = Backoff::default().with_max(Duration::from_secs(120));
/// assert_eq!(backoff.initial, Duration::from_secs(1));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Backoff {
    /// The first wait. Must be more than zero.
    pub initial: Duration,
    /// The longest wait. Must be at least `initial`.
    pub max: Duration,
}

impl Default for Backoff {
    /// 1 second, doubling up to 30 seconds.
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(30),
        }
    }
}

impl Backoff {
    /// A backoff that starts at `initial` and doubles up to `max`.
    /// [`Client::new`] checks the two.
    pub fn new(initial: Duration, max: Duration) -> Self {
        Self { initial, max }
    }

    /// Sets the first wait.
    #[must_use]
    pub fn with_initial(mut self, initial: Duration) -> Self {
        self.initial = initial;
        self
    }

    /// Sets the longest wait.
    #[must_use]
    pub fn with_max(mut self, max: Duration) -> Self {
        self.max = max;
        self
    }
}

/// What a client is made from: [`Config::new`] takes the required parts,
/// and the `with_` methods change the rest.
#[derive(Clone)]
#[non_exhaustive]
pub struct Config {
    /// The MASQUE tunnel to keep up.
    pub masque: masque::Config,
    /// Supplies the credential for every attempt.
    pub credential: Arc<dyn CredentialSource>,
    /// The wait between attempts.
    pub backoff: Backoff,
}

impl Config {
    /// A configuration for the tunnel `masque`, with `credential` supplying
    /// the credential and the default [`Backoff`].
    pub fn new(masque: masque::Config, credential: Arc<dyn CredentialSource>) -> Self {
        Self {
            masque,
            credential,
            backoff: Backoff::default(),
        }
    }

    /// Sets the wait between attempts.
    #[must_use]
    pub fn with_backoff(mut self, backoff: Backoff) -> Self {
        self.backoff = backoff;
        self
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("masque", &self.masque)
            .field("backoff", &self.backoff)
            .finish_non_exhaustive()
    }
}

/// Runs one tunnel attempt: it opens the tunnel, reports `up` through the
/// reporter, and forwards packets until the tunnel ends. It returns why the
/// tunnel ended. The client cancels it by dropping the future, so the future
/// must do all device I/O itself: a task it spawns may not touch the device.
pub(crate) trait Tunnel: Send + Sync {
    /// The host's network changed: forget what an earlier network taught
    /// the tunnel, such as a path to skip.
    fn network_changed(&self) {}

    fn run<'a>(
        &'a self,
        credential: &'a Credential,
        device: Arc<DeviceLink>,
        reporter: Arc<Reporter>,
    ) -> BoxFuture<'a, Error>;
}

/// What a tunnel attempt dials with. The attempt's first dial carries the
/// token the client fetched for the attempt, the one the refusal rules
/// compare with a refetched one. Every later dial of the attempt, such as
/// the other HTTP version or a move back to HTTP/3, asks a Connector key for
/// a newly signed token: a key token lives at most 300 seconds, and a move
/// can come long after the attempt started. Every other source's token is
/// reused for the whole attempt, as the source is asked once per attempt.
pub(crate) struct Credential {
    token: BearerToken,
    dialed: AtomicBool,
    /// The source and target to sign with, for a Connector key only.
    key: Option<(Arc<dyn CredentialSource>, Target)>,
}

impl Credential {
    pub(crate) fn new(
        token: BearerToken,
        source: &Arc<dyn CredentialSource>,
        target: &Target,
    ) -> Self {
        Self {
            token,
            dialed: AtomicBool::new(false),
            key: source
                .connector_key()
                .is_some()
                .then(|| (source.clone(), target.clone())),
        }
    }

    /// The token the client fetched for this attempt.
    #[cfg(test)]
    pub(crate) fn token(&self) -> &BearerToken {
        &self.token
    }

    /// The token for the attempt's next dial.
    pub(crate) async fn for_dial(&self) -> Result<BearerToken, Error> {
        if !self.dialed.swap(true, Ordering::AcqRel) {
            return Ok(self.token.clone());
        }
        match &self.key {
            Some((source, target)) => source
                .credential_for(target)
                .await
                .map_err(|_| source_failure()),
            None => Ok(self.token.clone()),
        }
    }
}

struct Snapshot {
    state: State,
    network: Option<Network>,
    path: Option<Path>,
}

#[derive(Default)]
struct Counters {
    packets_out: AtomicU64,
    bytes_out: AtomicU64,
    packets_in: AtomicU64,
    bytes_in: AtomicU64,
    reconnects: AtomicU64,
    dropped: AtomicU64,
}

struct Inner {
    tunnel: Box<dyn Tunnel>,
    credential: Arc<dyn CredentialSource>,
    /// The authority's host and the VPC, passed to the credential source.
    target: Target,
    backoff: Backoff,
    stable_after: Mutex<Duration>,

    /// The snapshot, and the lock that orders events: every event is sent
    /// while it is held, so the snapshot always matches the newest event.
    snapshot: Mutex<Snapshot>,
    events: broadcast::Sender<Event>,
    counters: Counters,

    running: AtomicBool,
    stop: Mutex<Option<CancellationToken>>,
    changed: AtomicBool,
    changed_notify: Notify,
}

impl Inner {
    fn snapshot(&self) -> MutexGuard<'_, Snapshot> {
        self.snapshot.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn emit(&self, event: Event) {
        let mut snap = self.snapshot();
        snap.state = event.state;
        snap.network = event.network.clone();
        if let Some(path) = event.path {
            snap.path = Some(path);
        }
        // No receivers is not an error: events are optional.
        let _ = self.events.send(event);
    }

    /// Takes a pending network change, if any.
    fn take_changed(&self) -> bool {
        self.changed.swap(false, Ordering::AcqRel)
    }

    /// Waits for a network change.
    async fn changed(&self) {
        loop {
            let notified = self.changed_notify.notified();
            if self.take_changed() {
                return;
            }
            notified.await;
        }
    }

    fn stable_after(&self) -> Duration {
        *self.stable_after.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Keeps one tunnel to a gVPC up.
///
/// Clones share one client. Every method is safe to call from any thread.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Returns a client for `config`. It fails with
    /// [`ErrorKind::InvalidConfig`] when a required part is missing or
    /// malformed. The client starts in [`State::Down`].
    pub fn new(config: Config) -> Result<Client, Error> {
        validate_backoff(&config.backoff)?;
        let target = config.masque.target()?;
        if let Some(key) = config.credential.connector_key() {
            check_connector_key(key, &target)?;
        }
        let tunnel = masque::Tunnel::new(config.masque)?;
        Ok(Self::with_parts(
            Box::new(tunnel),
            config.credential,
            target,
            config.backoff,
        ))
    }

    #[cfg(test)]
    pub(crate) fn with_tunnel(
        tunnel: Box<dyn Tunnel>,
        credential: Arc<dyn CredentialSource>,
        backoff: Backoff,
    ) -> Client {
        let target = Target::new("masque.example.net", "tenant-ns/vpc");
        Self::with_parts(tunnel, credential, target, backoff)
    }

    fn with_parts(
        tunnel: Box<dyn Tunnel>,
        credential: Arc<dyn CredentialSource>,
        target: Target,
        backoff: Backoff,
    ) -> Client {
        let (events, _) = broadcast::channel(EVENT_BUFFER);
        Client {
            inner: Arc::new(Inner {
                tunnel,
                credential,
                target,
                backoff,
                stable_after: Mutex::new(STABLE_AFTER),
                snapshot: Mutex::new(Snapshot {
                    state: State::Down,
                    network: None,
                    path: None,
                }),
                events,
                counters: Counters::default(),
                running: AtomicBool::new(false),
                stop: Mutex::new(None),
                changed: AtomicBool::new(false),
                changed_notify: Notify::new(),
            }),
        }
    }

    /// Shortens how long a tunnel must stay up for the backoff to start
    /// over. For the conformance suite only.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn set_stable_after(&self, d: Duration) {
        *self
            .inner
            .stable_after
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = d;
    }

    /// Returns a new subscriber to the client's events. It receives the
    /// events emitted after this call, in order. A subscriber that falls
    /// more than 16 events behind loses the oldest ones, never the newest.
    pub fn events(&self) -> Events {
        Events {
            rx: self.inner.events.subscribe(),
            missed: 0,
        }
    }

    /// The current state: the state of the most recent event.
    pub fn state(&self) -> State {
        self.inner.snapshot().state
    }

    /// The current network, while the state is `Up` or `Fallback`.
    pub fn network(&self) -> Option<Network> {
        self.inner.snapshot().network.clone()
    }

    /// The forwarding counters.
    pub fn stats(&self) -> Stats {
        let c = &self.inner.counters;
        Stats {
            packets_out: c.packets_out.load(Ordering::Relaxed),
            bytes_out: c.bytes_out.load(Ordering::Relaxed),
            packets_in: c.packets_in.load(Ordering::Relaxed),
            bytes_in: c.bytes_in.load(Ordering::Relaxed),
            reconnects: c.reconnects.load(Ordering::Relaxed),
            dropped: c.dropped.load(Ordering::Relaxed),
            path: self.inner.snapshot().path,
        }
    }

    /// Tells the client that the host's network changed, such as Wi-Fi to
    /// cellular. A running client ends its tunnel, or its backoff wait,
    /// and reconnects at once. During a credential fetch, the attempt that
    /// follows starts with the backoff reset and no HTTP/3 skip, as after
    /// any other change. It never blocks, and does nothing while the
    /// client is not running. Changes reported before the client acts count
    /// as one.
    pub fn network_changed(&self) {
        if !self.inner.running.load(Ordering::Acquire) {
            return;
        }
        self.inner.changed.store(true, Ordering::Release);
        self.inner.changed_notify.notify_one();
    }

    /// Ends the current run, which then returns `Ok(())`. A run counts from
    /// the call to [`Client::run`], so a stop before the run's future is
    /// first polled ends it too. Does nothing when the client is not
    /// running.
    pub fn stop(&self) {
        if let Some(token) = self
            .inner
            .stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            token.cancel();
        }
    }

    /// Keeps the tunnel up, forwarding packets to and from `device`, until
    /// [`Client::stop`] is called or the future is dropped (both return
    /// `Ok(())` or nothing), or until the credential is revoked, the session
    /// replaced, or the contract version refused, which end the run with
    /// that error. A configuration the provider's request can't be built
    /// from ends the run with [`ErrorKind::InvalidConfig`]. Every other
    /// failure is retried with backoff.
    ///
    /// The run starts when `run` is called, not when the future is first
    /// polled: from then on the client counts as running, and
    /// [`Client::stop`] ends the run even if the future has not been polled
    /// yet. Dropping the future, polled or not, ends the run.
    ///
    /// One run per client and per device: a conflicting call fails with
    /// [`ErrorKind::AlreadyRunning`]. The device stays open when the run
    /// ends.
    ///
    /// Packets are forwarded by the returned future itself, not by a
    /// background task: once it completes or is dropped, the client reads
    /// nothing more from the device and writes nothing more to it, and a
    /// [`Device::packets_with_callback`] callback is not called again.
    pub fn run(&self, device: Device) -> impl Future<Output = Result<(), Error>> + Send + use<> {
        let run = self.try_run(device);
        async move { run?.await }
    }

    /// Starts a run as [`Self::run`] does. If the client or device already
    /// has an active run, returns [`ErrorKind::AlreadyRunning`] immediately.
    pub fn try_run(
        &self,
        device: Device,
    ) -> Result<impl Future<Output = Result<(), Error>> + Send + use<>, Error> {
        let (client_claim, cancel) = self.claim()?;
        let claims = RunClaims {
            _device: device.claim()?,
            _client: client_claim,
        };
        let client = self.clone();
        Ok(async move {
            // Drop both claims after the forwarding future has been dropped.
            let _claims = claims;
            let link = Arc::new(DeviceLink::new(device));
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => Ok(()),
                r = client.run_loop(&link) => r,
            };
            if let Err(e) = &result {
                warn!(error = %e, "client stopped");
            } else {
                info!("client stopped");
            }
            result
        })
    }

    /// Marks the client running and installs the token `stop` cancels. The
    /// guard ends the run when dropped.
    fn claim(&self) -> Result<(RunGuard, CancellationToken), Error> {
        let inner = &self.inner;
        if inner
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::new(
                ErrorKind::AlreadyRunning,
                "client: already running",
            ));
        }
        let cancel = CancellationToken::new();
        *inner.stop.lock().unwrap_or_else(|e| e.into_inner()) = Some(cancel.clone());
        // A change reported before this run has nothing to end.
        inner.take_changed();
        Ok((RunGuard(inner.clone()), cancel))
    }

    async fn run_loop(&self, link: &Arc<DeviceLink>) -> Result<(), Error> {
        let inner = &self.inner;
        let mut wait = inner.backoff.initial;
        let mut pending: Option<BearerToken> = None;
        // A Connector key refused with 401: the propagation deadline, and
        // the next wait. Opened by the first 401 since the run started or a
        // tunnel last came up, and closed when a tunnel comes up.
        let mut key_retry: Option<(Instant, Duration)> = None;
        loop {
            inner.emit(Event::plain(State::Connecting));

            let refetched = pending.is_some();
            let token = match pending.take() {
                Some(t) => t,
                None => match inner.credential.credential_for(&inner.target).await {
                    Ok(t) => t,
                    Err(_) => {
                        self.down(source_failure(), &mut wait).await;
                        continue;
                    }
                },
            };

            // A change reported while no tunnel ran, such as during the
            // credential fetch, predates this attempt and does not end it.
            // It still makes what the old network taught stale, so act on
            // it as a change during a backoff wait would.
            if inner.take_changed() {
                info!("network changed before the attempt");
                inner.tunnel.network_changed();
                wait = inner.backoff.initial;
            }
            let reporter = Arc::new(Reporter::new(inner.clone()));
            let credential = Credential::new(token.clone(), &inner.credential, &inner.target);
            let ended = tokio::select! {
                _ = inner.changed() => Ended::NetworkChanged,
                e = inner.tunnel.run(&credential, link.clone(), reporter.clone()) => Ended::Tunnel(e),
            };
            let first_up = reporter.end();
            if first_up.is_some() {
                inner.counters.reconnects.fetch_add(1, Ordering::Relaxed);
                key_retry = None;
            }

            let err = match ended {
                Ended::NetworkChanged => {
                    info!("network changed; reconnecting");
                    inner.tunnel.network_changed();
                    wait = inner.backoff.initial;
                    inner.emit(Event::failed(
                        State::Down,
                        Error::new(ErrorKind::NetworkChanged, "client: host network changed"),
                    ));
                    continue;
                }
                Ended::Tunnel(e) => e,
            };

            if err.is_terminal() {
                let state = State::for_terminal(err.kind());
                inner.emit(Event::failed(state, err.clone()));
                return Err(err);
            }
            if *err.kind() == ErrorKind::InvalidConfig {
                // Retrying can't fix the configuration.
                inner.emit(Event::failed(State::Down, err.clone()));
                return Err(err);
            }

            if err.session_end_reason() == Some(2) {
                // The provider ended the session because its credential
                // expired or was retired. Report it, then take the
                // credential again.
                inner.emit(Event::failed(State::Down, err.clone()));
                if let Some(up_at) = first_up
                    && up_at.elapsed() >= inner.stable_after()
                {
                    wait = inner.backoff.initial;
                }
                let next = match inner.credential.credential_for(&inner.target).await {
                    Ok(t) => t,
                    Err(_) => {
                        self.down(source_failure(), &mut wait).await;
                        continue;
                    }
                };
                // The credential fetched here is the one the next attempt
                // uses, so the source is asked once. The refusal rules apply
                // to that attempt as to any with a refetched credential.
                let at_once = first_up.is_some() && next != token;
                pending = Some(next);
                if at_once {
                    // A session that was up, and a different credential: no
                    // reason to wait.
                    info!("credential expired; reconnecting with a fresh one");
                } else {
                    // The same credential, or a session that never came up:
                    // wait out the backoff first.
                    self.wait(&mut wait).await;
                }
                continue;
            }

            if *err.kind() == ErrorKind::CredentialRefused
                && let Some(key) = inner.credential.connector_key()
            {
                // A Connector key signs a new token for every attempt, so
                // the refetch-once rule doesn't fit it. A 401 may mean the
                // provider doesn't know the key yet, so it is retried until
                // the propagation deadline. A 403 means the key is
                // authorized for another VPC, which no new token fixes.
                match err.http_status() {
                    Some(403) => {
                        return Err(
                            self.revoke(&err, "the provider refused the Connector key with 403")
                        );
                    }
                    Some(401) if first_up.is_none() => {
                        let now = Instant::now();
                        let (deadline, next_wait) =
                            key_retry.get_or_insert((now + key.propagation(), KEY_RETRY_FIRST));
                        if now >= *deadline {
                            return Err(self.revoke(
                                &err,
                                "the Connector key was still refused at its propagation deadline",
                            ));
                        }
                        // No wait ends after the deadline, so the last try
                        // is at the deadline.
                        let pause = (*next_wait).min(*deadline - now);
                        *next_wait = (*next_wait * 2).min(KEY_RETRY_MAX);
                        warn!(error = %err, retry_in = ?pause, "Connector key refused; retrying until its propagation deadline");
                        inner.emit(Event::failed(State::Down, err));
                        self.pause(pause, &mut wait).await;
                        continue;
                    }
                    _ => {}
                }
            }

            if *err.kind() == ErrorKind::CredentialRefused && first_up.is_none() {
                if refetched {
                    return Err(self.revoke(&err, "a fresh credential was refused too"));
                }
                let next = match inner.credential.credential_for(&inner.target).await {
                    Ok(t) => t,
                    Err(_) => {
                        self.down(source_failure(), &mut wait).await;
                        continue;
                    }
                };
                if next == token {
                    return Err(
                        self.revoke(&err, "the source returned the refused credential again")
                    );
                }
                info!("credential refused; retrying with a fresh one");
                pending = Some(next);
                continue;
            }

            if let Some(up_at) = first_up
                && up_at.elapsed() >= inner.stable_after()
            {
                wait = inner.backoff.initial;
            }
            self.down(err, &mut wait).await;
        }
    }

    fn revoke(&self, refused: &Error, why: &str) -> Error {
        let err = Error::new(
            ErrorKind::Revoked,
            format!("client: credential revoked: {why}: {refused}"),
        );
        self.inner.emit(Event::failed(State::Revoked, err.clone()));
        err
    }

    /// Reports `down` with `err`, waits out the backoff and doubles it. A
    /// network change cuts the wait short and resets it.
    async fn down(&self, err: Error, wait: &mut Duration) {
        let inner = &self.inner;
        warn!(error = %err, retry_in = ?*wait, "tunnel down");
        inner.emit(Event::failed(State::Down, err));
        self.wait(wait).await;
    }

    /// Waits out the backoff and doubles it. A network change cuts the wait
    /// short and resets it.
    async fn wait(&self, wait: &mut Duration) {
        if !self.pause(*wait, wait).await {
            *wait = (*wait * 2).min(self.inner.backoff.max);
        }
    }

    /// Waits for `d`. A network change cuts the wait short and resets the
    /// backoff `wait`; it returns whether one did.
    async fn pause(&self, d: Duration, wait: &mut Duration) -> bool {
        let inner = &self.inner;
        tokio::select! {
            _ = inner.changed() => {
                info!("network changed; retrying now");
                inner.tunnel.network_changed();
                *wait = inner.backoff.initial;
                true
            }
            _ = tokio::time::sleep(d) => false,
        }
    }
}

fn validate_backoff(b: &Backoff) -> Result<(), Error> {
    if b.initial.is_zero() {
        return Err(Error::invalid_config(
            "backoff: initial must be more than zero",
        ));
    }
    if b.max < b.initial {
        return Err(Error::invalid_config(
            "backoff: max must be at least initial",
        ));
    }
    Ok(())
}

/// Checks a Connector-key source against the client's configuration: its
/// tokens name the configured VPC and a host name, never an IP address, as
/// their audience.
fn check_connector_key(key: &ConnectorKey, target: &Target) -> Result<(), Error> {
    if key.vpc() != target.vpc() {
        return Err(Error::invalid_config(format!(
            "connector key: the key's VPC {:?} is not the client's VPC {:?}",
            key.vpc(),
            target.vpc()
        )));
    }
    if target.host().parse::<std::net::IpAddr>().is_ok() {
        return Err(Error::invalid_config(format!(
            "connector key: the authority's host {:?} is an IP address; a key token needs a host name",
            target.host()
        )));
    }
    if key.propagation().is_zero() {
        return Err(Error::invalid_config(
            "connector key: the propagation deadline must be more than zero",
        ));
    }
    Ok(())
}

fn source_failure() -> Error {
    // Source errors may carry credentials in their messages or causes.
    Error::transient("credential source failed")
}

enum Ended {
    NetworkChanged,
    Tunnel(Error),
}

// Release the device before another run can claim the client.
struct RunClaims {
    _device: DeviceClaim,
    _client: RunGuard,
}

/// Ends a run: whatever way the run ends, the client is no longer running
/// and, unless it is in a terminal state, it is `down` with no network.
struct RunGuard(Arc<Inner>);

impl Drop for RunGuard {
    fn drop(&mut self) {
        let inner = &self.0;
        *inner.stop.lock().unwrap_or_else(|e| e.into_inner()) = None;
        {
            let state = inner.snapshot().state;
            if !state.is_terminal() && state != State::Down {
                inner.emit(Event::plain(State::Down));
            }
        }
        inner.changed.store(false, Ordering::Release);
        inner.running.store(false, Ordering::Release);
    }
}

/// How a tunnel attempt reports to the client. Safe to use from any task,
/// and after the attempt ended: the counters still count, and an `up` that
/// arrives after the attempt ended is ignored.
pub(crate) struct Reporter {
    inner: Arc<Inner>,
    attempt: Mutex<AttemptState>,
}

struct AttemptState {
    first_up: Option<Instant>,
    ended: bool,
}

impl Reporter {
    fn new(inner: Arc<Inner>) -> Self {
        Self {
            inner,
            attempt: Mutex::new(AttemptState {
                first_up: None,
                ended: false,
            }),
        }
    }

    /// Reports that the tunnel forwards on `path` with `network`: `up` on
    /// the preferred path, `fallback` otherwise. Called again when the
    /// tunnel moves path or the provider updates the network.
    pub(crate) fn up(&self, network: Network, path: Path) {
        let mut a = self.attempt.lock().unwrap_or_else(|e| e.into_inner());
        if a.ended {
            debug!("ignoring an up reported after the attempt ended");
            return;
        }
        a.first_up.get_or_insert_with(Instant::now);
        let state = if path.fallback {
            State::Fallback
        } else {
            State::Up
        };
        info!(state = %state, transport = %path.transport, network = %network, "tunnel up");
        // Emitting under the attempt lock orders this event before the
        // event that reports the attempt's end.
        self.inner.emit(Event {
            state,
            network: Some(network),
            path: Some(path),
            error: None,
        });
    }

    pub(crate) fn sent(&self, bytes: usize) {
        let c = &self.inner.counters;
        c.packets_out.fetch_add(1, Ordering::Relaxed);
        c.bytes_out.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn received(&self, bytes: usize) {
        let c = &self.inner.counters;
        c.packets_in.fetch_add(1, Ordering::Relaxed);
        c.bytes_in.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn dropped(&self) {
        self.inner.counters.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Ends the attempt and returns when it first came up, if it did.
    fn end(&self) -> Option<Instant> {
        let mut a = self.attempt.lock().unwrap_or_else(|e| e.into_inner());
        a.ended = true;
        a.first_up
    }
}

/// A subscriber to a client's events.
#[derive(Debug)]
pub struct Events {
    rx: broadcast::Receiver<Event>,
    missed: u64,
}

impl Events {
    /// Waits for the next event. `None` once every handle to the client is
    /// dropped. Events lost to falling behind are skipped and counted in
    /// [`Events::missed`].
    ///
    /// It returns only for an event: [`Client::stop`] and the end of a run
    /// wake it only when they change the state. Cancel-safe: dropping the
    /// future loses no event, so a caller that must also wake for something
    /// else can race it against that.
    pub async fn recv(&mut self) -> Option<Event> {
        loop {
            match self.rx.recv().await {
                Ok(e) => return Some(e),
                Err(broadcast::error::RecvError::Lagged(n)) => self.missed += n,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }

    /// Returns the next event if one is waiting.
    pub fn try_recv(&mut self) -> Option<Event> {
        loop {
            match self.rx.try_recv() {
                Ok(e) => return Some(e),
                Err(broadcast::error::TryRecvError::Lagged(n)) => self.missed += n,
                Err(_) => return None,
            }
        }
    }

    /// How many events this subscriber lost by falling behind.
    pub fn missed(&self) -> u64 {
        self.missed
    }
}

#[cfg(test)]
impl Reporter {
    /// A reporter for a client that never runs, for tests of a tunnel on
    /// its own. The client shows what the reporter was told.
    pub(crate) fn detached() -> (Arc<Reporter>, Client) {
        struct Never;
        impl Tunnel for Never {
            fn run<'a>(
                &'a self,
                _credential: &'a Credential,
                _device: Arc<DeviceLink>,
                _reporter: Arc<Reporter>,
            ) -> BoxFuture<'a, Error> {
                Box::pin(std::future::pending())
            }
        }
        let source = crate::credential::Callback::new(|| async { BearerToken::new("tok") });
        let client = Client::with_tunnel(Box::new(Never), Arc::new(source), Backoff::default());
        (Arc::new(Reporter::new(client.inner.clone())), client)
    }
}

#[cfg(test)]
mod tests;
