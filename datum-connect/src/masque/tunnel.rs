// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! One tunnel attempt: choosing a transport, forwarding packets, following
//! network updates, and moving from HTTP/2 back to HTTP/3.

use std::collections::VecDeque;
use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use ipnet::Ipv6Net;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::config::{DEFAULT_H3_RETRY, HttpMode, MAX_H3_RETRY, Resolved};
use super::packet::{self, Verdict};
use super::session::{Assignment, SendOutcome, Session};
use super::{Config, DialError, h2, h3};
use crate::client::{self, Credential, Reporter};
#[cfg(test)]
use crate::credential::BearerToken;
use crate::credential::BoxFuture;
use crate::device::{self, DeviceLink};
use crate::error::{Error, ErrorKind};
use crate::network::{Path, Transport};

/// How long a Packet Too Big waits for the device to take it before it is
/// dropped.
const REPLY_WAIT: Duration = Duration::from_secs(1);

/// How many packets the receive side moves to the device before it lets the
/// rest of the attempt run.
const RECEIVE_BURST: u32 = 64;

const IPV6_HEADER: usize = 40;

/// How many destinations outside the routes the forward loop remembers
/// having logged at info. Past this, the one dropped longest ago is
/// forgotten, so a flood of distinct destinations can't grow memory.
const OFF_ROUTE_SEEN: usize = 256;

/// The shortest time between two debug lines about packets dropped toward
/// a destination already logged at info.
const OFF_ROUTE_DEBUG_EVERY: Duration = Duration::from_secs(10);

/// An attempt to open the HTTP/3 session a tunnel on HTTP/2 moves to.
type Upgrade<'a> = BoxFuture<'a, Result<Session, DialError>>;

/// When to try HTTP/3 again. It lives as long as the client, because
/// skipping HTTP/3 after a failure lasts across reconnects.
struct Selector {
    base: Duration,
    wait: Duration,
    skip_until: Option<Instant>,
}

impl Selector {
    /// An HTTP/3 session is up: start the waits over.
    fn h3_up(&mut self) {
        self.wait = self.base;
        self.skip_until = None;
    }

    /// HTTP/3 failed on connect: skip it for the current wait.
    fn h3_missed(&mut self) {
        self.skip_until = Some(Instant::now() + self.wait);
    }

    /// How long HTTP/3 is still skipped.
    fn skipped_for(&self) -> Option<Duration> {
        self.skip_until
            .map(|t| t.saturating_duration_since(Instant::now()))
            .filter(|d| !d.is_zero())
    }

    /// A network change ends the skip and starts the wait over.
    fn network_changed(&mut self) {
        self.wait = self.base;
        self.skip_until = None;
    }

    /// A move back failed: double the wait, up to 15 minutes or `h3Retry` if
    /// that is longer, and return it.
    fn h3_failed(&mut self) -> Duration {
        self.wait = (self.wait.max(self.base) * 2).min(MAX_H3_RETRY.max(self.base));
        self.skip_until = Some(Instant::now() + self.wait);
        self.wait
    }
}

/// What to log for a packet dropped because its destination is outside
/// the routes.
#[derive(Debug, PartialEq, Eq)]
enum OffRouteLine {
    /// The first drop toward this destination: one line at info.
    Info,
    /// A later drop: a line at debug, with how many drops went unlogged
    /// since the last debug line.
    Debug { suppressed: u64 },
    /// A later drop inside the debug rate limit: no line.
    Quiet,
}

/// Decides how the forward loop logs packets dropped because their
/// destination is outside the routes. The first drop toward a destination
/// logs at info; later ones log at debug, at most once per
/// `OFF_ROUTE_DEBUG_EVERY` for all destinations together.
#[derive(Default)]
struct OffRouteLog {
    /// Destinations already logged at info, the most recent last.
    seen: VecDeque<Ipv6Addr>,
    last_debug: Option<Instant>,
    suppressed: u64,
}

impl OffRouteLog {
    fn record(&mut self, dst: Ipv6Addr, now: Instant) -> OffRouteLine {
        let Some(i) = self.seen.iter().position(|a| *a == dst) else {
            if self.seen.len() == OFF_ROUTE_SEEN {
                self.seen.pop_front();
            }
            self.seen.push_back(dst);
            return OffRouteLine::Info;
        };
        if i + 1 != self.seen.len() {
            self.seen.remove(i);
            self.seen.push_back(dst);
        }
        if self
            .last_debug
            .is_some_and(|t| now.saturating_duration_since(t) < OFF_ROUTE_DEBUG_EVERY)
        {
            self.suppressed += 1;
            return OffRouteLine::Quiet;
        }
        self.last_debug = Some(now);
        OffRouteLine::Debug {
            suppressed: std::mem::take(&mut self.suppressed),
        }
    }
}

/// The MASQUE tunnel the client runs, one attempt at a time.
pub(crate) struct Tunnel {
    cfg: Arc<Resolved>,
    selector: Mutex<Selector>,
    /// Stands in for the provider in tests: it gets each dial's transport
    /// and token.
    #[cfg(test)]
    dialer: Option<Dialer>,
}

#[cfg(test)]
type Dialer = Box<dyn Fn(Transport, BearerToken) -> Upgrade<'static> + Send + Sync>;

impl Tunnel {
    pub(crate) fn new(config: Config) -> Result<Self, Error> {
        let cfg = config.resolve()?;
        let base = cfg.h3_retry.unwrap_or(DEFAULT_H3_RETRY);
        Ok(Self {
            cfg: Arc::new(cfg),
            selector: Mutex::new(Selector {
                base,
                wait: base,
                skip_until: None,
            }),
            #[cfg(test)]
            dialer: None,
        })
    }

    fn selector(&self) -> std::sync::MutexGuard<'_, Selector> {
        self.selector.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Opens a session on `t`, with the token `credential` gives this dial.
    async fn dial(&self, t: Transport, credential: &Credential) -> Result<Session, DialError> {
        // The other HTTP version can't get past a source that fails.
        let token = credential.for_dial().await.map_err(|error| DialError {
            error,
            try_other_transport: false,
        })?;
        #[cfg(test)]
        if let Some(dialer) = &self.dialer {
            return dialer(t, token).await;
        }
        match t {
            Transport::H3 => h3::dial(&self.cfg, &token).await,
            Transport::H2 => h2::dial(&self.cfg, &token).await,
        }
    }

    /// Opens a session on the first transport that admits it. The flag is
    /// true when HTTP/3 was tried, or skipped, and HTTP/2 used instead.
    async fn connect(&self, credential: &Credential) -> Result<(Session, bool), Error> {
        let mut order: &[Transport] = match self.cfg.http {
            HttpMode::H3 => &[Transport::H3],
            HttpMode::H2 => &[Transport::H2],
            HttpMode::Auto => &[Transport::H3, Transport::H2],
        };
        let mut skipped = false;
        if self.cfg.http == HttpMode::Auto
            && let Some(d) = self.selector().skipped_for()
        {
            info!(retry_in = ?d, "skipping HTTP/3 after it failed");
            order = &[Transport::H2];
            skipped = true;
        }
        let mut last = Error::transient("masque: no transport");
        for (i, t) in order.iter().enumerate() {
            match self.dial(*t, credential).await {
                Ok(s) => return Ok((s, i > 0 || skipped)),
                Err(d) => {
                    if !d.try_other_transport {
                        return Err(d.error);
                    }
                    if *t == Transport::H3 && self.cfg.http == HttpMode::Auto {
                        self.selector().h3_missed();
                    }
                    info!(transport = %t, error = %d.error, "transport failed");
                    last = d.error;
                }
            }
        }
        Err(last)
    }

    async fn attempt(
        &self,
        credential: &Credential,
        link: Arc<DeviceLink>,
        reporter: Arc<Reporter>,
    ) -> Error {
        let (first, fallback) = match self.connect(credential).await {
            Ok(s) => s,
            Err(e) => return e,
        };
        if first.transport == Transport::H3 {
            self.selector().h3_up();
        }
        let move_back = fallback && self.cfg.http == HttpMode::Auto && self.cfg.h3_retry.is_some();
        // Each move dials with a token of its own: a Connector key's first
        // token has expired by the time a move comes 5 minutes in.
        let dial_h3 = || -> Upgrade<'_> { Box::pin(self.dial(Transport::H3, credential)) };
        self.forward(first, fallback, move_back, &dial_h3, link, reporter)
            .await
    }

    /// Forwards packets both ways until the tunnel ends, and returns why.
    ///
    /// Everything that touches the device runs inside this future, never in
    /// a task of its own, so dropping the future ends all device I/O at
    /// once. No arm of the loop waits on I/O in its handler: a send or a
    /// device write in progress is a future the loop polls along with the
    /// session's end, network updates and the move back to HTTP/3.
    async fn forward<'a>(
        &'a self,
        first: Session,
        fallback: bool,
        move_back: bool,
        dial_h3: &(dyn Fn() -> Upgrade<'a> + Send + Sync),
        link: Arc<DeviceLink>,
        reporter: Arc<Reporter>,
    ) -> Error {
        let mut cur = Live::start(first, fallback, &link, &reporter);
        let mut assignment = cur.session.assignment.clone();
        let Some(mut network) = assignment.borrow_and_update().network() else {
            return Error::transient("masque: session has no network");
        };
        reporter.up(network.clone(), cur.path);
        let mut assigned = true;

        let mut retry = move_back.then(|| {
            // The wait counts from when the tunnel comes up on HTTP/2.
            let wait = self.selector().wait;
            Box::pin(tokio::time::sleep(wait))
        });
        let mut upgrade: Option<Upgrade<'a>> = None;
        let mut grace: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        // Why the HTTP/2 session ended, while a move to HTTP/3 may still
        // take over.
        let mut pending: Option<Error> = None;
        // What is being done with the packet last read from the device.
        let mut outgoing = Outbound {
            link: link.clone(),
            busy: None,
        };
        let mut off_route = OffRouteLog::default();

        loop {
            let ready = assigned && assignment.has_changed().is_ok_and(|changed| !changed);
            tokio::select! {
                // The device is read only when the last packet is dealt
                // with and a session is there to take the next one. While
                // the session has ended and a move is pending, a packet
                // stays in the device, or held, until the move ends.
                pkt = link.next(), if ready && outgoing.busy.is_none() && pending.is_none() => {
                    let pkt = match pkt {
                        Ok(p) => p,
                        Err(e) => return device_error(e),
                    };
                    match packet::outbound(&pkt, &network, cur.session.max_packet()) {
                        Verdict::Send(out) => {
                            let session = cur.session.clone();
                            // This receiver's seen version belongs to `network`.
                            let checked_assignment = assignment.clone();
                            let len = out.len();
                            outgoing.busy = Some(Busy {
                                resend: Some(pkt),
                                done: Box::pin(async move {
                                    match session.send(out, checked_assignment).await {
                                        Ok(SendOutcome::Sent) => Done::Sent(len),
                                        Ok(SendOutcome::AssignmentChanged) => Done::AssignmentChanged,
                                        Err(e) => Done::Unsent(e),
                                    }
                                }),
                            });
                        }
                        Verdict::Drop(why) => {
                            debug!(why, "dropping a packet from the device");
                            reporter.dropped();
                        }
                        Verdict::OffRoute(dst) => {
                            reporter.dropped();
                            match off_route.record(dst, Instant::now()) {
                                OffRouteLine::Info => info!(
                                    destination = %dst,
                                    "dropping packets to an address outside the assigned routes"
                                ),
                                OffRouteLine::Debug { suppressed } => debug!(
                                    destination = %dst,
                                    suppressed,
                                    "dropping a packet to an address outside the assigned routes"
                                ),
                                OffRouteLine::Quiet => {}
                            }
                        }
                        Verdict::TooBig(ptb) => {
                            reporter.dropped();
                            let link = link.clone();
                            outgoing.busy = Some(Busy {
                                resend: None,
                                done: Box::pin(async move {
                                    let wrote = tokio::time::timeout(REPLY_WAIT, link.write(&ptb));
                                    Done::Replied(wrote.await.ok())
                                }),
                            });
                        }
                    }
                }

                done = async { outgoing.busy.as_mut().expect("guarded").done.as_mut().await }, if outgoing.busy.is_some() => {
                    let resend = outgoing.busy.take().and_then(|b| b.resend);
                    match done {
                        Done::Sent(n) => reporter.sent(n),
                        Done::AssignmentChanged => {
                            if let Some(pkt) = resend {
                                link.hold(pkt);
                            }
                        }
                        Done::Unsent(e) => {
                            if let Some(pkt) = resend {
                                link.hold(pkt);
                            }
                            if let Some(err) = self.session_ended(e, upgrade.is_some(), &mut pending, &mut grace) {
                                return err;
                            }
                        }
                        Done::Replied(Some(Ok(()))) => {}
                        Done::Replied(Some(Err(e))) if device::is_gone(&e) => return device_error(e),
                        Done::Replied(Some(Err(e))) => {
                            debug!(error = %e, "device refused a Packet Too Big");
                        }
                        Done::Replied(None) => {
                            debug!("device did not take a Packet Too Big in time");
                        }
                    }
                }

                end = async { cur.receive.as_mut().expect("guarded").await }, if cur.receive.is_some() => {
                    cur.receive = None;
                    if end.device {
                        return end.error;
                    }
                    if let Some(err) = self.session_ended(end.error, upgrade.is_some(), &mut pending, &mut grace) {
                        return err;
                    }
                }

                r = assignment.changed(), if assigned => {
                    outgoing.requeue();
                    if r.is_err() {
                        assigned = false;
                        continue;
                    }
                    let Some(nw) = assignment.borrow_and_update().network() else {
                        assigned = false;
                        continue;
                    };
                    if nw != network {
                        info!(network = %nw, "provider updated the network");
                        network = nw;
                        reporter.up(network.clone(), cur.path);
                    }
                }

                _ = async { retry.as_mut().expect("guarded").await }, if retry.is_some() => {
                    retry = None;
                    info!("trying to move back to HTTP/3");
                    upgrade = Some(dial_h3());
                }

                r = async { upgrade.as_mut().expect("guarded").await }, if upgrade.is_some() => {
                    upgrade = None;
                    grace = None;
                    match r {
                        Ok(s) => {
                            self.selector().h3_up();
                            // A packet still waiting on the HTTP/2 session
                            // goes over the new one instead.
                            outgoing.requeue();
                            cur = Live::start(s, false, &link, &reporter);
                            assignment = cur.session.assignment.clone();
                            let Some(nw) = assignment.borrow_and_update().network() else {
                                return Error::transient("masque: session has no network");
                            };
                            network = nw;
                            assigned = true;
                            pending = None;
                            info!("moved back to HTTP/3 without a reconnect");
                            reporter.up(network.clone(), cur.path);
                        }
                        // Only these end the tunnel: the provider refused the
                        // credential (or ended the new session for it, reason
                        // 2), or ended the new session as another client's
                        // (reason 1). Every other refusal or failure of the
                        // new session, such as a refused contract version, no
                        // assignment or a status, only fails the move.
                        Err(d)
                            if matches!(
                                d.error.kind(),
                                ErrorKind::Replaced | ErrorKind::CredentialRefused
                            ) =>
                        {
                            return d.error;
                        }
                        Err(d) => {
                            let wait = self.selector().h3_failed();
                            if let Some(p) = pending.take() {
                                return Error::transient(format!(
                                    "masque: the HTTP/2 session ended and moving back to HTTP/3 failed: {p} (HTTP/3: {})",
                                    d.error
                                ));
                            }
                            info!(error = %d.error, retry_in = ?wait, "HTTP/3 still unavailable; staying on HTTP/2");
                            retry = Some(Box::pin(tokio::time::sleep(wait)));
                        }
                    }
                }

                _ = async { grace.as_mut().expect("guarded").await }, if grace.is_some() => {
                    let p = pending.take().unwrap_or_else(|| Error::transient("masque: session ended"));
                    return Error::transient(format!(
                        "masque: the HTTP/2 session ended while moving back to HTTP/3, and HTTP/3 didn't follow within {:?}: {p}",
                        self.cfg.timers.handoff_grace
                    ));
                }
            }
        }
    }

    /// Handles the end of the current session. During a move back to
    /// HTTP/3 the move goes on, however the old session ended (reason 3,
    /// reason 0, an unknown reason, no `SESSION_END`, or a reset), except
    /// with reason 1 (another client took over) or reason 2 (the credential
    /// expired): those end the attempt with the returned error, which drops
    /// the new session. Outside a move every end ends the attempt.
    fn session_ended(
        &self,
        err: Error,
        upgrading: bool,
        pending: &mut Option<Error>,
        grace: &mut Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    ) -> Option<Error> {
        if upgrading && !matches!(err.session_end_reason(), Some(1 | 2)) {
            if pending.is_none() {
                debug!(error = %err, "HTTP/2 session ended during the move to HTTP/3");
                *pending = Some(err);
                // The provider ends the HTTP/2 session as it admits the HTTP/3
                // one, so an end during the move is usually the handoff, and
                // the move has its grace to finish.
                *grace = Some(Box::pin(tokio::time::sleep(self.cfg.timers.handoff_grace)));
            }
            return None;
        }
        warn!(error = %err, "session ended");
        Some(err)
    }
}

impl client::Tunnel for Tunnel {
    fn network_changed(&self) {
        self.selector().network_changed();
    }

    fn run<'a>(
        &'a self,
        credential: &'a Credential,
        device: Arc<DeviceLink>,
        reporter: Arc<Reporter>,
    ) -> BoxFuture<'a, Error> {
        Box::pin(self.attempt(credential, device, reporter))
    }
}

fn device_error(e: io::Error) -> Error {
    Error::new(ErrorKind::Device, "device failed").with_source(e)
}

/// The packet the forward loop last read from the device, on its way out.
struct Busy {
    /// The packet as read, when it is being sent: a send that fails, or
    /// that a move to HTTP/3 overtakes, holds it for the next session.
    resend: Option<Bytes>,
    done: BoxFuture<'static, Done>,
}

/// Owns the [`Busy`] packet, so that however the forward loop ends, a
/// packet whose send did not finish is held for the next session.
struct Outbound {
    link: Arc<DeviceLink>,
    busy: Option<Busy>,
}

impl Outbound {
    /// Gives up a send in progress and holds its packet. A Packet Too Big
    /// on its way to the device is left alone.
    fn requeue(&mut self) {
        if self.busy.as_ref().is_some_and(|b| b.resend.is_some())
            && let Some(pkt) = self.busy.take().and_then(|b| b.resend)
        {
            self.link.hold(pkt);
        }
    }
}

impl Drop for Outbound {
    fn drop(&mut self) {
        self.requeue();
    }
}

/// How a [`Busy`] packet ended.
enum Done {
    /// Sent, with its size.
    Sent(usize),
    /// The packet needs to be checked against the updated policy.
    AssignmentChanged,
    /// Not sent: the session ended.
    Unsent(Error),
    /// A Packet Too Big was written to the device, or `None` when the
    /// device didn't take it in time.
    Replied(Option<io::Result<()>>),
}

/// Why a session's receive side stopped.
struct End {
    error: Error,
    /// True when the device is gone, false when the session ended.
    device: bool,
}

/// The session packets currently go through.
struct Live {
    session: Arc<Session>,
    path: Path,
    /// Moves packets from the session to the device. `None` once it
    /// reported why it stopped.
    receive: Option<BoxFuture<'static, End>>,
}

impl Live {
    fn start(
        session: Session,
        fallback: bool,
        link: &Arc<DeviceLink>,
        reporter: &Arc<Reporter>,
    ) -> Self {
        let session = Arc::new(session);
        let path = Path {
            transport: session.transport,
            fallback,
        };
        let receive = Box::pin(receive(session.clone(), link.clone(), reporter.clone()));
        Self {
            session,
            path,
            receive: Some(receive),
        }
    }
}

/// Moves packets from the session to the device until the session ends or
/// the device is gone. A packet that fails the inbound rules, or that the
/// device refuses, is dropped and counted; it never ends the session.
///
/// A device write can wait a long time, for example while the
/// application's queue is full. The session's end is watched during that
/// wait, and ends this side at once, dropping the packet. A new assignment
/// during the wait drops the write the next time it is polled, at the
/// latest when the queue drains, and the packet is checked again against
/// the new prefix.
async fn receive(session: Arc<Session>, link: Arc<DeviceLink>, reporter: Arc<Reporter>) -> End {
    let mut burst = 0;
    // Its seen version belongs to the prefix the packet was checked against.
    let mut checked = session.assignment.clone();
    loop {
        let pkt = match session.recv().await {
            Ok(p) => p,
            Err(e) => {
                return End {
                    error: e,
                    device: false,
                };
            }
        };
        loop {
            let prefix = checked.borrow_and_update().prefix;
            if let Err(why) = inbound(&pkt, prefix) {
                debug!(why, "dropping a packet from the provider");
                reporter.dropped();
                break;
            }
            let wrote = tokio::select! {
                biased;
                e = session.ended() => {
                    return End {
                        error: e,
                        device: false,
                    };
                }
                r = deliver(&link, &pkt, &checked) => r,
            };
            match wrote {
                // The assignment changed: check the packet again.
                None => continue,
                Some(Ok(())) => reporter.received(pkt.len()),
                Some(Err(e)) if device::is_gone(&e) => {
                    return End {
                        error: device_error(e),
                        device: true,
                    };
                }
                Some(Err(e)) => {
                    debug!(error = %e, "device refused a packet from the provider");
                    reporter.dropped();
                }
            }
            break;
        }
        // The provider can keep this side busy without a pause; the send
        // side and the timers share its task.
        burst += 1;
        if burst == RECEIVE_BURST {
            burst = 0;
            tokio::task::yield_now().await;
        }
    }
}

/// Writes `packet` to the device, unless the assignment changes after
/// `checked` last saw it. Returns `None` when it changed: the write is
/// dropped, and a dropped device write never writes its packet later.
async fn deliver(
    link: &DeviceLink,
    packet: &[u8],
    checked: &watch::Receiver<Assignment>,
) -> Option<io::Result<()>> {
    let mut write = std::pin::pin!(link.write(packet));
    std::future::poll_fn(|cx| {
        // The read lock is held while the write is polled, so a new
        // assignment can't land between this check and the write taking
        // the packet. A write blocked on a full queue is polled again when
        // the queue drains, and the check runs first. A
        // `packets_with_callback` function runs under this lock, which is
        // one reason it must return quickly.
        let seen = checked.borrow();
        if seen.has_changed() {
            return Poll::Ready(None);
        }
        write.as_mut().poll(cx).map(Some)
    })
    .await
}

/// The rules a packet from the provider passes before it goes to the
/// device: a whole IPv6 header, and a destination inside the assigned
/// prefix.
fn inbound(pkt: &[u8], prefix: Option<Ipv6Net>) -> Result<(), &'static str> {
    if pkt.len() < IPV6_HEADER || pkt[0] >> 4 != 6 {
        return Err("not an IPv6 packet");
    }
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&pkt[24..40]);
    match prefix {
        Some(p) if p.contains(&Ipv6Addr::from(dst)) => Ok(()),
        Some(_) => Err("destination outside the assigned prefix"),
        None => Err("no assigned prefix"),
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::{Notify, Semaphore, mpsc, watch};

    use super::*;
    use crate::client::{Client, State};
    use crate::credential::{ConnectorKey, CredentialSource, Static, TOKEN_LIFETIME, Target};
    use crate::device::{Device, DeviceIo, IoFuture};
    use crate::masque::capsule::parse_route_advertisement;
    use crate::masque::capsule::tests::range_v6;
    use crate::masque::packet::tests::ipv6;
    use crate::masque::session::{EndSignal, SendPermit, SessionIo};

    #[tokio::test(start_paused = true)]
    async fn selector_backs_off_and_resets() {
        let mut s = Selector {
            base: Duration::from_secs(30),
            wait: Duration::from_secs(30),
            skip_until: None,
        };
        assert_eq!(s.skipped_for(), None);
        s.h3_missed();
        assert_eq!(s.skipped_for(), Some(Duration::from_secs(30)));
        assert_eq!(s.h3_failed(), Duration::from_secs(60));
        for _ in 0..10 {
            s.h3_failed();
        }
        assert_eq!(s.wait, MAX_H3_RETRY);
        s.h3_up();
        assert_eq!(s.skipped_for(), None);
        assert_eq!(s.wait, Duration::from_secs(30));

        // A network change ends the skip and starts the wait over.
        s.h3_failed();
        assert_eq!(s.skipped_for(), Some(Duration::from_secs(60)));
        s.network_changed();
        assert_eq!((s.skipped_for(), s.wait), (None, Duration::from_secs(30)));

        // The wait grows to 15 minutes, or to `h3Retry` when that is longer.
        let mut long = Selector {
            base: Duration::from_secs(40 * 60),
            wait: Duration::from_secs(40 * 60),
            skip_until: None,
        };
        assert_eq!(long.h3_failed(), Duration::from_secs(40 * 60));
    }

    const PREFIX: &str = "2001:db8:1::/96";
    const LOCAL: &str = "2001:db8:1::1";
    const REMOTE: &str = "2001:db8:2::9";
    /// Longer than any wait in these tests; time is paused.
    const WAIT: Duration = Duration::from_secs(600);

    /// A session's packet path with the provider's end in the test's hands.
    struct FakeIo {
        sent: mpsc::UnboundedSender<Bytes>,
        inbound: tokio::sync::Mutex<mpsc::UnboundedReceiver<Bytes>>,
        window: Option<Arc<Semaphore>>,
        send_waiting: Arc<Notify>,
    }

    impl SessionIo for FakeIo {
        fn max_packet(&self) -> usize {
            1500
        }

        fn send<'a>(
            &'a self,
            packet: Bytes,
            permit: SendPermit<'a>,
        ) -> BoxFuture<'a, Result<SendOutcome, Error>> {
            Box::pin(async move {
                if let Some(window) = &self.window {
                    self.send_waiting.notify_one();
                    window.acquire().await.unwrap().forget();
                }
                permit.commit(|| {
                    let _ = self.sent.send(packet);
                    Ok(())
                })
            })
        }

        fn recv(&self) -> BoxFuture<'_, Result<Bytes, Error>> {
            Box::pin(async move {
                match self.inbound.lock().await.recv().await {
                    Some(p) => Ok(p),
                    None => std::future::pending().await,
                }
            })
        }
    }

    /// The provider's end of a fake session.
    struct Remote {
        end: EndSignal,
        sent: mpsc::UnboundedReceiver<Bytes>,
        inbound: mpsc::UnboundedSender<Bytes>,
        assignment: watch::Sender<Assignment>,
        window: Option<Arc<Semaphore>>,
        send_waiting: Arc<Notify>,
    }

    fn session(transport: Transport, stall: bool) -> (Session, Remote) {
        let route = range_v6(
            "2001:db8:2::".parse().unwrap(),
            "2001:db8:2::ff".parse().unwrap(),
            0,
        );
        let (assign_tx, assign_rx) = watch::channel(Assignment {
            prefix: Some(PREFIX.parse().unwrap()),
            ranges: Some(parse_route_advertisement(Bytes::from(route)).unwrap()),
        });
        let (sent_tx, sent_rx) = mpsc::unbounded_channel();
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (end, ended) = EndSignal::new();
        let window = stall.then(|| Arc::new(Semaphore::new(0)));
        let send_waiting = Arc::new(Notify::new());
        let io = FakeIo {
            sent: sent_tx,
            inbound: tokio::sync::Mutex::new(in_rx),
            window: window.clone(),
            send_waiting: send_waiting.clone(),
        };
        let s = Session::new(transport, assign_rx, Box::new(io), ended, Vec::new());
        let remote = Remote {
            end,
            sent: sent_rx,
            inbound: in_tx,
            assignment: assign_tx,
            window,
            send_waiting,
        };
        (s, remote)
    }

    fn tunnel() -> Tunnel {
        Tunnel::new(Config::new("masque.example.net", "ns/vpc")).unwrap()
    }

    fn no_dial<'a>() -> Upgrade<'a> {
        panic!("no move to HTTP/3 expected")
    }

    fn outbound_packet() -> Bytes {
        Bytes::from(ipv6(LOCAL, REMOTE, 100, 64))
    }

    fn inbound_packet() -> Bytes {
        Bytes::from(ipv6(REMOTE, LOCAL, 100, 64))
    }

    /// Runs `script` while the tunnel forwards; the tunnel must outlast it.
    async fn during<T>(forward: impl Future<Output = Error>, script: impl Future<Output = T>) -> T {
        tokio::pin!(forward);
        tokio::select! {
            e = &mut forward => panic!("the tunnel ended: {e}"),
            t = tokio::time::timeout(WAIT, script) => t.expect("the script did not finish"),
        }
    }

    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    async fn until(client: &Client, what: &str, cond: impl Fn(&Client) -> bool) {
        let start = Instant::now();
        while !cond(client) {
            assert!(start.elapsed() < WAIT, "never happened: {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // The HTTP/2 session ends while the move to HTTP/3 is dialing, and the
    // device has a packet. The loop must wait for the move rather than read
    // the packet, fail to send it, hold it and read it back without ever
    // yielding, which on a current-thread runtime hangs the process. The
    // runtime gets its own thread so that a hang fails the test.
    #[test]
    fn h2_end_during_move_back_does_not_spin() {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap();
            rt.block_on(h2_end_during_move_back());
            let _ = done_tx.send(());
        });
        match done_rx.recv_timeout(Duration::from_secs(30)) {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("the forward loop spun without yielding")
            }
            _ => {
                if let Err(panic) = thread.join() {
                    std::panic::resume_unwind(panic);
                }
            }
        }
    }

    // SESSION-10 at unit level: while the move to HTTP/3 dials, the HTTP/2
    // session's end, whether reason 3, reason 0, an unknown reason, no
    // `SESSION_END` or a reset, lets the move go on for its grace.
    #[tokio::test(start_paused = true)]
    async fn the_move_goes_on_after_the_old_session_ends_without_reason_1_or_2() {
        let ends = [
            Error::session_ended(3),
            Error::session_ended(0),
            Error::session_ended(9),
            Error::transient("provider closed HTTP/2"),
        ];
        for end in ends {
            let tunnel = tunnel();
            let (reporter, client) = Reporter::detached();
            let (dev, _tx, _rx) = Device::packets(4);
            let link = Arc::new(DeviceLink::new(dev));
            let (h2, h2_remote) = session(Transport::H2, false);
            let dial = || -> Upgrade<'_> { Box::pin(std::future::pending()) };
            let forward = tunnel.forward(h2, true, true, &dial, link, reporter);
            // The attempt must outlast the end, well inside the grace.
            during(forward, async move {
                until(&client, "fallback", |c| c.state() == State::Fallback).await;
                tokio::time::sleep(DEFAULT_H3_RETRY + Duration::from_secs(1)).await;
                h2_remote.end.end(end);
                tokio::time::sleep(Duration::from_secs(1)).await;
            })
            .await;
        }
    }

    // A move's new session that is refused, assigns nothing or ends with an
    // unremarkable reason only fails the move: the old session and the run
    // stay (SESSION-12 at unit level).
    #[tokio::test(start_paused = true)]
    async fn a_failed_move_keeps_the_old_session_and_the_run() {
        for refusal in [
            ErrorKind::IncompatibleContract {
                supported: vec!["0.1".into()],
            },
            ErrorKind::NoAssignment,
            ErrorKind::ProviderStatus { status: 404 },
            ErrorKind::Transient,
        ] {
            let tunnel = tunnel();
            let (reporter, client) = Reporter::detached();
            let (dev, _tx, _rx) = Device::packets(4);
            let link = Arc::new(DeviceLink::new(dev));
            let (h2, _h2_remote) = session(Transport::H2, false);
            let dial = || -> Upgrade<'_> {
                let kind = refusal.clone();
                Box::pin(async move { Err(DialError::new(Error::new(kind, "refused"))) })
            };
            let forward = tunnel.forward(h2, true, true, &dial, link, reporter);
            during(forward, async {
                until(&client, "fallback", |c| c.state() == State::Fallback).await;
                tokio::time::sleep(DEFAULT_H3_RETRY + Duration::from_secs(1)).await;
                assert_eq!(client.state(), State::Fallback);
            })
            .await;
        }
    }

    // SESSION-01, SESSION-11, SESSION-13 at unit level: during a move,
    // reason 1 or 2 on the old session ends the attempt at once.
    #[tokio::test(start_paused = true)]
    async fn reason_1_or_2_ends_the_attempt_during_a_move() {
        let ends = [
            (Error::session_ended(1), Some(1)),
            (Error::session_ended(2), Some(2)),
        ];
        for (end, reason) in ends {
            let tunnel = tunnel();
            let (reporter, client) = Reporter::detached();
            let (dev, _tx, _rx) = Device::packets(4);
            let link = Arc::new(DeviceLink::new(dev));
            let (h2, h2_remote) = session(Transport::H2, false);
            let dial = || -> Upgrade<'_> { Box::pin(std::future::pending()) };
            let forward = tunnel.forward(h2, true, true, &dial, link, reporter);
            let script = async move {
                until(&client, "fallback", |c| c.state() == State::Fallback).await;
                tokio::time::sleep(DEFAULT_H3_RETRY + Duration::from_secs(1)).await;
                h2_remote.end.end(end);
            };
            let (err, ()) = tokio::time::timeout(WAIT, async { tokio::join!(forward, script) })
                .await
                .expect("the attempt did not end");
            assert_eq!(err.session_end_reason(), reason, "{err}");
        }
    }

    async fn h2_end_during_move_back() {
        let tunnel = tunnel();
        let (reporter, client) = Reporter::detached();
        let (dev, tx, _rx) = Device::packets(4);
        let link = Arc::new(DeviceLink::new(dev));
        let (h2, h2_remote) = session(Transport::H2, false);
        let (h3, mut h3_remote) = session(Transport::H3, false);
        let admit = Arc::new(Notify::new());
        let next = Mutex::new(Some(h3));
        let dials = AtomicUsize::new(0);
        let dial = || -> Upgrade<'_> {
            dials.fetch_add(1, Ordering::SeqCst);
            let session = next.lock().unwrap().take();
            let admit = admit.clone();
            Box::pin(async move {
                admit.notified().await;
                Ok(session.expect("one dial"))
            })
        };
        let forward = tunnel.forward(h2, true, true, &dial, link, reporter);
        let got = during(forward, async {
            until(&client, "fallback", |c| c.state() == State::Fallback).await;
            tokio::time::sleep(DEFAULT_H3_RETRY + Duration::from_secs(1)).await;
            assert_eq!(dials.load(Ordering::SeqCst), 1);
            // The provider ends the HTTP/2 session with reason 3 as it
            // admits the client's new one.
            h2_remote.end.end(Error::session_ended(3));
            tx.send(outbound_packet()).await.unwrap();
            // Well inside the handoff grace.
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(client.state(), State::Fallback);
            admit.notify_one();
            let got = h3_remote.sent.recv().await.unwrap();
            settle().await;
            assert!(h3_remote.sent.try_recv().is_err(), "sent twice");
            got
        })
        .await;
        let mut want = outbound_packet().to_vec();
        want[7] -= 1;
        assert_eq!(&got[..], &want[..]);
        assert_eq!(client.state(), State::Up);
        assert_eq!(client.stats().packets_out, 1);
        assert_eq!(
            client.stats().path.map(|p| p.transport),
            Some(Transport::H3)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn move_back_resends_a_packet_stuck_on_http2() {
        let tunnel = tunnel();
        let (reporter, client) = Reporter::detached();
        let (dev, tx, _rx) = Device::packets(4);
        let link = Arc::new(DeviceLink::new(dev));
        let (h2, _h2_remote) = session(Transport::H2, true);
        let (h3, mut h3_remote) = session(Transport::H3, false);
        let next = Mutex::new(Some(h3));
        let dial = || -> Upgrade<'_> {
            let session = next.lock().unwrap().take();
            Box::pin(async move { Ok(session.expect("one dial")) })
        };
        let forward = tunnel.forward(h2, true, true, &dial, link, reporter);
        during(forward, async {
            tx.send(outbound_packet()).await.unwrap();
            let got = h3_remote.sent.recv().await.unwrap();
            assert_eq!(got.len(), 100);
            settle().await;
            assert!(h3_remote.sent.try_recv().is_err(), "sent twice");
        })
        .await;
        assert_eq!(client.state(), State::Up);
        assert_eq!(client.stats().packets_out, 1);
    }

    /// The Unix time the paused clock starts at.
    const EPOCH: u64 = 1_800_000_000;

    /// A Connector key that issues its tokens on the paused clock, with a
    /// count for a nonce. It keeps the issue time and nonce of each token it
    /// signed, so a fake provider can check a token's age as Galactic's
    /// authority does.
    struct PausedKey {
        key: ConnectorKey,
        start: Instant,
        signed: Mutex<Vec<(BearerToken, u64, u8)>>,
    }

    impl PausedKey {
        fn new() -> Self {
            let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
            let key = ConnectorKey::new(
                &seed,
                "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
                "ns/vpc",
            )
            .unwrap();
            Self {
                key,
                start: Instant::now(),
                signed: Mutex::new(Vec::new()),
            }
        }

        fn now(&self) -> u64 {
            EPOCH + self.start.elapsed().as_secs()
        }

        /// The issue time and nonce of `token`, if this source signed it.
        fn claims(&self, token: &BearerToken) -> Option<(u64, u8)> {
            let signed = self.signed.lock().unwrap();
            signed
                .iter()
                .find(|(t, _, _)| t == token)
                .map(|(_, iat, nonce)| (*iat, *nonce))
        }
    }

    impl CredentialSource for PausedKey {
        fn credential(&self) -> BoxFuture<'_, Result<BearerToken, Error>> {
            Box::pin(async { Err(Error::transient("needs a target")) })
        }

        fn credential_for<'a>(
            &'a self,
            target: &'a Target,
        ) -> BoxFuture<'a, Result<BearerToken, Error>> {
            Box::pin(async move {
                let mut signed = self.signed.lock().unwrap();
                let nonce = u8::try_from(signed.len()).unwrap();
                let iat = self.now();
                let token = self.key.sign_at(target.host(), iat, &[nonce; 16])?;
                let token = BearerToken::new(token.as_str())?;
                signed.push((token.clone(), iat, nonce));
                Ok(token)
            })
        }

        fn connector_key(&self) -> Option<&ConnectorKey> {
            Some(&self.key)
        }
    }

    type Dials = Arc<Mutex<Vec<(Transport, BearerToken)>>>;

    /// A tunnel whose dials go to fake sessions after `check` passes the
    /// token. The first HTTP/3 dial finds UDP blocked, so the tunnel comes
    /// up on HTTP/2 and moves back to HTTP/3 after `h3_retry`. It records
    /// every dial, and returns the provider's ends, which keep the sessions
    /// open.
    fn moving_tunnel(
        h3_retry: Duration,
        check: impl Fn(&BearerToken) -> Result<(), Error> + Send + Sync + 'static,
    ) -> (Tunnel, Dials, Vec<Remote>) {
        let config = Config::new("masque.example.net", "ns/vpc").with_h3_retry(Some(h3_retry));
        let mut tunnel = Tunnel::new(config).unwrap();
        let (h2, h2_remote) = session(Transport::H2, false);
        let (h3, h3_remote) = session(Transport::H3, false);
        let h2 = Mutex::new(Some(h2));
        let h3 = Mutex::new(Some(h3));
        let dials = Dials::default();
        let seen = dials.clone();
        tunnel.dialer = Some(Box::new(move |t, token| {
            let mut seen = seen.lock().unwrap();
            let first_h3 = t == Transport::H3 && !seen.iter().any(|(t, _)| *t == Transport::H3);
            seen.push((t, token.clone()));
            let result = if first_h3 {
                Err(DialError::new(Error::transient("UDP blocked")))
            } else if let Err(e) = check(&token) {
                Err(DialError::new(e))
            } else {
                let next = if t == Transport::H3 { &h3 } else { &h2 };
                Ok(next.lock().unwrap().take().expect("one dial per transport"))
            };
            Box::pin(async move { result })
        }));
        (tunnel, dials, vec![h2_remote, h3_remote])
    }

    // Issue 59: a Connector-key token lives at most 300 seconds, so a move
    // back to HTTP/3 more than 5 minutes into the attempt signs a new one,
    // and the provider, which refuses an expired token, admits it.
    #[tokio::test(start_paused = true)]
    async fn a_late_move_back_signs_a_fresh_connector_key_token() {
        const MOVE_AFTER: Duration = Duration::from_secs(310);
        let key = Arc::new(PausedKey::new());
        let checker = key.clone();
        let (tunnel, dials, _remotes) = moving_tunnel(MOVE_AFTER, move |token| {
            let Some((iat, _)) = checker.claims(token) else {
                return Err(Error::credential_refused(401, "unknown token"));
            };
            if checker.now() >= iat + TOKEN_LIFETIME.as_secs() {
                return Err(Error::credential_refused(401, "expired token"));
            }
            Ok(())
        });
        let source: Arc<dyn CredentialSource> = key.clone();
        let target = Target::new("masque.example.net", "ns/vpc");
        let first = source.credential_for(&target).await.unwrap();
        let credential = Credential::new(first, &source, &target);
        let (reporter, client) = Reporter::detached();
        let (dev, _tx, _rx) = Device::packets(4);
        let link = Arc::new(DeviceLink::new(dev));
        let attempt = tunnel.attempt(&credential, link, reporter);
        during(attempt, async {
            until(&client, "fallback", |c| c.state() == State::Fallback).await;
            until(&client, "the move back to HTTP/3", |c| {
                c.state() == State::Up
            })
            .await;
        })
        .await;

        let dials = dials.lock().unwrap().clone();
        let transports: Vec<Transport> = dials.iter().map(|(t, _)| *t).collect();
        assert_eq!(transports, [Transport::H3, Transport::H2, Transport::H3]);
        let claims: Vec<(u64, u8)> = dials.iter().map(|(_, t)| key.claims(t).unwrap()).collect();
        let (iat, nonce) = claims[2];
        assert!(
            claims[..2].iter().all(|(_, n)| *n != nonce),
            "the move reused a nonce: {claims:?}"
        );
        assert!(
            iat >= claims[1].0 + MOVE_AFTER.as_secs(),
            "the move's token was issued before the move: {claims:?}"
        );
    }

    // Other sources are asked once per attempt: a move dials with the
    // attempt's token.
    #[tokio::test(start_paused = true)]
    async fn a_move_back_reuses_the_token_of_other_sources() {
        let (tunnel, dials, _remotes) = moving_tunnel(DEFAULT_H3_RETRY, |_| Ok(()));
        let source: Arc<dyn CredentialSource> = Arc::new(Static::new("tok").unwrap());
        let target = Target::new("masque.example.net", "ns/vpc");
        let first = source.credential_for(&target).await.unwrap();
        let credential = Credential::new(first, &source, &target);
        let (reporter, client) = Reporter::detached();
        let (dev, _tx, _rx) = Device::packets(4);
        let link = Arc::new(DeviceLink::new(dev));
        let attempt = tunnel.attempt(&credential, link, reporter);
        during(attempt, async {
            until(&client, "fallback", |c| c.state() == State::Fallback).await;
            until(&client, "the move back to HTTP/3", |c| {
                c.state() == State::Up
            })
            .await;
        })
        .await;

        let dials = dials.lock().unwrap().clone();
        assert_eq!(dials.len(), 3);
        let tok = BearerToken::new("tok").unwrap();
        assert!(dials.iter().all(|(_, t)| *t == tok));
    }

    // A send waiting on HTTP/2 flow control must not stop the loop from
    // following the provider or noticing that the session ended.
    #[tokio::test(start_paused = true)]
    async fn stalled_send_keeps_the_loop_running() {
        let tunnel = tunnel();
        let (reporter, client) = Reporter::detached();
        let (dev, tx, _rx) = Device::packets(4);
        let link = Arc::new(DeviceLink::new(dev));
        let (h2, remote) = session(Transport::H2, true);
        let forward = tunnel.forward(h2, false, false, &no_dial, link, reporter);
        let moved: Ipv6Net = "2001:db8:5::/96".parse().unwrap();
        let script = async {
            tx.send(outbound_packet()).await.unwrap();
            remote.send_waiting.notified().await;
            remote.assignment.send_modify(|a| a.prefix = Some(moved));
            until(&client, "network update and packet drop", |c| {
                c.network().is_some_and(|n| n.prefix == moved) && c.stats().dropped == 1
            })
            .await;
            remote.end.end(Error::transient("provider closed"));
            Instant::now()
        };
        let (err, ended_at) = tokio::time::timeout(WAIT, async { tokio::join!(forward, script) })
            .await
            .expect("the loop was stuck behind the send");
        assert!(err.to_string().contains("provider closed"), "{err}");
        assert!(ended_at.elapsed() < Duration::from_secs(1));
        assert_eq!(client.stats().packets_out, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn route_update_discards_a_packet_waiting_for_flow_control() {
        let tunnel = tunnel();
        let (reporter, client) = Reporter::detached();
        let (dev, tx, _rx) = Device::packets(4);
        let link = Arc::new(DeviceLink::new(dev));
        let (h2, mut remote) = session(Transport::H2, true);
        let forward = tunnel.forward(h2, false, false, &no_dial, link, reporter);
        during(forward, async {
            tx.send(outbound_packet()).await.unwrap();
            remote.send_waiting.notified().await;
            remote
                .assignment
                .send_modify(|a| a.ranges = Some(Vec::new()));
            remote.window.as_ref().unwrap().add_permits(1);

            until(&client, "route withdrawal and packet drop", |c| {
                c.network().is_some_and(|n| n.routes.is_empty()) && c.stats().dropped == 1
            })
            .await;
            assert!(remote.sent.try_recv().is_err());
            assert_eq!(client.stats().packets_out, 0);
        })
        .await;
    }

    #[tokio::test]
    async fn transport_checks_the_policy_before_enqueue() {
        let (h2, mut remote) = session(Transport::H2, true);
        let send = h2.send(outbound_packet(), h2.assignment.clone());
        tokio::pin!(send);
        tokio::select! {
            _ = remote.send_waiting.notified() => {}
            _ = &mut send => panic!("send should still be waiting for flow control"),
        }
        remote
            .assignment
            .send_modify(|a| a.ranges = Some(Vec::new()));
        remote.window.as_ref().unwrap().add_permits(1);
        assert!(matches!(
            send.await.unwrap(),
            SendOutcome::AssignmentChanged
        ));
        assert!(remote.sent.try_recv().is_err());
    }

    // A Packet Too Big that the application doesn't take must not stop
    // the loop: it is dropped after a wait.
    #[tokio::test(start_paused = true)]
    async fn untaken_packet_too_big_keeps_the_loop_running() {
        let tunnel = tunnel();
        let (reporter, client) = Reporter::detached();
        let (dev, tx, mut rx) = Device::packets(1);
        let link = Arc::new(DeviceLink::new(dev));
        let (h3, mut remote) = session(Transport::H3, false);
        let forward = tunnel.forward(h3, false, false, &no_dial, link, reporter);
        during(forward, async {
            // Fill the application's queue, which nothing reads.
            remote.inbound.send(inbound_packet()).unwrap();
            until(&client, "inbound packet", |c| c.stats().packets_in == 1).await;
            let big = Bytes::from(ipv6(LOCAL, REMOTE, 1600, 64));
            tx.send(big).await.unwrap();
            tx.send(outbound_packet()).await.unwrap();
            let start = Instant::now();
            let got = remote.sent.recv().await.unwrap();
            assert_eq!(got.len(), 100);
            assert_eq!(start.elapsed(), REPLY_WAIT);
        })
        .await;
        assert_eq!(client.stats().dropped, 1);
        assert_eq!(rx.try_recv().unwrap(), inbound_packet());
        assert!(rx.try_recv().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn packet_too_big_reaches_the_application() {
        let tunnel = tunnel();
        let (reporter, client) = Reporter::detached();
        let (dev, tx, mut rx) = Device::packets(4);
        let link = Arc::new(DeviceLink::new(dev));
        let (h3, _remote) = session(Transport::H3, false);
        let forward = tunnel.forward(h3, false, false, &no_dial, link, reporter);
        let ptb = during(forward, async {
            tx.send(Bytes::from(ipv6(LOCAL, REMOTE, 1600, 64)))
                .await
                .unwrap();
            rx.recv().await.unwrap()
        })
        .await;
        assert_eq!(ptb.len(), 1280);
        assert_eq!(ptb[40], 2);
        assert_eq!(client.stats().dropped, 1);
    }

    #[test]
    fn off_route_logs_info_first_then_rate_limited_debug() {
        let mut log = OffRouteLog::default();
        let a: Ipv6Addr = "2001:db8:fe::1".parse().unwrap();
        let b: Ipv6Addr = "2001:db8:fe::2".parse().unwrap();
        let t = Instant::now();
        assert_eq!(log.record(a, t), OffRouteLine::Info);
        assert_eq!(log.record(b, t), OffRouteLine::Info);
        assert_eq!(log.record(a, t), OffRouteLine::Debug { suppressed: 0 });
        assert_eq!(log.record(a, t), OffRouteLine::Quiet);
        assert_eq!(log.record(b, t), OffRouteLine::Quiet);
        let later = t + OFF_ROUTE_DEBUG_EVERY - Duration::from_millis(1);
        assert_eq!(log.record(a, later), OffRouteLine::Quiet);
        let after = t + OFF_ROUTE_DEBUG_EVERY;
        assert_eq!(log.record(b, after), OffRouteLine::Debug { suppressed: 3 });
        assert_eq!(log.record(a, after), OffRouteLine::Quiet);
    }

    #[test]
    fn off_route_remembers_a_bounded_set() {
        let mut log = OffRouteLog::default();
        let t = Instant::now();
        let addr = |i: usize| Ipv6Addr::from((0x2001_0db8_00fe_u128 << 80) | i as u128);
        for i in 0..OFF_ROUTE_SEEN * 4 {
            assert_eq!(log.record(addr(i), t), OffRouteLine::Info);
        }
        assert_eq!(log.seen.len(), OFF_ROUTE_SEEN);
        // The oldest were forgotten; the most recent are still known.
        assert_eq!(log.record(addr(0), t), OffRouteLine::Info);
        assert_ne!(
            log.record(addr(OFF_ROUTE_SEEN * 4 - 1), t),
            OffRouteLine::Info
        );
        assert_eq!(log.seen.len(), OFF_ROUTE_SEEN);
    }

    /// Collects what a `tracing` subscriber writes.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    // Packets to an address outside the routes: the first drop names the
    // address at info, later ones log at debug at most once per interval,
    // and every one is counted.
    #[tokio::test(start_paused = true)]
    async fn off_route_drops_log_the_destination_once_and_count_every_packet() {
        let logs = Captured::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let tunnel = tunnel();
        let (reporter, client) = Reporter::detached();
        let (dev, tx, _rx) = Device::packets(4);
        let link = Arc::new(DeviceLink::new(dev));
        let (h3, mut remote) = session(Transport::H3, false);
        let forward = tunnel.forward(h3, false, false, &no_dial, link, reporter);
        const OFF_ROUTE: &str = "2001:db8:9::1";
        const SENT: u64 = 20;
        during(forward, async {
            for _ in 0..SENT {
                tx.send(Bytes::from(ipv6(LOCAL, OFF_ROUTE, 100, 64)))
                    .await
                    .unwrap();
            }
            until(&client, "every drop counted", |c| c.stats().dropped == SENT).await;
        })
        .await;
        assert!(remote.sent.try_recv().is_err());
        assert_eq!(client.stats().packets_out, 0);

        let out = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = out
            .lines()
            .filter(|l| l.contains("outside the assigned routes"))
            .collect();
        let info: Vec<&&str> = lines.iter().filter(|l| l.contains(" INFO ")).collect();
        let debug: Vec<&&str> = lines.iter().filter(|l| l.contains("DEBUG")).collect();
        assert_eq!(info.len(), 1, "{out}");
        assert!(info[0].contains(OFF_ROUTE), "{out}");
        // Every packet arrived within one interval: one debug line, the
        // rest suppressed.
        assert_eq!(debug.len(), 1, "{out}");
        assert!(debug[0].contains(OFF_ROUTE), "{out}");
    }

    /// A device that refuses its first write the way a TUN interface
    /// refuses a packet, and keeps the rest.
    struct Picky {
        writes: AtomicUsize,
        kept: Mutex<Vec<Bytes>>,
    }

    impl DeviceIo for Arc<Picky> {
        fn read(&self) -> IoFuture<'_, Bytes> {
            Box::pin(std::future::pending())
        }

        fn write<'a>(&'a self, packet: &'a [u8]) -> IoFuture<'a, ()> {
            Box::pin(async move {
                if self.writes.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "EINVAL"));
                }
                self.kept
                    .lock()
                    .unwrap()
                    .push(Bytes::copy_from_slice(packet));
                Ok(())
            })
        }
    }

    // Packets from the provider that fail the inbound rules, or that the
    // device refuses, are dropped; the tunnel stays up.
    #[tokio::test(start_paused = true)]
    async fn refused_inbound_packets_are_dropped() {
        let tunnel = tunnel();
        let (reporter, client) = Reporter::detached();
        let picky = Arc::new(Picky {
            writes: AtomicUsize::new(0),
            kept: Mutex::new(Vec::new()),
        });
        let link = Arc::new(DeviceLink::new(Device::from_io(picky.clone(), "test")));
        let (h3, remote) = session(Transport::H3, false);
        let forward = tunnel.forward(h3, false, false, &no_dial, link, reporter);
        during(forward, async {
            for bad in [
                Bytes::new(),
                Bytes::from_static(&[0x45; 60]),
                Bytes::from_static(&[0x60; 10]),
                Bytes::from(ipv6(REMOTE, "2001:db8:9::1", 100, 64)),
            ] {
                remote.inbound.send(bad).unwrap();
            }
            // The device refuses the first packet it is given.
            remote.inbound.send(inbound_packet()).unwrap();
            remote.inbound.send(inbound_packet()).unwrap();
            until(&client, "delivery", |c| c.stats().packets_in == 1).await;
            settle().await;
        })
        .await;
        assert_eq!(client.stats().dropped, 5);
        assert_eq!(client.stats().bytes_in, 100);
        assert_eq!(*picky.kept.lock().unwrap(), vec![inbound_packet()]);
        assert_eq!(picky.writes.load(Ordering::SeqCst), 2);
        assert_eq!(client.state(), State::Up);
    }

    // The application doesn't read its one-packet queue: the first packet
    // from the provider fills it and the second waits for room. A session
    // end must still end the attempt, with the queue still full.
    #[tokio::test(start_paused = true)]
    async fn session_end_is_seen_while_the_device_is_full() {
        for transport in [Transport::H2, Transport::H3] {
            let tunnel = tunnel();
            let (reporter, client) = Reporter::detached();
            let (dev, _tx, mut rx) = Device::packets(1);
            let link = Arc::new(DeviceLink::new(dev));
            let (s, remote) = session(transport, false);
            let forward = tunnel.forward(s, false, false, &no_dial, link, reporter);
            let script = async {
                remote.inbound.send(inbound_packet()).unwrap();
                remote.inbound.send(inbound_packet()).unwrap();
                until(&client, "first delivery", |c| c.stats().packets_in == 1).await;
                settle().await;
                remote.end.end(Error::session_ended(1));
            };
            let (err, ()) = tokio::time::timeout(WAIT, async { tokio::join!(forward, script) })
                .await
                .unwrap_or_else(|_| panic!("{transport}: the end was not seen"));
            assert_eq!(err.kind(), &ErrorKind::Replaced, "{transport}: {err}");
            assert_eq!(rx.try_recv(), Some(inbound_packet()));
            assert!(
                rx.try_recv().is_none(),
                "{transport}: delivered after the end"
            );
            assert_eq!(client.stats().packets_in, 1);
        }
    }

    // A packet waiting for room in a full device queue was checked against
    // the old prefix. Once the provider assigns a new one, draining the
    // queue must not let that packet through.
    #[tokio::test(start_paused = true)]
    async fn a_new_prefix_cancels_a_delivery_waiting_for_the_device() {
        for transport in [Transport::H2, Transport::H3] {
            let tunnel = tunnel();
            let (reporter, client) = Reporter::detached();
            let (dev, _tx, mut rx) = Device::packets(1);
            let link = Arc::new(DeviceLink::new(dev));
            let (s, remote) = session(transport, false);
            let forward = tunnel.forward(s, false, false, &no_dial, link, reporter);
            let moved: Ipv6Net = "2001:db8:5::/96".parse().unwrap();
            let fresh = Bytes::from(ipv6(REMOTE, "2001:db8:5::1", 100, 64));
            during(forward, async {
                remote.inbound.send(inbound_packet()).unwrap();
                remote.inbound.send(inbound_packet()).unwrap();
                until(&client, "first delivery", |c| c.stats().packets_in == 1).await;
                settle().await;
                remote.assignment.send_modify(|a| a.prefix = Some(moved));
                until(&client, "the new network", |c| {
                    c.network().is_some_and(|n| n.prefix == moved)
                })
                .await;
                assert_eq!(rx.recv().await, Some(inbound_packet()));
                settle().await;
                remote.inbound.send(fresh.clone()).unwrap();
                assert_eq!(rx.recv().await, Some(fresh.clone()), "{transport}");
            })
            .await;
            assert_eq!(client.stats().packets_in, 2);
            assert_eq!(client.stats().dropped, 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_device_that_is_gone_ends_the_tunnel() {
        let tunnel = tunnel();
        let (reporter, _client) = Reporter::detached();
        let (dev, _tx, rx) = Device::packets(1);
        drop(rx);
        let link = Arc::new(DeviceLink::new(dev));
        let (h3, remote) = session(Transport::H3, false);
        remote.inbound.send(inbound_packet()).unwrap();
        let forward = tunnel.forward(h3, false, false, &no_dial, link, reporter);
        let err = tokio::time::timeout(WAIT, forward).await.unwrap();
        assert_eq!(err.kind(), &ErrorKind::Device);
    }

    // The receive side runs inside the forward future, so dropping the
    // future ends deliveries at once: nothing is left running to make one.
    #[tokio::test(start_paused = true)]
    async fn nothing_reaches_the_device_after_the_future_is_dropped() {
        let tunnel = tunnel();
        let (reporter, client) = Reporter::detached();
        let delivered = Arc::new(AtomicUsize::new(0));
        let d = delivered.clone();
        let (dev, _tx) = Device::packets_with_callback(1, move |_| {
            d.fetch_add(1, Ordering::SeqCst);
        });
        let link = Arc::new(DeviceLink::new(dev));
        let (h3, remote) = session(Transport::H3, false);
        let forward = tunnel.forward(h3, false, false, &no_dial, link, reporter);
        during(forward, async {
            remote.inbound.send(inbound_packet()).unwrap();
            until(&client, "delivery", |c| c.stats().packets_in == 1).await;
        })
        .await;
        // The session went with the future, so its queue may be closed.
        for _ in 0..3 {
            let _ = remote.inbound.send(inbound_packet());
        }
        settle().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(delivered.load(Ordering::SeqCst), 1);
        assert_eq!(client.stats().packets_in, 1);
    }

    // A flood from the provider must leave the send side its turns.
    #[tokio::test(start_paused = true)]
    async fn inbound_flood_does_not_starve_outbound() {
        let tunnel = tunnel();
        let (reporter, client) = Reporter::detached();
        let (dev, tx) = Device::packets_with_callback(4, |_| {});
        let link = Arc::new(DeviceLink::new(dev));
        let (h3, mut remote) = session(Transport::H3, false);
        let total = u64::from(RECEIVE_BURST) * 20;
        for _ in 0..total {
            remote.inbound.send(inbound_packet()).unwrap();
        }
        let forward = tunnel.forward(h3, false, false, &no_dial, link, reporter);
        during(forward, async {
            tx.send(outbound_packet()).await.unwrap();
            remote.sent.recv().await.unwrap();
            assert!(client.stats().packets_in < total, "the flood ran first");
            until(&client, "the flood", |c| c.stats().packets_in == total).await;
        })
        .await;
    }

    #[test]
    fn inbound_rules() {
        let prefix: Option<Ipv6Net> = Some(PREFIX.parse().unwrap());
        assert_eq!(inbound(&inbound_packet(), prefix), Ok(()));
        assert!(inbound(&[], prefix).is_err());
        assert!(inbound(&[0x60; 39], prefix).is_err());
        assert!(inbound(&[0x45; 60], prefix).is_err());
        assert!(inbound(&ipv6(REMOTE, "2001:db8:1:1::1", 60, 64), prefix).is_err());
        assert!(inbound(&ipv6(REMOTE, "ff02::1", 60, 64), prefix).is_err());
        assert!(inbound(&inbound_packet(), None).is_err());
        // A header alone is a whole packet.
        assert_eq!(inbound(&ipv6(REMOTE, LOCAL, 40, 1), prefix), Ok(()));
    }
}
