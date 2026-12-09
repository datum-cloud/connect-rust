// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! One CONNECT-IP session, on either transport: the capsules it reads, the
//! network it was assigned, and the packets it carries.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ipnet::Ipv6Net;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::debug;

use super::assign;
use super::capsule::{self, AddressRange, Decoder};
use super::config::Timers;
use crate::credential::BoxFuture;
use crate::error::{Error, ErrorKind};
use crate::network::{Network, Transport};

/// What the provider has assigned so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Assignment {
    pub(crate) prefix: Option<Ipv6Net>,
    pub(crate) ranges: Option<Vec<AddressRange>>,
}

impl Assignment {
    pub(crate) fn network(&self) -> Option<Network> {
        self.prefix
            .map(|p| assign::build(p, self.ranges.as_deref().unwrap_or(&[])))
    }
}

/// A transport's packet path.
pub(crate) trait SessionIo: Send + Sync {
    /// The largest IP packet the path carries.
    fn max_packet(&self) -> usize;
    /// Sends one packet that passed the packet rules. Use the permit when
    /// handing the packet to the transport, after any flow-control wait.
    fn send<'a>(
        &'a self,
        packet: Bytes,
        permit: SendPermit<'a>,
    ) -> BoxFuture<'a, Result<SendOutcome, Error>>;
    /// Receives the next IP packet on context ID 0.
    fn recv(&self) -> BoxFuture<'_, Result<Bytes, Error>>;
}

/// Whether the transport accepted a packet under the current policy.
pub(crate) enum SendOutcome {
    Sent,
    AssignmentChanged,
}

/// The session state against which an outbound packet was checked.
pub(crate) struct SendPermit<'a> {
    assignment: watch::Receiver<Assignment>,
    ended: &'a watch::Receiver<Option<Error>>,
}

impl SendPermit<'_> {
    pub(crate) fn commit(
        self,
        send: impl FnOnce() -> Result<(), Error>,
    ) -> Result<SendOutcome, Error> {
        // Hold both read locks through synchronous enqueue. Neither a route
        // update nor a session end can land between this check and the send.
        let assignment = self.assignment.borrow();
        let ended = self.ended.borrow();
        if let Some(e) = ended.as_ref() {
            return Err(e.clone());
        }
        if assignment.has_changed()
            || assignment.prefix.is_none()
            || self.assignment.has_changed().is_err()
        {
            return Ok(SendOutcome::AssignmentChanged);
        }
        send()?;
        Ok(SendOutcome::Sent)
    }
}

/// Aborts a background task when dropped.
pub(crate) struct AbortOnDrop(pub(crate) JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Records why a session ended; the first reason wins.
#[derive(Clone)]
pub(crate) struct EndSignal(Arc<watch::Sender<Option<Error>>>);

impl EndSignal {
    pub(crate) fn new() -> (Self, watch::Receiver<Option<Error>>) {
        let (tx, rx) = watch::channel(None);
        (Self(Arc::new(tx)), rx)
    }

    pub(crate) fn end(&self, err: Error) {
        self.0.send_if_modified(|cur| {
            if cur.is_none() {
                *cur = Some(err);
                true
            } else {
                false
            }
        });
    }
}

/// An open session.
pub(crate) struct Session {
    pub(crate) transport: Transport,
    pub(crate) assignment: watch::Receiver<Assignment>,
    io: Box<dyn SessionIo>,
    ended: watch::Receiver<Option<Error>>,
    _tasks: Vec<AbortOnDrop>,
}

impl Session {
    pub(crate) fn new(
        transport: Transport,
        assignment: watch::Receiver<Assignment>,
        io: Box<dyn SessionIo>,
        ended: watch::Receiver<Option<Error>>,
        tasks: Vec<AbortOnDrop>,
    ) -> Self {
        Self {
            transport,
            assignment,
            io,
            ended,
            _tasks: tasks,
        }
    }

    pub(crate) fn max_packet(&self) -> usize {
        self.io.max_packet()
    }

    pub(crate) async fn send(
        &self,
        packet: Bytes,
        assignment: watch::Receiver<Assignment>,
    ) -> Result<SendOutcome, Error> {
        if let Some(e) = self.ended.borrow().clone() {
            return Err(e);
        }
        self.io
            .send(
                packet,
                SendPermit {
                    assignment,
                    ended: &self.ended,
                },
            )
            .await
    }

    /// Receives the next packet, or why the session ended.
    pub(crate) async fn recv(&self) -> Result<Bytes, Error> {
        tokio::select! {
            e = self.ended() => Err(e),
            // A recorded reason says more than the transport's own error.
            r = self.io.recv() => r.map_err(|e| self.ended.borrow().clone().unwrap_or(e)),
        }
    }

    /// Resolves when the session ends, with why.
    pub(crate) async fn ended(&self) -> Error {
        let mut rx = self.ended.clone();
        match rx.wait_for(|e| e.is_some()).await {
            Ok(e) => e
                .clone()
                .unwrap_or_else(|| Error::transient("masque: session ended")),
            Err(_) => Error::transient("masque: session ended"),
        }
    }
}

/// The bytes of a request stream's body, chunk by chunk.
pub(crate) trait ChunkSource: Send {
    /// The next chunk, or `None` when the stream ends.
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, Error>>;
}

/// Reads the capsule stream until it ends or breaks the rules, publishing
/// every assignment and route change, and handing DATAGRAM capsules on
/// context ID 0 to `datagrams` (HTTP/2 only). It returns why the stream
/// ended.
pub(crate) async fn read_capsules(
    mut source: impl ChunkSource,
    assignment: watch::Sender<Assignment>,
    datagrams: Option<mpsc::Sender<Bytes>>,
) -> Error {
    let mut dec = Decoder::default();
    // The reason the provider gave for ending the session. It counts only
    // when the stream then closes cleanly: a reset loses it.
    let mut reason: Option<u64> = None;
    loop {
        let chunk = match source.next_chunk().await {
            Ok(Some(c)) => c,
            Ok(None) => {
                return match reason {
                    Some(r) => Error::session_ended(r),
                    None => Error::transient("masque: provider ended the session"),
                };
            }
            Err(e) => return e,
        };
        dec.push(&chunk);
        loop {
            let (typ, value) = match dec.next() {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(m) => return Error::transient(format!("masque: {m}")),
            };
            match typ {
                capsule::DATAGRAM => {
                    let Some(tx) = &datagrams else { continue };
                    match capsule::split_context(value) {
                        Ok((0, packet)) => {
                            // A full queue drops the packet rather than
                            // stall the capsule stream.
                            if tx.try_send(packet).is_err() {
                                debug!("receive queue full; dropping a packet");
                            }
                        }
                        Ok(_) => {} // another context, such as an MTU probe
                        Err(m) => return Error::transient(format!("masque: {m}")),
                    }
                }
                capsule::ADDRESS_ASSIGN => {
                    let assigned = match capsule::parse_address_assign(value) {
                        Ok(a) => a,
                        Err(m) => return Error::transient(format!("masque: {m}")),
                    };
                    let prefix = assign::first_v6_prefix(&assigned);
                    let had = assignment.borrow().prefix.is_some();
                    assignment.send_if_modified(|a| {
                        let changed = a.prefix != prefix;
                        a.prefix = prefix;
                        changed
                    });
                    if had && prefix.is_none() {
                        return Error::new(
                            ErrorKind::NoAssignment,
                            "masque: provider withdrew the IPv6 assignment",
                        );
                    }
                }
                capsule::ROUTE_ADVERTISEMENT => {
                    let ranges = match capsule::parse_route_advertisement(value) {
                        Ok(r) => r,
                        Err(m) => return Error::transient(format!("masque: {m}")),
                    };
                    assignment.send_if_modified(|a| {
                        let changed = a.ranges.as_ref() != Some(&ranges);
                        a.ranges = Some(ranges);
                        changed
                    });
                }
                capsule::SESSION_END => {
                    // An empty capsule gives no reason; the first one counts.
                    reason.get_or_insert(capsule::session_end_reason(&value));
                }
                _ => {} // unknown capsule types are skipped
            }
        }
    }
}

/// Why a session ended, from what a wait on the end signal returned.
fn ended_error(e: Result<watch::Ref<'_, Option<Error>>, watch::error::RecvError>) -> Error {
    match e {
        Ok(e) => e
            .clone()
            .unwrap_or_else(|| Error::transient("masque: session ended")),
        Err(_) => Error::transient("masque: session ended"),
    }
}

/// Waits for the provider's IPv6 assignment, then briefly for its routes.
pub(crate) async fn await_network(
    assignment: &mut watch::Receiver<Assignment>,
    ended: &mut watch::Receiver<Option<Error>>,
    timers: &Timers,
) -> Result<(), Error> {
    let assigned = async {
        // Some(why) when the session ended first, None when the assignment
        // channel closed.
        let first = tokio::select! {
            r = assignment.wait_for(|a| a.prefix.is_some()) => match r {
                Ok(_) => return Ok(()),
                Err(_) => None,
            },
            e = ended.wait_for(|e| e.is_some()) => Some(ended_error(e)),
        };
        match first {
            Some(why) => Err(why),
            None => Err(end_reason(ended).await),
        }
    };
    match tokio::time::timeout(timers.assignment_wait, assigned).await {
        Err(_) => {
            return Err(Error::new(
                ErrorKind::NoAssignment,
                format!(
                    "masque: provider assigned no IPv6 address within {:?}",
                    timers.assignment_wait
                ),
            ));
        }
        Ok(r) => r?,
    }
    // A network without routes is valid, so the grace only bounds the wait.
    // The session may end during it: then it must not come up, and its
    // reason decides what happens next.
    let _ = tokio::time::timeout(timers.route_grace, async {
        tokio::select! {
            _ = async { assignment.wait_for(|a| a.ranges.is_some()).await.is_ok() } => {}
            // Without a sender the end signal can't fire, so it must not
            // cut the grace short.
            closed = async { ended.wait_for(|e| e.is_some()).await.is_err() } => if closed {
                std::future::pending::<()>().await;
            },
        }
    })
    .await;
    if ended.borrow().is_some() || assignment.has_changed().is_err() {
        return Err(end_reason(ended).await);
    }
    Ok(())
}

/// Why a session ended. The capsule reader drops the assignment as it
/// returns, just before it records why the session ended, so this waits a
/// moment for the reason, which says more than the closed channel does.
async fn end_reason(ended: &mut watch::Receiver<Option<Error>>) -> Error {
    match tokio::time::timeout(Duration::from_secs(1), ended.wait_for(|e| e.is_some())).await {
        Ok(e) => ended_error(e),
        Err(_) => Error::transient("masque: session ended"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masque::capsule::tests::{assign_v6, capsule, range_v6};
    use std::collections::VecDeque;

    struct Chunks(VecDeque<Bytes>, bool);

    impl ChunkSource for Chunks {
        fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, Error>> {
            let c = self.0.pop_front();
            let end = self.1;
            Box::pin(async move {
                match c {
                    Some(c) => Ok(Some(c)),
                    None if end => Ok(None),
                    None => Err(Error::transient("stop")),
                }
            })
        }
    }

    async fn run(chunks: Vec<Vec<u8>>, end: bool) -> (Error, Assignment, Vec<Bytes>) {
        let q: VecDeque<_> = chunks.into_iter().map(Bytes::from).collect();
        let (tx, rx) = watch::channel(Assignment::default());
        let (dtx, mut drx) = mpsc::channel(8);
        let err = read_capsules(Chunks(q, end), tx, Some(dtx)).await;
        let mut got = Vec::new();
        while let Ok(p) = drx.try_recv() {
            got.push(p);
        }
        let a = rx.borrow().clone();
        (err, a, got)
    }

    #[tokio::test]
    async fn builds_assignment_and_forwards_datagrams() {
        let mut dg = vec![0u8]; // context 0
        dg.extend_from_slice(b"ip");
        let mut probe = vec![2u8];
        probe.extend_from_slice(b"mtu");
        let (err, a, got) = run(
            vec![
                capsule(1, &assign_v6("2001:db8:1::".parse().unwrap(), 96)),
                capsule(
                    3,
                    &range_v6(
                        "2001:db8:ff::".parse().unwrap(),
                        "2001:db8:ff::ff".parse().unwrap(),
                        0,
                    ),
                ),
                capsule(0, &dg),
                capsule(0, &probe),
                capsule(0x41, b"ignored"),
            ],
            true,
        )
        .await;
        assert!(err.to_string().contains("ended the session"));
        let nw = a.network().unwrap();
        assert_eq!(
            nw.address,
            "2001:db8:1::1".parse::<std::net::Ipv6Addr>().unwrap()
        );
        assert_eq!(nw.routes, vec!["2001:db8:ff::/120".parse().unwrap()]);
        assert_eq!(got, vec![Bytes::from_static(b"ip")]);
    }

    // MASQUE-18 at unit level.
    #[tokio::test]
    async fn malformed_capsule_ends() {
        let (err, _, _) = run(vec![capsule(1, &[0, 6, 1])], false).await;
        assert!(err.to_string().contains("malformed"));
    }

    #[tokio::test]
    async fn withdrawn_v6_assignment_ends() {
        let mut v4 = vec![0u8, 4, 192, 0, 2, 1];
        v4.push(32);
        let (err, a, _) = run(
            vec![
                capsule(1, &assign_v6("2001:db8::".parse().unwrap(), 96)),
                capsule(1, &v4),
            ],
            false,
        )
        .await;
        assert!(err.to_string().contains("withdrew"));
        assert_eq!(err.kind(), &ErrorKind::NoAssignment);
        assert_eq!(a.prefix, None);
    }

    // SESSION-03 at unit level: no capsule, an empty one, or a reset gives no
    // reason; otherwise the reason is the first varint.
    #[tokio::test]
    async fn session_end_reason_reaches_the_error() {
        use crate::masque::capsule::SESSION_END;
        for (value, want) in [
            (vec![1u8], Some(1)),
            (vec![3, 7, 7], Some(3)),
            (vec![], Some(0)),
        ] {
            let (err, _, _) = run(vec![capsule(SESSION_END, &value)], true).await;
            assert_eq!(err.session_end_reason(), want);
        }
        let (err, _, _) = run(vec![], true).await;
        assert_eq!(err.session_end_reason(), None);
        // A reset after the capsule loses the reason.
        let (err, _, _) = run(vec![capsule(SESSION_END, &[1])], false).await;
        assert_eq!(err.session_end_reason(), None);
    }

    fn timers() -> Timers {
        Timers {
            route_grace: Duration::from_secs(2),
            ..Timers::default()
        }
    }

    fn prefixed() -> Assignment {
        Assignment {
            prefix: Some("2001:db8:1::/96".parse().unwrap()),
            ranges: None,
        }
    }

    // A session that ends between its prefix and its routes fails with its
    // reason, whether the capsule reader stopped first (as it does) or the
    // reason came while the assignment channel was still open.
    #[tokio::test(start_paused = true)]
    async fn session_end_during_route_wait_keeps_its_reason() {
        for close_first in [true, false] {
            let (tx, mut rx) = watch::channel(prefixed());
            let (end, mut ended) = EndSignal::new();
            let script = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let keep = (!close_first).then_some(tx);
                // The reader records the reason a moment after it stops.
                tokio::time::sleep(Duration::from_millis(10)).await;
                end.end(Error::session_ended(2));
                // Hold the sender until the wait has seen the end.
                tokio::time::sleep(Duration::from_secs(10)).await;
                drop(keep);
            });
            let err = await_network(&mut rx, &mut ended, &timers())
                .await
                .unwrap_err();
            assert_eq!(err.session_end_reason(), Some(2), "{close_first}: {err}");
            assert_eq!(err.kind(), &ErrorKind::CredentialRefused, "{close_first}");
            script.abort();
        }
    }

    // A live session that reaches the route deadline comes up without
    // routes.
    #[tokio::test(start_paused = true)]
    async fn live_session_comes_up_without_routes_at_the_deadline() {
        let (_tx, mut rx) = watch::channel(prefixed());
        let (_end, mut ended) = EndSignal::new();
        let t = tokio::time::Instant::now();
        await_network(&mut rx, &mut ended, &timers()).await.unwrap();
        assert_eq!(t.elapsed(), Duration::from_secs(2));
        assert_eq!(rx.borrow().network().unwrap().routes, vec![]);
    }

    #[tokio::test]
    async fn v4_only_first_assignment_keeps_waiting() {
        let (err, a, _) = run(vec![capsule(1, &[0, 4, 192, 0, 2, 1, 32])], false).await;
        assert_eq!(err.to_string(), "stop");
        assert_eq!(a.prefix, None);
    }
}
