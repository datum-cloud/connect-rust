// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! CONNECT-IP over HTTP/2 (RFC 8441 Extended CONNECT), with packets in
//! DATAGRAM capsules on the request stream.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use super::DialError;
use super::capsule::put_datagram_capsule;
use super::config::Resolved;
use super::request;
use super::session::{
    self, AbortOnDrop, Assignment, ChunkSource, EndSignal, SendOutcome, SendPermit, Session,
    SessionIo,
};
use super::tls;
use crate::credential::{BearerToken, BoxFuture};
use crate::error::Error;
use crate::network::Transport;

/// The largest IP packet the provider takes over HTTP/2.
pub(crate) const MAX_PACKET: usize = 1500;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const RECV_QUEUE: usize = 256;

/// Connects to the first address of `host:port` that answers.
pub(crate) async fn connect_tcp(host: &str, port: u16) -> Result<(TcpStream, SocketAddr), Error> {
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| Error::transient(format!("masque: resolve {host}")).with_source(e))?;
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(s) => return Ok((s, addr)),
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => Error::transient(format!("masque: connect to {host}:{port}")).with_source(e),
        None => Error::transient(format!("masque: {host} has no address")),
    })
}

fn other(e: Error) -> DialError {
    DialError::new(e)
}

/// Opens a CONNECT-IP session over HTTP/2.
pub(crate) async fn dial(cfg: &Resolved, token: &BearerToken) -> Result<Session, DialError> {
    match tokio::time::timeout(cfg.dial_timeout, dial_inner(cfg, token)).await {
        Ok(r) => r,
        Err(_) => Err(other(Error::transient(format!(
            "masque: HTTP/2: no answer within {}s",
            cfg.dial_timeout.as_secs()
        )))),
    }
}

async fn dial_inner(cfg: &Resolved, token: &BearerToken) -> Result<Session, DialError> {
    let (host, port) = (&cfg.endpoint.0, cfg.endpoint.1);
    let (tcp, _) = connect_tcp(host, port).await.map_err(other)?;
    let _ = tcp.set_nodelay(true);
    let tls_cfg = tls::client_config(cfg, b"h2").map_err(other)?;
    let tls = TlsConnector::from(Arc::new(tls_cfg))
        .connect(cfg.server_name.clone(), tcp)
        .await
        .map_err(|e| other(Error::transient("masque: HTTP/2: TLS handshake").with_source(e)))?;
    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(other(Error::transient(
            "masque: HTTP/2: provider did not negotiate h2",
        )));
    }

    let heard = Heard::new();
    let (send_req, mut conn) = h2::client::Builder::new()
        .handshake::<_, Bytes>(Heard::wrap(heard.clone(), tls))
        .await
        .map_err(|e| other(Error::transient("masque: HTTP/2 handshake").with_source(e)))?;
    let mut ping_pong = conn
        .ping_pong()
        .ok_or_else(|| other(Error::transient("masque: HTTP/2: no ping handle")))?;
    let (end, ended) = EndSignal::new();
    let e = end.clone();
    let conn_task = AbortOnDrop(tokio::spawn(async move {
        let err = match conn.await {
            Ok(()) => Error::transient("masque: HTTP/2 connection closed"),
            Err(e) => Error::transient("masque: HTTP/2 connection").with_source(e),
        };
        e.end(err);
    }));

    // The provider's SETTINGS precede its first PING answer, so after one
    // round trip the Extended CONNECT setting is known.
    ping_pong
        .ping(h2::Ping::opaque())
        .await
        .map_err(|e| other(Error::transient("masque: HTTP/2 ping").with_source(e)))?;
    if !send_req.is_extended_connect_protocol_enabled() {
        return Err(other(Error::transient(
            "masque: HTTP/2: provider does not support Extended CONNECT",
        )));
    }
    let mut send_req = send_req
        .ready()
        .await
        .map_err(|e| other(Error::transient("masque: HTTP/2").with_source(e)))?;

    let mut req = request::build(cfg, token).map_err(|e| DialError {
        error: e,
        try_other_transport: false,
    })?;
    req.extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-ip"));
    let (resp, send_stream) = send_req
        .send_request(req, false)
        .map_err(|e| other(Error::transient("masque: HTTP/2 request").with_source(e)))?;
    let resp = resp
        .await
        .map_err(|e| other(Error::transient("masque: HTTP/2 response").with_source(e)))?;
    if !resp.status().is_success() {
        let r = request::refusal(resp.status(), resp.headers(), Transport::H2);
        return Err(DialError {
            error: r.error,
            try_other_transport: r.try_other_transport,
        });
    }

    let body = resp.into_body();
    let (assign_tx, mut assignment) = watch::channel(Assignment::default());
    let (dg_tx, dg_rx) = mpsc::channel(RECV_QUEUE);
    let e = end.clone();
    let capsule_task = AbortOnDrop(tokio::spawn(async move {
        // Keep the packet queue open until the reason is recorded, so a
        // reader sees why the session ended rather than a closed queue.
        let keep = dg_tx.clone();
        let err = session::read_capsules(Body(body), assign_tx, Some(dg_tx)).await;
        e.end(err);
        drop(keep);
    }));

    let e = end.clone();
    let (ping_every, silence) = (cfg.timers.keep_alive, cfg.timers.idle);
    let ping_task = AbortOnDrop(tokio::spawn(async move {
        let err = watch_provider(&heard, ping_every, silence, &mut ping_pong).await;
        e.end(err);
    }));

    let mut ended_rx = ended.clone();
    session::await_network(&mut assignment, &mut ended_rx, &cfg.timers)
        .await
        .map_err(other)?;

    let io = H2Io {
        send: Mutex::new(send_stream),
        recv: Mutex::new(dg_rx),
    };
    Ok(Session::new(
        Transport::H2,
        assignment,
        Box::new(io),
        ended,
        vec![capsule_task, ping_task, conn_task],
    ))
}

/// When the provider was last heard from: the last read from its connection
/// that returned bytes.
#[derive(Clone)]
struct Heard(Arc<HeardInner>);

struct HeardInner {
    start: Instant,
    /// Nanoseconds from `start` to the last read.
    last: AtomicU64,
}

impl Heard {
    fn new() -> Self {
        Self(Arc::new(HeardInner {
            start: Instant::now(),
            last: AtomicU64::new(0),
        }))
    }

    fn touch(&self) {
        let nanos = u64::try_from(self.0.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.0.last.fetch_max(nanos, Ordering::Relaxed);
    }

    fn last(&self) -> Instant {
        self.0.start + Duration::from_nanos(self.0.last.load(Ordering::Relaxed))
    }

    /// Wraps a connection so that each read that returns bytes updates
    /// `heard`.
    fn wrap<T>(heard: Heard, io: T) -> HeardIo<T> {
        HeardIo { io, heard }
    }
}

struct HeardIo<T> {
    io: T,
    heard: Heard,
}

impl<T: AsyncRead + Unpin> AsyncRead for HeardIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.heard.touch();
        }
        r
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for HeardIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Sends a PING and waits for its answer.
trait Pinger {
    fn ping(&mut self) -> impl Future<Output = Result<(), Error>> + Send + '_;
}

impl Pinger for h2::PingPong {
    fn ping(&mut self) -> impl Future<Output = Result<(), Error>> + Send + '_ {
        let pong = h2::PingPong::ping(self, h2::Ping::opaque());
        async move {
            pong.await
                .map(|_| ())
                .map_err(|err| Error::transient("masque: HTTP/2 ping").with_source(err))
        }
    }
}

/// Watches an HTTP/2 session for a silent provider, as QUIC does for
/// HTTP/3: sends a PING once `ping_every` passes without hearing from the
/// provider, and returns "provider went silent" once `silence` passes. Both
/// clocks restart whenever anything arrives, so active traffic sends no PING
/// and a PING answer, or any other frame, pushes the deadline out. Returns
/// when the session should end.
async fn watch_provider(
    heard: &Heard,
    ping_every: Duration,
    silence: Duration,
    pinger: &mut impl Pinger,
) -> Error {
    loop {
        let last = heard.last();
        let (ping_at, down_at) = (last + ping_every, last + silence);
        let now = Instant::now();
        if now >= down_at {
            return Error::transient("masque: provider went silent");
        }
        if now < ping_at {
            tokio::time::sleep_until(ping_at.min(down_at)).await;
            continue;
        }
        // Idle for a full interval: ask for an answer, and keep checking the
        // deadline while the PING is out, since other frames move it.
        let mut pong = pin!(pinger.ping());
        loop {
            let down_at = heard.last() + silence;
            tokio::select! {
                r = &mut pong => match r {
                    // The answer is itself word from the provider.
                    Ok(()) => {
                        heard.touch();
                        break;
                    }
                    Err(err) => return err,
                },
                () = tokio::time::sleep_until(down_at) => {
                    if Instant::now() >= heard.last() + silence {
                        return Error::transient("masque: provider went silent");
                    }
                }
            }
        }
    }
}

struct Body(h2::RecvStream);

impl ChunkSource for Body {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, Error>> {
        Box::pin(async move {
            match self.0.data().await {
                None => Ok(None),
                Some(Ok(c)) => {
                    // Give the provider its window back at once: capsules
                    // are consumed as they arrive.
                    let _ = self.0.flow_control().release_capacity(c.len());
                    Ok(Some(c))
                }
                Some(Err(e)) => Err(Error::transient("masque: HTTP/2 stream").with_source(e)),
            }
        })
    }
}

struct H2Io {
    send: Mutex<h2::SendStream<Bytes>>,
    recv: Mutex<mpsc::Receiver<Bytes>>,
}

impl SessionIo for H2Io {
    fn max_packet(&self) -> usize {
        MAX_PACKET
    }

    fn send<'a>(
        &'a self,
        packet: Bytes,
        permit: SendPermit<'a>,
    ) -> BoxFuture<'a, Result<SendOutcome, Error>> {
        Box::pin(async move {
            let mut buf = BytesMut::with_capacity(packet.len() + 4);
            put_datagram_capsule(&mut buf, &packet);
            let len = buf.len();
            let mut s = self.send.lock().await;
            s.reserve_capacity(len);
            let wait = async {
                while s.capacity() < len {
                    match poll_fn(|cx| s.poll_capacity(cx)).await {
                        Some(Ok(_)) => {}
                        Some(Err(e)) => {
                            return Err(Error::transient("masque: HTTP/2 send").with_source(e));
                        }
                        None => return Err(Error::transient("masque: HTTP/2 stream closed")),
                    }
                }
                Ok(())
            };
            tokio::time::timeout(WRITE_TIMEOUT, wait)
                .await
                .map_err(|_| Error::transient("masque: HTTP/2 send timed out"))??;
            permit.commit(|| {
                s.send_data(buf.freeze(), false)
                    .map_err(|e| Error::transient("masque: HTTP/2 send").with_source(e))
            })
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, Error>> {
        Box::pin(async move {
            self.recv
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| Error::transient("masque: HTTP/2 session ended"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const PING_EVERY: Duration = Duration::from_millis(700);
    const SILENCE: Duration = Duration::from_millis(1300);

    /// A provider that answers each PING after `rtt`, or never.
    struct Peer {
        rtt: Option<Duration>,
        pings: Arc<std::sync::Mutex<Vec<Instant>>>,
    }

    impl Peer {
        fn new(rtt: Option<Duration>) -> Self {
            Self {
                rtt,
                pings: Arc::default(),
            }
        }

        fn pings(&self) -> Arc<std::sync::Mutex<Vec<Instant>>> {
            self.pings.clone()
        }
    }

    impl Pinger for Peer {
        fn ping(&mut self) -> impl Future<Output = Result<(), Error>> + Send + '_ {
            self.pings.lock().unwrap().push(Instant::now());
            let rtt = self.rtt;
            async move {
                match rtt {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending().await,
                }
                Ok(())
            }
        }
    }

    fn silent(err: &Error) -> bool {
        err.to_string().contains("provider went silent")
    }

    #[tokio::test(start_paused = true)]
    async fn active_traffic_defers_the_idle_ping() {
        let start = Instant::now();
        let heard = Heard::new();
        let mut peer = Peer::new(None);
        let pings = peer.pings();
        // The provider sends something every 300 ms for 3 s, then stops.
        let h = heard.clone();
        tokio::spawn(async move {
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(300)).await;
                h.touch();
            }
        });
        let err = watch_provider(&heard, PING_EVERY, SILENCE, &mut peer).await;
        assert!(silent(&err), "{err}");
        let last = start + Duration::from_secs(3);
        // One PING, a full interval after the traffic stopped.
        assert_eq!(*pings.lock().unwrap(), vec![last + PING_EVERY]);
        assert_eq!(Instant::now(), last + SILENCE);
    }

    #[tokio::test(start_paused = true)]
    async fn received_frames_refresh_the_silence_deadline() {
        let start = Instant::now();
        let heard = Heard::new();
        // The PING is never answered, but other frames arrive while it is
        // out.
        let mut peer = Peer::new(None);
        let pings = peer.pings();
        let h = heard.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            h.touch();
            tokio::time::sleep(Duration::from_millis(900)).await;
            h.touch();
        });
        let err = watch_provider(&heard, PING_EVERY, SILENCE, &mut peer).await;
        assert!(silent(&err), "{err}");
        assert_eq!(*pings.lock().unwrap(), vec![start + PING_EVERY]);
        assert_eq!(
            Instant::now(),
            start + Duration::from_millis(1900) + SILENCE
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_peer_is_down_one_silence_interval_after_its_last_activity() {
        let start = Instant::now();
        let heard = Heard::new();
        let mut peer = Peer::new(None);
        let pings = peer.pings();
        let err = watch_provider(&heard, PING_EVERY, SILENCE, &mut peer).await;
        assert!(silent(&err), "{err}");
        assert_eq!(*pings.lock().unwrap(), vec![start + PING_EVERY]);
        // Not keep-alive plus silence (2.0 s).
        assert_eq!(Instant::now(), start + SILENCE);
    }

    #[tokio::test(start_paused = true)]
    async fn answered_pings_keep_an_idle_session_up() {
        let start = Instant::now();
        let heard = Heard::new();
        let rtt = Duration::from_millis(50);
        let mut peer = Peer::new(Some(rtt));
        let pings = peer.pings();
        let watch = watch_provider(&heard, PING_EVERY, SILENCE, &mut peer);
        let r = tokio::time::timeout(Duration::from_secs(10), watch).await;
        assert!(r.is_err(), "the session ended");
        // Each PING goes out a full interval after the last answer.
        let pings = pings.lock().unwrap();
        assert_eq!(pings.len(), 13);
        for (i, at) in pings.iter().enumerate() {
            let n = u32::try_from(i).unwrap();
            assert_eq!(*at, start + PING_EVERY * (n + 1) + rtt * n);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ping_errors_end_the_session() {
        struct Broken;
        impl Pinger for Broken {
            fn ping(&mut self) -> impl Future<Output = Result<(), Error>> + Send + '_ {
                std::future::ready(Err(Error::transient("masque: HTTP/2 ping")))
            }
        }
        let start = Instant::now();
        let err = watch_provider(&Heard::new(), PING_EVERY, SILENCE, &mut Broken).await;
        assert!(err.to_string().contains("HTTP/2 ping"), "{err}");
        assert_eq!(Instant::now(), start + PING_EVERY);
    }

    #[tokio::test(start_paused = true)]
    async fn reads_from_the_provider_count_as_activity() {
        let start = Instant::now();
        let heard = Heard::new();
        let (client, mut provider) = tokio::io::duplex(64);
        let mut io = Heard::wrap(heard.clone(), client);

        tokio::time::sleep(Duration::from_secs(1)).await;
        provider.write_all(b"frame").await.unwrap();
        let mut buf = [0u8; 16];
        let n = io.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"frame");
        assert_eq!(heard.last(), start + Duration::from_secs(1));

        // Writing to the provider is not hearing from it.
        tokio::time::sleep(Duration::from_secs(1)).await;
        io.write_all(b"ping").await.unwrap();
        assert_eq!(heard.last(), start + Duration::from_secs(1));
    }
}
