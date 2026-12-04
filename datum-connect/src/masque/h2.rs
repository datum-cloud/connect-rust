// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! CONNECT-IP over HTTP/2 (RFC 8441 Extended CONNECT), with packets in
//! DATAGRAM capsules on the request stream.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc, watch};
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
    DialError {
        error: e,
        try_other_transport: true,
    }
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

    let (send_req, mut conn) = h2::client::Builder::new()
        .handshake::<_, Bytes>(tls)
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
        loop {
            tokio::time::sleep(ping_every).await;
            match tokio::time::timeout(silence, ping_pong.ping(h2::Ping::opaque())).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    e.end(Error::transient("masque: HTTP/2 ping").with_source(err));
                    return;
                }
                Err(_) => {
                    e.end(Error::transient("masque: provider went silent"));
                    return;
                }
            }
        }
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
