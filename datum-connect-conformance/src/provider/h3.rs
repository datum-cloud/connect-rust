// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The provider's HTTP/3 server.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes, BytesMut};
use datum_connect::Transport;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::task::JoinHandle;

use super::wire::{get_varint, put_varint, session_end_capsule};
use super::{Ctl, Shared, admitted_response};

pub(crate) fn serve(
    shared: Arc<Shared>,
    addr: SocketAddr,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let mut tls = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(std::io::Error::other)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = QuicServerConfig::try_from(tls).map_err(std::io::Error::other)?;
    let config = quinn::ServerConfig::with_crypto(Arc::new(quic));
    let endpoint = quinn::Endpoint::server(config, addr)?;
    let local = endpoint.local_addr()?;
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let shared = shared.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                connection(shared, conn).await;
            });
        }
    });
    Ok((local, task))
}

async fn connection(shared: Arc<Shared>, conn: quinn::Connection) {
    let Ok(mut h3) = ::h3::server::builder()
        .enable_extended_connect(shared.extended_connect())
        .enable_datagram(shared.h3_datagrams())
        .build::<_, Bytes>(h3_quinn::Connection::new(conn.clone()))
        .await
    else {
        return;
    };
    loop {
        match h3.accept().await {
            Ok(Some(resolver)) => {
                let (shared, conn) = (shared.clone(), conn.clone());
                tokio::spawn(async move {
                    if let Ok((req, stream)) = resolver.resolve_request().await {
                        request(shared, conn, req, stream).await;
                    }
                });
            }
            _ => return,
        }
    }
}

type Stream = ::h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn request(
    shared: Arc<Shared>,
    conn: quinn::Connection,
    req: http::Request<()>,
    mut stream: Stream,
) {
    let protocol_ok =
        req.extensions().get::<::h3::ext::Protocol>() == Some(&::h3::ext::Protocol::CONNECT_IP);
    let delay = shared.h3_delay();
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    let (id, mut ctl) = match shared.admit(Transport::H3, &req, protocol_ok) {
        Ok(x) => x,
        Err(resp) => {
            let _ = stream.send_response(resp).await;
            let _ = stream.finish().await;
            return;
        }
    };
    if stream.send_response(admitted_response()).await.is_err() {
        shared.session_closed(id);
        return;
    }
    for c in shared.opening_capsules() {
        let _ = stream.send_data(c).await;
    }
    let quarter = stream.id().into_inner() / 4;
    let (mut send, mut recv) = stream.split();
    let datagram = |p: &[u8]| {
        let mut b = BytesMut::new();
        put_varint(&mut b, quarter);
        b.extend_from_slice(&[0]);
        b.extend_from_slice(p);
        b.freeze()
    };
    loop {
        tokio::select! {
            d = conn.read_datagram() => {
                let Ok(d) = d else { break };
                let Some((q, n)) = get_varint(&d) else { continue };
                if q != quarter || d.get(n) != Some(&0) {
                    continue;
                }
                for reply in shared.handle_packet(&d[n + 1..]) {
                    let _ = conn.send_datagram(datagram(&reply));
                }
            }
            c = ctl.recv() => match c {
                Some(Ctl::Capsule(b)) => { let _ = send.send_data(b).await; }
                Some(Ctl::Packet(p)) => { let _ = conn.send_datagram(datagram(&p)); }
                Some(Ctl::H3Datagram(build)) => { let _ = conn.send_datagram(build(quarter)); }
                Some(Ctl::End { session_end, reset }) => {
                    if let Some(value) = session_end {
                        let _ = send.send_data(session_end_capsule(&value)).await;
                    }
                    if reset {
                        send.stop_stream(::h3::error::Code::H3_INTERNAL_ERROR);
                    } else {
                        let _ = send.finish().await;
                    }
                    break;
                }
                None => {
                    let _ = send.finish().await;
                    break;
                }
            },
            r = recv.recv_data() => {
                match r {
                    Ok(Some(mut b)) => b.advance(b.remaining()),
                    _ => break,
                }
            }
        }
    }
    shared.session_closed(id);
}
