// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The provider's HTTP/2 server.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use datum_connect::Transport;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use super::wire::{DATAGRAM, Decoder, datagram_capsule, get_varint, session_end_capsule};
use super::{Ctl, Shared, admitted_response};

pub(crate) async fn serve(
    shared: Arc<Shared>,
    addr: SocketAddr,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let mut tls = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(std::io::Error::other)?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (shared, acceptor) = (shared.clone(), acceptor.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut builder = ::h2::server::Builder::new();
                if shared.extended_connect() {
                    builder.enable_connect_protocol();
                }
                let Ok(mut conn) = builder.handshake::<_, Bytes>(tls).await else {
                    return;
                };
                while let Some(Ok((req, respond))) = conn.accept().await {
                    tokio::spawn(request(shared.clone(), req, respond));
                }
            });
        }
    });
    Ok((local, task))
}

async fn request(
    shared: Arc<Shared>,
    req: http::Request<::h2::RecvStream>,
    mut respond: ::h2::server::SendResponse<Bytes>,
) {
    let protocol_ok = req
        .extensions()
        .get::<::h2::ext::Protocol>()
        .is_some_and(|p| p.as_str() == "connect-ip");
    let (parts, mut body) = req.into_parts();
    let head = http::Request::from_parts(parts, ());
    let (id, mut ctl) = match shared.admit(Transport::H2, &head, protocol_ok) {
        Ok(x) => x,
        Err(resp) => {
            let _ = respond.send_response(resp, true);
            return;
        }
    };
    let Ok(mut send) = respond.send_response(admitted_response(), false) else {
        shared.session_closed(id);
        return;
    };
    for c in shared.opening_capsules() {
        let _ = send.send_data(c, false);
    }
    // A stalled session never reads the client's data, so nothing releases
    // flow-control capacity and the client's sends come to wait.
    let stalled = shared.stall_h2_reads();
    let mut dec = Decoder::default();
    loop {
        tokio::select! {
            d = body.data(), if !stalled => {
                let Some(Ok(chunk)) = d else { break };
                let _ = body.flow_control().release_capacity(chunk.len());
                dec.push(&chunk);
                while let Some((typ, v)) = dec.next() {
                    if typ != DATAGRAM {
                        continue;
                    }
                    let Some((ctx, n)) = get_varint(&v) else { continue };
                    if ctx != 0 {
                        continue;
                    }
                    for reply in shared.handle_packet(&v[n..]) {
                        let _ = send.send_data(datagram_capsule(&reply), false);
                    }
                }
            }
            c = ctl.recv() => match c {
                Some(Ctl::Capsule(b)) => { let _ = send.send_data(b, false); }
                Some(Ctl::Packet(p)) => { let _ = send.send_data(datagram_capsule(&p), false); }
                Some(Ctl::H3Datagram(_)) => {}
                Some(Ctl::End { session_end, reset }) => {
                    if let Some(value) = session_end {
                        let _ = send.send_data(session_end_capsule(&value), false);
                    }
                    if reset {
                        send.send_reset(::h2::Reason::INTERNAL_ERROR);
                    } else {
                        let _ = send.send_data(Bytes::new(), true);
                    }
                    break;
                }
                None => {
                    let _ = send.send_data(Bytes::new(), true);
                    break;
                }
            },
        }
    }
    shared.session_closed(id);
}
