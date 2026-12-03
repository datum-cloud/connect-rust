// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The provider's public port: a UDP and a TCP relay in front of the HTTP/3
//! and HTTP/2 servers, so the provider can go silent, or leave UDP
//! unanswered, without the servers knowing.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use super::{H3Mode, Shared};

/// Binds a UDP socket and a TCP listener on the same free localhost port.
pub(crate) async fn bind_pair() -> std::io::Result<(UdpSocket, TcpListener)> {
    let mut last = None;
    for _ in 0..32 {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = udp.local_addr()?.port();
        match TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("no free port pair")))
}

async fn wait_loud(silent: &mut watch::Receiver<bool>) {
    let _ = silent.wait_for(|s| !*s).await;
}

pub(crate) fn start(
    shared: Arc<Shared>,
    udp: UdpSocket,
    tcp: TcpListener,
    h3_addr: SocketAddr,
    h2_addr: SocketAddr,
) -> Vec<JoinHandle<()>> {
    let udp = Arc::new(udp);
    let s = shared.clone();
    let udp_task = tokio::spawn(async move {
        let upstreams: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> = Arc::default();
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, from)) = udp.recv_from(&mut buf).await else {
                return;
            };
            if *s.silent.borrow() || s.h3_mode() == H3Mode::Unanswered {
                continue;
            }
            let up = {
                let mut map = upstreams.lock().await;
                if let Some(u) = map.get(&from) {
                    u.clone()
                } else {
                    let Ok(u) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
                        continue;
                    };
                    if u.connect(h3_addr).await.is_err() {
                        continue;
                    }
                    let u = Arc::new(u);
                    map.insert(from, u.clone());
                    let (u2, public, s2) = (u.clone(), udp.clone(), s.clone());
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 65535];
                        while let Ok(n) = u2.recv(&mut buf).await {
                            if *s2.silent.borrow() {
                                continue;
                            }
                            let _ = public.send_to(&buf[..n], from).await;
                        }
                    });
                    u
                }
            };
            let _ = up.send(&buf[..n]).await;
        }
    });

    let tcp_task = tokio::spawn(async move {
        while let Ok((client, _)) = tcp.accept().await {
            let silent = shared.silent.subscribe();
            tokio::spawn(async move {
                let Ok(server) = TcpStream::connect(h2_addr).await else {
                    return;
                };
                let (cr, cw) = client.into_split();
                let (sr, sw) = server.into_split();
                tokio::join!(pipe(cr, sw, silent.clone()), pipe(sr, cw, silent));
            });
        }
    });
    vec![udp_task, tcp_task]
}

async fn pipe(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    mut silent: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        // While silent, hold the bytes: nothing reaches the other side.
        wait_loud(&mut silent).await;
        if to.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}
