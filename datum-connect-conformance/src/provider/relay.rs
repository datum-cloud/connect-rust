// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The provider's public port: a UDP and a TCP relay in front of the HTTP/3
//! and HTTP/2 servers, so the provider can go silent, or leave UDP
//! unanswered, without the servers knowing.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use super::{H3Mode, Shared};

/// How many port pairs [`bind_pair`] tries before it gives up.
const BIND_ATTEMPTS: usize = 64;

/// Binds a UDP socket and a TCP listener on the same free localhost port.
pub(crate) fn bind_pair() -> std::io::Result<(UdpSocket, TcpListener)> {
    let (udp, tcp) = pick_pair(
        BIND_ATTEMPTS,
        |port| {
            let s = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port))?;
            let port = s.local_addr()?.port();
            Ok((s, port))
        },
        |port| {
            let l = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
            let port = l.local_addr()?.port();
            Ok((l, port))
        },
    )?;
    udp.set_nonblocking(true)?;
    tcp.set_nonblocking(true)?;
    Ok((UdpSocket::from_std(udp)?, TcpListener::from_std(tcp)?))
}

/// Finds a port free for both protocols: one protocol binds port 0, and
/// the other binds the port it got.
///
/// A port free for one protocol can still be refused to the other. Windows
/// refuses a port in a range it reserves (for Hyper-V or WinNAT, say) with
/// `PermissionDenied`, and those ranges can be hundreds of ports wide. So a
/// refused attempt keeps its socket open until the end, which stops the
/// system handing out the same port again, and the attempts take turns at
/// which protocol picks the port, so neither protocol's reserved ranges
/// can trap every attempt. Only `AddrInUse` and `PermissionDenied` are
/// retried; any other error is returned at once.
fn pick_pair<U, T>(
    attempts: usize,
    mut udp: impl FnMut(u16) -> std::io::Result<(U, u16)>,
    mut tcp: impl FnMut(u16) -> std::io::Result<(T, u16)>,
) -> std::io::Result<(U, T)> {
    let mut refused_udp = Vec::new();
    let mut refused_tcp = Vec::new();
    let mut last = None;
    for attempt in 0..attempts {
        let err = if attempt % 2 == 0 {
            let (u, port) = udp(0)?;
            match tcp(port) {
                Ok((t, _)) => return Ok((u, t)),
                Err(e) => {
                    refused_udp.push(u);
                    e
                }
            }
        } else {
            let (t, port) = tcp(0)?;
            match udp(port) {
                Ok((u, _)) => return Ok((u, t)),
                Err(e) => {
                    refused_tcp.push(t);
                    e
                }
            }
        };
        match err.kind() {
            ErrorKind::AddrInUse | ErrorKind::PermissionDenied => last = Some(err),
            _ => return Err(err),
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::io::{Error, ErrorKind};
    use std::rc::Rc;

    use super::{bind_pair, pick_pair};

    /// A fake socket: its port is taken until it is dropped.
    struct Fake(u16, Rc<RefCell<BTreeSet<u16>>>);

    impl Drop for Fake {
        fn drop(&mut self) {
            self.1.borrow_mut().remove(&self.0);
        }
    }

    /// Takes `port`, or the lowest free port from `from` when it is 0, the
    /// way a system that hands out freed ports again would.
    fn take(taken: &Rc<RefCell<BTreeSet<u16>>>, port: u16, from: u16) -> (Fake, u16) {
        let mut set = taken.borrow_mut();
        let port = if port == 0 {
            (from..).find(|p| !set.contains(p)).unwrap()
        } else {
            port
        };
        set.insert(port);
        (Fake(port, taken.clone()), port)
    }

    #[test]
    fn a_reserved_tcp_range_is_left_behind() {
        // UDP hands out ports from 50000; TCP refuses 50000..50500, as a
        // Windows reserved range would, and hands out ports from 60000.
        let udp_taken = Rc::new(RefCell::new(BTreeSet::new()));
        let tcp_taken = Rc::new(RefCell::new(BTreeSet::new()));
        let (u, t) = pick_pair(
            8,
            |port| {
                if port != 0 && udp_taken.borrow().contains(&port) {
                    return Err(Error::from(ErrorKind::AddrInUse));
                }
                Ok(take(&udp_taken, port, 50000))
            },
            |port| {
                if (50000..50500).contains(&port) {
                    return Err(Error::from(ErrorKind::PermissionDenied));
                }
                Ok(take(&tcp_taken, port, 60000))
            },
        )
        .unwrap();
        assert_eq!(u.0, t.0);
        assert!(!(50000..50500).contains(&u.0), "port {}", u.0);
        // The refused sockets are closed once a pair is found.
        assert_eq!(*udp_taken.borrow(), BTreeSet::from([u.0]));
        assert_eq!(*tcp_taken.borrow(), BTreeSet::from([t.0]));
    }

    #[test]
    fn a_refused_port_is_not_tried_again() {
        // Both protocols hand out the lowest free port, and 40000 is
        // refused to each when the other picked it. The third attempt gets
        // 40001 only because the first one's UDP socket still holds 40000.
        let udp_taken = Rc::new(RefCell::new(BTreeSet::new()));
        let tcp_taken = Rc::new(RefCell::new(BTreeSet::new()));
        let mut tried = Vec::new();
        let (u, t) = pick_pair(
            4,
            |port| {
                if port == 40000 {
                    return Err(Error::from(ErrorKind::PermissionDenied));
                }
                Ok(take(&udp_taken, port, 40000))
            },
            |port| {
                tried.push(port);
                if port == 40000 {
                    return Err(Error::from(ErrorKind::PermissionDenied));
                }
                Ok(take(&tcp_taken, port, 40000))
            },
        )
        .unwrap();
        assert_eq!(u.0, t.0);
        assert_eq!(u.0, 40001);
        assert_eq!(tried, vec![40000, 0, 40001]);
    }

    #[test]
    fn other_errors_are_returned_at_once() {
        let mut calls = 0;
        let err = pick_pair(
            8,
            |_| Ok(((), 40000)),
            |_| -> std::io::Result<((), u16)> {
                calls += 1;
                Err(Error::from(ErrorKind::InvalidInput))
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(calls, 1);
    }

    #[test]
    fn the_last_refusal_is_returned_when_every_attempt_fails() {
        let err = pick_pair(
            3,
            |p| {
                if p == 0 {
                    Ok(((), 40000))
                } else {
                    Err(Error::from(ErrorKind::AddrInUse))
                }
            },
            |p| {
                if p == 0 {
                    Ok(((), 40000))
                } else {
                    Err(Error::from(ErrorKind::PermissionDenied))
                }
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn both_sockets_share_one_port() {
        let (udp, tcp) = bind_pair().unwrap();
        assert_eq!(udp.local_addr().unwrap(), tcp.local_addr().unwrap());
    }
}
