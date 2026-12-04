// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! CONNECT-IP over HTTP/3 (RFC 9220 Extended CONNECT), with packets in HTTP
//! Datagrams (RFC 9297) on context ID 0.

use std::future::{Future, poll_fn};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use h3::ConnectionState;
use quinn::crypto::rustls::QuicClientConfig;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::debug;

use super::DialError;
use super::capsule::{get_varint, put_varint, split_context, varint_len};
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

/// The QUIC packet size a connection starts with.
const INITIAL_MTU: u16 = 1350;
const MAX_FIELD_SECTION_SIZE: u64 = 16 * 1024;

fn other(e: Error) -> DialError {
    DialError {
        error: e,
        try_other_transport: true,
    }
}

/// Opens a CONNECT-IP session over HTTP/3.
pub(crate) async fn dial(cfg: &Resolved, token: &BearerToken) -> Result<Session, DialError> {
    match tokio::time::timeout(cfg.dial_timeout, dial_inner(cfg, token)).await {
        Ok(r) => r,
        Err(_) => Err(other(Error::transient(format!(
            "masque: HTTP/3: no answer within {}s",
            cfg.dial_timeout.as_secs()
        )))),
    }
}

async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, Error> {
    let addrs: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| Error::transient(format!("masque: resolve {host}")).with_source(e))?
        .collect();
    if addrs.is_empty() {
        return Err(Error::transient(format!("masque: {host} has no address")));
    }
    Ok(addrs)
}

/// Tries `connect` on each address in order and returns the first success,
/// or the last failure. A QUIC handshake with an address that never answers
/// only ends by timing out, so each try gets an equal share of what is left
/// of `budget`, and one dead address can't use up the whole dial.
async fn first_to_connect<T, F, Fut>(
    addrs: &[SocketAddr],
    budget: Duration,
    mut connect: F,
) -> Result<T, Error>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, Error>>,
{
    let deadline = Instant::now() + budget;
    let mut last = Error::transient("masque: no address to connect to");
    for (i, addr) in addrs.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        let share = left / (addrs.len() - i) as u32;
        last = match tokio::time::timeout(share, connect(*addr)).await {
            Ok(Ok(t)) => return Ok(t),
            Ok(Err(e)) => e,
            Err(_) => Error::transient(format!(
                "masque: QUIC handshake with {addr}: no answer within {share:?}"
            )),
        };
        debug!(%addr, error = %last, "HTTP/3 address failed");
    }
    Err(last)
}

async fn connect_quic(
    config: quinn::ClientConfig,
    server_name: &str,
    addr: SocketAddr,
) -> Result<(quinn::Endpoint, quinn::Connection), Error> {
    let bind: SocketAddr = if addr.is_ipv6() {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let endpoint = quinn::Endpoint::client(bind)
        .map_err(|e| Error::transient("masque: QUIC socket").with_source(e))?;
    let conn = endpoint
        .connect_with(config, addr, server_name)
        .map_err(|e| Error::transient("masque: QUIC connect").with_source(e))?
        .await
        .map_err(|e| {
            Error::transient(format!("masque: QUIC handshake with {addr}")).with_source(e)
        })?;
    Ok((endpoint, conn))
}

fn quic_config(cfg: &Resolved) -> Result<quinn::ClientConfig, Error> {
    let tls = tls::client_config(cfg, b"h3")?;
    let quic = QuicClientConfig::try_from(tls)
        .map_err(|e| Error::invalid_config("masque: QUIC TLS").with_source(e))?;
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(cfg.timers.keep_alive));
    // Start large enough to carry a 1280-byte inner packet from the first
    // datagram; quinn's default of 1200 can't until path MTU discovery
    // raises it.
    transport.initial_mtu(INITIAL_MTU);
    transport.max_idle_timeout(Some(
        cfg.timers
            .idle
            .try_into()
            .map_err(|_| Error::invalid_config("masque: idle timeout"))?,
    ));
    let mut c = quinn::ClientConfig::new(Arc::new(quic));
    c.transport_config(Arc::new(transport));
    Ok(c)
}

async fn dial_inner(cfg: &Resolved, token: &BearerToken) -> Result<Session, DialError> {
    let (host, port) = (&cfg.endpoint.0, cfg.endpoint.1);
    let addrs = resolve(host, port).await.map_err(other)?;
    let config = quic_config(cfg).map_err(other)?;
    let server_name = cfg.server_name.to_str().into_owned();
    let (endpoint, conn) = first_to_connect(&addrs, cfg.dial_timeout, |addr| {
        connect_quic(config.clone(), &server_name, addr)
    })
    .await
    .map_err(other)?;

    let (mut driver, mut send_req) = h3::client::builder()
        .max_field_section_size(MAX_FIELD_SECTION_SIZE)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| other(Error::transient("masque: HTTP/3 setup").with_source(e)))?;
    let (end, ended) = EndSignal::new();
    let e = end.clone();
    let driver_task = AbortOnDrop(tokio::spawn(async move {
        let err = poll_fn(|cx| driver.poll_close(cx)).await;
        e.end(Error::transient("masque: HTTP/3 connection").with_source(err));
    }));

    // RFC 9220: no Extended CONNECT before the provider's SETTINGS allow it.
    // h3 exposes the settings but no signal when they arrive.
    while !send_req.settings().enable_extended_connect() {
        if ended.borrow().is_some() {
            return Err(other(Error::transient(
                "masque: HTTP/3 connection closed before SETTINGS",
            )));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let mut req = request::build(cfg, token).map_err(|e| DialError {
        error: e,
        try_other_transport: false,
    })?;
    req.extensions_mut().insert(h3::ext::Protocol::CONNECT_IP);
    let mut stream = send_req
        .send_request(req)
        .await
        .map_err(|e| other(Error::transient("masque: HTTP/3 request").with_source(e)))?;
    let resp = stream
        .recv_response()
        .await
        .map_err(|e| other(Error::transient("masque: HTTP/3 response").with_source(e)))?;
    if !resp.status().is_success() {
        let r = request::refusal(resp.status(), resp.headers(), Transport::H3);
        return Err(DialError {
            error: r.error,
            try_other_transport: r.try_other_transport,
        });
    }
    if !send_req.settings().enable_datagram() || conn.max_datagram_size().is_none() {
        return Err(other(Error::transient(
            "masque: HTTP/3: provider does not support HTTP Datagrams",
        )));
    }

    let quarter = stream.id().into_inner() / 4;
    let (send_half, recv_half) = stream.split();
    let (assign_tx, mut assignment) = watch::channel(Assignment::default());
    let e = end.clone();
    let capsule_task = AbortOnDrop(tokio::spawn(async move {
        let err = session::read_capsules(Body(recv_half), assign_tx, None).await;
        e.end(err);
    }));

    let mut ended_rx = ended.clone();
    session::await_network(&mut assignment, &mut ended_rx, &cfg.timers)
        .await
        .map_err(other)?;

    let io = H3Io {
        conn,
        quarter,
        _endpoint: endpoint,
        _send_half: send_half,
        _send_req: send_req,
    };
    Ok(Session::new(
        Transport::H3,
        assignment,
        Box::new(io),
        ended,
        vec![capsule_task, driver_task],
    ))
}

struct Body(h3::client::RequestStream<h3_quinn::RecvStream, Bytes>);

impl ChunkSource for Body {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, Error>> {
        Box::pin(async move {
            match self.0.recv_data().await {
                Ok(Some(mut b)) => Ok(Some(b.copy_to_bytes(b.remaining()))),
                Ok(None) => Ok(None),
                Err(e) => Err(Error::transient("masque: HTTP/3 stream").with_source(e)),
            }
        })
    }
}

struct H3Io {
    conn: quinn::Connection,
    /// The request stream's quarter stream ID, which prefixes every HTTP
    /// Datagram of this session.
    quarter: u64,
    _endpoint: quinn::Endpoint,
    // Dropping the send half would end the request stream, and with it the
    // session, so it lives as long as the session.
    _send_half: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    _send_req: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

impl Drop for H3Io {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}

impl SessionIo for H3Io {
    fn max_packet(&self) -> usize {
        let overhead = varint_len(self.quarter) + 1;
        self.conn
            .max_datagram_size()
            .map_or(0, |m| m.saturating_sub(overhead))
    }

    fn send<'a>(
        &'a self,
        packet: Bytes,
        permit: SendPermit<'a>,
    ) -> BoxFuture<'a, Result<SendOutcome, Error>> {
        Box::pin(async move {
            let mut b = BytesMut::with_capacity(packet.len() + 9);
            put_varint(&mut b, self.quarter);
            b.extend_from_slice(&[0]); // context ID 0
            b.extend_from_slice(&packet);
            permit.commit(|| {
                self.conn
                    .send_datagram(b.freeze())
                    .map_err(|e| Error::transient("masque: HTTP/3 datagram").with_source(e))
            })
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, Error>> {
        Box::pin(async move {
            loop {
                let d =
                    self.conn.read_datagram().await.map_err(|e| {
                        Error::transient("masque: HTTP/3 connection").with_source(e)
                    })?;
                if let Some(packet) = packet_in(d, self.quarter) {
                    return Ok(packet);
                }
            }
        })
    }
}

/// The IP packet an HTTP Datagram carries for the session whose request
/// stream has the quarter stream ID `quarter`. `None` for a datagram of
/// another stream, one on a context ID other than 0, and a malformed one:
/// the session skips all three.
fn packet_in(mut datagram: Bytes, quarter: u64) -> Option<Bytes> {
    let (q, n) = get_varint(&datagram)?;
    if q != quarter {
        return None;
    }
    datagram.advance(n);
    match split_context(datagram) {
        Ok((0, packet)) => Some(packet),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    fn datagram(quarter: u64, context: u64, payload: &[u8]) -> Bytes {
        let mut b = BytesMut::new();
        put_varint(&mut b, quarter);
        put_varint(&mut b, context);
        b.extend_from_slice(payload);
        b.freeze()
    }

    #[test]
    fn takes_context_0_of_its_own_stream() {
        for quarter in [0, 5, 63, 64, 20_000] {
            let got = packet_in(datagram(quarter, 0, b"packet"), quarter);
            assert_eq!(got.as_deref(), Some(&b"packet"[..]), "{quarter}");
        }
        // An empty payload is still context 0; the packet rules drop it.
        assert_eq!(packet_in(datagram(3, 0, b""), 3).as_deref(), Some(&b""[..]));
    }

    #[test]
    fn skips_other_quarter_stream_ids() {
        assert_eq!(packet_in(datagram(4, 0, b"packet"), 5), None);
        assert_eq!(packet_in(datagram(0, 0, b"packet"), 5), None);
        // 64 takes a two-byte varint whose first byte is not 5's encoding.
        assert_eq!(packet_in(datagram(64, 0, b"packet"), 0), None);
    }

    #[test]
    fn skips_other_contexts() {
        for context in [1, 2, 63, 64, 1 << 20] {
            assert_eq!(packet_in(datagram(5, context, b"probe"), 5), None);
        }
    }

    #[test]
    fn skips_malformed_datagrams() {
        // Nothing at all.
        assert_eq!(packet_in(Bytes::new(), 0), None);
        // A quarter stream ID cut short: 0x40 starts a two-byte varint.
        assert_eq!(packet_in(Bytes::from_static(&[0x40]), 0), None);
        // The quarter stream ID and no context ID.
        assert_eq!(packet_in(datagram(5, 0, b"").slice(..1), 5), None);
        // A context ID cut short: 0x80 starts a four-byte varint.
        assert_eq!(packet_in(Bytes::from_static(&[5, 0x80, 0]), 5), None);
    }

    #[test]
    fn http3_frame_caps_apply_before_buffering_a_payload() {
        use h3::proto::frame::{Frame, FrameError, FrameType};

        let oversized = 64 * 1024 + 1;
        for frame_type in [FrameType::HEADERS, FrameType::SETTINGS] {
            let mut header = BytesMut::new();
            frame_type.encode(&mut header);
            put_varint(&mut header, oversized);
            let prefix = header.split_to(2).freeze();
            let mut fragmented = prefix.chain(header.freeze());

            assert!(matches!(
                Frame::decode(&mut fragmented),
                Err(FrameError::ExcessivePayload)
            ));
        }

        let mut header = BytesMut::new();
        FrameType::DATA.encode(&mut header);
        put_varint(&mut header, oversized);
        let frame = Frame::decode(&mut header.freeze()).unwrap();
        assert!(matches!(frame, Frame::Data(len) if len.0 == oversized as usize));
    }

    #[test]
    fn http3_authorization_survives_header_conversion_as_never_indexed() {
        use h3::proto::headers::Header;

        let config = super::super::Config::new("example.com", "default/vpc")
            .resolve()
            .unwrap();
        let token = BearerToken::new("fixture").unwrap();
        let (parts, ()) = request::build(&config, &token).unwrap().into_parts();
        let headers =
            Header::request(parts.method, parts.uri, parts.headers, parts.extensions).unwrap();
        let authorization = headers
            .into_iter()
            .find(|field| field.name.as_ref() == b"authorization")
            .unwrap();

        let mut block = Vec::new();
        h3::qpack::encode_stateless(&mut block, [authorization]).unwrap();

        // An empty dynamic table uses a two-byte field section prefix.
        // The field line starts with 01NT, with both N and T set.
        assert_eq!(block[2] >> 4, 0b0111);
        let decoded =
            h3::qpack::decode_stateless(&mut block.as_slice(), MAX_FIELD_SECTION_SIZE).unwrap();
        assert_eq!(decoded.fields[0].value.as_ref(), b"Bearer fixture");
    }

    fn addrs(n: u8) -> Vec<SocketAddr> {
        (1..=n)
            .map(|i| (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i.into()), 443).into())
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn tries_the_next_address_after_a_failure() {
        let a = addrs(3);
        let mut tried = Vec::new();
        let got = first_to_connect(&a, Duration::from_secs(15), |addr| {
            tried.push(addr);
            let ok = addr == a[2];
            async move {
                if ok {
                    Ok(addr)
                } else {
                    Err(Error::transient("refused"))
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(got, a[2]);
        assert_eq!(tried, a);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_address_gets_only_its_share() {
        let a = addrs(3);
        let start = Instant::now();
        let got = first_to_connect(&a, Duration::from_secs(15), |addr| {
            let silent = addr == a[0];
            async move {
                if silent {
                    std::future::pending::<()>().await;
                }
                Ok(addr)
            }
        })
        .await
        .unwrap();
        assert_eq!(got, a[1]);
        assert_eq!(start.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn reports_the_last_failure() {
        let a = addrs(2);
        let start = Instant::now();
        let err = first_to_connect(&a, Duration::from_secs(10), |addr| {
            let silent = addr == a[1];
            async move {
                if silent {
                    std::future::pending::<()>().await;
                }
                Err::<(), _>(Error::transient("refused"))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), &ErrorKind::Transient);
        assert!(err.to_string().contains("2001:db8::2"), "{err}");
        // The first failed at once, so the second had the whole budget.
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        let none = first_to_connect(&[], Duration::from_secs(1), |a| async move { Ok(a) }).await;
        assert!(none.is_err());
    }
}
