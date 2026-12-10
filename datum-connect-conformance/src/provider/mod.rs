// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! An in-process MASQUE CONNECT-IP provider for the conformance scenarios.
//!
//! It serves CONNECT-IP over HTTP/3 and HTTP/2 on one localhost port, as
//! Datum's provider does, and follows the rules a client can observe: a
//! missing credential gets 401, a wrong one or a wrong VPC 403, an
//! unsupported contract version 400 with the supported versions, and a
//! connector has one session at a time: it ends the old one when it admits
//! a new one, with a `SESSION_END` capsule that says whether the new session
//! is the same client's (reason 3) or another's (reason 1). Between steps a
//! test can change its behavior: refuse HTTP/3, rotate its token, end the
//! session with or without a reason, change the
//! assignment, or go silent. It can also misbehave on purpose: leave out
//! Extended CONNECT or HTTP Datagrams, stop reading an HTTP/2 session, and
//! send HTTP/3 datagrams a client must skip.

mod h2;
mod h3;
pub mod keytoken;
mod relay;
pub mod wire;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::Bytes;
use datum_connect::Transport;
use datum_connect::masque;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use ipnet::Ipv6Net;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

pub use keytoken::{AuthorizedKey, KeyClaims};

/// `SESSION_END` reason: another client took over the connector.
pub const SESSION_END_REPLACED: u64 = 1;
/// `SESSION_END` reason: the credential expired or was retired.
pub const SESSION_END_CREDENTIAL: u64 = 2;
/// `SESSION_END` reason: a newer session of the same client took over.
pub const SESSION_END_NEWER_SESSION: u64 = 3;

/// The provider's URI template path.
pub const PATH: &str = "/.well-known/masque/ip/*/*/";

/// What the provider does with HTTP/3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H3Mode {
    /// Serve HTTP/3.
    Normal,
    /// Leave every UDP packet unanswered, as if UDP were blocked.
    Unanswered,
    /// Answer every HTTP/3 request with this status.
    Refuse(u16),
}

/// A provider's starting configuration.
#[derive(Debug, Clone)]
pub struct ProviderOptions {
    /// The bearer token it accepts.
    pub token: String,
    /// The VPC it serves.
    pub vpc: String,
    /// The prefix it assigns.
    pub prefix: Ipv6Net,
    /// The routes it advertises.
    pub routes: Vec<Ipv6Net>,
    /// The contract versions it supports.
    pub contract_versions: Vec<String>,
    /// Whether it assigns an address when it admits a session.
    pub assign: bool,
    /// Whether it advertises routes when it admits a session.
    pub advertise: bool,
    /// Whether its SETTINGS allow Extended CONNECT, on both transports.
    pub extended_connect: bool,
    /// Whether its HTTP/3 SETTINGS allow HTTP Datagrams.
    pub h3_datagrams: bool,
    /// Whether its TLS accepts only the post-quantum `X25519MLKEM768` key
    /// exchange, on both transports, so a client that doesn't offer it
    /// fails the handshake.
    pub post_quantum_only: bool,
}

impl Default for ProviderOptions {
    fn default() -> Self {
        Self {
            token: "conformance-token".into(),
            vpc: "conformance-ns/conformance-vpc".into(),
            prefix: "2001:db8:1::/96".parse().expect("valid prefix"),
            routes: vec!["2001:db8:ff::/48".parse().expect("valid prefix")],
            contract_versions: vec![datum_connect::CONTRACT_VERSION.into()],
            assign: true,
            advertise: true,
            extended_connect: true,
            h3_datagrams: true,
            post_quantum_only: false,
        }
    }
}

/// What one CONNECT-IP request carried, and the status it got.
#[derive(Debug, Clone)]
pub struct RequestRecord {
    /// The transport it came over.
    pub transport: Transport,
    /// `galactic-contract-version`, if sent.
    pub contract_version: Option<String>,
    /// `galactic-client-id`, if sent.
    pub client_id: Option<String>,
    /// `galactic-sdk-version`, if sent.
    pub sdk_version: Option<String>,
    /// The status the provider answered.
    pub status: u16,
    /// The claims of the Connector-key token it carried, if it carried one
    /// whose form, signature and times were good.
    pub key_claims: Option<KeyClaims>,
    /// When it arrived.
    pub at: std::time::Instant,
}

/// Packets the provider answers with, for each packet a client sends.
pub type Handler = Arc<dyn Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync>;

/// Builds one raw QUIC datagram from the session's quarter stream ID.
pub type DatagramBuilder = Box<dyn FnOnce(u64) -> Bytes + Send>;

pub(crate) enum Ctl {
    Capsule(Bytes),
    Packet(Vec<u8>),
    /// A raw QUIC datagram; HTTP/2 sessions ignore it.
    H3Datagram(DatagramBuilder),
    /// Ends the session: with a `SESSION_END` capsule holding this value,
    /// if any, and then a clean close, or a reset of the stream.
    End {
        session_end: Option<Bytes>,
        reset: bool,
    },
}

impl Ctl {
    /// A clean end with no reason, as the provider did before `SESSION_END`.
    pub(crate) fn plain_end() -> Self {
        Ctl::End {
            session_end: None,
            reset: false,
        }
    }
}

struct Current {
    id: u64,
    ctl: mpsc::UnboundedSender<Ctl>,
    client_id: Option<String>,
    /// Whether the session's request carried contract version 0.2 or
    /// later. 0.2 is the first to have `SESSION_END`.
    session_end: bool,
}

struct State {
    opts: ProviderOptions,
    h3_mode: H3Mode,
    /// How long an HTTP/3 request waits before the provider decides on it.
    h3_delay: std::time::Duration,
    refusal: Option<(u16, Vec<(String, String)>)>,
    /// The Connector key whose tokens it accepts, if any.
    key: Option<AuthorizedKey>,
    /// Until when it answers the key's good tokens with 401, as Galactic's
    /// authority does for a key it hasn't synced yet.
    key_unknown_until: Option<std::time::Instant>,
    stall_h2_reads: bool,
    admitted: Vec<Transport>,
    requests: Vec<RequestRecord>,
    received: Vec<Vec<u8>>,
    current: Option<Current>,
    /// Whether admitting a session leaves the open one up.
    keep_previous: bool,
    /// Sessions left up when a newer one was admitted, oldest first.
    previous: Vec<Current>,
    next_id: u64,
    handler: Handler,
}

pub(crate) struct Shared {
    state: Mutex<State>,
    authority: String,
    silent: watch::Sender<bool>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn h3_mode(&self) -> H3Mode {
        self.state().h3_mode
    }

    pub(crate) fn h3_delay(&self) -> std::time::Duration {
        self.state().h3_delay
    }

    pub(crate) fn extended_connect(&self) -> bool {
        self.state().opts.extended_connect
    }

    pub(crate) fn h3_datagrams(&self) -> bool {
        self.state().opts.h3_datagrams
    }

    /// Whether an HTTP/2 session admitted now leaves the client's data
    /// unread.
    pub(crate) fn stall_h2_reads(&self) -> bool {
        self.state().stall_h2_reads
    }

    pub(crate) fn handle_packet(&self, packet: &[u8]) -> Vec<Vec<u8>> {
        let handler = {
            let mut s = self.state();
            s.received.push(packet.to_vec());
            s.handler.clone()
        };
        handler(packet)
    }

    /// The capsules a newly admitted session starts with.
    pub(crate) fn opening_capsules(&self) -> Vec<Bytes> {
        let s = self.state();
        let mut out = Vec::new();
        if s.opts.assign {
            out.push(wire::address_assign(Some(s.opts.prefix)));
        }
        if s.opts.advertise {
            out.push(wire::route_advertisement(&s.opts.routes));
        }
        out
    }

    /// Decides on a CONNECT-IP request. On admission it ends the previous
    /// session and returns the new session's control channel.
    pub(crate) fn admit(
        &self,
        transport: Transport,
        req: &Request<()>,
        protocol_ok: bool,
    ) -> Result<(u64, mpsc::UnboundedReceiver<Ctl>), Response<()>> {
        let header = |name: &str| {
            req.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let mut s = self.state();
        let mut key_claims = None;
        let decision = self.decide(&s, transport, req, protocol_ok, &mut key_claims);
        s.requests.push(RequestRecord {
            transport,
            contract_version: header("galactic-contract-version"),
            client_id: header("galactic-client-id"),
            sdk_version: header("galactic-sdk-version"),
            status: decision
                .as_ref()
                .map_or_else(|r| r.status().as_u16(), |_| 200),
            key_claims,
            at: std::time::Instant::now(),
        });
        decision?;
        let client_id = header("galactic-client-id");
        let keep = s.keep_previous;
        match s.current.take() {
            Some(old) if keep => s.previous.push(old),
            Some(old) => {
                // The provider keeps one session per connector. It says why
                // it ends the old one, on the sessions that have the capsule.
                let reason = if client_id.is_some() && old.client_id == client_id {
                    SESSION_END_NEWER_SESSION
                } else {
                    SESSION_END_REPLACED
                };
                let _ = old.ctl.send(Ctl::End {
                    session_end: old.session_end.then(|| wire::varint(reason)),
                    reset: false,
                });
            }
            None => {}
        }
        let (tx, rx) = mpsc::unbounded_channel();
        s.next_id += 1;
        let id = s.next_id;
        s.current = Some(Current {
            id,
            ctl: tx,
            client_id,
            session_end: header("galactic-contract-version").is_some_and(|v| v != "0.1"),
        });
        s.admitted.push(transport);
        Ok((id, rx))
    }

    fn decide(
        &self,
        s: &State,
        transport: Transport,
        req: &Request<()>,
        protocol_ok: bool,
        key_claims: &mut Option<KeyClaims>,
    ) -> Result<(), Response<()>> {
        if let Some((status, headers)) = &s.refusal {
            return Err(response(*status, headers));
        }
        if transport == Transport::H3
            && let H3Mode::Refuse(status) = s.h3_mode
        {
            return Err(response(status, &[]));
        }
        if req.method() != http::Method::CONNECT || !protocol_ok || req.uri().path() != PATH {
            return Err(response(404, &[]));
        }
        if req.uri().authority().map(|a| a.as_str()) != Some(self.authority.as_str()) {
            return Err(response(421, &[]));
        }
        let version = req
            .headers()
            .get("galactic-contract-version")
            .and_then(|v| v.to_str().ok());
        if !version.is_some_and(|v| compatible(v, &s.opts.contract_versions)) {
            let list = s.opts.contract_versions.join(", ");
            return Err(response(
                400,
                &[("galactic-contract-versions".into(), list)],
            ));
        }
        let auth = req
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let Some(auth) = auth else {
            return Err(response(401, &[]));
        };
        let vpc = req
            .headers()
            .get("galactic-vpc")
            .and_then(|v| v.to_str().ok());
        if let Some(token) = auth
            .strip_prefix("Bearer ")
            .and_then(|t| t.strip_prefix(keytoken::PREFIX))
        {
            let host = self
                .authority
                .rsplit_once(':')
                .map_or(self.authority.as_str(), |(h, _)| h);
            let not_yet = s
                .key_unknown_until
                .is_some_and(|t| std::time::Instant::now() < t);
            return match keytoken::check(token, s.key.as_ref(), vpc.unwrap_or_default(), host) {
                Ok(claims) if not_yet => {
                    *key_claims = Some(claims);
                    Err(response(401, &[]))
                }
                Ok(claims) => {
                    *key_claims = Some(claims);
                    Ok(())
                }
                Err(keytoken::Refused::OtherVpc(claims)) => {
                    *key_claims = Some(*claims);
                    Err(response(403, &[]))
                }
                Err(keytoken::Refused::Unauthenticated(why)) => {
                    tracing::debug!(why, "key token refused");
                    Err(response(401, &[]))
                }
            };
        }
        if auth != format!("Bearer {}", s.opts.token) {
            return Err(response(403, &[]));
        }
        if vpc != Some(s.opts.vpc.as_str()) {
            return Err(response(403, &[]));
        }
        Ok(())
    }

    /// Forgets a session that ended, unless another replaced it. When the
    /// open session ends, the newest session it left up is the open one
    /// again.
    pub(crate) fn session_closed(&self, id: u64) {
        let mut s = self.state();
        if s.current.as_ref().is_some_and(|c| c.id == id) {
            s.current = s.previous.pop();
        } else {
            s.previous.retain(|c| c.id != id);
        }
    }

    fn send(&self, ctl: Ctl) -> bool {
        match &self.state().current {
            Some(c) => c.ctl.send(ctl).is_ok(),
            None => false,
        }
    }
}

/// Whether a request's contract version is one the provider supports: the
/// same major version, where each 0.x minor version counts as a major one.
pub fn compatible(version: &str, supported: &[String]) -> bool {
    fn major(v: &str) -> Option<String> {
        let mut parts = v.trim().split('.');
        let maj = parts.next()?.parse::<u64>().ok()?;
        let min = parts.next().map(str::parse::<u64>);
        Some(match (maj, min) {
            (0, Some(Ok(m))) => format!("0.{m}"),
            (0, _) => return None,
            (m, _) => m.to_string(),
        })
    }
    let Some(want) = major(version) else {
        return false;
    };
    supported
        .iter()
        .any(|s| major(s).as_deref() == Some(want.as_str()))
}

fn response(status: u16, headers: &[(String, String)]) -> Response<()> {
    let mut r = Response::new(());
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
    let h: &mut HeaderMap = r.headers_mut();
    for (k, v) in headers {
        if let (Ok(k), Ok(v)) = (
            http::header::HeaderName::try_from(k.as_str()),
            HeaderValue::try_from(v.as_str()),
        ) {
            h.append(k, v);
        }
    }
    r
}

/// The 200 that admits a session.
pub(crate) fn admitted_response() -> Response<()> {
    response(200, &[("capsule-protocol".into(), "?1".into())])
}

/// A running test provider. Dropping it stops it.
pub struct TestProvider {
    shared: Arc<Shared>,
    port: u16,
    cert_pem: String,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for TestProvider {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// The TLS 1.3 server configuration for one transport, offering `alpn`.
/// With `post_quantum_only`, the only key exchange group is
/// `X25519MLKEM768`.
fn server_tls(
    post_quantum_only: bool,
    cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    alpn: &[u8],
) -> std::io::Result<rustls::ServerConfig> {
    let mut crypto = rustls::crypto::aws_lc_rs::default_provider();
    if post_quantum_only {
        crypto.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    }
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(crypto))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(std::io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(std::io::Error::other)?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    Ok(tls)
}

impl TestProvider {
    /// Starts a provider on a free localhost port, for both transports.
    pub async fn start(opts: ProviderOptions) -> std::io::Result<TestProvider> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .map_err(std::io::Error::other)?;
        let cert_pem = cert.cert.pem();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der())
            .map_err(std::io::Error::other)?;
        let pq_only = opts.post_quantum_only;
        let h3_tls = server_tls(pq_only, cert_der.clone(), key_der.clone_key(), b"h3")?;
        let h2_tls = server_tls(pq_only, cert_der, key_der, b"h2")?;

        let (udp, tcp) = relay::bind_pair()?;
        let port = udp.local_addr()?.port();
        let authority = format!("localhost:{port}");
        let (silent, _) = watch::channel(false);
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                opts,
                h3_mode: H3Mode::Normal,
                h3_delay: std::time::Duration::ZERO,
                refusal: None,
                key: None,
                key_unknown_until: None,
                stall_h2_reads: false,
                admitted: Vec::new(),
                requests: Vec::new(),
                received: Vec::new(),
                current: None,
                keep_previous: false,
                previous: Vec::new(),
                next_id: 0,
                handler: Arc::new(wire::echo),
            }),
            authority,
            silent,
        });

        let local: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
        let (h3_addr, h3_task) = h3::serve(shared.clone(), local, h3_tls)?;
        let (h2_addr, h2_task) = h2::serve(shared.clone(), local, h2_tls).await?;
        let relays = relay::start(shared.clone(), udp, tcp, h3_addr, h2_addr);
        let mut tasks = vec![h3_task, h2_task];
        tasks.extend(relays);
        Ok(TestProvider {
            shared,
            port,
            cert_pem,
            tasks,
        })
    }

    /// The port both transports listen on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The authority clients must send.
    pub fn authority(&self) -> String {
        self.shared.authority.clone()
    }

    /// The PEM certificate clients verify the provider with.
    pub fn root_ca_pem(&self) -> &str {
        &self.cert_pem
    }

    /// The token the provider accepts now.
    pub fn token(&self) -> String {
        self.shared.state().opts.token.clone()
    }

    /// The VPC the provider serves.
    pub fn vpc(&self) -> String {
        self.shared.state().opts.vpc.clone()
    }

    /// A MASQUE configuration that reaches this provider.
    pub fn masque_config(&self) -> masque::Config {
        masque::Config::new(self.authority(), self.vpc())
            .with_endpoint(format!("127.0.0.1:{}", self.port))
            .with_root_cas_pem(self.cert_pem.clone())
    }

    /// Accepts only `token` from now on. Open sessions stay.
    pub fn rotate_token(&self, token: &str) {
        self.shared.state().opts.token = token.to_owned();
    }

    /// Accepts Connector-key tokens of `key` from now on, besides the
    /// token. `None` accepts none. Open sessions stay.
    pub fn authorize_key(&self, key: Option<AuthorizedKey>) {
        self.shared.state().key = key;
    }

    /// Answers the authorized key's good tokens with 401 until `until`, as
    /// for a key the authority hasn't synced yet. `None` stops.
    pub fn key_unknown_until(&self, until: Option<std::time::Instant>) {
        self.shared.state().key_unknown_until = until;
    }

    /// Changes how HTTP/3 is answered.
    pub fn set_h3(&self, mode: H3Mode) {
        self.shared.state().h3_mode = mode;
    }

    /// Makes the provider wait this long before it decides on each HTTP/3
    /// request from now on, so a test can act while a move to HTTP/3 is
    /// still waiting to be admitted.
    pub fn set_h3_delay(&self, delay: std::time::Duration) {
        self.shared.state().h3_delay = delay;
    }

    /// Answers every request, on both transports, with this status and
    /// headers; `None` stops refusing.
    pub fn refuse(&self, refusal: Option<(u16, Vec<(String, String)>)>) {
        self.shared.state().refusal = refusal;
    }

    /// Whether admitting a session from now on leaves the open one up, as a
    /// provider would that has not yet ended it. The client then decides
    /// which session to keep: when the newer one ends, the older one is the
    /// open session again.
    pub fn set_keep_previous(&self, keep: bool) {
        self.shared.state().keep_previous = keep;
    }

    /// Whether later sessions get an assignment and routes when admitted.
    pub fn set_opening(&self, assign: bool, advertise: bool) {
        let mut s = self.shared.state();
        s.opts.assign = assign;
        s.opts.advertise = advertise;
    }

    /// Assigns `prefix` to the open session and to later ones; `None` sends
    /// an assignment with no IPv6 prefix.
    pub fn assign(&self, prefix: Option<Ipv6Net>) {
        if let Some(p) = prefix {
            self.shared.state().opts.prefix = p;
        }
        self.shared.send(Ctl::Capsule(wire::address_assign(prefix)));
    }

    /// Assigns `prefix` to sessions admitted from now on, and leaves the
    /// open session as it is.
    pub fn assign_later(&self, prefix: Ipv6Net) {
        self.shared.state().opts.prefix = prefix;
    }

    /// Advertises `routes` to the open session and to later ones.
    pub fn advertise(&self, routes: Vec<Ipv6Net>) {
        let cap = wire::route_advertisement(&routes);
        self.shared.state().opts.routes = routes;
        self.shared.send(Ctl::Capsule(cap));
    }

    /// Sends raw bytes on the open session's capsule stream.
    pub fn send_raw_capsule(&self, bytes: Bytes) -> bool {
        self.shared.send(Ctl::Capsule(bytes))
    }

    /// Sends `packet` to the client of the open session.
    pub fn inject(&self, packet: Vec<u8>) -> bool {
        self.shared.send(Ctl::Packet(packet))
    }

    /// Sends one raw QUIC datagram on the open HTTP/3 session's connection,
    /// built from the session's quarter stream ID. A well-formed HTTP
    /// Datagram is that ID as a varint, a context ID, and the payload;
    /// tests build the ones a client must skip. An HTTP/2 session ignores
    /// it.
    pub fn inject_h3_datagram(&self, build: impl FnOnce(u64) -> Bytes + Send + 'static) -> bool {
        self.shared.send(Ctl::H3Datagram(Box::new(build)))
    }

    /// Whether HTTP/2 sessions admitted from now on leave the client's data
    /// unread, so the stream's flow-control window fills and the client's
    /// sends wait. Open sessions keep what they were admitted with.
    pub fn set_stall_h2_reads(&self, stall: bool) {
        self.shared.state().stall_h2_reads = stall;
    }

    /// Ends the open session with no reason and a clean close, as the
    /// provider did before it had `SESSION_END`.
    pub fn end_session(&self) -> bool {
        self.shared.send(Ctl::plain_end())
    }

    /// Ends the open session as the provider does when it has a reason: a
    /// `SESSION_END` capsule with this reason, then a clean close.
    pub fn end_session_with(&self, reason: u64) -> bool {
        self.end_session_raw(Some(wire::varint(reason)), false)
    }

    /// Ends the open session with a `SESSION_END` capsule whose value is
    /// `value`, if any, then a clean close, or a reset of the stream when
    /// `reset` is true.
    pub fn end_session_raw(&self, value: Option<Bytes>, reset: bool) -> bool {
        self.shared.send(Ctl::End {
            session_end: value,
            reset,
        })
    }

    /// Whether a session is open.
    pub fn has_session(&self) -> bool {
        self.shared.state().current.is_some()
    }

    /// Stops answering anything on either transport, or starts again.
    pub fn set_silent(&self, silent: bool) {
        self.shared.silent.send_replace(silent);
    }

    /// Answers packets with `handler` instead of echoing them.
    pub fn set_handler(&self, handler: Handler) {
        self.shared.state().handler = handler;
    }

    /// The transports of the sessions admitted so far, in order.
    pub fn admitted(&self) -> Vec<Transport> {
        self.shared.state().admitted.clone()
    }

    /// Every CONNECT-IP request so far.
    pub fn requests(&self) -> Vec<RequestRecord> {
        self.shared.state().requests.clone()
    }

    /// A handle that reads the request log from another task, such as a
    /// credential source that acts on what the provider answered.
    pub fn request_log(&self) -> RequestLog {
        RequestLog(self.shared.clone())
    }

    /// Every packet clients sent so far.
    pub fn received(&self) -> Vec<Vec<u8>> {
        self.shared.state().received.clone()
    }
}

/// The provider's request log, readable apart from the provider's handle.
#[derive(Clone)]
pub struct RequestLog(Arc<Shared>);

impl std::fmt::Debug for RequestLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestLog").finish_non_exhaustive()
    }
}

impl RequestLog {
    /// Every CONNECT-IP request so far.
    pub fn requests(&self) -> Vec<RequestRecord> {
        self.0.state().requests.clone()
    }

    /// The status of every request so far, in order.
    pub fn statuses(&self) -> Vec<u16> {
        self.0.state().requests.iter().map(|r| r.status).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::compatible;

    #[test]
    fn contract_version_compatibility() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(compatible("0.1", &s(&["0.1"])));
        assert!(!compatible("0.2", &s(&["0.1"])));
        assert!(compatible("0.2", &s(&["0.1", "0.2"])));
        assert!(compatible("1.4", &s(&["1.0"])));
        assert!(!compatible("2.0", &s(&["1.0"])));
        assert!(!compatible("", &s(&["0.1"])));
        assert!(!compatible("x", &s(&["0.1"])));
    }
}
