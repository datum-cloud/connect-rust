// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Probe is an example of reaching a gVPC without a TUN interface or
//! privileges. For each transport it runs a [`Client`] pinned to that
//! transport over a packet I/O device ([`Device::packets`]), prints what
//! the provider assigned, sends ICMPv6 echo requests into the tunnel with
//! the [`PacketSender`](datum_connect::device::PacketSender), and counts the
//! replies from the [`PacketReceiver`](datum_connect::device::PacketReceiver).
//!
//! It is the quickest check of a provider and a credential:
//!
//! ```sh
//! cargo run -p datum-connect --example probe -- --authority 192.0.2.10 --to 2001:db8:ff::1
//! ```
//!
//! It exits 0 when every transport it tried got at least one reply.

mod common;

use std::collections::HashSet;
use std::net::Ipv6Addr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use datum_connect::credential::CredentialSource;
use datum_connect::masque::{self, TransportMode};
use datum_connect::{Client, Config, Device, Network, State};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout_at};

/// How long a transport gets to bring the tunnel up. The client retries
/// failures with backoff until then. It covers the provider refusing the
/// second transport's session with a 503 until it has released the first
/// one's, which can take most of a minute.
const CONNECT_WITHIN: Duration = Duration::from_secs(90);

/// How long to wait for replies after the last request.
const REPLY_WAIT: Duration = Duration::from_secs(2);

/// Ping a gVPC address through the MASQUE tunnel, on each transport.
#[derive(Debug, Parser)]
#[command(name = "probe")]
struct Cli {
    #[command(flatten)]
    flags: common::Flags,
    /// gVPC IPv6 address to ping
    #[arg(long, env = "MASQUE_PROBE_TO")]
    to: Ipv6Addr,
    /// Echo requests per transport
    #[arg(long, default_value_t = 5)]
    count: u16,
    /// Time between echo requests
    #[arg(long, default_value = "200ms", value_parser = common::parse_duration)]
    interval: Duration,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    cli.flags.init_logging();
    let s = match cli.flags.settings().await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("probe: {e}");
            return ExitCode::from(2);
        }
    };

    let transports = match cli.flags.transport {
        TransportMode::Auto => vec![TransportMode::H3, TransportMode::H2],
        t => vec![t],
    };
    let mut ok = true;
    for t in transports {
        let name = if t == TransportMode::H3 { "h3" } else { "h2" };
        let mut cfg = s.masque.clone();
        cfg.transport = t;
        cfg.h3_retry = None;
        match probe(
            name,
            cfg,
            s.credential.clone(),
            cli.to,
            cli.count,
            cli.interval,
        )
        .await
        {
            Ok(replies) => {
                println!(
                    "{name}: {replies} of {} echo replies from {}",
                    cli.count, cli.to
                );
                ok &= replies > 0;
            }
            Err(e) => {
                println!("{name}: {e}");
                ok = false;
            }
        }
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Brings one tunnel up with `cfg` on the transport called `name`, pings `dst` through it `count` times,
/// and returns how many requests were answered.
async fn probe(
    name: &str,
    cfg: masque::Config,
    credential: Arc<dyn CredentialSource>,
    dst: Ipv6Addr,
    count: u16,
    interval: Duration,
) -> Result<usize, String> {
    let client = Client::new(Config::new(cfg, credential)).map_err(|e| e.to_string())?;
    // Subscribe before running, so no event is missed.
    let mut events = client.events();
    let (device, tx, mut rx) = Device::packets(64);
    let run = tokio::spawn(client.run(device));

    let result = async {
        let network = wait_up(&mut events).await?;
        println!("{name}: connected, {network}");

        let id = (std::process::id() & 0xffff) as u16;
        let (seen_tx, mut seen_rx) = mpsc::unbounded_channel();
        let reader = tokio::spawn(async move {
            while let Some(pkt) = rx.recv().await {
                if let Some(seq) = echo_reply(&pkt, id) {
                    let _ = seen_tx.send(seq);
                }
            }
        });

        for seq in 1..=count {
            tx.send(echo_request(network.address, dst, id, seq))
                .await
                .map_err(|e| format!("send: {e}"))?;
            sleep(interval).await;
        }

        let mut got = HashSet::new();
        let deadline = Instant::now() + REPLY_WAIT;
        while got.len() < usize::from(count) {
            match timeout_at(deadline, seen_rx.recv()).await {
                Ok(Some(seq)) => {
                    got.insert(seq);
                }
                _ => break,
            }
        }
        reader.abort();
        Ok(got.len())
    }
    .await;

    client.stop();
    match run.await {
        Ok(Err(e)) if result.is_ok() => Err(e.to_string()),
        _ => result,
    }
}

/// Waits for the tunnel to come up and returns its network. The client
/// logs and retries other failures; a terminal state or the deadline ends
/// the wait.
async fn wait_up(events: &mut datum_connect::Events) -> Result<Network, String> {
    let deadline = Instant::now() + CONNECT_WITHIN;
    let mut last = None;
    loop {
        let ev = match timeout_at(deadline, events.recv()).await {
            Ok(Some(ev)) => ev,
            Ok(None) => return Err("client gone".into()),
            Err(_) => {
                let why = last.map_or_else(String::new, |e| format!(", last error: {e}"));
                return Err(format!("not up within {CONNECT_WITHIN:?}{why}"));
            }
        };
        match ev.state {
            State::Up | State::Fallback => {
                return ev.network.ok_or_else(|| "up without a network".into());
            }
            State::Down => last = ev.error.or(last),
            s if s.is_terminal() => {
                let why = ev.error.map_or_else(String::new, |e| format!(": {e}"));
                return Err(format!("{s}{why}"));
            }
            _ => {}
        }
    }
}

/// Builds an IPv6 packet holding an ICMPv6 echo request.
fn echo_request(src: Ipv6Addr, dst: Ipv6Addr, id: u16, seq: u16) -> Vec<u8> {
    const DATA: &[u8] = b"probe";
    let mut icmp = vec![128, 0, 0, 0];
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(DATA);
    let sum = icmpv6_checksum(src, dst, &icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());

    let mut pkt = Vec::with_capacity(40 + icmp.len());
    pkt.extend_from_slice(&[6 << 4, 0, 0, 0]);
    pkt.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    pkt.push(58); // next header: ICMPv6
    pkt.push(64); // hop limit
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&icmp);
    pkt
}

/// Returns the sequence number of an ICMPv6 echo reply with identifier `id`.
fn echo_reply(pkt: &[u8], id: u16) -> Option<u16> {
    if pkt.len() < 48 || pkt[0] >> 4 != 6 || pkt[6] != 58 {
        return None;
    }
    let icmp = &pkt[40..];
    if icmp[0] != 129 || u16::from_be_bytes([icmp[4], icmp[5]]) != id {
        return None;
    }
    Some(u16::from_be_bytes([icmp[6], icmp[7]]))
}

/// The ICMPv6 checksum (RFC 4443, section 2.3) of `msg`, whose checksum
/// field is zero.
fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, msg: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + msg.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(msg);
    let mut sum: u32 = pseudo
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
