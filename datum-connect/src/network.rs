// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! What the provider assigned, how the tunnel reached it, and what the client
//! forwarded.

use std::fmt;
use std::net::Ipv6Addr;

use ipnet::Ipv6Net;

/// The inner packet size every provider path guarantees, and the MTU of
/// every [`Network`].
pub const INNER_MTU: u16 = 1280;

/// The network the provider assigned, for the caller to apply to the host.
///
/// The client makes one for every tunnel. [`Network::new`] makes one by
/// hand, for `netconfig::apply` or a test.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Network {
    /// The client's delegated IPv6 prefix, such as a /96.
    pub prefix: Ipv6Net,
    /// The IPv6 address the client sends from.
    pub address: Ipv6Addr,
    /// The IPv6 destinations the client may reach through the tunnel.
    pub routes: Vec<Ipv6Net>,
    /// The inner packet size to configure on the device.
    pub mtu: u16,
}

impl Network {
    /// A network with the MTU every provider path guarantees,
    /// [`INNER_MTU`].
    pub fn new(prefix: Ipv6Net, address: Ipv6Addr, routes: impl Into<Vec<Ipv6Net>>) -> Self {
        Self {
            prefix,
            address,
            routes: routes.into(),
            mtu: INNER_MTU,
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "prefix={} address={} routes=[",
            self.prefix, self.address
        )?;
        for (i, r) in self.routes.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{r}")?;
        }
        write!(f, "] mtu={}", self.mtu)
    }
}

/// The HTTP version a MASQUE tunnel runs over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Transport {
    /// HTTP/3, the preferred transport.
    H3,
    /// HTTP/2, the fallback.
    H2,
}

impl Transport {
    /// The contract's name for the transport: `"h3"` or `"h2"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::H3 => "h3",
            Transport::H2 => "h2",
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a tunnel reached the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Path {
    /// The transport in use.
    pub transport: Transport,
    /// True when the preferred path failed, or was skipped, and this one
    /// was used instead.
    pub fallback: bool,
}

impl Path {
    /// A path over `transport`. `fallback` says the preferred path was not
    /// used.
    pub fn new(transport: Transport, fallback: bool) -> Self {
        Self {
            transport,
            fallback,
        }
    }
}

/// Counters of what the client forwarded. They never reset while the client
/// exists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Packets sent into the tunnel.
    pub packets_out: u64,
    /// Bytes sent into the tunnel.
    pub bytes_out: u64,
    /// Packets delivered to the device.
    pub packets_in: u64,
    /// Bytes delivered to the device.
    pub bytes_in: u64,
    /// Tunnels that came up and later went down.
    pub reconnects: u64,
    /// Packets the client did not forward, in either direction: packets
    /// from the device it did not send, and packets from the provider it
    /// did not deliver to the device because they were invalid, addressed
    /// outside the assigned prefix, or refused by the device.
    pub dropped: u64,
    /// The path of the current or last tunnel, if any came up.
    pub path: Option<Path>,
}
