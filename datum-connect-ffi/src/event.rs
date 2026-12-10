// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Events, networks and stats.

use std::ffi::{CStr, c_char};
use std::net::Ipv6Addr;

use ipnet_compat::prefix_of;
use sdk::{ErrorKind, Event, Network, State, Stats, Transport};

use crate::base::datum_connect_status::{self, *};
use crate::util::{
    Fail, R, copy_out, free, guard, handle, out, out_handle, out_opt, shield, status_of,
    struct_size,
};

/// The client's states, as the contract names them.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum datum_connect_state {
    /// Not connected; it may reconnect.
    DATUM_CONNECT_STATE_DOWN = 0,
    /// Opening a tunnel.
    DATUM_CONNECT_STATE_CONNECTING = 1,
    /// Up on the preferred transport.
    DATUM_CONNECT_STATE_UP = 2,
    /// Up on HTTP/2 after HTTP/3 failed.
    DATUM_CONNECT_STATE_FALLBACK = 3,
    /// Terminal: the credential is revoked.
    DATUM_CONNECT_STATE_REVOKED = 4,
    /// Terminal: another session replaced this one.
    DATUM_CONNECT_STATE_REPLACED = 5,
    /// Terminal: the provider doesn't support this contract version.
    DATUM_CONNECT_STATE_INCOMPATIBLE = 6,
}

pub(crate) fn state_of(s: State) -> datum_connect_state {
    match s {
        State::Connecting => datum_connect_state::DATUM_CONNECT_STATE_CONNECTING,
        State::Up => datum_connect_state::DATUM_CONNECT_STATE_UP,
        State::Fallback => datum_connect_state::DATUM_CONNECT_STATE_FALLBACK,
        State::Revoked => datum_connect_state::DATUM_CONNECT_STATE_REVOKED,
        State::Replaced => datum_connect_state::DATUM_CONNECT_STATE_REPLACED,
        State::Incompatible => datum_connect_state::DATUM_CONNECT_STATE_INCOMPATIBLE,
        _ => datum_connect_state::DATUM_CONNECT_STATE_DOWN,
    }
}

/// A tunnel's transport.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum datum_connect_transport {
    /// No tunnel.
    DATUM_CONNECT_TRANSPORT_NONE = 0,
    /// HTTP/3.
    DATUM_CONNECT_TRANSPORT_H3 = 1,
    /// HTTP/2.
    DATUM_CONNECT_TRANSPORT_H2 = 2,
}

fn transport_of(t: Transport) -> datum_connect_transport {
    match t {
        Transport::H3 => datum_connect_transport::DATUM_CONNECT_TRANSPORT_H3,
        _ => datum_connect_transport::DATUM_CONNECT_TRANSPORT_H2,
    }
}

/// An IPv6 prefix: 16 address bytes in network order, and a length.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct datum_connect_ip6_prefix {
    /// The address.
    pub addr: [u8; 16],
    /// The prefix length, 0 to 128.
    pub len: u8,
}

mod ipnet_compat {
    use super::datum_connect_ip6_prefix;

    pub(super) fn prefix_of(addr: std::net::Ipv6Addr, len: u8) -> datum_connect_ip6_prefix {
        datum_connect_ip6_prefix {
            addr: addr.octets(),
            len,
        }
    }
}

/// The client's counters. Set `size` to `sizeof(datum_connect_stats)`
/// before passing it to `datum_connect_client_stats`: a library newer than
/// the caller then writes only the fields the caller knows.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct datum_connect_stats {
    /// `sizeof(datum_connect_stats)`, set by the caller.
    /// `datum_connect_client_stats` sets it to the number of bytes it wrote.
    pub size: usize,
    /// Packets sent into the tunnel.
    pub packets_out: u64,
    /// Bytes sent into the tunnel.
    pub bytes_out: u64,
    /// Packets received from the tunnel.
    pub packets_in: u64,
    /// Bytes received from the tunnel.
    pub bytes_in: u64,
    /// Tunnels opened after the first.
    pub reconnects: u64,
    /// Packets dropped: outbound ones the packet rules refused, and inbound
    /// ones not delivered to the device.
    pub dropped: u64,
    /// The current tunnel's transport, `DATUM_CONNECT_TRANSPORT_NONE` when
    /// down.
    pub transport: datum_connect_transport,
    /// Whether the current tunnel is a fallback.
    pub fallback: bool,
}

fn stats_of(s: &Stats) -> datum_connect_stats {
    datum_connect_stats {
        size: size_of::<datum_connect_stats>(),
        packets_out: s.packets_out,
        bytes_out: s.bytes_out,
        packets_in: s.packets_in,
        bytes_in: s.bytes_in,
        reconnects: s.reconnects,
        dropped: s.dropped,
        transport: s
            .path
            .map_or(datum_connect_transport::DATUM_CONNECT_TRANSPORT_NONE, |p| {
                transport_of(p.transport)
            }),
        fallback: s.path.is_some_and(|p| p.fallback),
    }
}

/// Writes as much of `stats` as the caller's struct holds, by its `size`.
pub(crate) unsafe fn write_stats(out_stats: *mut datum_connect_stats, stats: &Stats) -> R {
    // SAFETY: a valid pointer or NULL; the struct starts with its size.
    let size = unsafe { struct_size(out_stats.cast(), "out_stats") }?;
    let n = size.min(size_of::<datum_connect_stats>());
    let full = datum_connect_stats {
        size: n,
        ..stats_of(stats)
    };
    // SAFETY: the caller's struct holds `size >= n` writable bytes. The
    // copy is untyped, so it may carry padding.
    unsafe {
        std::ptr::copy_nonoverlapping((&raw const full).cast::<u8>(), out_stats.cast::<u8>(), n);
    }
    Ok(())
}

/// A state change. Free it with `datum_connect_event_free`, unless the
/// library passed it to a callback.
pub struct datum_connect_event {
    pub(crate) event: Event,
}

/// An assigned network. Free it with `datum_connect_network_free`.
pub struct datum_connect_network {
    pub(crate) network: Network,
}

#[cfg(test)]
pub(crate) fn new_network(n: Network) -> *mut datum_connect_network {
    Box::into_raw(Box::new(datum_connect_network { network: n }))
}

/// The event's state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_event_state(
    event: *const datum_connect_event,
    out_state: *mut datum_connect_state,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let e = unsafe { handle(event, "event") }?;
        // SAFETY: out-parameter contract.
        unsafe { out(out_state, state_of(e.event.state), "out_state") }
    })
}

/// The event's state as the contract names it, such as `"fallback"`. A
/// static string; NULL for a NULL event.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_event_state_name(
    event: *const datum_connect_event,
) -> *const c_char {
    shield(std::ptr::null(), || {
        // SAFETY: handle contract.
        let Some(e) = (unsafe { event.as_ref() }) else {
            return std::ptr::null();
        };
        let name: &CStr = match e.event.state {
            State::Connecting => c"connecting",
            State::Up => c"up",
            State::Fallback => c"fallback",
            State::Revoked => c"revoked",
            State::Replaced => c"replaced",
            State::Incompatible => c"incompatible",
            _ => c"down",
        };
        name.as_ptr()
    })
}

fn error_of(e: &datum_connect_event) -> Result<&sdk::Error, Fail> {
    e.event
        .error
        .as_ref()
        .ok_or_else(|| Fail::new(DATUM_CONNECT_ERR_NOT_FOUND, "the event has no error"))
}

/// Why the client went down or stopped: the error's status, and the HTTP
/// status for `DATUM_CONNECT_ERR_PROVIDER_STATUS` and for a
/// `DATUM_CONNECT_ERR_CREDENTIAL_REFUSED` the provider answered with 401 or
/// 403 (0 otherwise). Either
/// out-parameter may be NULL. `DATUM_CONNECT_ERR_NOT_FOUND` when the event
/// has no error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_event_error(
    event: *const datum_connect_event,
    out_status: *mut datum_connect_status,
    out_http_status: *mut u16,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let err = error_of(unsafe { handle(event, "event") }?)?;
        let http = err.http_status().unwrap_or(0);
        // SAFETY: out-parameter contract.
        unsafe {
            out_opt(out_status, status_of(err.kind()));
            out_opt(out_http_status, http);
        }
        Ok(())
    })
}

/// Copies the event's error message into `buf`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_event_error_message(
    event: *const datum_connect_event,
    buf: *mut c_char,
    len: usize,
    needed: *mut usize,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let err = error_of(unsafe { handle(event, "event") }?)?;
        // SAFETY: buffer contract.
        unsafe { copy_out(&err.to_string(), buf, len, needed) }
    })
}

/// For `DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT`, copies the contract
/// versions the provider supports, comma-separated, into `buf`.
/// `DATUM_CONNECT_ERR_NOT_FOUND` otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_event_supported_versions(
    event: *const datum_connect_event,
    buf: *mut c_char,
    len: usize,
    needed: *mut usize,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let err = error_of(unsafe { handle(event, "event") }?)?;
        let ErrorKind::IncompatibleContract { supported } = err.kind() else {
            return Err(Fail::new(
                DATUM_CONNECT_ERR_NOT_FOUND,
                "not an incompatible contract",
            ));
        };
        // SAFETY: buffer contract.
        unsafe { copy_out(&supported.join(","), buf, len, needed) }
    })
}

/// The network of an `up` or `fallback` event, as a new handle.
/// `DATUM_CONNECT_ERR_NOT_FOUND` for other events.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_event_network(
    event: *const datum_connect_event,
    out_network: *mut *mut datum_connect_network,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let e = unsafe { handle(event, "event") }?;
        let n =
            e.event.network.clone().ok_or_else(|| {
                Fail::new(DATUM_CONNECT_ERR_NOT_FOUND, "the event has no network")
            })?;
        // SAFETY: out-parameter contract.
        unsafe {
            out_handle(
                out_network,
                datum_connect_network { network: n },
                "out_network",
            )
        }
    })
}

/// The path of an `up` or `fallback` event. Either out-parameter may be
/// NULL. `DATUM_CONNECT_ERR_NOT_FOUND` for other events.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_event_path(
    event: *const datum_connect_event,
    out_transport: *mut datum_connect_transport,
    out_fallback: *mut bool,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let e = unsafe { handle(event, "event") }?;
        let p = e
            .event
            .path
            .ok_or_else(|| Fail::new(DATUM_CONNECT_ERR_NOT_FOUND, "the event has no path"))?;
        // SAFETY: out-parameter contract.
        unsafe {
            out_opt(out_transport, transport_of(p.transport));
            out_opt(out_fallback, p.fallback);
        }
        Ok(())
    })
}

/// Frees an event. NULL is ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_event_free(event: *mut datum_connect_event) {
    // SAFETY: a handle from this library, freed once.
    unsafe { free(event) }
}

/// The assigned prefix.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_network_prefix(
    network: *const datum_connect_network,
    out_prefix: *mut datum_connect_ip6_prefix,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let n = &unsafe { handle(network, "network") }?.network;
        let p = prefix_of(n.prefix.network(), n.prefix.prefix_len());
        // SAFETY: out-parameter contract.
        unsafe { out(out_prefix, p, "out_prefix") }
    })
}

/// The tunnel's address, as 16 bytes written to `out_addr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_network_address(
    network: *const datum_connect_network,
    out_addr: *mut u8,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let n = &unsafe { handle(network, "network") }?.network;
        // SAFETY: `out_addr` holds 16 writable bytes.
        unsafe { out(out_addr.cast::<[u8; 16]>(), n.address.octets(), "out_addr") }
    })
}

/// The inner MTU, 1280.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_network_mtu(
    network: *const datum_connect_network,
    out_mtu: *mut u16,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let n = &unsafe { handle(network, "network") }?.network;
        // SAFETY: out-parameter contract.
        unsafe { out(out_mtu, n.mtu, "out_mtu") }
    })
}

/// How many routes the network has.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_network_route_count(
    network: *const datum_connect_network,
    out_count: *mut usize,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let n = &unsafe { handle(network, "network") }?.network;
        // SAFETY: out-parameter contract.
        unsafe { out(out_count, n.routes.len(), "out_count") }
    })
}

/// The route at `index`. `DATUM_CONNECT_ERR_INVALID_ARGUMENT` past the end.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_network_route(
    network: *const datum_connect_network,
    index: usize,
    out_prefix: *mut datum_connect_ip6_prefix,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let n = &unsafe { handle(network, "network") }?.network;
        let r = n.routes.get(index).ok_or_else(|| {
            Fail::new(
                DATUM_CONNECT_ERR_INVALID_ARGUMENT,
                "route index out of range",
            )
        })?;
        // SAFETY: out-parameter contract.
        unsafe {
            out(
                out_prefix,
                prefix_of(r.network(), r.prefix_len()),
                "out_prefix",
            )
        }
    })
}

/// Copies a one-line description of the network into `buf`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_network_format(
    network: *const datum_connect_network,
    buf: *mut c_char,
    len: usize,
    needed: *mut usize,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let n = &unsafe { handle(network, "network") }?.network;
        // SAFETY: buffer contract.
        unsafe { copy_out(&n.to_string(), buf, len, needed) }
    })
}

/// Frees a network. NULL is ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_network_free(network: *mut datum_connect_network) {
    // SAFETY: a handle from this library, freed once.
    unsafe { free(network) }
}

/// Copies a prefix as text, such as `"2001:db8:1::/96"`, into `buf`. A length
/// above 128 is `DATUM_CONNECT_ERR_INVALID_ARGUMENT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_ip6_prefix_format(
    prefix: *const datum_connect_ip6_prefix,
    buf: *mut c_char,
    len: usize,
    needed: *mut usize,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let p = unsafe { handle(prefix, "prefix") }?;
        if p.len > 128 {
            return Err(Fail::new(
                DATUM_CONNECT_ERR_INVALID_ARGUMENT,
                format!("prefix length {} is above 128", p.len),
            ));
        }
        let s = format!("{}/{}", Ipv6Addr::from(p.addr), p.len);
        // SAFETY: buffer contract.
        unsafe { copy_out(&s, buf, len, needed) }
    })
}
