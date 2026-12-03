// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Applying a network to an interface: MTU, address and routes.
//!
//! This is the only part of the SDK that changes the host, and it is
//! optional: the client never calls it. An application can apply the
//! network itself, or hand it to an OS VPN framework instead.
//!
//! [`apply`] is implemented on Linux, through netlink. On every other
//! platform it fails with [`ErrorKind::Unsupported`] and changes nothing.

use crate::error::{Error, ErrorKind};
use crate::network::Network;

/// Applies `network` to the interface named `ifname`: enables IPv6 on it,
/// sets the MTU, assigns the address as a /128, brings it up and routes
/// each of the network's routes through it, with the address as source.
///
/// It also removes what an earlier network added and this one doesn't
/// have: other global IPv6 addresses on the interface, and every route
/// through it that this function adds (IPv6, unicast, protocol `boot`, in
/// the main table), whatever its destination, the default route included.
/// Routes through other interfaces are never touched: a route is added
/// beside any other route to the same destination, never in its place, so
/// which of the two the system uses is its own choice. Applying the same
/// network again changes nothing. It needs `CAP_NET_ADMIN`.
///
/// A name that is not an interface's, and an interface that doesn't exist,
/// fail before anything on the host changes.
pub async fn apply(ifname: &str, network: &Network) -> Result<(), Error> {
    if !valid_ifname(ifname) {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            format!("netconfig: {ifname:?} is not an interface name"),
        ));
    }
    imp::apply(ifname, network).await
}

/// Whether `name` can name a Linux interface. `all` and `default` can't:
/// under `/proc/sys/net/ipv6/conf` they are the switches for every
/// interface, and for interfaces yet to be created.
fn valid_ifname(name: &str) -> bool {
    !(name.is_empty()
        || name.len() > 15
        || name == "."
        || name == ".."
        || name == "all"
        || name == "default"
        || name
            .chars()
            .any(|c| c == '/' || c == ':' || c.is_whitespace() || c.is_control()))
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub(super) async fn apply(_: &str, _: &Network) -> Result<(), Error> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "netconfig: applying a network is implemented only on Linux",
        ))
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::fmt::Display;
    use std::net::{IpAddr, Ipv6Addr};

    use futures_util::{StreamExt, TryStreamExt};
    use ipnet::Ipv6Net;
    use rtnetlink::packet_core::{
        NLM_F_ACK, NLM_F_CREATE, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
    };
    use rtnetlink::packet_route::AddressFamily;
    use rtnetlink::packet_route::RouteNetlinkMessage;
    use rtnetlink::packet_route::address::{
        AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage, AddressScope,
    };
    use rtnetlink::packet_route::route::{
        RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope,
        RouteType,
    };
    use rtnetlink::{Handle, LinkUnspec, RouteMessageBuilder};

    use super::*;

    const ESRCH: i32 = 3;
    const EEXIST: i32 = 17;

    /// The flags a route is added with: create it, and nothing more.
    ///
    /// Not `NLM_F_REPLACE`: for IPv6 the kernel replaces the first route
    /// with the same destination and metric, whatever interface it is
    /// through, so a default route added that way can take the place of
    /// the host's own. Not `NLM_F_EXCL` either: with it the kernel refuses
    /// the route when any route has that destination and metric, another
    /// interface's included. With neither, the kernel adds the route
    /// beside the others, and answers EEXIST only when a route with the
    /// same destination and metric already goes through this interface
    /// (`fib6_add_rt2node` and `rt6_duplicate_nexthop`).
    pub(super) const ADD_FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    const EADDRNOTAVAIL: i32 = 99;

    /// A netlink failure, including EPERM when the process lacks
    /// CAP_NET_ADMIN, which the contract reports as a device error.
    fn fail(what: impl Display, e: rtnetlink::Error) -> Error {
        Error::new(ErrorKind::Device, format!("netconfig: {what}")).with_source(e)
    }

    fn is_errno(e: &rtnetlink::Error, errno: i32) -> bool {
        matches!(e, rtnetlink::Error::NetlinkError(m) if m.raw_code() == -errno)
    }

    pub(super) async fn apply(ifname: &str, nw: &Network) -> Result<(), Error> {
        let (conn, handle, _) = rtnetlink::new_connection().map_err(|e| {
            Error::new(ErrorKind::Device, "netconfig: open a netlink socket").with_source(e)
        })?;
        let conn = tokio::spawn(conn);
        let r = apply_with(&handle, ifname, nw).await;
        conn.abort();
        r
    }

    /// Turns IPv6 on for the interface, if the system lets it be turned
    /// off. Some distributions create interfaces with it off.
    fn enable_ipv6(ifname: &str) -> Result<(), Error> {
        let path = format!("/proc/sys/net/ipv6/conf/{ifname}/disable_ipv6");
        match std::fs::read_to_string(&path) {
            Ok(v) if v.trim() == "0" => Ok(()),
            Ok(_) => std::fs::write(&path, "0").map_err(|e| {
                Error::new(
                    ErrorKind::Device,
                    format!("netconfig: enable IPv6 on {ifname}"),
                )
                .with_source(e)
            }),
            // No such file: no per-interface switch, or no such interface,
            // which the netlink lookup reports.
            Err(_) => Ok(()),
        }
    }

    async fn apply_with(h: &Handle, ifname: &str, nw: &Network) -> Result<(), Error> {
        // The lookup comes first: nothing is written for an interface
        // that doesn't exist.
        let link = h
            .link()
            .get()
            .match_name(ifname.to_owned())
            .execute()
            .try_next()
            .await
            .map_err(|e| fail(format_args!("find {ifname}"), e))?
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Device,
                    format!("netconfig: no interface {ifname}"),
                )
            })?;
        let index = link.header.index;
        enable_ipv6(ifname)?;

        h.link()
            .set(
                LinkUnspec::new_with_index(index)
                    .mtu(u32::from(nw.mtu))
                    .build(),
            )
            .execute()
            .await
            .map_err(|e| fail("set the MTU", e))?;

        let mut add = h
            .address()
            .add(index, IpAddr::V6(nw.address), 128)
            .replace();
        let msg = add.message_mut();
        msg.header.flags |= AddressHeaderFlags::Nodad;
        msg.attributes
            .push(AddressAttribute::Flags(AddressFlags::Nodad));
        add.execute()
            .await
            .map_err(|e| fail(format_args!("assign {}", nw.address), e))?;

        h.link()
            .set(LinkUnspec::new_with_index(index).up().build())
            .execute()
            .await
            .map_err(|e| fail("bring the interface up", e))?;

        // Routes are reconciled against what the interface has: nothing
        // is ever replaced, so a route through another interface is never
        // touched.
        let routes: Vec<RouteMessage> = h
            .route()
            .get(RouteMessageBuilder::<Ipv6Addr>::new().build())
            .execute()
            .try_collect()
            .await
            .map_err(|e| fail("list routes", e))?;
        let ours: Vec<(Installed, RouteMessage)> = routes
            .into_iter()
            .filter_map(|r| our_route(&r, index).map(|i| (i, r)))
            .collect();
        let installed: Vec<Installed> = ours.iter().map(|(i, _)| *i).collect();

        for r in &nw.routes {
            let dst = r.trunc();
            match route_change(&installed, dst, nw.address) {
                RouteChange::Keep => continue,
                RouteChange::Add => {}
                RouteChange::Readd => remove_routes(h, &ours, &[dst]).await?,
            }
            let msg = RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(dst.network(), dst.prefix_len())
                .output_interface(index)
                .pref_source(nw.address)
                .scope(RouteScope::Link)
                .protocol(RouteProtocol::Boot)
                .build();
            match add_route(h, msg).await {
                Ok(()) => {}
                // A route to it through this interface is there already,
                // one that is not ours to change.
                Err(e) if is_errno(&e, EEXIST) => {}
                Err(e) => return Err(fail(format_args!("route {r}"), e)),
            }
        }

        let dsts: Vec<Ipv6Net> = installed.iter().map(|i| i.dst).collect();
        remove_routes(h, &ours, &stale_routes(&dsts, &nw.routes)).await?;

        let addrs: Vec<AddressMessage> = h
            .address()
            .get()
            .set_link_index_filter(index)
            .execute()
            .try_collect()
            .await
            .map_err(|e| fail("list addresses", e))?;
        for a in addrs {
            if let Some(ip) = stale_address(&a, index, nw.address)
                && let Err(e) = h.address().del(a).execute().await
                && !is_errno(&e, EADDRNOTAVAIL)
            {
                return Err(fail(format_args!("remove address {ip}"), e));
            }
        }
        Ok(())
    }

    fn global_unicast(ip: Ipv6Addr) -> bool {
        !(ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_unicast_link_local()
            || ip.to_ipv4_mapped().is_some())
    }

    /// Adds a route with [`ADD_FLAGS`], which rtnetlink's own request
    /// can't send: it always sets `NLM_F_EXCL` or `NLM_F_REPLACE`.
    async fn add_route(h: &Handle, msg: RouteMessage) -> Result<(), rtnetlink::Error> {
        let mut req = NetlinkMessage::from(RouteNetlinkMessage::NewRoute(msg));
        req.header.flags = ADD_FLAGS;
        let mut response = h.clone().request(req)?;
        while let Some(m) = response.next().await {
            if let NetlinkPayload::Error(e) = m.payload {
                return Err(rtnetlink::Error::NetlinkError(e));
            }
        }
        Ok(())
    }

    /// Removes those of `ours` whose destination is in `dsts`. Each
    /// message comes from the kernel's own list and names this interface,
    /// so the kernel removes that route and no other.
    async fn remove_routes(
        h: &Handle,
        ours: &[(Installed, RouteMessage)],
        dsts: &[Ipv6Net],
    ) -> Result<(), Error> {
        for (i, r) in ours {
            if dsts.contains(&i.dst)
                && let Err(e) = h.route().del(r.clone()).execute().await
                && !is_errno(&e, ESRCH)
            {
                return Err(fail(format_args!("remove route {}", i.dst), e));
            }
        }
        Ok(())
    }

    /// One of our routes, as the interface has it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct Installed {
        pub(super) dst: Ipv6Net,
        /// The preferred source address, if the route has one.
        pub(super) src: Option<Ipv6Addr>,
    }

    /// What to do for a route the network has.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum RouteChange {
        /// It is there, with the right source.
        Keep,
        /// It is not there.
        Add,
        /// It is there with another source: remove ours, then add.
        Readd,
    }

    /// Decides how to get a route to `dst` with source `src`, given our
    /// routes on the interface. Only they are looked at, so only they are
    /// ever removed.
    pub(super) fn route_change(ours: &[Installed], dst: Ipv6Net, src: Ipv6Addr) -> RouteChange {
        let dst = dst.trunc();
        let mut at = ours.iter().filter(|i| i.dst == dst).peekable();
        if at.peek().is_none() {
            RouteChange::Add
        } else if at.any(|i| i.src == Some(src)) {
            RouteChange::Keep
        } else {
            RouteChange::Readd
        }
    }

    /// A route that [`apply`] adds through the interface `index`: IPv6,
    /// unicast, protocol `boot`, in the main table. Any destination
    /// counts, global or not. The kernel leaves the destination out of a
    /// default route, so a missing one is `::`.
    pub(super) fn our_route(r: &RouteMessage, index: u32) -> Option<Installed> {
        let h = &r.header;
        if h.address_family != AddressFamily::Inet6
            || h.kind != RouteType::Unicast
            || h.protocol != RouteProtocol::Boot
        {
            return None;
        }
        let mut oif = None;
        let mut dst = Ipv6Addr::UNSPECIFIED;
        let mut src = None;
        let mut table = u32::from(h.table);
        for a in &r.attributes {
            match a {
                RouteAttribute::Oif(i) => oif = Some(*i),
                RouteAttribute::Destination(RouteAddress::Inet6(ip)) => dst = *ip,
                RouteAttribute::PrefSource(RouteAddress::Inet6(ip)) => src = Some(*ip),
                RouteAttribute::Table(t) => table = *t,
                _ => {}
            }
        }
        if oif != Some(index) || (table != 0 && table != u32::from(RouteHeader::RT_TABLE_MAIN)) {
            return None;
        }
        let dst = Ipv6Net::new(dst, h.destination_prefix_length).ok()?.trunc();
        Some(Installed { dst, src })
    }

    /// The routes to remove: those `installed` that `want` doesn't have.
    pub(super) fn stale_routes(installed: &[Ipv6Net], want: &[Ipv6Net]) -> Vec<Ipv6Net> {
        let mut stale: Vec<Ipv6Net> = installed
            .iter()
            .map(Ipv6Net::trunc)
            .filter(|i| !want.iter().any(|w| w.trunc() == *i))
            .collect();
        stale.sort();
        stale.dedup();
        stale
    }

    /// A global IPv6 address on `index` other than `want`.
    pub(super) fn stale_address(
        a: &AddressMessage,
        index: u32,
        want: Ipv6Addr,
    ) -> Option<Ipv6Addr> {
        let h = &a.header;
        if h.family != AddressFamily::Inet6 || h.index != index || h.scope != AddressScope::Universe
        {
            return None;
        }
        let ip = a.attributes.iter().find_map(|attr| match attr {
            AddressAttribute::Address(IpAddr::V6(ip)) => Some(*ip),
            _ => None,
        })?;
        (global_unicast(ip) && ip != want).then_some(ip)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn route(dst: &str, len: u8, oif: u32, proto: RouteProtocol) -> RouteMessage {
            let mut r = RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(dst.parse().unwrap(), len)
                .output_interface(oif)
                .protocol(proto)
                .build();
            r.header.table = RouteHeader::RT_TABLE_MAIN;
            r
        }

        fn nets(v: &[&str]) -> Vec<Ipv6Net> {
            v.iter().map(|s| s.parse().unwrap()).collect()
        }

        #[test]
        fn our_routes_are_boot_routes_through_the_interface() {
            let boot = RouteProtocol::Boot;
            assert_eq!(
                our_route(&route("2001:db8:ff::", 48, 7, boot), 7),
                Some(Installed {
                    dst: "2001:db8:ff::/48".parse().unwrap(),
                    src: None
                })
            );
            let with_src = RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix("2001:db8:ff::".parse().unwrap(), 48)
                .output_interface(7)
                .pref_source("2001:db8:1::1".parse().unwrap())
                .protocol(boot)
                .build();
            assert_eq!(
                our_route(&with_src, 7).unwrap().src,
                Some("2001:db8:1::1".parse().unwrap())
            );
            // Another interface, the kernel's own route, another table,
            // another type.
            assert_eq!(our_route(&route("2001:db8:30::", 48, 8, boot), 7), None);
            assert_eq!(
                our_route(&route("2001:db8:30::", 48, 7, RouteProtocol::Kernel), 7),
                None
            );
            let mut local = route("2001:db8:30::", 48, 7, boot);
            local.header.table = 255; // RT_TABLE_LOCAL
            assert_eq!(our_route(&local, 7), None);
            let mut other = route("2001:db8:30::", 48, 7, boot);
            other.attributes.push(RouteAttribute::Table(1000));
            assert_eq!(our_route(&other, 7), None);
            let mut blackhole = route("2001:db8:30::", 48, 7, boot);
            blackhole.header.kind = RouteType::BlackHole;
            assert_eq!(our_route(&blackhole, 7), None);
            let mut no_oif = route("2001:db8:30::", 48, 7, boot);
            no_oif
                .attributes
                .retain(|a| !matches!(a, RouteAttribute::Oif(_)));
            assert_eq!(our_route(&no_oif, 7), None);
        }

        // Destinations that are not global unicast are ours all the same,
        // if the provider advertised them.
        #[test]
        fn our_routes_have_any_destination() {
            let boot = RouteProtocol::Boot;
            for (dst, len) in [
                ("::", 1),
                ("::", 96),
                ("fe80::", 10),
                ("ff00::", 8),
                ("::ffff:0:0", 96),
                ("::1", 128),
            ] {
                assert_eq!(
                    our_route(&route(dst, len, 7, boot), 7).map(|i| i.dst),
                    Some(Ipv6Net::new(dst.parse().unwrap(), len).unwrap()),
                    "{dst}/{len}"
                );
            }
        }

        // The kernel's dump of a default route has no destination.
        #[test]
        fn default_route_without_destination_is_ours() {
            let mut r = route("::", 0, 7, RouteProtocol::Boot);
            r.attributes
                .retain(|a| !matches!(a, RouteAttribute::Destination(_)));
            assert_eq!(r.header.destination_prefix_length, 0);
            assert_eq!(
                our_route(&r, 7).map(|i| i.dst),
                Some("::/0".parse().unwrap())
            );
            assert_eq!(our_route(&r, 8), None);
            r.header.protocol = RouteProtocol::Ra;
            assert_eq!(our_route(&r, 7), None);
        }

        #[test]
        fn stale_routes_are_installed_and_unwanted() {
            let installed = nets(&["::/0", "2001:db8:ff::/48", "fe80::/10", "ff00::/8", "::/1"]);
            // A provider that advertised everything narrows to one route.
            assert_eq!(
                stale_routes(&installed, &nets(&["2001:db8:ff::/48"])),
                nets(&["::/0", "::/1", "fe80::/10", "ff00::/8"])
            );
            // Nothing wanted: everything goes.
            assert_eq!(stale_routes(&installed, &[]).len(), installed.len());
            // The same network again: nothing goes.
            assert_eq!(stale_routes(&installed, &installed), vec![]);
            assert_eq!(stale_routes(&[], &installed), vec![]);
            // Still wanted, written with host bits set.
            assert_eq!(
                stale_routes(&nets(&["2001:db8:ff::/48"]), &nets(&["2001:db8:ff::1/48"])),
                vec![]
            );
            // A different length is a different route.
            assert_eq!(
                stale_routes(&nets(&["::/0"]), &nets(&["::/1"])),
                nets(&["::/0"])
            );
        }

        // A route is never added in a way that can replace, or be refused
        // because of, a route through another interface.
        #[test]
        fn routes_are_added_without_replace_or_excl() {
            use rtnetlink::packet_core::{NLM_F_EXCL, NLM_F_REPLACE};
            assert_eq!(ADD_FLAGS & NLM_F_REPLACE, 0);
            assert_eq!(ADD_FLAGS & NLM_F_EXCL, 0);
            assert_ne!(ADD_FLAGS & NLM_F_CREATE, 0);
        }

        #[test]
        fn route_change_looks_only_at_our_routes() {
            let src: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
            let old: Ipv6Addr = "2001:db8:2::1".parse().unwrap();
            let default: Ipv6Net = "::/0".parse().unwrap();
            let inst = |dst: &str, src| Installed {
                dst: dst.parse().unwrap(),
                src,
            };

            // Nothing of ours at the destination: add, whatever other
            // interfaces have there. Their routes never reach this
            // function, so they can't be chosen for removal.
            assert_eq!(route_change(&[], default, src), RouteChange::Add);
            assert_eq!(
                route_change(&[inst("2001:db8:ff::/48", Some(src))], default, src),
                RouteChange::Add
            );
            // Ours, with the right source: applying again changes nothing.
            assert_eq!(
                route_change(&[inst("::/0", Some(src))], default, src),
                RouteChange::Keep
            );
            // Ours, with the source of an earlier network, or none.
            assert_eq!(
                route_change(&[inst("::/0", Some(old))], default, src),
                RouteChange::Readd
            );
            assert_eq!(
                route_change(&[inst("::/0", None)], default, src),
                RouteChange::Readd
            );
            // Two of ours at the destination, one right.
            assert_eq!(
                route_change(
                    &[inst("::/0", Some(old)), inst("::/0", Some(src))],
                    default,
                    src
                ),
                RouteChange::Keep
            );
            // Host bits in the wanted route don't matter, the length does.
            assert_eq!(
                route_change(
                    &[inst("2001:db8:ff::/48", Some(src))],
                    "2001:db8:ff::1/48".parse().unwrap(),
                    src
                ),
                RouteChange::Keep
            );
            assert_eq!(
                route_change(&[inst("::/1", Some(src))], default, src),
                RouteChange::Add
            );
        }

        // A default route through another interface is not ours, with or
        // without a destination in the kernel's message, so it is neither
        // kept track of nor removed.
        #[test]
        fn other_interfaces_default_route_is_not_ours() {
            let mut theirs = route("::", 0, 8, RouteProtocol::Boot);
            assert_eq!(our_route(&theirs, 7), None);
            theirs
                .attributes
                .retain(|a| !matches!(a, RouteAttribute::Destination(_)));
            assert_eq!(our_route(&theirs, 7), None);
            let ours: Vec<Installed> = [&theirs]
                .into_iter()
                .filter_map(|r| our_route(r, 7))
                .collect();
            assert_eq!(
                route_change(
                    &ours,
                    "::/0".parse().unwrap(),
                    "2001:db8:1::1".parse().unwrap()
                ),
                RouteChange::Add
            );
            assert_eq!(stale_routes(&[], &[]), vec![]);
        }

        fn address(ip: &str, index: u32, scope: AddressScope) -> AddressMessage {
            let mut a = AddressMessage::default();
            a.header.family = AddressFamily::Inet6;
            a.header.index = index;
            a.header.scope = scope;
            a.attributes
                .push(AddressAttribute::Address(ip.parse().unwrap()));
            a
        }

        #[test]
        fn stale_addresses_are_global_and_unwanted() {
            let want: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
            let u = AddressScope::Universe;
            assert_eq!(
                stale_address(&address("2001:db8:1::1", 7, u), 7, want),
                None
            );
            assert_eq!(
                stale_address(&address("2001:db8:2::1", 7, u), 7, want),
                Some("2001:db8:2::1".parse().unwrap())
            );
            assert_eq!(
                stale_address(&address("fe80::1", 7, AddressScope::Link), 7, want),
                None
            );
            assert_eq!(
                stale_address(&address("2001:db8:2::1", 8, u), 7, want),
                None
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_names() {
        for ok in [
            "tun0",
            "dctest0",
            "a",
            "fifteen-chars-x",
            "eth0.100",
            "allx",
            "default0",
        ] {
            assert!(valid_ifname(ok), "{ok:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "all",
            "default",
            "a/b",
            "../all",
            "a:b",
            "a b",
            "a\tb",
            "a\nb",
            "a\0b",
            "sixteen-chars-xx",
        ] {
            assert!(!valid_ifname(bad), "{bad:?}");
        }
    }

    // The names that are switches for every interface under
    // /proc/sys/net/ipv6/conf are refused before anything is written.
    #[tokio::test]
    async fn apply_rejects_all_and_default() {
        let n = Network {
            prefix: "2001:db8:1::/96".parse().unwrap(),
            address: "2001:db8:1::1".parse().unwrap(),
            routes: Vec::new(),
            mtu: 1280,
        };
        for name in ["all", "default"] {
            let err = apply(name, &n).await.unwrap_err();
            assert_eq!(err.kind(), &ErrorKind::InvalidConfig, "{name}");
        }
    }
}
