// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Applying a network to an interface.

use std::ffi::c_char;

use crate::base::datum_connect_status::{self, *};
use crate::event::datum_connect_network;
use crate::util::{Fail, guard, handle, str_in};

/// Applies `network` to the interface named `ifname`: sets its MTU, assigns
/// the address, brings it up and routes each of the network's routes
/// through it, removing what an earlier network added that this one
/// doesn't have. Calling it again with the same network changes nothing.
/// The client never calls it. Needs `CAP_NET_ADMIN` on Linux; without it,
/// `DATUM_CONNECT_ERR_DEVICE`. On other platforms, or a build without
/// network configuration, `DATUM_CONNECT_ERR_UNSUPPORTED`, before changing
/// anything. It waits for the system, so it must not be called from a
/// library callback.
///
/// Statuses: `DATUM_CONNECT_ERR_INVALID_ARGUMENT` when `ifname` is not an
/// interface name (empty, longer than 15 bytes, `.`, `..`, `all`,
/// `default`, or holding `/`, `:`, whitespace or a control character such
/// as NUL); `DATUM_CONNECT_ERR_DEVICE` when no interface has that name, the
/// process lacks the privilege, or the system refuses a change;
/// `DATUM_CONNECT_ERR_UNSUPPORTED` as above.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_network_apply(
    ifname: *const c_char,
    len: usize,
    network: *const datum_connect_network,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: string contract.
        let ifname = unsafe { str_in(ifname, len, "ifname") }?;
        // SAFETY: handle contract.
        let n = unsafe { handle(network, "network") }?;
        apply(ifname, n)
    })
}

#[cfg(feature = "netconfig")]
fn apply(ifname: &str, n: &datum_connect_network) -> Result<(), Fail> {
    use sdk::ErrorKind;

    use crate::util::{block_on, status_of};

    block_on(sdk::netconfig::apply(ifname, &n.network))?.map_err(|e| {
        // The SDK reports a bad interface name as a configuration
        // error; here it is an argument the caller passed.
        let status = match e.kind() {
            ErrorKind::InvalidConfig => DATUM_CONNECT_ERR_INVALID_ARGUMENT,
            kind => status_of(kind),
        };
        Fail::new(status, e.to_string())
    })
}

#[cfg(not(feature = "netconfig"))]
fn apply(_: &str, _: &datum_connect_network) -> Result<(), Fail> {
    Err(Fail::new(
        DATUM_CONNECT_ERR_UNSUPPORTED,
        "built without network configuration support",
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use sdk::Network;

    use super::*;
    use crate::event::{datum_connect_network_free, new_network};

    fn network(prefix: &str, address: &str, routes: &[&str]) -> *mut datum_connect_network {
        new_network(Network::new(
            prefix.parse().unwrap(),
            address.parse().unwrap(),
            routes
                .iter()
                .map(|r| r.parse().unwrap())
                .collect::<Vec<_>>(),
        ))
    }

    fn apply_to(ifname: &str, n: *const datum_connect_network) -> datum_connect_status {
        // SAFETY: a live string and a handle from this library, or NULL.
        unsafe { datum_connect_network_apply(ifname.as_ptr().cast(), ifname.len(), n) }
    }

    #[test]
    fn null_network_is_rejected() {
        assert_eq!(
            apply_to("dctest0", std::ptr::null()),
            DATUM_CONNECT_ERR_NULL
        );
    }

    #[test]
    fn null_name_is_rejected() {
        let n = network("2001:db8:1::/96", "2001:db8:1::1", &[]);
        // SAFETY: NULL with a length, which the function must reject.
        let st = unsafe { datum_connect_network_apply(std::ptr::null(), 4, n) };
        assert_eq!(st, DATUM_CONNECT_ERR_NULL);
        // SAFETY: a handle from this library, freed once.
        unsafe { datum_connect_network_free(n) };
    }

    #[cfg(feature = "netconfig")]
    #[test]
    fn bad_names_are_invalid_arguments() {
        let n = network("2001:db8:1::/96", "2001:db8:1::1", &[]);
        for name in ["", ".", "..", "a/b", "a\0b", "an-interface-name-too-long"] {
            assert_eq!(
                apply_to(name, n),
                DATUM_CONNECT_ERR_INVALID_ARGUMENT,
                "{name:?}"
            );
        }
        // SAFETY: a handle from this library, freed once.
        unsafe { datum_connect_network_free(n) };
    }

    #[cfg(all(feature = "netconfig", target_os = "linux"))]
    #[test]
    fn unknown_interface_is_a_device_error() {
        let n = network("2001:db8:1::/96", "2001:db8:1::1", &[]);
        assert_eq!(apply_to("dcmissing0", n), DATUM_CONNECT_ERR_DEVICE);
        assert!(crate::util::last_error().contains("dcmissing0"));
        // SAFETY: a handle from this library, freed once.
        unsafe { datum_connect_network_free(n) };
    }

    #[cfg(not(all(feature = "netconfig", target_os = "linux")))]
    #[test]
    fn unsupported_without_linux_netconfig() {
        let n = network("2001:db8:1::/96", "2001:db8:1::1", &[]);
        assert_eq!(apply_to("dctest0", n), DATUM_CONNECT_ERR_UNSUPPORTED);
        // SAFETY: a handle from this library, freed once.
        unsafe { datum_connect_network_free(n) };
    }

    /// Needs CAP_NET_ADMIN: `task test:privileged` runs it in a fresh user
    /// and network namespace.
    #[cfg(all(feature = "netconfig", feature = "tun", target_os = "linux"))]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN: task test:privileged"]
    fn privileged_apply_and_replace() {
        use std::process::Command;

        use crate::device::{
            datum_connect_device, datum_connect_device_free, datum_connect_device_tun_create,
        };

        fn ip(args: &[&str]) -> String {
            let out = Command::new("ip").args(args).output().unwrap();
            assert!(out.status.success(), "ip {args:?}: {out:?}");
            String::from_utf8(out.stdout).unwrap()
        }

        let name = "dcffi0";
        let mut dev: *mut datum_connect_device = std::ptr::null_mut();
        // SAFETY: a live string and a writable out-parameter.
        let st = unsafe {
            datum_connect_device_tun_create(name.as_ptr().cast(), name.len(), 1280, &mut dev)
        };
        assert_eq!(st, DATUM_CONNECT_OK, "{}", crate::util::last_error());

        let first = network(
            "2001:db8:1::/96",
            "2001:db8:1::1",
            &["2001:db8:ff::/48", "2001:db8:30::/48"],
        );
        assert_eq!(
            apply_to(name, first),
            DATUM_CONNECT_OK,
            "{}",
            crate::util::last_error()
        );
        let link = ip(&["-o", "link", "show", "dev", name]);
        assert!(link.contains("mtu 1280"), "{link}");
        assert!(link.contains(",UP") || link.contains("<UP"), "{link}");
        let addrs = ip(&["-6", "-o", "addr", "show", "dev", name]);
        assert!(addrs.contains("2001:db8:1::1/128"), "{addrs}");
        let routes = ip(&["-6", "route", "show", "dev", name]);
        assert!(routes.contains("2001:db8:ff::/48"), "{routes}");
        assert!(routes.contains("2001:db8:30::/48"), "{routes}");
        assert!(routes.contains("src 2001:db8:1::1"), "{routes}");

        // Applying the same network again changes nothing.
        assert_eq!(
            apply_to(name, first),
            DATUM_CONNECT_OK,
            "{}",
            crate::util::last_error()
        );
        assert_eq!(ip(&["-6", "route", "show", "dev", name]), routes);

        // A new network replaces the old address and drops the old route.
        let second = network(
            "2001:db8:2::/96",
            "2001:db8:2::1",
            &["2001:db8:ff::/48", "2001:db8:40::/48"],
        );
        assert_eq!(
            apply_to(name, second),
            DATUM_CONNECT_OK,
            "{}",
            crate::util::last_error()
        );
        let addrs = ip(&["-6", "-o", "addr", "show", "dev", name]);
        assert!(addrs.contains("2001:db8:2::1/128"), "{addrs}");
        assert!(!addrs.contains("2001:db8:1::1"), "{addrs}");
        let routes = ip(&["-6", "route", "show", "dev", name]);
        assert!(routes.contains("2001:db8:40::/48"), "{routes}");
        assert!(!routes.contains("2001:db8:30::/48"), "{routes}");
        assert!(routes.contains("src 2001:db8:2::1"), "{routes}");

        // SAFETY: handles from this library, each freed once.
        unsafe {
            datum_connect_network_free(first);
            datum_connect_network_free(second);
            datum_connect_device_free(dev);
        }
    }
}
