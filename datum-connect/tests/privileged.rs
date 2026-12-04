// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Tests that change the host's network: TUN devices and netconfig. They
//! need CAP_NET_ADMIN, so they are ignored by default. `task
//! test:privileged` runs them in a fresh user and network namespace
//! (`unshare -rn`), which needs no root and leaves the host alone.

#![cfg(all(target_os = "linux", feature = "tun", feature = "netconfig"))]
#![allow(clippy::unwrap_used)]

use std::process::Command;

use datum_connect::{Device, Network, netconfig};

fn ip(args: &[&str]) -> String {
    let out = Command::new("ip").args(args).output().unwrap();
    assert!(out.status.success(), "ip {args:?}: {:?}", out);
    String::from_utf8(out.stdout).unwrap()
}

fn network(prefix: &str, address: &str, routes: &[&str]) -> Network {
    Network::new(
        prefix.parse().unwrap(),
        address.parse().unwrap(),
        routes
            .iter()
            .map(|r| r.parse().unwrap())
            .collect::<Vec<_>>(),
    )
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN: task test:privileged"]
async fn tun_and_netconfig_apply_and_replace() {
    let (_dev, name) = Device::tun(Some("dctest0"), 1280).unwrap();
    assert_eq!(name, "dctest0");

    let first = network(
        "2001:db8:1::/96",
        "2001:db8:1::1",
        &["2001:db8:ff::/48", "2001:db8:30::/48"],
    );
    netconfig::apply(&name, &first).await.unwrap();
    let link = ip(&["-o", "link", "show", "dev", &name]);
    assert!(link.contains("mtu 1280"), "{link}");
    assert!(link.contains(",UP") || link.contains("<UP"), "{link}");
    let addrs = ip(&["-6", "-o", "addr", "show", "dev", &name]);
    assert!(addrs.contains("2001:db8:1::1/128"), "{addrs}");
    let routes = ip(&["-6", "route", "show", "dev", &name]);
    assert!(routes.contains("2001:db8:ff::/48"), "{routes}");
    assert!(routes.contains("2001:db8:30::/48"), "{routes}");
    assert!(routes.contains("src 2001:db8:1::1"), "{routes}");

    // Applying the same network again changes nothing.
    netconfig::apply(&name, &first).await.unwrap();
    assert_eq!(ip(&["-6", "route", "show", "dev", &name]), routes);

    ip(&[
        "-6",
        "addr",
        "add",
        "2001:db8:3::1/128",
        "dev",
        &name,
        "nodad",
    ]);
    ip(&[
        "-6",
        "route",
        "add",
        "2001:db8:50::/48",
        "dev",
        &name,
        "proto",
        "boot",
    ]);

    // Reconcile the SDK state on the same interface as the external state.
    let second = network(
        "2001:db8:2::/96",
        "2001:db8:2::1",
        &["2001:db8:ff::/48", "2001:db8:40::/48"],
    );
    netconfig::apply(&name, &second).await.unwrap();
    let addrs = ip(&["-6", "-o", "addr", "show", "dev", &name]);
    assert!(addrs.contains("2001:db8:2::1/128"), "{addrs}");
    assert!(!addrs.contains("2001:db8:1::1"), "{addrs}");
    assert!(addrs.contains("2001:db8:3::1/128"), "{addrs}");
    let routes = ip(&["-6", "route", "show", "dev", &name]);
    assert!(routes.contains("2001:db8:40::/48"), "{routes}");
    assert!(!routes.contains("2001:db8:30::/48"), "{routes}");
    assert!(routes.contains("2001:db8:50::/48"), "{routes}");
    assert!(routes.contains("src 2001:db8:2::1"), "{routes}");
}

// A provider that advertised the default route, and link-local and
// multicast space, then narrows: the routes it withdrew go, though the
// kernel reports a default route without a destination and the others are
// not global unicast.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN: task test:privileged"]
async fn netconfig_removes_stale_default_and_non_global_routes() {
    let (_dev, name) = Device::tun(Some("dctest1"), 1280).unwrap();
    let owned = |name: &str| ip(&["-6", "route", "show", "dev", name, "proto", "242"]);

    let wide = network(
        "2001:db8:1::/96",
        "2001:db8:1::1",
        &["::/0", "fe80::/10", "ff00::/8", "2001:db8:ff::/48"],
    );
    netconfig::apply(&name, &wide).await.unwrap();
    let routes = owned(&name);
    assert!(routes.contains("default"), "{routes}");
    assert!(routes.contains("fe80::/10"), "{routes}");
    assert!(routes.contains("ff00::/8"), "{routes}");
    assert!(routes.contains("2001:db8:ff::/48"), "{routes}");

    let narrow = network("2001:db8:1::/96", "2001:db8:1::1", &["2001:db8:ff::/48"]);
    netconfig::apply(&name, &narrow).await.unwrap();
    let routes = owned(&name);
    assert!(!routes.contains("default"), "{routes}");
    assert!(!routes.contains("fe80::/10"), "{routes}");
    assert!(!routes.contains("ff00::/8"), "{routes}");
    assert!(routes.contains("2001:db8:ff::/48"), "{routes}");
    // No routes at all removes the last one.
    let none = network("2001:db8:1::/96", "2001:db8:1::1", &[]);
    netconfig::apply(&name, &none).await.unwrap();
    assert_eq!(owned(&name).trim(), "");
}

// Routes through another interface are never touched, its default route
// included.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN: task test:privileged"]
async fn netconfig_leaves_other_interfaces_alone() {
    let (_other, other) = Device::tun(Some("dctest2"), 1280).unwrap();
    let (_dev, name) = Device::tun(Some("dctest3"), 1280).unwrap();
    let theirs = network("2001:db8:2::/96", "2001:db8:2::1", &["2001:db8:fe::/48"]);
    netconfig::apply(&other, &theirs).await.unwrap();
    // A metric of its own keeps this route apart from the default routes
    // the other tests add.
    ip(&[
        "-6", "route", "add", "default", "dev", &other, "metric", "77",
    ]);
    let before = ip(&["-6", "route", "show", "dev", &other]);
    assert!(before.contains("default"), "{before}");
    assert!(before.contains("2001:db8:fe::/48"), "{before}");

    let ours = network("2001:db8:1::/96", "2001:db8:1::1", &["2001:db8:fd::/48"]);
    netconfig::apply(&name, &ours).await.unwrap();
    netconfig::apply(&name, &network("2001:db8:1::/96", "2001:db8:1::1", &[]))
        .await
        .unwrap();
    assert_eq!(ip(&["-6", "route", "show", "dev", &other]), before);
}

// Another interface's default route with the same metric survives a
// default route applied here: the route is added beside it, not in its
// place.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN: task test:privileged"]
async fn netconfig_default_route_leaves_another_interfaces_default() {
    let (_other, other) = Device::tun(Some("dctest4"), 1280).unwrap();
    let (_dev, name) = Device::tun(Some("dctest5"), 1280).unwrap();
    // Brings the other interface up with an address; its default route
    // is then added as a host's own would be, with the default metric,
    // the one apply uses. `append` adds it beside any default route
    // another test has.
    netconfig::apply(&other, &network("2001:db8:2::/96", "2001:db8:2::1", &[]))
        .await
        .unwrap();
    ip(&["-6", "route", "append", "default", "dev", &other]);
    let theirs = || ip(&["-6", "route", "show", "default", "dev", &other]);
    let before = theirs();
    assert!(before.contains("default"), "{before}");
    assert!(before.contains("metric 1024"), "{before}");

    let ours = || ip(&["-6", "route", "show", "default", "dev", &name]);
    let wide = network("2001:db8:1::/96", "2001:db8:1::1", &["::/0"]);
    netconfig::apply(&name, &wide).await.unwrap();
    assert_eq!(theirs(), before);
    let mine = ours();
    assert!(mine.contains("metric 1024"), "{mine}");
    assert!(mine.contains("src 2001:db8:1::1"), "{mine}");

    // Again, unchanged.
    netconfig::apply(&name, &wide).await.unwrap();
    assert_eq!(theirs(), before);
    assert_eq!(ours(), mine);

    // A new address re-adds our default route with the new source.
    let moved = network("2001:db8:3::/96", "2001:db8:3::1", &["::/0"]);
    netconfig::apply(&name, &moved).await.unwrap();
    assert_eq!(theirs(), before);
    let mine = ours();
    assert!(mine.contains("src 2001:db8:3::1"), "{mine}");
    assert_eq!(mine.lines().count(), 1, "{mine}");

    // Withdrawing it removes ours only.
    netconfig::apply(&name, &network("2001:db8:3::/96", "2001:db8:3::1", &[]))
        .await
        .unwrap();
    assert_eq!(theirs(), before);
    assert_eq!(ours().trim(), "");
}

// `default` names the switch for interfaces yet to be created under
// /proc/sys/net/ipv6/conf, not an interface: applying to it must not flip
// the switch. (`all` is refused the same way; flipping it here would
// disturb the tests that run alongside.)
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN: task test:privileged"]
async fn netconfig_default_changes_nothing() {
    let n = network("2001:db8:1::/96", "2001:db8:1::1", &[]);
    let path = "/proc/sys/net/ipv6/conf/default/disable_ipv6";
    let before = std::fs::read_to_string(path).unwrap();
    std::fs::write(path, "1").unwrap();
    let err = netconfig::apply("default", &n).await.unwrap_err();
    let after = std::fs::read_to_string(path).unwrap();
    std::fs::write(path, before.trim()).unwrap();
    assert_eq!(err.kind(), &datum_connect::ErrorKind::InvalidConfig);
    assert_eq!(after.trim(), "1");
}

// An interface that doesn't exist fails at the lookup, without privileges
// and before anything is written.
#[tokio::test]
async fn netconfig_unknown_interface_fails_at_the_lookup() {
    let n = network("2001:db8:1::/96", "2001:db8:1::1", &[]);
    let err = netconfig::apply("dcmissing1", &n).await.unwrap_err();
    assert_eq!(err.kind(), &datum_connect::ErrorKind::Device);
    assert!(err.to_string().contains("dcmissing1"), "{err}");
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN: task test:privileged"]
async fn netconfig_unknown_interface_is_an_error() {
    let n = network("2001:db8:1::/96", "2001:db8:1::1", &[]);
    let err = netconfig::apply("dcmissing0", &n).await.unwrap_err();
    assert!(err.to_string().contains("dcmissing0"), "{err}");
}

#[tokio::test]
async fn netconfig_rejects_bad_names() {
    let n = network("2001:db8:1::/96", "2001:db8:1::1", &[]);
    for name in [
        "",
        "..",
        "a/b",
        "an-interface-name-too-long",
        "all",
        "default",
        "a b",
        "a:b",
    ] {
        let err = netconfig::apply(name, &n).await.unwrap_err();
        assert_eq!(err.kind(), &datum_connect::ErrorKind::InvalidConfig);
    }
}
