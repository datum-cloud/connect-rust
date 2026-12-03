// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! TUN and file-descriptor devices, through tun-rs.

use std::io;

use bytes::Bytes;
use tokio::sync::Mutex;

use super::{Device, DeviceIo, IoFuture};
use crate::error::{Error, ErrorKind};

/// The largest packet read from a TUN device. Packets larger than the
/// provider can carry are answered with Packet Too Big, so reads must not
/// truncate them below that size.
const READ_BUF: usize = 65535;

struct TunIo {
    dev: tun_rs::AsyncDevice,
    /// Where every read lands, so a read allocates only the packet's size.
    buf: Mutex<Box<[u8]>>,
}

impl TunIo {
    fn new(dev: tun_rs::AsyncDevice) -> Self {
        Self {
            dev,
            buf: Mutex::new(vec![0; READ_BUF].into_boxed_slice()),
        }
    }
}

impl DeviceIo for TunIo {
    fn read(&self) -> IoFuture<'_, Bytes> {
        // AsyncDevice::recv waits for readiness and then reads in one
        // nonblocking call, and the copy follows without another wait, so
        // dropping the future never loses a packet.
        Box::pin(async move {
            let mut buf = self.buf.lock().await;
            let n = self.dev.recv(&mut buf).await?;
            Ok(Bytes::copy_from_slice(&buf[..n]))
        })
    }

    // A write the interface refuses, such as EINVAL for a packet it can't
    // parse or EIO while the link is down, fails that packet only; none of
    // them is BrokenPipe.
    fn write<'a>(&'a self, packet: &'a [u8]) -> IoFuture<'a, ()> {
        Box::pin(async move {
            self.dev.send(packet).await?;
            Ok(())
        })
    }
}

fn device_error(what: &str, e: io::Error) -> Error {
    Error::new(ErrorKind::Device, format!("device: {what}")).with_source(e)
}

impl Device {
    /// Creates a TUN interface with the given MTU, named `name` where the
    /// platform allows it, and returns it with its name. Creating one
    /// needs privileges: `CAP_NET_ADMIN` on Linux, root on macOS,
    /// Administrator on Windows. Without them it fails with
    /// [`ErrorKind::Device`].
    ///
    /// On Android and iOS an application can't create one; the OS VPN
    /// framework hands it over instead, so use [`Device::from_fd`]. There
    /// this fails with [`ErrorKind::Unsupported`].
    ///
    /// Must be called within a Tokio runtime.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn tun(name: Option<&str>, mtu: u16) -> Result<(Device, String), Error> {
        let mut builder = tun_rs::DeviceBuilder::new().mtu(mtu);
        if let Some(name) = name {
            builder = builder.name(name);
        }
        let dev = builder
            .build_async()
            .map_err(|e| device_error("create TUN interface", e))?;
        let name = dev
            .name()
            .map_err(|e| device_error("read TUN interface name", e))?;
        Ok((Device::from_io(TunIo::new(dev), "tun"), name))
    }

    /// See the other platforms' `tun`: an application can't create a TUN
    /// interface here, so this always fails with [`ErrorKind::Unsupported`].
    /// Use [`Device::from_fd`] with the descriptor the OS VPN framework
    /// hands over.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn tun(_name: Option<&str>, _mtu: u16) -> Result<(Device, String), Error> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "device: creating a TUN interface is not supported on this platform; use Device::from_fd",
        ))
    }

    /// Uses a virtual interface that an OS VPN framework handed over as a
    /// file descriptor, such as Android's `VpnService` or Apple's
    /// `NEPacketTunnelProvider`. On Apple platforms the utun header is
    /// added and removed for you.
    ///
    /// The SDK duplicates the descriptor and never closes `fd`; the caller
    /// keeps ownership. The duplicate shares the file's status flags, so
    /// `fd` is left in nonblocking mode.
    ///
    /// On Linux the descriptor must use `IFF_NO_PI` framing without
    /// `IFF_VNET_HDR`. Must be called within a Tokio runtime.
    #[cfg(unix)]
    pub fn from_fd(fd: std::os::fd::BorrowedFd<'_>) -> Result<Device, Error> {
        use std::os::fd::IntoRawFd;

        let owned = fd
            .try_clone_to_owned()
            .map_err(|e| device_error("duplicate descriptor", e))?;
        #[allow(unsafe_code)]
        // SAFETY: `owned` is a valid, open descriptor that this function
        // owns; from_fd takes that ownership and closes only the duplicate.
        let dev = unsafe { tun_rs::AsyncDevice::from_fd(owned.into_raw_fd()) }
            .map_err(|e| device_error("use descriptor", e))?;
        Ok(Device::from_io(TunIo::new(dev), "fd"))
    }
}

// The test routes real packets into a TUN interface, which takes
// netconfig as well as CAP_NET_ADMIN.
#[cfg(all(test, target_os = "linux", feature = "netconfig"))]
mod tests {
    use std::net::{Ipv6Addr, UdpSocket};
    use std::time::Duration;

    use super::*;
    use crate::netconfig;
    use crate::network::Network;

    const UDP: u8 = 17;

    // Reads share one buffer: each must return its own packet, exactly as
    // long as the packet, and a later read must not change an earlier one.
    #[tokio::test]
    #[ignore = "needs CAP_NET_ADMIN: task test:privileged"]
    async fn privileged_reads_return_exact_distinct_packets() {
        let (dev, name) = Device::tun(Some("dctest6"), 1280).unwrap();
        let address: Ipv6Addr = "2001:db8:6::1".parse().unwrap();
        let peer: Ipv6Addr = "2001:db8:66::9".parse().unwrap();
        let network = Network {
            prefix: "2001:db8:6::/96".parse().unwrap(),
            address,
            routes: vec!["2001:db8:66::/48".parse().unwrap()],
            mtu: 1280,
        };
        netconfig::apply(&name, &network).await.unwrap();

        // The route sends these into the interface, where they wait to
        // be read.
        let small = [0xa5u8; 16];
        let large = [0x5au8; 900];
        let socket = UdpSocket::bind((address, 0)).unwrap();
        socket.send_to(&small, (peer, 9)).unwrap();
        socket.send_to(&large, (peer, 9)).unwrap();

        // The system sends packets of its own, such as router
        // solicitations; only the two datagrams count.
        let mut got: Vec<Bytes> = Vec::new();
        while got.len() < 2 {
            let p = tokio::time::timeout(Duration::from_secs(5), dev.io.read())
                .await
                .expect("no packet from the interface")
                .unwrap();
            if p.len() > 48 && p[0] >> 4 == 6 && p[6] == UDP && p[24..40] == peer.octets() {
                got.push(p);
            }
        }

        assert_eq!(got[0].len(), 40 + 8 + small.len());
        assert_eq!(got[1].len(), 40 + 8 + large.len());
        assert_eq!(&got[0][48..], &small[..]);
        assert_eq!(&got[1][48..], &large[..]);
        // The IPv6 payload length agrees with what was read.
        for p in &got {
            assert_eq!(usize::from(u16::from_be_bytes([p[4], p[5]])), p.len() - 40);
            assert_eq!(p[8..24], address.octets());
        }
    }
}
