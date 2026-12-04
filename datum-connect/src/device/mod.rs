// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Devices: the host side of the tunnel, where packets come from and go to.
//!
//! A device carries whole IPv6 packets. It belongs to the caller: the client
//! never closes it, and a device stays open after the client stops.

mod packets;
#[cfg(feature = "tun")]
mod tun;

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;

use crate::error::{Error, ErrorKind};

pub use packets::{PacketReceiver, PacketSender, TrySendError};

pub(crate) type IoFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// One kind of device. `read` must be cancel-safe: dropping its future
/// before it completes must not lose a packet. Dropping a `write` future
/// before it completes must not write the packet later.
///
/// A `read` error means the device failed. A `write` error of kind
/// [`io::ErrorKind::BrokenPipe`] means the device is gone for good; any
/// other `write` error means the device refused that one packet.
pub(crate) trait DeviceIo: Send + Sync {
    fn read(&self) -> IoFuture<'_, Bytes>;
    fn write<'a>(&'a self, packet: &'a [u8]) -> IoFuture<'a, ()>;
}

/// Whether a write error means the device is gone, rather than that it
/// refused one packet.
pub(crate) fn is_gone(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::BrokenPipe
}

/// The host side of a tunnel. A device and its clones support one active
/// client run. Use a separate device for each VPC to isolate queued packets.
#[derive(Clone)]
pub struct Device {
    io: Arc<dyn DeviceIo>,
    claimed: Arc<AtomicBool>,
    kind: &'static str,
}

impl fmt::Debug for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Device").field("kind", &self.kind).finish()
    }
}

impl Device {
    pub(crate) fn from_io(io: impl DeviceIo + 'static, kind: &'static str) -> Self {
        Self {
            io: Arc::new(io),
            claimed: Arc::new(AtomicBool::new(false)),
            kind,
        }
    }

    pub(crate) fn claim(&self) -> Result<DeviceClaim, Error> {
        self.claimed
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| Error::new(ErrorKind::AlreadyRunning, "device: already in use"))?;
        Ok(DeviceClaim(self.claimed.clone()))
    }

    /// Returns a packet I/O device and the two ends the application uses:
    /// it sends packets into the tunnel through the [`PacketSender`] and
    /// takes packets out of it through the [`PacketReceiver`]. Each
    /// direction queues up to `capacity` packets.
    pub fn packets(capacity: usize) -> (Device, PacketSender, PacketReceiver) {
        packets::new(capacity)
    }

    /// Returns a packet I/O device that hands each packet from the tunnel
    /// to `outbound` instead of a queue. `outbound` runs on an SDK thread,
    /// must return quickly, and must copy what it keeps.
    pub fn packets_with_callback(
        capacity: usize,
        outbound: impl Fn(&[u8]) + Send + Sync + 'static,
    ) -> (Device, PacketSender) {
        packets::with_callback(capacity, outbound)
    }

    pub(crate) async fn write(&self, packet: &[u8]) -> io::Result<()> {
        self.io.write(packet).await
    }
}

pub(crate) struct DeviceClaim(Arc<AtomicBool>);

impl Drop for DeviceClaim {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// A device as one run of the client uses it. It holds back a packet that a
/// tunnel read from the device but could not send, so the next tunnel sends
/// it instead.
pub(crate) struct DeviceLink {
    device: Device,
    held: Mutex<Option<Bytes>>,
}

impl DeviceLink {
    pub(crate) fn new(device: Device) -> Self {
        Self {
            device,
            held: Mutex::new(None),
        }
    }

    /// Returns the next packet to send: the held-back one, or the next one
    /// from the device. Cancel-safe.
    pub(crate) async fn next(&self) -> io::Result<Bytes> {
        if let Some(p) = self.held.lock().unwrap_or_else(|e| e.into_inner()).take() {
            return Ok(p);
        }
        self.device.io.read().await
    }

    /// Keeps `packet` for the next tunnel.
    pub(crate) fn hold(&self, packet: Bytes) {
        *self.held.lock().unwrap_or_else(|e| e.into_inner()) = Some(packet);
    }

    /// Writes a packet from the tunnel to the device. See [`is_gone`] for
    /// what an error means.
    pub(crate) async fn write(&self, packet: &[u8]) -> io::Result<()> {
        self.device.write(packet).await
    }
}
