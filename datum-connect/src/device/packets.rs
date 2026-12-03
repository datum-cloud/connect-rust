// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The packet I/O device: the application hands packets in and takes
//! packets out.

use std::io;

use bytes::Bytes;
use tokio::sync::{Mutex, mpsc};

use super::{Device, DeviceIo, IoFuture};
use crate::error::{Error, ErrorKind};

/// Sends packets from the application into the tunnel. Cloning it gives
/// another handle to the same queue. When every sender is dropped, the
/// device reports itself closed.
#[derive(Debug, Clone)]
pub struct PacketSender(mpsc::Sender<Bytes>);

impl PacketSender {
    /// Queues `packet`, waiting while the queue is full.
    pub async fn send(&self, packet: impl Into<Bytes>) -> Result<(), Error> {
        self.0.send(packet.into()).await.map_err(|_| closed())
    }

    /// Queues `packet` without waiting. A full queue is an error, and the
    /// packet is not queued.
    pub fn try_send(&self, packet: impl Into<Bytes>) -> Result<(), TrySendError> {
        self.0.try_send(packet.into()).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => TrySendError::Full,
            mpsc::error::TrySendError::Closed(_) => TrySendError::Closed,
        })
    }
}

/// Why [`PacketSender::try_send`] did not queue a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrySendError {
    /// The queue is full. Try again later, or drop the packet.
    Full,
    /// The device is gone.
    Closed,
}

impl std::fmt::Display for TrySendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Full => "device: packet queue is full",
            Self::Closed => "device: closed",
        })
    }
}

impl std::error::Error for TrySendError {}

impl From<TrySendError> for Error {
    fn from(e: TrySendError) -> Self {
        Error::new(ErrorKind::Device, e.to_string())
    }
}

/// Takes packets that came out of the tunnel.
#[derive(Debug)]
pub struct PacketReceiver(mpsc::Receiver<Bytes>);

impl PacketReceiver {
    /// Waits for the next packet. `None` once the device is dropped.
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.0.recv().await
    }

    /// Returns a packet if one is queued.
    pub fn try_recv(&mut self) -> Option<Bytes> {
        self.0.try_recv().ok()
    }
}

fn closed() -> Error {
    Error::new(ErrorKind::Device, "device: closed")
}

type PacketFn = Box<dyn Fn(&[u8]) + Send + Sync>;

enum Outbound {
    Queue(mpsc::Sender<Bytes>),
    Callback(PacketFn),
}

struct PacketIo {
    inbound: Mutex<mpsc::Receiver<Bytes>>,
    outbound: Outbound,
}

impl DeviceIo for PacketIo {
    fn read(&self) -> IoFuture<'_, Bytes> {
        // mpsc::Receiver::recv is cancel-safe, and so is waiting for the
        // lock: a packet is taken only when recv completes.
        Box::pin(async move {
            self.inbound.lock().await.recv().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "every PacketSender was dropped")
            })
        })
    }

    // Sender::send is cancel-safe: a dropped write queues nothing.
    fn write<'a>(&'a self, packet: &'a [u8]) -> IoFuture<'a, ()> {
        Box::pin(async move {
            match &self.outbound {
                Outbound::Queue(tx) => {
                    tx.send(Bytes::copy_from_slice(packet)).await.map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "PacketReceiver dropped")
                    })
                }
                Outbound::Callback(f) => {
                    f(packet);
                    Ok(())
                }
            }
        })
    }
}

pub(super) fn new(capacity: usize) -> (Device, PacketSender, PacketReceiver) {
    let capacity = capacity.max(1);
    let (in_tx, in_rx) = mpsc::channel(capacity);
    let (out_tx, out_rx) = mpsc::channel(capacity);
    let io = PacketIo {
        inbound: Mutex::new(in_rx),
        outbound: Outbound::Queue(out_tx),
    };
    (
        Device::from_io(io, "packets"),
        PacketSender(in_tx),
        PacketReceiver(out_rx),
    )
}

pub(super) fn with_callback(
    capacity: usize,
    outbound: impl Fn(&[u8]) + Send + Sync + 'static,
) -> (Device, PacketSender) {
    let (in_tx, in_rx) = mpsc::channel(capacity.max(1));
    let io = PacketIo {
        inbound: Mutex::new(in_rx),
        outbound: Outbound::Callback(Box::new(outbound)),
    };
    (Device::from_io(io, "packets"), PacketSender(in_tx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::DeviceLink;

    #[tokio::test]
    async fn round_trip_and_hold() {
        let (dev, tx, mut rx) = Device::packets(4);
        let link = DeviceLink::new(dev);
        tx.send(Bytes::from_static(b"one")).await.unwrap();
        tx.send(Bytes::from_static(b"two")).await.unwrap();
        let p = link.next().await.unwrap();
        assert_eq!(&p[..], b"one");
        link.hold(p);
        assert_eq!(&link.next().await.unwrap()[..], b"one");
        assert_eq!(&link.next().await.unwrap()[..], b"two");
        link.write(b"back").await.unwrap();
        assert_eq!(&rx.recv().await.unwrap()[..], b"back");
    }

    #[tokio::test]
    async fn try_send_full_is_an_error() {
        let (_dev, tx, _rx) = Device::packets(1);
        tx.try_send(Bytes::from_static(b"a")).unwrap();
        let err = tx.try_send(Bytes::from_static(b"b")).unwrap_err();
        assert_eq!(err, TrySendError::Full);
        assert_eq!(Error::from(err).kind(), &ErrorKind::Device);
    }

    #[tokio::test]
    async fn dropped_senders_close_the_device() {
        let (dev, tx, _rx) = Device::packets(1);
        drop(tx);
        assert!(DeviceLink::new(dev).next().await.is_err());
    }

    #[tokio::test]
    async fn callback_receives_packets() {
        let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let g = got.clone();
        let (dev, _tx) =
            Device::packets_with_callback(1, move |p| g.lock().unwrap().push(p.to_vec()));
        dev.write(b"pkt").await.unwrap();
        assert_eq!(*got.lock().unwrap(), vec![b"pkt".to_vec()]);
    }
}
