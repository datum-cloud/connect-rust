// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Devices.

use std::ffi::{c_char, c_int, c_void};

use bytes::Bytes;
use sdk::Device;
use sdk::device::{PacketSender, TrySendError};

use crate::base::datum_connect_status::{self, *};
use crate::util::{
    Fail, UserData, bytes_in, copy_out, free, guard, handle, out_handle, out_required, str_in,
};

/// The host side of a tunnel. It belongs to the caller: a client never
/// closes it. Free it with `datum_connect_device_free` after the clients
/// using it have stopped.
pub struct datum_connect_device {
    pub(crate) device: Device,
    sender: Option<PacketSender>,
    name: Option<String>,
}

/// Writes a new device through `out_device`. A NULL `out_device` drops `d`,
/// closing what it opened; the constructors check it before opening
/// anything.
fn new_device(
    out_device: *mut *mut datum_connect_device,
    d: datum_connect_device,
) -> Result<(), Fail> {
    // SAFETY: out-parameter contract.
    unsafe { out_handle(out_device, d, "out_device") }
}

/// Creates a TUN interface with the given MTU, named `name`, or named by
/// the system when `name` is empty. Needs the privileges the platform asks
/// for; without them it fails with `DATUM_CONNECT_ERR_DEVICE`.
/// `datum_connect_device_name` gives the name. On Android and iOS it
/// fails with `DATUM_CONNECT_ERR_UNSUPPORTED`: use
/// `datum_connect_device_from_fd` with the descriptor the OS VPN framework
/// hands over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_device_tun_create(
    name: *const c_char,
    len: usize,
    mtu: u16,
    out_device: *mut *mut datum_connect_device,
) -> datum_connect_status {
    guard(|| {
        out_required(out_device, "out_device")?;
        // SAFETY: string contract.
        let name = unsafe { str_in(name, len, "name") }?;
        tun_create(name, mtu, out_device)
    })
}

#[cfg(feature = "tun")]
fn tun_create(
    name: &str,
    mtu: u16,
    out_device: *mut *mut datum_connect_device,
) -> Result<(), Fail> {
    let _rt = crate::util::runtime()?.enter();
    let (device, name) = Device::tun((!name.is_empty()).then_some(name), mtu)?;
    new_device(
        out_device,
        datum_connect_device {
            device,
            sender: None,
            name: Some(name),
        },
    )
}

#[cfg(not(feature = "tun"))]
fn tun_create(_: &str, _: u16, _: *mut *mut datum_connect_device) -> Result<(), Fail> {
    Err(Fail::new(
        DATUM_CONNECT_ERR_UNSUPPORTED,
        "built without TUN support",
    ))
}

/// Copies a TUN device's interface name into `buf`. Other devices give
/// `DATUM_CONNECT_ERR_NOT_FOUND`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_device_name(
    device: *const datum_connect_device,
    buf: *mut c_char,
    len: usize,
    needed: *mut usize,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let d = unsafe { handle(device, "device") }?;
        let name = d.name.as_deref().ok_or_else(|| {
            Fail::new(
                DATUM_CONNECT_ERR_NOT_FOUND,
                "the device has no interface name",
            )
        })?;
        // SAFETY: buffer contract.
        unsafe { copy_out(name, buf, len, needed) }
    })
}

/// Uses a TUN file descriptor an OS VPN framework handed over. The library
/// duplicates it, so the caller keeps and closes its own; the duplicate is
/// set non-blocking, which also affects the caller's. Unix only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_device_from_fd(
    fd: c_int,
    out_device: *mut *mut datum_connect_device,
) -> datum_connect_status {
    guard(|| {
        out_required(out_device, "out_device")?;
        from_fd(fd, out_device)
    })
}

#[cfg(all(feature = "tun", unix))]
fn from_fd(fd: c_int, out_device: *mut *mut datum_connect_device) -> Result<(), Fail> {
    if fd < 0 {
        return Err(Fail::new(
            DATUM_CONNECT_ERR_INVALID_ARGUMENT,
            "fd is negative",
        ));
    }
    let _rt = crate::util::runtime()?.enter();
    // SAFETY: the caller passes an open descriptor for the call.
    let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
    let device = Device::from_fd(borrowed)?;
    new_device(
        out_device,
        datum_connect_device {
            device,
            sender: None,
            name: None,
        },
    )
}

#[cfg(not(all(feature = "tun", unix)))]
fn from_fd(_: c_int, _: *mut *mut datum_connect_device) -> Result<(), Fail> {
    Err(Fail::new(
        DATUM_CONNECT_ERR_UNSUPPORTED,
        "file descriptor devices need Unix and TUN support",
    ))
}

/// Receives each packet from the tunnel, on a library thread. It must
/// return quickly and copy what it keeps: `packet` is valid only during the
/// call.
pub type datum_connect_packet_fn =
    Option<unsafe extern "C" fn(user_data: *mut c_void, packet: *const u8, len: usize)>;

/// Creates a packet I/O device. The application sends packets into the
/// tunnel with `datum_connect_device_packets_send`, which queues up to
/// `queue`, and receives packets from it through `outbound`, called with
/// `user_data`.
///
/// `outbound` is called only while a client runs on the device. Once
/// `datum_connect_client_wait` has reported the end of the run, or
/// `datum_connect_client_free` has returned, for every client started on
/// the device, it is not called again; `user_data` must stay valid until
/// then.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_device_packets_new(
    outbound: datum_connect_packet_fn,
    user_data: *mut c_void,
    queue: usize,
    out_device: *mut *mut datum_connect_device,
) -> datum_connect_status {
    guard(|| {
        let f = outbound.ok_or_else(|| crate::util::null("outbound"))?;
        out_required(out_device, "out_device")?;
        if queue == 0 {
            return Err(Fail::new(
                DATUM_CONNECT_ERR_INVALID_ARGUMENT,
                "queue must be at least 1",
            ));
        }
        let ud = UserData::new(user_data);
        let (device, sender) = Device::packets_with_callback(queue, move |p: &[u8]| {
            // SAFETY: the caller's function and data.
            unsafe { f(ud.ptr(), p.as_ptr(), p.len()) }
        });
        new_device(
            out_device,
            datum_connect_device {
                device,
                sender: Some(sender),
                name: None,
            },
        )
    })
}

/// Queues a copy of `packet` for the tunnel without blocking. Returns
/// `DATUM_CONNECT_ERR_FULL` when the queue is full; the packet is then not
/// queued.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_device_packets_send(
    device: *const datum_connect_device,
    packet: *const u8,
    len: usize,
) -> datum_connect_status {
    guard(|| {
        // SAFETY: handle contract.
        let d = unsafe { handle(device, "device") }?;
        let sender = d.sender.as_ref().ok_or_else(|| {
            Fail::new(
                DATUM_CONNECT_ERR_INVALID_ARGUMENT,
                "not a packet I/O device",
            )
        })?;
        // SAFETY: buffer contract.
        let p = unsafe { bytes_in(packet, len, "packet") }?;
        sender
            .try_send(Bytes::copy_from_slice(p))
            .map_err(|e| match e {
                TrySendError::Full => Fail::new(DATUM_CONNECT_ERR_FULL, e.to_string()),
                _ => Fail::new(DATUM_CONNECT_ERR_DEVICE, e.to_string()),
            })
    })
}

/// Frees a device and closes what the library opened for it. NULL is
/// ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn datum_connect_device_free(device: *mut datum_connect_device) {
    // SAFETY: a handle from this library, freed once.
    unsafe { free(device) }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::ptr::null_mut;
    use std::sync::Arc;

    use super::*;

    #[test]
    fn a_null_destination_closes_the_device() {
        let held = Arc::new(());
        let in_callback = held.clone();
        let (device, sender) = Device::packets_with_callback(1, move |_: &[u8]| {
            let _ = &in_callback;
        });
        let d = datum_connect_device {
            device,
            sender: Some(sender),
            name: None,
        };
        let f = new_device(null_mut(), d).unwrap_err();
        assert_eq!(f.status, DATUM_CONNECT_ERR_NULL);
        assert_eq!(Arc::strong_count(&held), 1, "the device leaked");
    }
}
