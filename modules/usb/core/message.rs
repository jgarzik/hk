//! Synchronous USB control and bulk transfers on top of URBs
//! (Linux `drivers/usb/core/message.c`).

#![cfg(not(test))]

use alloc::sync::Arc;

use hk_mod::sync::Completion;
use hk_mod::{try_arc, try_box};
use hk_usb_abi::{Pipe, SetupPacket, UsbError};

use crate::ko::UsbDevice;
use crate::urb::{Urb, UrbComplete, usb_kill_urb, usb_submit_urb};

const USB_MAX_SYNCHRONOUS_TIMEOUT: u64 = 60_000;

fn blocking_urb(
    dev: &UsbDevice,
    pipe: Pipe,
    setup: Option<SetupPacket>,
    len: usize,
) -> Result<(Arc<Urb>, Arc<Completion>), UsbError> {
    let done = try_arc(Completion::try_new().map_err(|_| UsbError::NoResources)?)
        .map_err(|_| UsbError::NoResources)?;
    let d = done.clone();
    let complete: UrbComplete =
        try_box(move |_: &Arc<Urb>| d.complete()).map_err(|_| UsbError::NoResources)?;
    let urb = Urb::new(dev, pipe, setup, len, complete).ok_or(UsbError::NoResources)?;
    Ok((urb, done))
}

fn usb_start_wait_urb(urb: &Arc<Urb>, done: &Completion, timeout_ms: u64) -> Result<(), UsbError> {
    usb_submit_urb(urb)?;
    let ms = match timeout_ms {
        0 => USB_MAX_SYNCHRONOUS_TIMEOUT,
        t => t.min(USB_MAX_SYNCHRONOUS_TIMEOUT),
    };
    if !done.wait_timeout_ms(ms) {
        usb_kill_urb(urb);
        return match urb.status() {
            Err(UsbError::Killed) => Err(UsbError::Timeout),
            s => s,
        };
    }
    urb.status()
}

pub fn usb_control_msg(
    dev: &UsbDevice,
    setup: &SetupPacket,
    data: &mut [u8],
    timeout_ms: u64,
) -> Result<usize, UsbError> {
    let len = usize::from(setup.length).min(data.len());
    let (urb, done) = blocking_urb(dev, Pipe::ctrl(), Some(*setup), len)?;
    if setup.is_in() {
        urb.fill(None, len)?;
    } else {
        urb.fill(Some(&data[..len]), len)?;
    }
    usb_start_wait_urb(&urb, &done, timeout_ms)?;
    if setup.is_in() {
        urb.copy_out(&mut data[..len])
    } else {
        Ok(urb.actual_length())
    }
}

/// Direction-typed buffer for synchronous bulk transfers so OUT paths never
/// fabricate `&mut [u8]` over caller-owned immutable slices.
pub enum BulkBuf<'a> {
    In(&'a mut [u8]),
    Out(&'a [u8]),
}

pub fn usb_bulk_msg_len(
    dev: &UsbDevice,
    pipe: Pipe,
    data: BulkBuf<'_>,
    timeout_ms: u64,
) -> (Result<(), UsbError>, usize) {
    let len = match &data {
        BulkBuf::In(b) => b.len(),
        BulkBuf::Out(b) => b.len(),
    };
    let (urb, done) = match blocking_urb(dev, pipe, None, len) {
        Ok(u) => u,
        Err(e) => return (Err(e), 0),
    };
    let filled = match &data {
        BulkBuf::In(_) => urb.fill(None, len),
        BulkBuf::Out(b) => urb.fill(Some(b), len),
    };
    if let Err(e) = filled {
        return (Err(e), 0);
    }
    let r = usb_start_wait_urb(&urb, &done, timeout_ms);
    let n = urb.actual_length().min(len);
    if let BulkBuf::In(b) = data
        && n > 0
        && urb.copy_out(&mut b[..n]).is_err()
    {
        return (Err(UsbError::BufferError), 0);
    }
    (r, n)
}

pub fn usb_reset_endpoint(dev: &UsbDevice, ep: u8) {
    if let Some(ref hcd) = dev.bus {
        hcd.endpoint_reset(dev.slot_id, ep);
    }
}

pub fn clear_halt(dev: &UsbDevice, pipe: Pipe, timeout_ms: u64) -> Result<(), UsbError> {
    let setup = SetupPacket::clear_halt(pipe.ep);
    usb_control_msg(dev, &setup, &mut [], timeout_ms)?;
    usb_reset_endpoint(dev, pipe.ep);
    Ok(())
}
