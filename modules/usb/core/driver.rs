//! USB driver ID matching and uevent/modalias formatting (Linux `drivers/usb/core/driver.c`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use hk_usb_abi::{UsbDeviceId, UsbInterface, class, id_match};

/// Device descriptor subset used for ID matching and uevent formatting.
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbDeviceMatchInfo {
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_device: u16,
    pub device_class: u8,
    pub device_subclass: u8,
    pub device_protocol: u8,
}

fn has_flag(id: &UsbDeviceId, f: u16) -> bool {
    id.match_flags & f != 0
}

/// Linux `usb_match_device`.
fn match_device(id: &UsbDeviceId, d: &UsbDeviceMatchInfo) -> bool {
    use id_match::*;
    !(has_flag(id, VENDOR) && id.id_vendor != d.vendor_id
        || has_flag(id, PRODUCT) && id.id_product != d.product_id
        || has_flag(id, DEV_LO) && id.bcd_device_lo > d.bcd_device
        || has_flag(id, DEV_HI) && id.bcd_device_hi < d.bcd_device
        || has_flag(id, DEV_CLASS) && id.b_device_class != d.device_class
        || has_flag(id, DEV_SUBCLASS) && id.b_device_sub_class != d.device_subclass
        || has_flag(id, DEV_PROTOCOL) && id.b_device_protocol != d.device_protocol)
}

/// Linux `usb_match_one_id_intf`.
fn match_intf(id: &UsbDeviceId, d: &UsbDeviceMatchInfo, f: &UsbInterface) -> bool {
    use id_match::*;
    if d.device_class == class::VENDOR_SPEC
        && !has_flag(id, VENDOR)
        && has_flag(id, INT_INFO | INT_NUMBER)
    {
        return false;
    }
    !(has_flag(id, INT_CLASS) && id.b_interface_class != f.class
        || has_flag(id, INT_SUBCLASS) && id.b_interface_sub_class != f.subclass
        || has_flag(id, INT_PROTOCOL) && id.b_interface_protocol != f.protocol
        || has_flag(id, INT_NUMBER) && id.b_interface_number != f.number)
}

/// Linux `usb_match_one_id`.
pub fn id_matches(id: &UsbDeviceId, d: &UsbDeviceMatchInfo, f: &UsbInterface) -> bool {
    match_device(id, d) && match_intf(id, d, f)
}

/// Linux `usb_match_id`.
pub fn usb_match_id<'a>(
    ids: &'a [UsbDeviceId],
    d: &UsbDeviceMatchInfo,
    f: &UsbInterface,
) -> Option<&'a UsbDeviceId> {
    ids.iter().find(|id| id_matches(id, d, f))
}

/// `PRODUCT=...` and `TYPE=...` uevent strings (Linux `usb_uevent`).
pub fn product_env_strings(d: &UsbDeviceMatchInfo) -> (String, String) {
    (
        format!(
            "PRODUCT={:x}/{:x}/{:x}",
            d.vendor_id, d.product_id, d.bcd_device
        ),
        format!(
            "TYPE={}/{}/{}",
            d.device_class, d.device_subclass, d.device_protocol
        ),
    )
}

/// Interface modalias string (Linux `modalias_show`, `usb_if_uevent`).
pub fn modalias(d: &UsbDeviceMatchInfo, f: &UsbInterface) -> String {
    format!(
        "usb:v{:04X}p{:04X}d{:04X}dc{:02X}dsc{:02X}dp{:02X}ic{:02X}isc{:02X}ip{:02X}in{:02X}",
        d.vendor_id,
        d.product_id,
        d.bcd_device,
        d.device_class,
        d.device_subclass,
        d.device_protocol,
        f.class,
        f.subclass,
        f.protocol,
        f.number
    )
}

/// Keep `Vec` imported without warning under test.
#[allow(dead_code)]
pub fn _keep_vec(_: &Vec<u8>) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(class: u8) -> UsbDeviceMatchInfo {
        UsbDeviceMatchInfo {
            vendor_id: 0x46f4,
            product_id: 0x0001,
            bcd_device: 0x0000,
            device_class: class,
            device_subclass: 0,
            device_protocol: 0,
        }
    }

    fn intf(cl: u8, sc: u8, pr: u8) -> UsbInterface {
        UsbInterface {
            num_endpoints: 2,
            class: cl,
            subclass: sc,
            protocol: pr,
            ..Default::default()
        }
    }

    #[test]
    fn usb_id_matching_and_modalias() {
        let storage = [UsbDeviceId::interface_info(8, 6, 0x50)];
        assert!(usb_match_id(&storage, &dev(0), &intf(8, 6, 0x50)).is_some());
        assert!(usb_match_id(&storage, &dev(0), &intf(8, 6, 0)).is_none());
        assert!(usb_match_id(&storage, &dev(0xff), &intf(8, 6, 0x50)).is_none());

        let id = UsbDeviceId::device(0x0403, 0x6001);
        let mut d = dev(0);
        assert!(!id_matches(&id, &d, &intf(0xff, 0xff, 0xff)));
        d.vendor_id = 0x0403;
        d.product_id = 0x6001;
        d.bcd_device = 0x0400;
        assert!(id_matches(&id, &d, &intf(0xff, 0xff, 0xff)));
        assert_eq!(
            modalias(&d, &intf(0xff, 0xff, 0xff)),
            "usb:v0403p6001d0400dc00dsc00dp00icFFiscFFipFFin00"
        );
        let (p, t) = product_env_strings(&d);
        assert_eq!(p, "PRODUCT=403/6001/400");
        assert_eq!(t, "TYPE=0/0/0");
    }
}
