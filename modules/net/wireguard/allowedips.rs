//! Cryptokey routing (`AllowedIPs`) table for WireGuard (IPv4 + IPv6).
//!
//! Entries are kept sorted by prefix length descending so the first match is
//! always the longest-prefix match.

use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AllowedIpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AllowedIp {
    pub addr: AllowedIpAddr,
    pub cidr: u8,
    pub peer_id: u64,
}

impl AllowedIp {
    pub fn new_v4(mut ip: [u8; 4], cidr: u8, peer_id: u64) -> Self {
        let cidr = cidr.min(32);
        mask_bytes(&mut ip, cidr);
        Self {
            addr: AllowedIpAddr::V4(ip),
            cidr,
            peer_id,
        }
    }

    pub fn new_v6(mut ip: [u8; 16], cidr: u8, peer_id: u64) -> Self {
        let cidr = cidr.min(128);
        mask_bytes(&mut ip, cidr);
        Self {
            addr: AllowedIpAddr::V6(ip),
            cidr,
            peer_id,
        }
    }

    fn matches_v4(&self, ip: &[u8; 4]) -> bool {
        match self.addr {
            AllowedIpAddr::V4(prefix) => prefix_match(&prefix, ip, self.cidr),
            AllowedIpAddr::V6(_) => false,
        }
    }

    fn matches_v6(&self, ip: &[u8; 16]) -> bool {
        match self.addr {
            AllowedIpAddr::V6(prefix) => prefix_match(&prefix, ip, self.cidr),
            AllowedIpAddr::V4(_) => false,
        }
    }
}

fn mask_bytes(bytes: &mut [u8], cidr: u8) {
    let full = usize::from(cidr / 8);
    let rem = cidr % 8;
    if full < bytes.len() {
        if rem != 0 {
            let mask = !((1u8 << (8 - rem)) - 1);
            bytes[full] &= mask;
            bytes[full + 1..].fill(0);
        } else {
            bytes[full..].fill(0);
        }
    }
}

fn prefix_match(prefix: &[u8], addr: &[u8], cidr: u8) -> bool {
    let full = usize::from(cidr / 8);
    let rem = cidr % 8;
    if prefix[..full] != addr[..full] {
        return false;
    }
    if rem != 0 {
        let mask = !((1u8 << (8 - rem)) - 1);
        if (prefix[full] & mask) != (addr[full] & mask) {
            return false;
        }
    }
    true
}

#[derive(Default)]
pub struct AllowedIps {
    entries: Vec<AllowedIp>,
}

impl AllowedIps {
    /// Insert or reassign `(addr, cidr)` to `peer_id` (Linux WireGuard moves a
    /// duplicate CIDR to the new peer).
    pub fn insert(&mut self, entry: AllowedIp) {
        self.entries
            .retain(|e| !(e.addr == entry.addr && e.cidr == entry.cidr));
        self.entries.push(entry);
        self.entries.sort_by_key(|a| core::cmp::Reverse(a.cidr));
    }

    /// Remove a specific `(addr, cidr)` owned by `peer_id`.
    pub fn remove_one(&mut self, addr: AllowedIpAddr, cidr: u8, peer_id: u64) {
        self.entries
            .retain(|e| !(e.peer_id == peer_id && e.addr == addr && e.cidr == cidr));
    }

    /// Remove all entries belonging to `peer_id`.
    pub fn remove_peer(&mut self, peer_id: u64) {
        self.entries.retain(|e| e.peer_id != peer_id);
    }

    pub fn entries_for_peer(&self, peer_id: u64) -> impl Iterator<Item = &AllowedIp> {
        self.entries.iter().filter(move |e| e.peer_id == peer_id)
    }

    pub fn lookup_v4(&self, ip: &[u8; 4]) -> Option<u64> {
        self.entries
            .iter()
            .find(|e| e.matches_v4(ip))
            .map(|e| e.peer_id)
    }

    pub fn lookup_v6(&self, ip: &[u8; 16]) -> Option<u64> {
        self.entries
            .iter()
            .find(|e| e.matches_v6(ip))
            .map(|e| e.peer_id)
    }

    /// Route an outbound L3 IPv4/IPv6 packet by its destination IP.
    pub fn lookup_dst(&self, pkt: &[u8]) -> Option<u64> {
        if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
            let mut dst = [0u8; 4];
            dst.copy_from_slice(&pkt[16..20]);
            self.lookup_v4(&dst)
        } else if pkt.len() >= 40 && (pkt[0] >> 4) == 6 {
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&pkt[24..40]);
            self.lookup_v6(&dst)
        } else {
            None
        }
    }

    /// Cryptokey reverse-path check on an inbound decrypted L3 packet: its
    /// source IP must resolve to `peer_id`.
    pub fn verify_src(&self, peer_id: u64, pkt: &[u8]) -> bool {
        if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
            let mut src = [0u8; 4];
            src.copy_from_slice(&pkt[12..16]);
            self.lookup_v4(&src) == Some(peer_id)
        } else if pkt.len() >= 40 && (pkt[0] >> 4) == 6 {
            let mut src = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            self.lookup_v6(&src) == Some(peer_id)
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_v4_and_v6() {
        let mut tbl = AllowedIps::default();
        tbl.insert(AllowedIp::new_v4([0, 0, 0, 0], 0, 1));
        tbl.insert(AllowedIp::new_v4([10, 90, 0, 0], 16, 2));
        tbl.insert(AllowedIp::new_v4([10, 90, 0, 2], 32, 3));
        tbl.insert(
            AllowedIp::new_v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 128, 3),
            // peer 3
        );
        assert_eq!(tbl.lookup_v4(&[1, 1, 1, 1]), Some(1));
        assert_eq!(tbl.lookup_v4(&[10, 90, 1, 5]), Some(2));
        assert_eq!(tbl.lookup_v4(&[10, 90, 0, 2]), Some(3));
        assert_eq!(
            tbl.lookup_v6(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
            Some(3)
        );
        assert_eq!(
            tbl.lookup_v6(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]),
            None
        );

        let mut pkt = [0u8; 20];
        pkt[0] = 0x45;
        pkt[12..16].copy_from_slice(&[10, 90, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 90, 1, 5]);
        assert_eq!(tbl.lookup_dst(&pkt), Some(2));
        assert!(tbl.verify_src(3, &pkt));
        assert!(!tbl.verify_src(2, &pkt));
    }
}
