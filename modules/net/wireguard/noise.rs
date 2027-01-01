//! WireGuard `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshake, cookie,
//! transport encryption/decryption, and RFC 6479 replay protection.

use alloc::vec::Vec;

use crate::crypto::{
    aead_decrypt, aead_encrypt, blake2s_256, blake2s_256_pair, blake2s_mac16, ct_eq, kdf1, kdf2,
    kdf3, x25519, x25519_base, xaead_decrypt, zeroize,
};

pub const MSG_HANDSHAKE_INIT: u8 = 1;
pub const MSG_HANDSHAKE_RESP: u8 = 2;
pub const MSG_COOKIE_REPLY: u8 = 3;
pub const MSG_TRANSPORT_DATA: u8 = 4;

pub const HANDSHAKE_INIT_LEN: usize = 148;
pub const HANDSHAKE_RESP_LEN: usize = 92;
pub const COOKIE_REPLY_LEN: usize = 64;
pub const TRANSPORT_HDR_LEN: usize = 16;
pub const AEAD_TAG_LEN: usize = 16;

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

pub const REKEY_AFTER_TIME_NS: u64 = 120_000_000_000;
pub const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1u64 << 13);

fn initial_ck_hash() -> ([u8; 32], [u8; 32]) {
    let ck = blake2s_256(CONSTRUCTION);
    let h = blake2s_256_pair(&ck, IDENTIFIER);
    (ck, h)
}

pub fn mac1_key(public_key: &[u8; 32]) -> [u8; 32] {
    blake2s_256_pair(LABEL_MAC1, public_key)
}

pub fn cookie_key(public_key: &[u8; 32]) -> [u8; 32] {
    blake2s_256_pair(LABEL_COOKIE, public_key)
}

/// Sliding-window anti-replay counter (2048-packet window, RFC 6479).
#[derive(Clone)]
pub struct ReplayWindow {
    last: u64,
    bitmap: [u64; 32], // 2048 bits
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            last: 0,
            bitmap: [0u64; 32],
        }
    }

    /// Check and record `counter`. Returns `false` if duplicate or too old.
    pub fn check_and_update(&mut self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        const WIN: u64 = 2048;
        if counter > self.last {
            let shift = counter - self.last;
            if shift >= WIN {
                self.bitmap.fill(0);
            } else {
                for i in (self.last + 1)..=counter {
                    let word = ((i / 64) % 32) as usize;
                    let bit = (i % 64) as u32;
                    if i == counter {
                        self.bitmap[word] |= 1u64 << bit;
                    } else {
                        self.bitmap[word] &= !(1u64 << bit);
                    }
                }
            }
            self.last = counter;
            let word = ((counter / 64) % 32) as usize;
            let bit = (counter % 64) as u32;
            self.bitmap[word] |= 1u64 << bit;
            true
        } else {
            let diff = self.last - counter;
            if diff >= WIN {
                return false;
            }
            let word = ((counter / 64) % 32) as usize;
            let bit = (counter % 64) as u32;
            if self.bitmap[word] & (1u64 << bit) != 0 {
                return false;
            }
            self.bitmap[word] |= 1u64 << bit;
            true
        }
    }
}

/// Active transport session keys derived from a completed Noise handshake.
#[derive(Clone)]
pub struct Keypair {
    pub sending_key: [u8; 32],
    pub receiving_key: [u8; 32],
    pub sending_counter: u64,
    pub local_idx: u32,
    pub remote_idx: u32,
    pub created_ns: u64,
    pub replay: ReplayWindow,
}

impl Keypair {
    /// Encrypt an IPv4/IPv6 packet (or empty keepalive) into a Type 4 WireGuard
    /// UDP datagram with 16-byte plaintext padding.
    pub fn encrypt_transport(&mut self, plaintext: &[u8]) -> Option<Vec<u8>> {
        if self.sending_counter >= REJECT_AFTER_MESSAGES {
            return None;
        }
        let counter = self.sending_counter;
        self.sending_counter += 1;

        let padded_len = if plaintext.is_empty() {
            0
        } else {
            (plaintext.len() + 15) & !15
        };
        let mut padded = Vec::new();
        padded.try_reserve_exact(padded_len).ok()?;
        padded.extend_from_slice(plaintext);
        padded.resize(padded_len, 0u8);

        let total = TRANSPORT_HDR_LEN + padded_len + AEAD_TAG_LEN;
        let mut out = Vec::new();
        out.try_reserve_exact(total).ok()?;
        out.resize(total, 0u8);

        out[0] = MSG_TRANSPORT_DATA;
        out[4..8].copy_from_slice(&self.remote_idx.to_le_bytes());
        out[8..16].copy_from_slice(&counter.to_le_bytes());

        let nonce = crate::crypto::wg_nonce(counter);
        aead_encrypt(
            &self.sending_key,
            &nonce,
            &[],
            &padded,
            &mut out[TRANSPORT_HDR_LEN..],
        );
        Some(out)
    }

    /// Decrypt and authenticate a Type 4 WireGuard UDP datagram, updating the
    /// anti-replay window. Returns the decrypted (still padded) payload.
    pub fn decrypt_transport(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() < TRANSPORT_HDR_LEN + AEAD_TAG_LEN || pkt[0] != MSG_TRANSPORT_DATA {
            return None;
        }
        let counter = u64::from_le_bytes([
            pkt[8], pkt[9], pkt[10], pkt[11], pkt[12], pkt[13], pkt[14], pkt[15],
        ]);
        let ct = &pkt[TRANSPORT_HDR_LEN..];
        let pt_len = ct.len() - AEAD_TAG_LEN;
        let mut pt = Vec::new();
        pt.try_reserve_exact(pt_len).ok()?;
        pt.resize(pt_len, 0u8);

        let nonce = crate::crypto::wg_nonce(counter);
        if !aead_decrypt(&self.receiving_key, &nonce, &[], ct, &mut pt) {
            return None;
        }
        if !self.replay.check_and_update(counter) {
            return None;
        }
        Some(pt)
    }
}

/// Ephemeral Noise handshake state held between Initiation and Response.
#[derive(Clone)]
pub struct PendingHandshake {
    pub local_idx: u32,
    pub ephemeral_priv: [u8; 32],
    pub chaining_key: [u8; 32],
    pub hash: [u8; 32],
    pub last_mac1: [u8; 16],
}

/// Build a 148-byte Type 1 Handshake Initiation message.
#[allow(clippy::too_many_arguments)]
pub fn create_initiation(
    local_priv: &[u8; 32],
    local_pub: &[u8; 32],
    peer_pub: &[u8; 32],
    ephemeral_priv: [u8; 32],
    local_idx: u32,
    tai64n: &[u8; 12],
    cookie: Option<&[u8; 16]>,
) -> Option<([u8; HANDSHAKE_INIT_LEN], PendingHandshake)> {
    let (mut ck, mut h) = initial_ck_hash();
    h = blake2s_256_pair(&h, peer_pub);

    let eph_pub = x25519_base(&ephemeral_priv);
    ck = kdf1(&ck, &eph_pub);
    h = blake2s_256_pair(&h, &eph_pub);

    let mut dh_es = x25519(&ephemeral_priv, peer_pub)?;
    let (new_ck, mut key1) = kdf2(&ck, &dh_es);
    zeroize(&mut dh_es);
    ck = new_ck;

    let mut enc_static = [0u8; 48];
    aead_encrypt(&key1, &[0u8; 12], &h, local_pub, &mut enc_static);
    zeroize(&mut key1);
    h = blake2s_256_pair(&h, &enc_static);

    let mut dh_ss = x25519(local_priv, peer_pub)?;
    let (new_ck, mut key2) = kdf2(&ck, &dh_ss);
    zeroize(&mut dh_ss);
    ck = new_ck;

    let mut enc_ts = [0u8; 28];
    aead_encrypt(&key2, &[0u8; 12], &h, tai64n, &mut enc_ts);
    zeroize(&mut key2);
    h = blake2s_256_pair(&h, &enc_ts);

    let mut msg = [0u8; HANDSHAKE_INIT_LEN];
    msg[0] = MSG_HANDSHAKE_INIT;
    msg[4..8].copy_from_slice(&local_idx.to_le_bytes());
    msg[8..40].copy_from_slice(&eph_pub);
    msg[40..88].copy_from_slice(&enc_static);
    msg[88..116].copy_from_slice(&enc_ts);

    let m1_key = mac1_key(peer_pub);
    let mac1 = blake2s_mac16(&m1_key, &msg[..116]);
    msg[116..132].copy_from_slice(&mac1);
    if let Some(c) = cookie {
        let mac2 = blake2s_mac16(c, &msg[..132]);
        msg[132..148].copy_from_slice(&mac2);
    }

    Some((
        msg,
        PendingHandshake {
            local_idx,
            ephemeral_priv,
            chaining_key: ck,
            hash: h,
            last_mac1: mac1,
        },
    ))
}

/// Decoded initiation verified against our static private key and MAC1.
pub struct VerifiedInit {
    pub sender_idx: u32,
    pub peer_pub: [u8; 32],
    pub peer_eph: [u8; 32],
    pub timestamp: [u8; 12],
    pub chaining_key: [u8; 32],
    pub hash: [u8; 32],
}

/// Verify and decrypt an incoming 148-byte Type 1 Handshake Initiation.
pub fn consume_initiation(
    local_priv: &[u8; 32],
    local_pub: &[u8; 32],
    msg: &[u8],
) -> Option<VerifiedInit> {
    if msg.len() != HANDSHAKE_INIT_LEN || msg[0] != MSG_HANDSHAKE_INIT {
        return None;
    }
    let m1_key = mac1_key(local_pub);
    let expected_mac1 = blake2s_mac16(&m1_key, &msg[..116]);
    if !ct_eq(&expected_mac1, &msg[116..132]) {
        return None;
    }

    let sender_idx = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
    let mut peer_eph = [0u8; 32];
    peer_eph.copy_from_slice(&msg[8..40]);

    let (mut ck, mut h) = initial_ck_hash();
    h = blake2s_256_pair(&h, local_pub);
    ck = kdf1(&ck, &peer_eph);
    h = blake2s_256_pair(&h, &peer_eph);

    let mut dh_es = x25519(local_priv, &peer_eph)?;
    let (new_ck, mut key1) = kdf2(&ck, &dh_es);
    zeroize(&mut dh_es);
    ck = new_ck;

    let mut peer_pub = [0u8; 32];
    if !aead_decrypt(&key1, &[0u8; 12], &h, &msg[40..88], &mut peer_pub) {
        zeroize(&mut key1);
        return None;
    }
    zeroize(&mut key1);
    h = blake2s_256_pair(&h, &msg[40..88]);

    let mut dh_ss = x25519(local_priv, &peer_pub)?;
    let (new_ck, mut key2) = kdf2(&ck, &dh_ss);
    zeroize(&mut dh_ss);
    ck = new_ck;

    let mut ts = [0u8; 12];
    if !aead_decrypt(&key2, &[0u8; 12], &h, &msg[88..116], &mut ts) {
        zeroize(&mut key2);
        return None;
    }
    zeroize(&mut key2);
    h = blake2s_256_pair(&h, &msg[88..116]);

    Some(VerifiedInit {
        sender_idx,
        peer_pub,
        peer_eph,
        timestamp: ts,
        chaining_key: ck,
        hash: h,
    })
}

/// Create a 92-byte Type 2 Handshake Response and derive the responder's transport [`Keypair`].
#[allow(clippy::too_many_arguments)]
pub fn create_response(
    init: &VerifiedInit,
    psk: &[u8; 32],
    ephemeral_priv: [u8; 32],
    local_idx: u32,
    now_ns: u64,
    cookie: Option<&[u8; 16]>,
) -> Option<([u8; HANDSHAKE_RESP_LEN], Keypair)> {
    let eph_pub = x25519_base(&ephemeral_priv);
    let mut ck = kdf1(&init.chaining_key, &eph_pub);
    let mut h = blake2s_256_pair(&init.hash, &eph_pub);

    let mut dh_ee = x25519(&ephemeral_priv, &init.peer_eph)?;
    ck = kdf1(&ck, &dh_ee);
    zeroize(&mut dh_ee);

    let mut dh_es = x25519(&ephemeral_priv, &init.peer_pub)?;
    ck = kdf1(&ck, &dh_es);
    zeroize(&mut dh_es);

    let (new_ck, tau, mut key) = kdf3(&ck, psk);
    ck = new_ck;
    h = blake2s_256_pair(&h, &tau);

    let mut enc_empty = [0u8; 16];
    aead_encrypt(&key, &[0u8; 12], &h, &[], &mut enc_empty);
    zeroize(&mut key);

    let mut msg = [0u8; HANDSHAKE_RESP_LEN];
    msg[0] = MSG_HANDSHAKE_RESP;
    msg[4..8].copy_from_slice(&local_idx.to_le_bytes());
    msg[8..12].copy_from_slice(&init.sender_idx.to_le_bytes());
    msg[12..44].copy_from_slice(&eph_pub);
    msg[44..60].copy_from_slice(&enc_empty);

    let m1_key = mac1_key(&init.peer_pub);
    let mac1 = blake2s_mac16(&m1_key, &msg[..60]);
    msg[60..76].copy_from_slice(&mac1);
    if let Some(c) = cookie {
        let mac2 = blake2s_mac16(c, &msg[..76]);
        msg[76..92].copy_from_slice(&mac2);
    }

    // Responder: Trecv = kdf2.0, Tsend = kdf2.1.
    let (recv_key, send_key) = kdf2(&ck, &[]);
    zeroize(&mut ck);
    Some((
        msg,
        Keypair {
            sending_key: send_key,
            receiving_key: recv_key,
            sending_counter: 0,
            local_idx,
            remote_idx: init.sender_idx,
            created_ns: now_ns,
            replay: ReplayWindow::new(),
        },
    ))
}

/// Verify a 92-byte Type 2 Handshake Response and derive the initiator's transport [`Keypair`].
pub fn consume_response(
    pending: &PendingHandshake,
    local_priv: &[u8; 32],
    local_pub: &[u8; 32],
    psk: &[u8; 32],
    msg: &[u8],
    now_ns: u64,
) -> Option<Keypair> {
    if msg.len() != HANDSHAKE_RESP_LEN || msg[0] != MSG_HANDSHAKE_RESP {
        return None;
    }
    let m1_key = mac1_key(local_pub);
    let expected_mac1 = blake2s_mac16(&m1_key, &msg[..60]);
    if !ct_eq(&expected_mac1, &msg[60..76]) {
        return None;
    }

    let sender_idx = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
    let receiver_idx = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
    if receiver_idx != pending.local_idx {
        return None;
    }
    let mut peer_eph = [0u8; 32];
    peer_eph.copy_from_slice(&msg[12..44]);

    let mut ck = kdf1(&pending.chaining_key, &peer_eph);
    let mut h = blake2s_256_pair(&pending.hash, &peer_eph);

    let mut dh_ee = x25519(&pending.ephemeral_priv, &peer_eph)?;
    ck = kdf1(&ck, &dh_ee);
    zeroize(&mut dh_ee);

    let mut dh_se = x25519(local_priv, &peer_eph)?;
    ck = kdf1(&ck, &dh_se);
    zeroize(&mut dh_se);

    let (new_ck, tau, mut key) = kdf3(&ck, psk);
    ck = new_ck;
    h = blake2s_256_pair(&h, &tau);

    let mut empty = [0u8; 0];
    if !aead_decrypt(&key, &[0u8; 12], &h, &msg[44..60], &mut empty) {
        zeroize(&mut key);
        return None;
    }
    zeroize(&mut key);

    // Initiator: Tsend = kdf2.0, Trecv = kdf2.1.
    let (send_key, recv_key) = kdf2(&ck, &[]);
    zeroize(&mut ck);
    Some(Keypair {
        sending_key: send_key,
        receiving_key: recv_key,
        sending_counter: 0,
        local_idx: pending.local_idx,
        remote_idx: sender_idx,
        created_ns: now_ns,
        replay: ReplayWindow::new(),
    })
}

/// Decrypt an incoming 64-byte Type 3 Cookie Reply using `peer_pub` and our last `mac1`.
pub fn consume_cookie_reply(
    peer_pub: &[u8; 32],
    last_mac1: &[u8; 16],
    msg: &[u8],
) -> Option<[u8; 16]> {
    if msg.len() != COOKIE_REPLY_LEN || msg[0] != MSG_COOKIE_REPLY {
        return None;
    }
    let key = cookie_key(peer_pub);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&msg[8..32]);
    let mut cookie = [0u8; 16];
    if !xaead_decrypt(&key, &nonce, last_mac1, &msg[32..64], &mut cookie) {
        return None;
    }
    Some(cookie)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::encode_tai64n;

    #[test]
    fn full_noise_ikpsk2_handshake_and_transport_roundtrip() {
        let priv_a = [0x11u8; 32];
        let pub_a = x25519_base(&priv_a);
        let priv_b = [0x22u8; 32];
        let pub_b = x25519_base(&priv_b);
        let psk = [0x33u8; 32];
        let eph_a = [0x44u8; 32];
        let eph_b = [0x55u8; 32];
        let ts = encode_tai64n(1_700_000_000, 123_456);

        let (init_msg, pending_a) =
            create_initiation(&priv_a, &pub_a, &pub_b, eph_a, 100, &ts, None).unwrap();
        let verified = consume_initiation(&priv_b, &pub_b, &init_msg).unwrap();
        assert_eq!(verified.peer_pub, pub_a);
        assert_eq!(verified.sender_idx, 100);
        assert_eq!(verified.timestamp, ts);

        let (resp_msg, mut kp_b) =
            create_response(&verified, &psk, eph_b, 200, 1000, None).unwrap();
        let mut kp_a =
            consume_response(&pending_a, &priv_a, &pub_a, &psk, &resp_msg, 1000).unwrap();

        assert_eq!(kp_a.sending_key, kp_b.receiving_key);
        assert_eq!(kp_a.receiving_key, kp_b.sending_key);

        let ip_pkt = b"\x45\x00\x00\x1chello wireguard packet!";
        let wire = kp_a.encrypt_transport(ip_pkt).unwrap();
        let dec = kp_b.decrypt_transport(&wire).unwrap();
        assert_eq!(&dec[..ip_pkt.len()], ip_pkt);

        // Replay of the exact same packet must be rejected.
        assert!(kp_b.decrypt_transport(&wire).is_none());

        // Reverse direction B -> A.
        let reply_wire = kp_b.encrypt_transport(b"pong!").unwrap();
        let reply_dec = kp_a.decrypt_transport(&reply_wire).unwrap();
        assert_eq!(&reply_dec[..5], b"pong!");
    }
}
