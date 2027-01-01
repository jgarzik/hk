//! Pure `no_std` cryptographic primitives for WireGuard:
//! - X25519 / Curve25519 (RFC 7748)
//! - ChaCha20-Poly1305 (RFC 8439) and XChaCha20-Poly1305
//! - BLAKE2s-256 / keyed BLAKE2s-128 & BLAKE2s-256 (RFC 7693) + WireGuard KDF
//! - Constant-time comparison and TAI64N timestamp encoding.

// ============================================================================
// Constant-time helpers
// ============================================================================

/// Constant-time byte-slice equality.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Constant-time check for all-zero 32-byte key.
#[inline]
pub fn is_zero_key(k: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in k {
        acc |= b;
    }
    acc == 0
}

/// Wipe secret bytes via volatile writes so the compiler cannot elide clearing.
#[inline]
pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized `u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

// ============================================================================
// BLAKE2s (RFC 7693) + WireGuard HMAC / KDF1 / KDF2 / KDF3
// ============================================================================

const BLAKE2S_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Streaming BLAKE2s hasher (1..=32 byte digest, 0..=32 byte key).
pub struct Blake2s {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buf_len: usize,
    out_len: usize,
}

impl Blake2s {
    pub fn new(out_len: usize, key: &[u8]) -> Self {
        let mut h = BLAKE2S_IV;
        let out_len = out_len.clamp(1, 32);
        let klen = key.len().min(32);
        h[0] ^= 0x0101_0000 ^ ((klen as u32) << 8) ^ (out_len as u32);
        let mut st = Self {
            h,
            t: 0,
            buf: [0u8; 64],
            buf_len: 0,
            out_len,
        };
        if klen > 0 {
            st.buf[..klen].copy_from_slice(&key[..klen]);
            st.buf_len = 64;
        }
        st
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == 64 {
                self.t = self.t.wrapping_add(64);
                let blk = self.buf;
                self.compress(&blk, false);
                self.buf_len = 0;
            }
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
        }
    }

    pub fn finalize_into(mut self, out: &mut [u8]) {
        self.t = self.t.wrapping_add(self.buf_len as u64);
        self.buf[self.buf_len..].fill(0);
        let blk = self.buf;
        self.compress(&blk, true);
        let mut digest = [0u8; 32];
        for (i, &w) in self.h.iter().enumerate() {
            digest[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        let n = out.len().min(self.out_len);
        out[..n].copy_from_slice(&digest[..n]);
    }

    pub fn finalize_32(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.finalize_into(&mut out);
        out
    }

    pub fn finalize_16(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        self.finalize_into(&mut out);
        out
    }

    fn compress(&mut self, block: &[u8; 64], last: bool) {
        let mut m = [0u32; 16];
        for (i, slot) in m.iter_mut().enumerate() {
            let b = i * 4;
            *slot = u32::from_le_bytes([block[b], block[b + 1], block[b + 2], block[b + 3]]);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if last {
            v[14] = !v[14];
        }

        #[inline(always)]
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }

        for s in &BLAKE2S_SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

pub fn blake2s_256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s::new(32, &[]);
    h.update(data);
    h.finalize_32()
}

pub fn blake2s_256_pair(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s::new(32, &[]);
    h.update(a);
    h.update(b);
    h.finalize_32()
}

pub fn blake2s_mac16(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut h = Blake2s::new(16, key);
    h.update(data);
    h.finalize_16()
}

pub fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let h = blake2s_256(key);
        k_pad[..32].copy_from_slice(&h);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Blake2s::new(32, &[]);
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize_32();

    let mut outer = Blake2s::new(32, &[]);
    outer.update(&opad);
    outer.update(&inner_hash);
    let out = outer.finalize_32();
    zeroize(&mut k_pad);
    zeroize(&mut ipad);
    zeroize(&mut opad);
    out
}

pub fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut prk = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    zeroize(&mut prk);
    t1
}

pub fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut prk = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&t1);
    buf[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &buf);
    zeroize(&mut prk);
    zeroize(&mut buf);
    (t1, t2)
}

pub fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut prk = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&t1);
    buf[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &buf);
    buf[..32].copy_from_slice(&t2);
    buf[32] = 0x03;
    let t3 = hmac_blake2s(&prk, &buf);
    zeroize(&mut prk);
    zeroize(&mut buf);
    (t1, t2, t3)
}

// ============================================================================
// ChaCha20, HChaCha20, Poly1305, ChaCha20-Poly1305, XChaCha20-Poly1305 (RFC 8439)
// ============================================================================

const CHACHA_CONST: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_rounds(s: &mut [u32; 16]) {
    for _ in 0..10 {
        qr(s, 0, 4, 8, 12);
        qr(s, 1, 5, 9, 13);
        qr(s, 2, 6, 10, 14);
        qr(s, 3, 7, 11, 15);
        qr(s, 0, 5, 10, 15);
        qr(s, 1, 6, 11, 12);
        qr(s, 2, 7, 8, 13);
        qr(s, 3, 4, 9, 14);
    }
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0..4].copy_from_slice(&CHACHA_CONST);
    for i in 0..8 {
        let b = i * 4;
        init[4 + i] = u32::from_le_bytes([key[b], key[b + 1], key[b + 2], key[b + 3]]);
    }
    init[12] = counter;
    for i in 0..3 {
        let b = i * 4;
        init[13 + i] = u32::from_le_bytes([nonce[b], nonce[b + 1], nonce[b + 2], nonce[b + 3]]);
    }
    let mut working = init;
    chacha20_rounds(&mut working);
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = working[i].wrapping_add(init[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut s = [0u32; 16];
    s[0..4].copy_from_slice(&CHACHA_CONST);
    for i in 0..8 {
        let b = i * 4;
        s[4 + i] = u32::from_le_bytes([key[b], key[b + 1], key[b + 2], key[b + 3]]);
    }
    for i in 0..4 {
        let b = i * 4;
        s[12 + i] =
            u32::from_le_bytes([nonce16[b], nonce16[b + 1], nonce16[b + 2], nonce16[b + 3]]);
    }
    chacha20_rounds(&mut s);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        out[16 + i * 4..16 + i * 4 + 4].copy_from_slice(&s[12 + i].to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], src: &[u8], dst: &mut [u8]) {
    let mut ctr = counter;
    let mut off = 0usize;
    while off < src.len() {
        let ks = chacha20_block(key, ctr, nonce);
        ctr = ctr.wrapping_add(1);
        let n = (src.len() - off).min(64);
        for i in 0..n {
            dst[off + i] = src[off + i] ^ ks[i];
        }
        off += n;
    }
}

/// Poly1305 authenticator using 5×26-bit limbs (RFC 8439 §2.5).
struct Poly1305 {
    r: [u64; 5],
    s5: [u64; 4],
    pad: [u64; 4],
    h: [u64; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u64::from(u32::from_le_bytes([key[0], key[1], key[2], key[3]]));
        let t1 = u64::from(u32::from_le_bytes([key[4], key[5], key[6], key[7]]));
        let t2 = u64::from(u32::from_le_bytes([key[8], key[9], key[10], key[11]]));
        let t3 = u64::from(u32::from_le_bytes([key[12], key[13], key[14], key[15]]));

        let r0 = t0 & 0x03ff_ffff;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff;
        let r4 = (t3 >> 8) & 0x000f_ffff;

        let pad = [
            u64::from(u32::from_le_bytes([key[16], key[17], key[18], key[19]])),
            u64::from(u32::from_le_bytes([key[20], key[21], key[22], key[23]])),
            u64::from(u32::from_le_bytes([key[24], key[25], key[26], key[27]])),
            u64::from(u32::from_le_bytes([key[28], key[29], key[30], key[31]])),
        ];
        Self {
            r: [r0, r1, r2, r3, r4],
            s5: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            pad,
            h: [0; 5],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    fn block(&mut self, blk: &[u8; 16], hibit: u64) {
        let t0 = u64::from(u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]));
        let t1 = u64::from(u32::from_le_bytes([blk[4], blk[5], blk[6], blk[7]]));
        let t2 = u64::from(u32::from_le_bytes([blk[8], blk[9], blk[10], blk[11]]));
        let t3 = u64::from(u32::from_le_bytes([blk[12], blk[13], blk[14], blk[15]]));

        let h0 = self.h[0] + (t0 & 0x03ff_ffff);
        let h1 = self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff);
        let h2 = self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff);
        let h3 = self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff);
        let h4 = self.h[4] + ((t3 >> 8) | hibit);

        let [r0, r1, r2, r3, r4] = self.r;
        let [s1, s2, s3, s4] = self.s5;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        let mut nh0 = d0 & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        let mut nh1 = d1 & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        let nh2 = d2 & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        let nh3 = d3 & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        let nh4 = d4 & 0x03ff_ffff;
        nh0 += c * 5;
        c = nh0 >> 26;
        nh0 &= 0x03ff_ffff;
        nh1 += c;

        self.h = [nh0, nh1, nh2, nh3, nh4];
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let blk = self.buf;
                self.block(&blk, 1 << 24);
                self.buf_len = 0;
            }
        }
        while data.len() >= 16 {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&data[..16]);
            self.block(&blk, 1 << 24);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn pad16(&mut self) {
        if self.buf_len != 0 {
            let rem = 16 - self.buf_len;
            let zeros = [0u8; 16];
            self.update(&zeros[..rem]);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut blk = [0u8; 16];
            blk[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            blk[self.buf_len] = 1;
            self.block(&blk, 0);
        }

        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let f0 = ((h0) | (h1 << 26)) & 0xffff_ffff;
        let f1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
        let f2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
        let f3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

        let t0 = f0 + self.pad[0];
        let t1 = f1 + self.pad[1] + (t0 >> 32);
        let t2 = f2 + self.pad[2] + (t1 >> 32);
        let t3 = f3 + self.pad[3] + (t2 >> 32);

        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&(t0 as u32).to_le_bytes());
        out[4..8].copy_from_slice(&(t1 as u32).to_le_bytes());
        out[8..12].copy_from_slice(&(t2 as u32).to_le_bytes());
        out[12..16].copy_from_slice(&(t3 as u32).to_le_bytes());
        out
    }
}

/// Convert WireGuard's 8-byte little-endian counter to an RFC 8439 12-byte nonce.
#[inline]
pub fn wg_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

fn poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(otk);
    p.update(aad);
    p.pad16();
    p.update(ct);
    p.pad16();
    p.update(&(aad.len() as u64).to_le_bytes());
    p.update(&(ct.len() as u64).to_le_bytes());
    p.finalize()
}

/// Encrypt `plaintext` with ChaCha20-Poly1305; `out` must have length `plaintext.len() + 16`.
pub fn aead_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) {
    let mut otk_blk = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_blk[..32]);
    let ct_len = plaintext.len();
    chacha20_xor(key, 1, nonce, plaintext, &mut out[..ct_len]);
    let tag = poly1305_aead_tag(&otk, aad, &out[..ct_len]);
    out[ct_len..ct_len + 16].copy_from_slice(&tag);
    zeroize(&mut otk_blk);
    zeroize(&mut otk);
}

/// Decrypt `ct_and_tag` (`len >= 16`) with ChaCha20-Poly1305 into `out` (`len == ct_and_tag.len() - 16`).
/// Returns `true` iff authentication succeeds.
pub fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
    out: &mut [u8],
) -> bool {
    if ct_and_tag.len() < 16 {
        return false;
    }
    let ct_len = ct_and_tag.len() - 16;
    if out.len() < ct_len {
        return false;
    }
    let mut otk_blk = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_blk[..32]);
    let expected = poly1305_aead_tag(&otk, aad, &ct_and_tag[..ct_len]);
    zeroize(&mut otk_blk);
    zeroize(&mut otk);
    if !ct_eq(&expected, &ct_and_tag[ct_len..]) {
        return false;
    }
    chacha20_xor(key, 1, nonce, &ct_and_tag[..ct_len], &mut out[..ct_len]);
    true
}

/// Encrypt with XChaCha20-Poly1305 (24-byte nonce, used for WireGuard cookie replies).
#[cfg(test)]
pub fn xaead_encrypt(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce24[..16]);
    let mut subkey = hchacha20(key, &n16);
    let mut n12 = [0u8; 12];
    n12[4..12].copy_from_slice(&nonce24[16..24]);
    aead_encrypt(&subkey, &n12, aad, plaintext, out);
    zeroize(&mut subkey);
}

/// Decrypt with XChaCha20-Poly1305 (24-byte nonce).
pub fn xaead_decrypt(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    aad: &[u8],
    ct_and_tag: &[u8],
    out: &mut [u8],
) -> bool {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce24[..16]);
    let mut subkey = hchacha20(key, &n16);
    let mut n12 = [0u8; 12];
    n12[4..12].copy_from_slice(&nonce24[16..24]);
    let ok = aead_decrypt(&subkey, &n12, aad, ct_and_tag, out);
    zeroize(&mut subkey);
    ok
}

// ============================================================================
// Curve25519 / X25519 (RFC 7748, 5×51-bit constant-time Montgomery ladder)
// ============================================================================

const LIMB_MASK: u64 = (1u64 << 51) - 1;

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn from_bytes(b: &[u8; 32]) -> Self {
        let load8 = |off: usize| -> u64 {
            u64::from_le_bytes([
                b[off],
                b[off + 1],
                b[off + 2],
                b[off + 3],
                b[off + 4],
                b[off + 5],
                b[off + 6],
                b[off + 7],
            ])
        };
        let l0 = load8(0) & LIMB_MASK;
        let l1 = (load8(6) >> 3) & LIMB_MASK;
        let l2 = (load8(12) >> 6) & LIMB_MASK;
        let l3 = (load8(19) >> 1) & LIMB_MASK;
        let l4 = (load8(24) >> 12) & LIMB_MASK;
        Self([l0, l1, l2, l3, l4])
    }

    fn reduce(mut l: [u64; 5]) -> Self {
        let mut c = l[0] >> 51;
        l[0] &= LIMB_MASK;
        l[1] += c;
        c = l[1] >> 51;
        l[1] &= LIMB_MASK;
        l[2] += c;
        c = l[2] >> 51;
        l[2] &= LIMB_MASK;
        l[3] += c;
        c = l[3] >> 51;
        l[3] &= LIMB_MASK;
        l[4] += c;
        c = l[4] >> 51;
        l[4] &= LIMB_MASK;
        l[0] += c * 19;
        c = l[0] >> 51;
        l[0] &= LIMB_MASK;
        l[1] += c;
        Self(l)
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self::reduce([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Add 2*p before subtracting so each limb stays non-negative.
        Self::reduce([
            self.0[0] + 0x000f_ffff_ffff_ffda - rhs.0[0],
            self.0[1] + 0x000f_ffff_ffff_fffe - rhs.0[1],
            self.0[2] + 0x000f_ffff_ffff_fffe - rhs.0[2],
            self.0[3] + 0x000f_ffff_ffff_fffe - rhs.0[3],
            self.0[4] + 0x000f_ffff_ffff_fffe - rhs.0[4],
        ])
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.0.map(u128::from);
        let b = rhs.0.map(u128::from);
        let b1_19 = b[1] * 19;
        let b2_19 = b[2] * 19;
        let b3_19 = b[3] * 19;
        let b4_19 = b[4] * 19;

        let t0 = a[0] * b[0] + a[1] * b4_19 + a[2] * b3_19 + a[3] * b2_19 + a[4] * b1_19;
        let t1 = a[0] * b[1] + a[1] * b[0] + a[2] * b4_19 + a[3] * b3_19 + a[4] * b2_19;
        let t2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4_19 + a[4] * b3_19;
        let t3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4_19;
        let t4 = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];

        let mut c = t0 >> 51;
        let mut r0 = (t0 as u64) & LIMB_MASK;
        let t1 = t1 + c;
        c = t1 >> 51;
        let mut r1 = (t1 as u64) & LIMB_MASK;
        let t2 = t2 + c;
        c = t2 >> 51;
        let r2 = (t2 as u64) & LIMB_MASK;
        let t3 = t3 + c;
        c = t3 >> 51;
        let r3 = (t3 as u64) & LIMB_MASK;
        let t4 = t4 + c;
        c = t4 >> 51;
        let r4 = (t4 as u64) & LIMB_MASK;

        r0 += (c as u64) * 19;
        r1 += r0 >> 51;
        r0 &= LIMB_MASK;
        Self([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn sq(self) -> Self {
        self.mul(self)
    }

    fn pow2k(mut self, k: u32) -> Self {
        for _ in 0..k {
            self = self.sq();
        }
        self
    }

    fn mul_a24(self) -> Self {
        const A24: u128 = 121_665;
        let t0 = u128::from(self.0[0]) * A24;
        let t1 = u128::from(self.0[1]) * A24 + (t0 >> 51);
        let t2 = u128::from(self.0[2]) * A24 + (t1 >> 51);
        let t3 = u128::from(self.0[3]) * A24 + (t2 >> 51);
        let t4 = u128::from(self.0[4]) * A24 + (t3 >> 51);

        let mut r0 = (t0 as u64) & LIMB_MASK;
        let mut r1 = (t1 as u64) & LIMB_MASK;
        let r2 = (t2 as u64) & LIMB_MASK;
        let r3 = (t3 as u64) & LIMB_MASK;
        let r4 = (t4 as u64) & LIMB_MASK;
        r0 += ((t4 >> 51) as u64) * 19;
        r1 += r0 >> 51;
        r0 &= LIMB_MASK;
        Self([r0, r1, r2, r3, r4])
    }

    /// Modular inverse `self^(p-2) mod p` where `p = 2^255 - 19`.
    fn invert(self) -> Self {
        let z2 = self.sq();
        let z9 = z2.pow2k(2).mul(self);
        let z11 = z9.mul(z2);
        let z2_5_0 = z11.sq().mul(z9);
        let z2_10_0 = z2_5_0.pow2k(5).mul(z2_5_0);
        let z2_20_0 = z2_10_0.pow2k(10).mul(z2_10_0);
        let z2_40_0 = z2_20_0.pow2k(20).mul(z2_20_0);
        let z2_50_0 = z2_40_0.pow2k(10).mul(z2_10_0);
        let z2_100_0 = z2_50_0.pow2k(50).mul(z2_50_0);
        let z2_200_0 = z2_100_0.pow2k(100).mul(z2_100_0);
        let z2_250_0 = z2_200_0.pow2k(50).mul(z2_50_0);
        z2_250_0.pow2k(5).mul(z11)
    }

    fn cswap(swap: u64, a: &mut Self, b: &mut Self) {
        let mask = 0u64.wrapping_sub(swap & 1);
        for i in 0..5 {
            let x = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= x;
            b.0[i] ^= x;
        }
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut t = Self::reduce(self.0).0;
        // Full canonical reduction mod 2^255 - 19.
        let mut q = (t[0] + 19) >> 51;
        q = (t[1] + q) >> 51;
        q = (t[2] + q) >> 51;
        q = (t[3] + q) >> 51;
        q = (t[4] + q) >> 51;

        t[0] += 19 * q;
        let mut c = t[0] >> 51;
        t[0] &= LIMB_MASK;
        t[1] += c;
        c = t[1] >> 51;
        t[1] &= LIMB_MASK;
        t[2] += c;
        c = t[2] >> 51;
        t[2] &= LIMB_MASK;
        t[3] += c;
        c = t[3] >> 51;
        t[3] &= LIMB_MASK;
        t[4] += c;
        t[4] &= LIMB_MASK;

        let mut out = [0u8; 32];
        let w0 = t[0] | (t[1] << 51);
        let w1 = (t[1] >> 13) | (t[2] << 38);
        let w2 = (t[2] >> 26) | (t[3] << 25);
        let w3 = (t[3] >> 39) | (t[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }
}

/// X25519 Diffie-Hellman scalar multiplication (RFC 7748).
/// Returns `None` if the resulting shared secret is the all-zero low-order point.
pub fn x25519(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> Option<[u8; 32]> {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x_1 = Fe::from_bytes(u_bytes);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let k_t = u64::from((k[t >> 3] >> (t & 7)) & 1);
        swap ^= k_t;
        Fe::cswap(swap, &mut x_2, &mut x_3);
        Fe::cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.sq();
        let b = x_2.sub(z_2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x_3 = da.add(cb).sq();
        z_3 = x_1.mul(da.sub(cb).sq());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_a24()));
    }
    Fe::cswap(swap, &mut x_2, &mut x_3);
    Fe::cswap(swap, &mut z_2, &mut z_3);

    let out = x_2.mul(z_2.invert()).to_bytes();
    zeroize(&mut k);
    if is_zero_key(&out) { None } else { Some(out) }
}

/// Derive an X25519 public key from a 32-byte private key (`basepoint = 9`).
pub fn x25519_base(private_key: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(private_key, &base).unwrap_or([0u8; 32])
}

/// Encode `(tv_sec, tv_nsec)` as a 12-byte big-endian TAI64N timestamp.
pub fn encode_tai64n(sec: i64, nsec: i64) -> [u8; 12] {
    // TAI64 epoch offset = 2^62 + 10 leap seconds (matching Linux WireGuard).
    let tai_sec = (sec as u64).wrapping_add(0x4000_0000_0000_000a);
    let tai_nsec = (nsec as u32) & 0x3fff_ffff;
    let mut out = [0u8; 12];
    out[0..8].copy_from_slice(&tai_sec.to_be_bytes());
    out[8..12].copy_from_slice(&tai_nsec.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        let b = s.as_bytes();
        for i in 0..N {
            let hi = (b[i * 2] as char).to_digit(16).unwrap() as u8;
            let lo = (b[i * 2 + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[test]
    fn rfc7693_blake2s_256_abc() {
        let got = blake2s_256(b"abc");
        let want: [u8; 32] =
            hex_to_bytes("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
        assert_eq!(got, want);
    }

    #[test]
    fn rfc7748_x25519_alice_bob_and_iterated() {
        let alice_priv: [u8; 32] =
            hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub_want: [u8; 32] =
            hex_to_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_priv: [u8; 32] =
            hex_to_bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub_want: [u8; 32] =
            hex_to_bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_want: [u8; 32] =
            hex_to_bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        let alice_pub = x25519_base(&alice_priv);
        let bob_pub = x25519_base(&bob_priv);
        assert_eq!(alice_pub, alice_pub_want);
        assert_eq!(bob_pub, bob_pub_want);
        assert_eq!(x25519(&alice_priv, &bob_pub), Some(shared_want));
        assert_eq!(x25519(&bob_priv, &alice_pub), Some(shared_want));

        // RFC 7748 §5.2 1000-iteration test vector.
        let mut k = [0u8; 32];
        k[0] = 9;
        let mut u = k;
        for _ in 0..1000 {
            let next = x25519(&k, &u).unwrap();
            u = k;
            k = next;
        }
        let want_1000: [u8; 32] =
            hex_to_bytes("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
        assert_eq!(k, want_1000);
    }

    #[test]
    fn rfc8439_chacha20_poly1305_aead_vector() {
        let key: [u8; 32] =
            hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce: [u8; 12] = hex_to_bytes("070000004041424344454647");
        let aad: [u8; 12] = hex_to_bytes("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut out = [0u8; 114 + 16];
        aead_encrypt(&key, &nonce, &aad, pt, &mut out);

        let want_ct: [u8; 114] = hex_to_bytes(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        );
        let want_tag: [u8; 16] = hex_to_bytes("1ae10b594f09e26a7e902ecbd0600691");
        assert_eq!(&out[..114], &want_ct);
        assert_eq!(&out[114..], &want_tag);

        let mut dec = [0u8; 114];
        assert!(aead_decrypt(&key, &nonce, &aad, &out, &mut dec));
        assert_eq!(&dec, pt);

        // Tampered tag must fail authentication.
        out[129] ^= 1;
        assert!(!aead_decrypt(&key, &nonce, &aad, &out, &mut dec));
    }

    #[test]
    fn xchacha20_poly1305_roundtrip() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 24];
        let aad = b"wireguard-cookie";
        let pt = [0xab; 16];
        let mut ct = [0u8; 32];
        xaead_encrypt(&key, &nonce, aad, &pt, &mut ct);
        let mut dec = [0u8; 16];
        assert!(xaead_decrypt(&key, &nonce, aad, &ct, &mut dec));
        assert_eq!(dec, pt);
    }
}
