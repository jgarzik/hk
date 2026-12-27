//! Fixed-size FIFO of `Copy` elements (Linux lib/kfifo.c,
//! include/linux/kfifo.h): `N`, a power of two, elements inline, no
//! allocation. The caller locks it (Linux kfifo_in_locked /
//! kfifo_out_locked take the lock around the plain calls).

/// A ring of `N` elements; `in_` and `out` count elements ever added
/// and removed, wrapping, so `in_ - out` is the length (Linux struct
/// __kfifo)
pub struct Kfifo<T: Copy, const N: usize> {
    in_: usize,
    out: usize,
    data: [T; N],
}

impl<T: Copy, const N: usize> Kfifo<T, N> {
    const MASK: usize = {
        assert!(N.is_power_of_two());
        N - 1
    };

    /// An empty FIFO; `fill` is what its unused slots hold, never read
    /// back
    pub const fn new(fill: T) -> Self {
        Self {
            in_: 0,
            out: 0,
            data: [fill; N],
        }
    }

    /// Elements queued (Linux kfifo_len)
    pub fn len(&self) -> usize {
        self.in_.wrapping_sub(self.out)
    }

    /// Nothing queued (Linux kfifo_is_empty)
    pub fn is_empty(&self) -> bool {
        self.in_ == self.out
    }

    /// No room left (Linux kfifo_is_full)
    pub fn is_full(&self) -> bool {
        self.len() == N
    }

    /// Queue as much of `buf` as fits; the rest is dropped (Linux
    /// kfifo_in). Returns the elements queued
    pub fn push(&mut self, buf: &[T]) -> usize {
        let n = buf.len().min(N - self.len());
        let off = self.in_ & Self::MASK;
        let first = n.min(N - off);
        self.data[off..off + first].copy_from_slice(&buf[..first]);
        self.data[..n - first].copy_from_slice(&buf[first..n]);
        self.in_ = self.in_.wrapping_add(n);
        n
    }

    /// Take up to `buf.len()` elements into `buf` (Linux kfifo_out).
    /// Returns the elements taken
    pub fn pop(&mut self, buf: &mut [T]) -> usize {
        let n = buf.len().min(self.len());
        let off = self.out & Self::MASK;
        let first = n.min(N - off);
        buf[..first].copy_from_slice(&self.data[off..off + first]);
        buf[first..n].copy_from_slice(&self.data[..n - first]);
        self.out = self.out.wrapping_add(n);
        n
    }

    /// Queue one element; false, and nothing queued, if full (Linux
    /// kfifo_put)
    pub fn put(&mut self, v: T) -> bool {
        self.push(&[v]) == 1
    }

    /// Take the oldest element (Linux kfifo_get)
    pub fn get(&mut self) -> Option<T> {
        let v = self.iter().next()?;
        self.out = self.out.wrapping_add(1);
        Some(v)
    }

    /// Drop the oldest element, if there is one (Linux kfifo_skip)
    pub fn skip(&mut self) {
        if !self.is_empty() {
            self.out = self.out.wrapping_add(1);
        }
    }

    /// The queued elements, oldest first, left in place (Linux
    /// kfifo_out_peek)
    pub fn iter(&self) -> impl Iterator<Item = T> + '_ {
        (0..self.len()).map(|i| self.data[self.out.wrapping_add(i) & Self::MASK])
    }

    /// Drop everything queued (Linux kfifo_reset_out)
    pub fn reset(&mut self) {
        self.out = self.in_;
    }
}

#[cfg(test)]
mod tests {
    use super::Kfifo;
    use alloc::vec::Vec;

    #[test]
    fn overflow_drops_the_tail() {
        let mut f = Kfifo::<u8, 8>::new(0);
        assert_eq!(f.push(b"0123456789"), 8);
        assert_eq!(f.len(), 8);
        assert!(f.is_full());
        assert_eq!(f.push(b"x"), 0);
        assert!(!f.put(b'x'));
        let mut b = [0u8; 16];
        assert_eq!(f.pop(&mut b), 8);
        assert_eq!(&b[..8], b"01234567");
        assert!(f.is_empty());
    }

    #[test]
    fn wraps_around() {
        let mut f = Kfifo::<u8, 8>::new(0);
        let mut b = [0u8; 8];
        assert_eq!(f.push(b"abcdef"), 6);
        assert_eq!(f.pop(&mut b[..4]), 4);
        assert_eq!(f.push(b"ghijk"), 5);
        assert_eq!(f.len(), 7);
        assert_eq!(f.pop(&mut b), 7);
        assert_eq!(&b[..7], b"efghijk");
        f.push(b"zz");
        f.reset();
        assert!(f.is_empty());
    }

    /// Elements wider than a byte, one at a time
    #[test]
    fn single_elements() {
        let mut f = Kfifo::<(u16, i32), 4>::new((0, 0));
        assert_eq!(f.get(), None);
        for i in 0..4 {
            assert!(f.put((i, -i32::from(i))));
        }
        assert!(!f.put((9, 9)));
        assert_eq!(f.get(), Some((0, 0)));
        assert!(f.put((4, -4)));
        let all: Vec<_> = f.iter().collect();
        assert_eq!(all, [(1, -1), (2, -2), (3, -3), (4, -4)]);
        // Peeking took nothing
        assert_eq!(f.len(), 4);
        f.skip();
        assert_eq!(f.get(), Some((2, -2)));
        assert_eq!(f.len(), 2);
    }

    #[test]
    fn skip_of_empty_is_nothing() {
        let mut f = Kfifo::<u32, 2>::new(0);
        f.skip();
        assert!(f.is_empty());
        assert!(f.put(7));
        assert_eq!(f.get(), Some(7));
        assert_eq!(f.iter().count(), 0);
    }

    /// The counters wrap with the machine word and the length stays
    /// right
    #[test]
    fn counters_wrap() {
        let mut f = Kfifo::<u8, 4>::new(0);
        f.in_ = usize::MAX - 1;
        f.out = usize::MAX - 1;
        assert_eq!(f.push(b"abc"), 3);
        assert_eq!(f.len(), 3);
        assert_eq!(f.iter().collect::<Vec<_>>(), b"abc");
        assert_eq!(f.get(), Some(b'a'));
        assert_eq!(f.push(b"de"), 2);
        let mut b = [0u8; 4];
        assert_eq!(f.pop(&mut b), 4);
        assert_eq!(&b, b"bcde");
    }
}
