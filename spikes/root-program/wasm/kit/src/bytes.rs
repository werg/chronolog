//! The fixed binary form: little-endian numbers of 1, 2, 4 and 8 bytes, and bytes whose length stands before them. Reading past the end stops the program.
use crate::hash::Words;

#[derive(Clone, Copy)]
pub struct Reader<'a> {
    pub rest: &'a [u8],
}
impl<'a> Reader<'a> {
    pub fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }
    #[inline]
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.rest.split_at(n);
        self.rest = b;
        a
    }
    #[inline]
    pub fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    #[inline]
    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.take(2).try_into().unwrap())
    }
    #[inline]
    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }
    #[inline]
    pub fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take(8).try_into().unwrap())
    }
    #[inline]
    pub fn i64(&mut self) -> i64 {
        self.u64() as i64
    }
    #[inline]
    pub fn digest(&mut self) -> Words {
        words(self.take(32))
    }
    /// Bytes with their length (one byte) before them: a name.
    #[inline]
    pub fn name(&mut self) -> &'a [u8] {
        let n = self.u8() as usize;
        self.take(n)
    }
}
#[inline]
pub fn words(b: &[u8]) -> Words {
    core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}

pub struct Writer<'a> {
    pub to: &'a mut [u8],
    pub at: usize,
}
impl<'a> Writer<'a> {
    pub fn new(to: &'a mut [u8]) -> Self {
        Self { to, at: 0 }
    }
    #[inline]
    pub fn put(&mut self, b: &[u8]) -> &mut Self {
        self.to[self.at..self.at + b.len()].copy_from_slice(b);
        self.at += b.len();
        self
    }
    #[inline]
    pub fn digest(&mut self, d: &Words) -> &mut Self {
        for w in d {
            self.put(&w.to_le_bytes());
        }
        self
    }
}
