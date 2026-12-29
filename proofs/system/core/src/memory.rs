//! A program's linear memory as the host reaches it: in this engine's own address space, or behind an interface, where
//! the program runs as a module of its own (`docs/JOB_ENGINE.md`).

use alloc::borrow::Cow;
use alloc::vec;

/// A memory that is not in this engine's address space.
pub trait Far {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// `at..at + into.len()` is inside of the memory.
    fn read(&self, at: usize, into: &mut [u8]);
    /// `at..at + from.len()` is inside of the memory.
    fn write(&mut self, at: usize, from: &[u8]);
}

/// Every access is checked: `None` or `false` where not all of it is inside.
pub enum Mem<'a> {
    Here(&'a mut [u8]),
    Far(&'a mut dyn Far),
}

impl Mem<'_> {
    pub fn len(&self) -> usize {
        match self {
            Mem::Here(bytes) => bytes.len(),
            Mem::Far(far) => far.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn holds(&self, at: usize, length: usize) -> bool {
        at.checked_add(length).is_some_and(|end| end <= self.len())
    }

    pub fn bytes(&self, at: usize, length: usize) -> Option<Cow<'_, [u8]>> {
        if !self.holds(at, length) {
            return None;
        }
        Some(match self {
            Mem::Here(bytes) => Cow::Borrowed(&bytes[at..at + length]),
            Mem::Far(far) => {
                let mut out = vec![0; length];
                far.read(at, &mut out);
                Cow::Owned(out)
            }
        })
    }

    pub fn put(&mut self, at: usize, from: &[u8]) -> bool {
        if !self.holds(at, from.len()) {
            return false;
        }
        match self {
            Mem::Here(bytes) => bytes[at..at + from.len()].copy_from_slice(from),
            Mem::Far(far) => far.write(at, from),
        }
        true
    }

    /// Has `write` make the bytes of `at..at + length`. It is given what is there now.
    pub fn change<R>(&mut self, at: usize, length: usize, write: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
        if !self.holds(at, length) {
            return None;
        }
        Some(match self {
            Mem::Here(bytes) => write(&mut bytes[at..at + length]),
            Mem::Far(far) => {
                let mut there = vec![0; length];
                far.read(at, &mut there);
                let result = write(&mut there);
                far.write(at, &there);
                result
            }
        })
    }

    pub fn zero(&mut self, at: usize, length: usize) -> bool {
        self.change(at, length, |bytes| bytes.fill(0)).is_some()
    }
}
