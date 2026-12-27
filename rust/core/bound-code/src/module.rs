//! What a module's bytes say of it. The runtime refuses a module that is not valid, so what is read here is what runs.
use crate::cas::{blob_dag_hash, hex};
use alloc::{format, string::String, vec::Vec};

pub struct Module<'a> {
    pub imports: Vec<(&'a str, &'a str)>,
    /// The most pages that all its memories can have together. None: one has no limit.
    pub most_pages: Option<u64>,
}

/// `cas:sha256-…` of a module, by which a program names it.
pub fn reference(code: &[u8]) -> String {
    format!("cas:sha256-{}", hex(&blob_dag_hash(code)))
}

/// The hash that such a name has.
pub fn hash_of(name: &str) -> Option<[u8; 32]> {
    let digits = name.strip_prefix("cas:sha256-").filter(|d| d.len() == 64)?.as_bytes();
    let digit = |b: u8| (b.is_ascii_digit() || (b'a'..=b'f').contains(&b)).then(|| char::from(b).to_digit(16)).flatten().map(|d| d as u8);
    let mut out = [0; 32];
    for (byte, pair) in out.iter_mut().zip(digits.chunks(2)) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (now, rest) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = rest;
        Some(now)
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    /// An unsigned LEB128 number, of 64 bits at most.
    fn number(&mut self) -> Option<u64> {
        let mut n = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.byte()?;
            let part = u64::from(b & 0x7f);
            if shift == 63 && part > 1 {
                return None;
            }
            n |= part << shift;
            if b & 0x80 == 0 {
                return Some(n);
            }
        }
        None
    }
    fn name(&mut self) -> Option<&'a str> {
        let n = usize::try_from(self.number()?).ok()?;
        core::str::from_utf8(self.take(n)?).ok()
    }
    /// The limits of a table or memory: the most it can have, if it has a limit.
    fn limits(&mut self) -> Option<Option<u64>> {
        let flags = self.byte()?;
        if flags > 7 {
            return None;
        }
        self.number()?;
        Some(if flags & 1 == 1 { Some(self.number()?) } else { None })
    }
}

/// None: no module, or one with something in its imports or memories that nothing here knows.
pub fn read(code: &[u8]) -> Option<Module<'_>> {
    let mut all = Reader(code);
    if all.take(8)? != b"\0asm\x01\0\0\0" {
        return None;
    }
    let (mut imports, mut pages) = (Vec::new(), Some(0u64));
    let mut memory = |most: Option<u64>| pages = pages.zip(most).and_then(|(a, b)| a.checked_add(b));
    let mut seen = 0u16;
    while !all.0.is_empty() {
        let id = all.byte()?;
        let size = usize::try_from(all.number()?).ok()?;
        let mut section = Reader(all.take(size)?);
        if id > 13 || (id != 0 && seen & (1 << id) != 0) {
            return None;
        }
        seen |= 1 << id;
        match id {
            2 => {
                for _ in 0..section.number()? {
                    imports.push((section.name()?, section.name()?));
                    match section.byte()? {
                        0 => {
                            section.number()?;
                        }
                        2 => memory(section.limits()?),
                        // A table's element and a global's type may take more than a byte: a module that gets one from its host says nothing here
                        _ => return None,
                    }
                }
            }
            5 => {
                for _ in 0..section.number()? {
                    memory(section.limits()?);
                }
            }
            _ => continue,
        }
        if !section.0.is_empty() {
            return None;
        }
    }
    Some(Module { imports, most_pages: pages })
}
