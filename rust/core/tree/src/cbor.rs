//! Reads the kernel's canonical CBOR (packages/canonical/src/cbor.ts, packages/kernel/src/cbor-helper.ts) without building values:
//! what an item is, where it ends, and whether a plain value is written the one way there is.

use crate::{Error, Result};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

/// As the kernel's decoder.
pub const MAX_NESTING: u32 = 64;

const BAD: Error = Error::Value("not in canonical form");

/// `(major, argument, size)` of the head at `at`. An argument written longer than it must be is refused.
pub fn head(b: &[u8], at: usize) -> Result<(u8, u64, usize)> {
    let first = *b.get(at).ok_or(BAD)?;
    let (major, short) = (first >> 5, first & 31);
    if short < 24 {
        return Ok((major, short as u64, 1));
    }
    if short > 27 {
        return Err(BAD);
    }
    let size = 1usize << (short - 24);
    let bytes = b.get(at + 1..at + 1 + size).ok_or(BAD)?;
    let n = bytes.iter().fold(0u64, |n, b| n << 8 | *b as u64);
    let least = [24, 1 << 8, 1 << 16, 1 << 32][short as usize - 24];
    if n < least { Err(BAD) } else { Ok((major, n, 1 + size)) }
}

/// Where the item at `at` ends.
pub fn end(b: &[u8], at: usize, nesting: u32) -> Result<usize> {
    let (major, n, size) = head(b, at)?;
    let mut to = at + size;
    match major {
        0 | 1 => {}
        7 => return if (20..=22).contains(&n) { Ok(to) } else { Err(BAD) },
        2 | 3 => {
            to = usize::try_from(n).ok().and_then(|n| to.checked_add(n)).filter(|to| *to <= b.len()).ok_or(BAD)?;
        }
        _ => {
            if nesting == 0 {
                return Err(Error::Value("nested too deep"));
            }
            let items = match major {
                4 => n,
                5 => n.checked_mul(2).ok_or(BAD)?,
                _ => 1,
            };
            for _ in 0..items {
                to = end(b, to, nesting - 1)?;
            }
        }
    }
    Ok(to)
}

/// The text of a one-entry map `{ "$f64": text }`, which is how a number that is no whole one is written.
pub fn f64_text(item: &[u8]) -> Option<&str> {
    let rest = item.strip_prefix(b"\xa1\x64$f64")?;
    let (major, _, size) = head(rest, 0).ok()?;
    if major == 3 { core::str::from_utf8(&rest[size..]).ok() } else { None }
}

/// Whether `item`, a whole item, is a plain value in its one form: null, a boolean, a number, a text or a byte string.
pub fn plain(item: &[u8]) -> bool {
    let Ok((major, n, size)) = head(item, 0) else { return false };
    if end(item, 0, MAX_NESTING) != Ok(item.len()) {
        return false;
    }
    match major {
        0 | 1 | 2 | 7 => true,
        3 => core::str::from_utf8(&item[size..]).is_ok(),
        // A whole number of more than 64 bits
        6 => {
            let bytes = &item[size..];
            matches!(n, 2 | 3) && matches!(head(bytes, 0), Ok((2, 9..=1024, s)) if bytes[s] != 0)
        }
        5 => f64_text(item).is_some_and(|t| t.parse::<f64>().is_ok_and(|f| f.is_finite() && !whole(f) && written(f) == t)),
        _ => false,
    }
}

/// Whether JavaScript calls it a safe integer, which is written as a whole number.
fn whole(f: f64) -> bool {
    f.abs() <= 9_007_199_254_740_991.0 && f == (f as i64) as f64
}

/// `String(f)` of JavaScript: the shortest digits, laid out by the place of the point.
fn written(f: f64) -> String {
    let mut short = String::new();
    let _ = write!(short, "{:e}", f.abs());
    let (digits, exponent) = short.split_once('e').unwrap_or((&short, "0"));
    let digits: Vec<char> = digits.chars().filter(|c| *c != '.').collect();
    let point = exponent.parse::<i32>().unwrap_or(0) + 1;
    let count = digits.len() as i32;
    let mut out = String::from(if f < 0.0 { "-" } else { "" });
    let mut put = |some: &[char], zeros: i32| {
        out.extend(some);
        (0..zeros).for_each(|_| out.push('0'));
    };
    if (1..=21).contains(&point) {
        if count <= point {
            put(&digits, point - count);
        } else {
            put(&digits[..point as usize], 0);
            put(&['.'], 0);
            put(&digits[point as usize..], 0);
        }
    } else if (-5..=0).contains(&point) {
        put(&['0', '.'], -point);
        put(&digits, 0);
    } else {
        put(&digits[..1], 0);
        if count > 1 {
            put(&['.'], 0);
            put(&digits[1..], 0);
        }
        let _ = write!(out, "e{}{}", if point > 0 { '+' } else { '-' }, (point - 1).abs());
    }
    out
}

/// A map's key as a step of a path (layout::step_ok).
pub fn key_step(item: &[u8]) -> Result<Vec<u8>> {
    let (major, n, size) = head(item, 0)?;
    match major {
        3 if core::str::from_utf8(&item[size..]).is_ok() => Ok([&[1], &item[size..]].concat()),
        2 => Ok([&[2], &item[size..]].concat()),
        0 if n <= i64::MAX as u64 => Ok(crate::layout::number(n as i64)),
        1 if n <= i64::MAX as u64 => Ok(crate::layout::number(-1 - n as i64)),
        _ => Err(Error::Value("a key is text, bytes or a whole number of 64 bits")),
    }
}

/// The members of a map as `(key, value)` slices. Keys must rise in the canonical order (shorter first, then by bytes).
pub struct Members<'a> {
    b: &'a [u8],
    at: usize,
    left: u64,
    last: &'a [u8],
}

impl<'a> Members<'a> {
    pub fn new(item: &'a [u8]) -> Result<Self> {
        let (_, left, at) = head(item, 0)?;
        Ok(Self { b: item, at, left, last: &[] })
    }
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<(&'a [u8], &'a [u8])>> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        let mid = end(self.b, self.at, 1)?;
        let to = end(self.b, mid, MAX_NESTING)?;
        let key = &self.b[self.at..mid];
        if order(self.last, key) != core::cmp::Ordering::Less {
            return Err(BAD);
        }
        self.last = key;
        self.at = to;
        Ok(Some((key, &self.b[mid..to])))
    }
}

pub fn order(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}
