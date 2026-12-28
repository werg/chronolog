//! Reads values in canonical CBOR without building them: what an item is, where it ends, and whether a plain value is written the one way there is.
//!
//! It is the kernel's encoding (packages/canonical/src/cbor.ts) but for numbers that are no safe whole ones: those are CBOR doubles, eight bytes,
//! where the kernel writes their shortest text. The bytes say the same and need no printing of numbers, which every host must do alike.

use crate::{Error, Result};
use alloc::vec::Vec;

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
    // A double's bytes are no size
    if major == 7 && size == 8 {
        return Ok((major, n, 9));
    }
    if n < least { Err(BAD) } else { Ok((major, n, 1 + size)) }
}

/// Where the plain value at `at` ends: null, a boolean, a number, a text or a byte string in its one form, but for what the text's bytes say.
pub fn end(b: &[u8], at: usize) -> Result<usize> {
    let (major, n, size) = head(b, at)?;
    let from = at + size;
    match major {
        0 | 1 => Ok(from),
        2 | 3 => usize::try_from(n).ok().and_then(|n| from.checked_add(n)).filter(|to| *to <= b.len()).ok_or(BAD),
        // A whole number of more than 64 bits
        6 if matches!(n, 2 | 3) => match head(b, from)? {
            (2, 9..=1024, s) if b.get(from + s).is_some_and(|b| *b != 0) => end(b, from),
            _ => Err(BAD),
        },
        7 if if size == 9 { number(f64::from_bits(n)) } else { (20..=22).contains(&n) } => Ok(from),
        _ => Err(BAD),
    }
}

/// Whether `item` is one plain value and nothing more.
pub fn plain(item: &[u8]) -> bool {
    let text = || matches!(head(item, 0), Ok((3, _, size)) if core::str::from_utf8(&item[size..]).is_err());
    end(item, 0) == Ok(item.len()) && !text()
}

/// Whether `item` is a whole number that isn't below zero.
pub fn amount(item: &[u8]) -> bool {
    matches!(head(item, 0), Ok((0, ..) | (6, 2, _))) && plain(item)
}

/// Whether `f` is written as a double: finite, and nothing JavaScript calls a safe integer, which is a whole number here.
fn number(f: f64) -> bool {
    f.is_finite() && !(f.abs() <= 9_007_199_254_740_991.0 && f == (f as i64) as f64)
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

/// Before the key of an amount and of a map of amounts, in what the tree gives out. Nobody can write a value with such keys: amounts are written one by one.
pub const AMOUNT_TAG: u8 = 0xc8;
pub const AMOUNTS_TAG: u8 = 0xc9;
/// The end of the map's key at `at`, of an amount too, and the step that it is.
pub fn any_key(b: &[u8], at: usize) -> Result<(usize, Vec<u8>)> {
    let kind = match b.get(at) {
        Some(&AMOUNT_TAG) => crate::layout::AMOUNT,
        Some(&AMOUNTS_TAG) => crate::layout::AMOUNTS,
        _ => {
            let to = end(b, at)?;
            return Ok((to, key_step(&b[at..to])?));
        }
    };
    let to = end(b, at + 1)?;
    Ok((to, [&[kind], &key_step(&b[at + 1..to])?[..]].concat()))
}

/// Whether `b` is one value, plain or with others inside, and nothing more, in the one form there is; `below` is how many steps may go into it.
pub fn whole(b: &[u8], below: usize) -> Result<()> {
    alone(b, below, false)
}
/// The same for what the tree gave out, which may have keys of amounts.
pub fn given(b: &[u8], below: usize) -> Result<()> {
    alone(b, below, true)
}
fn alone(b: &[u8], below: usize, amounts: bool) -> Result<()> {
    if item(b, 0, below, amounts)? == b.len() { Ok(()) } else { Err(Error::Value("something follows its end")) }
}
fn item(b: &[u8], at: usize, below: usize, amounts: bool) -> Result<usize> {
    let (major, n, size) = head(b, at)?;
    let mut to = at + size;
    if !matches!(major, 4 | 5) {
        to = end(b, at)?;
        return if plain(&b[at..to]) { Ok(to) } else { Err(BAD) };
    }
    if n > 0 && below == 0 {
        return Err(Error::Value("nested too deep"));
    }
    let mut last: &[u8] = &[];
    for _ in 0..n {
        if major == 5 {
            let from = to;
            to = if amounts { any_key(b, from)?.0 } else { end(b, from)? };
            let key = &b[from..to];
            if (last.len(), last) >= (key.len(), key) {
                return Err(Error::Value("the keys of a map are not in order"));
            }
            if !amounts {
                key_step(key)?;
            }
            last = key;
        }
        to = item(b, to, below - 1, amounts)?;
    }
    Ok(to)
}
