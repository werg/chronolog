//! The canonical CBOR of content nodes (`assertCanonicalCbor`), as far as packages, trees and blobs use it: numbers up to
//! 2^53 - 1, text, lists, maps with text keys, true, false and null. Everything else is refused, and whatever is read here is
//! what the runtime reads too. The whole document is checked once, and then only looked through.

use alloc::vec::Vec;

/// The runtime reads 64 levels, and a tool's schema has at most 32.
const MAX_DEPTH: u32 = 30;
const MAX_ITEMS: u64 = 100_000;
const MAX_TEXT: u64 = 4 << 20;
const MAX_BYTES: usize = 16 << 20;

pub struct Doc<'a>(&'a [u8]);

#[derive(Clone, Copy)]
pub struct Value<'a> {
    of: &'a [u8],
    at: usize,
}

/// A value's kind, its number, and where its content begins. The document is checked before anybody but `check` asks.
fn head(b: &[u8], at: usize) -> Option<(u8, u64, usize)> {
    let first = *b.get(at)?;
    let (major, small) = (first >> 5, first & 31);
    let long = match small {
        0..=23 => return Some((major, u64::from(small), at + 1)),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return None,
    };
    let n = b.get(at + 1..at + 1 + long)?.iter().fold(0u64, |n, x| n << 8 | u64::from(*x));
    let least = match long {
        1 => 24,
        2 => 1 << 8,
        4 => 1 << 16,
        _ => 1u64 << 32,
    };
    (n >= least && major != 7).then_some((major, n, at + 1 + long))
}

/// Where the value at `at` ends, when it is one of those above in its only form.
fn check(b: &[u8], at: usize, depth: u32) -> Option<usize> {
    let (major, n, from) = head(b, at)?;
    match major {
        // From -(2^53 - 1) to 2^53 - 1
        0 | 1 => (n < (1 << 53) - u64::from(major)).then_some(from),
        3 => {
            let text = b.get(from..from.checked_add(usize::try_from(n).ok()?)?)?;
            // A leading byte order mark is lost where the runtime decodes text
            (n <= MAX_TEXT && core::str::from_utf8(text).is_ok() && !text.starts_with(b"\xef\xbb\xbf")).then_some(from + text.len())
        }
        4 | 5 if depth < MAX_DEPTH && n <= MAX_ITEMS => {
            let mut at = from;
            let mut last: Option<&[u8]> = None;
            for _ in 0..n {
                if major == 5 {
                    if *b.get(at)? >> 5 != 3 {
                        return None;
                    }
                    let end = check(b, at, depth + 1)?;
                    let key = &b[at..end];
                    // Shorter keys first, then by their bytes, each once
                    if last.is_some_and(|last| (last.len(), last) >= (key.len(), key)) {
                        return None;
                    }
                    last = Some(key);
                    at = end;
                }
                at = check(b, at, depth + 1)?;
            }
            Some(at)
        }
        7 => (20..=22).contains(&n).then_some(from),
        _ => None,
    }
}

impl<'a> Doc<'a> {
    pub fn of(bytes: &'a [u8]) -> Option<Doc<'a>> {
        (bytes.len() <= MAX_BYTES && check(bytes, 0, 0)? == bytes.len()).then_some(Doc(bytes))
    }
    pub fn root(&self) -> Value<'a> {
        Value { of: self.0, at: 0 }
    }
}

impl<'a> Value<'a> {
    fn head(&self) -> (u8, u64, usize) {
        head(self.of, self.at).expect("a checked document")
    }
    /// The bytes from which the value stands on.
    pub fn at(&self) -> usize {
        self.at
    }
    /// The value after this one.
    fn next(&self) -> Value<'a> {
        let (major, n, mut at) = self.head();
        match major {
            3 => at += crate::fit(n),
            4 | 5 => {
                for _ in 0..n * (u64::from(major) - 3) {
                    at = Value { of: self.of, at }.next().at;
                }
            }
            _ => {}
        }
        Value { of: self.of, at }
    }
    pub fn bytes(&self) -> usize {
        self.next().at - self.at
    }
    pub fn uint(&self) -> Option<u64> {
        let (major, n, _) = self.head();
        (major == 0).then_some(n)
    }
    pub fn text(&self) -> Option<&'a str> {
        let (major, n, at) = self.head();
        (major == 3).then(|| core::str::from_utf8(&self.of[at..at + crate::fit(n)]).expect("a checked document"))
    }
    pub fn array(&self) -> Option<impl Iterator<Item = Value<'a>>> {
        let (major, n, at) = self.head();
        (major == 4).then(|| walk(self.of, at, n))
    }
    pub fn map(&self) -> Option<Map<'a>> {
        let (major, n, at) = self.head();
        (major == 5).then_some(Map { of: self.of, at, n })
    }
    /// Whether some map in it has the one key `$f`: the runtime reads that as a number with a fraction.
    pub fn has_fraction(&self) -> bool {
        if let Some(map) = self.map() {
            return map.n == 1 && map.entries().any(|(k, _)| k.text() == Some("$f")) || map.entries().any(|(_, v)| v.has_fraction());
        }
        self.array().is_some_and(|mut items| items.any(|v| v.has_fraction()))
    }
}

fn walk(of: &[u8], at: usize, n: u64) -> impl Iterator<Item = Value<'_>> {
    let mut next = Value { of, at };
    (0..n).map(move |_| {
        let here = next;
        next = here.next();
        here
    })
}

#[derive(Clone, Copy)]
pub struct Map<'a> {
    of: &'a [u8],
    at: usize,
    n: u64,
}

impl<'a> Map<'a> {
    pub fn len(&self) -> usize {
        crate::fit(self.n)
    }
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
    pub fn entries(&self) -> impl Iterator<Item = (Value<'a>, Value<'a>)> {
        let mut all = walk(self.of, self.at, self.n * 2);
        core::iter::from_fn(move || Some((all.next()?, all.next()?)))
    }
    /// The values of `names`, when the map has no other keys.
    pub fn fields<const N: usize>(&self, names: [&str; N]) -> Option<[Option<Value<'a>>; N]> {
        let mut out = [None; N];
        for (key, value) in self.entries() {
            let key = key.text()?;
            out[names.iter().position(|name| *name == key)?] = Some(value);
        }
        Some(out)
    }
    /// Its texts by their keys, when it has nothing else.
    pub fn texts(&self) -> Option<Vec<(&'a str, &'a str)>> {
        self.entries().map(|(k, v)| Some((k.text()?, v.text()?))).collect()
    }
}
