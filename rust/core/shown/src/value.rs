//! Reads the kernel's canonical CBOR. Each value keeps its bytes, since hashes go over them.

use alloc::{string::String, vec::Vec};
use chronolog_tree::cbor::head;

/// The highest whole number that JavaScript counts to.
const MAX_SAFE: u64 = (1 << 53) - 1;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug)]
pub struct Item<'a> {
    pub raw: &'a [u8],
    pub value: Value<'a>,
}
#[derive(Clone, Debug)]
pub enum Value<'a> {
    Null,
    Bool(bool),
    Number(u64),
    /// Below zero: only paths may have one, and they go by its bytes.
    Below,
    Bytes(&'a [u8]),
    Text(&'a str),
    List(Vec<Item<'a>>),
    Map(Vec<(&'a str, Item<'a>)>),
}

/// The one value that `bytes` are, or none: they aren't written the one way there is. Keys of maps are text. Nothing that is read here has a number that is no whole one.
pub fn read(bytes: &[u8]) -> Option<Item<'_>> {
    let (item, to) = item(bytes, 0, 0)?;
    (to == bytes.len()).then_some(item)
}

fn item(b: &[u8], at: usize, depth: usize) -> Option<(Item<'_>, usize)> {
    let (major, n, size) = head(b, at).ok()?;
    let from = at + size;
    if depth > MAX_DEPTH {
        return None;
    }
    let part = || b.get(from..from.checked_add(usize::try_from(n).ok()?)?);
    let mut to = from;
    let value = match major {
        0 => Value::Number(n),
        1 => Value::Below,
        2 => {
            to += part()?.len();
            Value::Bytes(part()?)
        }
        3 => {
            to += part()?.len();
            Value::Text(core::str::from_utf8(part()?).ok()?)
        }
        4 => {
            let mut all = Vec::new();
            for _ in 0..n {
                let (one, end) = item(b, to, depth + 1)?;
                all.push(one);
                to = end;
            }
            Value::List(all)
        }
        5 => {
            let mut all: Vec<(&str, Item)> = Vec::new();
            let mut last: &[u8] = &[];
            for _ in 0..n {
                let (key, end) = item(b, to, depth + 1)?;
                // The shorter key first, then by its bytes, and each once
                if (last.len(), last) >= (key.raw.len(), key.raw) {
                    return None;
                }
                last = key.raw;
                let Value::Text(name) = key.value else {
                    return None;
                };
                let (one, end) = item(b, end, depth + 1)?;
                all.push((name, one));
                to = end;
            }
            Value::Map(all)
        }
        7 if size == 1 => match n {
            20 => Value::Bool(false),
            21 => Value::Bool(true),
            22 => Value::Null,
            _ => return None,
        },
        _ => return None,
    };
    Some((
        Item {
            raw: &b[at..to],
            value,
        },
        to,
    ))
}

impl<'a> Item<'a> {
    pub fn list(&self) -> Option<&[Item<'a>]> {
        if let Value::List(all) = &self.value {
            Some(all)
        } else {
            None
        }
    }
    /// A list of exactly so many.
    pub fn items<const N: usize>(&self) -> Option<&[Item<'a>; N]> {
        self.list()?.try_into().ok()
    }
    pub fn map(&self) -> Option<&[(&'a str, Item<'a>)]> {
        if let Value::Map(all) = &self.value {
            Some(all)
        } else {
            None
        }
    }
    /// The fields of a map that has exactly these.
    pub fn fields<const N: usize>(&self, names: [&str; N]) -> Option<[&Item<'a>; N]> {
        let all = self.map()?;
        let found = names.map(|name| {
            all.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value)
        });
        if all.len() != N || found.iter().any(Option::is_none) {
            return None;
        }
        Some(found.map(Option::unwrap))
    }
    pub fn is_null(&self) -> bool {
        matches!(self.value, Value::Null)
    }
    /// Null, or what `read` makes of it.
    pub fn or_null<T>(&self, read: impl FnOnce(&Self) -> Option<T>) -> Option<Option<T>> {
        if self.is_null() {
            Some(None)
        } else {
            read(self).map(Some)
        }
    }
    pub fn bool(&self) -> Option<bool> {
        if let Value::Bool(yes) = self.value {
            Some(yes)
        } else {
            None
        }
    }
    /// A whole number from 0 that every language counts to.
    pub fn count(&self) -> Option<u64> {
        if let Value::Number(n @ 0..=MAX_SAFE) = self.value {
            Some(n)
        } else {
            None
        }
    }
    pub fn text(&self) -> Option<&'a str> {
        if let Value::Text(text) = self.value {
            Some(text)
        } else {
            None
        }
    }
    pub fn bytes(&self) -> Option<&'a [u8]> {
        if let Value::Bytes(bytes) = self.value {
            Some(bytes)
        } else {
            None
        }
    }
    pub fn digest(&self) -> Option<[u8; 32]> {
        self.bytes()?.try_into().ok()
    }
    pub fn digests(&self) -> Option<Vec<[u8; 32]>> {
        self.list()?.iter().map(Self::digest).collect()
    }
    /// An id written as 64 hex digits.
    pub fn hex(&self) -> Option<[u8; 32]> {
        from_hex(self.text()?)
    }
    /// A name of 1 to 256 characters, as JavaScript counts them.
    pub fn name(&self) -> Option<String> {
        is_name(self.text()?).then(|| self.text().unwrap().into())
    }
    /// A step of a path as the state tree takes it: text, bytes or a whole number of 64 bits. The key of an amount is a list, `[4, step]`, and that of a map of
    /// amounts `[5, step]`.
    pub fn step(&self) -> Option<Vec<u8>> {
        if let Some([kind, key]) = self.list() {
            let kind = kind.count().filter(|kind| matches!(kind, 4 | 5))? as u8;
            return if key.list().is_some() { None } else { Some([&[kind], &key.step()?[..]].concat()) };
        }
        match self.value {
            Value::Text(_) | Value::Bytes(_) | Value::Number(_) | Value::Below => {
                chronolog_tree::cbor::key_step(self.raw).ok()
            }
            _ => None,
        }
    }
    pub fn path(&self) -> Option<Vec<Vec<u8>>> {
        let steps = self.list()?;
        (1..=256)
            .contains(&steps.len())
            .then(|| steps.iter().map(Self::step).collect::<Option<Vec<_>>>())?
            .filter(|path| chronolog_tree::layout::path_ok(path))
    }
}

pub fn is_name(name: &str) -> bool {
    (1..=256).contains(&name.encode_utf16().count())
}
pub fn from_hex(text: &str) -> Option<[u8; 32]> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let text: &[u8; 64] = text.as_bytes().try_into().ok()?;
    let mut out = [0; 32];
    for (to, two) in out.iter_mut().zip(text.chunks_exact(2)) {
        *to = digit(two[0])? << 4 | digit(two[1])?;
    }
    Some(out)
}
