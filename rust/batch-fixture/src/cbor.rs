//! Canonical CBOR as values: enough for the messages.
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub enum V {
    U(u64),
    B(Vec<u8>),
    T(String),
    L(Vec<V>),
    M(BTreeMap<Name, V>),
    Is(bool),
    /// A whole number that isn't in `u64`, as it is written.
    Other(Vec<u8>),
    Null,
}
/// A key of a map. The canonical order is the shorter first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name(pub String);
impl Ord for Name {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.0.len(), &self.0).cmp(&(other.0.len(), &other.0))
    }
}
impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

pub fn map(fields: impl IntoIterator<Item = (&'static str, V)>) -> V {
    V::M(fields.into_iter().map(|(k, v)| (Name(k.into()), v)).collect())
}
pub fn message(kind: &str, fields: impl IntoIterator<Item = (&'static str, V)>) -> V {
    map(fields.into_iter().chain([("kind", V::T(kind.into()))]))
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes())
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes())
        }
        _ => {
            out.push(m | 27);
            out.extend(n.to_be_bytes())
        }
    }
}

impl V {
    pub fn write(&self, out: &mut Vec<u8>) {
        match self {
            V::U(n) => head(out, 0, *n),
            V::B(b) => {
                head(out, 2, b.len() as u64);
                out.extend(b)
            }
            V::T(t) => {
                head(out, 3, t.len() as u64);
                out.extend(t.as_bytes())
            }
            V::L(l) => {
                head(out, 4, l.len() as u64);
                l.iter().for_each(|v| v.write(out))
            }
            V::M(m) => {
                head(out, 5, m.len() as u64);
                for (k, v) in m {
                    V::T(k.0.clone()).write(out);
                    v.write(out)
                }
            }
            V::Is(b) => out.push(0xf4 + *b as u8),
            V::Other(b) => out.extend(b),
            V::Null => out.push(0xf6),
        }
    }
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }
    pub fn read(bytes: &[u8]) -> Option<V> {
        let mut rest = bytes;
        let v = value(&mut rest)?;
        rest.is_empty().then_some(v)
    }

    pub fn get(&self, name: &str) -> Option<&V> {
        match self {
            V::M(m) => m.get(&Name(name.into())),
            _ => None,
        }
    }
    pub fn b(&self) -> Option<&[u8]> {
        if let V::B(b) = self { Some(b) } else { None }
    }
    pub fn u(&self) -> Option<u64> {
        if let V::U(n) = self { Some(*n) } else { None }
    }
    pub fn t(&self) -> Option<&str> {
        if let V::T(t) = self { Some(t) } else { None }
    }
    pub fn l(&self) -> Option<&[V]> {
        if let V::L(l) = self { Some(l) } else { None }
    }
    pub fn digest(&self) -> Option<[u8; 32]> {
        self.b()?.try_into().ok()
    }
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let some = rest.get(..n)?;
    *rest = &rest[n..];
    Some(some)
}
fn value(rest: &mut &[u8]) -> Option<V> {
    let all = *rest;
    let first = take(rest, 1)?[0];
    let n = match first & 31 {
        n @ 0..=23 => n as u64,
        n @ 24..=27 => take(rest, 1 << (n - 24))?.iter().fold(0, |sum, b| sum << 8 | *b as u64),
        _ => return None,
    };
    Some(match first >> 5 {
        0 => V::U(n),
        1 => V::Other(all[..all.len() - rest.len()].into()),
        6 if n == 2 || n == 3 => {
            value(rest)?.b()?;
            V::Other(all[..all.len() - rest.len()].into())
        }
        2 => V::B(take(rest, n as usize)?.into()),
        3 => V::T(std::str::from_utf8(take(rest, n as usize)?).ok()?.into()),
        4 => V::L((0..n).map(|_| value(rest)).collect::<Option<_>>()?),
        5 => V::M((0..n).map(|_| Some((Name(value(rest)?.t()?.into()), value(rest)?))).collect::<Option<_>>()?),
        7 if n == 20 || n == 21 => V::Is(n == 21),
        7 if n == 22 => V::Null,
        _ => return None,
    })
}
