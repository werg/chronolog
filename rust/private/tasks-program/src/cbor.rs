//! Canonical CBOR, as packages/canonical writes it: what entries, rows and messages are made of. Heads are read by the state tree's reader, the only one there is.
use chronolog_tree::cbor::head;

/// How deep values may lie in one another. No entry or row comes near.
const DEEPEST: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    Null,
    Bool(bool),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Val>),
    Map(Vec<(String, Val)>),
}
impl From<u64> for Val {
    fn from(n: u64) -> Self {
        Val::Int(i64::try_from(n).expect("a number of more than 63 bits"))
    }
}
impl From<&str> for Val {
    fn from(text: &str) -> Self {
        Val::Text(text.into())
    }
}
impl From<&[u8]> for Val {
    fn from(bytes: &[u8]) -> Self {
        Val::Bytes(bytes.into())
    }
}
impl From<&[u8; 32]> for Val {
    fn from(bytes: &[u8; 32]) -> Self {
        Val::Bytes(bytes.to_vec())
    }
}
impl From<Vec<Val>> for Val {
    fn from(items: Vec<Val>) -> Self {
        Val::Array(items)
    }
}
impl<T: Into<Val>> From<Option<T>> for Val {
    fn from(maybe: Option<T>) -> Self {
        maybe.map_or(Val::Null, Into::into)
    }
}
pub fn map(fields: Vec<(&str, Val)>) -> Val {
    Val::Map(fields.into_iter().map(|(name, value)| (name.into(), value)).collect())
}

impl Val {
    pub fn uint(self) -> Option<u64> {
        if let Val::Int(n) = self { u64::try_from(n).ok() } else { None }
    }
    pub fn bytes(self) -> Option<Vec<u8>> {
        if let Val::Bytes(b) = self { Some(b) } else { None }
    }
    pub fn id(self) -> Option<[u8; 32]> {
        self.bytes()?.try_into().ok()
    }
    pub fn text(self) -> Option<String> {
        if let Val::Text(t) = self { Some(t) } else { None }
    }
    pub fn array(self) -> Option<Vec<Val>> {
        if let Val::Array(a) = self { Some(a) } else { None }
    }
    /// A list of just so many.
    pub fn of<const N: usize>(self) -> Option<[Val; N]> {
        self.array()?.try_into().ok()
    }
    /// What is there, if it isn't null.
    pub fn maybe(self) -> Option<Val> {
        if self == Val::Null { None } else { Some(self) }
    }
}

pub fn encode(value: &Val) -> Vec<u8> {
    let mut out = Vec::new();
    write(value, &mut out);
    out
}
fn write_head(major: u8, n: u64, out: &mut Vec<u8>) {
    let major = major << 5;
    if n < 24 {
        out.push(major | n as u8);
    } else if let Ok(n) = u8::try_from(n) {
        out.extend([major | 24, n]);
    } else if let Ok(n) = u16::try_from(n) {
        out.push(major | 25);
        out.extend(n.to_be_bytes());
    } else if let Ok(n) = u32::try_from(n) {
        out.push(major | 26);
        out.extend(n.to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend(n.to_be_bytes());
    }
}
fn write_text(text: &str, out: &mut Vec<u8>) {
    write_head(3, text.len() as u64, out);
    out.extend(text.as_bytes());
}
fn write(value: &Val, out: &mut Vec<u8>) {
    match value {
        Val::Null => out.push(0xf6),
        Val::Bool(b) => out.push(0xf4 | u8::from(*b)),
        Val::Int(n) => if *n < 0 { write_head(1, !*n as u64, out) } else { write_head(0, *n as u64, out) },
        Val::Bytes(b) => {
            write_head(2, b.len() as u64, out);
            out.extend(b);
        }
        Val::Text(t) => write_text(t, out),
        Val::Array(a) => {
            write_head(4, a.len() as u64, out);
            a.iter().for_each(|v| write(v, out));
        }
        Val::Map(m) => {
            write_head(5, m.len() as u64, out);
            let mut fields: Vec<&(String, Val)> = m.iter().collect();
            fields.sort_by_key(|(name, _)| order(name));
            for (name, value) in fields {
                write_text(name, out);
                write(value, out);
            }
        }
    }
}
/// Keys go by their length, then by their bytes.
fn order(name: &str) -> (usize, &[u8]) {
    (name.len(), name.as_bytes())
}

/// None: these bytes are no value, or not written the one way there is. Numbers of more than 63 bits and doubles are none either.
pub fn decode(b: &[u8]) -> Option<Val> {
    let mut at = 0;
    let value = read(b, &mut at, 0)?;
    (at == b.len()).then_some(value)
}
fn slice<'a>(b: &'a [u8], at: &mut usize, n: u64) -> Option<&'a [u8]> {
    let to = at.checked_add(usize::try_from(n).ok()?)?;
    let part = b.get(*at..to)?;
    *at = to;
    Some(part)
}
fn text(b: &[u8], at: &mut usize, n: u64) -> Option<String> {
    Some(core::str::from_utf8(slice(b, at, n)?).ok()?.into())
}
fn read(b: &[u8], at: &mut usize, depth: usize) -> Option<Val> {
    if depth > DEEPEST {
        return None;
    }
    let (major, n, size) = head(b, *at).ok()?;
    *at += size;
    // Each item has a byte at least, so a longer list is refused before room is made for it
    let left = (b.len() - *at) as u64;
    Some(match major {
        0 => Val::Int(i64::try_from(n).ok()?),
        1 => Val::Int(!i64::try_from(n).ok()?),
        2 => Val::Bytes(slice(b, at, n)?.into()),
        3 => Val::Text(text(b, at, n)?),
        4 if n <= left => Val::Array((0..n).map(|_| read(b, at, depth + 1)).collect::<Option<_>>()?),
        5 if n <= left / 2 => {
            let mut fields: Vec<(String, Val)> = Vec::new();
            for _ in 0..n {
                let (3, n, size) = head(b, *at).ok()? else { return None };
                *at += size;
                let name = text(b, at, n)?;
                if fields.last().is_some_and(|(last, _)| order(last) >= order(&name)) {
                    return None;
                }
                fields.push((name, read(b, at, depth + 1)?));
            }
            Val::Map(fields)
        }
        7 if size == 1 && n == 20 => Val::Bool(false),
        7 if size == 1 && n == 21 => Val::Bool(true),
        7 if size == 1 && n == 22 => Val::Null,
        _ => return None,
    })
}

/// Where the item at `at` ends, whatever it is. What other logs showed may be nested deeper and have longer numbers than anything here.
fn end(b: &[u8], at: usize) -> Option<usize> {
    let (mut place, mut left) = (at, 1u64);
    while left > 0 {
        let (major, n, size) = head(b, place).ok()?;
        place += size;
        left -= 1;
        let more = match major {
            2 | 3 => {
                place = place.checked_add(usize::try_from(n).ok()?)?;
                0
            }
            4 => n,
            5 => n.checked_mul(2)?,
            6 => 1,
            _ => 0,
        };
        if place > b.len() || more > (b.len() - place) as u64 {
            return None;
        }
        left += more;
    }
    Some(place)
}
/// The items of a list with their bytes as they stand.
pub fn items(b: &[u8]) -> Option<Vec<&[u8]>> {
    let (4, count, size) = head(b, 0).ok()? else { return None };
    parts(b, size, count)
}
fn parts(b: &[u8], mut place: usize, count: u64) -> Option<Vec<&[u8]>> {
    let mut all = Vec::new();
    for _ in 0..count {
        let from = place;
        place = end(b, from)?;
        all.push(&b[from..place]);
    }
    (place == b.len()).then_some(all)
}
/// The fields of a map with their bytes as they stand.
pub struct Parts<'a>(Vec<&'a [u8]>);
impl<'a> Parts<'a> {
    pub fn of(b: &'a [u8]) -> Option<Self> {
        let (5, count, size) = head(b, 0).ok()? else { return None };
        Some(Parts(parts(b, size, count.checked_mul(2)?)?))
    }
    pub fn raw(&self, name: &str) -> Option<&'a [u8]> {
        let mut key = Vec::new();
        write_text(name, &mut key);
        self.0.chunks(2).find(|field| field[0] == key).map(|field| field[1])
    }
    pub fn value(&self, name: &str) -> Option<Val> {
        decode(self.raw(name)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_is_one_way_to_write_a_value() {
        let all = [0, 23, 24, 255, 256, 65_535, 65_536, u32::MAX.into(), 1 << 32, i64::MAX].map(Val::Int);
        let mut list: Vec<Val> = all.into();
        list.extend([Val::Int(-1), Val::Int(-25), Val::Int(i64::MIN), Val::Null, Val::Bool(true), Val::Bool(false), "ü".into(), (&[7u8; 300][..]).into()]);
        let value = map(vec![("bb", Val::Array(list)), ("a", Val::Null), ("c", 1.into())]);
        let bytes = encode(&value);
        let Some(Val::Map(read)) = decode(&bytes) else { panic!("a map") };
        assert_eq!(read.iter().map(|(name, _)| &name[..]).collect::<Vec<_>>(), ["a", "c", "bb"]);
        assert_eq!(encode(&Val::Map(read)), bytes);
        assert!((0..bytes.len()).all(|n| decode(&bytes[..n]).is_none()));
        // Longer than it must be; keys out of order, and twice; a double; a list longer than all there is; a tail
        for bad in [&[0x18, 1][..], &[0xa2, 0x61, b'b', 1, 0x61, b'a', 1], &[0xa2, 0x61, b'a', 1, 0x61, b'a', 1], &[0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0], &[0x9b, 255, 255, 255, 255, 255, 255, 255, 255], &[1, 1]] {
            assert!(decode(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn what_others_showed_is_passed_over() {
        // {"a": 1, "shown": [[2^64 as a bignum, 1.5], …40 lists in one another], "z": h'07'}
        let mut b = vec![0xa3, 0x61, b'a', 1, 0x65];
        b.extend(b"shown");
        b.extend([0x82, 0x82, 0xc2, 0x49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]);
        b.extend([0x81; 40]);
        b.extend([0xf6, 0x61, b'z', 0x41, 7]);
        let p = Parts::of(&b).unwrap();
        assert_eq!(p.value("z"), Some(Val::Bytes(vec![7])));
        assert_eq!(items(p.raw("shown").unwrap()).unwrap().len(), 2);
        assert!(p.value("shown").is_none() && p.raw("more").is_none());
        assert!((1..b.len()).all(|n| Parts::of(&b[..n]).is_none()));
    }
}
