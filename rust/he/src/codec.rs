//! Canonical CBOR, as packages/canonical/src/cbor.ts writes it, and the records of docs/HOMOMORPHIC.md §11.1 about epochs, the ceremony,
//! labels, settlement, LKEM and sealing.
//!
//! How every record of this crate is written and read (`records.rs` uses the same):
//!
//! ```text
//! Val<'a>                         a value: Null, Bool, Int(i128), Bytes(Cow), Text(Cow), Array(Vec), Map(Vec<(Cow<str>, Val)>)
//! Val::from(x)                    from u8 u16 u32 u64 usize i32 i64, &[u8], &[u8; N], Vec<u8>, &str, String, Vec<Val>
//! map(vec![("v", 1u8.into()), …]) a map; the fields may stand in any order, `encode` sorts them
//! encode(&val) -> Vec<u8>         the one spelling
//! decode(bytes) -> Result<Val>    borrows the byte strings and texts; refuses whatever `encode` would not write
//!
//! val.uint() u64 · val.u32() · val.u16() · val.u8() · val.int() i64 · val.bytes() Cow<[u8]> · val.fixed::<N>() [u8; N]
//! val.text() String · val.array() Vec<Val> · val.is_null()       each takes the value and refuses another type with NotCanonical
//!
//! let mut f = Fields::of(val)?;   the fields of a map
//! f.version()?;                   takes "v", which must be 1
//! f.take("eid")?.fixed()?         takes a field; refuses if it isn't there
//! f.maybe("rlk")                  takes one that may be missing
//! f.done()?;                      refuses if a field was not taken: an unknown key
//!
//! trait Record { to_val, from_val, encode(&self) -> Vec<u8>, decode(&[u8]) -> Result<Self> }
//! ascending(iter)?                refuses numbers that do not strictly rise
//! ```
//!
//! Records here: `HeConfig`, `HeEpoch`, `HeDeal`, `HeCheck`, `HeComplain`, `HeOpen`, `HePass`, `HeLack`, `HeHand`, `Scope`, `LabelRequest`, `HeSeen`,
//! `HeSubsetMsg`, `HeConfirm`, `HeDayRoot`, `HeWant`, `HeReveal`, `HeUnseal`, `LkemCt`, `SealedPayload`, `WindowOpen`. In `records.rs`: `KeyRequest`
//! (with the `Scope` of here), `Contribution`, `Job`, `JobHeader`, `HeHeader`, `HeRefuse`, `HeShare`, `HeResult`, `PublicKey`, `Ciphertext`, `SecretKey`,
//! `Plaintext`, `RelinKey`, `Predicate`, `SealInput`.
//!
//! What a reader cannot know from the bytes is for whoever knows the epoch: that a seat is below its `n`, a rank one of the seat's, a window below `W`.

use crate::ceremony::{box_count, windows_per_day, DAY_MS};
use crate::committee::{Committee, MAX_SEATS, MAX_SUBSETS, SUBSETS};
use crate::hash::h;
use crate::params::{params, Set};
use crate::HeError;
use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

type Result<T> = core::result::Result<T, HeError>;
const BAD: HeError = HeError::NotCanonical;

/// How deep values may lie in one another. The deepest record, `HeReveal`, has 5.
const MAX_DEPTH: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val<'a> {
    Null,
    Bool(bool),
    /// From −2^64 to 2^64 − 1. No record has a longer number, so a bignum is refused.
    Int(i128),
    Bytes(Cow<'a, [u8]>),
    Text(Cow<'a, str>),
    Array(Vec<Val<'a>>),
    /// `encode` sorts the fields. Keys are texts, as in every record.
    Map(Vec<(Cow<'a, str>, Val<'a>)>),
}

macro_rules! from_int { ($($t:ty),*) => { $(impl From<$t> for Val<'_> { fn from(n: $t) -> Self { Val::Int(n as i128) } })* } }
from_int!(u8, u16, u32, u64, usize, i32, i64);
impl<'a> From<&'a [u8]> for Val<'a> {
    fn from(b: &'a [u8]) -> Self {
        Val::Bytes(Cow::Borrowed(b))
    }
}
impl<'a, const N: usize> From<&'a [u8; N]> for Val<'a> {
    fn from(b: &'a [u8; N]) -> Self {
        Val::Bytes(Cow::Borrowed(b))
    }
}
impl From<Vec<u8>> for Val<'_> {
    fn from(b: Vec<u8>) -> Self {
        Val::Bytes(Cow::Owned(b))
    }
}
impl<'a> From<&'a str> for Val<'a> {
    fn from(s: &'a str) -> Self {
        Val::Text(Cow::Borrowed(s))
    }
}
impl From<String> for Val<'_> {
    fn from(s: String) -> Self {
        Val::Text(Cow::Owned(s))
    }
}
impl<'a> From<Vec<Val<'a>>> for Val<'a> {
    fn from(a: Vec<Val<'a>>) -> Self {
        Val::Array(a)
    }
}

pub fn map<'a>(fields: Vec<(&'a str, Val<'a>)>) -> Val<'a> {
    Val::Map(fields.into_iter().map(|(k, v)| (Cow::Borrowed(k), v)).collect())
}

impl<'a> Val<'a> {
    pub fn is_null(&self) -> bool {
        matches!(self, Val::Null)
    }
    pub fn uint(self) -> Result<u64> {
        match self {
            Val::Int(n) => u64::try_from(n).map_err(|_| BAD),
            _ => Err(BAD),
        }
    }
    pub fn u32(self) -> Result<u32> {
        u32::try_from(self.uint()?).map_err(|_| BAD)
    }
    pub fn u16(self) -> Result<u16> {
        u16::try_from(self.uint()?).map_err(|_| BAD)
    }
    pub fn u8(self) -> Result<u8> {
        u8::try_from(self.uint()?).map_err(|_| BAD)
    }
    pub fn int(self) -> Result<i64> {
        match self {
            Val::Int(n) => i64::try_from(n).map_err(|_| BAD),
            _ => Err(BAD),
        }
    }
    pub fn bytes(self) -> Result<Cow<'a, [u8]>> {
        match self {
            Val::Bytes(b) => Ok(b),
            _ => Err(BAD),
        }
    }
    pub fn fixed<const N: usize>(self) -> Result<[u8; N]> {
        <[u8; N]>::try_from(&*self.bytes()?).map_err(|_| BAD)
    }
    pub fn text(self) -> Result<String> {
        match self {
            Val::Text(s) => Ok(s.into_owned()),
            _ => Err(BAD),
        }
    }
    pub fn array(self) -> Result<Vec<Val<'a>>> {
        match self {
            Val::Array(a) => Ok(a),
            _ => Err(BAD),
        }
    }
    /// The two values of a pair such as `[rank, digest]`.
    pub fn pair(self) -> Result<(Val<'a>, Val<'a>)> {
        let [a, b] = <[Val; 2]>::try_from(self.array()?).map_err(|_| BAD)?;
        Ok((a, b))
    }
}

pub struct Fields<'a>(Vec<(Cow<'a, str>, Val<'a>)>);
impl<'a> Fields<'a> {
    pub fn of(v: Val<'a>) -> Result<Self> {
        match v {
            Val::Map(m) => Ok(Fields(m)),
            _ => Err(BAD),
        }
    }
    pub fn maybe(&mut self, key: &str) -> Option<Val<'a>> {
        let at = self.0.iter().position(|(k, _)| k == key)?;
        Some(self.0.swap_remove(at).1)
    }
    pub fn take(&mut self, key: &str) -> Result<Val<'a>> {
        self.maybe(key).ok_or(BAD)
    }
    pub fn version(&mut self) -> Result<()> {
        if self.take("v")?.uint()? == 1 { Ok(()) } else { Err(BAD) }
    }
    pub fn done(self) -> Result<()> {
        if self.0.is_empty() { Ok(()) } else { Err(BAD) }
    }
}

pub trait Record: Sized {
    fn to_val(&self) -> Val<'_>;
    fn from_val(v: Val<'_>) -> Result<Self>;
    fn encode(&self) -> Vec<u8> {
        encode(&self.to_val())
    }
    fn decode(b: &[u8]) -> Result<Self> {
        Self::from_val(decode(b)?)
    }
}

/// Refuses numbers that do not strictly rise.
pub fn ascending<T: PartialOrd>(of: impl IntoIterator<Item = T>) -> Result<()> {
    let mut last = None;
    for x in of {
        if last.is_some_and(|l| l >= x) {
            return Err(BAD);
        }
        last = Some(x);
    }
    Ok(())
}

// Writing

pub fn encode(v: &Val) -> Vec<u8> {
    let mut out = Vec::with_capacity(room(v));
    write(v, &mut out);
    out
}

/// No less than the bytes of `v`: a head has at most 9.
fn room(v: &Val) -> usize {
    9 + match v {
        Val::Bytes(b) => b.len(),
        Val::Text(s) => s.len(),
        Val::Array(a) => a.iter().map(room).sum(),
        Val::Map(m) => m.iter().map(|(k, v)| 9 + k.len() + room(v)).sum(),
        _ => 0,
    }
}

fn write_head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend(n.to_be_bytes());
        }
    }
}

fn write(v: &Val, out: &mut Vec<u8>) {
    match v {
        Val::Null => out.push(0xf6),
        Val::Bool(b) => out.push(0xf4 | *b as u8),
        Val::Int(n) => {
            let (major, size) = if *n < 0 { (1, -1 - *n) } else { (0, *n) };
            write_head(major, u64::try_from(size).expect("a number of more than 64 bits"), out);
        }
        Val::Bytes(b) => {
            write_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        Val::Text(s) => {
            write_head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        Val::Array(a) => {
            write_head(4, a.len() as u64, out);
            a.iter().for_each(|v| write(v, out));
        }
        Val::Map(m) => {
            write_head(5, m.len() as u64, out);
            let mut fields: Vec<_> = m.iter().collect();
            fields.sort_by(|(a, _), (b, _)| order(a).cmp(&order(b)));
            for (k, v) in fields {
                write_head(3, k.len() as u64, out);
                out.extend_from_slice(k.as_bytes());
                write(v, out);
            }
        }
    }
}

/// Keys go by the length of their encoding and then by its bytes. For texts that is the length and then the bytes of the text,
/// since a longer text never has a shorter head.
fn order(key: &str) -> (usize, &[u8]) {
    (key.len(), key.as_bytes())
}

// Reading

pub fn decode(b: &[u8]) -> Result<Val<'_>> {
    let mut at = 0;
    let v = read(b, &mut at, 0)?;
    if at == b.len() { Ok(v) } else { Err(BAD) }
}

/// Of the tree's reader only `head` is used: what follows it there knows doubles, and no float may get into the module.
fn read_head(b: &[u8], at: &mut usize) -> Result<(u8, u64)> {
    let (major, n, size) = chronolog_tree::cbor::head(b, *at).map_err(|_| BAD)?;
    // A double, or a simple value written long
    if major == 7 && size != 1 {
        return Err(BAD);
    }
    *at += size;
    Ok((major, n))
}

fn read_slice<'a>(b: &'a [u8], at: &mut usize, n: u64) -> Result<&'a [u8]> {
    let to = usize::try_from(n).ok().and_then(|n| at.checked_add(n)).ok_or(BAD)?;
    let s = b.get(*at..to).ok_or(BAD)?;
    *at = to;
    Ok(s)
}

fn read_text<'a>(b: &'a [u8], at: &mut usize, n: u64) -> Result<&'a str> {
    core::str::from_utf8(read_slice(b, at, n)?).map_err(|_| BAD)
}

fn read<'a>(b: &'a [u8], at: &mut usize, depth: usize) -> Result<Val<'a>> {
    if depth > MAX_DEPTH {
        return Err(BAD);
    }
    let (major, n) = read_head(b, at)?;
    // Every item has a byte at least, so a length that says more than is left is refused before anything is set aside for it
    let left = (b.len() - *at) as u64;
    Ok(match major {
        0 => Val::Int(n as i128),
        1 => Val::Int(-1 - n as i128),
        2 => Val::Bytes(Cow::Borrowed(read_slice(b, at, n)?)),
        3 => Val::Text(Cow::Borrowed(read_text(b, at, n)?)),
        4 if n <= left => {
            let mut a = Vec::new();
            for _ in 0..n {
                a.push(read(b, at, depth + 1)?);
            }
            Val::Array(a)
        }
        5 if n <= left / 2 => {
            let mut m: Vec<(Cow<str>, Val)> = Vec::new();
            for _ in 0..n {
                let (3, len) = read_head(b, at)? else { return Err(BAD) };
                let key = read_text(b, at, len)?;
                if m.last().is_some_and(|(last, _)| order(last) >= order(key)) {
                    return Err(BAD);
                }
                m.push((Cow::Borrowed(key), read(b, at, depth + 1)?));
            }
            Val::Map(m)
        }
        7 if n == 20 || n == 21 => Val::Bool(n == 21),
        7 if n == 22 => Val::Null,
        _ => return Err(BAD),
    })
}

// What several records have

/// `seat`, `dealer` or `to`.
pub(crate) fn seat(v: Val) -> Result<u8> {
    v.u8().and_then(|s| if s < MAX_SEATS { Ok(s) } else { Err(BAD) })
}
fn rank(v: Val) -> Result<u32> {
    v.u32().and_then(|r| if r < MAX_SUBSETS { Ok(r) } else { Err(BAD) })
}
/// A list of plain ranks.
fn ranks(v: Val) -> Result<Vec<u32>> {
    let ranks = v.array()?.into_iter().map(rank).collect::<Result<Vec<_>>>()?;
    ascending(&ranks)?;
    if ranks.is_empty() { Err(BAD) } else { Ok(ranks) }
}
/// A box of §5.3: at least one seed, and at most one of every subset.
fn sealed_box(v: Val) -> Result<Vec<u8>> {
    let b = v.bytes()?.into_owned();
    if box_count(b.len()).is_some() { Ok(b) } else { Err(BAD) }
}
/// The name of content, `cas:sha256-` and the 64 digits of its root in Chronolog's store. That is no SHA-256 of the bytes alone (§11.1).
pub(crate) fn content_name(v: Val) -> Result<String> {
    let name = v.text()?;
    let good = name.strip_prefix("cas:sha256-").is_some_and(|d| d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    if good { Ok(name) } else { Err(BAD) }
}
/// A text that is one of these.
fn one_of(v: Val, of: &[&str]) -> Result<String> {
    let kind = v.text()?;
    if of.contains(&kind.as_str()) { Ok(kind) } else { Err(BAD) }
}
/// `[[rank, 32 bytes]]` with rising ranks, one at least.
pub fn ranked(items: &[(u32, [u8; 32])]) -> Val<'_> {
    Val::Array(items.iter().map(|(r, d)| Val::Array(alloc::vec![(*r).into(), d.into()])).collect())
}
pub fn read_ranked(v: Val) -> Result<Vec<(u32, [u8; 32])>> {
    let items = v.array()?.into_iter().map(|item| {
        let (r, d) = item.pair()?;
        Ok((rank(r)?, d.fixed()?))
    });
    let items = items.collect::<Result<Vec<_>>>()?;
    ascending(items.iter().map(|i| i.0))?;
    if items.is_empty() { Err(BAD) } else { Ok(items) }
}

// Records

/// Which program may ask for a key or a label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub domain: [u8; 32],
    pub topic: String,
    pub program: [u8; 32],
}
impl Record for Scope {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![("domain", (&self.domain).into()), ("topic", self.topic.as_str().into()), ("program", (&self.program).into())])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        let scope = Scope { domain: f.take("domain")?.fixed()?, topic: f.take("topic")?.text()?, program: f.take("program")?.fixed()? };
        f.done()?;
        Ok(scope)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seat {
    pub id: [u8; 32],
    /// The ML-KEM-768 key of the seat's keyholder device.
    pub ek: [u8; 1184],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeEpoch {
    pub number: u64,
    pub eid: [u8; 32],
    pub f: u8,
    pub seats: Vec<Seat>,
    pub start_day: u64,
    pub days: u32,
    pub tail_days: u32,
    /// When its ceremony may begin: no later than the first day.
    pub begins_ms: u64,
    /// How long a dealer has for its turn, and an accused one to open a box.
    pub turn_ms: u32,
}
impl HeEpoch {
    /// A minute.
    pub const MIN_TURN: u32 = 60_000;

    pub fn committee(&self) -> Result<Committee> {
        Committee::new(u8::try_from(self.seats.len()).map_err(|_| HeError::Committee)?, self.f)
    }
}
impl Record for HeEpoch {
    fn to_val(&self) -> Val<'_> {
        let seats = self.seats.iter().map(|s| map(alloc::vec![("id", (&s.id).into()), ("ek", (&s.ek).into())]));
        map(alloc::vec![
            ("v", 1u8.into()),
            ("number", self.number.into()),
            ("eid", (&self.eid).into()),
            ("f", self.f.into()),
            ("seats", Val::Array(seats.collect())),
            ("startDay", self.start_day.into()),
            ("days", self.days.into()),
            ("tailDays", self.tail_days.into()),
            ("beginsMs", self.begins_ms.into()),
            ("turnMs", self.turn_ms.into()),
        ])
    }
    /// Every seat's key is checked here as FIPS 203 §7.2 asks, so sealing a box to a seat of a decoded epoch is not refused.
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let seats = f.take("seats")?.array()?.into_iter().map(|s| {
            let mut f = Fields::of(s)?;
            let seat = Seat { id: f.take("id")?.fixed()?, ek: f.take("ek")?.fixed()? };
            f.done()?;
            if crate::ceremony::ek_valid(&seat.ek) { Ok(seat) } else { Err(BAD) }
        });
        let epoch = HeEpoch {
            number: f.take("number")?.uint()?,
            eid: f.take("eid")?.fixed()?,
            f: f.take("f")?.u8()?,
            seats: seats.collect::<Result<_>>()?,
            start_day: f.take("startDay")?.uint()?,
            days: f.take("days")?.u32()?,
            tail_days: f.take("tailDays")?.u32()?,
            begins_ms: f.take("beginsMs")?.uint()?,
            turn_ms: f.take("turnMs")?.u32()?,
        };
        f.done()?;
        ascending(epoch.seats.iter().map(|s| s.id))?;
        epoch.committee().map_err(|_| BAD)?;
        let in_time = u128::from(epoch.begins_ms) <= u128::from(epoch.start_day) * u128::from(DAY_MS);
        if epoch.days >= 1 && in_time && epoch.turn_ms >= Self::MIN_TURN { Ok(epoch) } else { Err(BAD) }
    }
}

/// A domain that has windows, by its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Windows {
    pub domain: String,
    /// Divides a day.
    pub window_ms: u32,
}
/// The config of the `he` program (§12.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeConfig {
    /// With rising numbers, and no day in two of them.
    pub epochs: Vec<HeEpoch>,
    /// Each domain once.
    pub windows: Vec<Windows>,
}
impl Record for HeConfig {
    fn to_val(&self) -> Val<'_> {
        let windows = self.windows.iter().map(|w| map(alloc::vec![("domain", w.domain.as_str().into()), ("windowMs", w.window_ms.into())]));
        map(alloc::vec![
            ("v", 1u8.into()),
            ("epochs", Val::Array(self.epochs.iter().map(Record::to_val).collect())),
            ("windows", Val::Array(windows.collect())),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let windows = f.take("windows")?.array()?.into_iter().map(|w| {
            let mut f = Fields::of(w)?;
            let w = Windows { domain: f.take("domain")?.text()?, window_ms: f.take("windowMs")?.u32()? };
            f.done()?;
            windows_per_day(w.window_ms)?;
            Ok(w)
        });
        let config = HeConfig {
            windows: windows.collect::<Result<_>>()?,
            epochs: f.take("epochs")?.array()?.into_iter().map(HeEpoch::from_val).collect::<Result<_>>()?,
        };
        f.done()?;
        ascending(config.epochs.iter().map(|e| e.number))?;
        // The next one's first day is no earlier than the day after the last
        let mut days: Vec<(u128, u128)> = config.epochs.iter().map(|e| (e.start_day.into(), u128::from(e.start_day) + u128::from(e.days))).collect();
        days.sort_unstable();
        let mut domains: Vec<&str> = config.windows.iter().map(|w| w.domain.as_str()).collect();
        domains.sort_unstable();
        ascending(domains)?;
        if days.windows(2).all(|d| d[0].1 <= d[1].0) { Ok(config) } else { Err(BAD) }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeDeal {
    pub epoch: u64,
    pub seat: u8,
    /// A seat numbers its deals from 0, so that a box has a name: `(dealer, deal, to)`.
    pub deal: u32,
    pub commits: Vec<(u32, [u8; 32])>,
    pub boxes: Vec<(u8, Vec<u8>)>,
}
impl Record for HeDeal {
    fn to_val(&self) -> Val<'_> {
        let boxes = self.boxes.iter().map(|(to, b)| Val::Array(alloc::vec![(*to).into(), b.as_slice().into()]));
        map(alloc::vec![
            ("v", 1u8.into()),
            ("epoch", self.epoch.into()),
            ("seat", self.seat.into()),
            ("deal", self.deal.into()),
            ("commits", ranked(&self.commits)),
            ("boxes", Val::Array(boxes.collect())),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let boxes = f.take("boxes")?.array()?.into_iter().map(|item| {
            let (to, b) = item.pair()?;
            Ok((seat(to)?, sealed_box(b)?))
        });
        let deal = HeDeal {
            epoch: f.take("epoch")?.uint()?,
            seat: seat(f.take("seat")?)?,
            deal: f.take("deal")?.u32()?,
            commits: read_ranked(f.take("commits")?)?,
            boxes: boxes.collect::<Result<_>>()?,
        };
        f.done()?;
        ascending(deal.boxes.iter().map(|b| b.0))?;
        if deal.boxes.is_empty() { Err(BAD) } else { Ok(deal) }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeCheck {
    pub epoch: u64,
    pub seat: u8,
    pub seen: [u8; 32],
}
impl Record for HeCheck {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![
            ("v", 1u8.into()),
            ("epoch", self.epoch.into()),
            ("seat", self.seat.into()),
            ("seen", (&self.seen).into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let check = HeCheck {
            epoch: f.take("epoch")?.uint()?,
            seat: seat(f.take("seat")?)?,
            seen: f.take("seen")?.fixed()?,
        };
        f.done()?;
        Ok(check)
    }
}

/// Of a box that does not open, or has a seed that is not the committed one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeComplain {
    pub epoch: u64,
    pub seat: u8,
    pub dealer: u8,
    pub deal: u32,
}
impl Record for HeComplain {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![
            ("v", 1u8.into()),
            ("epoch", self.epoch.into()),
            ("seat", self.seat.into()),
            ("dealer", self.dealer.into()),
            ("deal", self.deal.into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let complaint = HeComplain {
            epoch: f.take("epoch")?.uint()?,
            seat: seat(f.take("seat")?)?,
            dealer: seat(f.take("dealer")?)?,
            deal: f.take("deal")?.u32()?,
        };
        f.done()?;
        Ok(complaint)
    }
}

/// The accused dealer's answer: the box as it dealt it, and its coins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeOpen {
    pub epoch: u64,
    pub dealer: u8,
    pub deal: u32,
    pub to: u8,
    pub coins: [u8; 32],
    pub bx: Vec<u8>,
}
impl Record for HeOpen {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![
            ("v", 1u8.into()),
            ("epoch", self.epoch.into()),
            ("dealer", self.dealer.into()),
            ("deal", self.deal.into()),
            ("to", self.to.into()),
            ("coins", (&self.coins).into()),
            ("box", self.bx.as_slice().into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let open = HeOpen {
            epoch: f.take("epoch")?.uint()?,
            dealer: seat(f.take("dealer")?)?,
            deal: f.take("deal")?.u32()?,
            to: seat(f.take("to")?)?,
            coins: f.take("coins")?.fixed()?,
            bx: sealed_box(f.take("box")?)?,
        };
        f.done()?;
        Ok(open)
    }
}

/// What a dealer did not answer in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PassOn {
    /// No deal of these subsets came. Those whose turn is not the dealer's any more are passed over, and the others count.
    Ranks(Vec<u32>),
    /// No opening came of this box of the dealer's, which somebody complained of.
    Box { deal: u32, to: u8 },
}
/// That a seat has waited long enough for a dealer, by its own clock (§5.4). `f + 1` of these end the wait, and nobody is convicted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HePass {
    pub epoch: u64,
    pub seat: u8,
    pub dealer: u8,
    pub on: PassOn,
}
impl Record for HePass {
    fn to_val(&self) -> Val<'_> {
        let on = match &self.on {
            PassOn::Ranks(ranks) => map(alloc::vec![("ranks", plain(ranks))]),
            PassOn::Box { deal, to } => map(alloc::vec![("deal", (*deal).into()), ("to", (*to).into())]),
        };
        map(alloc::vec![("v", 1u8.into()), ("epoch", self.epoch.into()), ("seat", self.seat.into()), ("dealer", self.dealer.into()), ("on", on)])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let mut o = Fields::of(f.take("on")?)?;
        let on = match o.maybe("ranks") {
            Some(of) => PassOn::Ranks(ranks(of)?),
            None => PassOn::Box { deal: o.take("deal")?.u32()?, to: seat(o.take("to")?)? },
        };
        o.done()?;
        let pass = HePass { epoch: f.take("epoch")?.uint()?, seat: seat(f.take("seat")?)?, dealer: seat(f.take("dealer")?)?, on };
        f.done()?;
        Ok(pass)
    }
}

/// The subsets whose seeds a seat still lacks once the epoch is ready.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeLack {
    pub epoch: u64,
    pub seat: u8,
    pub ranks: Vec<u32>,
}
impl Record for HeLack {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![("v", 1u8.into()), ("epoch", self.epoch.into()), ("seat", self.seat.into()), ("ranks", plain(&self.ranks))])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let lack = HeLack { epoch: f.take("epoch")?.uint()?, seat: seat(f.take("seat")?)?, ranks: ranks(f.take("ranks")?)? };
        f.done()?;
        Ok(lack)
    }
}

/// Another member's answer to a lack: a box from itself with the seeds of these ranks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeHand {
    pub epoch: u64,
    pub seat: u8,
    pub to: u8,
    pub ranks: Vec<u32>,
    pub bx: Vec<u8>,
}
impl Record for HeHand {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![
            ("v", 1u8.into()),
            ("epoch", self.epoch.into()),
            ("seat", self.seat.into()),
            ("to", self.to.into()),
            ("ranks", plain(&self.ranks)),
            ("box", self.bx.as_slice().into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let hand = HeHand {
            epoch: f.take("epoch")?.uint()?,
            seat: seat(f.take("seat")?)?,
            to: seat(f.take("to")?)?,
            ranks: ranks(f.take("ranks")?)?,
            bx: sealed_box(f.take("box")?)?,
        };
        f.done()?;
        Ok(hand)
    }
}
fn plain(ranks: &[u32]) -> Val<'static> {
    Val::Array(ranks.iter().map(|r| (*r).into()).collect())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    /// In the scope's domain there is a final row at this place, whose value has this digest (`records::row_digest`).
    Row { topic: String, path: Vec<u8>, digest: [u8; 32] },
    /// The domain is closed through this author time.
    Final { domain: [u8; 32], at: u64 },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelRequest {
    /// The epoch whose seats are to make the key.
    pub eid: [u8; 32],
    pub scope: Scope,
    /// 1 to 64 bytes.
    pub label: Vec<u8>,
    pub cond: Condition,
}
impl LabelRequest {
    /// Names the label: all that it was asked for with is in it.
    pub fn lid(&self) -> [u8; 32] {
        h("lid", &self.encode())
    }
}
impl Record for LabelRequest {
    fn to_val(&self) -> Val<'_> {
        let cond = match &self.cond {
            Condition::Row { topic, path, digest } => {
                map(alloc::vec![("kind", "row".into()), ("topic", topic.as_str().into()), ("path", path.as_slice().into()), ("digest", digest.into())])
            }
            Condition::Final { domain, at } => map(alloc::vec![("kind", "final".into()), ("domain", domain.into()), ("at", (*at).into())]),
        };
        map(alloc::vec![
            ("v", 1u8.into()),
            ("eid", (&self.eid).into()),
            ("scope", self.scope.to_val()),
            ("label", self.label.as_slice().into()),
            ("cond", cond),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let mut c = Fields::of(f.take("cond")?)?;
        let cond = match c.take("kind")?.text()?.as_str() {
            "row" => Condition::Row { topic: c.take("topic")?.text()?, path: c.take("path")?.bytes()?.into_owned(), digest: c.take("digest")?.fixed()? },
            "final" => Condition::Final { domain: c.take("domain")?.fixed()?, at: c.take("at")?.uint()? },
            _ => return Err(BAD),
        };
        c.done()?;
        let request = LabelRequest {
            eid: f.take("eid")?.fixed()?,
            scope: Scope::from_val(f.take("scope")?)?,
            label: f.take("label")?.bytes()?.into_owned(),
            cond,
        };
        f.done()?;
        if (1..=64).contains(&request.label.len()) { Ok(request) } else { Err(BAD) }
    }
}

/// What a program may ask for by a row of its own state.
pub const SEEN_KINDS: [&str; 3] = ["key", "label", "job"];

/// A row of a domain that the seats serve, as the seat saw it there, final (§12.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeSeen {
    pub seat: u8,
    /// One of `SEEN_KINDS`.
    pub kind: String,
    /// By its name.
    pub domain: String,
    pub topic: String,
    /// As in `records::job_ref`.
    pub path: Vec<u8>,
    /// The bytes of the row's value.
    pub row: Vec<u8>,
}
impl Record for HeSeen {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![
            ("v", 1u8.into()),
            ("seat", self.seat.into()),
            ("kind", self.kind.as_str().into()),
            ("domain", self.domain.as_str().into()),
            ("topic", self.topic.as_str().into()),
            ("path", self.path.as_slice().into()),
            ("row", self.row.as_slice().into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let seen = HeSeen {
            seat: seat(f.take("seat")?)?,
            kind: one_of(f.take("kind")?, &SEEN_KINDS)?,
            domain: f.take("domain")?.text()?,
            topic: f.take("topic")?.text()?,
            path: f.take("path")?.bytes()?.into_owned(),
            row: f.take("row")?.bytes()?.into_owned(),
        };
        f.done()?;
        Ok(seen)
    }
}

/// What a subset's members post one by one (§11.2).
pub const SUBSET_KINDS: [&str; 5] = ["lk-part", "bgv-part", "rkg1", "rkg2", "reseal"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeSubsetMsg {
    /// One of `SUBSET_KINDS`.
    pub kind: String,
    /// The `kid` or `lid` it belongs to; for `reseal` the old `lid`.
    pub reference: [u8; 32],
    pub seat: u8,
    pub items: Vec<(u32, [u8; 32])>,
    /// The payloads of the items, one after the other.
    pub content: String,
}
impl Record for HeSubsetMsg {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![
            ("v", 1u8.into()),
            ("kind", self.kind.as_str().into()),
            ("ref", (&self.reference).into()),
            ("seat", self.seat.into()),
            ("items", ranked(&self.items)),
            ("content", self.content.as_str().into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let msg = HeSubsetMsg {
            kind: one_of(f.take("kind")?, &SUBSET_KINDS)?,
            reference: f.take("ref")?.fixed()?,
            seat: seat(f.take("seat")?)?,
            items: read_ranked(f.take("items")?)?,
            content: content_name(f.take("content")?)?,
        };
        f.done()?;
        Ok(msg)
    }
}

/// What seats confirm of all subsets together (§11.2).
pub const CONFIRM_KINDS: [&str; 4] = ["lk", "bgv", "rkg1", "rlk"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeConfirm {
    /// One of `CONFIRM_KINDS`.
    pub kind: String,
    pub reference: [u8; 32],
    pub seat: u8,
    pub digest: [u8; 32],
    pub content: String,
}
impl Record for HeConfirm {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![
            ("v", 1u8.into()),
            ("kind", self.kind.as_str().into()),
            ("ref", (&self.reference).into()),
            ("seat", self.seat.into()),
            ("digest", (&self.digest).into()),
            ("content", self.content.as_str().into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let msg = HeConfirm {
            kind: one_of(f.take("kind")?, &CONFIRM_KINDS)?,
            reference: f.take("ref")?.fixed()?,
            seat: seat(f.take("seat")?)?,
            digest: f.take("digest")?.fixed()?,
            content: content_name(f.take("content")?)?,
        };
        f.done()?;
        Ok(msg)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeDayRoot {
    pub epoch: u64,
    pub seat: u8,
    pub domain: [u8; 32],
    pub window_ms: u32,
    pub day: u64,
    pub root: [u8; 32],
}
impl Record for HeDayRoot {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![
            ("v", 1u8.into()),
            ("epoch", self.epoch.into()),
            ("seat", self.seat.into()),
            ("domain", (&self.domain).into()),
            ("windowMs", self.window_ms.into()),
            ("day", self.day.into()),
            ("root", (&self.root).into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let msg = HeDayRoot {
            epoch: f.take("epoch")?.uint()?,
            seat: seat(f.take("seat")?)?,
            domain: f.take("domain")?.fixed()?,
            window_ms: f.take("windowMs")?.u32()?,
            day: f.take("day")?.uint()?,
            root: f.take("root")?.fixed()?,
        };
        f.done()?;
        windows_per_day(msg.window_ms)?;
        Ok(msg)
    }
}

/// That somebody wants a window opened (§6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeWant {
    pub domain: [u8; 32],
    /// What the window was sealed under, which the config may not say any more.
    pub window_ms: u32,
    pub day: u64,
    pub window: u32,
}
impl Record for HeWant {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![
            ("v", 1u8.into()),
            ("domain", (&self.domain).into()),
            ("windowMs", self.window_ms.into()),
            ("day", self.day.into()),
            ("window", self.window.into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let want = HeWant {
            domain: f.take("domain")?.fixed()?,
            window_ms: f.take("windowMs")?.u32()?,
            day: f.take("day")?.uint()?,
            window: f.take("window")?.u32()?,
        };
        f.done()?;
        if want.window < windows_per_day(want.window_ms)? { Ok(want) } else { Err(BAD) }
    }
}

/// What a seat's subsets have for a label: `seed_{A,lid}` by rank.
pub type Reveal = ([u8; 32], Vec<(u32, [u8; 32])>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeReveal {
    pub seat: u8,
    /// By rising `lid`, one at least. All are of one epoch, which is for the program to see.
    pub labels: Vec<Reveal>,
}
impl Record for HeReveal {
    fn to_val(&self) -> Val<'_> {
        let labels = self.labels.iter().map(|(lid, seeds)| Val::Array(alloc::vec![lid.into(), ranked(seeds)]));
        map(alloc::vec![("v", 1u8.into()), ("seat", self.seat.into()), ("labels", Val::Array(labels.collect()))])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let labels = f.take("labels")?.array()?.into_iter().map(|l| {
            let (lid, seeds) = l.pair()?;
            Ok((lid.fixed()?, read_ranked(seeds)?))
        });
        let msg = HeReveal { labels: labels.collect::<Result<_>>()?, seat: seat(f.take("seat")?)? };
        f.done()?;
        ascending(msg.labels.iter().map(|l| l.0))?;
        if msg.labels.is_empty() { Err(BAD) } else { Ok(msg) }
    }
}

/// Sealed fields that the `he` program is to open, their labels being open (§7.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeUnseal {
    /// 1 to 8.
    pub kems: Vec<LkemCt>,
}
impl Record for HeUnseal {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![("v", 1u8.into()), ("kems", Val::Array(self.kems.iter().map(Record::to_val).collect()))])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let kems = f.take("kems")?.array()?;
        f.done()?;
        if !(1..=8).contains(&kems.len()) {
            return Err(BAD);
        }
        Ok(HeUnseal { kems: kems.into_iter().map(LkemCt::from_val).collect::<Result<_>>()? })
    }
}
/// The number of a window in its day. There are no more than milliseconds.
fn window(v: Val) -> Result<u32> {
    v.u32().and_then(|w| if u64::from(w) < DAY_MS { Ok(w) } else { Err(BAD) })
}

/// What `lk_encaps` gives (§6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LkemCt {
    pub lid: [u8; 32],
    /// 3,328 bytes: `N` values in the NTT domain.
    pub c1: Vec<u8>,
    /// 832 bytes: 256 coefficients.
    pub c0: Vec<u8>,
}
impl Record for LkemCt {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![("v", 1u8.into()), ("lid", (&self.lid).into()), ("c1", self.c1.as_slice().into()), ("c0", self.c0.as_slice().into())])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let ct = LkemCt { lid: f.take("lid")?.fixed()?, c1: f.take("c1")?.bytes()?.into_owned(), c0: f.take("c0")?.bytes()?.into_owned() };
        f.done()?;
        let p = params(Set::L10);
        crate::ring::unpack_words(p.q[0], p.n, &ct.c1)?;
        crate::ring::unpack_words(p.q[0], crate::lkem::MESSAGE_BITS, &ct.c0)?;
        Ok(ct)
    }
}

/// What stands in place of a sealed entry's payload (§7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedPayload {
    pub day: u64,
    pub window: u32,
    pub kem: LkemCt,
    pub body: Vec<u8>,
}
impl Record for SealedPayload {
    fn to_val(&self) -> Val<'_> {
        map(alloc::vec![
            ("v", 1u8.into()),
            ("day", self.day.into()),
            ("window", self.window.into()),
            ("kem", self.kem.to_val()),
            ("body", self.body.as_slice().into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let sealed = SealedPayload {
            day: f.take("day")?.uint()?,
            window: window(f.take("window")?)?,
            kem: LkemCt::from_val(f.take("kem")?)?,
            body: f.take("body")?.bytes()?.into_owned(),
        };
        f.done()?;
        Ok(sealed)
    }
}

/// Brings the seeds of an open window into the domain that has sealed entries in it (§7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowOpen {
    pub day: u64,
    pub window: u32,
    /// Of every subset, by rank. They have to give the digest in the label's row (`ceremony::opened_digest`).
    pub seeds: Vec<[u8; 32]>,
}
impl Record for WindowOpen {
    fn to_val(&self) -> Val<'_> {
        let seeds = self.seeds.iter().map(|s| s.into());
        map(alloc::vec![("v", 1u8.into()), ("day", self.day.into()), ("window", self.window.into()), ("seeds", Val::Array(seeds.collect()))])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let open = WindowOpen {
            day: f.take("day")?.uint()?,
            window: window(f.take("window")?)?,
            seeds: f.take("seeds")?.array()?.into_iter().map(Val::fixed).collect::<Result<_>>()?,
        };
        f.done()?;
        if SUBSETS.iter().any(|s| *s as usize == open.seeds.len()) { Ok(open) } else { Err(BAD) }
    }
}
