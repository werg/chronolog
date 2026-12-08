//! Canonical deterministic Datalog values, wire codec, and logical fuel meter.
//!
//! Zero external crates, zero randomized hashing (`BTreeMap`/`BTreeSet` only).

use core::cmp::Ordering;
use core::fmt::Write as _;
use std::cell::Cell;

/// Runtime conditions under which the jet refuses to answer instead of diverging from
/// `reference.ts` (surfaced to the host as `jet_evaluate()` error codes).
pub const ERR_INT_OVERFLOW: i32 = -4;
pub const ERR_RECORD_ORDER: i32 = -5;
pub const ERR_UNENCODABLE: i32 = -6;

thread_local! {
    static REFUSAL: Cell<i32> = const { Cell::new(0) };
}

/// Record the first refusal of this evaluation (the evaluation is then aborted).
pub fn refuse(code: i32) {
    REFUSAL.with(|r| {
        if r.get() == 0 {
            r.set(code);
        }
    });
}

pub fn take_refusal() -> i32 {
    REFUSAL.with(|r| r.replace(0))
}

pub fn has_refusal() -> bool {
    REFUSAL.with(|r| r.get() != 0)
}

/// i128 arithmetic: the reference has arbitrary precision, so an overflow is a refusal, never "no match".
#[inline]
fn checked_int(r: Option<i128>) -> Option<Val> {
    match r {
        Some(v) => Some(Val::Int(v)),
        None => {
            refuse(ERR_INT_OVERFLOW);
            None
        }
    }
}

pub const CANONICAL_NAN_BITS: u64 = 0x7ff8_0000_0000_0000;

#[inline]
pub fn normalize_f64_bits(bits: u64) -> u64 {
    let f = f64::from_bits(bits);
    if f.is_nan() {
        CANONICAL_NAN_BITS
    } else if f == 0.0 {
        0
    } else {
        bits
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Val {
    Null,
    Bool(bool),
    Int(i128),
    Float(u64),
    Str(String),
    Bytes(Vec<u8>),
    Record(Vec<u8>),
    Tuple(Vec<Val>),
}

impl Val {
    #[inline]
    pub fn kind_rank(&self) -> u8 {
        match self {
            Val::Null => 0,
            Val::Bool(_) => 1,
            Val::Int(_) => 2,
            Val::Float(_) => 3,
            Val::Str(_) => 4,
            Val::Bytes(_) => 5,
            Val::Record(_) => 6,
            Val::Tuple(_) => 7,
        }
    }

    /// Typed ordered comparison matching `compareOrderedValues` in `packages/datalog/src/values.ts`.
    /// Returns `None` when types differ or are unordered (`Null`, `Bool`, `Record`, or `NaN`).
    pub fn cmp_ordered(&self, other: &Self) -> Option<Ordering> {
        match (self, other) {
            (Val::Int(a), Val::Int(b)) => Some(a.cmp(b)),
            (Val::Float(ab), Val::Float(bb)) => {
                let af = f64::from_bits(*ab);
                let bf = f64::from_bits(*bb);
                if af.is_nan() || bf.is_nan() {
                    None
                } else {
                    af.partial_cmp(&bf)
                }
            }
            (Val::Str(a), Val::Str(b)) => Some(a.as_bytes().cmp(b.as_bytes())),
            (Val::Bytes(a), Val::Bytes(b)) => Some(a.cmp(b)),
            _ => None,
        }
    }

    #[inline]
    pub fn lt_ordered(&self, other: &Self) -> bool {
        matches!(self.cmp_ordered(other), Some(Ordering::Less))
    }

    #[inline]
    pub fn le_ordered(&self, other: &Self) -> bool {
        matches!(
            self.cmp_ordered(other),
            Some(Ordering::Less | Ordering::Equal)
        )
    }

    #[inline]
    pub fn gt_ordered(&self, other: &Self) -> bool {
        matches!(self.cmp_ordered(other), Some(Ordering::Greater))
    }

    #[inline]
    pub fn ge_ordered(&self, other: &Self) -> bool {
        matches!(
            self.cmp_ordered(other),
            Some(Ordering::Greater | Ordering::Equal)
        )
    }

    pub fn add(&self, other: &Self) -> Option<Val> {
        match (self, other) {
            (Val::Int(a), Val::Int(b)) => checked_int(a.checked_add(*b)),
            (Val::Float(ab), Val::Float(bb)) => {
                let r = f64::from_bits(*ab) + f64::from_bits(*bb);
                if r.is_finite() {
                    Some(Val::Float(normalize_f64_bits(r.to_bits())))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn sub(&self, other: &Self) -> Option<Val> {
        match (self, other) {
            (Val::Int(a), Val::Int(b)) => checked_int(a.checked_sub(*b)),
            (Val::Float(ab), Val::Float(bb)) => {
                let r = f64::from_bits(*ab) - f64::from_bits(*bb);
                if r.is_finite() {
                    Some(Val::Float(normalize_f64_bits(r.to_bits())))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn mul(&self, other: &Self) -> Option<Val> {
        match (self, other) {
            (Val::Int(a), Val::Int(b)) => checked_int(a.checked_mul(*b)),
            (Val::Float(ab), Val::Float(bb)) => {
                let r = f64::from_bits(*ab) * f64::from_bits(*bb);
                if r.is_finite() {
                    Some(Val::Float(normalize_f64_bits(r.to_bits())))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Mathematical floor division for tumbling window buckets (`computeBucket`).
    pub fn bucket(&self, window_ms: i128) -> Option<Val> {
        if window_ms <= 0 {
            return None;
        }
        match self {
            Val::Int(t) => Some(Val::Int(t.div_euclid(window_ms))),
            _ => None,
        }
    }

    pub fn div(&self, other: &Self) -> Option<Val> {
        match (self, other) {
            (Val::Int(a), Val::Int(b)) => {
                if *b == 0 {
                    None
                } else {
                    // Truncating division like JS `BigInt` `/`.
                    checked_int(a.checked_div(*b))
                }
            }
            (Val::Float(ab), Val::Float(bb)) => {
                let bf = f64::from_bits(*bb);
                if bf == 0.0 {
                    return None;
                }
                let r = f64::from_bits(*ab) / bf;
                if r.is_finite() {
                    Some(Val::Float(normalize_f64_bits(r.to_bits())))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn rem(&self, other: &Self) -> Option<Val> {
        match (self, other) {
            (Val::Int(a), Val::Int(b)) => {
                if *b == 0 {
                    None
                } else {
                    checked_int(a.checked_rem(*b))
                }
            }
            (Val::Float(ab), Val::Float(bb)) => {
                let bf = f64::from_bits(*bb);
                if bf == 0.0 {
                    return None;
                }
                let r = f64::from_bits(*ab) % bf;
                if r.is_finite() {
                    Some(Val::Float(normalize_f64_bits(r.to_bits())))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn neg(&self) -> Option<Val> {
        match self {
            Val::Int(a) => checked_int(a.checked_neg()),
            Val::Float(ab) => {
                let r = -f64::from_bits(*ab);
                if r.is_finite() {
                    Some(Val::Float(normalize_f64_bits(r.to_bits())))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn max_val(&self, other: &Self) -> Option<Val> {
        match self.cmp_ordered(other) {
            Some(Ordering::Greater | Ordering::Equal) => Some(self.clone()),
            Some(Ordering::Less) => Some(other.clone()),
            None => None,
        }
    }

    pub fn min_val(&self, other: &Self) -> Option<Val> {
        match self.cmp_ordered(other) {
            Some(Ordering::Less | Ordering::Equal) => Some(self.clone()),
            Some(Ordering::Greater) => Some(other.clone()),
            None => None,
        }
    }
}

impl Ord for Val {
    fn cmp(&self, other: &Self) -> Ordering {
        let lk = self.kind_rank();
        let rk = other.kind_rank();
        if lk != rk {
            return lk.cmp(&rk);
        }
        match (self, other) {
            (Val::Null, Val::Null) => Ordering::Equal,
            (Val::Bool(a), Val::Bool(b)) => a.cmp(b),
            (Val::Int(a), Val::Int(b)) => a.cmp(b),
            (Val::Float(ab), Val::Float(bb)) => {
                let af = f64::from_bits(*ab);
                let bf = f64::from_bits(*bb);
                match (af.is_nan(), bf.is_nan()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => af.total_cmp(&bf),
                }
            }
            (Val::Str(a), Val::Str(b)) => a.as_bytes().cmp(b.as_bytes()),
            (Val::Bytes(a), Val::Bytes(b)) => a.cmp(b),
            (Val::Record(a), Val::Record(b)) => a.cmp(b),
            (Val::Tuple(a), Val::Tuple(b)) => a.cmp(b),
            _ => Ordering::Equal,
        }
    }
}

impl PartialOrd for Val {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn escape_wire_str(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
}

fn encode_hex(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

pub fn encode_wire_val(val: &Val, out: &mut String) {
    match val {
        Val::Null => out.push('n'),
        Val::Bool(false) => out.push_str("b:0"),
        Val::Bool(true) => out.push_str("b:1"),
        Val::Int(n) => {
            let _ = write!(out, "i:{n}");
        }
        Val::Float(bits) => {
            let norm = normalize_f64_bits(*bits);
            let _ = write!(out, "f:{norm:016x}");
        }
        Val::Str(s) => {
            out.push_str("s:");
            escape_wire_str(s, out);
        }
        Val::Bytes(b) => {
            out.push_str("h:");
            encode_hex(b, out);
        }
        Val::Record(b) => {
            out.push_str("r:");
            encode_hex(b, out);
        }
        Val::Tuple(_) => {
            // `reference.ts` materializes a tuple as the record `{ "0000": e0, "0001": e1, ... }`.
            let mut bytes = Vec::new();
            if encode_canonical(val, &mut bytes) {
                out.push_str("r:");
                encode_hex(&bytes, out);
            } else {
                refuse(ERR_UNENCODABLE);
                out.push('n');
            }
        }
    }
}

fn cbor_head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

/// Canonical CBOR integer (RFC 8949 preferred serialization; bignum tags 2/3 beyond 64 bits),
/// byte-identical to `@chronolog/canonical`.
fn cbor_int(n: i128, out: &mut Vec<u8>) {
    let (major, mag) = if n >= 0 {
        (0u8, n as u128)
    } else {
        (1u8, (-1 - n) as u128)
    };
    if mag <= u64::MAX as u128 {
        cbor_head(major, mag as u64, out);
        return;
    }
    let be = mag.to_be_bytes();
    let first = be.iter().position(|b| *b != 0).unwrap_or(be.len() - 1);
    cbor_head(6, if major == 0 { 2 } else { 3 }, out);
    cbor_head(2, (be.len() - first) as u64, out);
    out.extend_from_slice(&be[first..]);
}

/// `encodeValue(v)` from `packages/datalog/src/values.ts`: the tagged canonical CBOR array.
/// Returns `false` for values the jet cannot encode canonically.
pub fn encode_canonical(val: &Val, out: &mut Vec<u8>) -> bool {
    match val {
        Val::Null => {
            out.push(0x81);
            out.push(0x00);
        }
        Val::Bool(b) => {
            out.extend_from_slice(&[0x82, 0x01, if *b { 0xf5 } else { 0xf4 }]);
        }
        Val::Int(n) => {
            out.extend_from_slice(&[0x82, 0x02]);
            cbor_int(*n, out);
        }
        Val::Float(bits) => {
            out.extend_from_slice(&[0x82, 0x03, 0x48]);
            out.extend_from_slice(&normalize_f64_bits(*bits).to_be_bytes());
        }
        Val::Str(s) => {
            out.extend_from_slice(&[0x82, 0x04]);
            cbor_head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        Val::Bytes(b) => {
            out.extend_from_slice(&[0x82, 0x05]);
            cbor_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        Val::Record(b) => out.extend_from_slice(b),
        Val::Tuple(elems) => {
            // Keys "0000".."9999" all have length 4, so canonical (length-first) key order is index order.
            if elems.len() > 10_000 {
                return false;
            }
            out.extend_from_slice(&[0x82, 0x06]);
            cbor_head(5, elems.len() as u64, out);
            for (i, e) in elems.iter().enumerate() {
                let key = format!("{i:04}");
                cbor_head(3, 4, out);
                out.extend_from_slice(key.as_bytes());
                if !encode_canonical(e, out) {
                    return false;
                }
            }
        }
    }
    true
}

/// Field count of a canonical record (`len(record)`), read from its CBOR map head.
pub fn record_len(bytes: &[u8]) -> Option<i128> {
    if bytes.len() < 3 || bytes[0] != 0x82 || bytes[1] != 0x06 || bytes[2] >> 5 != 5 {
        return None;
    }
    let info = bytes[2] & 0x1f;
    let rest = &bytes[3..];
    let n: u64 = match info {
        0..=23 => info as u64,
        24 => *rest.first()? as u64,
        25 => u16::from_be_bytes(rest.get(..2)?.try_into().ok()?) as u64,
        26 => u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as u64,
        27 => u64::from_be_bytes(rest.get(..8)?.try_into().ok()?),
        _ => return None,
    };
    Some(n as i128)
}

/// True when ordering `val` would need record order (`compareValues` sorts record entries; the jet
/// only has canonical bytes), which the jet refuses.
pub fn needs_record_order(val: &Val) -> bool {
    match val {
        Val::Record(_) => true,
        Val::Tuple(elems) => elems.iter().any(needs_record_order),
        _ => false,
    }
}

pub struct FuelMeter {
    pub steps: i64,
    pub budget: i64,
    pub exhausted: bool,
}

impl FuelMeter {
    pub fn new(budget: i64) -> Self {
        Self {
            steps: 0,
            budget,
            exhausted: false,
        }
    }

    #[inline]
    pub fn step(&mut self) -> Result<(), ()> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.budget {
            self.exhausted = true;
            Err(())
        } else {
            Ok(())
        }
    }
}

pub fn sum_vals(values: &[Val]) -> Option<Val> {
    if values.is_empty() {
        return Some(Val::Int(0));
    }
    match &values[0] {
        Val::Int(_) => {
            let mut acc: i128 = 0;
            for v in values {
                match v {
                    Val::Int(n) => match acc.checked_add(*n) {
                        Some(v) => acc = v,
                        None => {
                            refuse(ERR_INT_OVERFLOW);
                            return None;
                        }
                    },
                    _ => return None,
                }
            }
            Some(Val::Int(acc))
        }
        Val::Float(_) => {
            let mut acc: f64 = 0.0;
            for v in values {
                match v {
                    Val::Float(bits) => acc += f64::from_bits(*bits),
                    _ => return None,
                }
            }
            if acc.is_finite() {
                Some(Val::Float(normalize_f64_bits(acc.to_bits())))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn min_vals<'a>(mut iter: impl Iterator<Item = &'a Val>) -> Option<Val> {
    let first = iter.next()?;
    let mut best = first;
    for v in iter {
        match v.cmp_ordered(best)? {
            Ordering::Less => best = v,
            Ordering::Equal | Ordering::Greater => {}
        }
    }
    Some(best.clone())
}

pub fn max_vals<'a>(mut iter: impl Iterator<Item = &'a Val>) -> Option<Val> {
    let first = iter.next()?;
    let mut best = first;
    for v in iter {
        match v.cmp_ordered(best)? {
            Ordering::Greater => best = v,
            Ordering::Equal | Ordering::Less => {}
        }
    }
    Some(best.clone())
}
