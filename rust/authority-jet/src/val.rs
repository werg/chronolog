//! Canonical deterministic Datalog values, wire codec, and logical fuel meter.
//!
//! Zero external crates, zero randomized hashing (`BTreeMap`/`BTreeSet` only).

use core::cmp::Ordering;
use core::fmt::Write as _;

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
            (Val::Int(a), Val::Int(b)) => a.checked_add(*b).map(Val::Int),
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
            (Val::Int(a), Val::Int(b)) => a.checked_sub(*b).map(Val::Int),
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
            (Val::Int(a), Val::Int(b)) => a.checked_mul(*b).map(Val::Int),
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
                    a.checked_div(*b).map(Val::Int)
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
                    a.checked_rem(*b).map(Val::Int)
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
            Val::Int(a) => a.checked_neg().map(Val::Int),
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
        Val::Tuple(_) => out.push('n'),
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
                    Val::Int(n) => acc = acc.checked_add(*n)?,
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
