//! WebAssembly's whole-number instructions, made of gates. What a program holds in a register has 64 bits here; an `i32` is the lower half of it, with zeros above.

use crate::gate::{mask, Gate, Values};
use crate::Why;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bin {
    Eq,
    Ne,
    LtS,
    LtU,
    GtS,
    GtU,
    LeS,
    LeU,
    GeS,
    GeU,
    Add,
    Sub,
    Mul,
    DivS,
    DivU,
    RemS,
    RemU,
    And,
    Or,
    Xor,
    Shl,
    ShrS,
    ShrU,
    Rotl,
    Rotr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Un {
    Eqz,
    Clz,
    Ctz,
    Popcnt,
    /// The sign of its lowest so many bits goes on above them.
    SignFrom(u8),
    /// Only its lowest so many bits.
    Low(u8),
}

pub fn slice<X: Values>(x: &mut X, of: X::V, low: u8, width: u8) -> X::V {
    x.gate(Gate::Slice { of, low, width })
}
pub fn concat<X: Values>(x: &mut X, low: X::V, low_width: u8, high: X::V, high_width: u8) -> X::V {
    x.gate(Gate::Concat { low, low_width, high, high_width })
}
/// To the 64 bits of a register, with zeros above.
pub fn widen<X: Values>(x: &mut X, v: X::V, width: u8) -> X::V {
    if width >= 64 {
        return v;
    }
    let zero = x.number(0);
    concat(x, v, width, zero, 64 - width)
}
fn not<X: Values>(x: &mut X, bit: X::V) -> X::V {
    let one = x.number(1);
    x.gate(Gate::Xor { width: 1, a: bit, b: one })
}
fn or<X: Values>(x: &mut X, width: u8, a: X::V, b: X::V) -> X::V {
    let one_of = x.gate(Gate::Xor { width, a, b });
    let both = x.gate(Gate::And { width, a, b });
    x.gate(Gate::Xor { width, a: one_of, b: both })
}
/// Whether a register isn't 0, as one bit.
pub fn holds<X: Values>(x: &mut X, v: X::V) -> X::V {
    let zero = x.number(0);
    let none = x.gate(Gate::Equal { width: 64, a: v, b: zero });
    not(x, none)
}
fn less<X: Values>(x: &mut X, width: u8, a: X::V, b: X::V) -> X::V {
    x.gate(Gate::Less { width, a, b })
}
/// With the top bit turned round, numbers with a sign have the order of those without.
fn less_signed<X: Values>(x: &mut X, width: u8, a: X::V, b: X::V) -> X::V {
    let top = x.number(1u64 << (width - 1));
    let a = x.gate(Gate::Xor { width, a, b: top });
    let b = x.gate(Gate::Xor { width, a: b, b: top });
    less(x, width, a, b)
}

pub fn bin<X: Values>(x: &mut X, op: Bin, width: u8, lhs: X::V, rhs: X::V) -> Result<X::V, Why> {
    let a = slice(x, lhs, 0, width);
    let b = slice(x, rhs, 0, width);
    let bit = match op {
        Bin::Eq => x.gate(Gate::Equal { width, a, b }),
        Bin::Ne => {
            let same = x.gate(Gate::Equal { width, a, b });
            not(x, same)
        }
        Bin::LtU => less(x, width, a, b),
        Bin::GtU => less(x, width, b, a),
        Bin::LeU => {
            let more = less(x, width, b, a);
            not(x, more)
        }
        Bin::GeU => {
            let under = less(x, width, a, b);
            not(x, under)
        }
        Bin::LtS => less_signed(x, width, a, b),
        Bin::GtS => less_signed(x, width, b, a),
        Bin::LeS => {
            let more = less_signed(x, width, b, a);
            not(x, more)
        }
        Bin::GeS => {
            let under = less_signed(x, width, a, b);
            not(x, under)
        }
        _ => {
            let v = reckon(x, op, width, a, b)?;
            return Ok(widen(x, v, width));
        }
    };
    Ok(widen(x, bit, 1))
}

fn reckon<X: Values>(x: &mut X, op: Bin, width: u8, a: X::V, b: X::V) -> Result<X::V, Why> {
    Ok(match op {
        Bin::Add => x.gate(Gate::Add { width, a, b }),
        Bin::Sub => x.gate(Gate::Sub { width, a, b }),
        Bin::Mul => x.gate(Gate::Mul { width, a, b }),
        Bin::And => x.gate(Gate::And { width, a, b }),
        Bin::Or => or(x, width, a, b),
        Bin::Xor => x.gate(Gate::Xor { width, a, b }),
        Bin::DivU | Bin::RemU => {
            let d = match x.known(b) {
                Some(d) => d,
                None => return Err(Why::Divisor),
            };
            if d == 0 {
                return Err(Why::DivideByZero);
            }
            let (quotient, rest) = divide(x, width, a, d);
            if matches!(op, Bin::DivU) {
                quotient
            } else {
                rest
            }
        }
        Bin::DivS | Bin::RemS => return divide_signed(x, matches!(op, Bin::DivS), width, a, b),
        _ => shift(x, op, width, a, b),
    })
}

/// Quotient and rest by a known number that isn't 0.
fn divide<X: Values>(x: &mut X, width: u8, a: X::V, d: u64) -> (X::V, X::V) {
    if let Some(n) = x.known(a) {
        let quotient = x.number(n / d);
        let rest = x.number(n % d);
        return (quotient, rest);
    }
    if d & (d - 1) == 0 {
        let k = d.trailing_zeros() as u8;
        let zero = x.number(0);
        if k == 0 {
            return (a, zero);
        }
        let high = slice(x, a, k, width - k);
        let quotient = concat(x, high, width - k, zero, k);
        let low = slice(x, a, 0, k);
        let rest = concat(x, low, k, zero, width - k);
        return (quotient, rest);
    }
    // As on paper, bit by bit. `rest` is always less than `d`. Twice as much may not fit into the width: its top bit says so
    let by = x.number(d);
    let can_overflow = d > 1u64 << (width - 1);
    let mut rest = x.number(0);
    let mut quotient = x.number(0);
    let mut done = 0u8;
    while done < width {
        let bit = slice(x, a, width - 1 - done, 1);
        let low = slice(x, rest, 0, width - 1);
        let next = concat(x, bit, 1, low, width - 1);
        let under = less(x, width, next, by);
        let mut fits = not(x, under);
        if can_overflow {
            let top = slice(x, rest, width - 1, 1);
            fits = or(x, 1, top, fits);
        }
        let without = x.gate(Gate::Sub { width, a: next, b: by });
        rest = x.gate(Gate::Select { width, on: fits, then: without, other: next });
        quotient = if done == 0 { fits } else { concat(x, fits, 1, quotient, done) };
        done += 1;
    }
    (quotient, rest)
}

fn negate_if<X: Values>(x: &mut X, width: u8, on: X::V, v: X::V) -> X::V {
    let zero = x.number(0);
    let negated = x.gate(Gate::Sub { width, a: zero, b: v });
    x.gate(Gate::Select { width, on, then: negated, other: v })
}

fn divide_signed<X: Values>(x: &mut X, quotient: bool, width: u8, a: X::V, b: X::V) -> Result<X::V, Why> {
    let d = match x.known(b) {
        Some(d) => d,
        None => return Err(Why::Divisor),
    };
    if d == 0 {
        return Err(Why::DivideByZero);
    }
    let top = 1u64 << (width - 1);
    if d == mask(width) {
        // By -1
        if !quotient {
            return Ok(x.number(0));
        }
        // Whether the smallest number is divided decides whether the program goes on
        return match x.known(a) {
            None => Err(Why::Divisor),
            Some(n) if n == top => Err(Why::Overflow),
            Some(n) => Ok(x.number(0u64.wrapping_sub(n) & mask(width))),
        };
    }
    let below = d & top != 0;
    let size = if below { 0u64.wrapping_sub(d) & mask(width) } else { d };
    let sign = slice(x, a, width - 1, 1);
    let positive = negate_if(x, width, sign, a);
    let (q, r) = divide(x, width, positive, size);
    if !quotient {
        // The rest has the sign of what was divided
        return Ok(negate_if(x, width, sign, r));
    }
    let turned = if below { not(x, sign) } else { sign };
    Ok(negate_if(x, width, turned, q))
}

fn shift<X: Values>(x: &mut X, op: Bin, width: u8, a: X::V, by: X::V) -> X::V {
    if let Some(n) = x.known(by) {
        return shift_by(x, op, width, a, (n % width as u64) as u8);
    }
    // Each bit of a hidden distance decides about one shift
    let mut v = a;
    let mut bit = 0u8;
    while 1u8 << bit < width {
        let on = slice(x, by, bit, 1);
        let moved = shift_by(x, op, width, v, 1u8 << bit);
        v = x.gate(Gate::Select { width, on, then: moved, other: v });
        bit += 1;
    }
    v
}

fn shift_by<X: Values>(x: &mut X, op: Bin, width: u8, v: X::V, n: u8) -> X::V {
    if n == 0 {
        return v;
    }
    let rest = width - n;
    match op {
        Bin::Shl => {
            let zero = x.number(0);
            let kept = slice(x, v, 0, rest);
            concat(x, zero, n, kept, rest)
        }
        Bin::Rotl => {
            let out = slice(x, v, rest, n);
            let kept = slice(x, v, 0, rest);
            concat(x, out, n, kept, rest)
        }
        Bin::Rotr => {
            let out = slice(x, v, 0, n);
            let kept = slice(x, v, n, rest);
            concat(x, kept, rest, out, n)
        }
        Bin::ShrS => {
            let sign = slice(x, v, width - 1, 1);
            let above = x.gate(Gate::Spread { bit: sign, width: n });
            let kept = slice(x, v, n, rest);
            concat(x, kept, rest, above, n)
        }
        _ => {
            let zero = x.number(0);
            let kept = slice(x, v, n, rest);
            concat(x, kept, rest, zero, n)
        }
    }
}

pub fn un<X: Values>(x: &mut X, op: Un, width: u8, src: X::V) -> X::V {
    let a = slice(x, src, 0, width);
    match op {
        Un::Eqz => {
            let zero = x.number(0);
            let none = x.gate(Gate::Equal { width, a, b: zero });
            widen(x, none, 1)
        }
        Un::Clz => zeros_above(x, width, a),
        Un::Ctz => {
            // The same of its bits in the other order, which costs nothing
            let mut turned = slice(x, a, width - 1, 1);
            let mut have = 1u8;
            while have < width {
                let bit = slice(x, a, width - 1 - have, 1);
                turned = concat(x, turned, have, bit, 1);
                have += 1;
            }
            zeros_above(x, width, turned)
        }
        Un::Popcnt => ones(x, width, a),
        Un::SignFrom(from) => {
            let low = slice(x, a, 0, from);
            let sign = slice(x, a, from - 1, 1);
            let above = x.gate(Gate::Spread { bit: sign, width: width - from });
            let v = concat(x, low, from, above, width - from);
            widen(x, v, width)
        }
        Un::Low(bits) => {
            let low = slice(x, a, 0, bits);
            widen(x, low, bits)
        }
    }
}

/// Halves it again and again: if the upper half is empty, that many zeros are counted, and the lower half takes its place.
fn zeros_above<X: Values>(x: &mut X, width: u8, a: X::V) -> X::V {
    let zero = x.number(0);
    let mut v = a;
    let mut count = zero;
    let mut bits = 0u8;
    let mut half = width / 2;
    while half > 0 {
        let upper = slice(x, v, width - half, half);
        let empty = x.gate(Gate::Equal { width: half, a: upper, b: zero });
        let moved = shift_by(x, Bin::Shl, width, v, half);
        v = x.gate(Gate::Select { width, on: empty, then: moved, other: v });
        count = if bits == 0 { empty } else { concat(x, empty, 1, count, bits) };
        bits += 1;
        half /= 2;
    }
    let top = slice(x, v, width - 1, 1);
    let none = not(x, top);
    let count = concat(x, count, bits, zero, 7 - bits);
    let one_more = concat(x, none, 1, zero, 6);
    let sum = x.gate(Gate::Add { width: 7, a: count, b: one_more });
    widen(x, sum, 7)
}

/// Adds its bits in pairs, then the pairs, and so on.
fn ones<X: Values>(x: &mut X, width: u8, a: X::V) -> X::V {
    let zero = x.number(0);
    let mut sums = [zero; 64];
    let mut n = 0usize;
    while n < width as usize {
        sums[n] = slice(x, a, n as u8, 1);
        n += 1;
    }
    let mut bits = 1u8;
    while n > 1 {
        let mut i = 0usize;
        while i < n / 2 {
            let l = concat(x, sums[2 * i], bits, zero, 1);
            let r = concat(x, sums[2 * i + 1], bits, zero, 1);
            sums[i] = x.gate(Gate::Add { width: bits + 1, a: l, b: r });
            i += 1;
        }
        n /= 2;
        bits += 1;
    }
    widen(x, sums[0], bits)
}
