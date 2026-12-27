//! Every operation gives the bits that the reference gives: for all special values and the borders of every rounding in pairs, and for random ones. `ROUNDS` times 2^16 random operands for each
//! operation, by default 64; `SEED` repeats a run.

use chronolog_wasm_compiler::{
    abi::TrapKind,
    rv64im::{eval_host_conv, eval_host_float_bin, eval_host_float_un},
};
use chronolog_wasm_native_float::{self as float, F32, F64, Trap};
use rand::{RngExt, SeedableRng, rngs::StdRng};

type One = (&'static str, fn(u64) -> u64, Box<dyn Fn(u64) -> u64>, bool);
type Two = (&'static str, fn(u64, u64) -> u64, u32, bool);

/// The reference's numbers for its operations (`rv64im.rs`), with the kind of operand: 32 or 64 bits.
fn ones() -> Vec<One> {
    let un = |id| Box::new(move |a| eval_host_float_un(id, a)) as Box<dyn Fn(u64) -> u64>;
    let conv = |id| Box::new(move |a| eval_host_conv(id, a).unwrap()) as Box<dyn Fn(u64) -> u64>;
    let low = |id| {
        Box::new(move |a| eval_host_conv(id, a).unwrap() & 0xffff_ffff) as Box<dyn Fn(u64) -> u64>
    };
    macro_rules! ones { ($($wide:literal $f:expr, $r:expr;)*) => { vec![$((stringify!($f), $f as fn(u64) -> u64, $r, $wide)),*] }; }
    ones! {
        false float::abs::<F32>, un(0);
        false float::neg::<F32>, un(1);
        false float::ceil::<F32>, un(2);
        false float::floor::<F32>, un(3);
        false float::trunc::<F32>, un(4);
        false float::nearest::<F32>, un(5);
        false float::sqrt::<F32>, un(6);
        true float::abs::<F64>, un(7);
        true float::neg::<F64>, un(8);
        true float::ceil::<F64>, un(9);
        true float::floor::<F64>, un(10);
        true float::trunc::<F64>, un(11);
        true float::nearest::<F64>, un(12);
        true float::sqrt::<F64>, un(13);
        false float::from_i32::<F32>, conv(8);
        false float::from_u32::<F32>, conv(9);
        true float::from_i64::<F32>, conv(10);
        true float::from_u64::<F32>, conv(11);
        true float::demote, conv(12);
        false float::from_i32::<F64>, conv(13);
        false float::from_u32::<F64>, conv(14);
        true float::from_i64::<F64>, conv(15);
        true float::from_u64::<F64>, conv(16);
        false float::promote, conv(17);
        false float::sat_i32::<F32>, low(18);
        false float::sat_u32::<F32>, low(19);
        true float::sat_i32::<F64>, low(20);
        true float::sat_u32::<F64>, low(21);
        false float::sat_i64::<F32>, conv(22);
        false float::sat_u64::<F32>, conv(23);
        true float::sat_i64::<F64>, conv(24);
        true float::sat_u64::<F64>, conv(25);
    }
}
fn twos() -> Vec<Two> {
    macro_rules! twos { ($($id:literal $f:ident)*) => { vec![$(
        (concat!("f32 ", stringify!($f)), float::$f::<F32> as fn(u64, u64) -> u64, $id, false),
        (concat!("f64 ", stringify!($f)), float::$f::<F64> as fn(u64, u64) -> u64, $id + 13, true)
    ),*] }; }
    twos!(0 eq 1 ne 2 lt 3 gt 4 le 5 ge 6 add 7 sub 8 mul 9 div 10 min 11 max 12 copysign)
}
type Trapping = (&'static str, fn(u64) -> Result<u64, Trap>, u32, bool, u64);
fn trapping() -> Vec<Trapping> {
    macro_rules! traps { ($($id:literal $f:ident $t:ty, $wide:literal $all:literal;)*) => { vec![$((concat!(stringify!($f), " ", stringify!($t)), float::$f::<$t> as fn(u64) -> _, $id, $wide, $all)),*] }; }
    traps! {
        0 to_i32 F32, false 0xffff_ffff;
        1 to_u32 F32, false 0xffff_ffff;
        2 to_i32 F64, true 0xffff_ffff;
        3 to_u32 F64, true 0xffff_ffff;
        4 to_i64 F32, false 0xffff_ffff_ffff_ffff;
        5 to_u64 F32, false 0xffff_ffff_ffff_ffff;
        6 to_i64 F64, true 0xffff_ffff_ffff_ffff;
        7 to_u64 F64, true 0xffff_ffff_ffff_ffff;
    }
}

/// Every exponent that matters with fractions at their borders, both signs, NaNs with payloads, and whole numbers at theirs.
fn special(wide: bool) -> Vec<u64> {
    let (m, bias, last) = if wide {
        (52, 1023i64, 2047)
    } else {
        (23, 127, 255)
    };
    let one = 1u64 << m;
    let fractions = [
        0,
        1,
        2,
        3,
        one / 2 - 1,
        one / 2,
        one / 2 + 1,
        one - 2,
        one - 1,
        one / 3,
    ];
    let near = [0, 1, 2, 31, 32, 33, 63, 64, 65, m, m + 1, m + 2].map(|e| e as i64);
    let mut exponents: Vec<i64> = near
        .iter()
        .flat_map(|e| [bias + e, bias - e, *e, last - e])
        .collect();
    if wide {
        // Where an f32 begins and ends
        exponents.extend([
            1023 - 127,
            1023 - 126,
            1023 + 127,
            1023 + 128,
            1023 - 149,
            1023 - 150,
            1023 - 151,
        ]);
    }
    exponents.retain(|e| (0..=last).contains(e));
    exponents.sort_unstable();
    exponents.dedup();
    let mut all: Vec<u64> = exponents
        .iter()
        .flat_map(|e| fractions.map(|f| (*e as u64) << m | f))
        .collect();
    all.extend(
        (0..64)
            .flat_map(|i| [1u64 << i, (1 << i) - 1, (1 << i) + 1])
            .filter(|v| wide || v >> 32 == 0),
    );
    if wide {
        all.extend((23..32).flat_map(|i| {
            [
                896u64 << 52 | 1 << i,
                1100 << 52 | 1 << i,
                1100 << 52 | 3 << i,
                (1100 << 52) | ((1 << i) - 1),
            ]
        }));
    }
    let sign = if wide { 1 << 63 } else { 1 << 31 };
    all.extend(all.clone().iter().map(|v| v ^ sign));
    all.sort_unstable();
    all.dedup();
    all
}

fn below(rng: &mut StdRng, n: u64) -> u64 {
    rng.random::<u64>() & ((1 << n) - 1)
}
/// What is added is half of the last place or nothing, and one bit further below, at any place: so a rounding that doesn't look at all bits is found out.
fn beside_sum(rng: &mut StdRng, wide: bool) -> (u64, u64) {
    let (m, bias, top) = if wide { (52, 1023, 63) } else { (23, 127, 31) };
    let e = rng.random_range(2 * m + 3..2 * bias - 1);
    let down = rng.random_range(1..=m);
    let small = if rng.random() {
        (e - m - 1) << m | 1 << (m - down)
    } else {
        (e - m - 1 - down) << m
    };
    let signs: (bool, bool) = (rng.random(), rng.random());
    (
        e << m | below(rng, m) | (signs.0 as u64) << top,
        small | (signs.1 as u64) << top,
    )
}
/// Factors whose product has half of a last place and one bit below it, or only that one.
fn beside_product(rng: &mut StdRng, wide: bool) -> (u64, u64) {
    let (m, bias) = if wide { (52, 1023) } else { (23, 127) };
    let one = 1u64 << m;
    let by = one | below(rng, m) | 1;
    let inverse = (0..6).fold(1u64, |x, _| {
        x.wrapping_mul(2u64.wrapping_sub(by.wrapping_mul(x)))
    });
    let half = rng.random_range(0..2u64) << (m - rng.random_range(0..2));
    let end = half ^ 1 << rng.random_range(0..m);
    let a = end.wrapping_mul(inverse) & (one - 1);
    let mut e = || rng.random_range(bias / 2 + 2..bias + bias / 2) << m;
    (a | e(), by - one | e())
}
/// A dividend for a divisor, or a square, whose quotient or root lies as near as can be to the middle between two numbers.
fn beside_quotient(rng: &mut StdRng, wide: bool) -> (u64, u64) {
    let (m, bias) = if wide { (52, 1023) } else { (23, 127) };
    let one = 1u64 << m;
    let middle = (one | below(rng, m)) as u128 * 2 + 1;
    let by = one | below(rng, m);
    let of = middle * if rng.random() { middle } else { by as u128 };
    let bits = 127 - of.leading_zeros() as u64;
    let near = (of >> (bits - m)) as u64 + rng.random_range(0..3) - 1;
    let mut e = || rng.random_range(bias / 2 + 2..bias + bias / 2) << m;
    (near.clamp(one, 2 * one - 1) - one | e(), by - one | e())
}
/// Whole numbers, and `f64` that become `f32`, that end behind the last place in half of it or nothing, and one bit further below.
fn beside_whole(rng: &mut StdRng) -> (u64, u64) {
    let one = |rng: &mut StdRng, bits: u64, m: u64| {
        let rest = bits - m;
        let half = rng.random_range(0..2u64) << (rest - 1);
        below(rng, m) << rest | half ^ 1 << rng.random_range(0..rest)
    };
    let m = [23, 52][rng.random_range(0..2)];
    let whole = 1 << 63 | one(rng, 63, m);
    let e: u64 = rng.random_range(870..1155);
    (
        whole >> rng.random_range(0..40),
        e << 52 | one(rng, 52, 23),
    )
}

/// Random operands: any bits, near each other, few bits set, small whole numbers, and what lies beside the borders of rounding.
fn random(rng: &mut StdRng, wide: bool) -> (u64, u64) {
    let all = if wide { u64::MAX } else { 0xffff_ffff };
    let m = if wide { 52 } else { 23 };
    let (a, b): (u64, u64) = (rng.random(), rng.random());
    let (a, b) = match rng.random_range(0..10) {
        0 => (a, b),
        1 => (a, a ^ b >> rng.random_range(1..64)),
        2 => (
            a,
            a ^ (b & 1) << (m + if wide { 11 } else { 8 })
                ^ (rng.random_range(0..4u64) << m)
                ^ (b % 16),
        ),
        3 => (
            a & u64::MAX << rng.random_range(0..64),
            b & u64::MAX << rng.random_range(0..64),
        ),
        4 if wide => (
            (a as i64 >> rng.random_range(0..64)) as f64,
            (b as i64 >> rng.random_range(0..64)) as f64,
        )
            .into_bits(),
        4 => (
            (a as i64 >> rng.random_range(0..64)) as f32,
            (b as i64 >> rng.random_range(0..64)) as f32,
        )
            .into_bits(),
        5 => beside_sum(rng, wide),
        6 => beside_product(rng, wide),
        7 => beside_quotient(rng, wide),
        8 => beside_whole(rng),
        // Subnormal and just above
        _ => (a & ((8 << m) - 1), b & ((8 << m) - 1)),
    };
    (a & all, b & all)
}
trait IntoBits {
    fn into_bits(self) -> (u64, u64);
}
impl IntoBits for (f64, f64) {
    fn into_bits(self) -> (u64, u64) {
        (self.0.to_bits(), self.1.to_bits())
    }
}
impl IntoBits for (f32, f32) {
    fn into_bits(self) -> (u64, u64) {
        (self.0.to_bits() as u64, self.1.to_bits() as u64)
    }
}

fn number(name: &str, or: u64) -> u64 {
    std::env::var(name).map_or(or, |v| v.parse().unwrap())
}

#[test]
fn every_operation_gives_the_bits_of_the_reference() {
    let seed = number("SEED", rand::random());
    let rounds = number("ROUNDS", 64);
    println!("SEED={seed} ROUNDS={rounds}");
    let mut pairs = [0u64; 2];
    let see =
        |a: u64, b: Option<u64>, wide: bool, ones: &[One], twos: &[Two], trapping: &[Trapping]| {
            let Some(b) = b else {
                for (name, ours, theirs, w) in ones {
                    if *w == wide {
                        let (x, y) = (ours(a), theirs(a));
                        assert_eq!(x, y, "{name} of {a:#x}: {x:#x} and {y:#x}, SEED={seed}");
                    }
                }
                for (name, ours, id, w, all) in trapping {
                    if *w == wide {
                        let x = ours(a).map_err(|t| match t {
                            Trap::NoNumber => TrapKind::InvalidConversionToInteger,
                            Trap::TooLarge => TrapKind::IntegerOverflow,
                        });
                        let y = eval_host_conv(*id, a).map(|v| v & all);
                        assert_eq!(x, y, "{name} of {a:#x}, SEED={seed}");
                    }
                }
                return;
            };
            for (name, ours, id, w) in twos {
                if *w == wide {
                    let (x, y) = (ours(a, b), eval_host_float_bin(*id, a, b));
                    assert_eq!(
                        x, y,
                        "{name} of {a:#x} and {b:#x}: {x:#x} and {y:#x}, SEED={seed}"
                    );
                }
            }
        };
    let (ones, twos, trapping) = (ones(), twos(), trapping());
    assert_eq!((ones.len(), twos.len(), trapping.len()), (32, 26, 8));
    for wide in [false, true] {
        let all = special(wide);
        for a in &all {
            see(*a, None, wide, &ones, &twos, &trapping);
            for b in &all {
                see(*a, Some(*b), wide, &ones, &twos, &trapping);
            }
        }
        pairs[wide as usize] = (all.len() * all.len()) as u64;
    }
    std::thread::scope(|s| {
        for t in 0..4 {
            s.spawn(move || {
                let (ones, twos, trapping) = (self::ones(), self::twos(), self::trapping());
                let mut rng = StdRng::seed_from_u64(seed ^ t);
                for _ in 0..rounds << 14 {
                    for wide in [false, true] {
                        let (a, b) = random(&mut rng, wide);
                        see(a, None, wide, &ones, &twos, &trapping);
                        see(b, None, wide, &ones, &twos, &trapping);
                        see(a, Some(b), wide, &ones, &twos, &trapping);
                    }
                }
            });
        }
    });
    println!(
        "special pairs: {pairs:?}, random operands for each operation: {}",
        rounds << 16
    );
}

/// Every f32 there is, for what takes only one. Some minutes, so it runs when asked: `--ignored`.
#[test]
#[ignore = "4 billion operands"]
fn every_f32() {
    std::thread::scope(|s| {
        for t in 0..6u64 {
            s.spawn(move || {
                let (ones, trapping) = (ones(), trapping());
                for a in (t..1 << 32).step_by(6) {
                    for (name, ours, theirs, _) in ones.iter().filter(|o| !o.3) {
                        assert_eq!(ours(a), theirs(a), "{name} of {a:#x}");
                    }
                    for (name, ours, id, _, all) in trapping.iter().filter(|o| !o.3) {
                        assert_eq!(
                            ours(a).ok(),
                            eval_host_conv(*id, a).ok().map(|v| v & all),
                            "{name} of {a:#x}"
                        );
                    }
                }
            });
        }
    });
}
