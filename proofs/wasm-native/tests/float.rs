//! The chips for floating point by themselves: their rows give what the reference does, and nothing else can be put into them.

use chronolog_wasm_compiler::softfloat;
use chronolog_wasm_native::{
    bus::Boundary,
    chip::{Chip, Columns},
    float::{self, product, sum},
    system::System,
};
use rand::{Rng, RngExt, SeedableRng, rng, rngs::StdRng};

/// Rows that say on the bus what they worked out. Inputs: on, both operands, the constant, and what the prover finds.
fn sums() -> Chip {
    let mut c = Chip::new("float sums");
    let [on, a, b, k] = std::array::from_fn(|_| c.input());
    let found = c.input_or(float::find_sum(0, 0, 0));
    let [out, way] = float::sum(&mut c, &a, &b, &k, &found);
    c.assert_zero(&on.shr(1));
    c.flush(true, 1, &on, vec![a, b, k, out, way]);
    c
}
fn sum_row(a: u64, b: u64, k: u64) -> Vec<u64> {
    vec![1, a, b, k, float::find_sum(a, b, k)]
}

fn products() -> Chip {
    let mut c = Chip::new("float products");
    let [on, a, b, k] = std::array::from_fn(|_| c.input());
    let idle = float::find_product(0, 0, 0);
    let found = idle.map(|v| c.input_or(v));
    let out = float::product(&mut c, &a, &b, &k, &found);
    c.assert_zero(&on.shr(1));
    c.flush(true, 1, &on, vec![a, b, k, out]);
    c
}
fn product_row(a: u64, b: u64, k: u64) -> Vec<u64> {
    let found = float::find_product(a, b, k);
    [&[1, a, b, k][..], &found].concat()
}

struct Op {
    name: &'static str,
    k: u64,
    /// Whether the operands are `f64`.
    wide: bool,
    reference: fn(u64, u64) -> u64,
}
const fn op(name: &'static str, k: u64, wide: bool, reference: fn(u64, u64) -> u64) -> Op {
    Op {
        name,
        k,
        wide,
        reference,
    }
}
macro_rules! f32s {
    ($f:path) => {
        |a, b| $f(a as u32, b as u32) as u64
    };
}
/// Where a row goes if its comparison holds: any bits, the first and the last among them.
const WAY: u64 = 0xa5_3c71;
const fn so(so: u64, narrow: bool) -> u64 {
    sum::compare(so, narrow) | WAY << sum::WHERE
}
macro_rules! compared {
    ($t:ident, $bits:ident, $op:tt) => {
        |a, b| ($t::from_bits(a as $bits) $op $t::from_bits(b as $bits)) as u64
    };
}
/// A sum that isn't rounded up: what the nearest one lacks says whether that is it.
fn cut(a: u64, b: u64) -> u64 {
    let (x, y) = (f64::from_bits(a), f64::from_bits(b));
    if x.abs().min(y.abs()) > 2f64.powi(900) && x.abs().max(y.abs()) < f64::INFINITY {
        // So that nothing on the way is too large
        let quarter = |v: f64| (v / 4.0).to_bits();
        return (f64::from_bits(cut(quarter(x), quarter(y))) * 4.0).to_bits();
    }
    let sum = x + y;
    let more = sum - x;
    let rest = (x - (sum - more)) + (y - more);
    match () {
        _ if sum.is_nan() => 0x7ff8 << 48,
        _ if sum.is_infinite() => sum.to_bits(),
        _ if rest != 0.0 && (rest > 0.0) != (sum > 0.0) => sum.to_bits() - 1,
        _ => sum.to_bits(),
    }
}
const NE: u64 = sum::EQUAL | sum::NOT;
const LE: u64 = sum::LESS | sum::EQUAL;
/// Comparisons, the lesser and the greater of two, and sums that aren't rounded.
const ORDERS: [Op; 16] = [
    op(
        "f64.eq",
        so(sum::EQUAL, false),
        true,
        compared!(f64, u64, ==),
    ),
    op("f64.ne", so(NE, false), true, compared!(f64, u64, !=)),
    op("f64.lt", so(sum::LESS, false), true, compared!(f64, u64, <)),
    op("f64.le", so(LE, false), true, compared!(f64, u64, <=)),
    op(
        "not f64.lt",
        so(sum::LESS | sum::NOT, false),
        true,
        |a, b| !(f64::from_bits(a) < f64::from_bits(b)) as u64,
    ),
    op(
        "f32.eq",
        so(sum::EQUAL, true),
        false,
        compared!(f32, u32, ==),
    ),
    op("f32.ne", so(NE, true), false, compared!(f32, u32, !=)),
    op("f32.lt", so(sum::LESS, true), false, compared!(f32, u32, <)),
    op("f32.le", so(LE, true), false, compared!(f32, u32, <=)),
    op("not f32.le", so(LE | sum::NOT, true), false, |a, b| {
        !(f32::from_bits(a as u32) <= f32::from_bits(b as u32)) as u64
    }),
    op("f64.min", sum::pick(false, false), true, softfloat::f64_min),
    op("f64.max", sum::pick(true, false), true, softfloat::f64_max),
    op(
        "f32.min",
        sum::pick(false, true),
        false,
        f32s!(softfloat::f32_min),
    ),
    op(
        "f32.max",
        sum::pick(true, true),
        false,
        f32s!(softfloat::f32_max),
    ),
    op("f64.add, cut", sum::DIRECTED, true, cut),
    op("f64.sub, cut", sum::DIRECTED | sum::SUB, true, |a, b| {
        cut(a, b ^ 1 << 63)
    }),
];
/// Where a row goes that says `out`.
fn way(k: u64, out: u64) -> u64 {
    if sum::compares(k) {
        out * (k >> sum::WHERE & 0xff_ffff)
    } else {
        0
    }
}
const SUMS: [Op; 7] = [
    op("f64.add", sum::F64, true, softfloat::f64_add),
    op("f64.sub", sum::F64 | sum::SUB, true, softfloat::f64_sub),
    op("f32.add", sum::F32, false, f32s!(softfloat::f32_add)),
    op(
        "f32.sub",
        sum::F32 | sum::SUB,
        false,
        f32s!(softfloat::f32_sub),
    ),
    op("f64.promote", sum::TO_F64, false, |a, _| {
        softfloat::f64_promote_f32(a as u32)
    }),
    op("f32.demote", sum::DOWN, true, |a, _| {
        softfloat::f32_demote_f64(a) as u64
    }),
    // Of whole numbers, whose sum isn't between 0 and 1. Two f64 have an exact sum in 128 bits then
    op("sum of f64 to f32", sum::F64_TO_F32, true, |a, b| {
        let whole = f64::from_bits(a) as i128 + f64::from_bits(b) as i128;
        (whole as f32).to_bits() as u64
    }),
];

fn products_of() -> [Op; 6] {
    let k = product::flags;
    [
        op("f64.mul", k(product::MUL, false), true, softfloat::f64_mul),
        op(
            "f32.mul",
            k(product::MUL, true),
            false,
            f32s!(softfloat::f32_mul),
        ),
        op("f64.div", k(product::DIV, false), true, softfloat::f64_div),
        op(
            "f32.div",
            k(product::DIV, true),
            false,
            f32s!(softfloat::f32_div),
        ),
        op("f64.sqrt", k(product::SQRT, false), true, |a, _| {
            softfloat::f64_sqrt(a)
        }),
        op("f32.sqrt", k(product::SQRT, true), false, |a, _| {
            softfloat::f32_sqrt(a as u32) as u64
        }),
    ]
}

/// Zeros, subnormal numbers, infinities, NaNs with payloads and what lies at the borders of rounding, with both signs.
fn awkward(wide: bool) -> Vec<u64> {
    let (m, sign, last) = if wide {
        (52, 1u64 << 63, 2047u64)
    } else {
        (23, 1 << 31, 255)
    };
    let (bias, one) = (last / 2, 1u64 << m);
    let mut exponents = vec![
        0,
        1,
        2,
        3,
        bias - 1,
        bias,
        bias + 1,
        bias + 2,
        bias + 29,
        bias + 30,
        bias + 31,
        bias + 63,
        bias + m - 1,
        bias + m,
        bias + m + 1,
        bias + m + 2,
        last - 2,
        last - 1,
        last,
    ];
    if wide {
        exponents.extend([873, 874, 895, 896, 897, 898, 1150, 1151]);
    }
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
        one / 4 * 3,
        1 << (m / 2),
        (1 << (m / 2)) - 1,
    ];
    exponents
        .iter()
        .flat_map(|e| fractions.map(|f| e << m | f))
        .flat_map(|v| [v, v | sign])
        .collect()
}
/// Any bits, and exponents that lie close to each other.
fn random(r: &mut StdRng, wide: bool) -> [u64; 2] {
    let (m, last) = if wide { (52, 2047u64) } else { (23, 255) };
    let mut one = |e: u64| {
        let f = r.random::<u64>() >> r.random_range(0..64) << r.random_range(0..64);
        (r.random::<bool>() as u64) << (m + if wide { 11 } else { 8 }) | e << m | f & ((1 << m) - 1)
    };
    let mut other = StdRng::seed_from_u64(one(0));
    let e = other.random_range(0..=last);
    let near = (e as i64 + other.random_range(-70i64..70)).clamp(0, last as i64) as u64;
    match other.random_range(0..4) {
        0 => [one(e), one(other.random_range(0..=last))],
        1 => [one(last / 2 + e % 32), one(last / 2 + near % 32)],
        _ => [one(e), one(near)],
    }
}
/// Pairs whose exact result lies beside a number of the format, or beside the middle between two, by one bit that can be at any place.
fn beside(r: &mut StdRng, wide: bool) -> [u64; 2] {
    let (m, bias) = if wide { (52, 1023u64) } else { (23, 127) };
    let e = r.random_range(m + 3..2 * bias - 1);
    let a = e << m | r.random::<u64>() & ((1 << m) - 1);
    // What is added: half of the last place or not, and one bit further below
    let down = r.random_range(1..=m);
    let half = r.random::<bool>();
    let b = if half {
        (e - m - 1) << m | 1 << (m - down)
    } else {
        (e - m - 1).saturating_sub(down) << m
    };
    let sign = |on: bool| (on as u64) << if wide { 63 } else { 31 };
    [a | sign(r.random()), b | sign(r.random())]
}

fn seed() -> u64 {
    let seed = std::env::var("SEED").map_or_else(|_| rng().next_u64(), |v| v.parse().unwrap());
    println!("SEED={seed}");
    seed
}

fn pairs(op: &Op, r: &mut StdRng, n: usize) -> Vec<[u64; 2]> {
    let one = matches!(
        op.name,
        "f64.promote" | "f32.demote" | "f32.sqrt" | "f64.sqrt"
    );
    let all = awkward(op.wide);
    let mut out: Vec<[u64; 2]> = if one {
        all.iter().map(|a| [*a, *a]).collect()
    } else {
        all.iter()
            .flat_map(|a| all.iter().map(|b| [*a, *b]))
            .collect()
    };
    for i in 0..n {
        out.push(match i % 3 {
            0 => random(r, op.wide),
            1 => beside(r, op.wide),
            _ if op.name == "f32.demote" => {
                // What a narrower number leaves out, with one bit set or two
                let below = [1u64 << 28, 0][r.random_range(0..2)] ^ 1 << r.random_range(0..29);
                let v = r.random_range(860..1160) << 52 | (r.random::<u64>() >> 41) << 29 | below;
                [v | (r.random::<bool>() as u64) << 63; 2]
            }
            _ if op.wide => [r.random(), r.random()],
            _ => [r.random::<u32>() as u64, r.random::<u32>() as u64],
        });
    }
    if one {
        out.iter_mut().for_each(|p| p[1] = p[0]);
    }
    if ORDERS.iter().any(|o| o.name == op.name) {
        // The same, the same but for the sign, and one bit apart
        let last = if op.wide { 64 } else { 32 };
        let near = out
            .clone()
            .into_iter()
            .step_by(7)
            .map(|[a, _]| match r.random_range(0..4) {
                0 => [a, a],
                1 => [a, a ^ 1 << (last - 1)],
                2 => [a, (a + 1) & (u64::MAX >> (64 - last))],
                _ => [a, a ^ 1 << r.random_range(0..last)],
            });
        out.extend(near.collect::<Vec<_>>());
    }
    if op.k == sum::F64_TO_F32 {
        let mut whole = |v: u64| {
            let v = (v >> r.random_range(0..12)) as i64 >> r.random_range(0..63);
            (v as f64).to_bits()
        };
        out.iter_mut().for_each(|p| *p = p.map(&mut whole));
    }
    out
}

/// Every row holds and says what the reference does.
fn agrees(chip: &Chip, op: &Op, all: &[[u64; 2]], row: fn(u64, u64, u64) -> Vec<u64>, out: usize) {
    for part in all.chunks(1 << 15) {
        let rows: Vec<u64> = part.iter().flat_map(|[a, b]| row(*a, *b, op.k)).collect();
        let log = part.len().next_power_of_two().ilog2() as usize;
        let columns = chip.fill(&rows, log);
        if let Err(e) = chip.check(&columns) {
            let row: usize = e
                .split(' ')
                .skip_while(|w| *w != "row")
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            panic!("{}: {e}: {:x?}", op.name, part.get(row));
        }
        let said = &chip.flushes[0].words[out];
        for (i, [a, b]) in part.iter().enumerate() {
            let (got, want) = (columns.eval(said, i), (op.reference)(*a, *b));
            assert_eq!(
                got, want,
                "{} of {a:#x} and {b:#x}: {got:#x} and not {want:#x}",
                op.name
            );
            if let Some(to) = chip.flushes[0].words.get(out + 1) {
                assert_eq!(columns.eval(to, i), way(op.k, want), "{}", op.name);
            }
        }
    }
}

/// Factors, and dividends for a divisor, whose result lies beside a number or the middle between two.
fn beside_product(r: &mut StdRng, op: &Op) -> [u64; 2] {
    let (m, bias) = if op.wide { (52, 1023u64) } else { (23, 127) };
    let one = 1u64 << m;
    let mut exponent = || r.random_range(bias - m / 2..bias + m / 2) << m;
    let (e, f) = (exponent(), exponent());
    // The middle between two numbers has one bit more than they have
    let middle = (one | r.random::<u64>() & (one - 1)) << 1 | r.random::<bool>() as u64;
    let near = |x: u128, r: &mut StdRng| {
        // To the bits that a number has, and one of those beside it
        let down = 127 - x.leading_zeros() as u64 - m;
        ((x >> down) as u64 + r.random_range(0..3) - 1).clamp(one, 2 * one - 1) - one
    };
    if op.name.ends_with("sqrt") {
        let x = near(middle as u128 * middle as u128, r) | e;
        return [x, x];
    }
    let by = one | r.random::<u64>() & (one - 1) | 1;
    if op.name.ends_with("div") {
        return [near(middle as u128 * by as u128, r) | e, by - one | f];
    }
    // A product whose lowest bits are half of a last place, or nothing, and one bit somewhere
    let mut inverse = 1u64;
    for _ in 0..6 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(by.wrapping_mul(inverse)));
    }
    let end = (r.random::<bool>() as u64) << (m - r.random_range(0..2)) ^ 1 << r.random_range(0..m);
    let x = end.wrapping_mul(inverse) & (one - 1) | one;
    [x - one | e, by - one | f]
}

#[test]
fn products_are_those_of_the_reference() {
    let mut r = StdRng::seed_from_u64(seed());
    let n = std::env::var("ROUNDS").map_or(1 << 16, |v| v.parse().unwrap());
    let chip = products();
    println!("{} words, {} conjunctions", chip.n_words(), chip.n_ands());
    for op in &products_of() {
        let mut all = pairs(op, &mut r, n);
        all.extend((0..n).map(|_| beside_product(&mut r, op)));
        agrees(&chip, op, &all, product_row, 3);
        println!("{}: {} pairs", op.name, all.len());
    }
}

#[test]
fn sums_are_those_of_the_reference() {
    let mut r = StdRng::seed_from_u64(seed());
    let n = std::env::var("ROUNDS").map_or(1 << 16, |v| v.parse().unwrap());
    let chip = sums();
    println!("{} words, {} conjunctions", chip.n_words(), chip.n_ands());
    for op in SUMS.iter().chain(&ORDERS) {
        let all = pairs(op, &mut r, n);
        agrees(&chip, op, &all, sum_row, 3);
        println!("{}: {} pairs", op.name, all.len());
    }
}

/// Of a chip: its operations, how a row begins, and what the prover finds that decides the rest, as names, first bits and lengths. All else that it finds follows from these.
type Choices = [(&'static str, usize, usize)];
const OF_SUMS: &Choices = &[
    ("how far down", 0, 14),
    ("how far up", 14, 14),
    ("which is alone", 28, 1),
    ("a difference", 29, 1),
    ("infinities that differ", 30, 1),
    ("the exponent", 31, 12),
    ("the last place", 43, 2),
    ("infinite", 45, 2),
    ("no number", 47, 2),
    ("the sign", 51, 1),
    ("less", 53, 1),
    ("equal", 54, 1),
    ("whether it is asked for", 55, 2),
    ("the first one", 57, 1),
    ("whether it holds", 63, 1),
];
const OF_PRODUCTS: &Choices = &[
    ("how far up", 0, 6),
    ("how far up, the other", 6, 6),
    ("how far down", 12, 14),
    ("the exponent", 26, 12),
    ("the other exponent", 38, 16),
    ("too small", 54, 1),
    ("zero", 55, 2),
    ("infinite, or nothing", 57, 1),
    ("a fraction", 58, 1),
    ("what is known", 59, 14),
    ("a parity", 73, 1),
    ("how it is too small", 74, 2),
    ("rounding", 76, 4),
    ("infinite", 80, 3),
    ("nothing", 83, 1),
    ("an f32", 84, 2),
    ("the sign", 86, 3),
    ("the quotient", 128, 64),
];

/// Someone who changes one thing that the prover finds, and then whatever else makes fewer constraints break, until none does or nothing helps. Whoever gets that far has to say the same as the reference.
fn cheat(
    chip: &Chip,
    op: &Op,
    [a, b]: [u64; 2],
    row: fn(u64, u64, u64) -> Vec<u64>,
    all: &Choices,
    r: &mut StdRng,
) -> bool {
    let honest = row(a, b, op.k);
    let mut own = honest.clone();
    let (_, from, len) = all[r.random_range(0..all.len())];
    let flip = |row: &mut Vec<u64>, i: usize| row[4 + i / 64] ^= 1 << (i % 64);
    match r.random_range(0..3) {
        // A little more or less, as a number
        0 if len > 1 => {
            let word = &mut own[4 + from / 64];
            let mask = (u64::MAX >> (64 - len)) << (from % 64);
            let by = r.random_range(1..4u64) << (from % 64);
            let to = if r.random() {
                word.wrapping_add(by)
            } else {
                word.wrapping_sub(by)
            };
            *word = *word & !mask | to & mask;
        }
        1 => (from..from + len).for_each(|i| {
            if r.random() {
                flip(&mut own, i)
            }
        }),
        _ => flip(&mut own, from + r.random_range(0..len)),
    }
    let said = &chip.flushes[0].words[3];
    let bits = 64 * (honest.len() - 4);
    let free: Vec<usize> = (0..bits)
        .filter(|i| !(from..from + len).contains(i))
        .collect();
    let log = (free.len() + 1).next_power_of_two().ilog2() as usize;
    let mut before = u32::MAX;
    loop {
        let mut rows = own.clone();
        for i in &free {
            let mut other = own.clone();
            flip(&mut other, *i);
            rows.extend(other);
        }
        let columns = chip.fill(&rows, log);
        let broken = |i: usize| chip.broken_bits(&columns, i);
        let best = (0..=free.len()).min_by_key(|i| broken(*i)).unwrap();
        if broken(best) == 0 {
            let (got, want) = (columns.eval(said, best), (op.reference)(a, b));
            assert_eq!(
                got,
                want,
                "{} of {a:#x} and {b:#x} by {:x?}",
                op.name,
                &rows[best * own.len()..][..own.len()]
            );
            if let Some(to) = chip.flushes[0].words.get(4) {
                assert_eq!(columns.eval(to, best), way(op.k, want), "{}", op.name);
            }
            return own[4..] != honest[4..] || best > 0;
        }
        if broken(best) >= before {
            return false;
        }
        before = broken(best);
        own = rows[best * own.len()..][..own.len()].to_vec();
    }
}

fn nobody_cheats(chip: &Chip, ops: &[Op], row: fn(u64, u64, u64) -> Vec<u64>, all: &Choices) {
    let mut r = StdRng::seed_from_u64(seed());
    let n = std::env::var("CHEATS").map_or(300, |v| v.parse().unwrap());
    for op in ops {
        let of = pairs(op, &mut r, 3000);
        let mut around = 0;
        for _ in 0..n {
            let pair = of[r.random_range(0..of.len())];
            around += cheat(chip, op, pair, row, all, &mut r) as usize;
        }
        println!(
            "{}: of {n} changes {around} were made good, and said the same",
            op.name
        );
    }
}
#[test]
fn nobody_cheats_with_sums() {
    nobody_cheats(&sums(), &SUMS, sum_row, OF_SUMS);
}
#[test]
fn nobody_cheats_with_orders() {
    nobody_cheats(&sums(), &ORDERS, sum_row, OF_SUMS);
}
#[test]
fn nobody_cheats_with_products() {
    nobody_cheats(&products(), &products_of(), product_row, OF_PRODUCTS);
}

/// Every word that a row commits to beside its operands follows from them: another bit in it breaks a constraint, or is one that nothing reads. Those lie at the end of what the prover finds.
#[test]
fn every_word_is_bound() {
    let mut r = StdRng::seed_from_u64(seed());
    let all: [(Chip, Vec<Op>, fn(u64, u64, u64) -> Vec<u64>); 2] = [
        (sums(), SUMS.into_iter().chain(ORDERS).collect(), sum_row),
        (products(), products_of().into_iter().collect(), product_row),
    ];
    for (chip, ops, row) in all {
        let mut idle = std::collections::BTreeSet::new();
        for op in &ops {
            let of = pairs(op, &mut r, 1000);
            for _ in 0..40 {
                let [a, b] = of[r.random_range(0..of.len())];
                let columns = chip.fill(&row(a, b, op.k), 0);
                assert_eq!(chip.broken_bits(&columns, 0), 0);
                let want = (op.reference)(a, b);
                for w in 4..chip.n_words() {
                    for i in 0..64 {
                        let mut other = columns.clone();
                        other.words[w] ^= 1 << i;
                        if chip.broken_bits(&other, 0) == 0 {
                            idle.insert(64 * (w - 4) + i);
                            assert_eq!(other.eval(&chip.flushes[0].words[3], 0), want);
                            if let Some(to) = chip.flushes[0].words.get(4) {
                                assert_eq!(other.eval(to, 0), way(op.k, want));
                            }
                        }
                    }
                }
            }
        }
        println!("{}: these bits said nothing: {idle:?}", chip.name);
    }
}

/// A proof of these rows, whatever they are, for what they say.
fn holds(tables: &[Vec<u64>; 2], change: impl Fn(&mut [Columns]), hiding: bool) -> bool {
    let chips = [sums(), products()];
    let mut columns: Vec<_> = chips
        .iter()
        .zip(tables)
        .map(|(c, rows)| c.fill(rows, 3))
        .collect();
    change(&mut columns);
    let mut pull = vec![];
    for (c, t) in chips.iter().zip(&columns) {
        let f = &c.flushes[0];
        let there = (0..1 << 3).filter(|i| t.eval(&f.on, *i) == 1);
        pull.extend(there.map(|i| (1, f.words.iter().map(|w| t.eval(w, i)).collect())));
    }
    let boundary = Boundary { push: vec![], pull };
    let system = System::new(chips.map(|c| (c, 3)).into(), 1, hiding, 1);
    let proof = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        system.prove(&[], &boundary, |_| columns.clone(), rng())
    }));
    // With hiding nobody gets a proof out of the honest prover if there is none
    assert!(hiding || proof.is_ok());
    proof.is_ok_and(|p| system.verify(&[], &boundary, &p).is_ok())
}

/// One thing at a time that whoever makes the rows could choose otherwise, in a whole proof.
#[test]
fn proofs_hold_for_what_the_reference_says() {
    let f = f64::to_bits;
    let (mul, div, root) = (
        product::flags(product::MUL, false),
        product::flags(product::DIV, false),
        product::flags(product::SQRT, false),
    );
    let tables = [
        [
            sum_row(f(1.5), f(0.1), sum::F64),
            sum_row(f(1.0), f(0.9999), sum::SUB),
            sum_row(1, 0x4330_0000_0000_0000, sum::F64),
            sum_row(0x7ff0_0000_0000_0007, f(1.0), sum::F64),
            sum_row(f(-0.0), f(0.0), so(sum::LESS, false)),
            sum_row(f(f64::INFINITY), f(f64::INFINITY), so(sum::EQUAL, false)),
            sum_row(f64::NAN.to_bits(), f(1.0), so(LE, false)),
            sum_row(f(0.0), f(-0.0), sum::pick(false, false)),
        ]
        .concat(),
        [
            product_row(f(0.1), f(0.3), mul),
            product_row(f(1.0), f(3.0), div),
            product_row(f(2.0), f(2.0), root),
            product_row(1, 1, mul),
            product_row(f(-1.0), f(-1.0), root),
        ]
        .concat(),
    ];
    // Which table and row, and what is changed: an input (after on, a, b and the constant), or any word
    let changes: [(&str, usize, usize, usize, u64); 23] = [
        ("moved down by one more", 0, 0, 4, 1),
        ("moved up by one more", 0, 1, 4, 1 << 14),
        ("near, though far", 0, 2, 4, 1 << 7),
        ("equal, though it isn't", 0, 1, 4, 1 << 54),
        ("another exponent", 0, 0, 4, 1 << 32),
        ("rounded the other way", 0, 0, 4, 1 << 43),
        ("a number after all", 0, 3, 4, 1 << 47),
        ("a NaN with another payload", 0, 3, usize::MAX, 1 << 3),
        ("a NaN with a sign", 0, 3, 4, 1 << 51),
        ("-0 below +0", 0, 4, 4, 1 << 63 | 1 << 55),
        (
            "-0 below +0, from further back",
            0,
            4,
            4,
            1 << 63 | 1 << 55 | 1 << 53,
        ),
        ("infinities that aren't equal", 0, 5, 4, 1 << 63 | 1 << 56),
        ("a NaN that is less", 0, 6, 4, 1 << 63 | 1 << 55),
        ("a NaN that is equal", 0, 6, 4, 1 << 63 | 1 << 56 | 1 << 54),
        ("+0 as the lesser one", 0, 7, 4, 1 << 57),
        ("a comparison that holds, only at the end", 0, 4, 4, 1 << 63),
        ("a first bit elsewhere", 1, 0, 4, 1),
        ("another quotient", 1, 1, 6, 1),
        ("another root", 1, 2, 6, 3),
        ("not too small", 1, 3, 4, 1 << 54),
        ("rounded up", 1, 0, 5, 1 << 15),
        ("the root of a negative number", 1, 4, 5, 1),
        ("another operand", 1, 0, 1, 1),
    ];
    for hiding in [false, true] {
        assert!(holds(&tables, |_| {}, hiding));
        for (what, table, row, word, by) in &changes {
            let broken = |t: &mut [Columns]| {
                let columns = &mut t[*table];
                let n = columns.words.len() >> columns.log_rows;
                let word = if *word == usize::MAX { n - 1 } else { *word };
                columns.words[(word << columns.log_rows) + row] ^= by;
            };
            assert!(!holds(&tables, broken, hiding), "{what}");
        }
    }
}
