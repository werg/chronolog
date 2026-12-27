//! `costs <probe.wasm> [<other.wasm> <name,name..>]`: what each operation costs in the machine, beside its call. The probe's operations have numbers in the order that `each!` gives; those from other libraries come after them.
//! The numbers are ordinary ones: from a thousandth to a thousand, both signs, with all bits of the fraction. Every answer is compared with the same routine run natively.
//! Another module speaks as the probe does, and has the operations that are named from number 1 on.

use binius_frontend::CircuitBuilder;
use chronolog_wasm_compiler::{TargetArch, compile_module, softfloat};
use chronolog_wasm_native::{
    lower,
    machine::{Program, Runs, chips},
};
use chronolog_wasm_native_float::{self as float, F32, F64};
use rand::{RngExt, SeedableRng, rngs::StdRng};

const PAIRS: usize = 2048;

type Native = Box<dyn Fn(u64, u64) -> u64>;
/// Name, whether the operand is a whole number or a float, whether it has 64 bits, and the routine.
type Op = (String, bool, bool, Native);

fn ops() -> Vec<Op> {
    macro_rules! ops {
        (one: $($one:ident)*; two: $($two:ident)*; may_trap: $($trap:ident)*;) => {
            vec![
                ("nothing".into(), false, true, Box::new(|a, _| a) as Native),
                $(op(stringify!($one), false, |a, _| float::$one::<F32>(a)), op(stringify!($one), true, |a, _| float::$one::<F64>(a)),)*
                $(op(stringify!($two), false, |a, b| float::$two::<F32>(a, b)), op(stringify!($two), true, |a, b| float::$two::<F64>(a, b)),)*
                $(op(stringify!($trap), false, |a, _| float::$trap::<F32>(a).unwrap()), op(stringify!($trap), true, |a, _| float::$trap::<F64>(a).unwrap()),)*
                ("f64 promote".into(), false, false, Box::new(|a, _| float::promote(a)) as Native),
                ("f32 demote".into(), false, true, Box::new(|a, _| float::demote(a)) as Native),
                ("n bodies".into(), true, false, Box::new(|_, _| 0u64) as Native),
            ]
        };
    }
    fn op(name: &str, wide: bool, f: fn(u64, u64) -> u64) -> Op {
        let of = if wide { "f64" } else { "f32" };
        let (whole, operand) = match name.strip_prefix("from_") {
            Some(kind) => (true, kind.ends_with("64")),
            None => (false, wide),
        };
        (format!("{of} {name}"), whole, operand, Box::new(f))
    }
    float::each!(ops)
}
/// What the probe has with `--features others`, in its order, and which of ours does the same.
const OTHERS: [(&str, &str); 24] = [
    ("compiler-builtins", "f64 add"),
    ("softfloat", "f64 add"),
    ("compiler-builtins", "f64 mul"),
    ("softfloat", "f64 mul"),
    ("compiler-builtins", "f64 div"),
    ("softfloat", "f64 div"),
    ("libm", "f64 sqrt"),
    ("softfloat", "f64 sqrt"),
    ("libm", "f64 trunc"),
    ("libm", "f64 floor"),
    ("softfloat", "f64 floor"),
    ("compiler-builtins", "f32 add"),
    ("softfloat", "f32 add"),
    ("compiler-builtins", "f32 mul"),
    ("softfloat", "f32 mul"),
    ("compiler-builtins", "f32 div"),
    ("softfloat", "f32 div"),
    ("libm", "f32 sqrt"),
    ("compiler-builtins", "f64 lt"),
    ("compiler-builtins", "f64 from_u64"),
    ("compiler-builtins", "f64 from_u32"),
    ("compiler-builtins", "f64 to_i64"),
    ("compiler-builtins", "f32 demote"),
    ("compiler-builtins", "f64 promote"),
];

/// Zeros, subnormal numbers, infinities, NaNs with payloads and what lies at the borders of rounding, with both signs, and some of any bits.
fn awkward(wide: bool) -> Vec<u64> {
    let (m, sign, last) = if wide {
        (52, 1u64 << 63, 2047u64)
    } else {
        (23, 1 << 31, 255)
    };
    let (bias, all) = (last / 2, sign | (sign - 1));
    let one = 1u64 << m;
    let exponents = [
        0,
        1,
        2,
        bias - 1,
        bias,
        bias + 1,
        bias + 31,
        bias + 63,
        bias + m - 1,
        bias + m,
        bias + m + 1,
        last - 1,
        last,
    ];
    let mut out: Vec<u64> = exponents
        .iter()
        .flat_map(|e| [0, 1, 3, one / 2 - 1, one / 2, one / 2 + 1, one - 1].map(|f| e << m | f))
        .flat_map(|v| [v, v | sign])
        .collect();
    let mut rng = StdRng::seed_from_u64(2);
    out.extend((0..200).map(|_| rng.random::<u64>() & all));
    out
}

fn operand(rng: &mut StdRng, name: &str, whole: bool, wide: bool) -> u64 {
    if whole {
        let v = rng.random::<u64>() >> rng.random_range(0..40);
        return if wide { v } else { v as u32 as u64 };
    }
    let size = 2f64.powf(rng.random_range(-10.0..10.0));
    let negative = rng.random::<bool>() && !name.contains("sqrt") && !name.contains("to_u");
    let v = if negative { -size } else { size };
    if wide {
        v.to_bits()
    } else {
        (v as f32).to_bits() as u64
    }
}

/// Lines and words of a run, its rows by kind, and what it wrote.
type Ran = ([usize; 2], Vec<(&'static str, usize)>, Vec<u64>);

/// Runs an operation over these pairs.
fn run(program: &Program, op: usize, pairs: &[(u64, u64)]) -> Result<Ran, String> {
    let words = std::iter::once(op as u64).chain(pairs.iter().flat_map(|(a, b)| [*a, *b]));
    let stdin: Vec<u8> = words.flat_map(u64::to_le_bytes).collect();
    let run = program
        .run(&lower::input(&[], &stdin), 1 << 26)
        .map_err(|e| format!("{e:?}"))?;
    let rows = run.n_rows();
    // Those of each step, not those of what is there once
    let n: usize = rows
        .iter()
        .take(lower::program::Class::ALL.len())
        .chain(rows.iter().rev().take(2))
        .map(|(_, n)| n)
        .sum();
    let words = chips()
        .iter()
        .zip(&rows)
        .map(|(c, (_, n))| c.n_words() * n)
        .sum();
    let out = lower::output(&run.shown, 0);
    let out = out
        .as_chunks::<8>()
        .0
        .iter()
        .map(|w| u64::from_le_bytes(*w))
        .collect();
    Ok(([n, words], rows, out))
}

fn main() {
    let path = std::env::args().nth(1).expect("costs <probe.wasm>");
    let wasm = std::fs::read(path).unwrap();
    let lowered = |wasm: &[u8]| {
        lower::lower(&compile_module(wasm, 1 << 26, false, TargetArch::PortableIr).unwrap())
            .unwrap()
    };
    let program = lowered(&wasm);
    println!(
        "{} lines in the probe\nwords of a row:",
        program.first.lines.len()
    );
    for c in chips() {
        print!(" {} {},", c.name, c.n_words());
    }
    println!("\n\n{:>20} {:>18} {:>7} {:>7}", "", "", "lines", "words");
    let ops = ops();
    let others = OTHERS.iter().enumerate().map(|(i, (from, name))| {
        (
            ops.len() + i,
            *from,
            ops.iter().position(|o| o.0 == *name).unwrap(),
        )
    });
    let all: Vec<_> = (0..ops.len() - 1)
        .map(|i| (i, "", i))
        .chain(others)
        .collect();
    let n = PAIRS as f64;
    let mut nothing = None;
    for (number, from, of) in all {
        let (name, whole, wide, native) = &ops[of];
        let mut rng = StdRng::seed_from_u64(1);
        let pairs: Vec<_> = (0..PAIRS)
            .map(|_| {
                (
                    operand(&mut rng, name, *whole, *wide),
                    operand(&mut rng, name, *whole, *wide),
                )
            })
            .collect();
        let (cost, rows, out) = match run(&program, number, &pairs) {
            Ok(done) => done,
            Err(why) if number >= ops.len() => {
                println!("{name:>20} {from:>18} not in integers alone, or not there: {why}");
                continue;
            }
            Err(why) => panic!("{name}: {why}"),
        };
        for ((a, b), got) in pairs.iter().zip(&out) {
            assert_eq!(*got, native(*a, *b), "{from} {name} of {a:#x} and {b:#x}");
        }
        if from.is_empty() {
            // The lines, and not only the routine that they come from
            let all = awkward(*wide);
            let mut some: Vec<_> = (0..PAIRS)
                .map(|_| {
                    (
                        all[rng.random_range(0..all.len())],
                        all[rng.random_range(0..all.len())],
                    )
                })
                .collect();
            if name.contains("to_") && !name.contains("sat") {
                some.retain(|(a, _)| {
                    f64::from_bits(if *wide { *a } else { float::promote(*a) }).abs() < 2e9
                        && (!name.contains("_u") || a >> 63 == 0 && (*wide || a >> 31 == 0))
                });
            }
            let (_, _, out) =
                run(&program, number, &some).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(out.len(), some.len());
            for ((a, b), got) in some.iter().zip(&out) {
                assert_eq!(
                    *got,
                    native(*a, *b),
                    "{name} of {a:#x} and {b:#x} in the machine"
                );
            }
        }
        let (base, base_rows) = nothing.get_or_insert((cost, rows.clone()));
        let of_each = |i: usize| (cost[i] as f64 - base[i] as f64) / n;
        print!(
            "{name:>20} {from:>18} {:>7.1} {:>7.0} ",
            of_each(0),
            of_each(1)
        );
        if std::env::var_os("KINDS").is_some() {
            for ((kind, n), (_, before)) in rows.iter().zip(base_rows.iter()) {
                let each = (*n as f64 - *before as f64) / PAIRS as f64;
                if each > 0.05 {
                    print!(" {kind} {each:.1},");
                }
            }
        }
        println!();
    }
    if let (Some(path), Some(names)) = (std::env::args().nth(2), std::env::args().nth(3)) {
        let other = lowered(&std::fs::read(path).unwrap());
        let cost = |number: usize, name: &str, native: &Native| {
            let mut rng = StdRng::seed_from_u64(1);
            let wide = name.starts_with("f64");
            let pairs: Vec<_> = (0..PAIRS)
                .map(|_| {
                    (
                        operand(&mut rng, name, false, wide),
                        operand(&mut rng, name, false, wide),
                    )
                })
                .collect();
            let (cost, _, out) = run(&other, number, &pairs).unwrap();
            for ((a, b), got) in pairs.iter().zip(&out) {
                assert_eq!(*got, native(*a, *b), "{name} of {a:#x} and {b:#x}");
            }
            cost
        };
        let nothing = cost(0, "f64 nothing", &ops[0].3);
        for (i, name) in names.split(',').enumerate() {
            let of = ops
                .iter()
                .find(|o| o.0 == name)
                .expect("an operation of ours");
            let cost = cost(i + 1, name, &of.3);
            println!(
                "{name:>20} {:>18} {:>7.1} {:>7.0}",
                "the other module",
                (cost[0] - nothing[0]) as f64 / n,
                (cost[1] - nothing[1]) as f64 / n
            );
        }
    }
    let steps = |k: u64| run(&program, ops.len() - 1, &[(k, 0)]).unwrap().0;
    let (few, many) = (steps(2), steps(12));
    println!(
        "n bodies: {} lines and {} words for each step, which has {FLOPS} operations",
        (many[0] - few[0]) / 10,
        (many[1] - few[1]) / 10
    );
    circuits();
}
const FLOPS: usize = 10 * (3 + 5 + 1 + 1 + 1 + 2 + 12) + 30;

/// Upstream's circuits for two operations of f64: how large they are, and whether they give the reference's bits for all pairs of awkward numbers.
fn circuits() {
    type Circuit =
        fn(&CircuitBuilder, binius_frontend::Wire, binius_frontend::Wire) -> binius_frontend::Wire;
    type Upstream = (&'static str, Circuit, fn(u64, u64) -> u64);
    let all: [Upstream; 2] = [
        (
            "float64_add",
            binius_circuits::float64::add::float64_add,
            softfloat::f64_add,
        ),
        (
            "float64_mul",
            binius_circuits::float64::mul::float64_mul,
            softfloat::f64_mul,
        ),
    ];
    let awkward = awkward(true);
    for (name, f, reference) in all {
        let b = CircuitBuilder::new();
        let (x, y) = (b.add_witness(), b.add_witness());
        let out = b.add_inout();
        b.assert_eq("out", f(&b, x, y), out);
        let circuit = b.build();
        println!(
            "{name}:\n{}",
            binius_frontend::stat::CircuitStat::collect(&circuit)
        );
        let mut wrong = 0;
        for p in &awkward {
            for q in &awkward {
                let mut w = circuit.new_witness_filler();
                let should = reference(*p, *q);
                for (wire, v) in [(x, *p), (y, *q), (out, should)] {
                    w[wire] = binius_core::Word(v);
                }
                if let Err(e) = circuit.populate_wire_witness(&mut w) {
                    if wrong % 7919 == 0 {
                        println!("  {p:#x} and {q:#x} should give {should:#x} ({e})");
                    }
                    wrong += 1;
                }
            }
        }
        println!(
            "  {wrong} of {} pairs come out otherwise than in the reference",
            awkward.len() * awkward.len()
        );
    }
}
