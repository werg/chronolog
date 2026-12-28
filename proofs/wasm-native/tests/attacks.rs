//! Attempts on the verifier by whoever wants a false proof taken (docs/WASM_NATIVE_SECURITY.md): on the bus's tuples, and on the bytes of a proof.

use binius_core::{
    Word,
    constraint_system::{ConstraintSystem, Operand, ValueSegment},
};
use chronolog_wasm_native::{
    modules::Outline,
    chip::{Chip, Lin},
    machine::{Class, FRAME, Inst, Program, Runs, Unit, chips},
    system::System,
};
use rand::{RngExt, SeedableRng, rng, rngs::StdRng};

fn eval(op: &Operand, words: &[u64], constants: &[Word]) -> u64 {
    op.iter().fold(0, |sum, s| {
        let i = s.value_index.index() as usize;
        let base = match s.value_index.segment() {
            ValueSegment::Constant => constants[i].0,
            ValueSegment::Private => words[i],
            other => panic!("{other:?}"),
        };
        sum ^ s.shift_seq[1].apply(s.shift_seq[0].apply(Word(base))).0
    })
}

/// Whether two sums of shifted words are the same function: they are linear but for a constant, so it is enough that they agree at zero and at many random points.
fn same(f: impl Fn(&[u64]) -> u64, g: impl Fn(&[u64]) -> u64, n: usize) -> bool {
    let mut r = StdRng::seed_from_u64(7);
    std::iter::once(vec![0u64; n])
        .chain((0..40).map(|_| (0..n).map(|_| r.random()).collect::<Vec<u64>>()))
        .all(|w: Vec<u64>| f(&w) == g(&w))
}

/// The word that a selector is, if it is one word as it is.
fn plain(l: &Lin) -> Option<usize> {
    match (&l.terms[..], l.constant) {
        ([t], 0) if t.shifts.iter().all(|s| s.is_identity()) => Some(t.word as usize),
        _ => None,
    }
}

/// That a constraint says `w >> 1 == 0`.
fn a_bit(cs: &ConstraintSystem, w: usize) -> bool {
    let n = cs.n_private;
    cs.zero_constraints
        .iter()
        .any(|z| same(|x| eval(&z.0[0], x, &cs.constants), |x| x[w] >> 1, n))
}

/// That `w & !x == 0` for a word `x` that is a bit.
fn within_a_bit(cs: &ConstraintSystem, w: usize) -> bool {
    let n = cs.n_private;
    let k = &cs.constants;
    cs.and_constraints.iter().any(|a| {
        let [x, y, z] = &a.0;
        same(|v| eval(x, v, k), |v| v[w], n)
            && same(|v| eval(z, v, k), |_| 0, n)
            && (0..n).any(|b| a_bit(cs, b) && same(|v| eval(y, v, k), |v| !v[b], n))
    })
}

/// A selector multiplies the tag in a tuple's fingerprint (`bus::fingerprints`): if it could be 3, a tuple of tag 1 would be one of tag 3 (`(x + 1) * 1` in GF(2^128)). So every selector of every flush
/// is held to 0 or 1 by the chip's own constraints.
#[test]
fn every_selector_is_a_bit() {
    for chip in chips() {
        let cs = chip.constraint_system();
        for (i, f) in chip.flushes.iter().enumerate() {
            let w = plain(&f.on).unwrap_or_else(|| {
                panic!(
                    "{}: flush {i} has a selector that isn't one word",
                    chip.name
                )
            });
            assert!(
                a_bit(&cs, w) || within_a_bit(&cs, w),
                "{}: the selector of flush {i} may be more than one bit",
                chip.name
            );
        }
    }
}

/// A tuple with zeros at its end is the same as a shorter one of the same tag. So each tag has one length, in every chip and in what the verifier pushes and pulls itself.
#[test]
fn every_tag_has_one_length() {
    let mut lengths = std::collections::BTreeMap::new();
    let mut put = |tag: u64, n: usize, of: &str| {
        let was = *lengths.entry(tag).or_insert(n);
        assert_eq!(
            was, n,
            "tag {tag} with {n} words in {of}, and with {was} elsewhere"
        );
    };
    for chip in chips() {
        for f in &chip.flushes {
            put(f.tag, f.words.len(), chip.name);
        }
    }
    let p = five();
    let run = p.run(&[], 10).unwrap();
    let b = p.boundary(&run, &run.shown);
    for (tag, words) in b.push.iter().chain(&b.pull) {
        put(*tag, words.len(), "the boundary");
    }
    for program in [
        chronolog_wasm_native::stated::hidden(),
        chronolog_wasm_native::stated::translation(),
    ] {
        for (tag, words) in Outline::of(&program).boundary(&run.shown).push {
            put(tag, words.len(), "a boundary with roots");
        }
        let b = program.boundary(&run, &run.shown);
        for (tag, words) in b.push.iter().chain(&b.pull) {
            put(*tag, words.len(), "a boundary of our own modules");
        }
    }
}

fn five() -> Program {
    let inst = |class, d, b, next, c| Inst {
        class,
        a: 0,
        d,
        b,
        next,
        c,
        fuel: 1,
    };
    Program {
        first: Unit {
            lines: vec![
                inst(Class::Li, 1, 0, 1, [5, 0, 0]),
                inst(Class::Show, 0, 1, 2, [0; 3]),
                inst(Class::Halt, 0, 0, 3, [0; 3]),
            ],
            stack: (0, 2 * FRAME),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// A proof has one encoding: a byte more, a byte less, or any byte changed, and it isn't taken. A byte that nothing depends on would let a proof be changed and keep holding.
#[test]
fn every_byte_of_a_proof_counts() {
    let p = five();
    let run = p.run(&[], 10).unwrap();
    let boundary = p.boundary(&run, &run.shown);
    let used: Vec<(Chip, usize)> = chips()
        .into_iter()
        .zip(&run.logs)
        .filter_map(|(c, log)| Some((c, (*log)?)))
        .collect();
    for hiding in [false, true] {
        let system = System::new(used.clone(), 1, hiding, 1);
        let proof = system.prove(&[], &boundary, |_| run.columns(), rng());
        system.verify(&[], &boundary, &proof).unwrap();
        let bytes = &proof[0];
        let no = |b: Vec<u8>, what: &str| {
            assert!(
                system.verify(&[], &boundary, &[b]).is_err(),
                "hiding {hiding}: taken with {what}"
            );
        };
        no([&bytes[..], &[0]].concat(), "a byte more");
        no(bytes[..bytes.len() - 1].to_vec(), "a byte less");
        no(vec![], "nothing");
        // The root, then bytes all over the rest
        let mut r = StdRng::seed_from_u64(1);
        let at: Vec<usize> = (0..32)
            .chain((0..300).map(|_| r.random_range(32..bytes.len())))
            .collect();
        for i in at {
            let mut b = bytes.clone();
            b[i] ^= 1 << r.random_range(0..8);
            no(b, &format!("byte {i} of {} changed", bytes.len()));
        }
    }
}

/// The check above sees a selector that nothing holds to one bit, and one that is.
#[test]
fn the_check_of_selectors_sees_one_that_is_free() {
    let mut free = Chip::new("free");
    let on = free.input();
    let w = free.input();
    free.flush(true, 1, &on, vec![w.clone()]);
    let cs = free.constraint_system();
    let at = plain(&on).unwrap();
    assert!(!a_bit(&cs, at) && !within_a_bit(&cs, at));
    let mut held = Chip::new("held");
    let on = held.input();
    let used = held.input();
    held.assert_zero(&on.shr(1));
    held.assert_and(&used, &(&on ^ u64::MAX), &Lin::default());
    let cs = held.constraint_system();
    assert!(a_bit(&cs, plain(&on).unwrap()));
    let used = plain(&used).unwrap();
    assert!(!a_bit(&cs, used) && within_a_bit(&cs, used));
}
