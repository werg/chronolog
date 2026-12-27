//! Proofs of checks: what a check does natively its rows do too, and nothing else passes.

mod steps;

use binius_field::Field;
use binius_verifier::config::B128;
use chronolog_wasm_native::{
    chip::halves,
    drawn::{self, How},
    fold::{Fold, Kind},
    record::{Num, Step, Tape, record, zip},
};
use rand::{Rng, SeedableRng, rngs::StdRng};
use steps::run;

fn awkward(rng: &mut StdRng) -> B128 {
    let half = |rng: &mut StdRng| match rng.next_u64() % 6 {
        0 => 0,
        1 => u64::MAX,
        2 => 1,
        3 => 1 << 63,
        4 => 0xffff_ffff,
        _ => rng.next_u64(),
    };
    B128::new(half(rng) as u128 | (half(rng) as u128) << 64)
}
fn words(all: &[B128]) -> Vec<u64> {
    all.iter().flat_map(|x| halves(*x)).collect()
}
fn compress(cv: &[B128], block: &[B128], how: How) -> Vec<B128> {
    let four = |all: &[B128]| -> Vec<u32> {
        let all = words(all).into_iter();
        all.flat_map(|w| [w as u32, (w >> 32) as u32]).collect()
    };
    let cv = four(cv).try_into().unwrap();
    let out = drawn::compress(&cv, &four(block).try_into().unwrap(), how);
    let two = out.as_chunks::<4>().0.iter();
    two.map(|w| B128::new((0..4).map(|i| (w[i] as u128) << (32 * i)).sum()))
        .collect()
}

/// One row for each case: the pinned words with slots of their own, the inputs, and what its cells have to be.
fn case(kind: Kind, rng: &mut StdRng) -> (Vec<u64>, Vec<u64>, Vec<B128>) {
    let mut n = || awkward(rng);
    let ring = |i: u64| (2 * i + 1) << 32 | (2 * i + 2);
    let rings = |n: usize| (0..n as u64).map(ring).collect::<Vec<_>>();
    match kind {
        Kind::Field => {
            let [a, e, b, c] = std::array::from_fn(|_| n());
            (rings(5), words(&[a, e, b, c]), vec![a, e, b, c, (a + e) * b + c])
        }
        Kind::Hash => {
            let all: Vec<B128> = (0..6).map(|_| n()).collect();
            let of = halves(n());
            let how = How {
                counter: of[0] as u32,
                len: (of[1] % 65) as u32,
                flags: (of[0] >> 40) as u32,
            };
            let mut pins = rings(8);
            pins.insert(6, how.flags as u64 | (how.len as u64) << 24 | (how.counter as u64) << 32);
            let out = compress(&all[..2], &all[2..], how);
            (pins, words(&all), [all, out].concat())
        }
        Kind::Climb => {
            let block: Vec<B128> = (0..4).map(|_| n()).collect();
            let index = halves(n())[0];
            let iv = |at: usize| {
                B128::new((0..4).map(|i| (drawn::IV[at + i] as u128) << (32 * i)).sum())
            };
            let how = How {
                counter: 0,
                len: 64,
                flags: 11,
            };
            let own = if index & 1 == 0 { &block[..2] } else { &block[2..] };
            let out = compress(&[iv(0), iv(4)], &block, how);
            let up = [index, index >> 1].map(|x| B128::new(x as u128));
            let cells = [own, &up, &out].concat();
            let mut inputs = words(&block);
            inputs.push(index);
            (rings(6), inputs, cells)
        }
        Kind::Bits => {
            let x = n();
            let of = halves(n());
            let from = of[0] % 128;
            let bits = 1 + of[1] % (64 - from % 64);
            let mask = u64::MAX >> (64 - bits);
            let out = (u128::from(x) >> from) as u64 & mask;
            let pins = vec![ring(0), from, mask, ring(1)];
            (pins, words(&[x]), vec![x, B128::new(out as u128)])
        }
        Kind::Terms => {
            let word = halves(n())[0];
            let all: Vec<B128> = (0..5).map(|_| n()).collect();
            let on = (0..4).filter(|i| word >> i & 1 == 1).map(|i| all[1 + i]);
            let out = all[0] + on.sum::<B128>();
            let index = |x: u64| B128::new(x as u128);
            let inputs = [vec![word], words(&all)].concat();
            (rings(8), inputs, [vec![index(word)], all, vec![index(word >> 4), out]].concat())
        }
        Kind::Zip => {
            let from = [n(), n()];
            (rings(4), words(&from), [from, zip(from)].concat())
        }
        Kind::Put => {
            let x = n();
            let pins = vec![ring(0), 3 << 32 | 5];
            (pins, [halves(x).to_vec(), vec![halves(n())[0]]].concat(), vec![x])
        }
        Kind::Look => {
            let (at, x) = (halves(n())[0], n());
            let pins = vec![ring(0), ring(1), 1 << 32 | 3];
            let inputs = [vec![at], halves(x).to_vec(), vec![halves(n())[0]]].concat();
            (pins, inputs, vec![B128::new(at as u128), x])
        }
        Kind::Constant => {
            let x = n();
            ([halves(x).to_vec(), vec![ring(0)]].concat(), vec![0], vec![x])
        }
    }
}

#[test]
fn rows_do_what_the_native_code_does() {
    use Kind::*;
    let mut rng = StdRng::seed_from_u64(5);
    for kind in [Field, Hash, Climb, Bits, Terms, Zip, Put, Look, Constant] {
        let chip = kind.chip();
        let log = 7;
        let (mut pins, mut inputs, mut cells) = (vec![], vec![], vec![]);
        for _ in 0..1 << log {
            let (p, i, c) = case(kind, &mut rng);
            pins.extend(p);
            inputs.extend(i);
            cells.push(c);
        }
        let columns = chip.fill_pinned(&pins, &inputs, log);
        chip.check(&columns).unwrap_or_else(|e| panic!("{kind:?}: {e}"));
        for (row, cells) in cells.iter().enumerate() {
            for push in [true, false] {
                let shown = kind.cells(&columns, row, push);
                let slots = (0..).map(|i| 2 * i + 1 + !push as u64);
                let expected: Vec<_> = slots.zip(cells).map(|(s, x)| (s, *x)).collect();
                assert_eq!(shown, expected, "{kind:?}");
            }
        }
        // Whatever isn't an input or pinned follows from those that are: no other word passes
        let n_inputs = inputs.len() >> log;
        for word in n_inputs..chip.n_committed() {
            for bit in [0, 17, 31, 32, 63] {
                let mut other = columns.clone();
                other.words[word << log | 9] ^= 1 << bit;
                assert!(chip.check(&other).is_err(), "{kind:?} word {word} bit {bit}");
            }
        }
        eprintln!(
            "{kind:?}: {} words, {} pinned, {} conjunctions",
            chip.n_committed(),
            chip.pinned_words().0,
            chip.n_ands()
        );
    }
}

fn seven() -> Num {
    B128::new(7).into()
}
fn numbers(tape: &Tape) -> Vec<B128> {
    tape.public.iter().map(|c| tape.values[*c as usize]).collect()
}

#[test]
fn a_fold_holds_for_a_proof_that_holds() {
    for shards in [1, 2] {
        let (system, boundary, proof) = run(false, shards);
        let tape = |proof: Option<&[Vec<u8>]>| {
            let (out, tape) = record(|| system.record(&[seven()], &boundary.numbers(Num::public), proof));
            out.unwrap();
            tape
        };
        let (dry, real) = (tape(None), tape(Some(&proof)));
        let fold = Fold::new(&dry, 2, false);
        eprintln!(
            "{:?}, {} words, tables {:?}",
            fold.program.n_lines(),
            fold.system.committed_words(),
            fold.program.sizes()
        );
        let own = numbers(&real);
        let outer = fold.prove(&real, StdRng::seed_from_u64(3)).unwrap();
        eprintln!("{} bytes, of {}", outer.len(), proof.iter().map(Vec::len).sum::<usize>());
        fold.verify(&own, &outer).unwrap();
        assert_eq!(fold.root(), Fold::new(&real, 2, false).root());

        // About other numbers of the statement
        for i in 0..own.len() {
            let mut other = own.clone();
            other[i] += B128::ONE;
            assert!(fold.verify(&other, &outer).is_err());
        }
        // With the root of a check whose constants are others
        if shards == 1 {
            let (_, other) = record(|| system.record(&[seven()], &boundary.numbers(Num::public), Some(&proof)));
            let mut other = other;
            other.constants.last_mut().unwrap().0 += B128::ONE;
            assert_ne!(Fold::new(&other, 2, false).root(), fold.root());
        }
        let read = fold.program.read();
        // One cell that has another value, for each kind of step, by a prover who doesn't look
        let mut kinds = std::collections::HashSet::new();
        for step in real.steps.iter().rev() {
            let cell = match step {
                Step::Add([_, _, d]) | Step::Mul([_, _, d]) => *d,
                Step::Hash { out, .. } | Step::Climb { out, .. } | Step::Zip { out, .. } => out[1],
                Step::Bits { out, .. } | Step::Terms { out, .. } => *out,
                Step::Put { value, .. } | Step::Look { value, .. } => *value,
            };
            // A row works out what it makes, so only a cell that another row reads changes anything
            if !read.contains(&cell) || !kinds.insert(std::mem::discriminant(step)) {
                continue;
            }
            let mut bad = real.clone();
            bad.values[cell as usize] += B128::new(1 << 70 | 4);
            assert!(fold.prove(&bad, StdRng::seed_from_u64(3)).is_err(), "{step:?}");
            let outer = fold.prove_unchecked(&bad, StdRng::seed_from_u64(3));
            assert!(fold.verify(&own, &outer).is_err(), "{step:?}");
        }
        assert!(kinds.len() >= 8, "{} kinds of steps", kinds.len());
    }
}
