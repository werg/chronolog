//! Proofs of checks: what a check does natively its rows do too, and nothing else passes.

mod steps;

use binius_field::Field;
use binius_verifier::config::B128;
use chronolog_wasm_native::{
    bus::Boundary,
    chip::halves,
    drawn::{self, How},
    fold::{self, Fold, Kind, Part},
    record::{Num, Step, Tape, record, record_lie, zip},
    system::System,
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

/// The outer proof hides what the inner ones said, and is the same size for any of them.
#[test]
fn a_fold_can_hide() {
    let (system, boundary, proof) = run(false, 2);
    let tape = |proof: Option<&[Vec<u8>]>| {
        let (out, tape) = record(|| system.record(&[seven()], &boundary.numbers(Num::public), proof));
        out.unwrap();
        tape
    };
    let (dry, real) = (tape(None), tape(Some(&proof)));
    let fold = Fold::new(&dry, 2, true);
    let outer = fold.prove(&real, StdRng::seed_from_u64(3)).unwrap();
    fold.verify(&numbers(&real), &outer).unwrap();
    let mut other = numbers(&real);
    other[0] += B128::ONE;
    assert!(fold.verify(&other, &outer).is_err());
    // Another inner proof of the same: as long
    let (_, _, again) = steps::run_with(false, 2, 9);
    assert_ne!(again, proof);
    let again = tape(Some(&again));
    let second = fold.prove(&again, StdRng::seed_from_u64(4)).unwrap();
    assert_eq!(second.len(), outer.len());
    fold.verify(&numbers(&again), &second).unwrap();
    eprintln!("hiding: {} bytes", outer.len());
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

/// Two shards, each checked in a fold of its own, and a fold that joins these.
#[test]
fn joined_parts_say_what_one_part_would() {
    let (system, boundary, proof) = steps::run_of(&[], false, None, 4, 1);
    let common = system.in_common(&[], &boundary, &proof).unwrap();
    let zeros = vec![B128::ZERO; common.len()];
    let tape = |f: &dyn Fn() -> Result<(), chronolog_wasm_native::Error>| {
        let (out, tape) = record(f);
        out.ok().map(|()| tape)
    };
    let one = Fold::new(&tape(&|| fold::part(&system, &zeros, 0, 1, None)).unwrap(), 1, false);
    let proofs: Vec<_> = (0..4)
        .map(|at| {
            let tape = tape(&|| fold::part(&system, &common, at, 1, Some(&proof[at..][..1]))).unwrap();
            (numbers(&tape), one.prove(&tape, StdRng::seed_from_u64(1)).unwrap())
        })
        .collect();
    let checker = one.checker();
    let join = |common: &[B128], first: usize, of: Option<[&(Vec<B128>, Vec<u8>); 2]>| {
        let parts = [0, 1].map(|i| Part {
            fold: &checker,
            shards: 1,
            proof: of.map(|of| (&of[i].0[..], &of[i].1[..])),
        });
        tape(&|| fold::join(common, first, &parts))
    };
    let dry = join(&zeros, 0, None).unwrap();
    for first in [0, 2] {
        let real = join(&common, first, Some([&proofs[first], &proofs[first + 1]])).unwrap();
        assert_eq!(real.wrong(), None);
        assert_eq!(dry.steps, real.steps);
        let same = tape(&|| fold::part(&system, &common, first, 2, Some(&proof[first..][..2]))).unwrap();
        assert_eq!(numbers(&real), numbers(&same));
    }
    let refused = |common: &[B128], first, of: [&(Vec<B128>, Vec<u8>); 2]| {
        assert!(join(common, first, Some(of)).is_none_or(|t| t.wrong().is_some()));
    };
    let [a, b, c, d] = &proofs[..] else { unreachable!() };
    // Out of their places, in another order, or one twice
    refused(&common, 2, [a, b]);
    refused(&common, 0, [c, d]);
    refused(&common, 0, [b, a]);
    refused(&common, 0, [a, a]);
    // Anything else that a part says: a root, the ratio, or what all have in common
    for at in 0..a.0.len() {
        let mut other = a.clone();
        other.0[at] += B128::ONE;
        // What is before its place isn't taken from a part, but from what the join says itself
        if at > common.len() {
            refused(&common, 0, [&other, b]);
        } else if at < common.len() {
            refused(&other.0[..common.len()], 0, [a, b]);
        }
    }

    // The whole takes joined parts like any others
    let fold = Fold::new(&dry, 1, false);
    let halves = [0, 2].map(|first| {
        let tape = join(&common, first, Some([&proofs[first], &proofs[first + 1]])).unwrap();
        (numbers(&tape), fold.prove(&tape, StdRng::seed_from_u64(2)).unwrap())
    });
    let checker = fold.checker();
    let whole = |boundary: &Boundary, of: [&(Vec<B128>, Vec<u8>); 2]| {
        let parts = of.map(|of| Part {
            fold: &checker,
            shards: 2,
            proof: Some((&of.0, &of.1)),
        });
        tape(&|| fold::whole(&system, None, &boundary.numbers(Num::public), &parts, Some(&[])))
    };
    let [a, b] = &halves;
    assert_eq!(whole(&boundary, [a, b]).unwrap().wrong(), None);
    let wrong = |t: Option<Tape>| t.is_none_or(|t| t.wrong().is_some());
    assert!(wrong(whole(&boundary, [b, a])));
    assert!(wrong(whole(&boundary, [a, a])));
    let mut other = boundary.clone();
    other.pull[0].1[1] ^= 1;
    assert!(wrong(whole(&other, [a, b])));
}

/// What a cheat could do about the work before the numbers that all shards have in common, for the honest proof of three shards. Each proof is made to fit to the work that it has, so nothing but the look at
/// the work is in its way. Any work is enough once in 256 times, so each of these is looked for until it isn't.
fn short_of_work<'a>(system: &'a System, boundary: &'a Boundary, proof: &'a [Vec<u8>], hiding: bool) -> [(&'static str, Box<Cheat<'a>>); 4] {
    let short = move |work: &Vec<u8>| system.in_common(&[7], boundary, &[&proof[..3], &[work.clone()]].concat()).is_err();
    let another = |statement: u64, seed: u64| steps::run_after(&[statement], false, None, 3, seed, hiding, 8, None).2;
    let first = u64::from_le_bytes(proof[3][..].try_into().unwrap());
    let none = (first + 1..).map(|n| n.to_le_bytes().to_vec()).find(short).unwrap();
    let others = (9..).map(|seed| another(7, seed).pop().unwrap()).find(short).unwrap();
    // The same rows, and the same commitments to them, in a proof that says something else
    let elsewhere = (8..).find_map(|statement| {
        let mut other = another(statement, 1);
        (0..3).for_each(|i| assert_eq!(other[i][..32], proof[i][..32], "the same commitment"));
        other.pop().filter(short)
    });
    let elsewhere = elsewhere.unwrap();
    [
        ("none", Box::new(move |_| none.clone())),
        ("another proof's", Box::new(move |_| others.clone())),
        ("of the same commitments under another statement", Box::new(move |_| elsewhere.clone())),
        ("before the last shard is committed to", Box::new(move |work| (0..3).rev().map(work).find(short).unwrap())),
    ]
}
type Cheat<'a> = dyn Fn(&dyn Fn(usize) -> Vec<u8>) -> Vec<u8> + 'a;

#[test]
fn many_shards_have_their_work() {
    for hiding in [false, true] {
        let with = |bits, work: Option<steps::Work>| steps::run_after(&[7], false, None, 3, 1, hiding, bits, work);
        let (system, boundary, proof) = with(8, None);
        assert_eq!(proof.len(), 4);
        system.verify(&[7], &boundary, &proof).unwrap();
        let why = |proof: &[Vec<u8>]| system.verify(&[7], &boundary, proof).unwrap_err().to_string();
        for (what, work) in short_of_work(&system, &boundary, &proof, hiding) {
            let (_, _, lie) = with(8, Some(&*work));
            assert_eq!(why(&lie), "a proof with too little work", "{what}");
        }
        // Left out, or of another length
        assert_eq!(why(&proof[..3]), "another number of shards");
        let after = |work: Vec<u8>| [&proof[..3], &[work]].concat();
        assert_eq!(why(&after(vec![])), "a proof without its work");
        assert_eq!(why(&after(proof[3][..7].to_vec())), "a proof without its work");
        assert_eq!(why(&after([&proof[3][..], &[0]].concat())), "more than the work");
        // Other work that is enough: then the numbers are others
        let first = u64::from_le_bytes(proof[3][..].try_into().unwrap());
        let mut enough = (first + 1..).map(|n| after(n.to_le_bytes().to_vec()));
        let other = enough.find(|p| system.in_common(&[7], &boundary, p).is_ok()).unwrap();
        assert!(!why(&other).contains("work"));
        // How much there has to be is a part of what the proof is of, and none is none
        let (less, _, _) = with(7, None);
        assert!(less.verify(&[7], &boundary, &proof).is_err());
        let (none, _, free) = with(0, None);
        none.verify(&[7], &boundary, &free).unwrap();
        assert!(none.verify(&[7], &boundary, &proof).is_err());
        assert!(none.verify(&[7], &boundary, &proof[..3]).is_err());
        assert!(system.verify(&[7], &boundary, &free).is_err());
    }
}

#[test]
fn a_fold_looks_at_the_work() {
    let (system, boundary, proof) = steps::run_after(&[7], false, None, 3, 1, false, 8, None);
    let tape = |proof: Option<&[Vec<u8>]>| {
        let (out, tape) = record(|| system.record(&[seven()], &boundary.numbers(Num::public), proof));
        out.map(|()| tape)
    };
    let (dry, real) = (tape(None).unwrap(), tape(Some(&proof)).unwrap());
    assert_eq!(real.wrong(), None);
    assert_eq!(dry.steps, real.steps);
    let fold = Fold::new(&dry, 2, false);
    let outer = fold.prove(&real, StdRng::seed_from_u64(3)).unwrap();
    fold.verify(&numbers(&real), &outer).unwrap();
    for (what, work) in short_of_work(&system, &boundary, &proof, false) {
        let (_, _, lie) = steps::run_after(&[7], false, None, 3, 1, false, 8, Some(&*work));
        assert_eq!(tape(Some(&lie)).err().unwrap().to_string(), "a proof with too little work", "{what}");
        let (out, mut lie) = record_lie(|| system.record(&[seven()], &boundary.numbers(Num::public), Some(&lie)));
        out.unwrap();
        assert!(lie.wrong().is_some(), "{what}");
        let outer = fold.prove_unchecked(&lie, StdRng::seed_from_u64(3));
        assert!(fold.verify(&numbers(&lie), &outer).is_err(), "{what}");
        // It is the one thing that is wrong
        let is = lie.equal.len();
        lie.equal.retain(|[a, b]| lie.values[*a as usize] == lie.values[*b as usize]);
        assert_eq!((lie.equal.len(), lie.wrong()), (is - 1, None), "{what}");
    }
    assert!(tape(Some(&proof[..3])).is_err());
}

/// Shards checked in folds of their own, whose work the whole looks at.
#[test]
fn the_whole_looks_at_the_work() {
    let shards = |work: Option<steps::Work>| steps::run_after(&[], false, None, 2, 1, false, 8, work);
    let (system, boundary, honest) = shards(None);
    let of = |common: &[B128], at: usize, proof: Option<&[Vec<u8>]>| {
        let (out, tape) = record(|| fold::part(&system, common, at, 1, proof));
        out.unwrap();
        tape
    };
    let zeros = vec![B128::ZERO; system.in_common(&[], &boundary, &honest).unwrap().len()];
    let one = Fold::new(&of(&zeros, 0, None), 1, false);
    let checker = one.checker();
    // The whole over parts for these numbers in common
    let whole = |common: &[B128], proof: &[Vec<u8>], work: Option<&[u8]>, lies: bool| {
        let parts = [0, 1].map(|at| {
            let tape = of(common, at, Some(&proof[at..][..1]));
            (numbers(&tape), one.prove(&tape, StdRng::seed_from_u64(1)).unwrap())
        });
        let parts = parts.each_ref().map(|(own, proof)| Part {
            fold: &checker,
            shards: 1,
            proof: Some((own, proof)),
        });
        let check = || fold::whole(&system, None, &boundary.numbers(Num::public), &parts, work);
        let (out, tape) = if lies { record_lie(check) } else { record(check) };
        out.map(|()| tape)
    };
    let common = system.in_common(&[], &boundary, &honest).unwrap();
    assert_eq!(whole(&common, &honest, Some(&honest[2]), false).unwrap().wrong(), None);
    assert!(whole(&common, &honest, None, false).is_err());
    assert!(whole(&common, &honest, Some(&[]), false).is_err());
    // Work for the first shard alone, and numbers that follow from it as they should
    let (_, _, lie) = shards(Some(&|work| work(1)));
    assert!(system.in_common(&[], &boundary, &lie).is_err());
    let common = system.in_common_unchecked(&[], &boundary, &lie).unwrap();
    assert_eq!(whole(&common, &lie, Some(&lie[2]), false).err().unwrap().to_string(), "a proof with too little work");
    let mut tape = whole(&common, &lie, Some(&lie[2]), true).unwrap();
    assert!(tape.wrong().is_some());
    let is = tape.equal.len();
    tape.equal.retain(|[a, b]| tape.values[*a as usize] == tape.values[*b as usize]);
    assert_eq!((tape.equal.len(), tape.wrong()), (is - 1, None));
}

/// Three shards checked in two folds, and a fold of these that says what a fold of all three would.
#[test]
fn folds_of_parts_come_to_the_whole() {
    // `whole` has no words beside the boundary. The proof has pinned columns, whose root is part of what it is about
    let (system, boundary, proof) = steps::run_of(&[], false, Some(9), 3, 1);
    let common = system.in_common(&[], &boundary, &proof).unwrap();
    let parts = [(0, 2), (2, 1)];
    let tape = |common: &[B128], at: (usize, usize), proof: Option<&[Vec<u8>]>| {
        let (out, tape) = record(|| fold::part(&system, common, at.0, at.1, proof));
        out.unwrap();
        tape
    };
    let zeros = vec![B128::ZERO; common.len()];
    let folds = parts.map(|at| Fold::new(&tape(&zeros, at, None), 1, false));
    // Wherever a part begins, its check is the same
    assert_eq!(
        Fold::new(&tape(&zeros, (2, 2), None), 1, false).root(),
        folds[0].root()
    );
    let proofs: Vec<_> = (parts.iter().zip(&folds))
        .map(|(at, fold)| {
            let tape = tape(&common, *at, Some(&proof[at.0..][..at.1]));
            let proof = fold.prove(&tape, StdRng::seed_from_u64(1)).unwrap();
            fold.verify(&numbers(&tape), &proof).unwrap();
            (numbers(&tape), proof)
        })
        .collect();
    let checkers = folds.each_ref().map(Fold::checker);
    let whole = |boundary: &Boundary, all: Option<&[(Vec<B128>, Vec<u8>)]>| {
        let parts = checkers.iter().zip(parts).enumerate();
        let parts: Vec<Part> = parts
            .map(|(i, (fold, (_, shards)))| Part {
                fold,
                shards,
                proof: all.map(|all| (&all[i].0[..], &all[i].1[..])),
            })
            .collect();
        let (out, tape) = record(|| fold::whole(&system, None, &boundary.numbers(Num::public), &parts, all.map(|_| &[][..])));
        out.map(|()| tape)
    };
    let dry = whole(&boundary, None).unwrap();
    let real = whole(&boundary, Some(&proofs)).unwrap();
    assert_eq!(real.wrong(), None);
    assert_eq!(dry.steps, real.steps);
    // Something is wrong in a check of anything else
    let bad = |boundary: &_, all: &[(Vec<B128>, Vec<u8>)]| match whole(boundary, Some(all)) {
        Ok(tape) => assert!(tape.wrong().is_some()),
        Err(_) => (),
    };
    let mut other = boundary.clone();
    other.pull[0].1[1] ^= 1;
    bad(&other, &proofs);
    // Each number that a part says of its own: roots and ratio
    for at in common.len() + 1..proofs[0].0.len() {
        let mut all = proofs.clone();
        all[0].0[at] += B128::ONE;
        bad(&boundary, &all);
    }
    // The second shard twice: a part of it alone is right, but not in the third one's place
    let part = tape(&common, (1, 1), Some(&proof[1..2]));
    let mut all = proofs.clone();
    all[1] = (numbers(&part), folds[1].prove(&part, StdRng::seed_from_u64(2)).unwrap());
    folds[1].verify(&all[1].0, &all[1].1).unwrap();
    bad(&boundary, &all);
    // Shards don't hold for other numbers than those drawn from all roots
    for at in 0..common.len() {
        let mut other = common.clone();
        other[at] += B128::ONE;
        let (out, tape) = record(|| fold::part(&system, &other, 2, 1, Some(&proof[2..])));
        assert!(out.is_err() || tape.wrong().is_some());
    }
    // The shards of another run of the same, which is right as well
    let (_, _, second) = steps::run_of(&[], false, Some(9), 3, 9);
    let second_common = system.in_common(&[], &boundary, &second).unwrap();
    let part = tape(&second_common, parts[1], Some(&second[2..]));
    let mut all = proofs.clone();
    all[1] = (numbers(&part), folds[1].prove(&part, StdRng::seed_from_u64(3)).unwrap());
    bad(&boundary, &all);

    // A proof of the same with another program, which has other pinned columns: right by itself, and by a fold of its own
    let (foreign, same, other) = steps::run_of(&[], false, Some(8), 3, 1);
    assert_eq!(same.numbers(|n| n), boundary.numbers(|n| n));
    let other_common = foreign.in_common(&[], &boundary, &other).unwrap();
    let own = |of: &System, common: &[B128], n: usize, proof: Option<&[Vec<u8>]>| {
        let (out, tape) = record(|| fold::part(of, common, 2, n, proof));
        out.is_ok().then_some(tape).filter(|t| proof.is_none() || t.wrong().is_none())
    };
    // The part of our program refuses it, whatever the shared numbers are
    assert!(own(&foreign, &other_common, 1, Some(&other[2..])).is_some());
    assert!(own(&system, &other_common, 1, Some(&other[2..])).is_none());
    assert!(own(&system, &common, 1, Some(&other[2..])).is_none());
    // The whole refuses the other program's own part, made by the circuit that it belongs to
    let theirs = Fold::new(&own(&foreign, &zeros, 1, None).unwrap(), 1, false);
    assert_ne!(theirs.root(), folds[1].root());
    let part = own(&foreign, &other_common, 1, Some(&other[2..])).unwrap();
    let mut all = proofs.clone();
    all[1] = (numbers(&part), theirs.prove(&part, StdRng::seed_from_u64(5)).unwrap());
    theirs.verify(&all[1].0, &all[1].1).unwrap();
    bad(&boundary, &all);

    let fold = Fold::new(&dry, 2, true);
    let outer = fold.prove(&real, StdRng::seed_from_u64(4)).unwrap();
    let form = fold.program.form();
    assert_eq!(fold::Form::read(&form.bytes()), Some(form));
    let checker = fold.checker();
    checker.verify(&numbers(&real), &outer).unwrap();
    let mut other = numbers(&real);
    other[0] += B128::ONE;
    assert!(checker.verify(&other, &outer).is_err());
    eprintln!("parts: {} bytes, {} words", outer.len(), fold.system.committed_words());
}
