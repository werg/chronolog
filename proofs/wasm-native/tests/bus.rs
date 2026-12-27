//! The bus and the chips together: an honest proof holds, and each way to cheat that a chip or the bus has to stop is stopped.

use chronolog_wasm_native::{
    bus::Boundary,
    chip::{Chip, Columns, Lin, field, halves},
    system::{System, pin},
};
use rand::rng;

const STATE: u64 = 1;
const PRODUCT: u64 = 2;

/// `(n, x) -> (n + 1, x * k + c)`, where another chip multiplies.
fn step() -> Chip {
    let mut c = Chip::new("step");
    let [on, n, x, k, y] = std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    let next = c.add_carries(&n, &Lin::default(), &on).0;
    let sum = c.add(&y, &(&on ^ 0));
    c.flush(false, STATE, &on, vec![n, x.clone()]);
    c.flush(true, STATE, &on, vec![next, sum]);
    c.flush(true, PRODUCT, &on, vec![x, k, y]);
    c
}

fn product() -> Chip {
    let mut c = Chip::new("product");
    let [on, a, b] = std::array::from_fn(|_| c.input());
    let (low, _) = c.mul(&a, &b);
    c.flush(false, PRODUCT, &on, vec![a, b, low]);
    c
}

struct Run {
    steps: Vec<[u64; 5]>,
    products: Vec<[u64; 3]>,
    end: u64,
}

fn run(steps: usize) -> Run {
    let (mut x, k) = (7u64, 0x9e37_79b9_7f4a_7c15u64);
    let mut out = Run {
        steps: vec![],
        products: vec![],
        end: 0,
    };
    for n in 0..steps as u64 {
        let y = x.wrapping_mul(k);
        out.steps.push([1, n, x, k, y]);
        out.products.push([1, x, k]);
        x = y.wrapping_add(1);
    }
    out.end = x;
    out
}

fn fill<const N: usize>(chip: &Chip, rows: &[[u64; N]], log: usize) -> Columns {
    chip.fill(&rows.concat(), log)
}

fn boundary(steps: u64, end: u64) -> Boundary {
    Boundary {
        push: vec![(STATE, vec![0, 7])],
        pull: vec![(STATE, vec![steps, end])],
    }
}

/// Whether a proof of `run` and then `change` convinces.
fn holds(
    change: impl Fn(&mut Run),
    claim: impl Fn(u64) -> (u64, u64),
    tamper: impl Fn(&mut Vec<Columns>),
) -> bool {
    let open = holds_in(false, &change, &claim, &tamper);
    // With hiding nobody gets a proof out of the honest prover if there is none
    let hidden = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        holds_in(true, &change, &claim, &tamper)
    }));
    assert_eq!(open, hidden.unwrap_or(false));
    open
}
fn holds_in(
    hiding: bool,
    change: impl Fn(&mut Run),
    claim: impl Fn(u64) -> (u64, u64),
    tamper: impl Fn(&mut Vec<Columns>),
) -> bool {
    let mut r = run(300);
    let end = r.end;
    change(&mut r);
    let system = System::new(vec![(step(), 9), (product(), 10)], 1, hiding, 1);
    let mut columns = vec![
        fill(&step(), &r.steps, 9),
        fill(&product(), &r.products, 10),
    ];
    tamper(&mut columns);
    let (steps, end) = claim(end);
    let (statement, boundary) = ([steps, end], boundary(steps, end));
    let proof = system.prove(&statement, &boundary, |_| columns.clone(), rng());
    system.verify(&statement, &boundary, &proof).is_ok()
}

#[test]
fn an_honest_run_holds() {
    let r = run(300);
    let (s, p) = (step(), product());
    s.check(&fill(&s, &r.steps, 9)).unwrap();
    p.check(&fill(&p, &r.products, 10)).unwrap();
    assert!(holds(|_| {}, |end| (300, end), |_| {}));
}

#[test]
fn another_result_or_number_of_steps_does_not() {
    assert!(!holds(|_| {}, |end| (300, end ^ 1), |_| {}));
    assert!(!holds(|_| {}, |end| (299, end), |_| {}));
}

#[test]
fn a_step_that_is_left_out_or_done_twice_is_noticed() {
    assert!(!holds(|r| r.steps[17] = [0; 5], |end| (300, end), |_| {}));
    assert!(!holds(
        |r| r.steps.push(r.steps[17]),
        |end| (300, end),
        |_| {}
    ));
    // Twice, so that a sum in characteristic two would come out the same
    assert!(!holds(
        |r| r.steps.extend([r.steps[17]; 2]),
        |end| (300, end),
        |_| {}
    ));
}

#[test]
fn a_product_that_nobody_computed_is_noticed() {
    // The same wrong result in both chips' tables: the bus is balanced and the multiplication isn't one
    assert!(!holds(
        |r| {
            r.steps.truncate(1);
            r.products.truncate(1);
            r.steps[0][4] = 41;
        },
        |_| (1, 42),
        |c| c[1].words[3 << 10] = 41
    ));
}

#[test]
fn a_changed_proof_does_not_hold() {
    [false, true].into_iter().for_each(changed);
}
fn changed(hiding: bool) {
    let r = run(300);
    let system = System::new(vec![(step(), 9), (product(), 10)], 1, hiding, 1);
    let boundary = boundary(300, r.end);
    let columns = |_| {
        vec![
            fill(&step(), &r.steps, 9),
            fill(&product(), &r.products, 10),
        ]
    };
    let proof = system.prove(&[1], &boundary, columns, rng());
    system.verify(&[1], &boundary, &proof).unwrap();
    assert!(system.verify(&[2], &boundary, &proof).is_err());
    assert!(
        system
            .verify(&[1], &self::boundary(299, r.end), &proof)
            .is_err()
    );
    assert!(
        system
            .verify(&[1], &self::boundary(300, r.end ^ 1), &proof)
            .is_err()
    );
    let n = proof[0].len();
    for at in [0, n / 3, n / 2, n - 1] {
        let mut other = proof.clone();
        other[0][at] ^= 1;
        assert!(system.verify(&[1], &boundary, &other).is_err(), "byte {at}");
    }
}

/// `x -> x * k` in GF(2^128), over two words.
fn turn() -> Chip {
    let mut c = Chip::new("turn");
    let [on, n, lo, hi, k0, k1] = std::array::from_fn(|_| c.input());
    c.assert_zero(&on.shr(1));
    let next = c.add_carries(&n, &Lin::default(), &on).0;
    let [a, b] = c.mul_field(&[lo.clone(), hi.clone()], &[k0, k1]);
    c.flush(false, STATE, &on, vec![n, lo, hi]);
    c.flush(true, STATE, &on, vec![next, a, b]);
    c
}

#[test]
fn products_in_the_field() {
    // Zeros, ones, single bits at the ends of the words, and what the reduction meets first
    let odd = [0, 1, 2, 1 << 63, 1 << 64, 1 << 127, 3 << 126, u128::MAX, 0x87, 0x87 << 57];
    let mut x = field(0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210);
    let mut rows = vec![];
    let begin = halves(x);
    for k in odd.into_iter().filter(|k| *k != 0).cycle().take(20) {
        let ([lo, hi], [k0, k1]) = (halves(x), [k as u64, (k >> 64) as u64]);
        rows.push([1, rows.len() as u64, lo, hi, k0, k1]);
        x = x * field(k0, k1);
    }
    let chip = turn();
    let columns = fill(&chip, &rows, 5);
    chip.check(&columns).unwrap();
    let end = halves(x);
    let at = |n: usize, x: [u64; 2]| (STATE, vec![n as u64, x[0], x[1]]);
    let boundary = |end: [u64; 2]| Boundary {
        push: vec![at(0, begin)],
        pull: vec![at(rows.len(), end)],
    };
    for hiding in [false, true] {
        let system = System::new(vec![(turn(), 5)], 1, hiding, 1);
        let proof = system.prove(&[], &boundary(end), |_| vec![columns.clone()], rng());
        system.verify(&[], &boundary(end), &proof).unwrap();
        assert!(system.verify(&[], &boundary([end[0] ^ 1, end[1]]), &proof).is_err());
    }
    // Each half of a wrong product: the bus is content with it, so only the product stops it
    let system = System::new(vec![(turn(), 5)], 1, false, 1);
    for (word, bit) in [(7, 0), (7, 63), (8, 0), (8, 63)] {
        let mut wrong = columns.clone();
        let last = rows.len() - 1;
        wrong.words[(word << 5) + last] ^= 1 << bit;
        assert!(chip.check(&wrong).is_err());
        let mut end = end;
        end[word - 7] ^= 1 << bit;
        let proof = system.prove(&[], &boundary(end), |_| vec![wrong.clone()], rng());
        assert!(system.verify(&[], &boundary(end), &proof).is_err());
    }
}

/// Rows of `x * k + c` where each row's `k` and `c`, and which one it is, are pinned. `more` more pinned words, which lie at the end of a wider place.
fn pinned_step(more: usize) -> Chip {
    let mut c = Chip::new("pinned step");
    let x = c.input();
    let [on, n, k, add] = std::array::from_fn(|_| c.pinned());
    (0..more).for_each(|_| drop(c.pinned()));
    let (low, _) = c.mul(&x, &k);
    let sum = c.add(&low, &add);
    let next = c.add_carries(&n, &Lin::default(), &on).0;
    c.flush(false, STATE, &on, vec![n, x]);
    c.flush(true, STATE, &on, vec![next, sum]);
    c.finish()
}

#[test]
fn pinned_columns() {
    // Alone, and beside another table without any, which is small, as large, or much larger
    let mut roots = vec![];
    for (more, log, beside) in [
        (0, 6, None),
        (13, 6, Some(9)),
        (3, 12, Some(9)),
        (3, 12, Some(12)),
        (3, 12, Some(16)),
    ] {
        let chip = pinned_step(more);
        let steps = 40u64;
        let pins = |change: u64| -> Vec<u64> {
            let row = |n: u64| {
                let k = n.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ if n == 7 { change } else { 0 };
                [vec![1, n, k, !n], vec![n; more]].concat()
            };
            (0..steps).flat_map(row).collect()
        };
        let run = |pins: &[u64]| {
            let (mut x, mut inputs) = (5u64, vec![]);
            for row in pins.chunks(4 + more) {
                inputs.push(x);
                x = x.wrapping_mul(row[2]).wrapping_add(row[3]);
            }
            (inputs, x)
        };
        let (inputs, end) = run(&pins(0));
        let boundary = |end: u64| Boundary {
            push: vec![(STATE, vec![0, 5])],
            pull: vec![(STATE, vec![steps, end])],
        };
        let system = |hiding: bool, shards: usize| {
            let mut chips = vec![(pinned_step(more), log)];
            chips.splice(0..0, beside.map(|n| (product(), n)));
            System::new(chips, 1, hiding, shards)
        };
        let tables = |pins: &[u64], inputs: &[u64]| {
            let columns = chip.fill_pinned(pins, inputs, log);
            let mut all = vec![columns];
            all.splice(0..0, beside.map(|n| product().fill(&[], n)));
            all
        };
        let all = |pins: Vec<u64>| if beside.is_some() { vec![vec![], pins] } else { vec![pins] };
        chip.check(&tables(&pins(0), &inputs)[beside.is_some() as usize]).unwrap();
        for hiding in [false, true] {
            let pinned = system(hiding, 1).pin(&all(pins(0)));
            // It doesn't depend on what is beside it
            assert_eq!(pinned.root, pin(&[(&chip, log)], &[pins(0)], 1).root);
            roots.push((more, pinned.root));
            let system = system(hiding, 1).with_root(pinned.root);
            let honest = tables(&pins(0), &inputs);
            let prove = |tables: &[Columns], end| {
                let tables = |_| tables.to_vec();
                system.prove_pinned(&[&pinned], &[], &boundary(end), tables, rng())
            };
            let proof = prove(&honest, end);
            system.verify(&[], &boundary(end), &proof).unwrap();
            assert!(system.verify(&[], &boundary(end ^ 1), &proof).is_err());
            if hiding {
                continue;
            }
            // Rows with another constant, which are right in themselves, against the root of the right ones
            let (inputs, other) = run(&pins(2));
            let wrong = tables(&pins(2), &inputs);
            assert!(system.verify(&[], &boundary(other), &prove(&wrong, other)).is_err());
            // And with their own root, which isn't the one that the verifier has
            let mut chips = vec![(pinned_step(more), log)];
            chips.splice(0..0, beside.map(|n| (product(), n)));
            let own = self::System::new(chips, 1, false, 1);
            let forged = own.pin(&all(pins(2)));
            assert_ne!(forged.root, pinned.root);
            let own = own.with_root(forged.root);
            let proof =
                own.prove_pinned(&[&forged], &[], &boundary(other), |_| wrong.clone(), rng());
            own.verify(&[], &boundary(other), &proof).unwrap();
            assert!(system.verify(&[], &boundary(other), &proof).is_err());
        }
    }
    roots.sort();
    roots.dedup();
    assert_eq!(roots.len(), 3, "one for each choice of columns");
}

/// Two tables that go on from each other, each known by a root of its own.
#[test]
fn pinned_columns_by_two_roots() {
    let chips = [(pinned_step(0), 6), (pinned_step(3), 9)];
    // `steps` of the first, then as many of the second
    let steps = 40u64;
    let pins = |which: u64, change: u64| -> Vec<u64> {
        let row = |n: u64| {
            let k = n.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ if n % steps == 7 { change } else { 0 };
            [vec![1, n, k, !n], vec![n; which as usize * 3]].concat()
        };
        (which * steps..(which + 1) * steps).flat_map(row).collect()
    };
    let run = |changes: [u64; 2]| {
        let mut x = 5u64;
        let columns = [0, 1].map(|i| {
            let (chip, log) = &chips[i];
            let pins = pins(i as u64, changes[i]);
            let mut inputs = vec![];
            for row in pins.chunks(4 + 3 * i) {
                inputs.push(x);
                x = x.wrapping_mul(row[2]).wrapping_add(row[3]);
            }
            chip.fill_pinned(&pins, &inputs, *log)
        });
        (columns, x)
    };
    let pinned = |changes: [u64; 2]| {
        [0, 1].map(|i| pin(&[(&chips[i].0, chips[i].1)], &[pins(i as u64, changes[i])], 1))
    };
    let boundary = |end: u64| Boundary {
        push: vec![(STATE, vec![0, 5])],
        pull: vec![(STATE, vec![2 * steps, end])],
    };
    for (hiding, shards) in [(false, 1), (true, 1)] {
        let system = |changes: [u64; 2]| {
            System::of_arrays(chips.to_vec(), vec![0, 1], 1, hiding, shards, 0)
                .with_roots(pinned(changes).map(|p| p.root).to_vec())
        };
        let honest = system([0, 0]);
        let prove = |changes: [u64; 2]| {
            let ((columns, end), [a, b]) = (run(changes), pinned(changes));
            let proof = system(changes).prove_pinned(&[&a, &b], &[], &boundary(end), |_| columns.to_vec(), rng());
            (proof, boundary(end))
        };
        let (proof, end) = prove([0, 0]);
        honest.verify(&[], &end, &proof).unwrap();
        // Each root counts by itself: a proof that is right with another one holds for that one alone
        for changes in [[2, 0], [0, 2]] {
            let (proof, end) = prove(changes);
            system(changes).verify(&[], &end, &proof).unwrap();
            assert!(honest.verify(&[], &end, &proof).is_err(), "{changes:?}");
        }
    }
}
