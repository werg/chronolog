//! The bus and the chips together: an honest proof holds, and each way to cheat that a chip or the bus has to stop is stopped.

use chronolog_wasm_native::{
    bus::Boundary,
    chip::{Chip, Columns, Lin},
    system::System,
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
