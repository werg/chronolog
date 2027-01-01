//! Predicates, `he-seal`'s statement, records, and jobs with contributions of every bad kind (docs/HOMOMORPHIC.md §9, §10, §16.4).

mod bgv_common;
use bgv_common::*;
use chronolog_he::bgv::*;
use chronolog_he::circuit::*;
use chronolog_he::codec::{encode, Record, Scope, Val};
use chronolog_he::hash::h;
use chronolog_he::params::Set;
use chronolog_he::pred::{holds, Predicate};
use chronolog_he::records::*;
use chronolog_he::ring::{ntt, Poly};
use chronolog_he::rkg::{rkg_finish, rkg_round1, rkg_round2, rkg_sum1};
use chronolog_he::seal::{context, seal_statement};
use chronolog_he::HeError;

const VOTE: Predicate = choose(9);
const fn choose(w: u16) -> Predicate {
    Predicate::Choose { k: 4, w, least: 1, most: 1 }
}
/// Without a budget.
fn curve(levels: u16, limbs: u8, bits: u8, most: u32) -> Predicate {
    Predicate::Monotone { levels, limbs, bits, most, first: 0, step: 0, scale: 1, budget: 0 }
}
fn cas(i: u8) -> String {
    format!("cas:sha256-{}", format!("{i:02x}").repeat(32))
}
fn path(steps: Vec<Val<'static>>) -> Vec<u8> {
    encode(&Val::Array(steps))
}

/// What a contributor puts into a row and into content, and what its proof would say.
#[derive(Clone)]
struct Given {
    row: Contribution,
    content: Vec<u8>,
    proved: Option<[u8; 128]>,
}
impl Given {
    /// With another ciphertext, which the row names.
    fn with(&self, ct: &Ciphertext) -> Self {
        Given { row: Contribution { ctid: ct.id(), ..self.row.clone() }, content: ct.encode(), proved: self.proved }
    }
}
fn contribute(pk: &PublicKey, pred: &Predicate, m: &[i32], who: u32) -> Given {
    let ctx = context(&[1; 32], &[2; 32], &seed("who", who));
    let input = SealInput { pk: pk.encode(), m: plain(pk.set(), m).encode(), seed: seed("coins", who), pred: pred.encode(), ctx };
    let (stdout, ct) = seal_statement(&input.encode()).unwrap();
    Given { row: Contribution { ctx, ctid: ct.id(), pred: *pred, cas: cas(1), proof: cas(2) }, content: ct.encode(), proved: Some(stdout) }
}
fn inputs(from: &[Given]) -> Vec<Input<'_>> {
    from.iter().map(|g| Input { row: Some(&g.row), content: &g.content, proved: g.proved }).collect()
}
fn of(register: u16, j: &[u16]) -> JobOutput {
    JobOutput { of: Source::Register(register), j: j.to_vec() }
}
fn each(j: &[u16]) -> JobOutput {
    JobOutput { of: Source::Each, j: j.to_vec() }
}
fn job(c: &Committee, circuit: Vec<Op>, outputs: Vec<JobOutput>) -> Job {
    Job { kid: c.kid, inputs: Inputs::Prefix { prefix: path(vec!["vote".into()]), begins: None }, circuit, outputs }
}
fn run(c: &Committee, job: &Job, from: &[Given]) -> Result<(JobHeader, Vec<Ciphertext>), HeError> {
    eval(&[7; 32], job, &c.shape, &c.pk, None, &inputs(from))
}
/// Shares for each output, and the values from the header alone.
fn open(c: &Committee, header: &JobHeader, outputs: &[Ciphertext]) -> Vec<Vec<i32>> {
    header.outputs.iter().zip(outputs).map(|(o, ct)| {
        let shares = c.shares(ct, &o.j).unwrap();
        o.combine(&c.shape, &shares.iter().map(|s| &s[..]).collect::<Vec<_>>()).unwrap()
    }).collect()
}
fn result(c: &Committee, job: &Job, from: &[Given]) -> Vec<Vec<i32>> {
    let (header, outputs) = run(c, job, from).unwrap();
    open(c, &header, &outputs)
}

#[test]
fn a_tally_counts_what_is_proved_and_nothing_else() {
    let c = committee(Set::B12, 4, 256);
    let votes: Vec<_> = [[9, 0, 0, 0], [0, 9, 0, 0], [0, 9, 0, 0], [0, 0, 0, 9]].iter().enumerate().map(|(i, m)| contribute(&c.pk, &VOTE, m, i as u32)).collect();
    let tally = job(&c, vec![Op::Sum { dst: 0 }], vec![of(0, &[0, 1, 2, 3])]);
    let (honest, cts) = run(&c, &tally, &votes).unwrap();
    assert_eq!(open(&c, &honest, &cts), [[9, 18, 0, 9]]);
    assert_eq!((honest.inputs, honest.included, &honest.bits[..]), (4, 4, &[0b1111][..]));
    assert_eq!(honest.inputs_digest, h("inputs", &votes.iter().flat_map(|v| v.row.ctid).collect::<Vec<u8>>()));

    // (0, Δ) for Δ = 1 and 2^15: what the key would show itself through
    let crafted = |delta: i32| {
        let mut c1 = Poly::lift(Set::B12, 4, &[delta]);
        ntt(&mut c1);
        votes[0].with(&Ciphertext { c0: Poly::zero(Set::B12, 4, true), c1, ..Ciphertext::decode(&votes[0].content).unwrap() })
    };
    let other = {
        let (_, pk) = single_keygen(Set::B12, T16, &seed("other key", 0)).unwrap();
        contribute(&pk, &VOTE, &[9], 9)
    };
    let loose = Predicate::Range { lo: -100, hi: 100, count: 4 };
    let bad = [
        Given { proved: None, ..crafted(1) },
        // With a true proof of something else: another ciphertext, another key, another predicate than the row has
        crafted(1 << 15),
        other,
        Given { row: Contribution { pred: VOTE, ..contribute(&c.pk, &loose, &[100, 100], 10).row }, ..contribute(&c.pk, &loose, &[100, 100], 10) },
        Given { row: Contribution { pred: choose(1), ..votes[3].row.clone() }, ..votes[3].clone() },
        // Somebody else's ciphertext and proof under one's own name
        Given { row: Contribution { ctx: context(&[1; 32], &[2; 32], &seed("who", 11)), ..votes[1].row.clone() }, ..votes[1].clone() },
        // No proof, and content that is not what the row names
        Given { proved: None, ..votes[2].clone() },
        Given { content: votes[1].content.clone(), ..votes[2].clone() },
        Given { content: vec![], ..votes[2].clone() },
    ];
    let all: Vec<_> = bad[..5].iter().chain(&votes).chain(&bad[5..]).cloned().collect();
    let (header, cts) = run(&c, &tally, &all).unwrap();
    // Nine and four, of which the sixth to the ninth counted
    assert_eq!((header.inputs, header.included, &header.bits[..]), (13, 4, &[0b1110_0000, 0b0000_0001][..]));
    // The very ciphertext of the honest tally
    assert!(header.outputs == honest.outputs);
    assert_ne!(header.inputs_digest, honest.inputs_digest);
    assert_eq!(open(&c, &header, &cts), [[9, 18, 0, 9]]);
    assert!(run(&c, &tally, &all).unwrap() == (header.clone(), cts), "two runs differ");
    let post = HeHeader::of(&header, 2, cas(3));
    assert_eq!((post.header, post.inputs, post.included, post.coefficients), (header.digest(), 13, 4, 4));
    assert_eq!((&post.bits, post.job), (&header.bits, [7; 32]));
    // Nothing to add up
    assert_eq!(run(&c, &tally, &bad), Err(HeError::Job));
}

/// §9.3: a predicate belongs to a contribution. Voters with different weights are added up in one job.
#[test]
fn every_input_has_its_own_predicate() {
    let c = committee(Set::B12, 4, 256);
    let from = [contribute(&c.pk, &choose(5000), &[5000], 0), contribute(&c.pk, &choose(700), &[0, 700], 1), contribute(&c.pk, &choose(9000), &[9000], 2)];
    let tally = job(&c, vec![Op::Sum { dst: 0 }], vec![of(0, &[0, 1])]);
    assert_eq!(result(&c, &tally, &from), [[14000, 700]]);
    // The bound is the sum of their weights and not their number times the largest
    let m = tally.messages(Set::B12, &from.iter().map(|g| Some(g.row.pred)).collect::<Vec<_>>()).unwrap();
    assert_eq!((m[0].most, m[0].signed, m[0].len), (14700, false, 4));
    // One that is left out is no part of it
    let m = tally.messages(Set::B12, &[Some(choose(32767)), None, Some(choose(32767))]).unwrap();
    assert_eq!(m[0].most, 65534);
    assert_eq!(tally.messages(Set::B12, &[Some(choose(32767)); 3]), Err(HeError::Bound));
}

#[test]
fn every_operation_of_a_circuit() {
    let c = committee(Set::B12, 4, 256);
    let pred = Predicate::Range { lo: -20, hi: 20, count: 3 };
    let (a, b) = ([1, -20, 3], [20, 5, -6]);
    let mut from = vec![contribute(&c.pk, &pred, &a, 0), contribute(&c.pk, &pred, &b, 1)];
    let p = plain(Set::B12, &[0, 2]);
    let name = cas(0);
    let circuit = vec![
        Op::Input { dst: 0, index: 0 },
        Op::Input { dst: 1, index: 1 },
        Op::Add { dst: 2, a: 0, b: 1 },
        Op::Sub { dst: 3, a: 0, b: 1 },
        Op::Scale { dst: 4, a: 3, k: -7 },
        Op::Pmul { dst: 5, a: 0, plain: Operand::Content(name.clone()) },
    ];
    let three = [0, 1, 2];
    let mut all = job(&c, circuit, vec![of(2, &three), of(3, &three), of(4, &three), of(5, &[0, 1, 2, 3])]);
    assert_eq!(Job::decode(&all.encode()).unwrap(), all);
    assert_eq!(run(&c, &all, &from), Err(HeError::Job), "content that nobody put in");
    // What is not there yet is waited for, and is no fault of the job. Content that is no plaintext is one
    let before = all.clone();
    assert_eq!(all.resolve(|_| None), Ok(false));
    assert!(all == before);
    assert!(all.clone().resolve(|_| Some(vec![1])).is_err());
    assert_eq!(all.resolve(|n| (n == name).then(|| p.encode())), Ok(true));
    assert_eq!(Job::decode(&all.encode()).unwrap(), all);
    let (header, cts) = run(&c, &all, &from).unwrap();
    assert_eq!(open(&c, &header, &cts), [vec![21, -15, -3], vec![-19, -25, 9], vec![133, 175, -63], vec![0, 2, -40, 6]]);
    assert_eq!(JobHeader::decode(&header.encode()).unwrap(), header);

    // One that is left out counts as zero, and the others keep their places
    from[0].proved = None;
    assert_eq!(result(&c, &all, &from), [vec![20, 5, -6], vec![-20, -5, 6], vec![140, 35, -42], vec![0, 0, 0, 0]]);
}

/// §10.1: `each` gives some coefficients of every input, also of one that was left out, and nothing moves up into its place.
#[test]
fn each_input_has_its_output() {
    let c = committee(Set::B12, 4, 256);
    let pred = Predicate::Range { lo: 0, hi: 50, count: 2 };
    let mut from: Vec<_> = (0..3).map(|i| contribute(&c.pk, &pred, &[10 * i + 1, 10 * i + 2], i as u32)).collect();
    let wants = job(&c, vec![Op::Sum { dst: 0 }], vec![each(&[0, 1]), of(0, &[1])]);
    assert_eq!(result(&c, &wants, &from), [vec![1, 2], vec![11, 12], vec![21, 22], vec![36]]);
    let (before, _) = run(&c, &wants, &from).unwrap();
    from[1].proved = None;
    let (after, cts) = run(&c, &wants, &from).unwrap();
    assert_eq!(open(&c, &after, &cts), [vec![1, 2], vec![0, 0], vec![21, 22], vec![24]]);
    assert!(before.outputs[0] == after.outputs[0] && before.outputs[2] == after.outputs[2]);
    assert_eq!((after.outputs[1].nu, after.included, &after.bits[..]), (Nu(0), 2, &[0b101][..]));
    assert_eq!(HeHeader::of(&after, 0, cas(0)).coefficients, 7);
    // Also if none counted
    from.iter_mut().for_each(|g| g.proved = None);
    let alone = job(&c, vec![], vec![each(&[0])]);
    assert_eq!(result(&c, &alone, &from), [[0], [0], [0]]);
}

/// §10.2: a path without a row, or with one that is no `Contribution`, is left out, and stops nobody.
#[test]
fn a_row_that_is_none_is_left_out() {
    let c = committee(Set::B12, 4, 256);
    let from = [contribute(&c.pk, &VOTE, &[9], 0), contribute(&c.pk, &VOTE, &[0, 9], 1)];
    let wants = job(&c, vec![Op::Sum { dst: 0 }], vec![of(0, &[0, 1]), each(&[0])]);
    let mut inputs = inputs(&from);
    inputs.insert(1, Input { row: None, content: &[], proved: from[0].proved });
    let (header, cts) = eval(&[7; 32], &wants, &c.shape, &c.pk, None, &inputs).unwrap();
    assert_eq!(open(&c, &header, &cts), [vec![9, 9], vec![9], vec![0], vec![0]]);
    assert_eq!((header.inputs, header.included, &header.bits[..]), (3, 2, &[0b101][..]));
    assert_eq!(header.inputs_digest, h("inputs", &[from[0].row.ctid, [0; 32], from[1].row.ctid].concat()));

    // A predicate out of its ranges makes the row no `Contribution`. One that names more than N coefficients may be of a larger set: it is left out
    // with its `ctid`
    for pred in [choose(0), Predicate::Range { lo: 0, hi: HIGH + 1, count: 1 }] {
        assert!(Contribution::decode(&Contribution { pred, ..from[0].row.clone() }.encode()).is_err());
    }
    let row = Contribution { pred: Predicate::Range { lo: 0, hi: 9, count: 4097 }, ..from[0].row.clone() };
    assert_eq!(Contribution::decode(&row.encode()).as_ref(), Ok(&row));
    let all = [Given { row: row.clone(), ..from[0].clone() }, from[1].clone()];
    let (header, _) = run(&c, &wants, &all).unwrap();
    assert_eq!((header.included, &header.bits[..]), (1, &[0b10][..]));
    assert_eq!(header.inputs_digest, h("inputs", &[row.ctid, from[1].row.ctid].concat()));
}

/// B13: inputs are taken down to the level of decryption, and one that was left out with them, from the top as every input.
#[test]
fn a_product_of_two_inputs() {
    let c = committee(Set::B13, 4, 16);
    let one: Vec<_> = c.seeds.iter().map(|s| rkg_round1(&c.kid, s)).collect();
    let sum = rkg_sum1(&one).unwrap();
    let two: Vec<_> = c.seeds.iter().map(|s| rkg_round2(&c.kid, s, &sum).unwrap()).collect();
    let rlk = rkg_finish(&sum, &two).unwrap();
    let pred = Predicate::Range { lo: -7, hi: 7, count: 2 };
    let mut from = vec![contribute(&c.pk, &pred, &[3, -2], 0), contribute(&c.pk, &pred, &[5, 7], 1)];
    let circuit = vec![Op::Input { dst: 0, index: 0 }, Op::Input { dst: 1, index: 1 }, Op::Mul { dst: 2, a: 0, b: 1 }, Op::Drop { dst: 2, a: 2, count: 2 }];
    let product = job(&c, circuit, vec![of(2, &[0, 1, 2]), each(&[1])]);
    let run = |from: &[Given], rlk| eval(&[7; 32], &product, &c.shape, &c.pk, rlk, &inputs(from));
    let (header, cts) = run(&from, Some(&rlk)).unwrap();
    assert_eq!(open(&c, &header, &cts), [vec![15, 11, -14], vec![-2], vec![7]]);
    assert_eq!(JobHeader::decode(&header.encode()).unwrap(), header);
    assert_eq!(run(&from, None).err(), Some(HeError::Set));
    from[0].proved = None;
    let (header, cts) = run(&from, Some(&rlk)).unwrap();
    assert_eq!(open(&c, &header, &cts), [vec![0, 0, 0], vec![0], vec![7]]);
}

#[test]
fn circuits_that_are_refused() {
    let c = committee(Set::B12, 4, 256);
    let bit = Predicate::Range { lo: 0, hi: 1, count: 1 };
    let from = [contribute(&c.pk, &bit, &[1], 0)];
    let get = Op::Input { dst: 0, index: 0 };
    let refuse = |ops: Vec<Op>, outputs: Vec<JobOutput>, why: HeError| {
        assert_eq!(run(&c, &job(&c, ops.clone(), outputs), &from), Err(why), "{ops:?}");
    };
    refuse(vec![Op::Input { dst: 0, index: 1 }], vec![of(0, &[0])], HeError::Job);
    refuse(vec![Op::Add { dst: 1, a: 0, b: 0 }], vec![of(1, &[0])], HeError::Job);
    refuse(vec![get.clone()], vec![of(1, &[0])], HeError::Job);
    refuse(vec![get.clone()], vec![], HeError::Job);
    refuse(vec![get.clone()], vec![of(0, &[2, 1])], HeError::Job);
    refuse(vec![get.clone(), Op::Mul { dst: 1, a: 0, b: 0 }], vec![of(1, &[0])], HeError::Set);
    refuse(vec![get.clone(), Op::Drop { dst: 1, a: 0, count: 1 }], vec![of(1, &[0])], HeError::Level);
    // What is not put out may wrap; what is put out may not
    let scale = |dst, a| Op::Scale { dst, a, k: 1 << 15 };
    let none = Operand::Inline(plain(Set::B12, &[0]));
    let ops = vec![get.clone(), scale(1, 0), scale(1, 1), Op::Pmul { dst: 2, a: 1, plain: none }];
    refuse(ops.clone(), vec![of(1, &[0])], HeError::Bound);
    assert!(run(&c, &job(&c, ops, vec![of(2, &[0])]), &from).is_ok());
    // Messages that are all zero never wrap, so here it is the noise alone that goes past ν_max
    let nil = Predicate::Range { lo: 0, hi: 0, count: 1 };
    let zeros = [contribute(&c.pk, &nil, &[], 0)];
    assert!(run(&c, &job(&c, vec![get.clone(), scale(1, 0)], vec![of(1, &[0])]), &zeros).is_ok());
    assert_eq!(run(&c, &job(&c, vec![get.clone(), scale(1, 0), scale(1, 1)], vec![of(1, &[0])]), &zeros), Err(HeError::Bound));

    let good = job(&c, vec![get], vec![of(0, &[0])]);
    let listed = |list: Vec<Vec<u8>>| run(&c, &Job { inputs: Inputs::List(list), ..good.clone() }, &from);
    assert!(listed(vec![vec![0x80]]).is_ok());
    assert_eq!(listed(vec![vec![0x80]; 2]), Err(HeError::Job));
    assert_eq!(listed(vec![]), Err(HeError::Job));
    // No input at all, whatever it asks for
    assert_eq!(run(&c, &job(&c, vec![], vec![each(&[0])]), &[]), Err(HeError::Job));
    // At most 2^14 coefficients, and `each` takes its own of every input
    let many: Vec<u16> = (0..4096).collect();
    let five = [0; 5].map(|_| Given { proved: None, ..from[0].clone() });
    assert!(run(&c, &job(&c, vec![], vec![each(&many)]), &five[..4]).is_ok());
    assert_eq!(run(&c, &job(&c, vec![], vec![each(&many)]), &five), Err(HeError::Job));
    assert_eq!(run(&c, &Job { kid: [0; 32], ..good.clone() }, &from), Err(HeError::Set));
    let seven = KeyShape::threshold(Set::B12, 21, 256).unwrap();
    assert_eq!(eval(&[7; 32], &good, &seven, &c.pk, None, &inputs(&from)), Err(HeError::Set));
}

/// §8.4, message bounds: the last sum that fits comes out right, and the next is refused.
#[test]
fn sums_that_would_wrap_are_refused() {
    let c = committee(Set::B12, 4, 256);
    let two = |lo, hi, x| {
        let pred = Predicate::Range { lo, hi, count: 1 };
        [contribute(&c.pk, &pred, &[x], 0), contribute(&c.pk, &pred, &[x], 1)]
    };
    let sum = |k| job(&c, vec![Op::Sum { dst: 0 }, Op::Scale { dst: 0, a: 0, k }], vec![of(0, &[0])]);
    // Not below zero: up to 2^16 − 1
    let most = Job { circuit: vec![Op::Sum { dst: 0 }, Op::Input { dst: 1, index: 0 }, Op::Add { dst: 0, a: 0, b: 1 }], ..sum(1) };
    assert_eq!(result(&c, &most, &two(0, 21845, 21845)), [[65535]]);
    let from = two(0, 32767, 32767);
    assert_eq!(result(&c, &sum(1), &from), [[65534]]);
    assert_eq!(run(&c, &sum(2), &from), Err(HeError::Bound));
    // Signed: up to 2^15 − 1
    assert_eq!(result(&c, &sum(1), &two(-16383, 16383, -16383)), [[-32766]]);
    assert_eq!(run(&c, &sum(1), &two(-16384, 16384, -16384)), Err(HeError::Bound));
}

/// §8.4: a product of two that are not below zero may be, where its degrees reach N. X^(N−1)·X = −1.
#[test]
fn a_product_that_goes_around_has_a_sign() {
    let c = committee(Set::B12, 4, 256);
    let signed_after = |count, p: &[i32]| {
        let by = Op::Pmul { dst: 0, a: 0, plain: Operand::Inline(plain(Set::B12, p)) };
        let m = job(&c, vec![Op::Input { dst: 0, index: 0 }, by], vec![of(0, &[0])]).messages(Set::B12, &[Some(Predicate::Range { lo: 0, hi: 1, count })]).unwrap()[0];
        (m.signed, m.len)
    };
    assert_eq!(signed_after(4096, &[0, 1]), (true, 4096));
    assert_eq!(signed_after(4095, &[0, 1]), (false, 4096));
    assert_eq!(signed_after(4095, &[0, 0, 1]), (true, 4096));
    assert_eq!(signed_after(3, &[1, 1]), (false, 4));
    assert_eq!(signed_after(3, &[1, -1]), (true, 4));
    // A number alone goes nowhere
    assert_eq!(signed_after(4096, &[2]), (false, 4096));

    let bits = Predicate::Range { lo: 0, hi: 1, count: 4096 };
    let mut last = vec![0; 4096];
    last[4095] = 1;
    let from = [contribute(&c.pk, &bits, &last, 0)];
    let by = |p: &[i32]| job(&c, vec![Op::Input { dst: 0, index: 0 }, Op::Pmul { dst: 0, a: 0, plain: Operand::Inline(plain(Set::B12, p)) }], vec![of(0, &[0, 4095])]);
    assert_eq!(result(&c, &by(&[0, 1]), &from), [[-1, 0]]);
    // So 40,000 can be told from −25,536
    let scaled = by(&[20000]);
    let twice = Job { circuit: [scaled.circuit.clone(), vec![Op::Add { dst: 0, a: 0, b: 0 }]].concat(), ..scaled };
    assert_eq!(result(&c, &twice, &from), [[0, 40000]]);
}

/// §10.1: steps are compared and not bytes.
#[test]
fn what_lies_below_a_path() {
    let vote = path(vec!["vote".into()]);
    let cases: [(Vec<Val<'static>>, bool); 6] = [
        (vec!["vote".into(), 1u8.into()], true),
        (vec!["vote".into(), 1u8.into(), "x".into()], true),
        (vec!["vote".into()], false),
        (vec!["votes".into(), 1u8.into()], false),
        (vec![1u8.into(), "vote".into()], false),
        (vec![], false),
    ];
    for (steps, below) in cases {
        let at = path(steps);
        assert!(!at.starts_with(&vote) || at == vote);
        assert_eq!(path_below(&vote, None, &at), Ok(below), "{at:?}");
    }
    assert_eq!(path_below(&path(vec![]), None, &vote), Ok(true));
    assert!(path_below(b"vote/", None, &vote).is_err() && path_below(&vote, None, &[1]).is_err());
}

/// Rows of one step, such as `cast/<round>/<person>`.
#[test]
fn a_step_may_have_to_begin_with_something() {
    let (text, bytes) = (Begins::Text("cast/1/".into()), Begins::Bytes(b"cast/1/".to_vec()));
    let below = |begins: &Begins, steps: Vec<Val<'static>>| path_below(&path(vec![]), Some(begins), &path(steps)).unwrap();
    assert!(below(&text, vec!["cast/1/ann".into()]) && below(&text, vec!["cast/1/".into(), 7u8.into()]));
    assert!(!below(&text, vec!["cast/10/ann".into()]) && !below(&text, vec!["cast/1".into()]) && !below(&text, vec![]));
    assert!(below(&bytes, vec![b"cast/1/ann".to_vec().into()]));
    // Of the other kind, and a number
    assert!(!below(&bytes, vec!["cast/1/ann".into()]) && !below(&text, vec![b"cast/1/ann".to_vec().into()]) && !below(&text, vec![1u8.into()]));
    // The steps before it are compared whole
    let under = |steps: Vec<Val<'static>>| path_below(&path(vec!["a".into()]), Some(&text), &path(steps)).unwrap();
    assert!(under(vec!["a".into(), "cast/1/x".into()]) && !under(vec!["b".into(), "cast/1/x".into()]) && !under(vec!["a".into()]));

    let with = |begins| Job {
        kid: [1; 32],
        inputs: Inputs::Prefix { prefix: path(vec![]), begins: Some(begins) },
        circuit: vec![],
        outputs: vec![each(&[0])],
    };
    for begins in [text.clone(), bytes.clone()] {
        assert_eq!(Job::decode(&with(begins.clone()).encode()), Ok(with(begins)));
    }
    assert_ne!(with(text).encode(), with(bytes).encode());
    for none in [Begins::Text(String::new()), Begins::Bytes(vec![])] {
        assert_eq!(Job::decode(&with(none).encode()), Err(HeError::NotCanonical));
    }
}

#[test]
fn predicates_at_their_edges() {
    let at = |c: &[(usize, i32)]| {
        let mut m = vec![0; 4096];
        c.iter().for_each(|(i, x)| m[*i] = *x);
        plain(Set::B12, &m)
    };
    let check = |p: Predicate, yes: &[&[(usize, i32)]], no: &[&[(usize, i32)]]| {
        assert_eq!(Predicate::decode(&p.encode()), Ok(p));
        yes.iter().for_each(|c| assert!(holds(&p, &at(c)), "{p:?} {c:?}"));
        no.iter().for_each(|c| assert!(!holds(&p, &at(c)), "{p:?} {c:?}"));
    };
    check(Predicate::Range { lo: -3, hi: 10, count: 2 }, &[&[(0, -3), (1, 10)], &[]], &[&[(0, -4)], &[(1, 11)], &[(2, 1)], &[(4095, -1)]]);
    check(Predicate::Range { lo: 1, hi: 5, count: 2 }, &[&[(0, 1), (1, 5)]], &[&[(0, 1)], &[]]);
    check(Predicate::Range { lo: LOW, hi: HIGH, count: 1 }, &[&[(0, LOW)], &[(0, HIGH)]], &[&[(1, 1)]]);
    check(VOTE, &[&[(0, 9)], &[(3, 9)]], &[&[], &[(0, 9), (1, 9)], &[(0, 1)], &[(0, -9)], &[(4, 9)], &[(0, 9), (4, 9)], &[(0, 10), (1, -1)], &[(0, LOW)]]);
    check(Predicate::Choose { k: 4, w: 9, least: 0, most: 1 }, &[&[], &[(2, 9)]], &[&[(0, 9), (1, 9)], &[(0, 9), (1, -9)], &[(0, 18)]]);
    check(
        Predicate::Choose { k: 4, w: 9, least: 2, most: 3 },
        &[&[(0, 9), (3, 9)], &[(0, 9), (1, 9), (2, 9)]],
        &[&[], &[(0, 9)], &[(0, 9), (1, 9), (2, 9), (3, 9)], &[(0, 18)], &[(0, 9), (1, 8), (2, 1)]],
    );
    check(Predicate::Choose { k: 4096, w: 32767, least: 1, most: 1 }, &[&[(4095, 32767)]], &[&[(0, 32767), (1, 32767)], &[(0, -32768)]]);
    check(
        curve(3, 2, 4, 100),
        // 100 ≥ 95 ≥ 95
        &[&[(0, 4), (1, 6), (2, 15), (3, 5), (4, 15), (5, 5)], &[]],
        &[&[(0, 5), (1, 6)], &[(0, 1), (2, 2)], &[(0, 16)], &[(0, 1), (2, -1)], &[(6, 1)], &[(0, 1), (1, 1), (2, 0), (3, 2)]],
    );
    check(curve(1, 4, 8, u32::MAX), &[&[(0, 255), (1, 255), (2, 255), (3, 255)]], &[&[(3, 256)]]);
    // At 7, 9 and 11 halves each, 50 pay for 14, 11 and 9
    check(
        Predicate::Monotone { levels: 3, limbs: 1, bits: 4, most: 15, first: 7, step: 2, scale: 2, budget: 50 },
        &[&[(0, 14), (1, 11), (2, 9)], &[]],
        &[&[(0, 15)], &[(0, 12), (1, 12)], &[(0, 10), (1, 10), (2, 10)]],
    );
    // (2^32 − 1)·(2^64 − 1)·2 passes 64 bits, and is (2^64 − 1)·(2^33 − 2)
    let dear = |scale| Predicate::Monotone { levels: 2, limbs: 4, bits: 8, most: u32::MAX, first: u64::MAX, step: u64::MAX, scale, budget: u64::MAX };
    let full: Vec<_> = (0..8).map(|i| (i, 255)).collect();
    check(dear((1 << 33) - 2), &[&full], &[]);
    check(dear((1 << 33) - 3), &[&full[..4]], &[&full]);
    check(
        Predicate::Square { bits: 8, limbs: 2 },
        &[&[], &[(0, 15), (1, 15), (2, 1), (4, 14), (5, 15)], &[(0, 2), (2, 4)]],
        &[&[(0, 2), (2, 5)], &[(0, 16)], &[(0, 2), (2, -12), (3, 1)], &[(2, 1)]],
    );
    // x = 2^31 − 1 in 31 bits, each a limb; and limbs of x² beyond 64 bits are looked at
    let wide = Predicate::Square { bits: 31, limbs: 30 };
    let x: Vec<(usize, i32)> = (0..16).map(|i| (i, if i < 15 { 3 } else { 1 })).collect();
    let squared = ((1u64 << 31) - 1).pow(2);
    let of: Vec<_> = x.iter().copied().chain((0..31).map(|i| (30 + i, (squared >> (2 * i) & 3) as i32))).collect();
    let high = [&of[..], &[(89, 1)]].concat();
    check(wide, &[&of], &[&x, &high]);

    for p in [
        Predicate::Range { lo: 1, hi: 0, count: 1 },
        Predicate::Range { lo: 0, hi: 1, count: 0 },
        Predicate::Range { lo: 0, hi: HIGH + 1, count: 1 },
        Predicate::Range { lo: LOW - 1, hi: 0, count: 1 },
        choose(0),
        choose(32768),
        Predicate::Choose { k: 4, w: 1, least: 2, most: 1 },
        Predicate::Choose { k: 4, w: 1, least: 0, most: 5 },
        Predicate::Choose { k: 4, w: 1, least: 0, most: 0 },
        curve(1, 3, 11, 1),
        curve(1, 1, 16, 1),
        curve(0, 1, 1, 1),
        Predicate::Monotone { levels: 1, limbs: 1, bits: 1, most: 1, first: 0, step: 0, scale: 0, budget: 0 },
        Predicate::Square { bits: 2, limbs: 3 },
        Predicate::Square { bits: 16, limbs: 1 },
        Predicate::Square { bits: 32, limbs: 4 },
    ] {
        assert!(p.check().is_err() && Predicate::decode(&p.encode()).is_err() && !holds(&p, &at(&[])), "{p:?}");
    }
    assert!(!holds(&Predicate::Range { lo: 0, hi: 1, count: 4097 }, &at(&[])), "more than there are");
}

#[test]
fn the_statement_is_about_just_what_was_read() {
    let c = committee(Set::B12, 4, 16);
    let good = SealInput { pk: c.pk.encode(), m: plain(Set::B12, &[0, 9]).encode(), seed: [3; 32], pred: VOTE.encode(), ctx: [4; 32] };
    let (out, ct) = seal_statement(&good.encode()).unwrap();
    assert_eq!(out, [c.pk.id(), ct.id(), VOTE.id(), [4; 32]].concat()[..]);
    assert!(ct == encrypt(&c.pk, &plain(Set::B12, &[0, 9]), &[3; 32]).unwrap());
    let with = |f: fn(&mut SealInput)| {
        let mut i = good.clone();
        f(&mut i);
        seal_statement(&i.encode()).unwrap_err()
    };
    assert_eq!(with(|i| i.m = plain(Set::B12, &[9, 9]).encode()), HeError::Predicate);
    assert_eq!(with(|i| i.m = plain(Set::B13, &[9]).encode()), HeError::Set);
    assert_eq!(with(|i| i.pk.push(0)), HeError::NotCanonical);
    assert_eq!(with(|i| i.pred = vec![0xa0]), HeError::NotCanonical);
    // A key that says it has fewer subsets is another key
    let fewer = PublicKey::new(Set::B12, T16, 1, c.kid, c.pk.b().clone()).unwrap();
    assert_ne!(fewer.id(), c.pk.id());
}

#[test]
fn records_have_one_spelling() {
    fn both<R: Record + PartialEq>(r: &R) -> Vec<u8> {
        let b = r.encode();
        assert!(R::decode(&b).unwrap() == *r);
        assert!(R::decode(&b[..b.len() - 1]).is_err());
        assert!(R::decode(&[&b[..], &[0]].concat()).is_err());
        b
    }
    let (sk, pk) = single_keygen(Set::B12, 1 << 32, &seed("records", 0)).unwrap();
    both(&pk);
    let m = Plaintext::new(Set::B12, 1 << 32, &[i32::MIN, i32::MAX]).unwrap();
    both(&m);
    let ct = encrypt(&pk, &m, &[5; 32]).unwrap();
    assert_eq!(both(&ct).len() - 106_496, both(&Ciphertext { nu: Nu(1), ..ct.clone() }).len() - 106_496);
    let again = SecretKey::decode(&sk.encode()).unwrap();
    assert_eq!(decrypt_single(&again, &ct).unwrap().0[..2], [i32::MIN as i64, i32::MAX as i64]);
    // A residue of a prime or more, a bound that allows no decryption, and sizes that are none
    let mut high = ct.clone();
    high.c0.r[0] = (1 << 26) - 1;
    assert_eq!(Ciphertext::decode(&high.encode()), Err(HeError::NotCanonical));
    for bad in [Ciphertext { nu: Nu(u128::MAX), ..ct.clone() }, Ciphertext { s: 5, ..ct.clone() }, Ciphertext { t: 1 << 20, ..ct.clone() }, Ciphertext { level: 3, ..ct.clone() }] {
        assert_eq!(Ciphertext::decode(&bad.encode()), Err(HeError::NotCanonical));
    }

    let scope = Scope { domain: [1; 32], topic: "ballot".into(), program: [2; 32] };
    let request = KeyRequest { eid: [4; 32], set: Set::B12, scope, nonce: [3; 32], dmax: 16, jobs: 1, life: KeyRequest::MAX_LIFE, min_contributions: 1 };
    both(&request);
    assert_eq!(request.shape(21).unwrap().kappa, 44);
    for bad in [KeyRequest { dmax: 0, ..request.clone() }, KeyRequest { jobs: 0, ..request.clone() }, KeyRequest { life: KeyRequest::MAX_LIFE + 1, ..request.clone() }, KeyRequest { dmax: KeyRequest::MAX_DMAX + 1, ..request.clone() }, KeyRequest { min_contributions: 0, ..request.clone() }, KeyRequest { set: Set::L10, ..request.clone() }] {
        assert!(KeyRequest::decode(&bad.encode()).is_err());
    }
    both(&HeShare { job: [1; 32], seat: 12, header: [2; 32], items: vec![(0, [3; 32]), (714, [4; 32])], content: cas(1) });
    both(&HeRefuse { job: [1; 32], seat: 12 });
    both(&Contribution { ctx: [1; 32], ctid: [2; 32], pred: VOTE, cas: cas(1), proof: cas(2) });
    let post = HeHeader { job: [1; 32], seat: 0, header: [2; 32], content: cas(1), inputs: 9, included: 8, bits: vec![0xfd, 1], coefficients: 1 };
    both(&post);
    for bad in [
        HeHeader { bits: vec![0xfd], ..post.clone() },
        HeHeader { bits: vec![0xfd, 3], ..post.clone() },
        HeHeader { included: 7, ..post.clone() },
        HeHeader { inputs: 0, included: 0, bits: vec![], ..post.clone() },
        HeHeader { coefficients: MOST_COEFFICIENTS + 1, ..post.clone() },
        HeHeader { content: "cas:sha256-00".into(), ..post.clone() },
    ] {
        assert!(HeHeader::decode(&bad.encode()).is_err(), "{bad:?}");
    }
    both(&HeResult { job: [1; 32], seat: 0, header: [2; 32], values: vec![vec![-32768, 65535], vec![]] });
    assert!(HeResult::decode(&HeResult { job: [1; 32], seat: 0, header: [2; 32], values: vec![vec![65536]] }.encode()).is_err());

    // Three coefficients at four primes of 26 bits are 312 bits: one run
    let r: Vec<u32> = (0..12).map(|i| i * 1_000_003).collect();
    let packed = pack_residues(Set::B12, &r);
    assert_eq!(packed.len(), 39);
    assert_eq!(unpack_residues(Set::B12, 4, 3, &packed).unwrap(), r);
    // Below the first prime and not below the last
    let mut over = r.clone();
    over[11] = 64_946_177;
    assert!(unpack_residues(Set::B12, 4, 3, &pack_residues(Set::B12, &over)).is_err());
    let digest = share_digest(Set::B12, 2, &[r.clone(), r]);
    assert_eq!(digest, h("share", &[&[2, 0][..], &packed, &packed].concat()));
    assert_ne!(job_ref("ab", b"c", b"x"), job_ref("a", b"bc", b"x"));
}
