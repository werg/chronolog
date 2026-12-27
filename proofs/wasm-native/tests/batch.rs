//! One proof of several folded ones, by somebody who has nothing but them.

use chronolog_wasm_native::{
    batch::{self, Batch, Entry},
    folded::{Folded, SetUp, What},
    stated::{self, Question},
};
use rand::rng;

/// Says its first argument's first byte.
const SMALL: &str = r#"(module
    (import "wasi_snapshot_preview1" "args_get" (func $args (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (func (export "_start")
        (drop (call $args (i32.const 64) (i32.const 128)))
        (i32.store (i32.const 0) (i32.load (i32.const 64)))
        (i32.store (i32.const 4) (i32.const 1))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;

#[test]
fn several_proofs_become_one() {
    let module = wat::parse_str(SMALL).unwrap();
    let (hidden, secret) = stated::hide(&module, [7; 32]).unwrap();
    let folded = |what: What, program: &_, run: &_, says: &[u8]| {
        let with = SetUp::new(what, what.size_for(program, run).unwrap()).unwrap();
        with.prove(program, run, says, rng()).unwrap()
    };
    let run = |arg: &str| {
        let of = Question {
            salt: [3; 32],
            args: vec![arg.into()],
            input: vec![],
            environment: chronolog_run_statement::environment(0, "", "/", &[]).unwrap(),
            place: b"somewhere".to_vec(),
            max_fuel: 1 << 30,
            max_memory: 1 << 20,
        };
        let (run, name, known_by) = stated::run(&hidden, Some(&secret), &of, 1 << 24).unwrap();
        let program = known_by.unwrap();
        let proof = folded(What::Run, &hidden, &run, &[name, program].concat());
        (Entry::Run { name, program }, proof)
    };
    let (translates, translation, program) = stated::run_translation(&module, &secret, 1 << 28).unwrap();
    let translation = folded(What::Translation, &translates, &translation, &program);
    let all = [run("a"), run("b"), (Entry::Translation { program }, translation)];
    let start = std::time::Instant::now();
    let with = Batch::new().unwrap();
    eprintln!("set up in {:?}, members {:?}", start.elapsed(), with.form());

    let start = std::time::Instant::now();
    let given: Vec<(Entry, &Folded)> = all.iter().map(|(e, p)| (*e, p)).collect();
    let proof = with.prove(&given, rng()).unwrap();
    eprintln!("size: {} bytes, {:?}", proof.len(), start.elapsed());
    let entries = all.each_ref().map(|(e, _)| *e);
    let start = std::time::Instant::now();
    batch::verify(&entries, &proof).unwrap();
    eprintln!("size: checked in {:?}", start.elapsed());

    // Another list: in another order, longer, shorter, or with an entry that is another in one bit or in its kind
    let [a, b, c] = entries;
    let Entry::Run { name, .. } = a else { unreachable!() };
    let mut other = name;
    other[31] ^= 0x80;
    for wrong in [
        &[][..],
        &[b, a, c],
        &[a, c, b],
        &[a, b],
        &[a],
        &[a, b, c, c],
        &[a, b, b],
        &[Entry::Run { name: other, program }, b, c],
        &[Entry::Run { name: program, program: name }, b, c],
        &[a, b, Entry::Translation { program: name }],
        &[Entry::Translation { program }, b, c],
    ] {
        assert!(batch::verify(wrong, &proof).is_err(), "{wrong:?}");
    }
    for at in [0, proof.len() / 2, proof.len() - 1] {
        let mut wrong = proof.clone();
        wrong[at] ^= 1;
        assert!(batch::verify(&entries, &wrong).is_err());
    }

    // Nobody can take in a proof for what it doesn't say, or one that doesn't hold
    assert!(with.take(&a, &all[1].1, rng()).is_err());
    assert!(with.take(&Entry::Run { name: other, program }, &all[0].1, rng()).is_err());
    assert!(with.take(&Entry::Translation { program }, &all[0].1, rng()).is_err());
    let mut wrong = all[0].1.clone();
    let middle = wrong.proof.len() / 2;
    wrong.proof[middle] ^= 1;
    assert!(with.take(&a, &wrong, rng()).is_err());

    // A list of one is one, too, and a proof of a part is none of the whole
    let one = with.prove(&given[..1], rng()).unwrap();
    batch::verify(&[a], &one).unwrap();
    assert!(batch::verify(&entries, &one).is_err());
    assert_eq!(one.len(), proof.len());
}

/// What is hashed for one kind can't be read as another.
#[test]
fn digests_have_one_reading() {
    let (x, y) = ([1; 32], [2; 32]);
    let run = Entry::Run { name: x, program: y };
    let translation = |program| Entry::Translation { program };
    let of = |all: &[Entry]| batch::digest(all).unwrap();
    assert!(batch::digest(&[]).is_none());
    // A pair, whose digests somebody gives out as a run
    let pair = [translation(x), translation(y)];
    let [name, program] = pair.map(|e| of(&[e]));
    assert_ne!(of(&pair), of(&[Entry::Run { name, program }]));
    let lists = [
        vec![run],
        vec![translation(x)],
        vec![translation(y)],
        vec![run, run],
        vec![run, run, run],
        vec![run, run, run, run],
        vec![translation(x), run],
        vec![run, translation(x)],
    ];
    for (i, a) in lists.iter().enumerate() {
        for b in &lists[i + 1..] {
            assert_ne!(of(a), of(b));
        }
    }
}
