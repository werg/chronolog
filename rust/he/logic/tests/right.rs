//! Circuits on encrypted bits give what they give in plain numbers, and what isn't as it should be is refused.
use chronolog_he_logic::circuit::Circuit as Keyed;
use chronolog_he_logic::key::{EvaluationKey, Secret, KEY_BYTES};
use chronolog_he_logic::run::Run;
use chronolog_he_logic::Refused;
use chronolog_secret_compiler::keyed::to_keyed;
use chronolog_secret_compiler::{compile, Circuit, Limits, Shape};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

struct Person {
    secret: Secret,
    bytes: Vec<u8>,
    key: EvaluationKey,
}
static PERSON: LazyLock<Person> = LazyLock::new(|| {
    let secret = Secret::new(&[7; 32]);
    let bytes = secret.evaluation_key();
    assert_eq!(bytes.len(), KEY_BYTES);
    Person { key: EvaluationKey::read(&bytes).expect("its own key"), secret, bytes }
});

fn evaluate(circuit: &Keyed, sealed: &[u8]) -> Vec<u8> {
    let mut run = Run::new(&PERSON.key, circuit.clone(), sealed).expect("a run");
    while run.step(&PERSON.key, 3).expect("a step") > 0 {
        assert_eq!(run.output(), Err(Refused::Order));
    }
    run.output().expect("an output")
}
fn through(circuit: &Keyed, values: &[u64], coins: u8) -> Vec<u64> {
    let sealed = PERSON.secret.seal(circuit, values, &[coins; 32]).expect("sealed");
    PERSON.secret.open(circuit, &sealed, &evaluate(circuit, &sealed)).expect("opened")
}

/// Three inputs of one bit. Two gates of each kind, some bits turned around or known, and outputs that no gate made.
fn small() -> Keyed {
    let mut file = b"clgkey01".to_vec();
    file.extend([3, 1, 1, 1, 6]);
    // Twice how far back it is, and one more if turned around
    file.extend([1, 6, 4, 2]); //    w3 = most(a, b, c)
    file.extend([2, 8, 6, 4]); //    w4 = odd(a, b, c)
    file.extend([3, 10, 8, 6]); //   w5 = a ? b : c
    file.extend([1, 0, 13, 8]); //   w6 = and(not a, c)
    file.extend([2, 9, 7, 1]); //    w7 = odd(not w3, not w4, 1)
    file.extend([3, 7, 9, 12]); //   w8 = not w5 ? not w4 : c
    file.extend([2, 6, 12, 10, 8, 6, 4, 2, 5, 13, 18, 19, 1, 0]);
    Keyed::read(&file).expect("as it is written")
}
#[test]
fn every_gate_on_every_input() {
    let circuit = small();
    for code in 0..8u8 {
        let [a, b, c] = [code & 1 == 1, code & 2 == 2, code & 4 == 4];
        let w3 = a & b | a & c | b & c;
        let w4 = a ^ b ^ c;
        let w5 = if a { b } else { c };
        let w6 = !a & c;
        let w7 = !w3 ^ !w4 ^ true;
        let w8 = if !w5 { !w4 } else { c };
        let number = |bits: &[bool]| bits.iter().enumerate().map(|(i, b)| u64::from(*b) << i).sum::<u64>();
        let wanted = [number(&[w3, w4, w5, w6, w7, w8]), number(&[!w3, a, !a, true, false])];
        let got = through(&circuit, &[u64::from(a), u64::from(b), u64::from(c)], code);
        assert_eq!(got, wanted, "{a} {b} {c}");
    }
}

/// An ordinary program in Rust, built to WebAssembly and compiled, whose inputs nobody sees who computes.
#[test]
fn a_program_on_encrypted_numbers() {
    let wasm = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../packages/derivations/wasm/secret-programs.wasm")).expect("the example programs");
    let shape = Shape { entry: "second_price".into(), public: Vec::new(), secret: vec![64; 2], output: vec![32, 64] };
    let words = compile(&wasm, &shape, Limits::default()).expect("a circuit");
    let circuit = Keyed::read(&to_keyed(&words).expect("in bits").encode()).expect("its file");
    for bids in [[1_000_000_007, 999_999_999_999], [u64::MAX, u64::MAX - 1]] {
        let wanted = words.eval(&bids).expect("in plain");
        assert_eq!(wanted, [u64::from(bids[1] > bids[0]), bids[0].min(bids[1])]);
        assert_eq!(through(&circuit, &bids, 1), wanted);
    }
}
/// Arithmetic of eight bits, with a carry through all of them and a product.
#[test]
fn arithmetic_on_encrypted_numbers() {
    use chronolog_secret_compiler::Line;
    use chronolog_wires::Gate;
    let (width, a, b) = (8, 0, 1);
    let lines = [Gate::Add { width, a, b }, Gate::Sub { width, a, b }, Gate::Mul { width, a, b }, Gate::Equal { width, a, b }, Gate::Less { width, a, b }].map(Line::Gate).to_vec();
    let words = Circuit { inputs: vec![8; 2], lines, outputs: vec![2, 3, 4, 5, 6] };
    let circuit = Keyed::read(&to_keyed(&words).expect("in bits").encode()).expect("its file");
    for pair in [[255, 1], [171, 205], [9, 9]] {
        assert_eq!(through(&circuit, &pair, 2), words.eval(&pair).expect("in plain"), "{pair:?}");
    }
}

/// The same bytes on every machine: this writes down what the machine gives, and the test of `logic.wasm` (packages/he/src/logic.test.ts) has to come to the same.
///   SAME_BYTES=write cargo test --release same_bytes
#[test]
fn same_bytes() {
    let hex = |bytes: &[u8]| Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect::<String>();
    let circuit = small();
    let sealed = PERSON.secret.seal(&circuit, &[1, 0, 1], &[9; 32]).expect("sealed");
    let said = format!("key {}\nsealed {}\noutput {}\n", hex(&PERSON.bytes), hex(&sealed), hex(&evaluate(&circuit, &sealed)));
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/same-bytes.txt");
    if std::env::var_os("SAME_BYTES").is_some_and(|v| v == "write") {
        std::fs::write(path, &said).expect("written");
    }
    assert_eq!(std::fs::read_to_string(path).expect("written before with SAME_BYTES=write"), said);
}

#[test]
fn what_is_not_as_it_should_be_is_refused() {
    let circuit = small();
    let Person { secret, bytes, key } = &*PERSON;
    for values in [&[1, 0][..], &[1, 0, 2]] {
        assert_eq!(secret.seal(&circuit, values, &[0; 32]), Err(Refused::Value));
    }
    let sealed = secret.seal(&circuit, &[1, 0, 1], &[3; 32]).expect("sealed");
    let output = evaluate(&circuit, &sealed);

    // Inputs of another key, cut ones, and a number that is none of the ring
    let other = Secret::new(&[8; 32]);
    assert_eq!(Run::new(key, circuit.clone(), &other.seal(&circuit, &[1, 0, 1], &[3; 32]).expect("sealed")).err(), Some(Refused::Key));
    assert_eq!(Run::new(key, circuit.clone(), &sealed[..sealed.len() - 1]).err(), Some(Refused::Inputs));
    let mut wrong = sealed.clone();
    wrong[72..76].fill(0xff);
    assert_eq!(Run::new(key, circuit.clone(), &wrong).err(), Some(Refused::Inputs));
    // A key that is cut, or has such a number
    assert_eq!(EvaluationKey::read(&bytes[1..]).err(), Some(Refused::Key));
    let mut wrong = bytes.clone();
    wrong[40..44].fill(0xff);
    assert_eq!(EvaluationKey::read(&wrong).err(), Some(Refused::Key));

    // An output for other inputs, for another circuit, and one with a bit that is none
    assert!(secret.open(&circuit, &sealed, &output).is_ok());
    let again = secret.seal(&circuit, &[1, 0, 1], &[4; 32]).expect("sealed");
    assert_ne!(again, sealed);
    assert_eq!(secret.open(&circuit, &again, &output), Err(Refused::Output));
    let mut wrong = output.clone();
    let b = 40 + 2 * 609;
    wrong[b + 1] = wrong[b + 1].wrapping_add(0x80);
    assert_eq!(secret.open(&circuit, &sealed, &wrong), Err(Refused::Output));
    // Another person reads nothing from it
    assert_ne!(other.open(&circuit, &sealed, &output), secret.open(&circuit, &sealed, &output));
}

#[test]
fn circuits_that_are_none_are_refused() {
    let file = |rest: &[u8]| [&b"clgkey01"[..], rest].concat();
    assert!(Keyed::read(&file(&[1, 2, 1, 2, 0, 4, 2, 1, 1, 2])).is_ok());
    for (why, rest) in [
        ("an input of no bits", &[1, 0, 0, 0][..]),
        ("an input of 65 bits", &[1, 65, 0, 0][..]),
        ("a gate of no kind", &[1, 2, 1, 4, 0, 4, 2, 1, 1, 2][..]),
        ("a wire before the first", &[1, 2, 1, 2, 0, 6, 2, 1, 1, 2][..]),
        ("more gates than bytes", &[1, 2, 99, 2, 0, 4, 2, 1, 1, 2][..]),
        ("a number longer than needed", &[1, 2, 1, 2, 0x80, 0, 4, 2, 1, 1, 2][..]),
        ("a byte behind its end", &[1, 2, 1, 2, 0, 4, 2, 1, 1, 2, 0][..]),
        ("an end too early", &[1, 2, 1, 2, 0, 4, 2, 1, 1][..]),
    ] {
        assert_eq!(Keyed::read(&file(rest)).err(), Some(Refused::Circuit), "{why}");
    }
}
