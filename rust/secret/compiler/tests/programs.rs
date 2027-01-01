//! The example programs, from Rust by WebAssembly to a circuit, against what they should give. Build them first:
//!   cargo build --release -p chronolog-secret-programs --target wasm32-unknown-unknown
mod common;
use chronolog_secret_compiler::check::{check, Label};
use chronolog_secret_compiler::{compile, Limits, Module, Refused, Shape};
use chronolog_wires::Why;
use common::{Forms, Random};

fn wasm() -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/wasm32-unknown-unknown/release/secret_programs.wasm");
    std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}. Build the programs first: see above"))
}
fn of(entry: &str, public: &[u8], secret: &[u8], output: &[u8]) -> Forms {
    Forms::new(wasm(), Shape { entry: entry.into(), public: public.to_vec(), secret: secret.to_vec(), output: output.to_vec() })
}

#[test]
fn sum_times() {
    let mut forms = of("sum_times", &[], &[64; 3], &[64]);
    assert_eq!(forms.same(&[2, 3, 7]), [35]);
    assert_eq!(forms.same(&[u64::MAX, 3, 1 << 63]), [0]);
    // One addition, one multiplication, and nothing else: what came by memory left no trace
    assert_eq!(forms.circuit.lines.len(), 2);
}
#[test]
fn second_price() {
    let mut random = Random(21);
    for n in [2usize, 3, 8] {
        let mut forms = of("second_price", &[], &vec![64; n], &[32, 64]);
        for _ in 0..30 {
            let bids: Vec<u64> = (0..n).map(|_| random.number(64)).collect();
            let most = *bids.iter().max().unwrap();
            let winner = bids.iter().position(|b| *b == most).unwrap();
            let second = bids.iter().enumerate().filter(|(i, _)| *i != winner).map(|(_, b)| *b).max().unwrap();
            assert_eq!(forms.same(&bids), [winner as u64, second]);
        }
    }
}
#[test]
fn sorted() {
    let mut random = Random(22);
    for n in [0usize, 1, 2, 5, 16] {
        let mut forms = of("sorted", &[], &vec![32; n], &vec![32; n]);
        for _ in 0..20 {
            let given: Vec<u64> = (0..n).map(|_| random.number(32)).collect();
            let mut right = given.clone();
            right.sort_unstable();
            assert_eq!(forms.same(&given), right);
        }
    }
}
#[test]
fn mean_and_above() {
    let mut random = Random(23);
    for n in [1usize, 2, 5, 7] {
        let mut forms = of("mean_and_above", &(-5i32).to_le_bytes(), &vec![32; n], &[64, 32]);
        for _ in 0..20 {
            let given: Vec<i32> = (0..n).map(|_| random.number(32) as i32).collect();
            let sum: i64 = given.iter().map(|v| i64::from(*v)).sum();
            let above = given.iter().filter(|v| **v > -5).count() as u64;
            let secrets: Vec<u64> = given.iter().map(|v| u64::from(*v as u32)).collect();
            assert_eq!(forms.same(&secrets), [(sum / n as i64) as u64, above]);
        }
    }
}
#[test]
fn weighted() {
    let mut random = Random(24);
    let mut forms = of("weighted", &[], &[64; 6], &[64]);
    for _ in 0..30 {
        let given: Vec<u64> = (0..6).map(|_| random.number(64)).collect();
        let right = given.chunks(2).fold(0i64, |sum, p| sum.wrapping_add(((p[0] as i64 as i128 * p[1] as i64 as i128) >> 16) as i64));
        assert_eq!(forms.same(&given), [right as u64]);
    }
}
#[test]
fn divided() {
    let mut random = Random(25);
    let mut forms = of("divided", &[], &[32; 3], &[32; 4]);
    for _ in 0..40 {
        let (a, d, i) = (random.number(32), random.number(32), random.next() % 20);
        let (q, r) = (a.checked_div(d).unwrap_or(0xffff_ffff), a.checked_rem(d).unwrap_or(a));
        assert_eq!(forms.same(&[a, d, i]), [q, r, if i < 16 { i * i } else { 0xffff_ffff }, r]);
    }
}

#[test]
fn leaks_are_refused() {
    let wasm = wasm();
    for (entry, why, output) in [("leaks_by_branch", Why::Branch, 64u8), ("leaks_by_address", Why::Address, 32), ("leaks_by_division", Why::Branch, 64), ("leaks_by_length", Why::Length, 64)] {
        let shape = Shape { entry: entry.into(), public: Vec::new(), secret: vec![64], output: vec![output] };
        match compile(&wasm, &shape, Limits::default()) {
            Err(Refused::Stopped { why: found, at }) => assert_eq!(found, why, "{entry}: {at}"),
            other => panic!("{entry}: {other:?}"),
        }
        let early = check(&Module::read(&wasm, 1 << 26).unwrap(), entry).unwrap();
        assert!(early.iter().any(|f| f.why == why && f.label == Label::Hidden), "{entry}: {early:?}");
    }
}
/// The same bytes each time: whoever checks a compilation compares them.
#[test]
fn a_compilation_can_be_repeated() {
    let shape = Shape { entry: "second_price".into(), public: Vec::new(), secret: vec![64; 5], output: vec![32, 64] };
    let once = compile(&wasm(), &shape, Limits::default()).unwrap().encode();
    assert_eq!(once, compile(&wasm(), &shape, Limits::default()).unwrap().encode());
}
