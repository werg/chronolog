//! `check_fold <folder>`: checks an outer proof that `fold` saved, with nothing but what a checker has: the root, the tables' form, the statement's numbers. Also as wasm32 (WASI), where the folder is
//! what the runtime gives it.

use std::{path::Path, time::Instant};

use binius_verifier::config::B128;
use chronolog_wasm_native::fold::{Checker, Form};

fn main() {
    let dir = std::env::args().nth(1).expect("a folder");
    let read = |name: &str| std::fs::read(Path::new(&dir).join(name)).expect(name);
    let form = Form::read(&read("form")).expect("a form");
    let root: [u8; 32] = read("root").try_into().expect("32 bytes");
    let about = read("about");
    let numbers: Vec<B128> = (read("numbers").as_chunks::<16>().0.iter())
        .map(|b| B128::new(u128::from_le_bytes(*b)))
        .collect();
    let proof = read("proof");
    let start = Instant::now();
    let checker = Checker::new(form, root, about[0] as usize, about[1] == 1);
    let set_up = start.elapsed();
    let start = Instant::now();
    checker.verify(&numbers, &proof).expect("the proof holds");
    let checked = start.elapsed();
    let mut other = numbers.clone();
    other[0] = other[0] + B128::new(1);
    assert!(checker.verify(&other, &proof).is_err());
    println!("{} bytes: set up in {set_up:?}, checked in {checked:?}", proof.len());
}
