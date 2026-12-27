//! `fixtures <directory>`: proves the cases of `CASES` as public runs and as hidden ones, checks each proof, and writes it with what a checker is given. The one command that makes them again is
//! `node tools/make-wasm-native-proofs.ts`.

use std::path::Path;

use chronolog_run_statement as statement;
use chronolog_wasi_proof_core::request;
use chronolog_wasm_native::stated::{self, Question};
use chronolog_wasm_native_checker::{
    By, holds, program,
    wire::{self, With},
};
use rand::rng;
use serde_json::Value;

/// Each kind once by the small program, and the larger one as the answer to a derivation: a proof has more than 1 MB. Two with files (`system`): of a drive, and of packages.
const CASES: [(&str, &[&str]); 4] = [
    (
        "private-balance",
        &["public", "hidden-run", "hidden-program"],
    ),
    ("private-notes", &["public"]),
    ("drive-cat", &["system"]),
    ("package-files", &["system"]),
];
const MOST_STEPS: u64 = 1 << 24;
const MOST_WORDS: usize = 1 << 27;
/// What a program is hidden by. It is a test's, so everybody may know it.
const PROGRAM_SALT: [u8; 32] = [0x77; 32];

fn main() {
    let out = std::env::args().nth(1).expect("a directory");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wasi/fixtures");
    let cases = std::fs::read(fixtures.join("../../system/cases.json")).expect("the cases");
    let cases: Value = serde_json::from_slice(&cases).expect("the cases");
    for (name, kinds) in CASES {
        let mut all = cases.as_array().expect("a list").iter();
        let input = &all.find(|c| c["name"] == name).expect("the case")["input"];
        let (asked, module) = request::read(&input.to_string(), &fixtures).expect("a request");
        let env = asked.env_list();
        let variables: Vec<_> = env.iter().filter_map(|v| v.split_once('=')).collect();
        let time = asked.time_ms as u64;
        let environment =
            statement::environment(time, &asked.intent_id, &asked.cwd, &variables).expect("it");
        let of = |salt, place| Question {
            salt,
            place,
            args: asked.args.iter().map(|a| a.clone().into_bytes()).collect(),
            input: asked.stdin.clone(),
            environment: environment.clone(),
            max_fuel: asked.max_fuel,
            max_memory: asked.max_memory_bytes,
        };
        let known = program(With::Names, &module).expect("a program");
        let (hidden, secret) = stated::hide(&module, PROGRAM_SALT).expect("a program");
        let runs = [
            // The answer to a derivation: for no place, and nobody hides anything
            ("public", &known, None, of([0; 32], vec![])),
            (
                "hidden-run",
                &known,
                None,
                of(asked.salt, asked.place.clone()),
            ),
            (
                "hidden-program",
                &hidden,
                Some(&secret),
                of(asked.salt, asked.place.clone()),
            ),
        ];
        let write = |kind: &str, with, proof: stated::Proof, start: std::time::Instant| {
            let bytes = wire::write(with, &proof.shards);
            let by = match proof.program {
                Some(program) => By::Hidden(program),
                None => By::Module(&module),
            };
            assert!(holds(&bytes, &proof.run, by), "{name} {kind}");
            let dir = Path::new(&out).join(format!("{name}-{kind}"));
            std::fs::create_dir_all(&dir).expect("a directory");
            std::fs::write(dir.join("proof.bin"), &bytes).expect("written");
            std::fs::write(dir.join("run.bin"), proof.run).expect("written");
            if let Some(program) = proof.program {
                std::fs::write(dir.join("program.bin"), program).expect("written");
            }
            let took = start.elapsed();
            println!("{name} {kind}: {} bytes, {took:?}", bytes.len());
        };
        if kinds.contains(&"system") {
            let start = std::time::Instant::now();
            let known = program(With::System, &module).expect("a program");
            let proof =
                stated::prove_process(&known, &module, asked, MOST_STEPS, MOST_WORDS, rng())
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
            write("system", With::System, proof, start);
            continue;
        }
        for (kind, program, secret, of) in runs.into_iter().filter(|r| kinds.contains(&r.0)) {
            let start = std::time::Instant::now();
            let proof = stated::prove(program, secret, &of, MOST_STEPS, MOST_WORDS, rng())
                .unwrap_or_else(|e| panic!("{name} {kind}: {e}"));
            write(kind, With::Names, proof, start);
        }
    }
}
