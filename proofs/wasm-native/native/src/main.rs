//! `chronolog-wasm-native-prover`: the folded Wasm-native proof of a run that the runtime recorded, with its files, its libraries and the programs that it starts
//! (docs/WASM_NATIVE_PROOFS.md, "Of any run, on a machine").
//!
//! ```text
//! chronolog-wasm-native-prover check <request.json>
//! chronolog-wasm-native-prover prove <request.json> <out-dir>
//! ```
//!
//! `request.json` is the `input` of `runWasiProcessForProof` (`chronolog-wasi-proof-input/v4`). `check` says whether the run has a proof, without making one. Both write one line of JSON:
//! `{"run":"<hex>","steps":n,"size":n,"modules":[{"module":"cas:sha256-<hex>","exceptions":true}]}`, the modules as the certificate names them: all but the program, in the order of their places.
//! `prove` writes that line to `<out-dir>/proof.json`, the proof to `<out-dir>/proof.bin`, and every module of the run, the program too, to `<out-dir>/modules/<hex>`: a checker reads them by these names.
//!
//! A run without a proof ends with 1, and the last line of the errors is `WASM_NATIVE_NO_PROOF: <why>` or `WASM_NATIVE_TOO_LARGE: <why>`. Wrong arguments end with 2.

use std::{path::Path, process::ExitCode};

use chronolog_wasi_proof_core::{
    cas::{blob_dag_hash, hex},
    request,
};
use chronolog_wasm_native::{
    folded::{self, SetUp, What},
    machine::{Program, Run},
    stated,
};
use chronolog_wasm_native_checker::wire;

const USAGE: &str =
    "usage: chronolog-wasm-native-prover check <request.json> | prove <request.json> <out-dir>";
/// More than the largest size has room for.
const MOST_STEPS: u64 = 1 << 29;

enum Refusal {
    NoProof(String),
    TooLarge(String),
}
fn no(why: impl ToString) -> Refusal {
    Refusal::NoProof(why.to_string())
}

struct Ran {
    program: Program,
    run: Run,
    name: [u8; 32],
    size: usize,
    /// The program first.
    modules: Vec<(Vec<u8>, bool)>,
}
impl Ran {
    fn of(request: &Path) -> Result<Self, Refusal> {
        let text = std::fs::read_to_string(request)
            .map_err(|e| no(format!("cannot read {}: {e}", request.display())))?;
        let (of, module) =
            request::read(&text, request.parent().unwrap_or(Path::new("."))).map_err(no)?;
        let others = stated::modules(&of);
        let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
        let modules = folded::modules(&module, &others);
        let program = folded::process(&modules).map_err(|e| Refusal::TooLarge(e.to_string()))?;
        let (run, name) = stated::run_process(&program, &module, of, MOST_STEPS).map_err(no)?;
        if !run.claims.is_empty() {
            return Err(no(
                "a run that takes other proofs has one only with them folded into it",
            ));
        }
        let size = What::Process.size_for(&program, &run).ok_or_else(|| {
            Refusal::TooLarge(format!(
                "{} steps are more than any folded proof has room for",
                run.steps
            ))
        })?;
        let modules = modules
            .into_iter()
            .map(|(m, exceptions)| (m.to_vec(), exceptions))
            .collect();
        Ok(Self {
            program,
            run,
            name,
            size,
            modules,
        })
    }

    fn line(&self) -> String {
        let others: Vec<String> = self.modules[1..]
            .iter()
            .map(|(m, exceptions)| {
                let exceptions = if *exceptions {
                    r#","exceptions":true"#
                } else {
                    ""
                };
                format!(
                    r#"{{"module":"cas:sha256-{}"{exceptions}}}"#,
                    hex(&blob_dag_hash(m))
                )
            })
            .collect();
        format!(
            r#"{{"run":"{}","steps":{},"size":{},"modules":[{}]}}"#,
            hex(&self.name),
            self.run.steps,
            self.size,
            others.join(",")
        )
    }

    fn prove(self, out: &Path) -> Result<String, Refusal> {
        let line = self.line();
        let write = |path: std::path::PathBuf, bytes: &[u8]| {
            std::fs::write(&path, bytes)
                .map_err(|e| no(format!("cannot write {}: {e}", path.display())))
        };
        std::fs::create_dir_all(out.join("modules"))
            .map_err(|e| no(format!("cannot create {}: {e}", out.display())))?;
        for (module, _) in &self.modules {
            write(
                out.join("modules").join(hex(&blob_dag_hash(module))),
                module,
            )?;
        }
        let setup = SetUp::new(What::Process, self.size).map_err(no)?;
        let proof = setup
            .prove_process(&self.program, self.run, &self.name, rand::rng())
            .map_err(no)?;
        write(
            out.join("proof.bin"),
            &wire::write_folded(What::Process, &proof),
        )?;
        write(out.join("proof.json"), format!("{line}\n").as_bytes())?;
        Ok(line)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let made = match args[..] {
        ["check", request] => Ran::of(Path::new(request)).map(|ran| ran.line()),
        ["prove", request, out] => {
            Ran::of(Path::new(request)).and_then(|ran| ran.prove(Path::new(out)))
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match made {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(refusal) => {
            let (code, why) = match refusal {
                Refusal::NoProof(why) => ("WASM_NATIVE_NO_PROOF", why),
                Refusal::TooLarge(why) => ("WASM_NATIVE_TOO_LARGE", why),
            };
            eprintln!("{code}: {}", why.replace('\n', " "));
            ExitCode::FAILURE
        }
    }
}
