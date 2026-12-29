//! `chronolog-wasm-native-prover`: the folded Wasm-native proof of a run that the runtime recorded, with its files, its libraries and the programs that it starts
//! (docs/WASM_NATIVE_PROOFS.md, "Of any run, on a machine").
//!
//! ```text
//! chronolog-wasm-native-prover check <request.json>
//! chronolog-wasm-native-prover prove <request.json> <out-dir>
//! chronolog-wasm-native-prover check-slices <job.json>
//! chronolog-wasm-native-prover slices <job.json> <out-dir>
//! ```
//!
//! `request.json` is the `input` of `runWasiProcessForProof` (`chronolog-wasi-proof-input/v4`). `check` says whether the run has a proof, without making one. Both write one line of JSON:
//! `{"run":"<hex>","steps":n,"size":n,"modules":[{"module":"cas:sha256-<hex>","exceptions":true}]}`, the modules as the certificate names them: all but the program, in the order of their places.
//! `prove` writes that line to `<out-dir>/proof.json`, the proof to `<out-dir>/proof.bin`, and every module of the run, the program too, to `<out-dir>/modules/<hex>`: a checker reads them by these names.
//!
//! `slices` proves the steps of a job that was recorded, and folds them into one chain (docs/WASM_NATIVE_JOBS.md). `job.json` is such a request of the whole job, with `quanta`, the fuel of each step in turn,
//! `at`, each step's `{"timeMs":n,"elapsedMs":n,"intentId":"…"}`, and optionally `arrived`, one entry for each step: null, or the input that came with it in base64. It writes to `<out-dir>`: what a checker is told of each step (`slices.json`), a proof of each
//! (`proof-<i>.bin`), the chain's proof (`chain.bin`) and the modules. All steps are proved by circuits of one size, the largest that one of them takes.
//!
//! A run without a proof ends with 1, and the last line of the errors is `WASM_NATIVE_NO_PROOF: <why>` or `WASM_NATIVE_TOO_LARGE: <why>`. Wrong arguments end with 2.

use std::{path::Path, process::ExitCode};

use chronolog_wasi_proof_core::{
    cas::{blob_dag_hash, hex},
    host::base64_decode,
    json::{self, Json},
    request,
};
use chronolog_wasm_native::{
    folded::{self, SetUp, What},
    machine::{Program, Run},
    slice_chain::{self, SliceChain},
    slices::{self, At, Came, Kept, Slice},
    stated,
};
use chronolog_wasm_native_checker::wire;

const USAGE: &str =
    "usage: chronolog-wasm-native-prover check <request.json> | prove <request.json> <out-dir> | check-slices <job.json> | slices <job.json> <out-dir>";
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
        format!(
            r#"{{"run":"{}","steps":{},"size":{},"modules":{}}}"#,
            hex(&self.name),
            self.run.steps,
            self.size,
            beside(&self.modules)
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

/// The modules beside the program, as a certificate names them.
fn beside(modules: &[(Vec<u8>, bool)]) -> String {
    let named: Vec<String> = modules[1..]
        .iter()
        .map(|(m, exceptions)| {
            let exceptions = if *exceptions {
                r#","exceptions":true"#
            } else {
                ""
            };
            format!(r#"{{"module":"cas:sha256-{}"{exceptions}}}"#, hex(&blob_dag_hash(m)))
        })
        .collect();
    format!("[{}]", named.join(","))
}

/// The steps of a recorded job.
struct Job {
    text: String,
    base: std::path::PathBuf,
    module: Vec<u8>,
    program: Program,
    modules: Vec<(Vec<u8>, bool)>,
    /// The fuel of each step, and the input that came with it.
    steps: Vec<(u64, At, Vec<u8>)>,
    /// Where the job has a drive mounted, what each step has of it.
    drives: Option<Vec<Json>>,
}

/// A step that was run.
struct Step {
    run: Run,
    came: Came,
    kept: Option<Kept>,
}

fn hexed(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Job {
    fn of(path: &Path) -> Result<Self, Refusal> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| no(format!("cannot read {}: {e}", path.display())))?;
        let base = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        let (of, module) = request::read(&text, &base).map_err(no)?;
        let others = stated::modules(&of);
        let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
        let modules = folded::modules(&module, &others);
        let program = folded::slice_process(&modules).map_err(|e| Refusal::TooLarge(e.to_string()))?;
        let modules = modules
            .into_iter()
            .map(|(m, exceptions)| (m.to_vec(), exceptions))
            .collect();
        let said = json::parse(&text).map_err(|e| no(format!("job: {e:?}")))?;
        let Some(Json::Array(quanta)) = said.get("quanta") else {
            return Err(no("job.quanta"));
        };
        let arrived = match said.get("arrived") {
            None => None,
            Some(Json::Array(all)) if all.len() == quanta.len() => Some(all),
            Some(_) => return Err(no("job.arrived has one entry for each step")),
        };
        let at = match said.get("at") {
            Some(Json::Array(all)) if all.len() == quanta.len() => all,
            _ => return Err(no("job.at has one entry for each step")),
        };
        let steps = quanta
            .iter()
            .enumerate()
            .map(|(i, quantum)| {
                let quantum = quantum.as_int().and_then(|q| u64::try_from(q).ok()).ok_or_else(|| no("job.quanta"))?;
                let arrived = match arrived.map(|all| &all[i]) {
                    None | Some(Json::Null) => Vec::new(),
                    Some(bytes) => bytes.as_str().and_then(base64_decode).ok_or_else(|| no("job.arrived"))?,
                };
                let at = at.get(i).ok_or_else(|| no("job.at has one entry for each step"))?;
                let time = |name| at.get(name).and_then(Json::as_int).and_then(|t| u64::try_from(t).ok()).ok_or_else(|| no("job.at"));
                let at = At { time_ms: time("timeMs")?, elapsed_ms: time("elapsedMs")?, intent_id: at.get("intentId").and_then(Json::as_str).ok_or_else(|| no("job.at"))?.into() };
                Ok((quantum, at, arrived))
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        if steps.is_empty() {
            return Err(no("a job without steps"));
        }
        let drives = match said.get("drives") {
            None => None,
            Some(Json::Array(all)) if all.len() == quanta.len() => Some(all.clone()),
            Some(_) => return Err(no("job.drives has one entry for each step")),
        };
        Ok(Self { text, base, module, program, modules, steps, drives })
    }

    /// Runs step `i` from what the one before left.
    fn step(&self, i: usize, from: Option<&Kept>) -> Result<Step, Refusal> {
        let (mut of, _) = request::read(&self.text, &self.base).map_err(no)?;
        if let Some(drives) = &self.drives {
            of.drive = request::drive(&drives[i]).map_err(no)?;
        }
        let (quantum, at, arrived) = &self.steps[i];
        // A step's state is the runtime's, which has no salt
        let slice = Slice { from, quantum: *quantum, at, salt: [0; 32] };
        let ran = slices::run_with_arrived(&self.program, &self.module, of, &slice, arrived, MOST_STEPS);
        let (run, _, came, kept) = ran.map_err(|e| no(format!("step {i}: {e}")))?;
        if kept.is_none() && i + 1 < self.steps.len() {
            return Err(no(format!("the job ended in step {i}, of {}", self.steps.len())));
        }
        Ok(Step { run, came, kept })
    }

    /// What a checker is told of a step: not its name, which it makes itself.
    fn told(&self, i: usize, step: &Step, shown: &[u8]) -> String {
        let (quantum, _, arrived) = &self.steps[i];
        let came = &step.came;
        let state = step.kept.as_ref().map_or_else(
            || String::from("null"),
            |kept| {
                let pages = kept.pages();
                let mut host = kept.host.clone();
                host.unread = kept.unread.clone();
                host.written = kept.written;
                format!(
                    r#"{{"bytes":{},"root":"{}","frames":"{}","globals":"{}","unread":{},"host":"{}"}}"#,
                    pages.bytes,
                    hexed(&pages.root),
                    hexed(&kept.frames),
                    hexed(&kept.globals),
                    kept.unread.len(),
                    hexed(&host.encode()),
                )
            },
        );
        format!(
            r#"{{"run":"{}","quantum":{quantum},"arrived":"{}","outcome":"{}","fuel":{},"instructions":{},"stdout":"{}","stderr":"{}","reads":"{}","effects":"{}","state":{state}}}"#,
            hexed(&shown[..32]),
            hexed(arrived),
            hexed(&came.outcome),
            came.fuel,
            came.instructions,
            hexed(&came.stdout),
            hexed(&came.stderr),
            hexed(came.reads.as_deref().unwrap_or_default()),
            hexed(came.effects.as_deref().unwrap_or_default()),
        )
    }

    /// The size of circuits for all steps, so that they are of one list: what each takes is found by running them all.
    fn size(&self) -> Result<usize, Refusal> {
        let (mut from, mut size) = (None, 0);
        for i in 0..self.steps.len() {
            let step = self.step(i, from.as_ref())?;
            let fits = What::Slice.size_for(&self.program, &step.run).ok_or_else(|| {
                Refusal::TooLarge(format!("the {} steps of step {i} are more than any folded proof has room for", step.run.steps))
            })?;
            size = size.max(fits);
            from = step.kept;
        }
        Ok(size)
    }

    fn line(&self, size: usize) -> String {
        format!(r#"{{"size":{size},"slices":{},"modules":{}}}"#, self.steps.len(), beside(&self.modules))
    }

    fn prove(&self, out: &Path) -> Result<String, Refusal> {
        let size = self.size()?;
        let write = |path: std::path::PathBuf, bytes: &[u8]| {
            std::fs::write(&path, bytes).map_err(|e| no(format!("cannot write {}: {e}", path.display())))
        };
        std::fs::create_dir_all(out.join("modules"))
            .map_err(|e| no(format!("cannot create {}: {e}", out.display())))?;
        for (module, _) in &self.modules {
            write(out.join("modules").join(hex(&blob_dag_hash(module))), module)?;
        }
        let setup = SetUp::new(What::Slice, size).map_err(no)?;
        let roots = self
            .modules
            .iter()
            .map(|(m, exceptions)| folded::rooted_slice(m, *exceptions))
            .collect::<Result<Vec<_>, _>>()
            .map_err(no)?;
        let list = folded::slice_list(size, &roots).map_err(no)?.known_by();
        let (mut from, mut told, mut proofs) = (None, Vec::new(), Vec::new());
        for i in 0..self.steps.len() {
            let step = self.step(i, from.as_ref())?;
            let shown = slices::shown(&step.run).map_err(no)?;
            told.push(self.told(i, &step, &shown));
            from = step.kept;
            let proof = setup.prove_slice(&self.program, step.run, &shown, rand::rng()).map_err(no)?;
            write(out.join(format!("proof-{i}.bin")), &wire::write_folded(What::Slice, &proof))?;
            proofs.push((shown, proof));
        }
        let steps: Vec<slice_chain::Step<'_>> = proofs
            .iter()
            .map(|(shows, proof)| slice_chain::Step { shows: *shows, proof })
            .collect();
        let chain = SliceChain::new().map_err(no)?.prove(&steps, &list, rand::rng()).map_err(no)?;
        write(out.join("chain.bin"), &wire::write_slice_chain(&chain))?;
        write(
            out.join("slices.json"),
            format!("{{\"size\":{size},\"slices\":[{}]}}\n", told.join(",")).as_bytes(),
        )?;
        Ok(self.line(size))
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
        ["check-slices", job] => Job::of(Path::new(job)).and_then(|job| job.size().map(|size| job.line(size))),
        ["slices", job, out] => Job::of(Path::new(job)).and_then(|job| job.prove(Path::new(out))),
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
