//! The proofs of a release before a second kernel.
//!
//! ```text
//! lean-second /pkg/spec/spec.json      < release.export.gz
//! ```
//!
//! With `--in <file>` first, the export is read from there.
//!
//! `lean-program` says whether a release is what its spec asks for, and goes by nanoda for the proofs. This has con-ron (https://github.com/leanprover/con-ron) look at them, which
//! shares no code with it: a kernel in Rust that follows con-leche, a checker written in Lean and proved there to take no proof of `False`. Whoever asks for both goes wrong only where both
//! kernels take what is no proof.
//!
//! It says that the proofs are proofs, and nothing of what they are about: names, pins and the statement are `lean-program`'s. A release leaves out most proofs of theorems that its spec
//! pins, with the statement in their place, since they were checked with the reference. Those are axioms here, and `lean-program` compares each with its pin. Nothing else may be one but
//! the three of Lean's library.
//!
//! What the kernel computes by itself, such as `Nat.div`, it only takes with the proofs that it rests on. So those have to be in a release, pinned or not.
//!
//! Exit code 0 says that it passed, and standard output how many declarations that were.
#![forbid(unsafe_code)]

use con_ron_core::arena::config::Config;
use con_ron_core::arena::{env::IDeclaration, handle::NIdx, justify::Solution, monad::{read_name, AState}, store::{EStore, PersTier}, stream_index::IStreamIndex};
use con_ron_core::driver::check_main::{check_main, Note};
use con_ron_core::driver::cli::{args_default, Args, Bad};
use con_ron_core::frontend::checker_io::{CheckerFs, CheckerIo, CodeStep, Step, WorkerNote, WorkerNotes};
use con_ron_core::frontend::{modular::worker::WorkerRead, olean::spec::ImportRec, pace::Pace};
use con_ron_core::kernel::core_types::CheckError;
use con_ron_core::kernel::name::{render, Name};
use flate2::bufread::GzDecoder;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::sync::Mutex;

const AXIOMS: [&str; 3] = ["Classical.choice", "Quot.sound", "propext"];

fn text(cps: &[u32]) -> String {
    cps.iter().map(|c| char::from_u32(*c).unwrap_or('\u{fffd}')).collect()
}
fn said(e: &CheckError) -> String {
    match e {
        CheckError::Invalid(m) => format!("not_proved:{}", text(m)),
        CheckError::NotImplemented(m) | CheckError::Internal(m) | CheckError::Native(m) => format!("not_known:{}", text(m)),
    }
}

#[derive(Deserialize)]
struct Spec {
    theorem: String,
    pins: BTreeMap<String, Option<String>>,
}
#[derive(Deserialize)]
struct Part {
    pre: usize,
    str: Option<String>,
    i: Option<u64>,
}
#[derive(Deserialize)]
struct Theorem {
    name: usize,
    r#type: u64,
    value: u64,
    #[serde(rename = "levelParams")]
    level_params: Vec<u64>,
}
#[derive(Deserialize)]
struct Row {
    r#in: Option<usize>,
    str: Option<Part>,
    num: Option<Part>,
    thm: Option<Theorem>,
}

/// The export with an axiom in place of each pinned theorem whose proof is left out. One that this misses is refused, as its statement is no proof of it.
fn assuming(release: impl BufRead, pins: &BTreeMap<String, Option<String>>) -> Result<Vec<u8>, String> {
    let (mut out, mut names) = (Vec::new(), vec![String::new()]);
    for line in release.lines() {
        let line = line.map_err(|e| e.to_string())?;
        let about = |key: &str| line.contains(key);
        if about("\"in\":") || about("\"thm\":") {
            let row: Row = serde_json::from_str(&line).map_err(|e| format!("not_an_export:{e}"))?;
            if let (Some(at), Some(part)) = (row.r#in, row.str.or(row.num)) {
                let last = part.str.or(part.i.map(|i| i.to_string())).ok_or("not_an_export:a name without an end")?;
                let before = names.get(part.pre).ok_or("not_an_export:a name before its beginning")?;
                let name = if part.pre == 0 { last } else { format!("{before}.{last}") };
                if at != names.len() {
                    return Err("not_an_export:names out of their order".into());
                }
                names.push(name);
            } else if let Some(t) = row.thm {
                if t.value == t.r#type && matches!(names.get(t.name).and_then(|n| pins.get(n)), Some(Some(_))) {
                    let axiom = serde_json::json!({ "axiom": { "name": t.name, "type": t.r#type, "levelParams": t.level_params, "isUnsafe": false } });
                    out.extend(axiom.to_string().into_bytes());
                    out.push(b'\n');
                    continue;
                }
            }
        }
        out.extend(line.into_bytes());
        out.push(b'\n');
    }
    Ok(out)
}

/// The kernel's one file, and what it says. It works on it alone, one declaration after the other.
struct Reads {
    file: Vec<u8>,
    pins: BTreeMap<String, Option<String>>,
    why: Mutex<Option<String>>,
    /// How many declarations it took, once every axiom among them is one that may be there.
    took: Option<usize>,
}
impl Reads {
    fn no(&self, why: String) {
        if let Ok(mut said) = self.why.lock() {
            said.get_or_insert(why);
        }
    }
}
fn none<T>() -> Result<T, Vec<u32>> {
    Err("there is no such file".chars().map(|c| c as u32).collect())
}
impl CheckerFs for Reads {
    fn path_exists(&self, _: &Vec<u32>) -> Result<bool, Vec<u32>> { none() }
    fn is_dir(&self, _: &Vec<u32>) -> Result<bool, Vec<u32>> { none() }
    fn real_path(&self, _: &Vec<u32>) -> Result<Vec<u32>, Vec<u32>> { none() }
    fn read_bin_file(&self, _: &Vec<u32>) -> Result<Vec<u8>, Vec<u32>> { none() }
    fn read_range(&self, _: &Vec<u32>, off: u64, len: u64) -> Result<Vec<u8>, Vec<u32>> {
        let end = self.file.len();
        let from = usize::try_from(off).unwrap_or(end).min(end);
        Ok(self.file[from..end.min(from.saturating_add(len as usize))].to_vec())
    }
    fn file_size(&self, _: &Vec<u32>) -> Result<u64, Vec<u32>> { Ok(self.file.len() as u64) }
    fn read_notes_say(&self, _: &Vec<u32>) {}
    fn read_notes_module_loaded(&self, _: u64, _: u64) {}
}
impl WorkerNotes for Reads {
    fn worker_note(&self, n: &WorkerNote) {
        if let WorkerNote::Failed(_, e) | WorkerNote::EmbeddedPins(e) = n {
            self.no(said(e));
        }
    }
    fn module_starts(&self, _: &Pace, _: &Name) {}
    fn worker_read_done(&self, _: &Pace, _: &Name, _: &WorkerRead) {}
    fn worker_hoisted(&self, _: &Option<Name>, _: &PersTier, _: &EStore, _: &Vec<NIdx>) {}
    fn worker_verdict_failure(&self, _: &Option<Name>, _: &PersTier, _: &EStore, _: &Vec<IDeclaration>, e: &CheckError, _: u64) { self.no(said(e)); }
    fn worker_copies(&self, _: &Option<Name>, _: &Name, _: &PersTier, _: &mut AState, _: &Vec<ImportRec>, _: &WorkerRead) -> Option<CheckError> {
        Some(CheckError::NotImplemented(vec![]))
    }
}
impl CheckerIo for Reads {
    fn par_map_workers<S: Send, St: Step<Self, S> + Sync>(&mut self, st: &St, n: usize, _: usize) -> Result<(), (CheckError, u64)> {
        let mut own = st.init();
        (0..n).try_for_each(|k| st.step(self, &mut own, k))
    }
    fn par_map_codes<St: CodeStep<Self> + Sync>(&mut self, st: &St, n: usize, _: usize) -> Result<Vec<u8>, Vec<u32>> { Ok((0..n).map(|k| st.code(self, k)).collect()) }
    fn print_help(&mut self) -> u8 { 3 }
    fn run_schedule(&mut self, _: &Args, _: &Name, _: Option<&Name>) -> u8 { 3 }
    fn hardware_jobs(&mut self) -> u64 { 1 }
    fn keep_heap(&mut self, st: AState, ds: Vec<IDeclaration>, index: Option<IStreamIndex>) {
        let pers = PersTier::empty();
        let may = ds.iter().all(|d| {
            let IDeclaration::AxiomDecl(c) = d else { return true };
            let name = read_name(&pers, &st, &c.name).map(|n| text(&render(&n))).unwrap_or_default();
            let may = AXIOMS.contains(&&name[..]) || matches!(self.pins.get(&name), Some(Some(_)));
            if !may {
                self.no(format!("axiom:{name}"));
            }
            may
        });
        self.took = may.then_some(ds.len());
        // The program ends here, so nothing of it has to be cleared away
        std::mem::forget((st, ds, index));
    }
    fn keep_solution(&mut self, _: Vec<IDeclaration>, _: Vec<IDeclaration>, _: Solution) {}
    fn usage(&self, _: &Bad) {}
    fn run_config(&self, _: &Config) {}
    fn note(&self, n: &Note) {
        match n {
            Note::Prelude(e, _) | Note::ReservedPins(e) | Note::Frontend(e) | Note::OtherValues(e) => self.no(said(e)),
            Note::Parse(e, line, _) => self.no(format!("{}, in line {line}", said(e))),
            _ => {}
        }
    }
    fn read_starts(&self, _: &Pace, _: &Vec<u32>) {}
    fn hoisted(&self, _: &PersTier, _: &EStore, _: &Vec<NIdx>) {}
    fn index_starts(&self) {}
    fn parse_done(&self, _: &PersTier, _: &EStore, _: usize, _: usize, _: u64) {}
    fn check_starts(&self, _: usize, _: usize) {}
    fn check_done(&self, _: usize, _: &Option<u64>) {}
    fn oleans_read_starts(&self, _: &Pace, _: &Vec<Name>) {}
    fn read_notes_begin(&self, _: &Pace) {}
    fn read_notes_end(&self) {}
    fn graph_accepted(&self, _: &Vec<(NIdx, Vec<ImportRec>)>) {}
    fn verdict_failure(&self, _: &PersTier, _: &EStore, _: &Vec<IDeclaration>, e: &CheckError, i: u64) { self.no(format!("{}, in declaration {i}", said(e))); }
    fn solution_failure(&self, _: &PersTier, _: &EStore, _: &Vec<IDeclaration>, e: &CheckError, _: u64, _: &Vec<u32>) { self.no(said(e)); }
    fn compare_accepted(&self, _: &PersTier, _: &EStore, _: &Vec<IDeclaration>, _: &Vec<usize>, _: usize, _: &Vec<u32>, _: usize, _: bool) {}
}

fn run() -> Result<usize, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let open = |path: &str| std::fs::File::open(path).map_err(|e| format!("{path}: {e}"));
    let (spec, release): (&str, Box<dyn Read>) = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["--in", file, spec] => (*spec, Box::new(open(file)?)),
        [spec] => (*spec, Box::new(std::io::stdin().lock())),
        _ => return Err("usage: lean-second [--in <export.gz>] <spec.json>".into()),
    };
    let Spec { theorem, pins } = serde_json::from_reader(BufReader::new(open(spec)?)).map_err(|e| format!("no_spec:{e}"))?;
    if pins.contains_key(&theorem) {
        return Err(format!("theorem_of_another_module:{theorem}"));
    }
    let file = assuming(BufReader::new(GzDecoder::new(BufReader::new(release))), &pins)?;
    let mut reads = Reads { file, pins, why: Mutex::new(None), took: None };
    let mut asks = args_default();
    asks.jobs = Some(1);
    asks.config.allow_axioms = true;
    let code = check_main(&mut reads, &asks, &vec![]);
    let why = reads.why.into_inner().unwrap_or_default();
    match (why, code, reads.took) {
        (None, 0, Some(took)) => Ok(took),
        (why, ..) => Err(why.unwrap_or(format!("not_proved:{code}"))),
    }
}

fn main() {
    match run() {
        Ok(took) => println!("{took}"),
        Err(why) => {
            eprintln!("{}", why.lines().next().unwrap_or(""));
            std::process::exit(1)
        }
    }
}
