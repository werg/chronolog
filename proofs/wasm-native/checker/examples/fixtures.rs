//! `fixtures <directory>`: proves the cases of `CASES` as public runs and as hidden ones, checks each proof, and writes it with what a checker is given. The one command that makes them again is
//! `node tools/make-wasm-native-proofs.ts`.
//!
//! And `private-balance-last-slice`, which nobody may take for a run: a proof that is right, by somebody who enlarged the balance in the middle of the program.

use std::path::Path;

use chronolog_run_statement as statement;
use chronolog_wasi_proof_core::{request, statement::Invocation};
use chronolog_wasm_native::{
    batch::{Batch, Entry},
    folded::{self, SetUp, What},
    listed::Beside,
    machine::{Program, Run},
    modules,
    slice_chain::{self, SliceChain, Step},
    slices::{self, At, FULL, Kept, Slice},
    stated::{self, Question},
};
use chronolog_wasm_native_checker::{
    By, Listed, all_hold, holds, slice_chain_holds, translated,
    wire::{self, With},
};
use rand::rng;
use serde_json::{Value, json};

/// Each kind once by the small program, and the larger one as the answer to a derivation: a proof has more than 1 MB.
const CASES: [(&str, &[&str]); 2] = [
    (
        "private-balance",
        &["public", "hidden-run", "hidden-program"],
    ),
    ("private-notes", &["public"]),
];
const MOST_STEPS: u64 = 1 << 24;
const MOST_WORDS: usize = 1 << 27;
/// What a program is hidden by. It is a test's, so everybody may know it.
const PROGRAM_SALT: [u8; 32] = [0x77; 32];

/// Of which each kind of folded proof is made, too: a run of the program that is known, one of it as a hidden one, and its translation. And one proof for these three.
const FOLDED: &str = "private-balance";

/// `of`: what is asked in the open, and what a hidden program is asked.
fn folded(out: &str, name: &str, module: &[u8], [public, secret]: [Question; 2]) {
    let write = |kind: &str, file: &str, what: What, program: &Program, run: &Run, says: &[u8], keep: &[(&str, &[u8])]| {
        let start = std::time::Instant::now();
        let size = what.size_for(program, run).expect("a size that is large enough");
        let with = SetUp::new(what, size).expect("a circuit that is in the list");
        let proof = with.prove(program, run, says, rng()).unwrap_or_else(|e| panic!("{name} {kind}: {e}"));
        let bytes = wire::write_folded(what, &proof);
        let dir = Path::new(out).join(format!("{name}-folded-{kind}"));
        std::fs::create_dir_all(&dir).expect("a directory");
        for (file, bytes) in keep.iter().chain([&(file, &bytes[..])]) {
            std::fs::write(dir.join(file), bytes).expect("written");
        }
        println!("{name} folded {kind} {file}: {} bytes, {:?}", bytes.len(), start.elapsed());
        (bytes, proof)
    };
    let mut all = vec![];
    let open = stated::in_the_open(module).expect("a program");
    let hidden = stated::hide(module, PROGRAM_SALT).expect("a program");
    for (kind, (program, secret), of) in [
        ("public", &open, public),
        ("hidden-program", &hidden, secret),
    ] {
        let (run, id, known_by) =
            stated::run(program, Some(secret), &of, MOST_STEPS).expect("a run");
        let known_by = known_by.expect("a commitment");
        let mut keep = vec![("run.bin", &id[..])];
        let by = if kind == "public" {
            keep.push(("known-by.bin", &known_by));
            By::Module(module)
        } else {
            keep.push(("program.bin", &known_by));
            By::Hidden(known_by)
        };
        let (bytes, proof) = write(kind, "proof.bin", What::Run, program, &run, &[id, known_by].concat(), &keep);
        assert!(holds(&bytes, &id, by), "{name} folded {kind}");
        let program = known_by;
        all.push((Entry::Run { name: id, program }, proof));
    }
    let (translates, run, known_by) =
        stated::run_translation(module, &hidden.1, 1 << 28).expect("a translation");
    let file = "translation.bin";
    let (bytes, proof) = write("hidden-program", file, What::Translation, &translates, &run, &known_by, &[]);
    assert!(translated(&bytes, &known_by), "{name} folded translation");
    all.push((Entry::Translation { program: known_by }, proof));

    let start = std::time::Instant::now();
    let given: Vec<_> = all.iter().map(|(entry, proof)| (*entry, proof)).collect();
    let proof = Batch::new().and_then(|with| with.prove(&given, rng()));
    let proof = wire::write_batch(&proof.expect("a batch"));
    let list = wire::write_list(&given.iter().map(|(entry, _)| *entry).collect::<Vec<_>>());
    assert!(all_hold(&proof, &list), "{name} batch");
    let dir = Path::new(out).join(format!("{name}-folded-batch"));
    std::fs::create_dir_all(&dir).expect("a directory");
    std::fs::write(dir.join("proof.bin"), &proof).expect("written");
    std::fs::write(dir.join("list.bin"), &list).expect("written");
    println!("{name} folded batch: {} bytes, {:?}", proof.len(), start.elapsed());
}

fn main() {
    let out = std::env::args().nth(1).expect("a directory");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../system/fixtures");
    let cases = std::fs::read(fixtures.join("../cases.json")).expect("the cases");
    let cases: Value = serde_json::from_slice(&cases).expect("the cases");
    if std::env::var_os("UNFOLDED").is_none() {
        command(Path::new(&out));
    }
    for (name, kinds) in CASES {
        let mut all = cases.as_array().expect("a list").iter();
        let input = &all.find(|c| c["name"] == name).expect("the case")["input"];
        let (asked, module) = request::read(&input.to_string(), &fixtures).expect("a request");
        let env = asked.env_list();
        let variables: Vec<_> = env.iter().filter_map(|v| v.split_once('=')).collect();
        let time = asked.time_ms as u64;
        let environment =
            statement::environment(time, &asked.intent_id, &variables).expect("it");
        let of = |salt, place| Question {
            salt,
            place,
            args: asked.args.iter().map(|a| a.clone().into_bytes()).collect(),
            input: asked.stdin.clone(),
            environment: environment.clone(),
            max_fuel: asked.max_fuel,
            max_memory: asked.max_memory_bytes,
        };
        let known = stated::program(&module).expect("a program");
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
            let bytes = wire::hand_out(with, &proof.shards).expect("a proof that a device takes");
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
        if name == FOLDED && std::env::var_os("UNFOLDED").is_none() {
            let public = of([0; 32], vec![]);
            let secret = of(asked.salt, asked.place.clone());
            folded(&out, name, &module, [public, secret]);
        }
        for (kind, program, secret, of) in runs.into_iter().filter(|r| kinds.contains(&r.0)) {
            let start = std::time::Instant::now();
            let proof = stated::prove(program, secret, &of, MOST_STEPS, MOST_WORDS, rng())
                .unwrap_or_else(|e| panic!("{name} {kind}: {e}"));
            write(kind, With::Names, proof, start);
        }
        if name == "private-balance" {
            let read = || request::read(&input.to_string(), &fixtures).expect("a request").0;
            last_slice(read, &module, &Path::new(&out).join("private-balance-last-slice"));
            // Nobody hides anything
            let public = || Invocation { salt: [0; 32], place: vec![], ..read() };
            with_system(public, &module, &Path::new(&out).join("private-balance-system"));
            for n in std::env::var("MODULES").iter().flat_map(|all| all.split(' ')) {
                many_modules(public, &module, n.parse().expect("a number"), Path::new(&out));
            }
            job(public, &module, &Path::new(&out).join("private-balance-job"));
            if std::env::var_os("UNFOLDED").is_none() {
                slice_chain_fixture(public, &module, &Path::new(&out).join("private-balance-slice-chain"));
            }
        }
    }
}

/// A command that starts another program: a run with the system, by one folded proof. A device makes the roots of its modules (`roots.bin`) itself.
fn command(out: &Path) {
    let start = std::time::Instant::now();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../system/fixtures");
    let cases = std::fs::read(fixtures.join("../cases.json")).expect("the cases");
    let cases: Value = serde_json::from_slice(&cases).expect("the cases");
    let mut all = cases.as_array().expect("a list").iter();
    let input = &all.find(|c| c["name"] == COMMAND).expect("the case")["input"];
    let (asked, module) = request::read(&input.to_string(), &fixtures).expect("a request");
    let others = stated::modules(&asked);
    let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
    let modules = folded::modules(&module, &others);
    let program = folded::process(&modules).expect("a program");
    let (run, name) = stated::run_process(&program, &module, asked, MOST_STEPS).expect("a run");
    let size = What::Process.size_for(&program, &run).expect("a size that is large enough");
    let with = SetUp::new(What::Process, size).expect("a circuit that is in the list");
    let steps = run.steps;
    let proof = with.prove_process(&program, run, &name, rng()).expect("a proof");
    let bytes = wire::write_folded(What::Process, &proof);
    let one = |(module, exceptions): &(&[u8], bool)| Listed { beside: Beside::Folded, root: folded::rooted(module, *exceptions).expect("a root") };
    let roots: Vec<Listed> = modules.iter().map(one).collect();
    let listed: Vec<u8> = roots.iter().flat_map(wire::write_root).collect();
    assert!(holds(&bytes, &name, By::Roots(&roots)));
    let dir = out.join(format!("{COMMAND}-folded"));
    std::fs::create_dir_all(&dir).expect("a directory");
    for (file, bytes) in [("proof.bin", &bytes[..]), ("run.bin", &name), ("roots.bin", &listed)] {
        std::fs::write(dir.join(file), bytes).expect("written");
    }
    println!("{COMMAND} folded: {steps} steps, {} bytes, {:?}", bytes.len(), start.elapsed());
}
const COMMAND: &str = "spawn-program";

fn by(beside: Beside, module: &[u8]) -> [Listed; 1] {
    [Listed { beside, root: stated::rooted(beside, module, false).expect("a root") }]
}

/// The same run beside the system, as those have it that use files or other programs.
fn with_system(asked: impl Fn() -> Invocation, module: &[u8], dir: &Path) {
    let start = std::time::Instant::now();
    let program = stated::process(module, &[]).expect("a program");
    let (run, name) = stated::run_process(&program, module, asked(), MOST_STEPS).expect("a run");
    let shards = stated::prove_run(&program, &run, true, 1 << 25, rng()).expect("a proof");
    let bytes = wire::hand_out(With::System, &shards).expect("a proof that a device takes");
    let roots = by(Beside::System, module);
    assert!(holds(&bytes, &name, By::Roots(&roots)));
    std::fs::create_dir_all(dir).expect("a directory");
    std::fs::write(dir.join("proof.bin"), &bytes).expect("written");
    std::fs::write(dir.join("run.bin"), name).expect("written");
    println!("private-balance system: {} steps, {} bytes, {:?}", run.steps, bytes.len(), start.elapsed());
}

/// The same again with so many modules besides, real programs that the run never starts: what a check takes with each. Not among the examples that are kept (`MODULES`: how many, several numbers).
fn many_modules(asked: impl Fn() -> Invocation, module: &[u8], n: usize, out: &Path) {
    let start = std::time::Instant::now();
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../system/fixtures");
    let files = ["", "posix-v1", "wat"].into_iter().flat_map(|dir| std::fs::read_dir(here.join(dir)).into_iter().flatten());
    let mut paths: Vec<_> = files.map(|f| f.expect("a file").path()).filter(|p| p.extension().is_some_and(|e| e == "wasm")).collect();
    paths.sort_by_key(|p| std::cmp::Reverse(std::fs::metadata(p).map_or(0, |m| m.len())));
    let others: Vec<Vec<u8>> = paths.iter().map(|p| std::fs::read(p).expect("a program")).filter(|m| m != module && stated::rooted(Beside::System, m, false).is_ok()).take(n).collect();
    assert_eq!(others.len(), n, "as many programs");
    let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
    let program = stated::process(module, &others).expect("a program");
    let (run, name) = stated::run_process(&program, module, asked(), MOST_STEPS).expect("a run");
    let shards = stated::prove_run(&program, &run, true, 1 << 25, rng()).expect("a proof");
    let known = stated::checked(&program).expect("a program");
    let each = known.outline.modules.iter().zip(&known.roots).skip(1);
    let roots: Vec<Listed> = each.map(|(log_rows, root)| Listed { beside: Beside::System, root: modules::Rooted { log_rows: *log_rows, root: *root } }).collect();
    let bytes = match wire::hand_out(With::System, &shards) {
        Ok(bytes) => bytes,
        Err(why) => return println!("private-balance and {n} modules: {why}"),
    };
    println!("private-balance and {n} modules: {} steps, {} bytes, {:?}", run.steps, bytes.len(), start.elapsed());
    let dir = out.join(format!("private-balance-modules-{n}"));
    std::fs::create_dir_all(&dir).expect("a directory");
    std::fs::write(dir.join("proof.bin"), &bytes).expect("written");
    std::fs::write(dir.join("run.bin"), name).expect("written");
    std::fs::write(dir.join("roots.bin"), roots.iter().map(wire::write_root).collect::<Vec<_>>().concat()).expect("written");
    assert!(holds(&bytes, &name, By::Roots(&roots)));
}

/// The time and id of the slice `n` of a job.
fn step_at(n: usize) -> At {
    At { time_ms: 1_700_000_000_000 + n as u64 * 1000, elapsed_ms: n as u64 * 1000, intent_id: format!("step-{n}") }
}
/// What each slice of the job may use, so that there are three.
const QUANTUM: u64 = 10_000;
/// A whole job, slice by slice: `slices.json` has what somebody tells of each (`ToldSlice` in packages/materializer/src/job-slices.ts), and `proof-<n>.bin` its proof.
fn job(asked: impl Fn() -> Invocation, module: &[u8], dir: &Path) {
    let program = slices::program(module).expect("a program that can stop");
    let roots = by(Beside::Slices, module);
    std::fs::create_dir_all(dir).expect("a directory");
    let (mut from, mut told): (Option<Kept>, _) = (None, vec![]);
    loop {
        let start = std::time::Instant::now();
        let from_state = from.as_ref().map_or(slices::NOTHING, Kept::name);
        let slice = Slice { from: from.as_ref(), quantum: QUANTUM, at: &step_at(told.len()), salt: [0; 32] };
        let (run, name, came, next) = slices::run(&program, module, asked(), &slice, MOST_STEPS).expect("a slice");
        let shown = slices::shown(&run).expect("what it shows");
        let shards = stated::prove_run(&program, &run, true, 1 << 25, rng()).expect("a proof");
        let bytes = wire::hand_out(With::Slice, &shards).expect("a proof that a device takes");
        assert!(holds(&bytes, &shown, By::Roots(&roots)) && holds(&bytes, &shown, By::Module(module)));
        std::fs::write(dir.join(format!("proof-{}.bin", told.len())), &bytes).expect("written");
        println!("private-balance slice {}: {} steps, {} bytes, {:?}", told.len(), run.steps, bytes.len(), start.elapsed());
        told.push(json!({
            "at": { "timeMs": slice.at.time_ms, "elapsedMs": slice.at.elapsed_ms, "intentId": slice.at.intent_id },
            "run": hex(&name), "from": hex(&from_state), "to": hex(&shown[64..96]), "job": hex(&shown[96..128]), "gave": hex(&shown[128..]), "statement": hex(&shown),
            "outcome": hex(&came.outcome), "fuel": came.fuel, "instructions": came.instructions, "stdout": hex(&came.stdout), "stderr": hex(&came.stderr),
            "reads": came.reads.as_ref().map(|b| hex(b)), "effects": came.effects.as_ref().map(|b| hex(b)),
            "state": next.as_ref().map(|n| json!({
                "bytes": n.pages().bytes, "root": hex(&n.pages().root),
                "frames": hex(&n.frames), "globals": hex(&n.globals), "unread": n.unread.len(),
                "host": hex(&n.host.encode()),
            })),
        }));
        match next {
            Some(next) => from = Some(next),
            None => break,
        }
    }
    assert_eq!(told.len(), 3, "another quantum");
    let all = json!({ "quantum": QUANTUM, "slices": told });
    std::fs::write(dir.join("slices.json"), format!("{all:#}\n")).expect("written");
}

/// Compact `SliceChain` proof over all 3 folded `What::Slice` steps of `private-balance`, verified by `slice_chain_holds`.
fn slice_chain_fixture(asked: impl Fn() -> Invocation, module: &[u8], dir: &Path) {
    let start = std::time::Instant::now();
    let mods = folded::modules(module, &[]);
    let program = folded::slice_process(&mods).expect("a folded slice program");
    let roots: Vec<_> = mods.iter().map(|(m, exn)| folded::rooted_slice(m, *exn).expect("a slice root")).collect();
    let listed: Vec<Listed> = roots.iter().map(|&root| Listed { beside: Beside::FoldedSlice, root }).collect();
    let listed_bytes: Vec<u8> = listed.iter().flat_map(wire::write_root).collect();
    let mut from: Option<Kept> = None;
    let mut steps_data = vec![];
    let mut size_used = None;
    loop {
        let slice = Slice { from: from.as_ref(), quantum: QUANTUM, at: &step_at(steps_data.len()), salt: [0; 32] };
        let (run, _, _, next) = slices::run(&program, module, asked(), &slice, MOST_STEPS).expect("a slice");
        let shown = slices::shown(&run).expect("what it shows");
        let size = What::Slice.size_for(&program, &run).expect("a slice size");
        size_used.get_or_insert(size);
        let with = SetUp::new(What::Slice, size).expect("a slice circuit in the list");
        let proof = with.prove_slice(&program, run, &shown, rng()).expect("a folded slice proof");
        steps_data.push((shown, proof));
        match next {
            Some(next) => from = Some(next),
            None => break,
        }
    }
    let size = size_used.expect("non-empty chain");
    let list_hash = folded::slice_list(size, &roots).expect("a slice list").known_by();
    let chain = SliceChain::new().expect("slice chain prover");
    let steps: Vec<Step<'_>> = steps_data.iter().map(|(shows, proof)| Step { shows: *shows, proof }).collect();
    let raw_proof = chain.prove(&steps, &list_hash, rng()).expect("a slice chain proof");
    let wire_proof = wire::write_slice_chain(&raw_proof);
    let gave: Vec<[u8; 32]> = steps.iter().map(Step::gave).collect();
    let gave_root = slice_chain::gave_root(&gave).expect("what they gave");
    let job = steps[0].job();
    let first_from = slices::NOTHING;
    let last_to = steps.last().expect("last step").to();
    let statement: Vec<u8> = [job, first_from, last_to, gave_root].concat();
    assert!(slice_chain_holds(&wire_proof, &statement, steps.len() as u32, size as u8, &listed), "slice chain must verify");
    std::fs::create_dir_all(dir).expect("a directory");
    std::fs::write(dir.join("proof.bin"), &wire_proof).expect("written");
    std::fs::write(dir.join("statement.bin"), &statement).expect("written");
    std::fs::write(dir.join("roots.bin"), &listed_bytes).expect("written");
    let meta = json!({
        "stepCount": steps.len(), "size": size,
        "runs": steps.iter().map(|s| hex(&s.run_name())).collect::<Vec<_>>(),
        "job": hex(&job), "gave": gave.iter().map(|g| hex(g)).collect::<Vec<_>>(), "gaveRoot": hex(&gave_root),
        "from": hex(&first_from), "to": hex(&last_to),
    });
    std::fs::write(dir.join("meta.json"), format!("{meta:#}\n")).expect("written");
    println!("private-balance slice-chain ({} steps): {} bytes, {:?}", steps.len(), wire_proof.len(), start.elapsed());
}

/// What the balance is to become. The case takes 30 from 100.
const MORE: u64 = 1_000_000;

/// The last slice of a job that nobody ran: the program stops when it has seen that there is enough and has named the old balance, the new one is made larger in its memory, and it goes on from there.
fn last_slice(asked: impl Fn() -> Invocation, module: &[u8], dir: &Path) {
    let start = std::time::Instant::now();
    let program = slices::program(module).expect("a program that can stop");
    // Whoever changes a memory at random may well make a program that never ends
    let go = |from: Option<&Kept>, quantum| {
        let slice = Slice {
            from,
            quantum,
            at: &At::default(),
            salt: [3; 32],
        };
        let (_, _, came, next) = slices::run(&program, module, asked(), &slice, 1 << 21).ok()?;
        Some((came, next))
    };
    let said = |out: &[u8]| serde_json::from_slice(out).unwrap_or(Value::Null);
    let honest = said(&go(None, FULL).expect("a run").0.stdout);
    let lies = |changed: &Kept| {
        let Some((came, None)) = go(Some(changed), FULL) else {
            return false;
        };
        let lie = said(&came.stdout);
        lie["was"] == honest["was"] && lie["says"] == honest["says"] && lie["is"] != honest["is"]
    };
    // As late as it can be: then the slice is small, and its proof isn't refused for its length
    let (mut kept, mut from) = (go(None, 400).expect("a slice").1, None);
    while let Some(now) = kept {
        match enlarged(&now).into_iter().find(lies) {
            Some(changed) => from = Some(changed),
            None if from.is_some() => break,
            None => {}
        }
        kept = go(Some(&now), 400).expect("a slice").1;
    }
    let from = from.expect("a stop where the balance lies in memory");
    println!(
        "a balance of {MORE} after {} slices and {} fuel",
        from.slices, from.fuel
    );
    let slice = Slice {
        from: Some(&from),
        quantum: FULL,
        at: &At::default(),
        salt: [3; 32],
    };
    let (run, name, came, next) =
        slices::run(&program, module, asked(), &slice, MOST_STEPS).expect("a slice");
    assert!(next.is_none());
    // Exact sizes, though the run has a salt: whoever lies has nothing to hide, and a proof of one shard isn't refused for its length
    let shards = stated::prove_run(&program, &run, true, 1 << 25, rng()).expect("a proof");
    let proof = stated::Proof {
        run: name,
        program: None,
        shards,
    };
    let shown_bytes = slices::shows(module, &asked(), from.name(), slice.quantum, &slice.at, None, &came).expect("what it shows");
    let checked = stated::checked(&program).expect("checked");
    stated::verify_slice_by(&checked, &shown_bytes, &proof.shards).expect("as a slice it holds");
    let bytes = wire::hand_out(With::Names, &proof.shards).expect("a proof that a device takes");
    assert!(
        !holds(&bytes, &proof.run, By::Module(module)),
        "a slice as a run"
    );
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).expect("text");
    let shown = json!({
        "from": hex(&from.name()), "quantum": slice.quantum, "outcome": hex(&came.outcome),
        "stdout": text(&came.stdout), "stderr": text(&came.stderr), "fuel": came.fuel, "instructions": came.instructions,
    });
    assert!(
        wire::read(&bytes).is_some(),
        "refused for its length: {} shards",
        proof.shards.count()
    );
    std::fs::create_dir_all(dir).expect("a directory");
    std::fs::write(dir.join("proof.bin"), &bytes).expect("written");
    std::fs::write(dir.join("run.bin"), proof.run).expect("written");
    std::fs::write(dir.join("shown.bin"), shown_bytes).expect("written");
    std::fs::write(dir.join("slice.json"), format!("{shown:#}\n")).expect("written");
    println!(
        "private-balance last slice: {} bytes, {:?}",
        bytes.len(),
        start.elapsed()
    );
}
/// This state with the new balance changed, wherever it could lie.
fn enlarged(of: &Kept) -> Vec<Kept> {
    let mut all = vec![];
    for (number, page) in &of.memory {
        for (at, _) in page
            .windows(8)
            .enumerate()
            .filter(|(_, w)| **w == 70u64.to_le_bytes())
        {
            let mut changed = of.clone();
            let page = changed.memory.get_mut(number).expect("the page");
            page[at..at + 8].copy_from_slice(&MORE.to_le_bytes());
            all.push(changed);
        }
    }
    all
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
