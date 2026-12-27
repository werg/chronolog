//! Runs that name what they used of their programs' files: they have the reference's names, a check needs only a few chunks, and nobody gets around what the list leaves out.

use chronolog_run_statement::Digest;
use chronolog_wasi_proof_core::{cas::blob_dag_hash, request, statement::Invocation};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::{
    bus::leftovers,
    lower::{
        self,
        open::{CHUNK, Cells, Head, Kind, Used},
        program::{GUEST_LINES, NAMED, Space},
    },
    machine::{Keep, Lie, Passes, Program, Run, Runs, Shown, chips},
    opened::{self, Proof, hash_of, system_file},
    stated,
    used::{self, Opened, Why},
};
use rand::rng;

const MOST: u64 = 1 << 24;
const WORDS: usize = 1 << 24;

/// What tuples of the machine are about: the cells, the chain that they come in, and what they are at first.
const MEM: u64 = 3;
const CHAIN: u64 = 4;
const IMAGE: u64 = 5;

/// Another value beside a listed chunk of memory: text, as what a run writes has to be.
const SECRET: u64 = 0x3132_3334_3536_3738;

/// Its memory has something from its first byte on, and in several chunks: the zeros between them belong to one of the chunks, too.
fn module(body: &str) -> Vec<u8> {
    let full = "\\11".repeat(3 * CHUNK);
    wat::parse_str(format!(
        r#"(module
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 2)
          (global $g (mut i32) (i32.const 3))
          (data (i32.const 0) "{full}")
          (data (i32.const 70000) "\07")
          (func $never (param i32) (result i32) (i32.mul (local.get 0) (i32.const 77)))
          (func (export "_start") {body}))"#
    ))
    .unwrap()
}
fn asked() -> Invocation {
    Invocation {
        args: vec!["prog".into()],
        cwd: "/".into(),
        max_fuel: 1 << 20,
        max_memory_bytes: 1 << 20,
        ..Default::default()
    }
}
fn by_reference(module: &[u8], of: Invocation) -> Digest {
    exec::run(of, module).unwrap().stated.names.run
}
fn hashes(files: &[Vec<u8>]) -> Vec<Digest> {
    files.iter().map(|f| hash_of(f)).collect()
}
fn verify(files: &[Vec<u8>], proof: &Proof, supplied: &[u8]) -> Result<(), Why> {
    opened::verify(&opened::SYSTEM, &hashes(files), proof, supplied)
}
fn supply(files: &[Vec<u8>], proof: &Proof) -> Vec<u8> {
    let files: Vec<&[u8]> = files.iter().map(|f| &f[..]).collect();
    opened::supply(proof, &files).expect("a list")
}
fn request_of(module: &[u8], of: Invocation) -> Vec<(u64, u64)> {
    lower::request(&of.encode(&blob_dag_hash(module)))
}
/// What it is about where the rows don't come out even with each other.
fn left(program: &Program, run: &Run) -> Vec<u64> {
    let shards = run.split(1, &mut rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
    let columns = shards.columns(0);
    let used: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
    let left = leftovers(&used, &program.boundary(&run.shown));
    let mut about: Vec<u64> = left.iter().map(|(tag, ..)| *tag).collect();
    about.sort_unstable();
    about.dedup();
    about
}
fn fits(program: &Program, run: &Run) -> bool {
    left(program, run).is_empty()
}
/// Whether a verifier takes these rows with this list. `None`: a prover gets no proof out of them.
fn accepted(program: &Program, run: &Run, used: &[Vec<Used>]) -> Option<Result<(), Why>> {
    let make = || stated::prove_run(program, run, true, WORDS, rng());
    let shards = std::panic::catch_unwind(std::panic::AssertUnwindSafe(make)).ok()?.ok()?;
    let run = lower::output(&run.shown, 0).try_into().ok()?;
    let proof = Proof { run, used: used::write(used), shards };
    let files = &program.files[1..];
    Some(verify(files, &proof, &supply(files, &proof)))
}

#[test]
fn proofs_that_name_what_they_used_hold() {
    let module = module("(call $exit (i32.add (global.get $g) (i32.load8_u (i32.const 70000))))");
    let program = opened::process(&module, &[]).unwrap();
    let proof = opened::prove(&program, &module, asked(), MOST, WORDS, rng()).unwrap();
    assert_eq!(proof.run, by_reference(&module, asked()));
    let files = &program.files[1..];
    let supplied = supply(files, &proof);
    let whole: usize = program.files.iter().map(Vec::len).sum();
    println!("list: {} bytes, chunks: {} of {whole}", proof.used.len(), supplied.len());
    assert_eq!(verify(files, &proof, &supplied), Ok(()));

    let mut other = proof.clone();
    other.run[0] ^= 1;
    assert_eq!(verify(files, &other, &supplied), Err(Why::Refused));
    // Another program under its own hash
    let another = vec![opened::file_of(&self::module("(call $exit (i32.const 10))")).unwrap()];
    if let Some(given) = opened::supply(&proof, &[&another[0]]) {
        assert_ne!(verify(&another, &proof, &given), Ok(()));
    }
}

/// A shared case: its program, and what it is asked.
fn case(name: &str) -> (Vec<u8>, Invocation) {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let cases = std::fs::read(here.join("../system/cases.json")).unwrap();
    let cases: serde_json::Value = serde_json::from_slice(&cases).unwrap();
    let mut cases = cases.as_array().unwrap().iter();
    let input = &cases.find(|c| c["name"] == name).unwrap()["input"];
    let (of, module) = request::read(&input.to_string(), &here.join("../wasi/fixtures")).unwrap();
    (module, of)
}

/// Each of several programs has a file of its own, and lies where the heads of those before it say.
#[test]
fn programs_that_start_others_name_the_files_of_all() {
    for name in ["limits-child-memory", "fuel-limits"] {
        let (module, of) = case(name);
        let again = || case(name).1;
        let others: Vec<&[u8]> = of.executables.iter().map(|e| &e.module[..]).collect();
        let program = opened::process(&module, &others).unwrap();
        let files = &program.files[1..];
        assert!(files.len() > 1, "{name}");
        let proof = opened::prove(&program, &module, again(), MOST, WORDS, rng()).unwrap();
        assert_eq!(proof.run, by_reference(&module, again()), "{name}");
        let supplied = supply(files, &proof);
        println!("{name}: list: {} bytes, chunks: {}", proof.used.len(), supplied.len());
        assert_eq!(verify(files, &proof, &supplied), Ok(()), "{name}");
        // Another one in the place of the first
        let mut turned = files.to_vec();
        turned.swap(0, 1);
        assert_eq!(verify(&turned, &proof, &supplied), Err(Why::Missing), "{name}");
        // One less, and nobody lies where the list says
        assert_eq!(verify(&files[..1], &proof, &supplied), Err(Why::Refused), "{name}");
    }
}

/// One that nothing can begin has a file without lines, and takes no number from the others.
#[test]
fn a_program_without_a_beginning_has_a_file_too() {
    let module = module("(call $exit (i32.const 7))");
    let none = wat::parse_str("(module (memory (export \"memory\") 1) (func (export \"other\")))").unwrap();
    let refused = b"\0asm\x01\0\0\0\x7f\x01\0".to_vec();
    let another = wat::parse_str("(module (func (export \"_start\")))").unwrap();
    let program = opened::process(&module, &[&none, &refused, &another]).unwrap();
    assert_eq!((program.files.len(), program.others.len()), (5, 1));
    let proof = opened::prove(&program, &module, asked(), MOST, WORDS, rng()).unwrap();
    let files = &program.files[1..];
    assert_eq!(verify(files, &proof, &supply(files, &proof)), Ok(()));
}

/// The checker has the hash of the system's file and not the file: `cargo run --release --example system_open` writes it.
#[test]
fn the_system_is_known_by_its_hash() {
    assert!(opened::SYSTEM == hash_of(system_file()), "run the example system_open");
}

/// Which programs those are is known by hashes, and whoever has the content may give it. What isn't there says nothing of the proof.
#[test]
fn chunks_that_are_not_there_are_no_verdict() {
    let module = module("(call $exit (i32.load8_u (i32.const 70000)))");
    let program = opened::process(&module, &[]).unwrap();
    let proof = opened::prove(&program, &module, asked(), MOST, WORDS, rng()).unwrap();
    let files = &program.files[1..];
    let supplied = supply(files, &proof);
    assert_eq!(verify(files, &proof, &supplied), Ok(()));
    for n in [0, 3, 4, CHUNK, supplied.len() - 1] {
        assert_eq!(verify(files, &proof, &supplied[..n]), Err(Why::Missing), "{n}");
    }
    for at in (0..supplied.len()).step_by(997) {
        let mut other = supplied.clone();
        other[at] ^= 1;
        assert_eq!(verify(files, &proof, &other), Err(Why::Missing), "{at}");
    }
    // The same for a proof that is wrong: nobody can tell yet
    let mut other = proof.clone();
    other.run[0] ^= 1;
    assert_eq!(verify(files, &other, &supplied[..CHUNK]), Err(Why::Missing));
}

#[test]
fn a_list_has_one_form() {
    let module = module("(call $exit (i32.load8_u (i32.const 70000)))");
    let program = opened::process(&module, &[]).unwrap();
    let proof = opened::prove(&program, &module, asked(), MOST, WORDS, rng()).unwrap();
    let files = &program.files[1..];
    let hashes: Vec<Digest> = program.files.iter().map(|f| hash_of(f)).collect();
    let honest = used::read(&proof.used, 2).unwrap();
    assert_eq!(used::write(&honest), proof.used);

    // By itself, as the way a proof writes it has no word for some of them
    let alone = |used: &[Used]| {
        let file = &files[0];
        let head = Head::len(file).unwrap() as u32;
        let total = (file.len() / CHUNK) as u32;
        let mut wanted: Vec<u32> = used.iter().map(|u| u.chunk).filter(|c| (head..total).contains(c)).collect();
        wanted.sort_unstable();
        wanted.dedup();
        let given: Vec<Used> = wanted.iter().map(|c| Used { chunk: *c, lines: vec![] }).collect();
        let supplied = used::supply(file, &given);
        let opened = Opened::check(&hashes[1], used, &mut &supplied[..])?;
        let at = program.guest.as_ref().unwrap().place();
        used::listed(&[(opened, at)], vec![used.to_vec()]).map_err(Why::from)
    };
    let own = &honest[1];
    assert!(alone(own).is_ok() && own.len() > 2);
    let changed = |change: &dyn Fn(&mut Vec<Used>)| {
        let mut other = own.clone();
        change(&mut other);
        alone(&other).map(|_| ())
    };
    let refused = Err(Why::Refused);
    assert_eq!(changed(&|u| u.swap(0, 1)), refused, "out of order");
    assert_eq!(changed(&|u| u.insert(0, u[0].clone())), refused, "one twice");
    let total = (files[0].len() / CHUNK) as u32;
    assert_eq!(changed(&|u| u.push(Used { chunk: total, lines: vec![] })), refused, "one that there isn't");
    assert_eq!(changed(&|u| u.insert(0, Used { chunk: 0, lines: vec![1] })), refused, "the head");
    assert_eq!(changed(&|u| u[0].lines.push(0)), refused, "zeros at the end");
    assert_eq!(changed(&|u| u[0].lines.clear()), refused, "no line");
    assert_eq!(changed(&|u| u[0].lines = vec![0xff; CHUNK]), refused, "lines that there aren't");
    assert_eq!(changed(&|u| u.last_mut().unwrap().lines.push(1)), refused, "lines of cells");

    // The same lines and cells under another number are other lines and cells, or none
    for (file, list) in honest.iter().enumerate() {
        for i in [0, list.len() - 1] {
            let mut other = honest.clone();
            other[file][i].chunk += 1;
            if !other[file].is_sorted_by(|a, b| a.chunk < b.chunk) {
                continue;
            }
            let proof = Proof { used: used::write(&other), ..proof.clone() };
            let given = opened::supply(&proof, &[&files[0]]);
            assert_eq!(verify(files, &proof, &given.unwrap()), refused, "{file} {i}");
        }
    }
    // A line less, a line more, a chunk less
    for change in [
        (|u| u[1][0].lines[0] ^= u[1][0].lines[0] & u[1][0].lines[0].wrapping_neg()) as fn(&mut Vec<Vec<Used>>),
        |u| {
            let lines = &mut u[1][0].lines;
            let free = lines.iter().position(|b| *b != 0xff).unwrap();
            lines[free] |= lines[free] + 1;
        },
        |u| drop(u[1].pop()),
        |u| drop(u[0].pop()),
    ] {
        let mut other = honest.clone();
        change(&mut other);
        let proof = Proof { used: used::write(&other), ..proof.clone() };
        let given = opened::supply(&proof, &[&files[0]]).unwrap();
        assert_eq!(verify(files, &proof, &given), refused);
    }
    // Written in one way only
    for bytes in [&proof.used[..proof.used.len() - 1], &[&proof.used[..], &[0]].concat()] {
        assert_eq!(used::read(bytes, 2), None);
    }
    assert_eq!(used::read(&[1, 5, 0], 1), Some(vec![vec![Used { chunk: 5, lines: vec![] }]]));
    for long in [[0x81, 0, 5, 0], [1, 0x85, 0, 0], [1, 5, 0x80, 0]] {
        assert_eq!(used::read(&long, 1), None);
    }
}

/// Who names the lines that were read can't hide them behind a salt, and the system knows which of the two it is.
#[test]
fn a_salt_and_a_list_do_not_go_together() {
    let module = module("(call $exit (i32.const 7))");
    let salted = || Invocation { salt: [3; 32], by: [4; 32], ..asked() };
    let naming = opened::process(&module, &[]).unwrap();
    assert!(opened::prove(&naming, &module, salted(), MOST, WORDS, rng()).is_err());
    // Not either for a prover who asks the system itself
    assert!(naming.run(&request_of(&module, asked()), MOST).is_ok());
    assert!(naming.run(&request_of(&module, salted()), MOST).is_err());

    // One who tells the system that nothing is named, and then does
    let mut quiet = naming.clone();
    let first = Space::Facts.first_cell();
    quiet.facts.iter_mut().find(|(at, _)| *at == first).unwrap().1 &= !NAMED;
    let run = quiet.run(&request_of(&module, salted()), MOST).unwrap();
    assert!(fits(&quiet, &run));
    let used = run.shown.listed.as_ref().unwrap().used.clone();
    assert!(!fits(&naming, &run));
    assert_ne!(accepted(&quiet, &run, &used), Some(Ok(())));
}

/// The chunk of the first program's memory that speaks for this byte, with its first byte and the one after its last.
fn chunk_at(program: &Program, byte: u32) -> (u32, [u32; 2]) {
    let file = &program.files[1];
    let head = Head::read(&file[..Head::len(file).unwrap() * CHUNK]).unwrap();
    let first = head.chunks[0] + head.chunks[1];
    let mut cells = (0..).zip(file.chunks(CHUNK)).skip(first as usize);
    cells
        .find_map(|(n, chunk)| {
            let c = Cells::read(chunk).unwrap();
            let bytes = [c.from, c.to].map(|at| at * 8);
            (c.kind == Kind::Memory && (bytes[0]..bytes[1]).contains(&byte)).then_some((n, bytes))
        })
        .expect("a chunk of memory")
}

/// A cell that isn't zero in the module lies right beside a chunk that is listed. A run in which it is zero, or whatever else, has no proof if the list leaves its chunk out.
#[test]
fn a_cell_beside_a_listed_chunk_is_no_zero() {
    // Where one chunk ends is the same for all of these: their memory is
    let plain = opened::process(&module("(call $exit (i32.const 0))"), &[]).unwrap();
    let (_, [_, edge]) = chunk_at(&plain, 0);
    assert!(edge as usize + 8 < 3 * CHUNK);
    let last = edge - 8;
    let ways = [
        ("a load", format!("(drop (i64.load (i32.const {last}))) (call $exit (i32.wrap_i64 (i64.load (i32.const {edge}))))")),
        ("a load across the edge", format!("(call $exit (i32.load (i32.const {})))", edge - 2)),
        ("memory.copy", format!("(memory.copy (i32.const 80000) (i32.const {last}) (i32.const 16)) (call $exit (i32.load (i32.const 80008)))")),
        (
            "a call of the system",
            format!("(i32.store (i32.const 80000) (i32.const {last})) (i32.store (i32.const 80004) (i32.const 16)) (call $exit (call $write (i32.const 1) (i32.const 80000) (i32.const 1) (i32.const 80008)))"),
        ),
    ];
    for (name, body) in ways {
        let module = module(&body);
        let program = opened::process(&module, &[]).unwrap();
        let (left_out, [from, _]) = chunk_at(&program, edge);
        assert_eq!(from, edge, "{name}");
        let asked = request_of(&module, asked());
        let honest = program.run(&asked, MOST).unwrap();
        assert!(fits(&program, &honest), "{name}");
        let used = honest.shown.listed.as_ref().unwrap().used.clone();
        assert!(used[1].iter().any(|u| u.chunk == left_out), "{name}: the run says that it used it");
        assert_eq!(accepted(&program, &honest, &used), Some(Ok(())), "{name}");

        // The rows of before with the list without it: the cells before the chunk and those after it aren't joined any more, and nobody says what the image has
        let mut fewer = used.clone();
        fewer[1].retain(|u| u.chunk != left_out);
        let units = program.units();
        let opened = units.iter().zip(program.files.iter()).zip(&fewer);
        let opened: Vec<_> = opened
            .map(|((unit, file), used)| (Opened::of(file, used).unwrap(), unit.place()))
            .collect();
        let listed = used::listed(&opened, fewer.clone()).unwrap();
        let mut run = program.run(&asked, MOST).unwrap();
        run.shown = Shown { listed: Some(listed.into()), ..run.shown };
        assert_eq!(left(&program, &run), [CHAIN, IMAGE], "{name}");
        assert_ne!(accepted(&program, &run, &fewer), Some(Ok(())), "{name}: the chunk left out");

        // As if the module had this value there, and with rows for all but that cell
        let cell = program.guest.as_ref().unwrap().first_cell() + edge as u64 / 8;
        for value in [None, Some(0), Some(SECRET)] {
            let mut other = program.clone();
            let guest = other.guest.as_mut().unwrap();
            let at = guest.image.iter().position(|(at, _)| *at == cell);
            let at = at.expect("a cell that isn't zero");
            match value {
                None => {}
                Some(0) => drop(guest.image.remove(at)),
                Some(value) => guest.image[at].1 = value,
            }
            let run = other.passes(&asked, MOST, u64::MAX, Some(Lie::LeftOut(left_out)), Keep::default());
            let run = run.unwrap();
            assert_eq!(run.shown.listed.as_ref().unwrap().used, fewer, "{name}");
            assert_eq!(left(&program, &run), [MEM], "{name} {value:?}");
            assert_ne!(accepted(&program, &run, &fewer), Some(Ok(())), "{name} {value:?}");
        }
    }
}

/// Lines that a program would need and that nobody listed aren't there, whoever says so.
#[test]
fn programs_begin_where_their_file_says() {
    let module = module("(call $exit (i32.const 7))");
    let program = opened::process(&module, &[]).unwrap();
    assert_eq!(program.guest.as_ref().unwrap().first_line(), GUEST_LINES);
    let proof = opened::prove(&program, &module, asked(), MOST, WORDS, rng()).unwrap();
    // The system in place of the program, and the program in place of the system
    let mut turned = program.files.to_vec();
    turned.swap(0, 1);
    let mut used = used::read(&proof.used, 2).unwrap();
    used.swap(0, 1);
    let proof = Proof { used: used::write(&used), ..proof };
    let given: Vec<u8> = turned.iter().zip(&used).flat_map(|(f, u)| used::supply(f, u)).collect();
    let hashes = hashes(&turned);
    assert_eq!(opened::verify(&hashes[0], &hashes[1..], &proof, &given), Err(Why::Refused));
}
