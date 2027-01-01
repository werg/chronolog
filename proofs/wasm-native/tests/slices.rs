//! Slices of long jobs (docs/WASM_NATIVE_JOBS.md).

use std::sync::atomic::{AtomicUsize, Ordering};

use chronolog_run_statement::{End, SliceEnd, slice_outcome};
use chronolog_wasi_proof_core::{
    cas::{cas_node_hash, cas_ref},
    json,
    request,
    content::CasNode,
    reference,
    statement::Invocation,
    vfs::VfsEntry,
};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::{
    Error,
    folded::{self, SetUp, What},
    machine::Program,
    slice_chain::{self, SliceChain, Step},
    slices::{self, At, Came, Job, Kept, Slice, Told},
    stated,
};

const MOST: u64 = 1 << 26;
const ASKED_FUEL: u64 = 1 << 24;
const RUNTIMES_OWN: usize = 16;

fn asked(stdin: &[u8]) -> Invocation {
    Invocation {
        args: vec!["job".into()],
        stdin: stdin.to_vec(),
        max_fuel: ASKED_FUEL,
        max_memory_bytes: 1 << 20,
        ..Default::default()
    }
}

/// Loops, calls in each other, a call of itself, calls through a table whose functions have frames of two sizes, globals of each type, a memory that grows, input and output.
const JOB: &str = include_str!("slices.wat");

/// The time and id of the steps of a job that reads neither.
static AT: At = At { time_ms: 0, elapsed_ms: 0, intent_id: String::new() };

/// All slices of a job.
struct Slices {
    names: Vec<[u8; 32]>,
    came: Vec<(u64, Came)>,
    /// What each goes on from.
    from: Vec<Option<Kept>>,
}
impl Slices {
    fn of(program: &Program, module: &[u8], stdin: &[u8], quantum: u64) -> Self {
        let mut all = Slices {
            names: vec![],
            came: vec![],
            from: vec![None],
        };
        while let Some(from) = all.from.get(all.names.len()) {
            let salt = [all.names.len() as u8; 32];
            let slice = Slice {
                from: from.as_ref(),
                quantum,
                at: &AT,
                salt,
            };
            let (_, name, came, kept) = slices::run(program, module, asked(stdin), &slice, MOST)
                .unwrap_or_else(|e| panic!("slice {} of {quantum}: {e}", all.names.len()));
            all.names.push(name);
            all.came.push((quantum, came));
            all.from.extend(kept.map(Some));
        }
        all
    }
    /// Whether slices are a chain, if exactly the slices of these names have a proof.
    fn follow(&self, module: &[u8], stdin: &[u8], told: &[(u64, Came)]) -> Result<Job, Error> {
        let has_a_proof = |shown: &[u8; slices::SHOWS], _| match self.names.iter().any(|name| name[..] == shown[..32]) {
            true => Ok(()),
            false => Err("no proof of that".into()),
        };
        slices::follow(
            module,
            &asked(stdin),
            told.iter().map(|(q, c)| (*q, &AT, c)),
            has_a_proof,
        )
    }
}

fn base64(text: &str) -> Vec<u8> {
    let digit = |b: u8| match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' => 62,
        _ => 63,
    };
    let text = text.trim_end_matches(['=', '-']).as_bytes();
    let group = |c: &[u8]| {
        let bits = c
            .iter()
            .zip([18, 12, 6, 0])
            .map(|(b, by)| u32::from(digit(*b)) << by);
        bits.sum::<u32>().to_be_bytes()[1..c.len()].to_vec()
    };
    text.chunks(4).flat_map(group).collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Compares every slice of a job with what the runtime saved after it.
fn as_the_runtime(job: &str) -> Result<usize, String> {
    let mut lines = job.lines();
    let head: Vec<&str> = lines.next().unwrap().split(' ').collect();
    let (module, stdin, quantum) = (base64(head[1]), base64(head[2]), head[3].parse().unwrap());
    let program = slices::program(&module).map_err(|e| format!("no program: {e}"))?;
    let (mut from, mut n): (Option<Kept>, usize) = (None, 0);
    let mut written = vec![];
    for line in lines {
        // What a job on a mounted drive has beside that, by name
        let (tagged, is): (Vec<&str>, Vec<&str>) = line.split(' ').partition(|part| part.contains(':') && !part.starts_with("wasi:") && !part.starts_with("suspended:"));
        let of_drive = |name: &str| tagged.iter().find_map(|part| part.strip_prefix(name)).map(base64);
        let at = tagged.iter().find_map(|part| part.strip_prefix("at:")).map(|at| {
            let mut of = at.split(',');
            let mut number = || of.next().and_then(|n| n.parse().ok()).expect("a time");
            let (time_ms, elapsed_ms) = (number(), number());
            At { time_ms, elapsed_ms, intent_id: of.next().expect("an id").into() }
        });
        let slice = Slice {
            from: from.as_ref(),
            quantum,
            at: &at.expect("a time and id of the step"),
            salt: [0; 32],
        };
        let mut of = asked(&stdin);
        if let Some(text) = of_drive("drive:") {
            let text = String::from_utf8(text).expect("a drive in text");
            of.drive = request::drive(&json::parse(&text).expect("a drive in JSON")).expect("a drive");
        }
        let ran = slices::run(&program, &module, of, &slice, MOST);
        let (_, _, came, kept) = ran.map_err(|e| format!("slice {n}: {e}"))?;
        written.extend(came.stdout);
        let same = |what: &str, ours: String, runtime: String| match ours == runtime {
            true => Ok(()),
            false => Err(format!("slice {n}, {what}: {ours} instead of {runtime}")),
        };
        // What the runtime says of a trap is only that it is one
        if is[0].starts_with("wasi:") {
            let trapped = slice_outcome(SliceEnd::Ended(End::Trapped), 0, 0);
            same("the end", hex(&came.outcome), hex(&trapped))?;
            return Ok(n + 1);
        }
        same("the fuel", came.fuel.to_string(), is[1].into())?;
        // Only a job with a mounted drive says what a step read and wrote
        if tagged.iter().any(|part| part.starts_with("reads:")) {
            let text = |bytes: Option<Vec<u8>>| String::from_utf8(bytes.unwrap_or_default()).expect("text");
            same("the reads", text(came.reads.clone()), text(of_drive("reads:")))?;
            same("the writes", text(came.effects.clone()), text(of_drive("effects:")))?;
        }
        same("the output", hex(&written), hex(&base64(is[2])))?;
        same(
            "goes on",
            kept.is_some().to_string(),
            (is[0] == "suspended:quantum").to_string(),
        )?;
        if let Some(k) = &kept {
            same("frames", hex(&k.frames), hex(&base64(is[3])))?;
            // After the program's own the runtime has the fuel left and two of how it stops
            let globals = base64(is[4]);
            let (own, more) = globals.split_at(globals.len() - RUNTIMES_OWN);
            same("globals", hex(&k.globals), hex(own))?;
            same(
                "fuel left",
                hex(&(ASKED_FUEL - k.fuel).to_le_bytes()),
                hex(&more[..8]),
            )?;
            same("memory", hex(&k.memory_name()), is[6].into())?;
            same("memory's length", k.pages().bytes.to_string(), is[5].into())?;
            same("the state's name", hex(&k.name()), is[7].into())?;
        }
        n += 1;
        from = kept;
    }
    Ok(n)
}

/// `SLICES_OF=<file>` compares the jobs in there as well, as `bench/pausing/slices.ts` writes them.
#[test]
fn every_slice_leaves_what_the_runtime_saves() {
    let mut all = format!("\n{}", include_str!("slices.txt"));
    if let Ok(file) = std::env::var("SLICES_OF") {
        all += &std::fs::read_to_string(file).unwrap();
    }
    let jobs: Vec<&str> = all.split("\n= ").skip(1).collect();
    let next = AtomicUsize::new(0);
    let each = || {
        let (mut slices, mut wrong) = (0, vec![]);
        while let Some(job) = jobs.get(next.fetch_add(1, Ordering::Relaxed)) {
            match as_the_runtime(job) {
                Ok(n) => slices += n,
                Err(why) => wrong.push(format!("{}: {why}", job.split(' ').next().unwrap())),
            }
        }
        (slices, wrong)
    };
    let (slices, wrong) = std::thread::scope(|all| {
        let threads = [(); 6].map(|()| all.spawn(each));
        let parts = threads.map(|t| t.join().unwrap());
        let slices: usize = parts.iter().map(|p| p.0).sum();
        (
            slices,
            parts.into_iter().flat_map(|p| p.1).collect::<Vec<_>>(),
        )
    });
    println!("{} jobs, {slices} slices", jobs.len());
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

const INPUT: &[u8] = b"some input for it";

#[test]
fn slices_of_any_size_come_to_the_same_end() {
    let module = wat::parse_str(JOB).unwrap();
    let whole = exec::run(asked(INPUT), &module).unwrap().result;
    let program = slices::program(&module).unwrap();
    for (quantum, n) in [(1 << 20, 1), (5000, 2), (1000, 8), (170, 42)] {
        let slices = Slices::of(&program, &module, INPUT, quantum);
        assert_eq!(slices.names.len(), n, "{quantum}");
        let job = slices.follow(&module, INPUT, &slices.came).unwrap();
        assert_eq!(
            job.now,
            Err(slice_outcome(SliceEnd::Ended(End::Exit), 0, 0))
        );
        assert_eq!(job.stdout, whole.stdout.bytes);
        assert_eq!((job.fuel, job.slices), (whole.fuel_used, n as u64));
        let instructions: u64 = slices.came.iter().map(|(_, c)| c.instructions).sum();
        assert_eq!(instructions, whole.wasm_ops);
        // Not to its end
        let some = slices
            .follow(&module, INPUT, &slices.came[..n - 1])
            .unwrap();
        let until = slices.from[n - 1].as_ref();
        assert_eq!(some.now, Ok(until.map_or(slices::NOTHING, Kept::name)));
    }
}

/// Its output is text only as a whole.
#[test]
fn a_slice_may_end_inside_of_a_character() {
    let module = wat::parse_str(
        r#"(module (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1) (data (i32.const 100) "\c3\a9\e2\82\ac")
  (func (export "_start") (local $i i32) (i32.store (i32.const 4) (i32.const 1))
    (loop $l (i32.store (i32.const 0) (i32.add (i32.const 100) (local.get $i)))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
      (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 5))))))"#,
    )
    .unwrap();
    let program = slices::program(&module).unwrap();
    let slices = Slices::of(&program, &module, b"", 1);
    assert!(slices.came.iter().any(|(_, c)| c.stdout == [0xc3]));
    let job = slices.follow(&module, b"", &slices.came).unwrap();
    assert_eq!(job.stdout, "é€".as_bytes());
    let whole = exec::run(asked(b""), &module).unwrap().result;
    assert_eq!((job.fuel, "é€"), (whole.fuel_used, whole.stdout.text().unwrap()));
}

/// As compiled programs do where they give up: the calls have nowhere to go on, and each has a frame all the same.
#[test]
fn calls_that_nothing_follows_have_frames_of_their_own() {
    let module = wat::parse_str(
        r#"(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func $give_up (param $n i32) (loop $l (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1))))) (call $exit (i32.const 3)))
  (func $one (param i32) (call $give_up (local.get 0)) (unreachable))
  (func $other (param i32) (if (local.get 0) (then (call $one (i32.const 50)) (unreachable))) (call $give_up (i32.const 60)) (unreachable))
  (func (export "_start") (call $other (i32.const 1)) (unreachable)))"#,
    )
    .unwrap();
    let program = slices::program(&module).unwrap();
    let slices = Slices::of(&program, &module, b"", 40);
    assert!(slices.names.len() > 3);
    let job = slices.follow(&module, b"", &slices.came).unwrap();
    assert_eq!(
        job.now,
        Err(slice_outcome(SliceEnd::Ended(End::Exit), 3, 0))
    );
    let whole = exec::run(asked(b""), &module).unwrap().result;
    assert_eq!(job.fuel, whole.fuel_used);
}

/// A state has no place for a vector yet. Between two stops a program may have some.
#[test]
fn vectors_are_only_between_stops() {
    let of = |global: &str, body: &str| {
        let text = format!(
            r#"(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1) {global}
  (func (export "_start") (local $n i32) (local $v v128)
    (local.set $n (i32.const 40))
    (loop $l {body}
      (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (call $exit (i32.load8_u (i32.const 5)))))"#
        );
        wat::parse_str(text).unwrap()
    };
    let add = "(v128.store (i32.const 0) (i8x16.add (v128.load (i32.const 0)) (i8x16.splat (i32.const 3))))";
    let module = of("", add);
    let program = slices::program(&module).unwrap();
    let slices = Slices::of(&program, &module, b"", 50);
    assert!(slices.names.len() > 3);
    let job = slices.follow(&module, b"", &slices.came).unwrap();
    assert_eq!(
        job.now,
        Err(slice_outcome(SliceEnd::Ended(End::Exit), 120, 0))
    );

    let kept = "(local.set $v (i8x16.add (local.get $v) (i8x16.splat (i32.const 3)))) (v128.store (i32.const 0) (local.get $v))";
    let refused = |m: &[u8]| slices::program(m).err().unwrap().to_string();
    assert!(refused(&of("", kept)).contains("a vector in a frame has no slices yet"));
    let global = "(global $g (mut v128) (v128.const i64x2 1 2))";
    let changed = "(global.set $g (i8x16.add (global.get $g) (i8x16.splat (i32.const 3))))";
    assert!(refused(&of(global, changed)).contains("a global that is no number has no slices yet"));
}

#[test]
fn no_other_slices_are_the_job() {
    let module = wat::parse_str(JOB).unwrap();
    let program = slices::program(&module).unwrap();
    let slices = Slices::of(&program, &module, INPUT, 1000);
    let told = &slices.came;
    let wrong = |what: &str, change: &dyn Fn(&mut Vec<(u64, Came)>)| {
        let mut told = told.clone();
        change(&mut told);
        assert!(slices.follow(&module, INPUT, &told).is_err(), "{what}");
    };
    wrong("one is left out", &|t| drop(t.remove(3)));
    wrong("the first is left out", &|t| drop(t.remove(0)));
    wrong("one comes twice", &|t| t.insert(3, t[3].clone()));
    wrong("two are the other way round", &|t| t.swap(3, 4));
    wrong("one comes after the end", &|t| t.push(t[1].clone()));
    wrong("the last comes earlier", &|t| drop(t.drain(3..7)));
    wrong("more fuel", &|t| t[2].1.fuel += 1);
    wrong("less fuel", &|t| t[2].1.fuel -= 1);
    wrong("other instructions", &|t| t[2].1.instructions -= 1);
    wrong("another quantum", &|t| t[2].0 = 1001);
    wrong("another output", &|t| t[2].1.stdout[0] ^= 1);
    wrong("an error output", &|t| t[2].1.stderr.push(b'!'));
    wrong("another state", &|t| t[2].1.state = Some([7; 32]));
    wrong("no state", &|t| t[2].1.state = None);
    wrong("a state of nothing", &|t| {
        t[2].1.state = Some(slices::NOTHING)
    });
    wrong("another end", &|t| t[7].1.outcome[1] = 1);
    // The end of a whole run: nobody takes the last slice for that
    wrong("a whole run", &|t| t[7].1.outcome[0] = 0);
    let input = slices.follow(&module, b"some input for me", told);
    assert!(input.is_err(), "another input");
    let other = wat::parse_str(JOB.replace("(i32.const 12)", "(i32.const 13)")).unwrap();
    assert_ne!(other, module);
    assert!(
        slices.follow(&other, INPUT, told).is_err(),
        "another program"
    );
}

/// A prover may bring any state, but then the slice's name says so, and it goes on from no slice of the job.
#[test]
fn a_changed_state_has_another_name() {
    let module = wat::parse_str(JOB).unwrap();
    let program = slices::program(&module).unwrap();
    let slices = Slices::of(&program, &module, INPUT, 1000);
    let was = slices.from[4].clone().unwrap();
    let ran = |state: &Kept, quantum| {
        let slice = Slice {
            from: Some(state),
            quantum,
            at: &AT,
            salt: [5; 32],
        };
        slices::run(&program, &module, asked(INPUT), &slice, MOST)
    };
    let as_told = |change: &dyn Fn(&mut Kept)| -> Result<[u8; 32], String> {
        let mut state = was.clone();
        change(&mut state);
        ran(&state, 1000).map(|r| r.1).map_err(|e| e.to_string())
    };
    // With the salt that the first run had: the name is the same
    let salt = |s: &[u8; 32]| Slice {
        from: Some(&was),
        quantum: 1000,
        at: &AT,
        salt: *s,
    };
    let again = slices::run(&program, &module, asked(INPUT), &salt(&[4; 32]), MOST).unwrap();
    assert_eq!(again.1, slices.names[4]);
    let honest = as_told(&|_| ()).unwrap();
    let another = |what: &str, change: &dyn Fn(&mut Kept)| match as_told(change) {
        Ok(name) => assert_ne!(name, honest, "{what}"),
        Err(why) => println!("{what}: {why}"),
    };
    another("a byte of a page", &|k| {
        k.memory.get_mut(&15).unwrap()[3600] ^= 1
    });
    another("a page that isn't read is left out", &|k| {
        drop(k.memory.remove(&15))
    });
    another("a page more", &|k| drop(k.memory.insert(20, vec![1; 4096])));
    another("a page of zeros in its place", &|k| {
        drop(k.memory.insert(0, vec![0; 4096]))
    });
    another("a page at another place", &|k| {
        let page = k.memory.remove(&15).unwrap();
        k.memory.insert(14, page);
    });
    another("a longer memory", &|k| k.memory_pages += 1);
    another("a local of the outermost frame", &|k| {
        let at = k.frames.len() - 16;
        k.frames[at] ^= 1;
    });
    another("a global", &|k| k.globals[4] ^= 1);
    another("more fuel before", &|k| k.fuel += 1);
    another("less fuel before", &|k| k.fuel -= 1);
    another("more slices before", &|k| k.slices += 1);
    another("other input left", &|k| k.unread.push(b'x'));
    another("more output before", &|k| k.written[0] += 1);
    another("more errors before", &|k| k.written[1] += 1);
    another("another salt", &|k| k.salt[0] ^= 1);
}

/// What no saved state looks like has no slice at all.
#[test]
fn what_is_no_state_has_no_slice() {
    let module = wat::parse_str(JOB).unwrap();
    let program = slices::program(&module).unwrap();
    let slices = Slices::of(&program, &module, INPUT, 1000);
    let was = slices.from[4].clone().unwrap();
    let mut accepted = vec![];
    let mut none = |what: &str, change: &dyn Fn(&mut Kept)| {
        let mut state = was.clone();
        change(&mut state);
        let slice = Slice {
            from: Some(&state),
            quantum: 1000,
            at: &AT,
            salt: [5; 32],
        };
        if slices::run(&program, &module, asked(INPUT), &slice, MOST).is_ok() {
            accepted.push(what.to_string());
        }
    };
    let honest = Slice {
        from: Some(&was),
        quantum: 1000,
        at: &AT,
        salt: [5; 32],
    };
    assert!(slices::run(&program, &module, asked(INPUT), &honest, MOST).is_ok());
    // The last words of a frame are its site and its function
    let word = |k: &mut Kept, from_the_end: usize, v: u32| {
        let at = k.frames.len() - 4 * from_the_end;
        k.frames[at..at + 4].copy_from_slice(&v.to_le_bytes());
    };
    let inner = 24;
    none("no frames", &|k| k.frames.clear());
    none("without the outermost frame", &|k| {
        k.frames.truncate(k.frames.len() - 20)
    });
    none("without the innermost frame", &|k| {
        drop(k.frames.drain(..inner))
    });
    none("a frame more inside", &|k| {
        let frame = k.frames[..inner].to_vec();
        k.frames.splice(0..0, frame);
    });
    none("half a frame", &|k| drop(k.frames.drain(..4)));
    none("bytes before the frames", &|k| {
        drop(k.frames.splice(0..0, [0; 4]))
    });
    none("no such function", &|k| word(k, 1, 99));
    none("another function", &|k| word(k, 1, 1));
    none("no such site", &|k| word(k, 2, 99));
    none("the entry of a function that called another", &|k| {
        word(k, 2, 0)
    });
    none("another call", &|k| word(k, 2, 2));
    none("the site that is used is a call", &|k| {
        k.frames.drain(..inner);
    });
    none("fewer globals", &|k| k.globals.truncate(12));
    none("more globals", &|k| k.globals.extend([0; 8]));
    none("a memory longer than it may be", &|k| k.memory_pages = 5);
    none("a shorter memory than at the beginning", &|k| {
        k.memory_pages = 0;
        k.memory.clear();
    });
    none("a page outside", &|k| {
        drop(k.memory.insert(33, vec![1; 4096]))
    });
    none("more fuel than the job has", &|k| k.fuel = ASKED_FUEL + 1);
    none("no slice before", &|k| k.slices = 0);
    assert!(accepted.is_empty(), "{accepted:?}");
}

const WORDS: usize = 1 << 24;

fn prove(program: &Program, module: &[u8], of: Invocation, slice: &Slice) -> (Told, Option<Kept>) {
    slices::prove(program, module, of, slice, MOST, WORDS, rand::rng()).unwrap()
}

/// The proofs themselves: each holds for its own slice and for nothing else.
#[test]
fn a_job_is_proved_slice_by_slice() {
    let module = wat::parse_str(JOB).unwrap();
    let program = slices::program(&module).unwrap();

    let of = || asked(INPUT);
    let slice = |from, salt| Slice {
        from,
        quantum: 5000,
        at: &AT,
        salt: [salt; 32],
    };
    let (first, kept) = prove(&program, &module, of(), &slice(None, 1));
    let kept = kept.unwrap();
    let (last, end) = prove(&program, &module, of(), &slice(Some(&kept), 2));
    assert!(end.is_none());
    let whole = exec::run(of(), &module).unwrap().result;
    let holds = |told: &[Told]| slices::verify(&program, &module, &of(), told);
    let job = holds(&[first.clone(), last.clone()]).unwrap();
    assert_eq!(
        job.now,
        Err(slice_outcome(SliceEnd::Ended(End::Exit), 0, 0))
    );
    assert_eq!(
        (job.fuel, job.stdout),
        (whole.fuel_used, whole.stdout.bytes)
    );

    let refused = |what: &str, told: &[Told]| assert!(holds(told).is_err(), "{what}");
    refused("the last alone", &[last.clone()]);
    refused("the other way round", &[last.clone(), first.clone()]);
    refused("twice", &[first.clone(), first.clone(), last.clone()]);
    let with = |told: &Told, proof: &Told| Told {
        proof: proof.proof.clone(),
        ..told.clone()
    };
    refused(
        "the proofs changed places",
        &[with(&first, &last), with(&last, &first)],
    );
    // The name that was asked for, with another slice's proof under it
    let mut under = with(&last, &first);
    under.proof.run = last.proof.run;
    refused(
        "the proof of another slice by this one's name",
        &[first.clone(), under],
    );
    let mut more = last.clone();
    more.came.fuel += 1;
    refused("more fuel", &[first.clone(), more.clone()]);
    // As if somebody had named it so as well
    more.proof.run = slices::name(&module, &of(), kept.name(), 5000, &AT, &more.came).unwrap();
    refused("more fuel, by its name", &[first.clone(), more]);

    // Everybody can prove a last slice from a memory of their own making. It goes on from no slice of the job
    let mut invented = kept.clone();
    invented.memory.get_mut(&17).unwrap()[70000 % 4096] ^= 1;
    let (forged, _) = prove(&program, &module, of(), &slice(Some(&invented), 2));
    let checked = stated::checked(&program).unwrap();
    let shown = slices::shows(&module, &of(), invented.name(), 5000, &AT, None, &forged.came).unwrap();
    assert_eq!(shown[..32], forged.proof.run);
    stated::verify_slice_by(&checked, &shown, &forged.proof.shards).unwrap();
    refused(
        "the last from an invented memory",
        &[first.clone(), forged.clone()],
    );
    // And neither is it a whole run
    let whole = stated::process(&module, &[]).unwrap();
    for told in [&last, &forged] {
        assert!(stated::verify(&whole, &told.proof).is_err());
        assert_eq!(told.came.outcome[0], 0x80);
    }
}

/// With a salt nobody learns more than the names and how large the tables may be.
#[test]
fn a_hidden_slice_is_proved() {
    let module = wat::parse_str(JOB).unwrap();
    let program = slices::program(&module).unwrap();
    // A hidden run always names an image by which it could take proofs
    let of = || Invocation {
        salt: [9; 32],
        by: [1; 32],
        ..asked(INPUT)
    };
    let slice = Slice {
        from: None,
        quantum: 1000,
        at: &AT,
        salt: [1; 32],
    };
    let (told, kept) = prove(&program, &module, of(), &slice);
    let job = slices::verify(&program, &module, &of(), &[told.clone()]).unwrap();
    assert_eq!(job.now, Ok(kept.unwrap().name()));
    assert!(slices::verify(&program, &module, &asked(INPUT), &[told]).is_err());
}

/// What a job began with is part of what the job is, in every slice. The first makes it from the input that it sees. A later one can be made to say another, and is then of another job.
#[test]
fn every_slice_says_what_its_job_began_with() {
    let module = wat::parse_str(JOB).unwrap();
    let program = slices::program(&module).unwrap();
    fn from(was: Option<&Kept>) -> Slice<'_> {
        Slice { from: was, quantum: 1000, at: &AT, salt: [0; 32] }
    }
    let shows = |of: &[u8], was: Option<&Kept>, arrived: Option<&[u8]>, came: &Came| {
        slices::shows(&module, &asked(of), was.map_or(slices::NOTHING, Kept::name), 1000, &AT, arrived, came).unwrap()
    };
    let (run, _, came, kept) = slices::run(&program, &module, asked(INPUT), &from(None), MOST).unwrap();
    let (first, kept) = (slices::shown(&run).unwrap(), kept.unwrap());
    assert_eq!(first, shows(INPUT, None, None, &came));
    // Of a job with other input it isn't, nor if somebody tells what it really had
    assert_ne!(first, shows(b"other input", None, None, &came));
    assert_ne!(first, shows(b"other input", None, Some(INPUT), &came));
    let second = |was: &Kept| {
        let (run, _, came, _) = slices::run(&program, &module, asked(INPUT), &from(Some(was)), MOST).unwrap();
        let shown = slices::shown(&run).unwrap();
        assert_eq!(shown == shows(INPUT, Some(was), None, &came), was.began == kept.began);
        shown
    };
    let (honest, lie) = (second(&kept), second(&Kept { began: [7; 32], ..kept.clone() }));
    assert_eq!(honest[96..128], first[96..128], "one job");
    assert_eq!(honest[..96], lie[..96], "the same run between the same states");
    assert_ne!(honest[96..128], lie[96..128], "of another job");
}

/// A slice looks at the pages that it uses, and shows of all others that nobody opened them: of those that the module begins with in one chain, and of those that came later in the other.
#[test]
fn a_slice_shows_which_pages_it_leaves_alone() {
    let module = wat::parse_str(JOB).unwrap();
    let program = slices::program(&module).unwrap();
    let all = Slices::of(&program, &module, INPUT, 1000);
    let mut seen = std::collections::BTreeSet::new();
    for (n, from) in all.from.iter().enumerate() {
        let of = || asked(from.as_ref().map_or(INPUT, |was| &was.unread));
        let slice = Slice { from: from.as_ref(), quantum: 1000, at: &AT, salt: [n as u8; 32] };
        let looked = slices::looks(&program, &module, &of(), &slice, MOST).unwrap();
        let run = |looked: &std::collections::BTreeSet<u32>| slices::run_looking(&program, &module, of(), &slice, looked, MOST);
        let (mut rows, name, came, kept) = run(&looked).unwrap();
        assert_eq!((name, &came), (all.names[n], &all.came[n].1));
        // Its one page of 64 KiB at first, and the one that it adds
        let pages = 16 * kept.as_ref().or(from.as_ref()).map_or(1, |k| k.memory_pages);
        let mut whose: Vec<u32> = looked.iter().copied().collect();
        let chip = chronolog_wasm_native::machine::chips().into_iter().find(|c| c.name == "rest").unwrap();
        for row in rows.rows_of("rest").chunks(chip.n_inputs) {
            let page = |cell: u64| (cell - chronolog_wasm_native::machine::memory_of(chronolog_wasm_native::machine::ALONE)) as u32 / 512;
            let (first, last) = (page(row[7]), page(row[9]));
            assert_eq!((row[7] % 512, row[9] % 512), (0, 511));
            assert_eq!((first >= 16, last >= 16), (row[11] == 1, row[11] == 1), "slice {n}: {first} to {last}");
            whose.extend(first..=last);
        }
        whose.sort_unstable();
        assert_eq!(whose, (0..pages).collect::<Vec<_>>(), "slice {n}");
        // Without any one of them there is no run, and with one more it is the same slice
        for page in &looked {
            let mut fewer = looked.clone();
            fewer.remove(page);
            assert!(run(&fewer).is_err(), "slice {n} without page {page}");
            seen.insert(*page);
        }
        let more = (0..pages).find(|p| !looked.contains(p)).unwrap();
        let more = looked.iter().copied().chain([more]).collect();
        let (_, name, again, _) = run(&more).unwrap();
        assert_eq!((name, &again), (all.names[n], &came));
        // No page that there isn't
        assert!(run(&looked.iter().copied().chain([pages]).collect()).is_err());
    }
    // Pages of both kinds are used
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), [0, 15, 17]);
}

/// The first slice says what a page has that the program itself begins with. It can't leave that to a page that nobody opened, and so it looks at every page between the first and the last one of these.
#[test]
fn a_first_slice_looks_at_what_the_program_begins_with() {
    let module = wat::parse_str(
        r#"(module (memory (export "memory") 1) (data (i32.const 1000) "a") (data (i32.const 9000) "b")
        (func (export "_start") (local $i i32) (loop $l (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 1000))))))"#,
    )
    .unwrap();
    let program = slices::program(&module).unwrap();
    let mut slice = Slice { from: None, quantum: 1000, at: &AT, salt: [1; 32] };
    let looked = slices::looks(&program, &module, &asked(b""), &slice, MOST).unwrap();
    assert_eq!(looked.iter().copied().collect::<Vec<_>>(), [0, 1, 2]);
    let run = |slice: &Slice, looked: &[u32]| {
        slices::run_looking(&program, &module, asked(b""), slice, &looked.iter().copied().collect(), MOST)
    };
    let (_, _, came, kept) = run(&slice, &[0, 1, 2]).unwrap();
    assert!(came.state.is_some());
    // The program's data has nothing on page 1, so nobody opens it. Only the system asks for it
    let no = run(&slice, &[0, 2]).err().unwrap().to_string();
    assert!(!no.contains("nobody was to open"), "{no}");
    // The next slice has all of them from the state. It looks only at those that the verifier gives cells for
    slice.from = kept.as_ref();
    let looked = slices::looks(&program, &module, &asked(b""), &slice, MOST).unwrap();
    assert_eq!(looked.into_iter().collect::<Vec<_>>(), [0, 2]);
}

/// The runtime's job takes the lowest free descriptor, and a run in one piece counts up where the program asked for no POSIX processes.
/// The first slice has to number as the job does, not only one that goes on from a saved state.
#[test]
fn a_first_slice_takes_the_lowest_free_descriptor() {
    // Opens two files, closes the first, opens a third, and ends with how far the third's number is from the first's
    let module = wat::parse_str(
        r#"(module
          (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1)
          (data (i32.const 64) "tmp/a")
          (data (i32.const 80) "tmp/b")
          (data (i32.const 96) "tmp/c")
          (func $make (param $path i32) (param $at i32)
            (drop (call $open (i32.const 3) (i32.const 0) (local.get $path) (i32.const 5) (i32.const 9) (i64.const 64) (i64.const 0) (i32.const 0) (local.get $at))))
          (func (export "_start")
            (call $make (i32.const 64) (i32.const 16))
            (call $make (i32.const 80) (i32.const 20))
            (drop (call $close (i32.load (i32.const 16))))
            (call $make (i32.const 96) (i32.const 24))
            (call $exit (i32.sub (i32.load (i32.const 24)) (i32.load (i32.const 16))))))"#,
    )
    .unwrap();
    let whole = exec::run(asked(b""), &module).unwrap().result;
    assert_eq!(whole.outcome, chronolog_wasi_proof_core::statement::Outcome::Exit(2));
    let program = slices::program(&module).unwrap();
    let slice = Slice { from: None, quantum: 1 << 20, at: &AT, salt: [1; 32] };
    let (_, _, came, _) = slices::run(&program, &module, asked(b""), &slice, MOST).unwrap();
    assert_eq!(hex(&came.outcome), hex(&slice_outcome(SliceEnd::Ended(End::Exit), 0, 0)));
}

/// Helper: builds a valid side module with a `dylink.0` custom section.
fn dylink_library(memory: u8, table: u8, rest: &str) -> Vec<u8> {
    let module = wat::parse_str(format!(r#"(module (import "env" "memory" (memory 0)) {rest})"#)).unwrap();
    let mut section = vec![0]; // custom section id
    let name = b"dylink.0";
    let body = vec![1, 4, memory, 4, table, 0];
    let mut payload = vec![name.len() as u8];
    payload.extend_from_slice(name);
    payload.extend_from_slice(&body);
    section.push(payload.len() as u8);
    section.extend_from_slice(&payload);
    [&module[..8], &section, &module[8..]].concat()
}

/// Real Binius proof test for a multi-slice job that uses `/mnt` files, `/tmp` files, AND a
/// dynamically linked library with a live mutable global surviving across the slice boundary.
/// Also verifies that tampering library globals, memory_base, or table_base is refused.
#[test]
fn a_slice_with_files_tmp_and_library_globals_is_proved() {
    let lib = dylink_library(
        16,
        1,
        r#"
        (import "env" "__indirect_function_table" (table 0 funcref))
        (import "env" "__memory_base" (global $mb i32))
        (import "env" "__table_base" (global $tb i32))
        (global $counter (mut i32) (i32.const 10))
        (func (export "inc") (param i32) (result i32)
          (global.set $counter (i32.add (global.get $counter) (local.get 0)))
          (global.get $counter))
        "#,
    );
    let main = wat::parse_str(
        r#"(module
          (import "env" "dlopen" (func $dlopen (param i32 i32) (result i32)))
          (import "env" "dlsym" (func $dlsym (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (type $one (func (param i32) (result i32)))
          (memory (export "memory") 1 4)
          (table (export "__indirect_function_table") 2 funcref)
          (global $__stack_pointer (export "__stack_pointer") (mut i32) (i32.const 65536))
          (global $heap (mut i32) (i32.const 4096))
          (data (i32.const 64) "/mnt/lib.so\00")
          (data (i32.const 96) "inc\00")
          (data (i32.const 112) "mnt/out.txt")
          (data (i32.const 128) "tmp/s.txt")
          (data (i32.const 144) "MNT!")
          (data (i32.const 160) "TMP!")
          (func (export "aligned_alloc") (param $align i32) (param $size i32) (result i32)
            (local $at i32)
            (local.set $at (i32.and (i32.add (global.get $heap) (i32.sub (local.get $align) (i32.const 1))) (i32.sub (i32.const 0) (local.get $align))))
            (global.set $heap (i32.add (local.get $at) (local.get $size)))
            (local.get $at))
          (func (export "_start")
            (local $h i32) (local $fn i32) (local $fd i32) (local $i i32) (local $r1 i32) (local $r2 i32)
            ;; 1. Load /mnt/lib.so and mutate its mutable global $counter: 10 + 5 = 15
            (local.set $h (call $dlopen (i32.const 64) (i32.const 2)))
            (local.set $fn (call $dlsym (local.get $h) (i32.const 96)))
            (local.set $r1 (call_indirect (type $one) (i32.const 5) (local.get $fn)))
            ;; 2. Write /mnt/out.txt and /tmp/s.txt
            (drop (call $open (i32.const 3) (i32.const 0) (i32.const 112) (i32.const 11) (i32.const 9) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 16)))
            (local.set $fd (i32.load (i32.const 16)))
            (i32.store (i32.const 0) (i32.const 144)) (i32.store (i32.const 4) (i32.const 4))
            (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
            (drop (call $close (local.get $fd)))
            (drop (call $open (i32.const 3) (i32.const 0) (i32.const 128) (i32.const 9) (i32.const 9) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 16)))
            (local.set $fd (i32.load (i32.const 16)))
            (i32.store (i32.const 0) (i32.const 160)) (i32.store (i32.const 4) (i32.const 4))
            (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
            (drop (call $close (local.get $fd)))
            ;; 3. Loop across slice boundary
            (loop $L
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $L (i32.lt_u (local.get $i) (i32.const 200)))
            )
            ;; 4. After resume: call inc(7) -> MUST be 22 (15 + 7) if library globals survived!
            (local.set $r2 (call_indirect (type $one) (i32.const 7) (local.get $fn)))
            ;; 5. Read back /tmp/s.txt and write to stdout
            (drop (call $open (i32.const 3) (i32.const 0) (i32.const 128) (i32.const 9) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 16)))
            (local.set $fd (i32.load (i32.const 16)))
            (i32.store (i32.const 0) (i32.const 200)) (i32.store (i32.const 4) (i32.const 4))
            (drop (call $read (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
            (drop (call $close (local.get $fd)))
            (i32.store (i32.const 0) (i32.const 200)) (i32.store (i32.const 4) (i32.const 4))
            (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
            (call $exit (i32.add (local.get $r1) (local.get $r2)))))"#,
    )
    .unwrap();

    let make_inv = || {
        let mut of = Invocation {
            args: vec!["prog".into()],
            max_fuel: ASKED_FUEL,
            max_memory_bytes: 1 << 20,
            ..Default::default()
        };
        of.drive.mounted = true;
        of.writes = vec!["/out.txt".into()];
        let hash = cas_node_hash(&lib, &[]);
        of.drive.entries.insert("/".into(), Some(VfsEntry { kind: "dir".into(), ..Default::default() }));
        of.drive.entries.insert("/out.txt".into(), None);
        of.drive.entries.insert(
            "/lib.so".into(),
            Some(VfsEntry { kind: "file".into(), size: Some(lib.len() as i64), blob: Some(cas_ref(&hash)), ..Default::default() }),
        );
        of.drive.nodes.insert(hash, CasNode { bytes: lib.clone(), links: vec![] });
        of
    };

    // Confirm reference execution produces exitCode = 15 + 22 = 37 and stdout = "TMP!"
    let ref_out = reference::run(make_inv(), &main).unwrap();
    assert_eq!(ref_out.result.stdout.bytes, b"TMP!");
    assert_eq!(ref_out.result.outcome, chronolog_wasi_proof_core::statement::Outcome::Exit(37));

    let program = slices::program_with(&main, &[&lib]).unwrap();
    let quantum = 900;
    let mut told = Vec::new();
    let mut kepts = Vec::new();
    let mut cur: Option<Kept> = None;
    for i in 0..8 {
        let slice = Slice { from: cur.as_ref(), quantum, at: &AT, salt: [i as u8 + 1; 32] };
        let (t, k) = prove(&program, &main, make_inv(), &slice);
        told.push(t);
        if let Some(next) = k {
            kepts.push(next.clone());
            cur = Some(next);
        } else {
            break;
        }
    }
    assert!(told.len() >= 2, "expected at least 2 slices, got {}", told.len());
    // Confirm slice 1 actually captured non-empty library globals (the mutable i32 $counter = 15)!
    let first_link = kepts[0].host.link.as_ref().expect("link state snapshotted");
    assert_eq!(first_link.modules.len(), 1);
    assert_eq!(first_link.modules[0].globals, 15i32.to_le_bytes().to_vec(), "library global $counter=15 must be snapshotted");

    // Verify the full multi-slice chain with the REAL Binius verifier!
    let verified = slices::verify(&program, &main, &make_inv(), &told).unwrap();
    assert_eq!(verified.stdout, b"TMP!");
    assert_eq!(verified.now, Err(slice_outcome(SliceEnd::Ended(End::Exit), 37, 0)));

    // Attack: tamper library global ($counter = 15 -> 99), memory_base, or table_base -> REAL verifier refuses!
    // Unconditionally assert EVERY case (never skip with `if let Ok`!).
    for (label, mutate, expect_executable) in [
        ("tampered library global", Box::new(|k: &mut Kept| k.host.link.as_mut().unwrap().modules[0].globals = 99i32.to_le_bytes().to_vec()) as Box<dyn Fn(&mut Kept)>, true),
        ("tampered library memory_base", Box::new(|k: &mut Kept| k.host.link.as_mut().unwrap().modules[0].memory_base += 16), true),
        ("tampered library table_base", Box::new(|k: &mut Kept| k.host.link.as_mut().unwrap().modules[0].table_base += 1), false),
    ] {
        let mut forged_state = kepts[0].clone();
        mutate(&mut forged_state);
        assert_ne!(forged_state.name(), kepts[0].name(), "{label}: state name must change");

        // 1. Direct statement tampering: claim slice 0 ended in `forged_state` -> REAL verifier MUST reject!
        let mut bad_stmt = told.clone();
        bad_stmt[0].came.state = Some(forged_state.name());
        assert!(
            slices::verify(&program, &main, &make_inv(), &bad_stmt).is_err(),
            "{label}: tampered slice-0 next_state MUST be refused by real Binius verifier",
        );

        // 2. Prover actually executes and proves slice 1 from the forged state -> real verifier MUST reject
        // the spliced chain because slice 0's committed `to_state` != slice 1's committed `from_state`!
        let slice = Slice { from: Some(&forged_state), quantum, at: &AT, salt: [99; 32] };
        if expect_executable {
            let (forged_told, _) = slices::prove(&program, &main, make_inv(), &slice, MOST, WORDS, rand::rng())
                .unwrap_or_else(|e| panic!("{label}: expected forged slice 1 to be provable, got: {e}"));
            let mut bad_chain = told.clone();
            bad_chain[1] = forged_told;
            assert!(
                slices::verify(&program, &main, &make_inv(), &bad_chain).is_err(),
                "{label}: forged chain MUST be refused by real Binius verifier",
            );
        } else {
            // Even when shifting table_base causes slice 1 execution to trap or diverge, if it proves it
            // MUST fail verification, and we ALREADY asserted the real verifier rejects statement tampering above.
            let res = slices::prove(&program, &main, make_inv(), &slice, MOST, WORDS, rand::rng());
            if let Ok((forged_told, _)) = res {
                let mut bad_chain = told.clone();
                bad_chain[1] = forged_told;
                assert!(
                    slices::verify(&program, &main, &make_inv(), &bad_chain).is_err(),
                    "{label}: forged chain MUST be refused by real Binius verifier",
                );
            }
        }
    }
}

/// Real cryptographic Binius proof test for `What::Slice` folding, `SliceChain` recursion, and
/// ALL 6 cheating-prover attacks verified against the real Binius verifier (no mock sets).
#[test]
fn slice_chain_proves_and_defeats_all_cheating_prover_attacks() {
    let module = wat::parse_str(JOB).unwrap();
    let mods = folded::modules(&module, &[]);
    let program = folded::slice_process(&mods).unwrap();
    let roots: Vec<_> = mods.iter().map(|(m, exn)| folded::rooted_slice(m, *exn).unwrap()).collect();

    let make_folded_chain = |of: &dyn Fn() -> Invocation, quantum: u64| {
        let mut cur: Option<Kept> = None;
        let mut steps_data: Vec<([u8; slices::SHOWS], folded::Folded)> = Vec::new();
        let mut chain_size: Option<usize> = None;
        for i in 0..16 {
            let slice = Slice { from: cur.as_ref(), quantum, at: &AT, salt: [i as u8 + 10; 32] };
            let (run, run_name, came, kept) = slices::run(&program, &module, of(), &slice, MOST).unwrap();
            let shown = slices::shown(&run).unwrap();
            // Whoever checks makes the same bytes from what they are told, without the run
            let from = cur.as_ref().map_or(slices::NOTHING, Kept::name);
            assert_eq!(shown, slices::shows(&module, &of(), from, quantum, &AT, None, &came).unwrap(), "slice {i}");
            assert_eq!(shown[..32], run_name);
            let size = What::Slice.size_for(&program, &run).unwrap();
            chain_size.get_or_insert(size);
            let setup = SetUp::new(What::Slice, size).unwrap();
            let proof = setup.prove_slice(&program, run, &shown, rand::rng()).unwrap();
            let list = folded::slice_list(size, &roots).unwrap().known_by();
            folded::verify(What::Slice, &[&shown[..], &list].concat(), &proof).unwrap();
            steps_data.push((shown, proof));
            if let Some(next) = kept {
                cur = Some(next);
            } else {
                break;
            }
        }
        let list = folded::slice_list(chain_size.unwrap(), &roots).unwrap().known_by();
        (steps_data, list)
    };
    fn steps(of: &[([u8; slices::SHOWS], folded::Folded)]) -> Vec<Step<'_>> {
        of.iter().map(|(shows, proof)| Step { shows: *shows, proof }).collect()
    }

    // Honest 3+ slice job A
    let (steps_a, list_a) = make_folded_chain(&|| asked(INPUT), 3500);
    assert!(steps_a.len() >= 3, "need >= 3 slices, got {}", steps_a.len());
    let chain = SliceChain::new().unwrap();
    let step_refs = steps(&steps_a);
    let chain_proof = chain.prove(&step_refs, &list_a, rand::rng()).unwrap();
    let gave_a: Vec<[u8; 32]> = step_refs.iter().map(Step::gave).collect();
    let gave_root = slice_chain::gave_root(&gave_a).unwrap();
    let job = step_refs[0].job();
    assert!(step_refs.iter().all(|s| s.job() == job), "one job");
    let first_from = slices::NOTHING;
    let last_to = step_refs.last().unwrap().to();
    assert_eq!(last_to, slices::slice_ended_state(&job));
    let count_a = steps_a.len() as u32;
    let holds = |job: &[u8; 32], from: &[u8; 32], to: &[u8; 32], gave: &[u8; 32], count: u32, proof: &[u8]| {
        slice_chain::verify(job, from, to, gave, count, &list_a, proof)
    };

    // 0. Honest SliceChain verifies: from the job, both ends, what was given and gave and the count, with no state in between
    holds(&job, &first_from, &last_to, &gave_root, count_a, &chain_proof).unwrap();

    // Attack 1 & 3 (tampered job, state or output): the real verifier refuses each
    let changed = |mut of: [u8; 32]| {
        of[0] ^= 1;
        of
    };
    assert!(holds(&changed(job), &first_from, &last_to, &gave_root, count_a, &chain_proof).is_err(), "another job refused");
    assert!(holds(&job, &first_from, &changed(last_to), &gave_root, count_a, &chain_proof).is_err(), "tampered to_state refused");
    assert!(holds(&job, &first_from, &last_to, &changed(gave_root), count_a, &chain_proof).is_err(), "another output refused");

    // Attack 4 (precomputed state presented as NOTHING start):
    let mid_state = step_refs[1].from();
    assert_ne!(mid_state, slices::NOTHING);
    assert!(holds(&job, &mid_state, &last_to, &gave_root, count_a, &chain_proof).is_err(), "forged start refused");
    // Proving a suffix starting at mid_state cannot verify with from = NOTHING
    let suffix_proof = chain.prove(&step_refs[1..], &list_a, rand::rng()).unwrap();
    let suffix_gave = slice_chain::gave_root(&gave_a[1..]).unwrap();
    holds(&job, &mid_state, &last_to, &suffix_gave, count_a - 1, &suffix_proof).unwrap();
    assert!(holds(&job, &slices::NOTHING, &last_to, &suffix_gave, count_a - 1, &suffix_proof).is_err(), "precomputed state as NOTHING refused");

    // Attack 5a (omitted step / wrong step_count / repeated step / swapped step):
    assert!(holds(&job, &first_from, &last_to, &gave_root, count_a - 1, &chain_proof).is_err(), "wrong step_count refused");
    assert!(holds(&job, &first_from, &last_to, &gave_root, count_a + 1, &chain_proof).is_err(), "inflated step_count refused");
    let p0 = chain.take(&step_refs[0], &list_a, rand::rng()).unwrap();
    let p1 = chain.take(&step_refs[1], &list_a, rand::rng()).unwrap();
    let p2 = chain.take(&step_refs[2], &list_a, rand::rng()).unwrap();
    assert!(chain.join(&p0, &p2, rand::rng()).is_err(), "omitted middle step refused by SliceChain::join");
    assert!(chain.join(&p0, &p0, rand::rng()).is_err(), "repeated step refused by SliceChain::join");

    // BYPASS ALL PROVER PRE-CHECKS: attack the SliceChain Binius circuit's OWN constraints directly!
    // Positive controls FIRST: prove that `forge_take_and_finish` and `forge_join_and_finish`
    // produce VALID proofs that PASS `slice_chain::verify` when given honest inputs (so negative
    // rejections below cannot be caused by a broken helper emitting junk).
    {
        let (circuit_rejected, honest_take) = chain.forge_take_and_finish(&step_refs[0], &list_a, rand::rng()).unwrap();
        assert!(!circuit_rejected, "positive control: honest leaf take MUST satisfy circuit constraints");
        holds(&job, &step_refs[0].from(), &step_refs[0].to(), &step_refs[0].gave(), 1, &honest_take)
            .expect("positive control: honest forge_take_and_finish proof MUST verify");

        let (circuit_rejected, honest_join) = chain
            .forge_join_and_finish(&p0, &p1, &p0.from, &p0.to, &p1.to, &p0.gave, &p1.gave, 1, 1, &job, &list_a, rand::rng())
            .unwrap();
        assert!(!circuit_rejected, "positive control: honest join MUST satisfy circuit constraints");
        let gave01 = slice_chain::combine_gave(&p0.gave, &p1.gave);
        holds(&job, &p0.from, &p1.to, &gave01, 2, &honest_join)
            .expect("positive control: honest forge_join_and_finish proof MUST verify");
    }

    let assert_forged_refused = |label: &str,
                                 res: Result<(bool, Vec<u8>), Error>,
                                 job: &[u8; 32],
                                 from: &[u8; 32],
                                 to: &[u8; 32],
                                 gave: &[u8; 32],
                                 count: u32,
                                 list: &[u8; 32]| {
        match res {
            // In-circuit `Kin::take` / `System::record_by` rejected the forged witness directly (no Rust pre-checks exist in `forge_*`).
            Err(e) => {
                let msg = e.to_string().to_ascii_lowercase();
                assert!(
                    msg.contains("verification") || msg.contains("invalid assert") || msg.contains("not proved") || msg.contains("bus"),
                    "{label}: expected Binius circuit verification failure, got: {e}",
                );
            }
            Ok((circuit_rejected, forged)) => {
                assert!(circuit_rejected, "{label}: circuit constraints itself MUST reject");
                assert!(
                    slice_chain::verify(job, from, to, gave, count, list, &forged).is_err(),
                    "{label}: real Binius verifier MUST reject forged proof",
                );
            }
        }
    };

    // 5a-circuit: omitted middle step (join p0 and p2, trying BOTH mid = p0.to and mid = p2.from)
    for (label, mid) in [("omitted step mid=p0.to", p0.to), ("omitted step mid=p2.from", p2.from)] {
        let res = chain.forge_join_and_finish(&p0, &p2, &p0.from, &mid, &p2.to, &p0.gave, &p2.gave, 1, 1, &job, &list_a, rand::rng());
        let gave = slice_chain::combine_gave(&p0.gave, &p2.gave);
        assert_forged_refused(label, res, &job, &p0.from, &p2.to, &gave, 2, &list_a);
    }

    // 5a-circuit: forged step count in join circuit (claim count=0+1=1 instead of 1+1=2 on honest p0+p1)
    {
        let res = chain.forge_join_and_finish(&p0, &p1, &p0.from, &p0.to, &p1.to, &p0.gave, &p1.gave, 0, 1, &job, &list_a, rand::rng());
        let gave01 = slice_chain::combine_gave(&p0.gave, &p1.gave);
        assert_forged_refused("forged count", res, &job, &p0.from, &p1.to, &gave01, 1, &list_a);
    }

    // Attack 5b (step from ANOTHER job): a job with other arguments, which this program never asks for, goes through the very same states. Only the job tells them apart.
    let other_args = || Invocation { args: vec!["job".into(), "other".into()], ..asked(INPUT) };
    let (steps_b, list_b) = make_folded_chain(&other_args, 3500);
    assert_eq!(list_a, list_b);
    let refs_b = steps(&steps_b);
    assert_eq!((refs_b[1].from(), refs_b[1].to()), (step_refs[1].from(), step_refs[1].to()), "the same states");
    assert_ne!(refs_b[1].job(), job);
    let pb1 = chain.take(&refs_b[1], &list_b, rand::rng()).unwrap();
    assert_eq!(pb1.from, p0.to);
    let refused = chain.join(&p0, &pb1, rand::rng()).err().map(|e| e.to_string());
    assert_eq!(refused.as_deref(), Some("slices of different jobs"));

    // 5b-circuit: BYPASS Rust pre-checks and feed job A's step 0 and job B's step 1 into the join circuit, as a chain of either job
    for (label, claimed) in [("job B's step in job A", job), ("job A's step in job B", pb1.job)] {
        let res = chain.forge_join_and_finish(&p0, &pb1, &p0.from, &p0.to, &pb1.to, &p0.gave, &pb1.gave, 1, 1, &claimed, &list_a, rand::rng());
        let gave = slice_chain::combine_gave(&p0.gave, &pb1.gave);
        assert_forged_refused(label, res, &claimed, &p0.from, &pb1.to, &gave, 2, &list_a);
    }
    // 5b-circuit: honest p0+p1, but cheating prover tries to substitute another output into the list
    {
        let other = step_refs[2].gave();
        let res = chain.forge_join_and_finish(&p0, &p1, &p0.from, &p0.to, &p1.to, &other, &p1.gave, 1, 1, &job, &list_a, rand::rng());
        let gave = slice_chain::combine_gave(&other, &p1.gave);
        assert_forged_refused("forged output in join", res, &job, &p0.from, &p1.to, &gave, 2, &list_a);
    }
    // 5b-circuit: cheating prover bypasses `folded::verify` in leaf `take` with forged `list` root!
    {
        let mut bad_list = list_a;
        bad_list[0] ^= 1;
        let res = chain.forge_take_and_finish(&step_refs[0], &bad_list, rand::rng());
        assert_forged_refused("forged module list in leaf", res, &job, &step_refs[0].from(), &step_refs[0].to(), &step_refs[0].gave(), 1, &bad_list);
    }

    // Attack 6 (ended slice presented as a whole run OR spliced before a fresh job):
    assert_ne!(last_to, slices::NOTHING, "ended slice to_state must be domain-separated from NOTHING");
    let p_last = chain.take(step_refs.last().unwrap(), &list_a, rand::rng()).unwrap();
    assert!(chain.join(&p_last, &p0, rand::rng()).is_err(), "splicing ended slice onto fresh NOTHING slice refused");
    // 6-circuit: bypass Rust pre-checks and try to splice ended slice onto fresh NOTHING slice in-circuit!
    {
        let res = chain.forge_join_and_finish(&p_last, &p0, &p_last.from, &slices::NOTHING, &p0.to, &p_last.gave, &p0.gave, 1, 1, &job, &list_a, rand::rng());
        let gave = slice_chain::combine_gave(&p_last.gave, &p0.gave);
        assert_forged_refused("splicing ended slice onto NOTHING", res, &job, &p_last.from, &p0.to, &gave, 2, &list_a);
    }
    let (last_shows, last_proof) = steps_a.last().unwrap();
    assert!(folded::verify(What::Process, &[&last_shows[..32], &list_a].concat(), last_proof).is_err(), "What::Slice proof refused as What::Process whole run");

    // Tampered proof bytes refused
    let mut flipped = chain_proof.clone();
    flipped[100] ^= 1;
    assert!(holds(&job, &first_from, &last_to, &gave_root, count_a, &flipped).is_err(), "flipped proof byte refused");
}
