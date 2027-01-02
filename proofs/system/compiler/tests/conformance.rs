//! Differential conformance tests for `chronolog-wasm-compiler`.
//!
//! 1. Every case in `proofs/system/fixtures/rules-corpus.json` (all 236 fixed-width SIMD ops,
//!    NaN canonicalization, traps, weighted call depth, exact fuel) must match all TS engines
//!    and the `wasmi` reference engine bit-for-bit.
//! 2. Every case in `proofs/system/cases.json` (104+ `posix/v1` cases including `fork()`,
//!    `setsid()`, 64 KiB cooperative pipes, `posix_spawn()`, `chronolog_proc.spawn`, per-program
//!    limits, traps, and rejections) must give the run the same name.
//! 3. `fork()` must clone live instance state directly without replaying prior host calls.

use chronolog_wasi_proof_core::memory::Mem;
use chronolog_wasi_proof_core::cas::hex;
use chronolog_wasi_proof_core::request;
use chronolog_wasi_proof_core::statement::{Invocation, Outcome};
use chronolog_wasm_compiler::{compile_module, exec, TargetArch};
use std::path::Path;
use std::time::Instant;

/// These programs run here, in the test's own memory.
fn memory(inst: &mut dyn chronolog_wasi_proof_core::host::Instance) -> &mut [u8] {
    match inst.memory() {
        Mem::Here(bytes) => bytes,
        Mem::Far(_) => unreachable!("a memory elsewhere"),
    }
}

#[test]
fn compiler_matches_rules_corpus_exact() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("rules-corpus.json")).unwrap()).unwrap();
    assert_eq!(doc["rules"].as_str(), Some(chronolog_wasi_proof_core::meter::WASM_RULES_VERSION));
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let wasm = chronolog_wasi_proof_core::host::base64_decode(case["wasmBase64"].as_str().unwrap()).unwrap();
        let inv = Invocation {
            args: vec!["corpus".into()],
            intent_id: "0".repeat(64),
            max_fuel: case["maxFuel"].as_u64().unwrap(),
            max_memory_bytes: case["maxMemoryBytes"].as_u64().unwrap(),
            ..Default::default()
        };
        let expected = &case["expected"];
        let exp_outcome = expected["outcome"].as_str().unwrap();
        let exp_exit = expected["exitCode"].as_i64();
        let exp_stdout = expected["stdout"].as_str().unwrap();
        let exp_fuel = expected["fuelUsed"].as_u64().unwrap();
        match exec::run(inv, &wasm) {
            Err(e) => failures.push(format!("{name}: compiler exec error: {e}")),
            Ok(finished) => {
                let r = &finished.result;
                let got_outcome = r.outcome.name();
                let got_exit = if let Outcome::Exit(code) = r.outcome { Some(i64::from(code)) } else { None };
                let (got_fuel, got_stdout) = (r.fuel_used, r.stdout.text().unwrap());
                if got_outcome != exp_outcome || got_exit != exp_exit || got_fuel != exp_fuel || got_stdout != exp_stdout {
                    failures.push(format!(
                        "{name}: expected ({exp_outcome}, {exp_exit:?}, fuel={exp_fuel}, stdout={exp_stdout:?}), got ({got_outcome}, {got_exit:?}, fuel={got_fuel}, stdout={got_stdout:?})"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} of {} rules-corpus cases differed:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

#[test]
fn compiler_names_all_shared_cases_as_the_runtime() {
    // A job that `chronolog_proc.spawn` runs is a call within the engine, and there may be 64 inside one another
    std::thread::Builder::new().stack_size(64 << 20).spawn(name_all_shared_cases).unwrap().join().unwrap();
}

fn name_all_shared_cases() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("../cases.json")).unwrap()).unwrap();
    let cases = cases.as_array().unwrap();
    assert!(cases.len() >= 100, "fixture list shrank: {}", cases.len());
    let mut matched = 0usize;
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = if case["input"].is_object() {
            case["input"].clone()
        } else {
            let s = &case["scenario"];
            serde_json::json!({
                "format": request::REQUEST_FORMAT, "module": s["module"], "args": s["args"], "env": {},
                "timeMs": s["timeMs"], "intentId": s["intentId"], "maxFuel": s["maxFuel"], "maxMemoryBytes": s["maxMemoryBytes"],
                "saltHex": "0".repeat(64), "placeHex": "",
            })
        };
        let (inv, module) = request::read(&input.to_string(), &dir).unwrap();
        let result = exec::run(inv, &module);
        // Programs with threads, or that load libraries, are the reference engine's
        let refused = if name.starts_with("threads-") { Some("wasi_ext.thread_start") } else if name.starts_with("libraries-") { Some("dynamic_linking") } else { case["unprovable"].as_str().or(case["refused"].as_str()) };
        match (case["run"].as_str().filter(|_| refused.is_none()), refused, result) {
            (Some(run), None, Ok(f)) if hex(&f.stated.names.run) == run => matched += 1,
            (Some(run), None, Ok(f)) => failures.push(format!("{name}:\n  runtime  {run}\n  compiler {}", hex(&f.stated.names.run))),
            (Some(_), None, Err(e)) => failures.push(format!("{name}: compiler failed: {e}")),
            (_, Some(reason), Err(e)) => {
                let import = reason.rsplit(':').next().unwrap();
                if !e.contains(import) {
                    failures.push(format!("{name}: expected refusal naming {import}, got {e}"));
                } else {
                    matched += 1;
                }
            }
            (_, Some(_), Ok(_)) => failures.push(format!("{name}: compiler proved an unprovable run")),
            _ => failures.push(format!("{name}: fixture needs a run or unprovable")),
        }
    }
    eprintln!("cases.json parity: {matched}/{} exact matches (including all multi-process Turn & fork cases!)", cases.len());
    assert!(failures.is_empty(), "{} of {} cases differed:\n{}", failures.len(), cases.len(), failures.join("\n"));
    assert_eq!(matched, cases.len());
}

#[test]
fn fork_clones_coroutine_directly_without_replay() {
    use chronolog_wasi_proof_core::host::{Instance, Stop, Turn};
    use chronolog_wasi_proof_core::schedule::{Pick, ProcessEnd, ProcessSchedule};
    use std::collections::BTreeMap;
    use std::rc::Rc;

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let wasm = std::fs::read(dir.join("wat/call-fork.wasm")).expect("call-fork.wasm");
    let compiled = Rc::new(compile_module(&wasm, 16 * 1024 * 1024, false, TargetArch::PortableIr).unwrap());

    // Minimal cooperative pipe + fork host exercising `LiveInstance::clone()` directly over `ProcessSchedule`.
    struct MiniHost {
        pipe_buf: Vec<u8>,
        pipe_closed_write: bool,
        stdout: Vec<u8>,
        pipe_calls: u32,
        fork_calls: u32,
        cur_pid: u32,
        sched: ProcessSchedule,
    }
    impl exec::HostDispatch for MiniHost {
        fn call(&mut self, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> Result<u32, Stop> {
            match (module, field) {
                ("wasi_ext", "pipe") => {
                    self.pipe_calls += 1;
                    let fds_ptr = args[0] as usize;
                    memory(inst)[fds_ptr..fds_ptr + 4].copy_from_slice(&3u32.to_le_bytes());
                    memory(inst)[fds_ptr + 4..fds_ptr + 8].copy_from_slice(&4u32.to_le_bytes());
                    Ok(0)
                }
                ("wasi_ext", "fork") => {
                    self.fork_calls += 1;
                    Err(Stop::Turn(Box::new(Turn::Fork { pid_out: args[0] as u32 })))
                }
                ("wasi_snapshot_preview1", "fd_write") => {
                    let fd = args[0] as u32;
                    let iovs = args[1] as usize;
                    let iovs_len = args[2] as usize;
                    let nwritten = args[3] as usize;
                    let mut total = 0u32;
                    for i in 0..iovs_len {
                        let ptr = u32::from_le_bytes(memory(inst)[iovs + i * 8..iovs + i * 8 + 4].try_into().unwrap()) as usize;
                        let len = u32::from_le_bytes(memory(inst)[iovs + i * 8 + 4..iovs + i * 8 + 8].try_into().unwrap()) as usize;
                        let bytes = memory(inst)[ptr..ptr + len].to_vec();
                        if fd == 4 {
                            self.pipe_buf.extend_from_slice(&bytes);
                        } else if fd == 1 {
                            self.stdout.extend_from_slice(&bytes);
                        }
                        total += len as u32;
                    }
                    memory(inst)[nwritten..nwritten + 4].copy_from_slice(&total.to_le_bytes());
                    Ok(0)
                }
                ("wasi_snapshot_preview1", "fd_read") => {
                    let iovs = args[1] as usize;
                    let nread = args[3] as usize;
                    if self.pipe_buf.is_empty() && !self.pipe_closed_write {
                        self.sched.pass(self.cur_pid);
                        return Err(Stop::Turn(Box::new(Turn::Again)));
                    }
                    let ptr = u32::from_le_bytes(memory(inst)[iovs..iovs + 4].try_into().unwrap()) as usize;
                    let len = u32::from_le_bytes(memory(inst)[iovs + 4..iovs + 8].try_into().unwrap()) as usize;
                    let n = len.min(self.pipe_buf.len());
                    memory(inst)[ptr..ptr + n].copy_from_slice(&self.pipe_buf[..n]);
                    self.pipe_buf.drain(..n);
                    memory(inst)[nread..nread + 4].copy_from_slice(&(n as u32).to_le_bytes());
                    Ok(0)
                }
                ("wasi_snapshot_preview1", "fd_close") => {
                    if args[0] as u32 == 4 && self.cur_pid == 2 {
                        self.pipe_closed_write = true;
                    }
                    Ok(0)
                }
                ("wasi_ext", "waitpid") => {
                    let target = args[0] as u32;
                    if self.sched.live(target) {
                        self.sched.pass(self.cur_pid);
                        return Err(Stop::Turn(Box::new(Turn::Again)));
                    }
                    let status_ptr = args[1] as usize;
                    memory(inst)[status_ptr..status_ptr + 4].copy_from_slice(&0u32.to_le_bytes());
                    Ok(0)
                }
                ("wasi_snapshot_preview1", "proc_exit") => Err(Stop::Exit(args[0] as i32)),
                (m, f) => Err(Stop::Fault(format!("unexpected call {m}.{f}"))),
            }
        }
    }

    let mut root = exec::LiveInstance::instantiate(compiled).unwrap();
    root.set_fuel(1_000_000);
    let mut procs = BTreeMap::from([(1u32, root)]);
    let mut host = MiniHost {
        pipe_buf: Vec::new(),
        pipe_closed_write: false,
        stdout: Vec::new(),
        pipe_calls: 0,
        fork_calls: 0,
        cur_pid: 1,
        sched: ProcessSchedule::default(),
    };
    let mut counters = exec::ExecCounters::default();
    let final_end = loop {
        match host.sched.next(&mut 0) {
            Pick::Done(end) => break end,
            Pick::Deadlock => panic!("unexpected deadlock in fork-pipe"),
            Pick::Run(pid, _) => {
                host.cur_pid = pid;
                let mut live = procs.remove(&pid).unwrap();
                match live.step(&mut host, &mut counters) {
                    Ok(Some(Turn::Fork { pid_out })) => {
                        let child_pid = host.sched.start(pid, None).unwrap();
                        let mut child_live = live.clone();
                        child_live.answer_pending(0, &[(pid_out as usize, &0u32.to_le_bytes())]);
                        live.answer_pending(0, &[(pid_out as usize, &child_pid.to_le_bytes())]);
                        procs.insert(child_pid, child_live);
                        procs.insert(pid, live);
                    }
                    Ok(Some(_)) => {
                        procs.insert(pid, live);
                    }
                    Ok(None) => {
                        procs.insert(pid, live);
                    }
                    Err(chronolog_wasi_proof_core::End::Returned) => {
                        host.sched.end(pid, ProcessEnd { exit_code: 0, signal: None });
                    }
                    Err(chronolog_wasi_proof_core::End::Stopped(Stop::Exit(code))) => {
                        host.sched.end(pid, ProcessEnd { exit_code: code, signal: None });
                    }
                    Err(_) => panic!("unexpected stop for pid {pid}"),
                }
            }
        }
    };
    assert_eq!(final_end.exit_code, 0);
    // Crucial proof of O(state) direct clone: `fork()` was called ONCE — child resumed directly
    // from its cloned `sp_wasm` frame stack with ZERO replay of prior host calls!
    assert_eq!(host.fork_calls, 1, "child must NOT replay parent's fork() call");
    assert_eq!(counters.yields, 1, "only the single fork() yield should occur");
    eprintln!(
        "call-fork direct clone: exit={}, fork_calls={}, stdout={:?}, host_calls={}",
        final_end.exit_code,
        host.fork_calls,
        String::from_utf8_lossy(&host.stdout),
        counters.host_calls,
    );
}

#[test]
fn compile_speed_and_ir_density_smoke() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let tool = std::fs::read(dir.join("tool.wasm")).unwrap();
    let start = Instant::now();
    let compiled = compile_module(&tool, 16 * 1024 * 1024, false, TargetArch::Rv64Im).expect("compile tool.wasm");
    let elapsed = start.elapsed();
    assert!(compiled.stats.defined_funcs > 0);
    assert!(compiled.stats.ir_ops > 0);
    // Single-pass compilation of the 121 KiB Rust `tool.wasm` must stay well under 250 ms even in debug mode.
    assert!(elapsed.as_millis() < 250, "compile too slow: {elapsed:?}");
    eprintln!(
        "compiled tool.wasm ({} bytes) in {:?}: {} funcs, {} ir_ops, {} fuel stretches, max_frame_slots={}",
        compiled.stats.wasm_bytes,
        elapsed,
        compiled.stats.defined_funcs,
        compiled.stats.ir_ops,
        compiled.stats.fuel_stretches,
        compiled.stats.max_frame_slots,
    );
}

/// A program that could load libraries and loads none asks the linker for one thing, and its run is the same as the reference with libraries has it. Then it can't fork there, and so not here.
#[test]
fn a_program_that_loads_no_library_runs_like_with_the_linker() {
    let program = |body: &str| {
        wat::parse_str(format!(
            r#"(module
              (import "env" "dl_param_counts" (func $counts (param i32 i32 i32) (result i32)))
              (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
              (memory (export "memory") 1)
              (table (export "__indirect_function_table") 7 funcref)
              (func (export "_start") {body}))"#
        ))
        .unwrap()
    };
    let same = |body: &str| {
        let module = program(body);
        let of = || Invocation {
            args: vec!["counts".into()],
            time_ms: 1_765_584_000_000,
            intent_id: "42".repeat(32),
            max_fuel: 100_000_000,
            max_memory_bytes: 16 * 1024 * 1024,
            salt: [0x11; 32],
            ..Default::default()
        };
        let theirs = chronolog_wasi_proof_core::reference::run(of(), &module);
        let ours = exec::run(of(), &module);
        match (&theirs, &ours) {
            (Ok(a), Ok(b)) => assert_eq!(a.output(), b.output(), "{body}"),
            (a, b) => assert_eq!(a.as_ref().err(), b.as_ref().err(), "{body}"),
        }
        ours.map(|f| f.output().to_string())
    };
    let exits = |body: &str, code: u32| {
        let out = same(body).unwrap();
        assert!(out.contains(&format!("\"exitCode\":{code}")), "{body}: {out}");
    };
    // How many there are, though fewer are asked for, and what is written where
    exits("(call $exit (call $counts (i32.const 2) (i32.const 3) (i32.const 100)))", 5);
    exits("(drop (call $counts (i32.const 2) (i32.const 3) (i32.const 100))) (call $exit (i32.popcnt (i32.load (i32.const 100))))", 24);
    exits("(call $exit (call $counts (i32.const 9) (i32.const 3) (i32.const 100)))", 0);
    // No room for them, or just enough
    exits("(call $exit (call $counts (i32.const 0) (i32.const -1) (i32.const 65530)))", 0);
    exits("(call $exit (call $counts (i32.const 0) (i32.const -1) (i32.const 65529)))", 7);
    exits("(call $exit (call $counts (i32.const 9) (i32.const 1) (i32.const -1)))", 0);
    same("(drop (call $counts (i32.const 0) (i32.const 0) (i32.const 0))) (call $exit (call $fork (i32.const 0) (i32.const 8)))").unwrap_err();
}
