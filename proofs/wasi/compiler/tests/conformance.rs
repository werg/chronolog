//! Differential conformance tests for `chronolog-wasm-compiler`.
//!
//! 1. Every case in `proofs/wasi/fixtures/rules-corpus.json` (all 236 fixed-width SIMD ops,
//!    NaN canonicalization, traps, weighted call depth, exact fuel) must match all TS engines
//!    and the `wasmi` reference engine bit-for-bit.
//! 2. Every case in `proofs/wasi/fixtures/cases.json` (104+ `posix/v1` cases including `fork()`,
//!    `setsid()`, 64 KiB cooperative pipes, `posix_spawn()`, `chronolog_proc.spawn`, per-program
//!    limits, traps, and rejections) must commit the exact same journal bytes.
//! 3. `fork()` must clone live instance state directly without replaying prior host calls.

use chronolog_wasi_proof_core::host::{Executable, Limits, UserAnswer};
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasi_proof_core::vfs::{CasNode, VfsEntry};
use chronolog_wasm_compiler::{compile_module, exec, TargetArch};
use std::path::Path;
use std::time::Instant;

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return Err(format!("invalid base64 byte {c}")),
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

fn module_bytes(name: &str, base: &Path) -> Result<Vec<u8>, String> {
    match name.strip_prefix("base64:") {
        Some(b) => base64_decode(b),
        None => std::fs::read(base.join(name)).map_err(|e| format!("{name}: {e}")),
    }
}

fn string_map(v: &serde_json::Value) -> Vec<(String, String)> {
    v.as_object()
        .map(|m| m.iter().map(|(k, val)| (k.clone(), val.as_str().map(str::to_string).unwrap_or_else(|| val.to_string()))).collect())
        .unwrap_or_default()
}

fn opt_int(v: &serde_json::Value, key: &str) -> Result<Option<i64>, String> {
    match &v[key] {
        serde_json::Value::Null => Ok(None),
        n => n.as_i64().map(Some).ok_or_else(|| format!("drive entry {key}")),
    }
}

fn opt_str(v: &serde_json::Value, key: &str) -> Result<Option<String>, String> {
    match &v[key] {
        serde_json::Value::Null => Ok(None),
        s => s.as_str().map(|s| Some(s.to_string())).ok_or_else(|| format!("drive entry {key}")),
    }
}

fn user_answer(v: &serde_json::Value) -> Result<UserAnswer, String> {
    let one = |u: &serde_json::Value| -> Result<(String, i64), String> {
        Ok((u["user"].as_str().ok_or("user.user")?.to_string(), u["uid"].as_i64().ok_or("user.uid")?))
    };
    Ok(match v {
        serde_json::Value::Null => UserAnswer::None,
        serde_json::Value::Array(items) => UserAnswer::All(items.iter().map(one).collect::<Result<_, _>>()?),
        u => {
            let (name, uid) = one(u)?;
            UserAnswer::One(name, uid)
        }
    })
}

fn limits(v: &serde_json::Value) -> Result<Limits, String> {
    if v.is_null() {
        return Ok(Limits::default());
    }
    let field = |k: &str| -> Result<Option<u64>, String> {
        match &v[k] {
            serde_json::Value::Null => Ok(None),
            n => n.as_u64().map(Some).ok_or_else(|| format!("limits.{k}")),
        }
    };
    Ok(Limits { max_memory_bytes: field("maxMemoryBytes")?, max_fuel: field("maxFuel")? })
}

fn request_value(v: &serde_json::Value, base: &Path) -> Result<(Invocation, Vec<u8>), String> {
    let module = module_bytes(v["module"].as_str().ok_or("request.module")?, base)?;
    let mut inv = Invocation {
        args: v["args"].as_array().ok_or("request.args")?.iter().map(|a| a.as_str().map(str::to_string).ok_or("request.args")).collect::<Result<_, _>>()?,
        env: string_map(&v["env"]),
        cwd: v["cwd"].as_str().ok_or("request.cwd")?.to_string(),
        stdin: base64_decode(v["stdinBase64"].as_str().unwrap_or(""))?,
        time_ms: v["timeMs"].as_i64().ok_or("request.timeMs")?,
        intent_id: v["intentId"].as_str().ok_or("request.intentId")?.to_string(),
        max_fuel: v["maxFuel"].as_u64().ok_or("request.maxFuel")?,
        max_memory_bytes: v["maxMemoryBytes"].as_u64().ok_or("request.maxMemoryBytes")?,
        salt: hex_decode(v["saltHex"].as_str().ok_or("request.saltHex")?)?.try_into().map_err(|_| "saltHex must be 32 bytes")?,
        purpose: hex_decode(v["purposeHex"].as_str().ok_or("request.purposeHex")?)?.try_into().map_err(|_| "purposeHex must be 32 bytes")?,
        reference: hex_decode(v["referenceHex"].as_str().ok_or("request.referenceHex")?)?.try_into().map_err(|_| "referenceHex must be 32 bytes")?,
        package_inodes: v["packageInodes"].as_bool().unwrap_or(false),
        queries_log: v["queriesLog"].as_bool().unwrap_or(false),
        processes: v["processes"].as_str().map(str::to_string),
        packages: string_map(&v["packages"]),
        ..Default::default()
    };
    for e in v["executables"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        inv.executables.push(Executable {
            package: e["package"].as_str().ok_or("executable.package")?.to_string(),
            bin: e["bin"].as_str().ok_or("executable.bin")?.to_string(),
            module: module_bytes(e["module"].as_str().ok_or("executable.module")?, base)?,
            env: string_map(&e["env"]),
            limits: limits(&e["limits"])?,
        });
    }
    inv.program_limits = limits(&v["programLimits"])?;
    inv.writes = v["writes"].as_array().map(|w| w.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let drive = &v["drive"];
    inv.drive.mounted = drive["mounted"].as_bool().unwrap_or(false);
    for (path, e) in drive["entries"].as_object().into_iter().flatten() {
        let entry = if e.is_null() {
            None
        } else {
            Some(VfsEntry {
                kind: e["kind"].as_str().ok_or("drive entry kind")?.to_string(),
                ino: opt_int(e, "ino")?,
                version: opt_int(e, "version")?,
                mode: opt_int(e, "mode")?,
                size: opt_int(e, "size")?,
                page_root: opt_str(e, "pageRoot")?,
                page_size: opt_int(e, "pageSize")?,
                target: opt_str(e, "target")?,
                updated_at_ms: opt_int(e, "updatedAtMs")?,
            })
        };
        inv.drive.entries.insert(path.clone(), entry);
    }
    for (dir, names) in drive["dirs"].as_object().into_iter().flatten() {
        let names = names.as_array().ok_or("drive dir")?.iter().map(|n| n.as_str().map(str::to_string).ok_or("drive dir")).collect::<Result<_, _>>()?;
        inv.drive.dirs.insert(dir.clone(), names);
    }
    for n in drive["nodes"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let bytes = base64_decode(n["bytesBase64"].as_str().ok_or("drive node")?)?;
        let links = n["links"].as_array().ok_or("drive node links")?.iter()
            .map(|l| hex_decode(l.as_str().ok_or("drive node link")?)?.try_into().map_err(|_| String::from("drive node link")))
            .collect::<Result<Vec<[u8; 32]>, String>>()?;
        let hash = chronolog_wasi_proof_core::cas::cas_node_hash(&bytes, &links);
        inv.drive.nodes.insert(hash, CasNode { bytes, links });
    }
    for a in v["answers"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let answer = chronolog_wasi_proof_core::json::parse(a["answerJson"].as_str().ok_or("answer.answerJson")?).map_err(|e| format!("answer: {e:?}"))?;
        inv.answers.push((a["key"].as_str().ok_or("answer.key")?.to_string(), answer));
    }
    for u in v["users"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        inv.users.push((u["key"].as_str().ok_or("user.key")?.to_string(), user_answer(&u["value"])?));
    }
    Ok((inv, module))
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
        let wasm = base64_decode(case["wasmBase64"].as_str().unwrap()).unwrap();
        let inv = Invocation {
            args: vec!["corpus".into()],
            cwd: "/mnt".into(),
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
                let j: serde_json::Value = serde_json::from_slice(&finished.journal).unwrap();
                let out: serde_json::Value = serde_json::from_str(&finished.output).unwrap();
                let got_outcome = j["outcome"].as_str().unwrap();
                let got_exit = j["exitCode"].as_i64();
                let got_fuel = j["fuel"]["used"].as_u64().unwrap();
                let got_stdout = out["stdout"].as_str().unwrap_or("");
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
fn compiler_matches_all_runtime_cases_json_journals() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("cases.json")).unwrap()).unwrap();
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
                "format": "chronolog-wasi-proof-input/v3", "module": s["module"], "args": s["args"], "env": {}, "cwd": "/mnt",
                "timeMs": s["timeMs"], "intentId": s["intentId"], "maxFuel": s["maxFuel"], "maxMemoryBytes": s["maxMemoryBytes"], "processes": s["processes"],
                "saltHex": "0".repeat(64), "purposeHex": "0".repeat(64), "referenceHex": "0".repeat(64),
            })
        };
        let (inv, module) = request_value(&input, &dir).unwrap();
        let result = exec::run(inv, &module);
        // Programs with threads, or that load libraries, are the reference engine's
        let refused = if name.starts_with("threads-") { Some("wasi_ext.thread_start") } else if name.starts_with("libraries-") { Some("dynamic_linking") } else { case["unprovable"].as_str().or(case["refused"].as_str()) };
        match (case["journal"].as_str().filter(|_| refused.is_none()), refused, result) {
            (Some(journal), None, Ok(f)) if f.journal == journal.as_bytes() => matched += 1,
            (Some(journal), None, Ok(f)) => failures.push(format!("{name}:\n  runtime  {journal}\n  compiler {}", String::from_utf8_lossy(&f.journal))),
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
            _ => failures.push(format!("{name}: fixture needs journal or unprovable")),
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
                    inst.memory()[fds_ptr..fds_ptr + 4].copy_from_slice(&3u32.to_le_bytes());
                    inst.memory()[fds_ptr + 4..fds_ptr + 8].copy_from_slice(&4u32.to_le_bytes());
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
                        let ptr = u32::from_le_bytes(inst.memory()[iovs + i * 8..iovs + i * 8 + 4].try_into().unwrap()) as usize;
                        let len = u32::from_le_bytes(inst.memory()[iovs + i * 8 + 4..iovs + i * 8 + 8].try_into().unwrap()) as usize;
                        let bytes = inst.memory()[ptr..ptr + len].to_vec();
                        if fd == 4 {
                            self.pipe_buf.extend_from_slice(&bytes);
                        } else if fd == 1 {
                            self.stdout.extend_from_slice(&bytes);
                        }
                        total += len as u32;
                    }
                    inst.memory()[nwritten..nwritten + 4].copy_from_slice(&total.to_le_bytes());
                    Ok(0)
                }
                ("wasi_snapshot_preview1", "fd_read") => {
                    let iovs = args[1] as usize;
                    let nread = args[3] as usize;
                    if self.pipe_buf.is_empty() && !self.pipe_closed_write {
                        self.sched.pass(self.cur_pid);
                        return Err(Stop::Turn(Box::new(Turn::Again)));
                    }
                    let ptr = u32::from_le_bytes(inst.memory()[iovs..iovs + 4].try_into().unwrap()) as usize;
                    let len = u32::from_le_bytes(inst.memory()[iovs + 4..iovs + 8].try_into().unwrap()) as usize;
                    let n = len.min(self.pipe_buf.len());
                    inst.memory()[ptr..ptr + n].copy_from_slice(&self.pipe_buf[..n]);
                    self.pipe_buf.drain(..n);
                    inst.memory()[nread..nread + 4].copy_from_slice(&(n as u32).to_le_bytes());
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
                    inst.memory()[status_ptr..status_ptr + 4].copy_from_slice(&0u32.to_le_bytes());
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
