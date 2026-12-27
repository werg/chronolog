//! Shared core of the `wasi-proc-v3` process proofs.
//!
//! - [`cas`]: Chronolog content addresses (blob DAG roots, CAS node hashes).
//! - [`meter`]: the deterministic metering rewriter every engine runs.
//! - [`host`]: the provable host imports (`posix/v1` profile) and the process tree.
//! - [`vfs`]: the file namespace over a witnessed drive.
//! - [`statement`]: the journal both guests commit and the TypeScript builder recomputes.
//! - `sources` (native only): the files the jet guest compiles, for the jet translator pin.
//!
//! The reference guest interprets metered modules with wasmi; the jet guest runs the same
//! metered modules translated ahead of time to RV32IM. Both drive the same [`host`] state and call
//! [`conclude`], so equal executions produce byte-identical journals.

#![no_std]
extern crate alloc;
// Native builds (the prover, tests) read the jet guest's sources for its translator pin
#[cfg(not(target_os = "zkvm"))]
extern crate std;

pub mod admission;
pub mod cas;
pub mod dylink;
pub mod host;
pub mod json;
pub mod meter;
pub mod schedule;
pub mod shared_maps;
pub mod sockets;
pub mod statement;
pub mod vfs;
#[cfg(feature = "reference")]
pub mod reference;
#[cfg(not(target_os = "zkvm"))]
pub mod sources;

use alloc::string::String;
use alloc::vec::Vec;
use host::{Instance, Launch, Process, Shared, Stop};
use statement::{Header, Invocation, ModuleIdentity, Outcome, RunResult};

/// How execution of one instance's `_start` ended, as seen by the engine.
pub enum End {
    /// `_start` returned.
    Returned,
    /// A host import stopped the guest (including a child's ending that propagates).
    Stopped(Stop),
    /// The guest trapped. `depth` and `grow_refused` are the injected globals' values.
    Trap { depth: i64, grow_refused: bool },
    /// No `_start` export (`WasmModuleRejectedError('missing_start_export')`).
    Rejected,
}

/// A concluded run: the journal both guests commit and the runtime output it digests.
#[derive(Debug)]
pub struct Finished {
    pub journal: Vec<u8>,
    /// The runtime's output JSON (stable form), whose digest is the journal's `outputs`.
    pub output: String,
    /// The observed read set (stable JSON), whose salted digest is the journal's `reads`.
    pub reads: String,
}

/// Move an invocation into a run: its statement header, the shared state and the root launch.
pub fn setup(mut inv: Invocation) -> (Header, Shared, Launch, Vec<u8>) {
    let header = inv.header();
    let names = inv.packages.iter().map(|(n, _)| n.clone()).collect();
    let mut sh = Shared {
        time_ms: inv.time_ms,
        intent_id: core::mem::take(&mut inv.intent_id),
        max_memory_bytes: inv.max_memory_bytes,
        vfs: vfs::Vfs::new(core::mem::take(&mut inv.drive), names, inv.package_inodes, inv.time_ms),
        packages: core::mem::take(&mut inv.packages),
        executables: core::mem::take(&mut inv.executables),
        writes_allowed: core::mem::take(&mut inv.writes),
        queries_log: inv.queries_log,
        // Only a sealed journal names the image that such an answer rests on
        proven: inv.proven.filter(|_| inv.salt != [0; 32]).map(|proven| (proven, inv.reference)),
        answers: core::mem::take(&mut inv.answers).into_iter().collect(),
        users: core::mem::take(&mut inv.users).into_iter().collect(),
        ..Default::default()
    };
    sh.vfs.log_files = inv.queries_log;
    sh.posix_processes = inv.processes.as_deref() == Some("posix-processes-v1");
    if sh.posix_processes {
        sh.vfs.enable_posix();
    }
    sh.superuser = inv.env.iter().any(|(name, value)| name == "UID" && value == "0");
    sh.set_limit(inv.max_fuel);
    // The run's first program runs within its package's fuel budget.
    let own = sh.within(None, inv.program_limits.max_fuel);
    sh.run_for(own);
    let launch = Launch { args: core::mem::take(&mut inv.args), env: core::mem::take(&mut inv.env), cwd: core::mem::take(&mut inv.cwd) };
    (header, sh, launch, core::mem::take(&mut inv.stdin))
}

/// The runtime's handling of one instance's ending (`runSingleWasmInstance`'s `catch`): an exit
/// code, or how the whole run ends. A trap is classified with this instance's own globals.
pub fn classify(sh: &mut Shared, inst: &mut dyn Instance, end: End) -> Result<i32, Stop> {
    match end {
        End::Returned => {
            sh.sync_from(inst)?;
            Ok(0)
        }
        End::Rejected => Err(Stop::ModuleRejected),
        End::Stopped(Stop::Exit(code)) => Ok(code),
        End::Stopped(other) => Err(other),
        End::Trap { depth, grow_refused } => {
            if grow_refused {
                return Err(Stop::Fault(String::from("the engine refused memory.grow below the declared maximum")));
            }
            sh.sync_from(inst)?;
            if inst.fuel() <= 0 {
                Err(sh.exhausted())
            } else if depth > meter::WASM_MAX_CALL_DEPTH {
                Err(Stop::StackExhausted)
            } else {
                Err(Stop::Trapped)
            }
        }
    }
}

/// JavaScript's `String.prototype.trim` (WhiteSpace and LineTerminator, including U+FEFF).
pub fn js_trim(s: &str) -> &str {
    let ws = |c: char| {
        matches!(c, '\u{9}' | '\u{a}' | '\u{b}' | '\u{c}' | '\u{d}' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
    };
    s.trim_matches(ws)
}

/// Map the root's ending onto the runtime's outcome and build the journal. An `Err` means the
/// runtime would raise a host error rather than report an outcome: nothing is proved.
pub fn conclude(header: &Header, id: &ModuleIdentity, sh: &mut Shared, root_sink: Option<usize>, result: Result<i32, Stop>) -> Result<Finished, String> {
    let outside = |what: &str| alloc::format!("UNSUPPORTED_IMPORT: {what} is outside the provable posix/v1 profile");
    if sh.holds_much() {
        return Err(outside("a run that may hold more than 1 GiB in files"));
    }
    let outcome = match result {
        Ok(code) => Outcome::Exit(code),
        Err(Stop::Exit(code)) => Outcome::Exit(code),
        // The run's first program used the budget its package sets: the run ends as when its fuel is out.
        Err(Stop::FuelExhausted) | Err(Stop::FuelLimit) => Outcome::FuelExhausted,
        Err(Stop::StackExhausted) => Outcome::StackExhausted,
        Err(Stop::Trapped) => Outcome::Trapped,
        Err(Stop::ModuleRejected) => Outcome::ModuleRejected,
        Err(Stop::Deadlock) => Outcome::Deadlock,
        Err(Stop::Turn(_)) => return Err(String::from("HOST_FAULT: a process that waits is no end of a run")),
        Err(Stop::Unsupported(what)) => return Err(outside(&what)),
        Err(Stop::Fault(what)) => return Err(alloc::format!("HOST_FAULT: {what}")),
        Err(Stop::Refused { errno, .. }) => return Err(alloc::format!("HOST_FAULT: a refused call ({errno}) reached the run's end")),
    };
    let mut r = RunResult {
        outcome: outcome.clone(),
        signal: sh.root_signal,
        stdout: String::new(),
        stderr: String::new(),
        cwd: None,
        commands: Vec::new(),
        writes: Vec::new(),
        wasm_ops: sh.wasm_ops,
        fuel_used: match outcome {
            Outcome::FuelExhausted => header.max_fuel,
            Outcome::ModuleRejected => 0,
            _ => sh.used(),
        },
        reads: json::Json::Null,
    };
    if let (Outcome::Exit(_), Some(sink)) = (&outcome, root_sink) {
        let (out, err) = sh.sink_output(sink);
        r.stdout = String::from(json::decode_utf8(out).ok_or_else(|| outside("large_output (stdout that is no text)"))?);
        r.stderr = String::from(json::decode_utf8(err).ok_or_else(|| outside("large_output (stderr that is no text)"))?);
        if let Some(node) = sh.vfs.tmp_nodes.get("/.chronolog_cwd") {
            // A path is short (PATH_MAX), and text
            if node.kind == vfs::NodeKind::File && node.bytes.len() <= 4096 {
                let raw = js_trim(json::decode_utf8(&node.bytes).unwrap_or(""));
                if raw.starts_with('/') {
                    r.cwd = vfs::norm_path(raw);
                }
            }
        }
        r.commands = sh.vfs.staged_commands().map_err(|e| match e {
            Stop::Unsupported(what) => outside(&what),
            other => alloc::format!("HOST_FAULT: {other:?}"),
        })?;
        r.writes = core::mem::take(&mut sh.staged);
    }
    r.reads = statement::reads_json(&sh.vfs.read_entries, &sh.vfs.read_dirs, &sh.log_reads, &sh.user_reads);
    let output = statement::output_json(&r).ok_or_else(|| outside("large_output (more than 64 KiB, 8,192 values or 32 levels)"))?;
    Ok(Finished { journal: statement::journal(header, id, &r, &output), output, reads: r.reads.canonical_string() })
}

/// The root process of a run.
pub fn root_process(sh: &mut Shared, launch: Launch, stdin: Vec<u8>) -> Process {
    Process::root(sh, launch, stdin)
}
