//! Shared core of the `wasi-proc-v3` process proofs.
//!
//! - [`cas`]: Chronolog content addresses (blob DAG roots, CAS node hashes).
//! - [`meter`]: the deterministic metering rewriter every engine runs.
//! - [`host`]: the provable host imports (`posix/v1` profile) and the process tree.
//! - [`vfs`]: the file namespace over a witnessed drive.
//! - [`packages`], [`content`], [`cbor`]: the packages in it, and the nodes that files and packages are read from.
//! - [`statement`]: what a run is stated as, whose name both guests commit and the TypeScript builder recomputes.
//! - `request` (native only): the witness of a run, as the TypeScript builder writes it.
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
pub mod calls;
pub mod cas;
pub mod cbor;
pub mod content;
mod device;
pub mod dylink;
pub mod host;
pub mod json;
pub mod log;
mod log_files;
pub mod meter;
pub mod packages;
pub mod schedule;
pub mod shared_maps;
pub mod side_atomics;
pub mod slices;
pub mod sockets;
pub mod staging;
pub mod statement;
pub mod stops;
pub mod vfs;
pub mod view;
#[cfg(feature = "reference")]
pub mod reference;
#[cfg(not(target_os = "zkvm"))]
pub mod request;

use alloc::string::String;
use alloc::vec::Vec;
use host::{Instance, Launch, Process, Shared, Stop};
use statement::{Header, Invocation, ModuleIdentity, Outcome, RunResult, Stated};

/// A size or a place in memory. In a guest these have 32 bits, and a cast would cut a larger number off: the run would go on with
/// another number than the runtime's, and its proof would say so. Here such a run ends without a proof (`tools/check-proof-casts.ts`
/// finds each cast that doesn't come by here).
pub fn fit(n: u64) -> usize {
    usize::try_from(n).expect("a size that this machine has")
}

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

/// A concluded run.
#[derive(Debug)]
pub struct Finished {
    /// What a proof of it shows: the run's name, and the image by which it could take other proofs.
    pub journal: Vec<u8>,
    pub stated: Stated,
    pub result: RunResult,
}
impl Finished {
    /// The runtime's output JSON (stable form).
    pub fn output(&self) -> String {
        statement::output_json(&self.result)
    }
    /// The observed read set (stable JSON).
    pub fn reads(&self) -> String {
        self.result.reads.canonical_string()
    }
}

/// Move an invocation into a run: its statement header, the shared state and the root launch.
pub fn setup(inv: Invocation) -> Result<(Header, Shared, Launch, Vec<u8>), String> {
    setup_by(inv, &cas::blob_dag_hash)
}

/// The same for a guest that holds its programs in another form (`Invocation::header_by`).
pub fn setup_by(mut inv: Invocation, root: &dyn Fn(&[u8]) -> [u8; 32]) -> Result<(Header, Shared, Launch, Vec<u8>), String> {
    let header = inv.header_by(root)?;
    // What the statement says of the variables is all that the run goes by
    inv.env = host::env_in(&inv.cwd, &inv.env);
    let mut sh = Shared {
        time_ms: inv.time_ms,
        intent_id: core::mem::take(&mut inv.intent_id),
        max_memory_bytes: inv.max_memory_bytes,
        vfs: vfs::Vfs::new(core::mem::take(&mut inv.drive), inv.packages.clone(), inv.package_inodes, inv.time_ms),
        packages: core::mem::take(&mut inv.packages),
        executables: core::mem::take(&mut inv.executables),
        proven: inv.proven.filter(|_| inv.by != [0; 32]).map(|proven| (proven, inv.by)),
        users: core::mem::take(&mut inv.users).into_iter().collect(),
        ..Default::default()
    };
    sh.vfs.log.asks = inv.queries_log;
    sh.vfs.log.writes_allowed = core::mem::take(&mut inv.writes);
    sh.vfs.log.answers = core::mem::take(&mut inv.answers).into_iter().collect();
    sh.posix_processes = inv.processes.as_deref() == Some("posix-processes-v1");
    if sh.posix_processes {
        sh.vfs.enable_posix();
    }
    for text in inv.args.iter().chain(inv.env.iter().map(|(_, value)| value)).chain(sh.packages.iter().map(|(_, package)| package)) {
        sh.vfs.log.heard.extend(vfs::parse_cas_ref(text));
    }
    sh.superuser = inv.env.iter().any(|(name, value)| name == "UID" && value == "0");
    sh.set_limit(inv.max_fuel);
    // The run's first program runs within its package's fuel budget.
    let own = sh.within(None, inv.program_limits.max_fuel);
    sh.run_for(own);
    let launch = Launch { args: core::mem::take(&mut inv.args), env: core::mem::take(&mut inv.env), cwd: core::mem::take(&mut inv.cwd) };
    Ok((header, sh, launch, core::mem::take(&mut inv.stdin)))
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

/// Map the root's ending onto the runtime's outcome and state the run. An `Err` means the
/// runtime would raise a host error rather than report an outcome: nothing is proved.
pub fn conclude(header: &Header, id: &ModuleIdentity, sh: &mut Shared, root_sink: Option<usize>, result: Result<i32, Stop>) -> Result<Finished, String> {
    let outside = |what: &str| alloc::format!("UNSUPPORTED_IMPORT: {what} is outside the provable posix/v1 profile");
    let stopped = |e: Stop| match e {
        Stop::Unsupported(what) => outside(&what),
        other => alloc::format!("HOST_FAULT: {other:?}"),
    };
    if sh.holds_much() {
        return Err(outside("a run that may hold more than 1 GiB in files"));
    }
    if sh.vfs.log.asks_much(header.max_fuel, sh.used()) {
        return Err(outside("so many questions to the log, or so late, that the runtime may refuse them"));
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
        stdout: statement::Stream::default(),
        stderr: statement::Stream::default(),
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
        if sh.sink_overflows(sink) {
            return Err(outside("large_output (more than 4 MiB on stdout or stderr)"));
        }
        let (out, err) = sh.sink_output(sink);
        r.stdout.bytes = out.to_vec();
        r.stderr.bytes = err.to_vec();
        if let Some(node) = sh.vfs.tmp_nodes.get("/.chronolog_cwd") {
            // A path is short (PATH_MAX), and text
            if node.kind == vfs::NodeKind::File && node.bytes.len() <= 4096 {
                let bytes = node.bytes.whole().map_err(|e| alloc::format!("HOST_FAULT: {e:?}"))?;
                let raw = js_trim(json::decode_utf8(&bytes).unwrap_or(""));
                if raw.starts_with('/') {
                    r.cwd = vfs::norm_path(raw);
                }
            }
        }
        r.commands = sh.vfs.staged_commands(false).map_err(stopped)?;
        r.writes = core::mem::take(&mut sh.vfs.log.staged);
    }
    r.reads = statement::reads_json(&sh.vfs.read_entries, &sh.vfs.read_dirs, &sh.vfs.log.reads, &sh.user_reads, sh.vfs.read_mounted);
    // What is no text goes by reference, and of an output that is too large first stdout, then stderr, then all files
    if !r.stdout.bytes.is_empty() && (r.stdout.text().is_none() || !statement::fits(&r)) {
        r.stdout.by_reference();
    }
    if !r.stderr.bytes.is_empty() && (r.stderr.text().is_none() || !statement::fits(&r)) {
        r.stderr.by_reference();
    }
    if !statement::fits(&r) {
        r.commands = sh.vfs.staged_commands(true).map_err(stopped)?;
        if !statement::fits(&r) {
            return Err(outside("large_output (more than 64 KiB, 8,192 values or 32 levels, with its files by reference)"));
        }
    }
    let stated = statement::state(header, id, &r, &sh.given);
    Ok(Finished { journal: chronolog_run_statement::journal(&stated.names.run, &header.by), stated, result: r })
}

/// The root process of a run.
pub fn root_process(sh: &mut Shared, launch: Launch, stdin: Vec<u8>) -> Process {
    Process::root(sh, launch, stdin)
}
