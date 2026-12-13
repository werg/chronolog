//! Shared core of the `wasi-proc-v3` process proofs.
//!
//! - [`cas`]: Chronolog content addresses (blob DAG roots) for the module identity.
//! - [`meter`]: the deterministic metering rewriter every engine runs.
//! - [`host`]: the provable host imports (`stdio/v1` profile).
//! - [`statement`]: the journal both guests commit and the TypeScript builder recomputes.
//!
//! The reference guest interprets the metered module with wasmi; the jet guest runs the same
//! metered module translated ahead of time to RV32IM. Both call [`finish`] with the same host
//! state, so equal executions produce byte-identical journals.

#![no_std]
extern crate alloc;

pub mod cas;
pub mod host;
pub mod json;
pub mod meter;
pub mod statement;
#[cfg(feature = "reference")]
pub mod reference;

use alloc::string::String;
use alloc::vec::Vec;
use host::{Instance, Process, Stop};
use statement::{Invocation, ModuleIdentity, Outcome, RunResult};

/// How execution of `_start` ended, as seen by the engine.
pub enum End {
    /// `_start` returned.
    Returned,
    /// A host import stopped the guest.
    Stopped(Stop),
    /// The guest trapped. `depth` and `grow_refused` are the injected globals' values.
    Trap { depth: i64, grow_refused: bool },
    /// The rewriter rejected the module, or it has no `_start` export.
    Rejected,
}

/// A concluded run: the journal both guests commit and the runtime output it digests.
#[derive(Debug)]
pub struct Finished {
    pub journal: Vec<u8>,
    /// The runtime's output JSON (stable form), whose digest is the journal's `outputs`.
    pub output: String,
}

/// Map the engine's ending onto the runtime's outcome, then build the journal. An `Err` means
/// the runtime would raise a host error rather than report an outcome: nothing is proved.
pub fn finish(inv: &Invocation, id: &ModuleIdentity, process: &mut Process, inst: Option<&mut dyn Instance>, end: End) -> Result<Finished, String> {
    let outcome = match (end, inst) {
        (End::Rejected, _) => Outcome::ModuleRejected,
        (End::Stopped(Stop::Exit(code)), _) => Outcome::Exit(code),
        (End::Stopped(Stop::FuelExhausted), _) => Outcome::FuelExhausted,
        (End::Stopped(Stop::Unsupported(what)), _) => {
            return Err(alloc::format!("UNSUPPORTED_IMPORT: {what} is outside the provable stdio/v1 profile"))
        }
        (End::Stopped(Stop::Fault(what)), _) => return Err(alloc::format!("HOST_FAULT: {what}")),
        (End::Returned, Some(inst)) => match process.sync_from(inst) {
            Ok(()) => Outcome::Exit(0),
            Err(Stop::FuelExhausted) => Outcome::FuelExhausted,
            Err(other) => return Err(alloc::format!("HOST_FAULT: {other:?}")),
        },
        (End::Trap { depth, grow_refused }, Some(inst)) => {
            if grow_refused {
                return Err(String::from("HOST_FAULT: the engine refused memory.grow below the declared maximum"));
            }
            match process.sync_from(inst) {
                Err(Stop::FuelExhausted) => Outcome::FuelExhausted,
                Err(other) => return Err(alloc::format!("HOST_FAULT: {other:?}")),
                Ok(()) => {
                    if inst.fuel() <= 0 {
                        Outcome::FuelExhausted
                    } else if depth > meter::WASM_MAX_CALL_DEPTH {
                        Outcome::StackExhausted
                    } else {
                        Outcome::Trapped
                    }
                }
            }
        }
        (_, None) => return Err(String::from("ENGINE: no instance")),
    };
    let (stdout, stderr) = match outcome {
        Outcome::Exit(_) => (
            process.stdout_text().ok_or_else(|| String::from("INVALID_UTF8: stdout is not UTF-8; the runtime raises"))?,
            process.stderr_text().ok_or_else(|| String::from("INVALID_UTF8: stderr is not UTF-8; the runtime raises"))?,
        ),
        _ => ("", ""),
    };
    let fuel_used = match outcome {
        Outcome::FuelExhausted => process.limit,
        Outcome::ModuleRejected => 0,
        _ => process.used(),
    };
    let result = RunResult { outcome, stdout, stderr, wasm_ops: process.wasm_ops, fuel_used };
    Ok(Finished { journal: statement::journal(inv, id, &result), output: statement::output_json(&result) })
}
